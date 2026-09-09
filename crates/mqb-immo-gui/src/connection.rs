//! Background task that owns the ECU connection.
//!
//! All bus traffic runs on one Tokio task; the device is opened once per
//! connection. [`Command`] in, [`Event`] out; the first event is
//! [`Event::Ready`] with the command sender.
//!
//! One task, not one per job: UDS DID reads and answering the ECU's
//! authentication requests on CAN `0x010` (within its retry window) share the
//! bus. [`Session`] broadcasts received frames, but both must be driven from
//! one select loop or the raw stream stalls during a UDS read.
//!
//! Master emulation needs raw CAN. Behind the vehicle gateway or on a hardware
//! ISO 15765 channel there is no `0x010` traffic, so the connection reports
//! `raw_can` and the UI disables the feature.

use std::time::Duration;

use automotive::can::{Frame, Identifier};
use automotive::StreamExt;
use tokio::sync::mpsc;

use mqb_flash_uds::Session;
use mqb_immo::auth::{ImmoMaster, MasterEvent, CAN_ID_REQUEST, CAN_ID_RESPONSE};
use mqb_immo::state::{decode_2ed, ImmoSnapshot, ImmoSupport, IMMO_DIDS_FULL};
use mqb_immo::{assess, master_key_for_idx_lab, ImmoReport, ImmoSecrets, Variant};
use mqb_modules::modules::simos18::S18_FLASH_INFO;
use mqb_transport::{supports_raw_can, Interface};

/// Live view refresh period while polling.
const POLL_INTERVAL: Duration = Duration::from_millis(900);

/// UI to connection.
#[derive(Debug, Clone)]
pub enum Command {
    Connect(Interface),
    Disconnect,
    /// Read the immobilizer state once.
    ReadState,
    /// Turn periodic refresh on or off.
    SetPolling(bool),
    /// Start answering authentication requests.
    StartMaster {
        secrets: Box<ImmoSecrets>,
        key: MasterKeySelection,
    },
    StopMaster,
    /// Send an immobilizer download (`2E 02 E2`).
    SendDownload {
        payload: Vec<u8>,
    },
    /// Send `ECUReset` hard reset (`11 01`). The ECU reruns its immobilizer
    /// start-up, so an ECM that booted with no master on the bus asks again.
    HardReset,
}

/// How the master key is chosen.
///
/// `idxLab` selects it and is not in the immobilizer record. DID `0x2ED`
/// settles it in one request; narrowing costs up to three failed exchanges but
/// works on an ECU that does not answer UDS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterKeySelection {
    /// Read `idxLab` from DID `0x2ED` and derive the key.
    FromEcu,
    /// Start with all three candidates and drop the ones the ECU rejects.
    Narrow,
    /// Use exactly this key.
    Fixed([u8; 4]),
}

/// Connection to UI.
#[derive(Debug, Clone)]
pub enum Event {
    /// Sent once, at startup.
    Ready(mpsc::UnboundedSender<Command>),
    Connected {
        interface: String,
        /// Raw CAN frames visible, so master emulation is possible.
        raw_can: bool,
    },
    ConnectFailed(String),
    Disconnected,
    /// A fresh immobilizer state read.
    State(Box<LiveState>),
    StateFailed(String),
    MasterStarted {
        master_key: [u8; 4],
        /// How the key was chosen, for the log.
        source: String,
    },
    MasterUpdate(Box<MasterUpdate>),
    MasterStopped,
    DownloadFinished(Result<(), String>),
    /// Hard reset sent or refused.
    ResetFinished(Result<(), String>),
    /// A line for the activity log.
    Log(String),
}

/// One immobilizer state read, decoded and assessed.
#[derive(Debug, Clone)]
pub struct LiveState {
    pub snapshot: ImmoSnapshot,
    pub report: ImmoReport,
}

/// Master emulator state after one request.
#[derive(Debug, Clone)]
pub struct MasterUpdate {
    pub request: [u8; 8],
    pub reply: Option<[u8; 8]>,
    pub variant: Option<Variant>,
    pub ecu_status: Option<u8>,
    pub authenticated: bool,
    pub master_key: [u8; 4],
    pub master_key_confirmed: bool,
    pub no_key_slave: Option<[u8; 2]>,
    pub exchanges: u32,
    pub log: Vec<MasterEvent>,
}

/// Subscription running the connection for the life of the app.
pub fn subscription() -> iced::Subscription<Event> {
    iced::Subscription::run(connection_stream)
}

fn connection_stream() -> impl iced::futures::Stream<Item = Event> {
    iced::stream::channel(
        64,
        |mut output: iced::futures::channel::mpsc::Sender<Event>| async move {
            use iced::futures::SinkExt;
            let (command_tx, command_rx) = mpsc::unbounded_channel();
            if output.send(Event::Ready(command_tx)).await.is_err() {
                return;
            }
            run(command_rx, output).await;
        },
    )
}

/// Event sink.
struct Out(iced::futures::channel::mpsc::Sender<Event>);

impl Out {
    async fn send(&mut self, event: Event) {
        use iced::futures::SinkExt;
        let _ = self.0.send(event).await;
    }

    async fn log(&mut self, message: impl Into<String>) {
        self.send(Event::Log(message.into())).await;
    }
}

/// Loop control.
enum Flow {
    Continue,
    /// Leave the connected loop and close the session.
    Disconnect,
}

async fn run(
    mut commands: mpsc::UnboundedReceiver<Command>,
    output: iced::futures::channel::mpsc::Sender<Event>,
) {
    let mut out = Out(output);

    while let Some(command) = commands.recv().await {
        let Command::Connect(interface) = command else {
            // Only Connect is valid while disconnected.
            continue;
        };

        let label = interface.to_string();
        out.log(format!("Opening {label}…")).await;

        // Opening loads a DLL and starts threads; keep it off the executor.
        let opened = {
            let interface = interface.clone();
            tokio::task::spawn_blocking(move || Session::open(&interface, &S18_FLASH_INFO, None))
                .await
        };
        let session = match opened {
            Ok(Ok(session)) => session,
            Ok(Err(e)) => {
                out.send(Event::ConnectFailed(e.to_string())).await;
                continue;
            }
            Err(e) => {
                out.send(Event::ConnectFailed(format!("open task failed: {e}")))
                    .await;
                continue;
            }
        };

        let raw_can = session.raw_can().is_some() && supports_raw_can(&interface);
        out.send(Event::Connected {
            interface: label,
            raw_can,
        })
        .await;
        if !raw_can {
            out.log(
                "No raw CAN on this interface: master emulation unavailable. Diagnostics and \
                 identity writes still work.",
            )
            .await;
        }

        connected(&session, &mut commands, &mut out).await;

        session.close().await;
        out.send(Event::Disconnected).await;
    }
}

/// Connected loop: commands and optional polling, with master emulation as an inner mode.
async fn connected(
    session: &Session,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    out: &mut Out,
) {
    let mut polling = false;
    let mut master: Option<ImmoMaster> = None;

    loop {
        if master.is_some() {
            match master_loop(session, commands, out, &mut master, &mut polling).await {
                Flow::Disconnect => return,
                Flow::Continue => continue,
            }
        }

        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else { return };
                    match handle_command(session, out, command, &mut polling, &mut master).await {
                        Flow::Disconnect => return,
                        Flow::Continue => {}
                    }
                    if master.is_some() {
                        break; // Switch to the master loop.
                    }
                }
                _ = ticker.tick(), if polling => {
                    read_state(session, out).await;
                }
            }
        }
    }
}

/// Master-emulation loop: the connected loop plus the raw `0x010` stream.
///
/// The stream borrows the adapter, so it is created per entry rather than per
/// connection. Loopback frames are filtered out; otherwise the echo of our own
/// reply would be answered as a second request.
async fn master_loop(
    session: &Session,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    out: &mut Out,
    master: &mut Option<ImmoMaster>,
    polling: &mut bool,
) -> Flow {
    let Some(adapter) = session.raw_can() else {
        out.log("No raw CAN on this interface; master emulation stopped.")
            .await;
        *master = None;
        out.send(Event::MasterStopped).await;
        return Flow::Continue;
    };

    let mut frames = Box::pin(adapter.recv_filter(|frame| {
        !frame.loopback && frame.id == Identifier::Standard(CAN_ID_REQUEST) && frame.data.len() == 8
    }));

    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // Frames first: the ECU retries three times, then abandons the exchange.
            biased;

            frame = frames.next() => {
                let Some(frame) = frame else {
                    out.log("CAN stream ended; master emulation stopped.").await;
                    *master = None;
                    out.send(Event::MasterStopped).await;
                    return Flow::Continue;
                };
                let Some(emulator) = master.as_mut() else { return Flow::Continue };

                let mut request = [0u8; 8];
                request.copy_from_slice(&frame.data);
                let reply = emulator.handle_request(&request);

                if let Some(reply) = reply {
                    match Frame::new(0, Identifier::Standard(CAN_ID_RESPONSE), &reply) {
                        Ok(frame) => adapter.send(&frame).await,
                        Err(e) => out.log(format!("Could not build reply frame: {e}")).await,
                    }
                }

                out.send(Event::MasterUpdate(Box::new(MasterUpdate {
                    request,
                    reply,
                    variant: emulator.variant(),
                    ecu_status: emulator.ecu_status(),
                    authenticated: emulator.authenticated(),
                    master_key: emulator.master_key(),
                    master_key_confirmed: emulator.master_key_confirmed(),
                    no_key_slave: emulator.no_key_slave(),
                    exchanges: emulator.exchanges(),
                    log: emulator.drain_log(),
                }))).await;
            }

            command = commands.recv() => {
                let Some(command) = command else { return Flow::Disconnect };
                match handle_command(session, out, command, polling, master).await {
                    Flow::Disconnect => return Flow::Disconnect,
                    Flow::Continue => {}
                }
                if master.is_none() {
                    return Flow::Continue;
                }
            }

            _ = ticker.tick(), if *polling => {
                read_state(session, out).await;
            }
        }
    }
}

async fn handle_command(
    session: &Session,
    out: &mut Out,
    command: Command,
    polling: &mut bool,
    master: &mut Option<ImmoMaster>,
) -> Flow {
    match command {
        Command::Connect(_) => {
            out.log("Already connected; disconnect first.").await;
            Flow::Continue
        }
        Command::Disconnect => Flow::Disconnect,

        Command::ReadState => {
            read_state(session, out).await;
            Flow::Continue
        }

        Command::SetPolling(on) => {
            *polling = on;
            out.log(if on {
                "Polling immobilizer state."
            } else {
                "Polling stopped."
            })
            .await;
            Flow::Continue
        }

        Command::StartMaster { secrets, key } => {
            if session.raw_can().is_none() {
                out.log("Master emulation needs raw CAN; this interface has none.")
                    .await;
                return Flow::Continue;
            }

            let (key, source) = match key {
                MasterKeySelection::Fixed(key) => (Some(key), "supplied".to_string()),

                // Do not read idxLab here: narrowing must work on an ECU that
                // does not answer UDS.
                MasterKeySelection::Narrow => (
                    None,
                    "narrowing the three candidates from ECU traffic".to_string(),
                ),

                // idxLab is not in the NVRAM record; a live ECU publishes it unauthenticated.
                MasterKeySelection::FromEcu => match read_idx_lab(session).await {
                    Some(idx_lab) => (
                        Some(master_key_for_idx_lab(idx_lab)),
                        format!("idxLab 0x{idx_lab:02X} from DID 0x2ED"),
                    ),
                    None => (
                        None,
                        "DID 0x2ED did not answer; narrowing from traffic instead".to_string(),
                    ),
                },
            };

            let emulator = ImmoMaster::new(&secrets, key);
            let in_use = emulator.master_key();
            *master = Some(emulator);
            out.send(Event::MasterStarted {
                master_key: in_use,
                source,
            })
            .await;
            Flow::Continue
        }

        Command::StopMaster => {
            if master.take().is_some() {
                out.send(Event::MasterStopped).await;
            }
            Flow::Continue
        }

        Command::SendDownload { payload } => {
            out.log(format!(
                "Sending immobilizer download: 2E 02 E2, {} bytes.",
                payload.len()
            ))
            .await;
            let result = session
                .write_did(&S18_FLASH_INFO, mqb_immo::DID_DOWNLOAD, &payload)
                .await;
            match &result {
                Ok(()) => out.log("ECU accepted the download.").await,
                Err(e) => out.log(format!("ECU rejected the download: {e}")).await,
            }
            // State has likely changed either way.
            read_state(session, out).await;
            out.send(Event::DownloadFinished(result.map_err(|e| e.to_string())))
                .await;
            Flow::Continue
        }

        Command::HardReset => {
            out.log("Sending ECUReset hard reset: 11 01.").await;
            let result = session.ecu_reset(&S18_FLASH_INFO, 0x01).await;
            match &result {
                Ok(()) => {
                    out.log(
                        "ECU restarting; it reruns immobilizer start-up and sends a fresh \
                         authentication request.",
                    )
                    .await
                }
                Err(e) => out.log(format!("ECU refused the reset: {e}")).await,
            }
            // Do not wait here: the master loop must be back on the `0x010`
            // stream before the ECU reboots and asks. The UI re-reads later.
            out.send(Event::ResetFinished(result.map_err(|e| e.to_string())))
                .await;
            Flow::Continue
        }
    }
}

/// Read all immobilizer DIDs and assess them.
async fn read_state(session: &Session, out: &mut Out) {
    let Some(support) = ImmoSupport::for_module(&S18_FLASH_INFO) else {
        out.send(Event::StateFailed(
            "immobilizer rules do not cover this module".into(),
        ))
        .await;
        return;
    };

    let dids = session.read_dids(&S18_FLASH_INFO, &IMMO_DIDS_FULL).await;
    if dids.is_empty() {
        out.send(Event::StateFailed(
            "ECU did not answer any immobilizer DID. Check ignition and wiring.".into(),
        ))
        .await;
        return;
    }

    let snapshot = ImmoSnapshot::from_dids(support, dids);
    let report = assess(&snapshot);
    out.send(Event::State(Box::new(LiveState { snapshot, report })))
        .await;
}

/// `idxLab` from DID `0x2ED`; needs no key or session.
async fn read_idx_lab(session: &Session) -> Option<u8> {
    let dids = session
        .read_dids(&S18_FLASH_INFO, &[mqb_immo::state::DID_STATE])
        .await;
    let payload = dids.get(&mqb_immo::state::DID_STATE)?;
    decode_2ed(payload).map(|state| state.idx_lab)
}
