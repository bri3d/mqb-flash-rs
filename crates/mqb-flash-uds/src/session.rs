//! One ECU connection held open across several operations. J2534 open/close
//! spins up and joins DLL threads, so a wizard should open once, not per step.
//! The free functions in [`crate::flash`] open a [`Session`], do one thing,
//! and close it.
//!
//! Two connection shapes:
//!
//! * Raw CAN ([`Interface::SocketCan`], [`Interface::Panda`],
//!   [`Interface::Fake`], `j2534` without native ISO-TP): the session owns an
//!   [`AsyncCanAdapter`] and layers software ISO-TP per operation. The adapter
//!   broadcasts frames, so several readers can share it (immobilizer master
//!   emulation alongside UDS).
//! * Hardware ISO 15765 (`j2534-isotp`): ID pair and timing are fixed at open;
//!   the session holds the transport directly and [`Session::raw_can`] is
//!   `None`.

use std::collections::HashMap;

use automotive::can::AsyncCanAdapter;
use automotive::isotp::{IsoTPAdapter, IsoTPConfig};

use mqb_modules::{FlashInfo, PreparedBlockData};
use mqb_transport::{open_can_adapter, Interface};

use crate::identify::{ChannelIdentification, IDENT_CHANNELS};

use crate::flash::{
    ecu_reset, make_isotp_config_with_timeout, read_dids, read_ecu_with_transport, run_probe,
    run_with_transport, send_obd_dtc_clear_via_adapter, write_did, DtcClearOutcome, FlashError,
    FlashOptions, ProbeKind, ProbeOutcome, FLASH_TIMEOUT, IDENT_TIMEOUT,
};

// The hardware ISO 15765 path needs its own OBD-II channel.
#[cfg(feature = "j2534")]
use crate::flash::{send_obd_dtc_clear, OBD_ECU_ID, OBD_TESTER_ID};
#[cfg(feature = "j2534")]
use automotive::can::Identifier;

/// An open connection to an ECU.
///
/// Dropping it closes the device. Prefer [`Session::close`] in async code:
/// J2534 teardown joins DLL threads and would freeze the executor for
/// seconds. `Drop` hands teardown to a blocking thread when a Tokio runtime
/// is available.
pub struct Session {
    interface: Interface,
    inner: Option<Inner>,
    /// The diagnostic ID pair this session was opened for.
    channel: (u32, u32),
    /// Per-request response timeout. Held here because the hardware ISO 15765
    /// path fixes it at open; see [`Session::open_for_identify`].
    timeout: std::time::Duration,
}

enum Inner {
    Can(AsyncCanAdapter),
    #[cfg(feature = "j2534")]
    Native(NativeChannel),
}

#[cfg(feature = "j2534")]
struct NativeChannel {
    transport: automotive::j2534::J2534NativeIsoTpTransport,
}

/// Run `body` over this session's transport. A macro because
/// [`automotive::TransportLayer`] has `async fn`s and is not object-safe.
macro_rules! with_transport {
    ($session:expr, $config:expr, |$t:ident| $body:expr) => {{
        match $session.inner.as_ref().expect("session is open") {
            Inner::Can(adapter) => {
                let isotp = IsoTPAdapter::new(adapter, $config);
                let $t = &isotp;
                $body
            }
            #[cfg(feature = "j2534")]
            Inner::Native(native) => {
                let $t = &native.transport;
                $body
            }
        }
    }};
}

impl Session {
    /// Open a connection to `flash_info`'s diagnostic channel.
    ///
    /// `stmin_override` is consumed only by the hardware ISO 15765 path, where
    /// TX pacing is fixed at open; the raw-CAN path sets STmin per operation.
    pub fn open(
        interface: &Interface,
        flash_info: &FlashInfo,
        stmin_override: Option<u32>,
    ) -> Result<Self, FlashError> {
        Self::open_with(interface, flash_info, stmin_override, FLASH_TIMEOUT)
    }

    /// [`Session::open`] with [`IDENT_TIMEOUT`] instead of [`FLASH_TIMEOUT`],
    /// for scanning addresses that may be empty.
    ///
    /// Read-only probing only: on the hardware ISO 15765 path the timeout is
    /// fixed at open, so never flash on a session opened this way.
    pub fn open_for_identify(
        interface: &Interface,
        flash_info: &FlashInfo,
    ) -> Result<Self, FlashError> {
        Self::open_with(interface, flash_info, None, IDENT_TIMEOUT)
    }

    fn open_with(
        interface: &Interface,
        flash_info: &FlashInfo,
        stmin_override: Option<u32>,
        timeout: std::time::Duration,
    ) -> Result<Self, FlashError> {
        tracing::info!(interface = %interface, project = flash_info.project_name, "Opening session");

        // Only the hardware ISO 15765 path consumes this; elsewhere the flash
        // sequence sets STmin per operation.
        #[cfg(not(feature = "j2534"))]
        let _ = stmin_override;

        let inner = match interface {
            #[cfg(feature = "j2534")]
            Interface::J2534 {
                dll,
                bitrate,
                native_isotp: true,
            } => {
                let mut config = make_isotp_config_with_timeout(flash_info, timeout);
                let stmin_us = stmin_override.unwrap_or(flash_info.default_stmin_us);
                config.separation_time_min =
                    Some(std::time::Duration::from_micros(stmin_us as u64));
                let transport = open_native_isotp(dll.as_deref(), *bitrate, config)?;
                Inner::Native(NativeChannel { transport })
            }
            #[cfg(not(feature = "j2534"))]
            Interface::J2534 {
                native_isotp: true, ..
            } => {
                return Err(FlashError::Interface(
                    "J2534 support is not enabled. \
                     Recompile with `--features mqb-flash-uds/j2534`."
                        .into(),
                ))
            }
            other => Inner::Can(
                open_can_adapter(other, "this operation")
                    .map_err(|e| FlashError::Interface(e.to_string()))?,
            ),
        };

        Ok(Self {
            interface: interface.clone(),
            inner: Some(inner),
            channel: channel_ids(flash_info),
            timeout,
        })
    }

    /// The interface this session was opened on.
    pub fn interface(&self) -> &Interface {
        &self.interface
    }

    /// ISO-TP configuration for an operation. Raw-CAN path only; a hardware
    /// ISO 15765 channel carries its own.
    fn config(&self, flash_info: &FlashInfo) -> IsoTPConfig {
        make_isotp_config_with_timeout(flash_info, self.timeout)
    }

    /// Whether this session can reach `flash_info`'s diagnostic channel.
    ///
    /// Always true on raw CAN (ISO-TP is layered per operation). On hardware
    /// ISO 15765 the ID pair is fixed at open; operations on another pair
    /// refuse rather than talk to the wrong ECU.
    pub fn can_serve(&self, flash_info: &FlashInfo) -> bool {
        #[cfg(not(feature = "j2534"))]
        let _ = flash_info;

        match self.inner.as_ref() {
            Some(Inner::Can(_)) => true,
            #[cfg(feature = "j2534")]
            Some(Inner::Native(_)) => self.channel == channel_ids(flash_info),
            None => false,
        }
    }

    fn require_channel(&self, flash_info: &FlashInfo) -> Result<(), FlashError> {
        if self.can_serve(flash_info) {
            return Ok(());
        }
        let (tx, rx) = channel_ids(flash_info);
        Err(FlashError::Interface(format!(
            "this session is bound to the ISO 15765 channel 0x{:03X}/0x{:03X} and cannot reach \
             0x{tx:03X}/0x{rx:03X}. A hardware ISO-TP channel's addresses are fixed at open; \
             open a session for that channel instead.",
            self.channel.0, self.channel.1
        )))
    }

    /// The underlying CAN adapter; `None` on a hardware ISO 15765 channel.
    /// The adapter broadcasts, so reading it does not steal frames from UDS
    /// traffic on the same session.
    pub fn raw_can(&self) -> Option<&AsyncCanAdapter> {
        match self.inner.as_ref()? {
            Inner::Can(adapter) => Some(adapter),
            #[cfg(feature = "j2534")]
            Inner::Native(_) => None,
        }
    }

    /// Run one read-only probe against the ECU.
    pub async fn probe(
        &self,
        flash_info: &'static FlashInfo,
        what: ProbeKind,
    ) -> Result<ProbeOutcome, FlashError> {
        self.require_channel(flash_info)?;
        // The unlock probe enters the programming session, so it needs the DTC
        // clear. Raw CAN does it here; the hardware path cleared before open.
        if matches!(what, ProbeKind::UnlockState) && !obd_clear_needs_own_device(&self.interface) {
            let outcome = self.clear_obd_dtcs().await;
            tracing::info!(%outcome, "OBD-II DTC clear before the unlock probe");
        }
        let config = self.config(flash_info);
        with_transport!(self, config, |t| run_probe(t, flash_info, what).await)
    }

    /// Read the standard data-record sweep.
    pub async fn read_ecu_data(
        &self,
        flash_info: &FlashInfo,
    ) -> Result<HashMap<String, String>, FlashError> {
        self.require_channel(flash_info)?;
        let config = self.config(flash_info);
        with_transport!(self, config, |t| read_ecu_with_transport(t).await)
    }

    /// Read a list of DIDs, in order, returning only the ones the ECU answered.
    /// An unreachable channel yields an empty map, like a refused DID.
    pub async fn read_dids(&self, flash_info: &FlashInfo, dids: &[u16]) -> HashMap<u16, Vec<u8>> {
        if let Err(e) = self.require_channel(flash_info) {
            tracing::warn!("read_dids: {e}");
            return HashMap::new();
        }
        let config = self.config(flash_info);
        with_transport!(self, config, |t| read_dids(t, dids).await)
    }

    /// Write one DID in the default session, no SecurityAccess. The
    /// immobilizer write DIDs (`0x2E1` login, `0x2E2` download) are dispatched
    /// ahead of session and security checks.
    pub async fn write_did(
        &self,
        flash_info: &FlashInfo,
        did: u16,
        value: &[u8],
    ) -> Result<(), FlashError> {
        self.require_channel(flash_info)?;
        let config = self.config(flash_info);
        with_transport!(self, config, |t| write_did(t, did, value).await)
    }

    /// Send `ECUReset` (`0x11`) with `sub_function`; `0x01` is a hard reset.
    ///
    /// A timeout is success (the ECU may reboot before answering). Session
    /// state (extended session, SecurityAccess, immobilizer login) is gone
    /// afterwards.
    pub async fn ecu_reset(
        &self,
        flash_info: &FlashInfo,
        sub_function: u8,
    ) -> Result<(), FlashError> {
        self.require_channel(flash_info)?;
        let config = self.config(flash_info);
        with_transport!(self, config, |t| ecu_reset(t, sub_function).await)
    }

    /// Send the OBD-II mode `0x04` emission DTC clear over this session.
    ///
    /// Raw CAN only. A hardware ISO 15765 channel's IDs are fixed and the
    /// device will not open twice, so this returns
    /// [`DtcClearOutcome::Failed`] there; use the free [`clear_obd_dtcs`]
    /// before opening.
    pub async fn clear_obd_dtcs(&self) -> DtcClearOutcome {
        match self.inner.as_ref().expect("session is open") {
            Inner::Can(adapter) => send_obd_dtc_clear_via_adapter(adapter).await,
            #[cfg(feature = "j2534")]
            Inner::Native(_) => DtcClearOutcome::Failed(
                "a hardware ISO 15765 session cannot also hold the OBD-II channel; \
                 clear before opening it"
                    .to_owned(),
            ),
        }
    }

    /// Flash prepared blocks in the order given. Does not clear emission DTCs;
    /// the free [`crate::flash_blocks`] owns that ordering.
    pub async fn flash_blocks(
        &self,
        flash_info: &FlashInfo,
        blocks: &[PreparedBlockData],
        opts: &FlashOptions,
    ) -> Result<(), FlashError> {
        self.require_channel(flash_info)?;

        // Module STmin default: Simos 400 µs, transmission and AWD ECUs 900 µs.
        let mut config = self.config(flash_info);
        let stmin_us = opts.stmin_override.unwrap_or(flash_info.default_stmin_us);
        config.separation_time_min = Some(std::time::Duration::from_micros(stmin_us as u64));

        with_transport!(self, config, |t| {
            run_with_transport(t, flash_info, blocks, opts).await
        })
    }

    /// Close the connection, moving the teardown off the async executor.
    pub async fn close(mut self) {
        if let Some(inner) = self.inner.take() {
            let _ = tokio::task::spawn_blocking(move || drop(inner)).await;
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return; // Already closed explicitly.
        };
        // J2534 teardown joins DLL threads; never do that on the executor.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(move || drop(inner));
            }
            Err(_) => drop(inner),
        }
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("interface", &self.interface.to_string())
            .field("open", &self.inner.is_some())
            .field("raw_can", &self.raw_can().is_some())
            .finish()
    }
}

/// The diagnostic ID pair a module answers on.
fn channel_ids(flash_info: &FlashInfo) -> (u32, u32) {
    (
        flash_info.control_module_identifier.txid,
        flash_info.control_module_identifier.rxid,
    )
}

/// Whether one open session can serve every identification channel: true
/// exactly when the interface carries raw CAN (same split as
/// [`Session::can_serve`]).
///
/// Decided from the interface before opening anything. Opening a session to
/// ask would cost a J2534 open/close and race its teardown against the next
/// open: [`Session`]'s `Drop` cannot await the blocking teardown, and a
/// `PassThruOpen` landing mid-close gives `ERR_DEVICE_IN_USE`.
fn shares_one_session(interface: &Interface) -> bool {
    mqb_transport::supports_raw_can(interface)
}

/// Bus scan progress. A scan spends [`IDENT_TIMEOUT`] per silent channel, so
/// a sweep takes seconds.
#[derive(Debug, Clone)]
pub enum ScanProgress {
    /// About to probe `channel`, the `index`-th of `total`.
    ChannelStarted {
        channel: &'static crate::identify::IdentChannel,
        index: usize,
        total: usize,
    },
    /// `channel` answered and was identified.
    ChannelAnswered {
        channel: &'static crate::identify::IdentChannel,
    },
    /// Nothing usable on `channel`: silent, refused, or the open failed.
    /// Expected where the module is not fitted.
    ChannelSilent {
        channel: &'static crate::identify::IdentChannel,
    },
}

/// Identify every ECU channel on the bus.
///
/// See [`identify_all_channels_with_progress`]; this reports no progress.
pub async fn identify_all_channels(interface: &Interface) -> Vec<ChannelIdentification> {
    identify_all_channels_with_progress(interface, |_| {}).await
}

/// Identify every ECU channel on the bus, reporting progress per channel.
///
/// Raw CAN opens the device once and walks all channels over it. Hardware
/// ISO 15765 opens one device per channel, so a scan is slower through
/// `j2534-isotp`.
///
/// Silent channels are absent from the result; a probe that errors is logged
/// and skipped. `on_progress` runs on the scan's own task; keep it cheap.
pub async fn identify_all_channels_with_progress(
    interface: &Interface,
    on_progress: impl Fn(ScanProgress),
) -> Vec<ChannelIdentification> {
    let mut found = Vec::new();
    let total = IDENT_CHANNELS.len();
    let shared = if shares_one_session(interface) {
        IDENT_CHANNELS
            .first()
            .and_then(|c| Session::open_for_identify(interface, c.probe_flash_info()).ok())
    } else {
        None
    };

    for (index, channel) in IDENT_CHANNELS.iter().enumerate() {
        on_progress(ScanProgress::ChannelStarted {
            channel,
            index,
            total,
        });
        let flash_info = channel.probe_flash_info();
        let outcome = match &shared {
            Some(session) => session.probe(flash_info, ProbeKind::Identify).await,
            None => match Session::open_for_identify(interface, flash_info) {
                Ok(session) => {
                    let outcome = session.probe(flash_info, ProbeKind::Identify).await;
                    session.close().await;
                    outcome
                }
                Err(e) => Err(e),
            },
        };
        match outcome {
            Ok(ProbeOutcome::Identify(Some(ident))) => {
                found.push(ident);
                on_progress(ScanProgress::ChannelAnswered { channel });
            }
            Ok(_) => on_progress(ScanProgress::ChannelSilent { channel }),
            Err(e) => {
                tracing::debug!(channel = channel.label, "probe failed: {e}");
                on_progress(ScanProgress::ChannelSilent { channel });
            }
        }
    }

    if let Some(session) = shared {
        session.close().await;
    }
    found
}

/// Whether the OBD-II clear needs the device to itself. Raw CAN does not; a
/// hardware ISO 15765 channel does (fixed ID pair, device will not open twice).
pub fn obd_clear_needs_own_device(interface: &Interface) -> bool {
    !mqb_transport::supports_raw_can(interface)
}

/// Send the OBD-II mode `0x04` emission DTC clear on its own connection.
///
/// Opens, clears, closes: no [`Session`] may be open on the same device.
/// Prefer [`Session::clear_obd_dtcs`] when a raw-CAN session exists. Best
/// effort: failures are a [`DtcClearOutcome`], never an error.
pub async fn clear_obd_dtcs(interface: &Interface) -> DtcClearOutcome {
    #[cfg(feature = "j2534")]
    if let Interface::J2534 {
        dll,
        bitrate,
        native_isotp: true,
    } = interface
    {
        let config = IsoTPConfig::new_from_tx_rx(
            0,
            Identifier::Standard(OBD_TESTER_ID),
            Identifier::Standard(OBD_ECU_ID),
        );
        return match open_native_isotp(dll.as_deref(), *bitrate, config) {
            Ok(obd) => {
                let outcome = send_obd_dtc_clear(&obd).await;
                // The next open needs the device free; J2534 teardown joins
                // DLL threads, so keep it off the executor.
                let _ = tokio::task::spawn_blocking(move || drop(obd)).await;
                outcome
            }
            Err(e) => DtcClearOutcome::Failed(e.to_string()),
        };
    }

    match open_can_adapter(interface, "the OBD-II DTC clear") {
        Ok(adapter) => {
            let outcome = send_obd_dtc_clear_via_adapter(&adapter).await;
            let _ = tokio::task::spawn_blocking(move || drop(adapter)).await;
            outcome
        }
        Err(e) => DtcClearOutcome::Failed(e.to_string()),
    }
}

#[cfg(feature = "j2534")]
fn open_native_isotp(
    dll: Option<&str>,
    bitrate: u32,
    config: IsoTPConfig,
) -> Result<automotive::j2534::J2534NativeIsoTpTransport, FlashError> {
    let bitrate_cfg =
        automotive::can::bitrate::BitrateBuilder::new::<automotive::j2534::J2534CanAdapter>()
            .bitrate(bitrate)
            .build()
            .map_err(|e| FlashError::Interface(format!("J2534 bitrate config error: {e}")))?;
    automotive::j2534::J2534NativeIsoTpTransport::new(dll, bitrate_cfg, config)
        .map_err(|e| FlashError::Interface(format!("J2534 ISO15765 open error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mqb_modules::modules::simos18::S18_FLASH_INFO;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    /// One session, several operations.
    #[tokio::test]
    async fn a_fake_session_answers_more_than_one_operation() {
        let path = fixture("read_ecu_simos18.can");
        if !path.exists() {
            eprintln!("skipping: {} is not present", path.display());
            return;
        }
        let session = Session::open(&Interface::Fake(path), &S18_FLASH_INFO, None).unwrap();
        assert!(
            session.raw_can().is_some(),
            "a fixture connection must expose raw CAN"
        );
        assert!(session.read_ecu_data(&S18_FLASH_INFO).await.is_ok());
        session.close().await;
    }

    /// A scan must not inherit the flash sequence's 30 s response timeout.
    #[tokio::test]
    async fn identifying_waits_far_less_than_flashing() {
        let path = fixture("read_ecu_simos18.can");
        if !path.exists() {
            eprintln!("skipping: {} is not present", path.display());
            return;
        }
        let iface = Interface::Fake(path);

        let flashing = Session::open(&iface, &S18_FLASH_INFO, None).unwrap();
        assert_eq!(flashing.config(&S18_FLASH_INFO).timeout, FLASH_TIMEOUT);
        flashing.close().await;

        let identifying = Session::open_for_identify(&iface, &S18_FLASH_INFO).unwrap();
        assert_eq!(identifying.config(&S18_FLASH_INFO).timeout, IDENT_TIMEOUT);
        identifying.close().await;

        assert!(
            IDENT_TIMEOUT < FLASH_TIMEOUT,
            "a probe of a possibly-empty address must give up sooner than a flash"
        );
    }

    /// `shares_one_session` must agree with `can_serve` on an opened session.
    #[tokio::test]
    async fn sharing_one_session_predicts_what_can_serve_would_answer() {
        let path = fixture("read_ecu_simos18.can");
        if !path.exists() {
            eprintln!("skipping: {} is not present", path.display());
            return;
        }
        let iface = Interface::Fake(path);
        assert!(shares_one_session(&iface), "a fixture carries raw CAN");

        let session = Session::open_for_identify(&iface, &S18_FLASH_INFO).unwrap();
        assert!(
            IDENT_CHANNELS
                .iter()
                .all(|c| session.can_serve(c.probe_flash_info())),
            "the predicate promised one session reaches every channel"
        );
        session.close().await;
    }

    /// Only a hardware ISO 15765 channel needs the device to itself to clear.
    #[test]
    fn only_the_hardware_isotp_path_needs_its_own_device_to_clear() {
        assert!(obd_clear_needs_own_device(&Interface::J2534 {
            dll: None,
            bitrate: 500_000,
            native_isotp: true,
        }));
        assert!(!obd_clear_needs_own_device(&Interface::J2534 {
            dll: None,
            bitrate: 500_000,
            native_isotp: false,
        }));
        assert!(!obd_clear_needs_own_device(&Interface::Panda));
    }

    /// A refusal must be reported: NRC 0x22 here shows up as
    /// conditionsNotCorrect at `0x0203` a few requests later.
    #[tokio::test]
    async fn a_refused_dtc_clear_is_reported_as_a_refusal() {
        let iface = Interface::Fake(fixture("obd_dtc_clear_refused.can"));
        let outcome = clear_obd_dtcs(&iface).await;
        assert_eq!(outcome, DtcClearOutcome::Refused { nrc: 0x22 });
        assert!(!outcome.is_cleared());
    }

    /// `0x78` is consumed and the `0x44` behind it is the answer.
    #[tokio::test]
    async fn a_pending_response_does_not_end_the_dtc_clear() {
        let iface = Interface::Fake(fixture("obd_dtc_clear_pending.can"));
        assert_eq!(clear_obd_dtcs(&iface).await, DtcClearOutcome::Cleared);
    }

    /// The native ISO 15765 path must never open a speculative session: the
    /// channel is bound to one ID pair and `Drop` cannot await teardown.
    #[test]
    fn a_hardware_isotp_interface_never_opens_a_shared_session() {
        assert!(!shares_one_session(&Interface::J2534 {
            dll: None,
            bitrate: 500_000,
            native_isotp: true,
        }));
        // The raw-CAN J2534 channel still shares.
        assert!(shares_one_session(&Interface::J2534 {
            dll: None,
            bitrate: 500_000,
            native_isotp: false,
        }));
    }

    /// A hardware ISO 15765 connection has no raw CAN.
    #[test]
    fn raw_can_is_absent_on_a_hardware_isotp_interface() {
        let iface = Interface::J2534 {
            dll: None,
            bitrate: 500_000,
            native_isotp: true,
        };
        assert!(!mqb_transport::supports_raw_can(&iface));
    }
}
