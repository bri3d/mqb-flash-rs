//! mqb-immo: Simos18 immobilizer bench tool.
//!
//! Tabs:
//!
//! * Live state: read the immobilizer status DIDs (unauthenticated; no keys or dump needed).
//! * Master emulator: answer the ECU on CAN `0x010`/`0x011` as the cluster would.
//! * Identity: write a record over UDS (transplant, power class, or VIN).
//! * DFlash: decrypt an NVRAM image, inspect channels, write an edited record back.
//!
//! Rules:
//!
//! * Every write shows plaintext, ciphertext, request bytes and check results,
//!   and needs an explicit confirmation.
//! * A check that could not run is reported as unverified, never as a pass.
//! * Consequences (adaptation mode after a download, gateway interfaces cannot
//!   finish the PIN step) are shown before the button is enabled.
//! * Keys come from the ECU's own NVRAM, which already needs the Hitag2
//!   Device-ID keys to read.
//!
//! Simos18 only; [`mqb_immo::state::ImmoSupport`] enforces that.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod connection;
mod secrets;
mod state;
mod theme;
mod view;
mod view_dflash;
mod view_identity;
mod view_live;
mod view_master;
mod view_secrets;
mod widgets;

use iced::Subscription;

fn main() -> iced::Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive("mqb_immo_gui=info".parse().unwrap())
                .from_env_lossy()
                .add_directive("wgpu_core=warn".parse().unwrap())
                .add_directive("wgpu_hal=warn".parse().unwrap())
                .add_directive("naga=warn".parse().unwrap()),
        )
        .init();

    iced::application(state::State::default, state::update, view::view)
        .title("MQB Immobilizer")
        .subscription(subscription)
        .window_size((1120.0_f32, 900.0_f32))
        .run()
}

fn subscription(_state: &state::State) -> Subscription<state::Message> {
    // One connection task for the life of the app; the device is opened and
    // closed on demand, not per operation.
    connection::subscription().map(state::Message::Connection)
}
