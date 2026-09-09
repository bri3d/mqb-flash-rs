//! CAN/ISO-TP transport selection.
//!
//! Transport-layer pieces shared by the flashing and diagnostics tools, with no
//! dependency on flashing logic (LZSS, SA2, ECU configs):
//!
//! * [`Interface`]: physical interface selection (SocketCAN, Panda, J2534,
//!   DoIP, fixture fake) and its CLI string form.
//! * [`FakeCanAdapter`]: fixture-driven `CanAdapter` for tests.
//! * [`open_can_adapter`]: opens an interface as a long-lived raw CAN adapter
//!   shared between several users.

pub mod fake_adapter;
pub mod interface;
pub mod open;

pub use fake_adapter::FakeCanAdapter;
pub use interface::{Interface, DOIP_PORT};
pub use open::{open_can_adapter, supports_raw_can, OpenError};
