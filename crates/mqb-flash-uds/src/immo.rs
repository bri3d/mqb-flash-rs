//! Simos18 immobilizer pre-flight check, UDS side.
//!
//! Decoding and rules live in [`mqb_immo::state`] (re-exported here) so the
//! flash wizard and the immobilizer tool share them. This module only reads
//! the status DIDs: `ReadDataByIdentifier` on `0x7E0`/`0x7E8` in the default
//! session, no SecurityAccess, no immobilizer login.

use automotive::TransportLayer;

pub use mqb_immo::state::*;

use crate::flash::read_dids;

/// Read every immobilizer DID in the required order.
///
/// Never fails: refused DIDs are absent from the snapshot and the rules treat
/// them as [`Severity::Unknown`] (fail-open). NRC `0x78` is handled by
/// `UDSClient`. The [`ImmoSupport`] token keeps the module gate in front of
/// the read.
pub async fn read_immo_snapshot<T: TransportLayer>(
    transport: &T,
    support: ImmoSupport,
) -> ImmoSnapshot {
    let dids = read_dids(transport, &IMMO_DIDS).await;
    ImmoSnapshot::from_dids(support, dids)
}
