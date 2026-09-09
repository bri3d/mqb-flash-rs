//! UDS session management and ECU flashing.

pub mod fixup;
pub mod flash;
pub mod identify;
pub mod immo;
pub mod preconditions;
pub mod prepare;
pub mod session;
pub mod unlock;
pub mod workshop;

#[cfg(feature = "j2534")]
pub use automotive::j2534::{J2534CanAdapter, J2534NativeIsoTpTransport};
pub use automotive::TransportLayer;
pub use fixup::{checksum_and_patch_blocks, FixupError, FixupReport};
pub use flash::{
    ecu_reset, flash_blocks, make_isotp_config, make_isotp_config_with_timeout,
    open_extended_session, probe, read_dids, read_ecu_data, read_ecu_with_transport, write_did,
    DtcClearOutcome, FlashError, FlashOptions, ProbeKind, ProbeOutcome, ProgressUpdate,
    FLASH_TIMEOUT, IDENT_TIMEOUT,
};
pub use identify::{
    candidates_from_dids, identify_on_channel, Candidate, ChannelIdentification, ChannelKind,
    Confidence, IdentChannel, InfoField, IDENT_CHANNELS, IDENT_DIDS, INFO_FIELDS,
};
pub use immo::{
    assess as assess_immo, diff_after_flash, read_immo_snapshot, ImmoFinding, ImmoReport,
    ImmoSnapshot, ImmoSupport, Severity,
};
pub use mqb_sa2::Sa2Vm;
pub use preconditions::{
    decode_precondition_list, describe_nrc, describe_preconditions, nrc_name,
    ProgrammingSessionRefused, UnmetPrecondition,
};
pub use prepare::{
    compress_and_encrypt, prepare_block, prepare_block_for_flash, prepare_patch_block,
    prepare_patch_for_flash,
};
pub use session::{
    clear_obd_dtcs, identify_all_channels, identify_all_channels_with_progress,
    obd_clear_needs_own_device, ScanProgress, Session,
};
pub use unlock::{leave_bootloader, probe_unlock_state, UnlockProbe, UnlockState};
pub use workshop::WorkshopCode;

// Transport lives in `mqb-transport`; re-exported so the CLI, GUI and tests
// keep importing from here.
pub use mqb_transport::{FakeCanAdapter, Interface};
