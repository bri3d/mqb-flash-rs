//! Simos18 immobilizer: status decoding, authentication protocol, diagnostic path.
//!
//! * [`auth`]: ECU (slave) / cluster (master) challenge-response over 8-byte CAN
//!   frames on `0x010` / `0x011`. [`auth::ImmoMaster`] emulates the cluster.
//! * [`diag`]: `ImoComDiag`, plain UDS DIDs, no SecurityAccess, no extended
//!   session. Reads and writes the identity.
//! * [`state`]: decodes the unauthenticated status DIDs and applies the
//!   pre-flight rules. Shared by the flash wizard and the immobilizer tool.
//! * [`adapt`]: builds a download plan that moves an identity onto an ECU.
//!
//! All keys come from the ECU's encrypted NVRAM ([`mqb_nvcrypt`]), which needs
//! the Hitag2 Device-ID keys to read.
//!
//! No bus I/O here. UDS DID reads are in `mqb_flash_uds::immo`; authentication
//! frames are carried by the caller.
//!
//! # Scope
//!
//! Simos18 only. [`state::ImmoSupport`] is required to build a
//! [`state::ImmoSnapshot`] and is only issued for that module.

pub mod adapt;
pub mod auth;
pub mod diag;
pub mod state;

pub use adapt::{
    adapt_plan, adapt_preflight, download_flags, pclass_plan, snapshot_key_proof, vin_plan,
    DownloadPlan, PreflightExt, PreflightItem, PreflightLevel,
};
pub use auth::{
    aes128_encrypt_block, classify, crc_master, crc_slave, describe_ecu_status, ecu_status_hint,
    master_key_for_idx_lab, FixedRng, ImmoMaster, MasterEvent, MasterRng, OsRandom, Variant,
    CAN_ID_REQUEST, CAN_ID_RESPONSE, MASTER_KEY_CANDIDATES,
};
pub use diag::{
    download_plaintext, download_value, identity_checksum, imo_error_name, key_proof, wdbi_frame,
    DiagError, DownloadCommand, DID_DOWNLOAD,
};
pub use state::{
    assess, decode_2ed, decode_2ee, decode_2ef, decode_2ff, diff_after_flash, lock_status,
    resolve_state, tuning_status, ExtendedDid, ImmoFinding, ImmoReport, ImmoRule, ImmoSnapshot,
    ImmoState, ImmoSupport, LockStatus, LockoutDid, Severity, StateDid, StatusBitsDid,
    TuningStatus, IMMO_DIDS, IMMO_DIDS_FULL,
};

// Re-exported so callers can go from a DFlash image to a live exchange without
// depending on mqb_nvcrypt directly.
pub use mqb_nvcrypt::{Dump, Hitag2Keys, ImmoRecord, ImmoSecrets, StStatFct, IMMO_CHANNELS};
