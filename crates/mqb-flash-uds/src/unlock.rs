//! Detecting whether a Simos ECU is already unlocked.
//!
//! "Unlocked" means CBOOT has been patched into sample mode by
//! [`mqb_cboot::patch_cboot`], bypassing RSA signature validation.
//!
//! A patched CBOOT reports an `X`-prefixed hardware version on DID `0xF1A3`
//! (`H13` becomes `X13`). Only the read inside CBOOT counts: the ASW is not
//! patched and reports the stock value. Capture (`full_flash_log/filtered.txt`):
//! ASW answers `62 f1 a3 48 31 33` (`"H13"`) and serves `0xF197`/`0xF1AD`;
//! CBOOT answers `62 f1 a3 58 31 33` (`"X13"`) and rejects those two with
//! NRC `0x31`.
//!
//! SwitchPatch (`3E 10 02`) acceptance is not evidence: this tool never
//! applies SwitchPatch, and the fallback only runs after the normal session
//! request failed for any reason.
//!
//! Side effect: [`probe_unlock_state`] leaves the ECU in CBOOT. A caller not
//! going on to flash must call [`leave_bootloader`].

use automotive::uds::UDSClient;
use automotive::TransportLayer;

use mqb_modules::FlashInfo;

use crate::flash::{check_programming_preconditions, FlashError};
use crate::preconditions::{describe_preconditions, ProgrammingSessionRefused};

/// DID `0xF1A3`, VW ECU Hardware Version Number. Read inside CBOOT, this is
/// the unlock marker.
pub const DID_HARDWARE_VERSION: u16 = 0xF1A3;

/// The prefix a patched (sample-mode) CBOOT reports, e.g. `H13` -> `X13`.
const UNLOCKED_PREFIX: u8 = b'X';

/// Whether an ECU's CBOOT has been patched into sample mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockState {
    /// CBOOT reported an `X`-prefixed hardware version.
    Unlocked,
    /// CBOOT reported a stock hardware version; signatures are still checked.
    Locked,
    /// Inconclusive, with a human-readable reason. Never report a failed read
    /// as [`UnlockState::Locked`].
    Unknown(String),
}

impl UnlockState {
    /// A short phrase for the UI.
    pub fn label(&self) -> &str {
        match self {
            UnlockState::Unlocked => "Unlocked",
            UnlockState::Locked => "Locked",
            UnlockState::Unknown(_) => "Could not be determined",
        }
    }
}

/// The full result of an unlock probe, including the raw evidence.
#[derive(Debug, Clone)]
pub struct UnlockProbe {
    pub state: UnlockState,
    /// The raw `0xF1A3` payload, if it was read at all.
    pub hardware_version_raw: Option<Vec<u8>>,
    /// The `0xF1A3` payload rendered as text, if it was readable.
    pub hardware_version: Option<String>,
}

/// Classify a raw `0xF1A3` payload as read inside CBOOT. A value read outside
/// CBOOT yields a wrong `Locked`.
pub fn classify_hardware_version(raw: &[u8]) -> UnlockState {
    let text: String = String::from_utf8_lossy(raw).trim().to_owned();

    match raw.first() {
        None => UnlockState::Unknown("ECU returned an empty hardware version".into()),
        Some(&UNLOCKED_PREFIX) => UnlockState::Unlocked,
        // Revisions vary across hardware; only the X prefix is the marker.
        Some(&c) if c.is_ascii_alphanumeric() => UnlockState::Locked,
        Some(&c) => UnlockState::Unknown(format!(
            "hardware version starts with a non-printable byte 0x{c:02X} \
             (read: {text:?})"
        )),
    }
}

/// Whether an unlock applies to this module. Only Simos variants carry a
/// patch; transmission and AWD modules have `patch_info: None`.
pub fn supports_unlock(flash_info: &FlashInfo) -> bool {
    flash_info.patch_info.is_some()
}

/// Enter CBOOT and read the hardware version to determine the unlock state.
///
/// Leaves the ECU in CBOOT. Returns `Unknown` for anything inconclusive;
/// `Err` only for transport-level failure.
pub async fn probe_unlock_state<T: TransportLayer>(
    transport: &T,
    flash_info: &FlashInfo,
) -> Result<UnlockProbe, FlashError> {
    if !supports_unlock(flash_info) {
        return Ok(UnlockProbe {
            state: UnlockState::Unknown(
                "this control module has no unlock patch, so the concept does not apply".into(),
            ),
            hardware_version_raw: None,
            hardware_version: None,
        });
    }

    let uds = UDSClient::new(transport);

    // 1. Extended session.
    uds.diagnostic_session_control(0x03).await?;

    // 2. Programming preconditions, same order as the captured tester session.
    //    An NRC here is not fatal: ECUs answer conditionsNotCorrect and still
    //    accept the programming session. Record it as the explanation if
    //    step 3 fails.
    let (unmet, precondition_nrc) = check_programming_preconditions(&uds).await?;
    if !unmet.is_empty() {
        tracing::warn!(
            "The ECU reports unmet programming preconditions:\n{}",
            describe_preconditions(&unmet)
        );
    }

    let _ = uds.tester_present().await;

    // 3. Programming session puts the ECU into CBOOT. The SwitchPatch fallback
    //    matches `run_flash_sequence`; it is only a way in, not evidence of the
    //    unlock state.
    if let Err(e) = uds.diagnostic_session_control(0x02).await {
        let normal = FlashError::from(e).from_service("DiagnosticSessionControl (10 02)");
        tracing::warn!("Normal programming session request failed ({normal}), trying SwitchPatch");
        if let Err(switchpatch) = crate::flash::send_switchpatch(transport).await {
            let refused = ProgrammingSessionRefused {
                normal,
                switchpatch,
                unmet,
                precondition_nrc,
            };
            return Ok(unknown(format!(
                "the ECU would not enter the bootloader, so its unlock state cannot be \
                 read. {refused}"
            )));
        }
    }

    // 4. Read the marker from CBOOT.
    match uds.read_data_by_identifier(DID_HARDWARE_VERSION).await {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes).trim().to_owned();
            let state = classify_hardware_version(&bytes);
            tracing::info!(
                hardware_version = %text,
                state = state.label(),
                "Unlock probe complete"
            );
            Ok(UnlockProbe {
                state,
                hardware_version: Some(text),
                hardware_version_raw: Some(bytes),
            })
        }
        Err(e) => Ok(unknown(format!(
            "the bootloader did not answer the hardware-version request ({e})"
        ))),
    }
}

fn unknown(reason: String) -> UnlockProbe {
    tracing::warn!("Unlock probe inconclusive: {reason}");
    UnlockProbe {
        state: UnlockState::Unknown(reason),
        hardware_version_raw: None,
        hardware_version: None,
    }
}

/// Reset the ECU so it leaves CBOOT and boots the application.
///
/// Call after [`probe_unlock_state`] when not going on to flash. The ECU
/// hard-resets without answering, so a timeout is expected.
pub async fn leave_bootloader<T: TransportLayer>(transport: &T) -> Result<(), FlashError> {
    let uds = UDSClient::new(transport);
    match uds.ecu_reset(0x01).await {
        Ok(_) => Ok(()),
        Err(automotive::Error::Timeout) => {
            tracing::debug!("ECUReset: no response (expected, ECU rebooting)");
            Ok(())
        }
        Err(e) => Err(FlashError::from(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mqb_modules::modules::{
        dq250mqb::DQ250_FLASH_INFO, haldex4motion::HALDEX_FLASH_INFO, simos18::S18_FLASH_INFO,
    };

    /// Bytes captured from hardware in both states (`full_flash_log/filtered.txt`).
    #[test]
    fn classifies_the_real_captured_values() {
        assert_eq!(classify_hardware_version(b"H13"), UnlockState::Locked);
        assert_eq!(classify_hardware_version(b"X13"), UnlockState::Unlocked);
        // As they arrive on the wire, from the capture.
        assert_eq!(
            classify_hardware_version(&[0x48, 0x31, 0x33]),
            UnlockState::Locked
        );
        assert_eq!(
            classify_hardware_version(&[0x58, 0x31, 0x33]),
            UnlockState::Unlocked
        );
    }

    /// Only the X prefix is the marker; other revisions are stock, not unknown.
    #[test]
    fn other_revisions_read_as_locked() {
        for v in [&b"H13"[..], b"J13", b"H01", b"K22"] {
            assert_eq!(classify_hardware_version(v), UnlockState::Locked, "{v:?}");
        }
    }

    /// An unreadable answer must never be reported as Locked.
    #[test]
    fn unreadable_answers_are_unknown_not_locked() {
        assert!(matches!(
            classify_hardware_version(b""),
            UnlockState::Unknown(_)
        ));
        assert!(matches!(
            classify_hardware_version(&[0x00]),
            UnlockState::Unknown(_)
        ));
    }

    /// The prefix check must be anchored at the start, not a substring search.
    #[test]
    fn x_elsewhere_in_the_string_is_not_an_unlock() {
        assert_eq!(classify_hardware_version(b"H1X"), UnlockState::Locked);
        assert_eq!(classify_hardware_version(b"HX3"), UnlockState::Locked);
    }

    #[test]
    fn unlock_only_applies_to_modules_with_a_patch() {
        assert!(supports_unlock(&S18_FLASH_INFO));
        assert!(!supports_unlock(&DQ250_FLASH_INFO));
        assert!(!supports_unlock(&HALDEX_FLASH_INFO));
    }
}
