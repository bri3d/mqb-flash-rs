//! Why an ECU will not enter the programming session. Both tables are
//! hardcoded here; this crate carries no diagnostic data.
//!
//! 1. Programming-precondition list: `RoutineControl` start `0x0203` answers
//!    positively (`71 01 02 03`) followed by one byte per unmet precondition;
//!    no trailing bytes means all clear. Codes are VW `Param_ProgrPreco`,
//!    shared by every MQB UDS module.
//! 2. ISO 14229 NRC names, for the refusal itself.
//!
//! An NRC at `0x0203` is not fatal: ECUs answer conditionsNotCorrect and still
//! accept the programming session. The list is recorded and only becomes the
//! headline once `10 02` and the SwitchPatch fallback are both refused.

use std::fmt;

use crate::flash::FlashError;

// ── Precondition codes ────────────────────────────────────────────────────────

/// One entry of the `0x0203` precondition list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnmetPrecondition {
    /// The raw one-byte code from the response.
    pub code: u8,
}

impl UnmetPrecondition {
    /// Immobilizer not released: the ECU has not authenticated the key.
    pub const IMMOBILIZER_NOT_RELEASED: u8 = 0x02;
    /// Readiness code not reset: emission DTCs stored; OBD mode `$04` clears
    /// them.
    pub const READINESS_CODE_NOT_RESET: u8 = 0x8D;

    pub const fn new(code: u8) -> Self {
        Self { code }
    }

    /// Human-readable name of the code.
    pub fn name(&self) -> &'static str {
        match self.code {
            0x01 => "Engine is running (engine speed is not zero)",
            0x02 => "Immobilizer is not released",
            0x03 => "Transmission input speed is not zero",
            0x04 => "Transmission output speed is not zero",
            0x05 => "Vehicle speed is not zero",
            0x06 => "A control function is active",
            0x07 => "Ignition off/on cycle required",
            0x08 => "No programming voltage",
            0x09 => "Ignition (terminal 15) is not switched on",
            0x0A => "Supply voltage too low",
            0x0B => "Temperature too high",
            0x0C => "Temperature too low",
            0x80 => "Selector lever is not in P or N",
            0x81 => "Programming lockout is active (failed security access)",
            0x82 => "Control module is in after-run",
            0x83 => "Maximum number of programming attempts reached",
            0x84 => "Slave control module is not available",
            0x85 => "Crash counter is not zero",
            0x86 => "Sub-bus system is in diagnosis",
            0x87 => "Selector lever must be in P",
            0x88 => "An invalid message was received",
            0x89 => "Engine stop active (start/stop mode)",
            0x8A => "Lights are not switched off",
            0x8B => "Faulty control module entered in the fault memory",
            0x8C => "Electric drive motor is not de-energized",
            0x8D => "Readiness code not reset (emission DTCs are stored)",
            0x8E => "Critical DTC memory entry",
            0x8F => "High-voltage battery current too high",
            0x98 => "Rotational speed is not zero",
            _ => "Unknown programming precondition",
        }
    }

    /// Remedy for the user, where one exists.
    pub fn hint(&self) -> Option<&'static str> {
        Some(match self.code {
            0x01 | 0x98 => "Switch the engine off and leave the ignition on.",
            0x02 => {
                "The ECU has not authenticated against the cluster/key and will not \
                 accept programming. The engine must be startable with the key in the \
                 car; check the immobilizer status before retrying."
            }
            0x03..=0x05 => "The vehicle must be stationary with the engine off.",
            0x07 => "Switch the ignition off, wait a few seconds, switch it on and retry.",
            0x08 | 0x0A => "Connect a battery charger or power supply and retry.",
            0x09 => "Switch the ignition on (engine off) and retry.",
            0x80 | 0x87 => "Put the selector lever in P and retry.",
            0x81 => {
                "A previous seed/key attempt failed. Wait for the lockout to expire \
                 (typically 10 minutes with the ignition on) and retry."
            }
            0x82 => {
                "The ignition was switched off recently and the module is still \
                 shutting down. Switch the ignition on, wait, and retry."
            }
            0x89 => "Disable start/stop or keep the engine off with the ignition on.",
            0x8A => "Switch the lights off and retry.",
            0x8D | 0x8E => {
                "Emission-related DTCs must be cleared with OBD-II mode 04 before the ECU \
                 will program. This tool sends that clear at the start of every flash; \
                 check the DTC-clear warning above to see whether it was accepted."
            }
            _ => return None,
        })
    }
}

impl fmt::Display for UnmetPrecondition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (0x{:02X})", self.name(), self.code)
    }
}

/// Decode the tail of a positive `0x0203` response (after the routine-identifier
/// echo). An empty tail means every precondition is met.
pub fn decode_precondition_list(tail: &[u8]) -> Vec<UnmetPrecondition> {
    tail.iter()
        .map(|&code| UnmetPrecondition::new(code))
        .collect()
}

/// One line per precondition, with its hint where there is one.
pub fn describe_preconditions(unmet: &[UnmetPrecondition]) -> String {
    unmet
        .iter()
        .map(|p| match p.hint() {
            Some(hint) => format!("{p}: {hint}"),
            None => p.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ── Negative response codes ───────────────────────────────────────────────────

/// The ISO 14229 name of a negative response code.
pub fn nrc_name(code: u8) -> &'static str {
    match code {
        0x10 => "generalReject",
        0x11 => "serviceNotSupported",
        0x12 => "subFunctionNotSupported",
        0x13 => "incorrectMessageLengthOrInvalidFormat",
        0x14 => "responseTooLong",
        0x21 => "busyRepeatRequest",
        0x22 => "conditionsNotCorrect",
        0x24 => "requestSequenceError",
        0x25 => "noResponseFromSubnetComponent",
        0x26 => "failurePreventsExecutionOfRequestedAction",
        0x31 => "requestOutOfRange",
        0x33 => "securityAccessDenied",
        0x35 => "invalidKey",
        0x36 => "exceededNumberOfAttempts",
        0x37 => "requiredTimeDelayNotExpired",
        0x70 => "uploadDownloadNotAccepted",
        0x71 => "transferDataSuspended",
        0x72 => "generalProgrammingFailure",
        0x73 => "wrongBlockSequenceCounter",
        0x78 => "requestCorrectlyReceivedResponsePending",
        0x7E => "subFunctionNotSupportedInActiveSession",
        0x7F => "serviceNotSupportedInActiveSession",
        0x81 => "rpmTooHigh",
        0x82 => "rpmTooLow",
        0x83 => "engineIsRunning",
        0x84 => "engineIsNotRunning",
        0x85 => "engineRunTimeTooLow",
        0x86 => "temperatureTooHigh",
        0x87 => "temperatureTooLow",
        0x88 => "vehicleSpeedTooHigh",
        0x89 => "vehicleSpeedTooLow",
        0x8A => "throttlePedalTooHigh",
        0x8B => "throttlePedalTooLow",
        0x8C => "transmissionRangeNotInNeutral",
        0x8D => "transmissionRangeNotInGear",
        0x8F => "brakeSwitchesNotClosed",
        0x90 => "shifterLeverNotInPark",
        0x91 => "torqueConverterClutchLocked",
        0x92 => "voltageTooHigh",
        0x93 => "voltageTooLow",
        _ => "unknown",
    }
}

/// `conditionsNotCorrect (0x22)`.
pub fn describe_nrc(code: u8) -> String {
    format!("{} (0x{code:02X})", nrc_name(code))
}

/// Likely meaning of a refused programming-session request, keyed on the NRC,
/// for when the ECU named no precondition.
fn session_refusal_hint(code: u8) -> &'static str {
    match code {
        0x22 => {
            "conditionsNotCorrect on the programming session usually means emission DTCs \
             are stored and were not cleared, the engine is running, the ignition is off, \
             or the immobilizer is not released; the ECU did not say which."
        }
        0x12 | 0x7E => {
            "The ECU does not offer the programming session in its current session; \
             the extended session may have timed out. Retry from the start."
        }
        0x7F | 0x11 => "The ECU does not offer DiagnosticSessionControl here at all.",
        0x33 | 0x37 => {
            "The ECU is holding a security lockout from an earlier failed seed/key \
             exchange. Wait for it to expire (typically 10 minutes with the ignition on)."
        }
        0x21 => "The ECU is busy. Wait a moment and retry.",
        0x83 => "Switch the engine off and leave the ignition on.",
        0x92 | 0x93 => "Connect a battery charger or power supply and retry.",
        _ => "",
    }
}

// ── Session refusal ───────────────────────────────────────────────────────────

/// The ECU refused the programming session by both routes, plus what the
/// precondition check said beforehand.
#[derive(Debug)]
pub struct ProgrammingSessionRefused {
    /// Why the normal `10 02` request failed.
    pub normal: FlashError,
    /// Why the SwitchPatch fallback (`3E 10 02`) failed.
    pub switchpatch: FlashError,
    /// What the `0x0203` precondition check listed, if it answered positively.
    pub unmet: Vec<UnmetPrecondition>,
    /// The NRC the `0x0203` precondition check answered with, if it refused.
    pub precondition_nrc: Option<u8>,
}

impl fmt::Display for ProgrammingSessionRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Could not enter the programming session.")?;
        if !self.unmet.is_empty() {
            writeln!(
                f,
                "The ECU reported {} unmet programming precondition(s):",
                self.unmet.len()
            )?;
            writeln!(f, "{}", describe_preconditions(&self.unmet))?;
        } else if let Some(nrc) = self.precondition_nrc {
            writeln!(
                f,
                "The precondition check (routine 0x0203) was refused with {} and named no \
                 reason.",
                describe_nrc(nrc)
            )?;
        } else {
            writeln!(
                f,
                "The precondition check (routine 0x0203) reported no unmet preconditions."
            )?;
        }
        if self.unmet.is_empty() {
            if let FlashError::NegativeResponse { code, .. } = self.normal {
                let hint = session_refusal_hint(code);
                if !hint.is_empty() {
                    writeln!(f, "{hint}")?;
                }
            }
        }
        write!(
            f,
            "Normal request (10 02): {}. SwitchPatch fallback (3E 10 02): {}.",
            self.normal, self.switchpatch
        )
    }
}

impl std::error::Error for ProgrammingSessionRefused {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_tail_is_all_clear() {
        assert!(decode_precondition_list(&[]).is_empty());
    }

    #[test]
    fn each_byte_is_one_precondition() {
        let unmet = decode_precondition_list(&[0x02, 0x8D]);
        assert_eq!(unmet.len(), 2);
        assert_eq!(unmet[0].code, UnmetPrecondition::IMMOBILIZER_NOT_RELEASED);
        assert_eq!(unmet[1].code, UnmetPrecondition::READINESS_CODE_NOT_RESET);
        assert!(unmet[0].name().contains("Immobilizer"));
        assert!(unmet[1].name().contains("Readiness code"));
    }

    #[test]
    fn unknown_codes_still_display_their_value() {
        let p = UnmetPrecondition::new(0x42);
        assert_eq!(p.name(), "Unknown programming precondition");
        assert!(p.hint().is_none());
        assert!(p.to_string().contains("0x42"));
    }

    #[test]
    fn nrc_names_follow_iso_14229() {
        assert_eq!(nrc_name(0x22), "conditionsNotCorrect");
        assert_eq!(nrc_name(0x7E), "subFunctionNotSupportedInActiveSession");
        assert_eq!(nrc_name(0x00), "unknown");
        assert_eq!(describe_nrc(0x37), "requiredTimeDelayNotExpired (0x37)");
    }

    #[test]
    fn a_refusal_names_the_preconditions_first() {
        let refused = ProgrammingSessionRefused {
            normal: FlashError::NegativeResponse {
                service: "DiagnosticSessionControl".into(),
                code: 0x22,
            },
            switchpatch: FlashError::NegativeResponse {
                service: "SwitchPatch (3E 10 02)".into(),
                code: 0x22,
            },
            unmet: decode_precondition_list(&[0x02, 0x8D]),
            precondition_nrc: None,
        };
        let text = refused.to_string();
        assert!(text.starts_with("Could not enter the programming session."));
        assert!(text.contains("2 unmet programming precondition(s)"));
        assert!(text.contains("Immobilizer is not released (0x02)"));
        assert!(text.contains("Readiness code not reset"));
        assert!(text.contains("OBD-II mode 04"));
        assert!(text.contains("SwitchPatch fallback (3E 10 02)"));
        // The generic conditionsNotCorrect hint only appears when nothing
        // better is known.
        assert!(!text.contains("did not say which"));
    }

    #[test]
    fn a_refusal_with_no_preconditions_explains_the_nrc() {
        let refused = ProgrammingSessionRefused {
            normal: FlashError::NegativeResponse {
                service: "DiagnosticSessionControl".into(),
                code: 0x22,
            },
            switchpatch: FlashError::Timeout,
            unmet: Vec::new(),
            precondition_nrc: Some(0x22),
        };
        let text = refused.to_string();
        assert!(text.contains("refused with conditionsNotCorrect (0x22)"));
        assert!(text.contains("did not say which"));
    }
}
