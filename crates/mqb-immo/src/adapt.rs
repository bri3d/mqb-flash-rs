//! Moving an immobilizer identity onto an ECU.
//!
//! The download service ([`crate::diag`]) rewrites VIN, `noKeySecu`, `idxTun`,
//! flags and `ctDatBasFazit`, but has no slot for `noKeyMst`. The flags leave
//! the ECU in `stStatFct` 4, where `ImoComAuth` learns `noKeyMst` from the
//! master: the value implied by an accepted reply is latched on the first
//! exchange and committed with `stStatFct = 2` if it repeats on the second.
//!
//! Adapting ECU B into car A:
//!
//! 1. Download A's record into B, encrypted under B's current `noKeySecu`.
//! 2. Learn: a master supplies A's `noKeyMst`.
//!
//! Step 2 is separate because a tester behind the gateway cannot see CAN
//! `0x010`/`0x011`; there the car's cluster completes the learn on the next
//! ignition cycle. [`crate::auth::ImmoMaster`] is only needed directly on the
//! powertrain bus.
//!
//! Not movable by download (`node_fcn24` never writes them): `idxLab`
//! (production data, master-key selector), `noKeySlave` (platform value),
//! `bLock`, `bInhAcsMem`.

use crate::auth::master_key_for_idx_lab;
use crate::diag::{
    download_flag_names, download_plaintext, download_value, key_proof, DiagError, DownloadCommand,
    DOWNLOAD_FLAG_ADAPTATION, DOWNLOAD_FLAG_AUTH_MUTE, DOWNLOAD_FLAG_LIM_MOD_ENA,
    DOWNLOAD_FLAG_TRIG_FCT_DI, DOWNLOAD_FLAG_VLD_CHK_DI, DOWNLOAD_PLAINTEXT_LEN,
    DOWNLOAD_VALUE_LEN,
};
use crate::state::{
    decode_2ed, decode_2ee, decode_2ef, decode_2ff, ImmoSnapshot, ImmoState, DID_CHALLENGE,
    DID_EXTENDED, DID_FAZIT, DID_IDENTITY_CKS, DID_STATE, DID_STATUS_BITS, DID_VIN,
};
use mqb_nvcrypt::ImmoSecrets;

/// Download flags byte from a record, so a transplant carries the donor's
/// flags rather than a bare `0x80`.
///
/// Bit 7 is mandatory: `node_fcn24` refuses a record without it, so every
/// download leaves the ECU in adaptation mode.
pub fn download_flags(source: &ImmoSecrets) -> u8 {
    let mut flags = DOWNLOAD_FLAG_ADAPTATION;
    for (set, bit) in [
        (source.b_auth_mute, DOWNLOAD_FLAG_AUTH_MUTE),
        (source.b_vld_chk_di, DOWNLOAD_FLAG_VLD_CHK_DI),
        (source.b_trig_fct_di, DOWNLOAD_FLAG_TRIG_FCT_DI),
        (source.b_lim_mod_ena, DOWNLOAD_FLAG_LIM_MOD_ENA),
    ] {
        if set {
            flags |= bit;
        }
    }
    flags
}

/// A download, built and ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadPlan {
    /// VIN in the record.
    pub vin: String,
    /// `noKeySecu` being written (the donor's).
    pub no_key_secu: [u8; 16],
    /// Donor's `noKeyMst`. Not in the record; learned over CAN afterwards or
    /// supplied by the car's cluster.
    pub no_key_mst: u16,
    /// `idxTun` / PClass being written.
    pub idx_tun: u8,
    /// Flags byte, `plaintext[0x22]`.
    pub flags: u8,
    pub ct_dat_bas_fazit: u8,
    pub command: DownloadCommand,
    /// 48-byte record before encryption.
    pub plaintext: [u8; DOWNLOAD_PLAINTEXT_LEN],
    /// 52-byte DID `0x2E2` value.
    pub payload: [u8; DOWNLOAD_VALUE_LEN],
    /// Key the payload is encrypted under: the **target's current** key, not
    /// the one being written.
    pub encrypted_under: [u8; 16],
    /// True when the record's identity is the target's own (PClass or VIN
    /// change, not a transplant).
    pub same_ecu: bool,
}

impl DownloadPlan {
    /// Full `2E 02 E2 ...` request bytes.
    pub fn request_frame(&self) -> Vec<u8> {
        crate::diag::wdbi_frame(crate::diag::DID_DOWNLOAD, &self.payload)
    }

    /// Names of the flags set in this record.
    pub fn flag_names(&self) -> Vec<&'static str> {
        download_flag_names(self.flags)
    }
}

/// Build the download that turns `target` into `donor`.
///
/// `target` is the ECU on the bench; its current key encrypts the request.
/// `donor` is the identity to write. `idx_tun` and `vin` override the donor's
/// values when given.
pub fn adapt_plan(
    target: &ImmoSecrets,
    donor: &ImmoSecrets,
    idx_tun: Option<u8>,
    vin: Option<&str>,
) -> Result<DownloadPlan, DiagError> {
    let vin = vin.unwrap_or(&donor.vin).to_string();
    let idx_tun = idx_tun.unwrap_or(donor.idx_tun);
    let flags = download_flags(donor);
    let command = DownloadCommand::SetKeyAndAdopt;

    let plaintext = download_plaintext(
        &vin,
        &donor.no_key_secu,
        idx_tun,
        flags,
        donor.ct_dat_bas_fazit,
        command,
    )?;
    let payload = download_value(&target.no_key_secu, &plaintext);

    Ok(DownloadPlan {
        vin,
        no_key_secu: donor.no_key_secu,
        no_key_mst: donor.no_key_mst,
        idx_tun,
        flags,
        ct_dat_bas_fazit: donor.ct_dat_bas_fazit,
        command,
        plaintext,
        payload,
        encrypted_under: target.no_key_secu,
        same_ecu: target.no_key_secu == donor.no_key_secu,
    })
}

/// Download that changes only `idxTun` / PClass.
///
/// An adaptation of the ECU onto itself; every other field is written back
/// unchanged. Flags bit 7 cannot be dropped, so the ECU still lands in
/// `stStatFct` 4 and must relearn its own `noKeyMst`.
pub fn pclass_plan(ecu: &ImmoSecrets, idx_tun: u8) -> Result<DownloadPlan, DiagError> {
    adapt_plan(ecu, ecu, Some(idx_tun), None)
}

/// Download that changes only the VIN. Rewrites the immobilizer record only;
/// other NVRAM channels carrying vehicle identity are untouched.
pub fn vin_plan(ecu: &ImmoSecrets, vin: &str) -> Result<DownloadPlan, DiagError> {
    adapt_plan(ecu, ecu, None, Some(vin))
}

// ── Preflight ─────────────────────────────────────────────────────────────────

/// Preflight finding level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightLevel {
    /// The download would fail, or succeed and leave a non-starting ECU.
    Blocker,
    /// Not disqualifying.
    Warning,
}

/// One preflight finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightItem {
    pub level: PreflightLevel,
    pub message: String,
}

impl PreflightItem {
    fn blocker(message: impl Into<String>) -> Self {
        Self {
            level: PreflightLevel::Blocker,
            message: message.into(),
        }
    }

    fn warning(message: impl Into<String>) -> Self {
        Self {
            level: PreflightLevel::Warning,
            message: message.into(),
        }
    }
}

/// Helpers over a preflight result.
pub trait PreflightExt {
    /// Blocking findings.
    fn blockers(&self) -> Vec<&PreflightItem>;
    /// True if any finding is a blocker.
    fn is_blocked(&self) -> bool {
        !self.blockers().is_empty()
    }
}

impl PreflightExt for [PreflightItem] {
    fn blockers(&self) -> Vec<&PreflightItem> {
        self.iter()
            .filter(|i| i.level == PreflightLevel::Blocker)
            .collect()
    }
}

/// Prove the ECU on the bus holds `no_key_secu`, via DID `0x2F9`.
///
/// `None` when the DID or a prerequisite read is missing; distinct from a
/// wrong key and reported differently.
pub fn snapshot_key_proof(snapshot: &ImmoSnapshot, no_key_secu: &[u8; 16]) -> Option<bool> {
    let cks = snapshot.raw(DID_IDENTITY_CKS)?;
    let fazit = snapshot.raw(DID_FAZIT)?;
    let vin = snapshot.raw(DID_VIN)?;
    let adapt = snapshot.raw(DID_STATE)?;
    let live = snapshot.raw(DID_STATUS_BITS)?;
    let challenge = snapshot.raw(DID_CHALLENGE)?;
    Some(key_proof(
        cks,
        no_key_secu,
        fazit,
        vin,
        adapt,
        live,
        challenge,
    ))
}

/// Findings that would make the download fail, or succeed and leave a
/// non-starting ECU.
///
/// `target` is the dump believed to match the ECU on the bus. `same_ecu` marks
/// a PClass or VIN change; the `idxLab` comparison (about the donor car's
/// cluster) is skipped then.
pub fn adapt_preflight(
    plan: &DownloadPlan,
    snapshot: &ImmoSnapshot,
    target: &ImmoSecrets,
    donor_idx_lab: Option<u8>,
    same_ecu: bool,
) -> Vec<PreflightItem> {
    let mut out = Vec::new();

    let state = snapshot.raw(DID_STATE).and_then(decode_2ed);
    let bits = snapshot.raw(DID_STATUS_BITS).and_then(decode_2ee);
    let lockout = snapshot.raw(crate::state::DID_LOCKOUT).and_then(decode_2ef);
    let ext = snapshot.raw(DID_EXTENDED).and_then(decode_2ff);

    // ── Key proof ─────────────────────────────────────────────────────────
    //
    // A read, so it proves the key without risking the wrong-attempt lockout.
    match snapshot_key_proof(snapshot, &target.no_key_secu) {
        None => out.push(PreflightItem::blocker(
            "DID 0x2F9 did not answer, so the dump's noKeySecu could not be checked against the \
             ECU before writing. A wrong key fails the record CRC and arms the download lockout.",
        )),
        Some(true) => {}
        Some(false) => {
            if snapshot_key_proof(snapshot, &plan.no_key_secu) == Some(true) {
                out.push(PreflightItem::blocker(
                    "this ECU already holds the DONOR key; it appears adapted already. Re-run \
                     with the dumps swapped to undo it.",
                ));
            } else {
                out.push(PreflightItem::blocker(
                    "DID 0x2F9 does not match the target dump's noKeySecu: wrong dump, wrong \
                     Device ID, or this is not the ECU that dump came from.",
                ));
            }
        }
    }

    // ── Service preconditions ─────────────────────────────────────────────
    match bits {
        Some(b) if !b.ignition_on => out.push(PreflightItem::blocker(
            "ignition is off; the download service refuses with error 0x14.",
        )),
        None => out.push(PreflightItem::blocker(
            "DID 0x2EE did not answer, so the ignition state could not be checked.",
        )),
        _ => {}
    }

    if let Some(lo) = lockout {
        if lo.download_lockout_minutes != 0 {
            out.push(PreflightItem::blocker(format!(
                "a download lockout is active with {} minute(s) remaining (error 0x19).",
                lo.download_lockout_minutes
            )));
        }
    }

    if let Some(st) = state {
        let immo_state = ImmoState::from_raw(st.st_stat_fct);
        if immo_state.is_dead() {
            out.push(PreflightItem::blocker(format!(
                "the ECU is in {}; the download is refused in this state.",
                immo_state.label()
            )));
        }
    }

    // ── Tuning interlock ──────────────────────────────────────────────────
    //
    // CheckTuning runs after every adopt and forces stStatFct to 'B' when
    // idxTun is not in the variant-coded allow-list. The download is still
    // accepted, so this must be caught here.
    match ext {
        None => out.push(PreflightItem::blocker(
            "DID 0x2FF did not answer, so the power-class allow-list could not be checked. \
             Writing an idxTun the variant coding disallows would force stStatFct to 'B'.",
        )),
        Some(e) if e.str_var_tun.iter().all(|&b| b == 0) => out.push(PreflightItem::blocker(
            "this ECU's power-class allow-list (strVarTun) is all zeroes, so CheckTuning forces \
             stStatFct to 'B' whatever idxTun is written.",
        )),
        Some(e) if !e.str_var_tun.contains(&plan.idx_tun) => {
            out.push(PreflightItem::blocker(format!(
                "idxTun 0x{:02X} is not in this ECU's allow-list [{}]; CheckTuning would force \
                 stStatFct to 'B' and the engine would not start. Choose a value the variant \
                 coding allows.",
                plan.idx_tun,
                hex_list(&e.str_var_tun)
            )));
        }
        Some(_) => {}
    }

    // ── Warnings ──────────────────────────────────────────────────────────
    //
    // Flags bit 7 cannot be dropped, so every download leaves the ECU in
    // adaptation mode; it will not start until a master completes the learn.
    // A tester behind the gateway cannot be that master.
    out.push(PreflightItem::warning(format!(
        "the download leaves the ECU in adaptation mode (stStatFct 4). It will not start until a \
         master teaches it noKeyMst {:04X}: this tool on the powertrain bus, or the car's own \
         cluster on the next ignition cycle.",
        plan.no_key_mst
    )));

    if let Some(reported) = snapshot.vin() {
        let reported = reported.trim_end_matches('\0');
        if reported != target.vin {
            out.push(PreflightItem::warning(format!(
                "the ECU reports VIN {reported} but the target dump says {}; the dump is stale. \
                 The key proof above still governs.",
                target.vin
            )));
        }
    }

    if same_ecu {
        if let Some(e) = ext {
            if e.idx_tun == plan.idx_tun && plan.vin == target.vin {
                out.push(PreflightItem::warning(format!(
                    "the ECU already reports idxTun 0x{:02X} and this VIN; the download would \
                     rewrite the same values and still cost a noKeyMst relearn.",
                    e.idx_tun
                )));
            }
        }
    } else if let Some(st) = state {
        // idxLab selects the master key both sides hash; production data, not
        // changeable by download. A donor-car mismatch means that car's cluster
        // and this ECU can never agree.
        match donor_idx_lab {
            Some(donor_lab) if donor_lab != st.idx_lab => {
                out.push(PreflightItem::warning(format!(
                    "idxLab differs: this ECU is 0x{:02X} (master key {}), the donor car 0x{:02X} \
                     (master key {}). idxLab is production data outside the record, so no \
                     download can change it; the donor car's cluster will never agree on a master \
                     key with this ECU.",
                    st.idx_lab,
                    hex_bytes(&master_key_for_idx_lab(st.idx_lab)),
                    donor_lab,
                    hex_bytes(&master_key_for_idx_lab(donor_lab)),
                )));
            }
            Some(_) => {}
            None => out.push(PreflightItem::warning(format!(
                "the donor car's idxLab is unknown; this ECU uses 0x{:02X} (master key {}). Read \
                 DID 0x2ED on the donor car; if they differ, the swap cannot authenticate there.",
                st.idx_lab,
                hex_bytes(&master_key_for_idx_lab(st.idx_lab)),
            ))),
        }
    }

    if let Some(e) = ext {
        if e.last_error != 0 {
            out.push(PreflightItem::warning(format!(
                "the last immobilizer error was 0x{:02X}: {}.",
                e.last_error,
                crate::diag::imo_error_name(e.last_error)
            )));
        }
    }

    out
}

fn hex_list(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::aes128_encrypt_block;
    use crate::diag::identity_checksum;
    use crate::state::{ImmoSupport, DID_LOCKOUT, IMMO_DIDS_FULL};
    use mqb_modules::modules::simos18::S18_FLASH_INFO;
    use mqb_nvcrypt::StStatFct;
    use std::collections::HashMap;

    const TARGET_KEY: [u8; 16] = [
        0x59, 0x67, 0xF8, 0xFB, 0xF7, 0xAF, 0x63, 0x4F, 0x17, 0xCF, 0x78, 0x65, 0xF1, 0x83, 0x24,
        0xC3,
    ];
    const DONOR_KEY: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const TARGET_VIN: &str = "1VWAT7A31FC022915";
    const DONOR_VIN: &str = "WVWZZZ1KZAW000001";
    const FAZIT: [u8; 23] = [b'F'; 23];
    const CHALLENGE: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
    const IDX_LAB: u8 = 0x0D;

    fn secrets(key: [u8; 16], vin: &str, idx_tun: u8, no_key_mst: u16) -> ImmoSecrets {
        ImmoSecrets {
            no_key_secu: key,
            no_key_mst,
            idx_tun,
            vin: vin.into(),
            ct_dat_bas_fazit: 0x01,
            st_stat_fct: StStatFct::Adapted,
            b_auth_mute: false,
            b_vld_chk_di: false,
            b_trig_fct_di: false,
            b_lim_mod_ena: false,
            b_lock: false,
            b_inh_acs_mem: false,
            channel: Some(6),
        }
    }

    fn target() -> ImmoSecrets {
        secrets(TARGET_KEY, TARGET_VIN, 0x6A, 0x2735)
    }

    fn donor() -> ImmoSecrets {
        secrets(DONOR_KEY, DONOR_VIN, 0x6A, 0x9E42)
    }

    /// DID 0x2ED, ten bytes.
    fn p2ed(st_stat_fct: u8) -> Vec<u8> {
        let mut v = vec![0u8; 10];
        v[0] = st_stat_fct;
        v[1] = 0x01; // ctDatBasFazit
        v[2] = IDX_LAB;
        v
    }

    /// DID 0x2EE. 0x04 / 0xFC is the healthy released reading.
    fn p2ee(b0: u8, b1: u8) -> Vec<u8> {
        let mut v = vec![0u8; 10];
        v[0] = b0;
        v[1] = b1;
        v
    }

    /// DID 0x2FF, nineteen bytes.
    fn p2ff(idx_tun: u8, allow: [u8; 5], last_error: u8) -> Vec<u8> {
        let mut v = vec![0u8; 19];
        v[0] = 0x53; // 'S', production ECU
        v[9] = idx_tun;
        v[10..15].copy_from_slice(&allow);
        v[15..18].copy_from_slice(&[0x08, 0x02, 0x00]);
        v[18] = last_error;
        v
    }

    /// Synthetic ECU: the DIDs it answers and the key it holds.
    struct Ecu {
        key: [u8; 16],
        vin: String,
        state: Vec<u8>,
        bits: Vec<u8>,
        lockout: Vec<u8>,
        extended: Vec<u8>,
        answers_2f9: bool,
    }

    impl Default for Ecu {
        fn default() -> Self {
            Self {
                key: TARGET_KEY,
                vin: TARGET_VIN.into(),
                state: p2ed(2),
                bits: p2ee(0x04, 0xFC),
                lockout: vec![0u8; 6],
                extended: p2ff(0x6A, [0x6A, 0, 0, 0, 0], 0),
                answers_2f9: true,
            }
        }
    }

    impl Ecu {
        fn snapshot(&self) -> ImmoSnapshot {
            let support = ImmoSupport::for_module(&S18_FLASH_INFO).unwrap();
            let mut dids: HashMap<u16, Vec<u8>> = HashMap::new();
            dids.insert(DID_CHALLENGE, CHALLENGE.to_vec());
            dids.insert(DID_STATE, self.state.clone());
            dids.insert(DID_STATUS_BITS, self.bits.clone());
            dids.insert(DID_VIN, self.vin.as_bytes().to_vec());
            dids.insert(DID_FAZIT, FAZIT.to_vec());
            dids.insert(DID_LOCKOUT, self.lockout.clone());
            if !self.extended.is_empty() {
                dids.insert(DID_EXTENDED, self.extended.clone());
            }
            if self.answers_2f9 {
                // The ECU signs what it just reported under the key it holds.
                let cks = identity_checksum(
                    &self.key,
                    &FAZIT,
                    self.vin.as_bytes(),
                    &self.state,
                    &self.bits,
                    &CHALLENGE,
                )
                .unwrap();
                dids.insert(DID_IDENTITY_CKS, cks.to_vec());
            }
            ImmoSnapshot::from_dids(support, dids)
        }
    }

    fn preflight(ecu: &Ecu, plan: &DownloadPlan, donor_idx_lab: Option<u8>) -> Vec<PreflightItem> {
        adapt_preflight(
            plan,
            &ecu.snapshot(),
            &target(),
            donor_idx_lab,
            plan.same_ecu,
        )
    }

    fn blocker_texts(items: &[PreflightItem]) -> Vec<String> {
        items.blockers().iter().map(|i| i.message.clone()).collect()
    }

    /// The transplant record carries the donor's identity and is encrypted
    /// under the target's key. Reversed, the record fails its CRC and the
    /// attempt arms the lockout.
    #[test]
    fn adapt_plan_carries_the_donor_and_is_keyed_by_the_target() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();

        assert_eq!(&plan.plaintext[0x00..0x11], DONOR_VIN.as_bytes());
        assert_eq!(&plan.plaintext[0x11..0x21], &DONOR_KEY);
        assert_eq!(plan.plaintext[0x21], 0x6A);
        assert_eq!(plan.plaintext[0x22], DOWNLOAD_FLAG_ADAPTATION);
        assert_eq!(plan.plaintext[0x24], 3);
        assert_eq!(plan.no_key_mst, 0x9E42);
        assert_eq!(plan.encrypted_under, TARGET_KEY);
        assert!(!plan.same_ecu);

        let mut block = [0u8; 16];
        block.copy_from_slice(&plan.plaintext[0..16]);
        assert_eq!(
            &plan.payload[0..16],
            aes128_encrypt_block(&TARGET_KEY, &block)
        );
        assert_ne!(
            &plan.payload[0..16],
            aes128_encrypt_block(&DONOR_KEY, &block)
        );

        assert_eq!(plan.request_frame().len(), 55);
    }

    /// The donor's flags travel with the record, not a bare 0x80.
    #[test]
    fn download_flags_carry_the_donors_flags() {
        let mut d = donor();
        d.b_lim_mod_ena = true;
        d.b_auth_mute = true;
        let plan = adapt_plan(&target(), &d, None, None).unwrap();
        assert_eq!(
            plan.flags,
            DOWNLOAD_FLAG_ADAPTATION | DOWNLOAD_FLAG_LIM_MOD_ENA | DOWNLOAD_FLAG_AUTH_MUTE
        );
        assert!(plan.flag_names().contains(&"bLimModEna"));
    }

    /// A PClass change moves only idxTun but still carries the adaptation
    /// bit, so it costs a noKeyMst relearn.
    #[test]
    fn pclass_plan_changes_only_idx_tun() {
        let t = target();
        let plan = pclass_plan(&t, 0x88).unwrap();
        assert_eq!(plan.idx_tun, 0x88);
        assert_eq!(plan.vin, TARGET_VIN);
        assert_eq!(plan.no_key_secu, TARGET_KEY);
        assert_eq!(plan.encrypted_under, TARGET_KEY);
        assert_eq!(plan.no_key_mst, t.no_key_mst);
        assert!(plan.same_ecu);
        assert_ne!(plan.flags & DOWNLOAD_FLAG_ADAPTATION, 0);
    }

    /// A VIN change leaves the identity alone.
    #[test]
    fn vin_plan_changes_only_the_vin() {
        let plan = vin_plan(&target(), DONOR_VIN).unwrap();
        assert_eq!(plan.vin, DONOR_VIN);
        assert_eq!(plan.idx_tun, 0x6A);
        assert_eq!(plan.no_key_secu, TARGET_KEY);
        assert!(plan.same_ecu);
    }

    #[test]
    fn a_malformed_vin_is_refused() {
        assert!(vin_plan(&target(), "TOO SHORT").is_err());
    }

    /// A healthy ECU holding the target key has no blockers, but always the
    /// adaptation-mode warning.
    #[test]
    fn a_healthy_ecu_has_no_blockers() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();
        let items = preflight(&Ecu::default(), &plan, Some(IDX_LAB));
        assert!(
            !items.is_blocked(),
            "unexpected blockers: {:?}",
            blocker_texts(&items)
        );
        assert!(
            items
                .iter()
                .any(|i| i.message.contains("adaptation mode (stStatFct 4)")),
            "the relearn consequence must always be stated"
        );
    }

    /// Each key-proof failure mode is named distinctly.
    #[test]
    fn key_proof_gates_the_write() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();

        // ECU holds a key that is neither dump's.
        let stranger = Ecu {
            key: [0xAB; 16],
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&stranger, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("does not match the target dump")));

        // ECU already holds the donor key.
        let already = Ecu {
            key: DONOR_KEY,
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&already, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("already holds the DONOR key")));

        // ECU refuses DID 0x2F9: unproven, not wrong.
        let silent = Ecu {
            answers_2f9: false,
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&silent, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("0x2F9 did not answer")));
    }

    /// The ECU accepts a download that trips the tuning interlock, so
    /// preflight must catch every way it can trip.
    #[test]
    fn the_tuning_interlock_blocks_the_write() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();

        let disallowed = Ecu {
            extended: p2ff(0x6A, [0x11, 0x22, 0, 0, 0], 0),
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&disallowed, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("not in this ECU's allow-list")));

        let empty = Ecu {
            extended: p2ff(0x6A, [0; 5], 0),
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&empty, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("all zeroes")));

        // An unreadable allow-list blocks too.
        let silent = Ecu {
            extended: Vec::new(),
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&silent, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("0x2FF did not answer")));
    }

    /// Download service preconditions.
    #[test]
    fn service_preconditions_block_the_write() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();

        let ignition_off = Ecu {
            bits: p2ee(0x00, 0xFC),
            ..Default::default()
        };
        assert!(
            blocker_texts(&preflight(&ignition_off, &plan, Some(IDX_LAB)))
                .iter()
                .any(|m| m.contains("ignition is off"))
        );

        let mut lockout = vec![0u8; 6];
        lockout[0] = 7;
        let locked_out = Ecu {
            lockout,
            ..Default::default()
        };
        assert!(blocker_texts(&preflight(&locked_out, &plan, Some(IDX_LAB)))
            .iter()
            .any(|m| m.contains("download lockout is active with 7")));

        for dead in [10u8, 0x58, 0x63] {
            let ecu = Ecu {
                state: p2ed(dead),
                ..Default::default()
            };
            assert!(
                blocker_texts(&preflight(&ecu, &plan, Some(IDX_LAB)))
                    .iter()
                    .any(|m| m.contains("refused in this state")),
                "stStatFct {dead:#04X} must block"
            );
        }
    }

    /// An `idxLab` mismatch warns; no download can change it.
    #[test]
    fn idx_lab_mismatch_is_a_warning_not_a_blocker() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();

        let items = preflight(&Ecu::default(), &plan, Some(0x10));
        assert!(!items.is_blocked());
        assert!(items
            .iter()
            .any(|i| i.message.contains("idxLab differs") && i.message.contains("never agree")));

        // Unknown idxLab also warns.
        let items = preflight(&Ecu::default(), &plan, None);
        assert!(items
            .iter()
            .any(|i| i.message.contains("donor car's idxLab is unknown")));

        // Same-ECU write has no donor car; no idxLab warning.
        let pclass = pclass_plan(&target(), 0x6A).unwrap();
        let items = preflight(&Ecu::default(), &pclass, None);
        assert!(!items.iter().any(|i| i.message.contains("idxLab")));
    }

    /// Rewriting a record to its current values still costs a relearn.
    #[test]
    fn a_no_op_pclass_write_is_flagged() {
        let plan = pclass_plan(&target(), 0x6A).unwrap();
        let items = preflight(&Ecu::default(), &plan, None);
        assert!(items
            .iter()
            .any(|i| i.message.contains("already reports idxTun")));
    }

    /// A stale dump warns; the key proof decides.
    #[test]
    fn a_vin_mismatch_is_only_a_warning() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();
        let other_vin = Ecu {
            vin: "WAUZZZ8V1FA000123".into(),
            ..Default::default()
        };
        let items = preflight(&other_vin, &plan, Some(IDX_LAB));
        // The ECU signs the VIN it reported, so the key proof holds.
        assert!(
            !items.is_blocked(),
            "unexpected blockers: {:?}",
            blocker_texts(&items)
        );
        assert!(items
            .iter()
            .any(|i| i.message.contains("the dump is stale")));
    }

    #[test]
    fn the_last_immobilizer_error_is_surfaced() {
        let plan = adapt_plan(&target(), &donor(), None, None).unwrap();
        let errored = Ecu {
            extended: p2ff(0x6A, [0x6A, 0, 0, 0, 0], 0x1D),
            ..Default::default()
        };
        let items = preflight(&errored, &plan, Some(IDX_LAB));
        assert!(items
            .iter()
            .any(|i| i.message.contains("0x1D") && i.message.contains("download failed (CRC)")));
    }

    /// DID 0x2F9 is refused unless services 1/3/4/9 ran first.
    #[test]
    fn the_full_did_list_puts_the_prerequisites_first() {
        let cks_at = IMMO_DIDS_FULL
            .iter()
            .position(|&d| d == DID_IDENTITY_CKS)
            .expect("0x2F9 is in the full list");
        for prerequisite in [DID_CHALLENGE, DID_STATE, DID_STATUS_BITS, DID_VIN] {
            let at = IMMO_DIDS_FULL
                .iter()
                .position(|&d| d == prerequisite)
                .unwrap();
            assert!(
                at < cks_at,
                "DID {prerequisite:#06X} must be read before 0x2F9"
            );
        }
    }
}
