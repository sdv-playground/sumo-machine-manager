//! OTA update flow — download, verify, commit, rollback.
//!
//! The diagserver manages the update lifecycle:
//!
//! 1. `install()`  — validate, copy-on-update, write image, verify hash, update NV
//! 2. `commit()`   — mark trial as committed, raise anti-rollback floor
//! 3. `rollback()` — swap back to previous bank
//!
//! Per-call NV record builders use `Default::default()` then assign
//! fields for readability; the struct-init alternative would spell
//! every default at each call site for negligible benefit.
#![allow(clippy::field_reassign_with_default, clippy::too_many_arguments)]

use nv_store::block::BlockDevice;
use nv_store::store::NvStore;
use nv_store::types::*;
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum OtaError {
    /// Bank set is in trial mode — must commit or rollback first
    InTrial,
    /// Image security version below anti-rollback floor
    SecurityVersionTooLow { image: u32, floor: u32 },
    /// Image hash mismatch after write (read-back verification failed)
    VerifyFailed {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Bank set is already committed — nothing to commit
    AlreadyCommitted,
    /// Bank set is already committed — nothing to rollback
    NotInTrial,
    /// NV boot state not initialized
    NoBootState,
    /// NV store I/O error
    NvError(String),
}

impl From<nv_store::block::BlockError> for OtaError {
    fn from(e: nv_store::block::BlockError) -> Self {
        OtaError::NvError(e.to_string())
    }
}

impl std::fmt::Display for OtaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OtaError::InTrial => write!(f, "bank set is in trial mode"),
            OtaError::SecurityVersionTooLow { image, floor } => {
                write!(f, "image security version {image} below floor {floor}")
            }
            OtaError::VerifyFailed { .. } => write!(f, "image hash verification failed"),
            OtaError::AlreadyCommitted => write!(f, "bank set is already committed"),
            OtaError::NotInTrial => write!(f, "bank set is not in trial mode"),
            OtaError::NoBootState => write!(f, "NV boot state not initialized"),
            OtaError::NvError(e) => write!(f, "NV error: {e}"),
        }
    }
}

/// Metadata for an incoming OTA image (parsed from image header).
///
/// The identity fields here (fw_version, part/sw numbers, …) are the
/// SUIT-extracted firmware identity. They are NOT written to NV — at
/// sign time `ImageMeta::to_ivd_identity` converts them to the readable
/// `IvdIdentity` carried inside the bank's signed IVD manifest, which is
/// the single source the UDS identification DIDs read from.
#[derive(Debug, Clone, Default)]
pub struct ImageMeta {
    pub fw_version: [u8; 32],
    pub fw_seq: u32,
    pub fw_secver: u32,
    pub spare_part_number: [u8; 32],
    pub ecu_sw_number: [u8; 32],
    pub supplier_sw_number: [u8; 32],
    pub supplier_sw_version: [u8; 32],
    pub odx_file_id: [u8; 32],
    pub system_name: [u8; 32],
    pub programming_date: [u8; 8],
    pub tester_serial: [u8; 32],
}

/// Trim trailing NULs from a fixed-width NV/identity field and return
/// the UTF-8 prefix as an owned `String` (lossy on invalid UTF-8).
fn fixed_field_to_string(field: &[u8]) -> String {
    let end = field.iter().position(|&c| c == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

impl ImageMeta {
    /// Project the SUIT-extracted identity into the kind-agnostic
    /// [`machine_mgr::bank_provider::FirmwareIdentity`] the engine hands the
    /// bank provider's `seal`. Empty fixed-width fields become `None` (the
    /// "not provided" encoding); `name` mirrors `system_name`, matching
    /// [`Self::to_ivd_identity`].
    pub fn to_firmware_identity(&self) -> machine_mgr::bank_provider::FirmwareIdentity {
        let opt = |b: &[u8]| {
            let s = fixed_field_to_string(b);
            (!s.is_empty()).then_some(s)
        };
        let system_name = opt(&self.system_name);
        machine_mgr::bank_provider::FirmwareIdentity {
            name: system_name.clone(),
            version: opt(&self.fw_version),
            ecu_sw_number: opt(&self.ecu_sw_number),
            supplier_sw_number: opt(&self.supplier_sw_number),
            supplier_sw_version: opt(&self.supplier_sw_version),
            spare_part_number: opt(&self.spare_part_number),
            odx_file_id: opt(&self.odx_file_id),
            system_name,
            programming_date: opt(&self.programming_date),
            tester_serial: opt(&self.tester_serial),
            // Not an NV field: the validated package carries it (see `current_install_identity`).
            release_version: None,
        }
    }

    /// Project the SUIT-extracted identity into the readable
    /// [`hsm::ivd::IvdIdentity`] stored inside the signed IVD manifest.
    /// `name` mirrors `system_name` (the SUIT model/system name) — the
    /// manifest's human label.
    pub fn to_ivd_identity(&self) -> hsm::ivd::IvdIdentity {
        let system_name = fixed_field_to_string(&self.system_name);
        hsm::ivd::IvdIdentity {
            name: system_name.clone(),
            version: fixed_field_to_string(&self.fw_version),
            ecu_sw_number: fixed_field_to_string(&self.ecu_sw_number),
            supplier_sw_number: fixed_field_to_string(&self.supplier_sw_number),
            supplier_sw_version: fixed_field_to_string(&self.supplier_sw_version),
            spare_part_number: fixed_field_to_string(&self.spare_part_number),
            odx_file_id: fixed_field_to_string(&self.odx_file_id),
            system_name,
            programming_date: fixed_field_to_string(&self.programming_date),
            tester_serial: fixed_field_to_string(&self.tester_serial),
            release_version: None,
        }
    }
}

/// Result of a successful install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallResult {
    pub target_bank: Bank,
    pub image_sha256: [u8; 32],
    /// Install-time generation counter assigned to the target bank's
    /// NvFwMeta and required to be embedded in the bank's IVD manifest.
    /// See `NvFwMeta.gen` for full semantics.
    pub gen: u64,
}

/// Install an OTA image for a bank set.
///
/// This performs the full OTA flow:
/// 1. Validate preconditions (committed, anti-rollback)
/// 2. Copy-on-update runtime DIDs from active → target
/// 3. Compute image SHA-256
/// 4. Write FW Meta for target bank
/// 5. Switch active bank to target, enter trial mode
///
/// When `single_bank` is true (e.g. HSM), the image is written to bank A
/// in-place with immediate commit — no bank swap, no trial mode.
///
/// Note: The actual image write to the OS partition is the caller's
/// responsibility (platform-specific). This function handles NV metadata only.
pub fn install<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    image_data: &[u8],
    meta: &ImageMeta,
    single_bank: bool,
) -> Result<InstallResult, OtaError> {
    let (state, idx, active) = admit(nv, set, meta)?;

    // Compute image hash and CRC
    let image_sha256: [u8; 32] = Sha256::digest(image_data).into();
    let fw_crc = crc32fast::hash(image_data);

    install_inner(
        nv,
        set,
        state,
        idx,
        active,
        image_sha256,
        fw_crc,
        meta,
        single_bank,
    )
}

/// Whether [`install`] / [`install_precomputed`] of `meta` into `set` would
/// be admitted — the same checks, nothing written. Once this is `Ok`, an
/// install that follows (with no NV write between) can fail only on NV
/// I/O: a single-bank engine asks it before an activation it cannot undo.
pub fn check_install<D: BlockDevice>(
    nv: &NvStore<D>,
    set: BankSet,
    meta: &ImageMeta,
) -> Result<(), OtaError> {
    admit(nv, set, meta).map(|_| ())
}

/// Every refusal of an install, before anything is written: the set has a
/// boot state, is committed (not in trial), and `meta`'s security version
/// is not below the active bank's floor. Returns the boot state, the set's
/// index in it and its active bank.
fn admit<D: BlockDevice>(
    nv: &NvStore<D>,
    set: BankSet,
    meta: &ImageMeta,
) -> Result<(NvBootState, usize, Bank), OtaError> {
    let state = nv.read_boot_state().ok_or(OtaError::NoBootState)?;
    let idx = set.as_index();

    // Precondition: must be committed
    if !state.banks[idx].committed {
        return Err(OtaError::InTrial);
    }

    let active = state.banks[idx].active_bank;

    // Anti-rollback check
    if let Some(current_meta) = nv.read_fw_meta(set, active) {
        if meta.fw_secver < current_meta.min_security_ver {
            return Err(OtaError::SecurityVersionTooLow {
                image: meta.fw_secver,
                floor: current_meta.min_security_ver,
            });
        }
    }
    Ok((state, idx, active))
}

/// Install with pre-computed hash (streaming path — image already on disk).
pub fn install_precomputed<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    image_sha256: [u8; 32],
    image_size: u64,
    meta: &ImageMeta,
    single_bank: bool,
) -> Result<InstallResult, OtaError> {
    let (state, idx, active) = admit(nv, set, meta)?;

    let fw_crc = crc32fast::hash(&image_size.to_le_bytes()); // Placeholder CRC for streamed data

    install_inner(
        nv,
        set,
        state,
        idx,
        active,
        image_sha256,
        fw_crc,
        meta,
        single_bank,
    )
}

fn install_inner<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    mut state: NvBootState,
    idx: usize,
    active: Bank,
    image_sha256: [u8; 32],
    fw_crc: u32,
    meta: &ImageMeta,
    single_bank: bool,
) -> Result<InstallResult, OtaError> {
    if single_bank {
        // Single-bank install (HSM): overwrite bank A in-place, immediate commit
        let min_security_ver = meta.fw_secver; // raise floor immediately

        // gen ratchets even for single-bank — uniform anti-rollback.
        let prev_gen = nv.read_fw_meta(set, Bank::A).map(|m| m.gen).unwrap_or(0);
        let next_gen = prev_gen + 1;

        // SW identity (fw_version, part/sw numbers, …) is NOT written
        // here — it lives in the bank's signed IVD manifest, sealed by
        // `ivd_sign_staged_bank`. This record carries boot/install
        // state only.
        let mut fw_meta = NvFwMeta {
            write_seq: 0,
            fw_seq: meta.fw_seq,
            fw_secver: meta.fw_secver,
            fw_crc,
            image_sha256,
            min_security_ver,
            gen: next_gen,
        };
        nv.write_fw_meta(set, Bank::A, &mut fw_meta)?;

        // Keep committed=true, bank A, no trial
        state.banks[idx].active_bank = Bank::A;
        state.banks[idx].committed = true;
        state.banks[idx].boot_count = 0;
        nv.write_boot_state(&mut state)?;

        Ok(InstallResult {
            target_bank: Bank::A,
            image_sha256,
            gen: next_gen,
        })
    } else {
        // A/B banked install: write to inactive bank, enter trial mode
        let target = active.other();

        // Copy-on-update: clone runtime DIDs from active → target
        nv.copy_runtime(set, active, target)?;

        // Preserve min_security_ver from active bank
        let min_security_ver = nv
            .read_fw_meta(set, active)
            .map(|m| m.min_security_ver)
            .unwrap_or(0);

        // Generation: install-time monotonic ratchet. The active bank
        // is the currently-committed one (precondition `committed=true`
        // ensures this), so its gen IS the committed_gen floor for
        // this set. Target gets committed_gen + 1; ivd_sign_staged_bank
        // reads this back from NV and embeds it in the signed manifest.
        let committed_gen = nv.read_fw_meta(set, active).map(|m| m.gen).unwrap_or(0);
        let next_gen = committed_gen + 1;

        // SW identity is sealed into the target bank's signed IVD
        // manifest by `ivd_sign_staged_bank`, not duplicated here.
        let mut fw_meta = NvFwMeta {
            write_seq: 0,
            fw_seq: meta.fw_seq,
            fw_secver: meta.fw_secver,
            fw_crc,
            image_sha256,
            min_security_ver,
            gen: next_gen,
        };
        nv.write_fw_meta(set, target, &mut fw_meta)?;

        // Switch to target bank, enter trial mode
        state.banks[idx].active_bank = target;
        state.banks[idx].committed = false;
        state.banks[idx].boot_count = 0;
        nv.write_boot_state(&mut state)?;

        Ok(InstallResult {
            target_bank: target,
            image_sha256,
            gen: next_gen,
        })
    }
}

/// Commit the current trial bank set.
///
/// Sets committed=true, resets boot count, and raises the anti-rollback
/// floor if the new firmware's security version exceeds it.
pub fn commit<D: BlockDevice>(nv: &mut NvStore<D>, set: BankSet) -> Result<(), OtaError> {
    let mut state = nv.read_boot_state().ok_or(OtaError::NoBootState)?;
    let idx = set.as_index();

    if state.banks[idx].committed {
        return Err(OtaError::AlreadyCommitted);
    }

    let active = state.banks[idx].active_bank;

    // Raise anti-rollback floor
    if let Some(mut meta) = nv.read_fw_meta(set, active) {
        if meta.fw_secver > meta.min_security_ver {
            meta.min_security_ver = meta.fw_secver;
            nv.write_fw_meta(set, active, &mut meta)?;
        }
    }

    state.banks[idx].committed = true;
    state.banks[idx].boot_count = 0;
    nv.write_boot_state(&mut state)?;

    Ok(())
}

/// Rollback the current trial to the previous bank.
///
/// Swaps active_bank back, sets committed=true.
pub fn rollback<D: BlockDevice>(nv: &mut NvStore<D>, set: BankSet) -> Result<Bank, OtaError> {
    let mut state = nv.read_boot_state().ok_or(OtaError::NoBootState)?;
    let idx = set.as_index();

    if state.banks[idx].committed {
        return Err(OtaError::NotInTrial);
    }

    let previous = state.banks[idx].active_bank.other();
    state.banks[idx].active_bank = previous;
    state.banks[idx].committed = true;
    state.banks[idx].boot_count = 0;
    nv.write_boot_state(&mut state)?;

    Ok(previous)
}

/// Make `running` the committed bank of a set whose component switches itself
/// and was found on it while NV names the other. The anti-rollback floor goes
/// with it, first: it never drops. `Ok(false)`, nothing written, when NV names
/// `running` already; refused in trial.
pub fn follow_running_bank<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    running: Bank,
) -> Result<bool, OtaError> {
    let mut state = nv.read_boot_state().ok_or(OtaError::NoBootState)?;
    let row = &mut state.banks[set.as_index()];
    if !row.committed {
        return Err(OtaError::InTrial);
    }
    if row.active_bank == running {
        return Ok(false);
    }
    row.active_bank = running;
    let floor = nv
        .read_fw_meta(set, running.other())
        .map_or(0, |m| m.min_security_ver);
    let mut meta = nv.read_fw_meta(set, running).unwrap_or_default();
    if meta.min_security_ver < floor {
        meta.min_security_ver = floor;
        nv.write_fw_meta(set, running, &mut meta)?;
    }
    nv.write_boot_state(&mut state)?;
    Ok(true)
}

/// First adoption of a component the manager switches that holds its content
/// itself and has no boot-vector row yet: the bank it reports it runs becomes
/// NV's committed bank ([`follow_running_bank`]). `Ok(false)`, nothing
/// written, when NV names it already and in trial.
pub fn adopt_reported_bank<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    running: Bank,
) -> Result<bool, OtaError> {
    let state = nv.read_boot_state().ok_or(OtaError::NoBootState)?;
    if !state.banks[set.as_index()].committed {
        return Ok(false);
    }
    follow_running_bank(nv, set, running)
}

/// Start-up repair of a component the manager switches that has no boot-vector
/// row while NV holds a trial of it: the NV row is rolled back
/// ([`rollback`]), and the restart it may owe with it. An update commits a row
/// before it puts NV in trial, so no trial of this version leaves that state;
/// a record written before it did can, and nothing else would end it. So can a
/// trial whose booted copy of the vector failed the store's check and reads as
/// absent: the trial went with that copy, and what is left is the committed
/// row, the bank this returns to. Hence only the booted copy is asked. Never
/// for any other component: a missing row says nothing about its trial
/// ([`settle_ended_trial`]).
///
/// Returns the committed bank NV now holds, `Ok(None)` when nothing applied
/// and nothing was written. A start-up step, run after [`settle_ended_trial`]
/// and like it before the backend and the provider are constructed.
pub fn settle_trial_without_row<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    selector: &machine_mgr::system_bank_state::SystemBankManager,
    component_id: &str,
) -> Result<Option<Bank>, OtaError> {
    let in_trial = nv
        .read_boot_state()
        .is_some_and(|s| !s.banks[set.as_index()].committed);
    if !in_trial || selector.active_bank(component_id).is_some() {
        return Ok(None);
    }
    let bank = rollback(nv, set)?;
    if let Some(mut session) = nv.read_update_session().filter(|s| s.owes(set)) {
        session.set_owed(set, false);
        nv.write_update_session(&mut session)?;
    }
    Ok(Some(bank))
}

/// Start-up repair of an NV row whose trial ended outside this provider.
///
/// The row is in trial on bank X while the boot selector holds this component
/// committed on X's sibling, with no trial standing for it. Three paths leave
/// that state: the boot stage restored the committed copy while the node was
/// down; a rollback whose selector step landed and whose NV step did not; an
/// activation that failed after the install wrote NV and whose compensating
/// rollback did not land. The selector is the boot authority, so the trial
/// bank will not boot: the row is rolled back with [`rollback`], leaving
/// exactly what that rollback would have left.
///
/// A first install has no committed entry to be restored: when the boot stage
/// ends its trial, the selector holds no entry for the component at all. The
/// row is rolled back then too, but only when the trial is provably this
/// set's: the selector's header records the trial rolled back by the boot
/// stage, and the update session still owes this set's restart and was armed
/// in the header's boot (non-zero ids, equal) — the bit outlives the trial
/// boots, since only a verdict or an abort clears it. The boot stage's reset
/// was that restart, so the set's reboot-owed bit is cleared after the row. A
/// bare missing entry never repairs — a fresh unit, a pre-seed state or a
/// component the selector does not route has none either.
///
/// Returns `Ok(Some(bank))` when the row was repaired (`bank` = the committed
/// bank it now holds), `Ok(None)` when nothing applied — NV committed or
/// without a boot state, no selector entry for `component_id` and no
/// boot-stage rollback of this set's trial, the selector in trial for it (a
/// standing trial is the verdict's to settle), or the selector on X. Nothing
/// is written then.
///
/// A start-up step: it must run before the component's backend and bank
/// provider are constructed, because both seed their running-bank view from
/// NV at construction. component-factory runs it so; an embedder that
/// constructs them by hand calls it first.
pub fn settle_ended_trial<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    selector: &machine_mgr::system_bank_state::SystemBankManager,
    component_id: &str,
) -> Result<Option<Bank>, OtaError> {
    let Some(state) = nv.read_boot_state() else {
        return Ok(None);
    };
    let row = &state.banks[set.as_index()];
    if row.committed {
        return Ok(None);
    }
    if selector.active_bank(component_id).is_none() {
        return settle_ended_first_install(nv, set, selector);
    }
    // `component_in_trial` counts an absent committed entry as a trial, so a
    // selector without a committed entry for the id never repairs.
    if selector.active_bank(component_id) != Some(row.active_bank.other())
        || selector.component_in_trial(component_id)
    {
        return Ok(None);
    }
    rollback(nv, set).map(Some)
}

/// [`settle_ended_trial`] for a set the selector holds no entry for: the NV
/// row is in trial and must be attributed to a trial the boot stage rolled
/// back before it is touched.
fn settle_ended_first_install<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    selector: &machine_mgr::system_bank_state::SystemBankManager,
) -> Result<Option<Bank>, OtaError> {
    use machine_mgr::system_bank_state::{Outcome, Reason, Resolution};
    let (Some(mut session), Some(t)) = (nv.read_update_session(), selector.transaction()) else {
        return Ok(None);
    };
    let boot_stage_rollback = t.resolution
        == Some(Resolution {
            outcome: Outcome::RolledBack,
            reason: Reason::BootStage,
        });
    if !session.owes(set)
        || session.armed_boot_id == [0; 16]
        || session.armed_boot_id != t.armed_boot_id
        || !boot_stage_rollback
    {
        return Ok(None);
    }
    let bank = rollback(nv, set)?;
    session.set_owed(set, false);
    nv.write_update_session(&mut session)?;
    Ok(Some(bank))
}

/// Start-up release of a node restart a verdict rollback left owed.
///
/// A rollback given while the node runs the trial keeps the component's
/// reboot-owed bit (the node still runs the discarded content). Once the
/// node has booted again the restart is done, and the bit is cleared here so
/// nothing that reads it stays refused. Cleared only when everything says so:
/// the bit is set and was armed by the rolled-back trial (the update
/// session's armed boot id is the header's), the boot vector records that
/// trial rolled back by a verdict, the current boot id is known, and the
/// rollback owes nothing in it
/// ([`rollback_restart_owed`](machine_mgr::system_bank_state::SystemBankManager::rollback_restart_owed)).
/// A process restart within the boot that still owes the restart keeps it.
///
/// Returns whether the bit was cleared. A start-up step, run beside
/// [`settle_ended_trial`].
pub fn settle_rollback_restart<D: BlockDevice>(
    nv: &mut NvStore<D>,
    set: BankSet,
    selector: &machine_mgr::system_bank_state::SystemBankManager,
    node_boot_id: Option<&str>,
) -> Result<bool, OtaError> {
    use machine_mgr::system_bank_state::{Outcome, Reason, Resolution};
    let Some(mut session) = nv.read_update_session() else {
        return Ok(false);
    };
    let Some(t) = selector.transaction() else {
        return Ok(false);
    };
    let verdict_rollback = t.resolution
        == Some(Resolution {
            outcome: Outcome::RolledBack,
            reason: Reason::Verdict,
        });
    if !session.owes(set)
        || session.armed_boot_id == [0; 16]
        || session.armed_boot_id != t.armed_boot_id
        || !verdict_rollback
        || node_boot_id.is_none()
        || selector.rollback_restart_owed(node_boot_id)
    {
        return Ok(false);
    }
    session.set_owed(set, false);
    nv.write_update_session(&mut session)?;
    Ok(true)
}

/// Query the status of a bank set.
///
/// Note: the firmware version string is no longer here — it lives in
/// the bank's signed IVD manifest (`hsm::ivd::IvdIdentity`). Callers
/// that need a version label read it from there (the ComponentBackend caches
/// the verified identity per running bank).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankStatus {
    pub active_bank: Bank,
    pub committed: bool,
    pub boot_count: u8,
    pub fw_secver: Option<u32>,
    pub min_security_ver: Option<u32>,
}

pub fn status<D: BlockDevice>(nv: &NvStore<D>, set: BankSet) -> Option<BankStatus> {
    let state = nv.read_boot_state()?;
    let bs = &state.banks[set.as_index()];
    let meta = nv.read_fw_meta(set, bs.active_bank);

    Some(BankStatus {
        active_bank: bs.active_bank,
        committed: bs.committed,
        boot_count: bs.boot_count,
        fw_secver: meta.as_ref().map(|m| m.fw_secver),
        min_security_ver: meta.as_ref().map(|m| m.min_security_ver),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use machine_mgr::system_bank_state::{InMemorySelectorStore, SystemBankManager};
    use nv_store::block::MemBlockDevice;
    use nv_store::slots;
    use nv_store::store::MIN_NV_DEVICE_SIZE;
    use std::collections::BTreeMap;

    fn make_nv() -> NvStore<MemBlockDevice> {
        NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize))
    }

    /// Initialize boot state with all bank sets active=A, committed=true.
    fn init_boot(nv: &mut NvStore<MemBlockDevice>) {
        let mut state = NvBootState::default();
        for b in &mut state.banks {
            b.active_bank = Bank::A;
            b.committed = true;
            b.boot_count = 0;
        }
        nv.write_boot_state(&mut state).unwrap();
    }

    fn meta_v(seq: u32, secver: u32) -> ImageMeta {
        let mut m = ImageMeta::default();
        m.fw_seq = seq;
        m.fw_secver = secver;
        m.fw_version[..5].copy_from_slice(b"v1.0 ");
        m
    }

    // --- Error Display ---

    #[test]
    fn ota_error_display_covers_all_variants() {
        assert!(format!("{}", OtaError::InTrial).contains("trial"));
        assert!(
            format!("{}", OtaError::SecurityVersionTooLow { image: 1, floor: 2 })
                .contains("below floor 2")
        );
        assert!(format!(
            "{}",
            OtaError::VerifyFailed {
                expected: [0; 32],
                actual: [1; 32]
            }
        )
        .contains("verification failed"));
        assert!(format!("{}", OtaError::AlreadyCommitted).contains("already committed"));
        assert!(format!("{}", OtaError::NotInTrial).contains("not in trial"));
        assert!(format!("{}", OtaError::NoBootState).contains("not initialized"));
        assert!(format!("{}", OtaError::NvError("io".into())).contains("io"));
    }

    // --- install(): happy path ---

    #[test]
    fn install_swaps_to_inactive_bank_and_enters_trial() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        let res = install(&mut nv, slots::VM1, b"image-bytes", &meta_v(1, 0), false).unwrap();
        assert_eq!(res.target_bank, Bank::B, "must land on the inactive bank");

        let s = status(&nv, slots::VM1).unwrap();
        assert_eq!(s.active_bank, Bank::B);
        assert!(!s.committed, "install must enter trial mode");
        assert_eq!(s.boot_count, 0);
    }

    #[test]
    fn install_writes_fw_meta_on_target_bank_only() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        install(&mut nv, slots::VM1, b"img", &meta_v(7, 0), false).unwrap();

        let b = nv.read_fw_meta(slots::VM1, Bank::B).unwrap();
        assert_eq!(b.fw_seq, 7);
        assert!(
            nv.read_fw_meta(slots::VM1, Bank::A).is_none(),
            "previous (A) bank must stay untouched"
        );
    }

    #[test]
    fn install_computes_sha256_in_result() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        let res = install(&mut nv, slots::VM1, b"hello", &meta_v(1, 0), false).unwrap();
        let expected = <[u8; 32]>::from(Sha256::digest(b"hello"));
        assert_eq!(res.image_sha256, expected);
    }

    #[test]
    fn install_does_not_raise_min_security_ver_on_install_only_commit() {
        // Anti-rollback floor must only move on commit, not install (fleet testing).
        let mut nv = make_nv();
        init_boot(&mut nv);

        // Write initial FW meta with min_security_ver=5 on bank A
        let mut initial = NvFwMeta::default();
        initial.fw_secver = 5;
        initial.min_security_ver = 5;
        nv.write_fw_meta(slots::VM1, Bank::A, &mut initial).unwrap();

        install(&mut nv, slots::VM1, b"img", &meta_v(1, 7), false).unwrap();

        // min_security_ver on target (B) must be carried over (=5), not raised to 7.
        let b = nv.read_fw_meta(slots::VM1, Bank::B).unwrap();
        assert_eq!(b.min_security_ver, 5);
        assert_eq!(b.fw_secver, 7);
    }

    // --- install(): preconditions ---

    #[test]
    fn install_rejects_when_in_trial() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        install(&mut nv, slots::VM1, b"img", &meta_v(1, 0), false).unwrap();

        // Second install without commit → InTrial
        let err = install(&mut nv, slots::VM1, b"img2", &meta_v(2, 0), false).unwrap_err();
        assert_eq!(err, OtaError::InTrial);
    }

    #[test]
    fn install_rejects_image_below_anti_rollback_floor() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        let mut cur = NvFwMeta::default();
        cur.min_security_ver = 10;
        nv.write_fw_meta(slots::VM1, Bank::A, &mut cur).unwrap();

        let err = install(&mut nv, slots::VM1, b"img", &meta_v(1, 3), false).unwrap_err();
        assert_eq!(
            err,
            OtaError::SecurityVersionTooLow {
                image: 3,
                floor: 10
            }
        );
    }

    #[test]
    fn install_without_boot_state_errors() {
        let mut nv = make_nv();
        // No init_boot() — boot state absent.
        let err = install(&mut nv, slots::VM1, b"img", &meta_v(1, 0), false).unwrap_err();
        assert_eq!(err, OtaError::NoBootState);
    }

    // --- install(): single_bank (HSM) variant ---

    #[test]
    fn install_single_bank_writes_bank_a_and_stays_committed() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        let res = install(&mut nv, slots::HSM, b"key-material", &meta_v(1, 4), true).unwrap();
        assert_eq!(res.target_bank, Bank::A);

        let s = status(&nv, slots::HSM).unwrap();
        assert_eq!(s.active_bank, Bank::A);
        assert!(s.committed, "single_bank install must not enter trial mode");

        // Single-bank raises floor immediately to the installed version.
        let m = nv.read_fw_meta(slots::HSM, Bank::A).unwrap();
        assert_eq!(m.min_security_ver, 4);
        assert_eq!(m.fw_secver, 4);
    }

    // --- install_precomputed(): streaming path ---

    #[test]
    fn install_precomputed_swaps_bank_and_stores_hash() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        let sha = [0xAA; 32];
        let res =
            install_precomputed(&mut nv, slots::VM1, sha, 1234, &meta_v(1, 0), false).unwrap();
        assert_eq!(res.target_bank, Bank::B);
        assert_eq!(res.image_sha256, sha);
        assert_eq!(
            nv.read_fw_meta(slots::VM1, Bank::B).unwrap().image_sha256,
            sha
        );
    }

    #[test]
    fn install_precomputed_honors_anti_rollback_floor() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        let mut cur = NvFwMeta::default();
        cur.min_security_ver = 9;
        nv.write_fw_meta(slots::VM1, Bank::A, &mut cur).unwrap();

        let err = install_precomputed(&mut nv, slots::VM1, [0; 32], 10, &meta_v(1, 2), false)
            .unwrap_err();
        assert_eq!(err, OtaError::SecurityVersionTooLow { image: 2, floor: 9 });
    }

    // --- commit() ---

    #[test]
    fn commit_sets_committed_and_raises_floor_when_higher() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        // Prior state: min_security_ver=2 on bank A.
        let mut prior = NvFwMeta::default();
        prior.fw_secver = 2;
        prior.min_security_ver = 2;
        nv.write_fw_meta(slots::VM1, Bank::A, &mut prior).unwrap();

        install(&mut nv, slots::VM1, b"img", &meta_v(1, 7), false).unwrap();
        commit(&mut nv, slots::VM1).unwrap();

        let s = status(&nv, slots::VM1).unwrap();
        assert!(s.committed);
        assert_eq!(s.boot_count, 0);

        // Floor raised to new secver=7.
        let m = nv.read_fw_meta(slots::VM1, Bank::B).unwrap();
        assert_eq!(m.min_security_ver, 7);
    }

    #[test]
    fn commit_does_not_lower_floor_when_image_secver_is_below() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        let mut prior = NvFwMeta::default();
        prior.fw_secver = 10;
        prior.min_security_ver = 10;
        nv.write_fw_meta(slots::VM1, Bank::A, &mut prior).unwrap();

        // Install an image with same secver=10 (equal-to-floor allowed).
        install(&mut nv, slots::VM1, b"img", &meta_v(1, 10), false).unwrap();
        commit(&mut nv, slots::VM1).unwrap();

        let m = nv.read_fw_meta(slots::VM1, Bank::B).unwrap();
        assert_eq!(m.min_security_ver, 10, "floor should not drop");
    }

    #[test]
    fn commit_rejects_when_already_committed() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        let err = commit(&mut nv, slots::VM1).unwrap_err();
        assert_eq!(err, OtaError::AlreadyCommitted);
    }

    #[test]
    fn commit_without_boot_state_errors() {
        let mut nv = make_nv();
        let err = commit(&mut nv, slots::VM1).unwrap_err();
        assert_eq!(err, OtaError::NoBootState);
    }

    // --- rollback() ---

    #[test]
    fn rollback_swaps_back_and_recommits() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        install(&mut nv, slots::VM1, b"img", &meta_v(1, 0), false).unwrap();

        // After install: active=B, committed=false.
        let prev = rollback(&mut nv, slots::VM1).unwrap();
        assert_eq!(prev, Bank::A);

        let s = status(&nv, slots::VM1).unwrap();
        assert_eq!(
            s.active_bank,
            Bank::A,
            "rollback must restore previous bank"
        );
        assert!(s.committed);
        assert_eq!(s.boot_count, 0);
    }

    #[test]
    fn rollback_rejects_when_not_in_trial() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        let err = rollback(&mut nv, slots::VM1).unwrap_err();
        assert_eq!(err, OtaError::NotInTrial);
    }

    #[test]
    fn rollback_without_boot_state_errors() {
        let mut nv = make_nv();
        let err = rollback(&mut nv, slots::VM1).unwrap_err();
        assert_eq!(err, OtaError::NoBootState);
    }

    // --- settle_ended_trial() ---

    fn empty_selector() -> SystemBankManager {
        SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap()
    }

    /// A selector holding `id` committed on `bank`, no trial.
    fn committed_selector(id: &str, bank: Bank) -> SystemBankManager {
        let mut m = empty_selector();
        m.stage(id, bank, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        m.commit().unwrap();
        m
    }

    /// NV in trial on B for VM1 (an install over a committed A).
    fn nv_in_trial_on_b() -> NvStore<MemBlockDevice> {
        let mut nv = make_nv();
        init_boot(&mut nv);
        install(&mut nv, slots::VM1, b"img", &meta_v(1, 0), false).unwrap();
        nv
    }

    /// `settle_ended_trial` returns `None` and leaves NV exactly as it was.
    fn assert_nothing_settled(nv: &mut NvStore<MemBlockDevice>, selector: &SystemBankManager) {
        let before = nv.read_boot_state();
        assert_eq!(
            settle_ended_trial(nv, slots::VM1, selector, "vm1").unwrap(),
            None
        );
        assert_eq!(nv.read_boot_state(), before, "NV untouched");
    }

    #[test]
    fn settle_ended_trial_rolls_back_a_trial_row_the_committed_selector_left_behind() {
        let mut nv = nv_in_trial_on_b();
        let selector = committed_selector("vm1", Bank::A);

        let settled = settle_ended_trial(&mut nv, slots::VM1, &selector, "vm1").unwrap();

        assert_eq!(settled, Some(Bank::A));
        let s = status(&nv, slots::VM1).unwrap();
        assert_eq!(
            (s.active_bank, s.committed, s.boot_count),
            (Bank::A, true, 0)
        );
    }

    #[test]
    fn settle_ended_trial_leaves_a_committed_row_alone() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        assert_nothing_settled(&mut nv, &committed_selector("vm1", Bank::B));
    }

    #[test]
    fn settle_ended_trial_does_nothing_without_boot_state() {
        let mut nv = make_nv();
        assert_nothing_settled(&mut nv, &committed_selector("vm1", Bank::A));
        assert!(nv.read_boot_state().is_none());
    }

    /// The update session with `set`'s bit set, armed at `armed`.
    fn owing(nv: &mut NvStore<MemBlockDevice>, set: BankSet, armed: &str) {
        let mut s = nv.read_update_session().unwrap_or_default();
        s.set_owed(set, true);
        s.record_armed_boot_id(Some(armed));
        nv.write_update_session(&mut s).unwrap();
    }

    #[test]
    fn settle_rollback_restart_clears_only_a_bit_the_rollback_kept_once_the_node_booted_again() {
        use machine_mgr::system_bank_state::Reason;
        let owes = |nv: &NvStore<MemBlockDevice>| {
            nv.read_update_session().unwrap_or_default().owes(slots::OS)
        };
        // Armed in boot-a, the trial counted in boot-b, rolled back there.
        let mut selector = committed_selector("host", Bank::A);
        selector.stage("host", Bank::B, BTreeMap::new());
        selector.seal(Some("boot-a")).unwrap();
        selector.observe_node_boot("boot-b").unwrap();
        selector.rollback(Reason::Verdict).unwrap();
        let mut nv = make_nv();
        owing(&mut nv, slots::OS, "boot-a");

        for keeps in [Some("boot-b"), None] {
            assert!(!settle_rollback_restart(&mut nv, slots::OS, &selector, keeps).unwrap());
            assert!(owes(&nv), "{keeps:?}");
        }
        // A bit armed in another boot is not the rollback's.
        let mut other = make_nv();
        owing(&mut other, slots::OS, "boot-c");
        assert!(
            !settle_rollback_restart(&mut other, slots::OS, &selector, Some("boot-c")).unwrap()
        );
        assert!(owes(&other));
        // The node booted again: released.
        assert!(settle_rollback_restart(&mut nv, slots::OS, &selector, Some("boot-c")).unwrap());
        assert!(!owes(&nv));
    }

    #[test]
    fn settle_ended_trial_does_nothing_over_an_empty_selector() {
        let mut nv = nv_in_trial_on_b();
        assert_nothing_settled(&mut nv, &empty_selector());
    }

    #[test]
    fn settle_ended_trial_does_nothing_when_the_selector_has_no_entry_for_the_id() {
        let mut nv = nv_in_trial_on_b();
        assert_nothing_settled(&mut nv, &committed_selector("vm2", Bank::A));
    }

    #[test]
    fn settle_ended_trial_leaves_a_trial_standing_on_the_selector_to_the_verdict() {
        let mut nv = nv_in_trial_on_b();
        // Committed on B, a trial on A: the selector is on the NV row's
        // sibling, but its own trial stands.
        let mut selector = committed_selector("vm1", Bank::B);
        selector.stage("vm1", Bank::A, BTreeMap::new());
        assert_eq!(
            selector.seal(None).unwrap(),
            machine_mgr::SealOutcome::Written
        );
        assert!(selector.component_in_trial("vm1"));
        assert_nothing_settled(&mut nv, &selector);
    }

    #[test]
    fn settle_ended_trial_does_nothing_when_the_selector_has_no_committed_entry() {
        let mut nv = nv_in_trial_on_b();
        // Sealed on A, never committed: an absent committed entry is a trial.
        let mut selector = empty_selector();
        selector.stage("vm1", Bank::A, BTreeMap::new());
        assert_eq!(
            selector.seal(None).unwrap(),
            machine_mgr::SealOutcome::Written
        );
        assert_nothing_settled(&mut nv, &selector);
    }

    #[test]
    fn settle_ended_trial_does_nothing_when_the_selector_is_on_the_trial_bank() {
        let mut nv = nv_in_trial_on_b();
        assert_nothing_settled(&mut nv, &committed_selector("vm1", Bank::B));
    }

    // --- status() ---

    #[test]
    fn status_returns_none_without_boot_state() {
        let nv = make_nv();
        assert!(status(&nv, slots::VM1).is_none());
    }

    #[test]
    fn status_exposes_fw_metadata_when_present() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        let mut m = NvFwMeta::default();
        m.fw_secver = 42;
        m.min_security_ver = 10;
        nv.write_fw_meta(slots::VM1, Bank::A, &mut m).unwrap();

        let s = status(&nv, slots::VM1).unwrap();
        assert_eq!(s.fw_secver, Some(42));
        assert_eq!(s.min_security_ver, Some(10));
    }

    // --- Full lifecycle ---

    #[test]
    fn full_install_commit_then_install_commit_cycles() {
        let mut nv = make_nv();
        init_boot(&mut nv);

        // Cycle 1: A → B, commit
        install(&mut nv, slots::VM1, b"v1", &meta_v(1, 1), false).unwrap();
        commit(&mut nv, slots::VM1).unwrap();
        assert_eq!(status(&nv, slots::VM1).unwrap().active_bank, Bank::B);

        // Cycle 2: B → A, commit
        install(&mut nv, slots::VM1, b"v2", &meta_v(2, 2), false).unwrap();
        commit(&mut nv, slots::VM1).unwrap();
        assert_eq!(status(&nv, slots::VM1).unwrap().active_bank, Bank::A);
        assert_eq!(
            nv.read_fw_meta(slots::VM1, Bank::A)
                .unwrap()
                .min_security_ver,
            2,
            "floor tracks committed secver across cycles"
        );
    }

    #[test]
    fn install_then_rollback_restores_bank_a_committed() {
        let mut nv = make_nv();
        init_boot(&mut nv);
        install(&mut nv, slots::VM1, b"bad-image", &meta_v(1, 0), false).unwrap();
        assert_eq!(status(&nv, slots::VM1).unwrap().active_bank, Bank::B);

        rollback(&mut nv, slots::VM1).unwrap();
        let s = status(&nv, slots::VM1).unwrap();
        assert_eq!(s.active_bank, Bank::A);
        assert!(s.committed);
    }

    #[test]
    fn install_is_independent_per_bank_set() {
        // Installing vm1 must not disturb vm2.
        let mut nv = make_nv();
        init_boot(&mut nv);

        install(&mut nv, slots::VM1, b"img-vm1", &meta_v(1, 0), false).unwrap();
        let vm2 = status(&nv, slots::VM2).unwrap();
        assert_eq!(vm2.active_bank, Bank::A);
        assert!(vm2.committed);
    }
}
