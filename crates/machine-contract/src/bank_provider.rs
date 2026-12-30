//! Bank provider — the per-kind A/B storage + lifecycle seam.
//!
//! Where [`crate::bank_activator::BankActivator`] abstracted only *activation*,
//! `BankProvider` owns the whole A/B story for one kind of updatable component:
//! which bank is live, how to stage firmware bytes into a bank, how to seal +
//! read back the installed result (inventory + identity), how to activate, and
//! how to persist commit / rollback.
//!
//! The generic engine (`ComponentBackend`) runs the OTA flow — SUIT validation,
//! the decrypt/decompress/hash pipeline, the flash state machine, the SOVD wire
//! — and delegates *every bank touch* through this trait. A new kind (e.g. RT
//! firmware on a raw partition) is then one impl, not a hardcode:
//!
//! - **`IvdBankProvider`** (component-mgr, the default): signed CBOR manifest in a bank
//!   dir + NV boot-state; the boot selector is the bank authority. VMs / host-os / hsm.
//! - **`RtBankProvider`** (the host machine manager): a raw partition — one sector for the
//!   bank selector, one for the SHA, `m7loader` to activate.
//!
//! Lives in `machine-contract` so host-os-mgr, component-mgr and the host machine manager can all
//! implement it without circular deps. The implementor holds its own NV / HSM /
//! disk handles, so these signatures stay free of those crates.

use std::collections::BTreeMap;

use nv_store::selector::ImageEntry;
use nv_store::types::Bank;

use crate::{
    HeldBank, HeldBanks, HeldCallContext, HeldContent, HeldContentError, HeldReport, ResetKind,
};

/// Firmware SW-identity, decoupled from any single on-disk encoding: the IVD
/// CBOR carries all ten fields, a raw-partition kind may fill only a couple.
/// The engine maps the populated fields onto the UDS identData DIDs F187-F19E.
#[derive(Debug, Clone, Default)]
pub struct FirmwareIdentity {
    pub name: Option<String>,
    pub version: Option<String>,             // F189
    pub ecu_sw_number: Option<String>,       // F188
    pub supplier_sw_number: Option<String>,  // F194
    pub supplier_sw_version: Option<String>, // F195
    pub spare_part_number: Option<String>,   // F187
    pub odx_file_id: Option<String>,         // F19E
    pub system_name: Option<String>,         // F197
    pub programming_date: Option<String>,    // F199
    pub tester_serial: Option<String>,       // F198
    /// The release version the manifest names (its SUIT text component-version),
    /// whole: no UDS field width, and `None` when the manifest named none, where
    /// [`Self::version`] (F189) carries a `seq-N` fallback. What `swVersion`
    /// serves.
    pub release_version: Option<String>,
}

/// One file / region in the installed bank inventory.
#[derive(Debug, Clone)]
pub struct InstalledFile {
    pub name: String,
    pub sha256: [u8; 32],
}

/// The verified installed firmware for a bank — what the engine serves as the
/// `x-ota-installed-manifest` data parameter and the identData DIDs.
#[derive(Debug, Clone)]
pub struct InstalledFirmware {
    pub bank: Bank,
    pub gen: u64,
    pub files: Vec<InstalledFile>,
    pub identity: FirmwareIdentity,
    /// Device attestation over the manifest (IVD: ECDSA-P256; raw kinds: `None`).
    pub signature: Option<Vec<u8>>,
    /// The exact signed bytes for downstream re-verification (IVD: CBOR; else `None`).
    pub raw: Option<Vec<u8>>,
}

/// Mirror of `hsm::ivd::IVD_DISABLED_RECORD_PATH`: the name of the
/// administrative-disable sentinel's one inventory entry. This crate may not
/// depend on `hsm` (its dep-light allowlist), so the value is repeated here;
/// component-mgr pins the two equal with a test.
pub const DISABLED_RECORD_PATH: &str = ".admin-disabled";

impl InstalledFirmware {
    /// Display/test convenience: a single entry at [`DISABLED_RECORD_PATH`]
    /// with an all-zero digest. NOT authoritative — the IVD provider's
    /// `read_installed` zero-pads a short digest to 32 bytes, so never gate on
    /// this; the gate is [`BankProvider::disabled_record`].
    pub fn is_disabled_record(&self) -> bool {
        self.files.len() == 1
            && self.files[0].name == DISABLED_RECORD_PATH
            && self.files[0].sha256 == [0u8; 32]
    }
}

/// What one bank holds, by part name: as its installed manifest records it
/// when the bank is sealed, else as its staging record does (the verified
/// parts of an update still being staged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankContents {
    pub bank: Bank,
    pub images: BTreeMap<String, ImageEntry>,
    /// The node boot id the bank was sealed in, as its installed manifest
    /// records it. `None` when the manifest predates the field, the node had
    /// no boot id, or there is no readable manifest.
    pub install_boot_id: Option<String>,
    /// The client's update the bank holds, when the executor was told it: as
    /// the installed manifest records it for a sealed bank, as the staging
    /// record does for an unsealed one.
    pub update_id: Option<String>,
    /// Whether `images` comes from a sealed (signed) manifest. `false` for
    /// the parts of an update still being staged.
    pub sealed: bool,
}

/// What a bank holds toward an update not yet armed, kept beside the bank so
/// a half-staged or prepared update survives a restart as facts: each part
/// the bank holds, verified against the digest it was staged under. The
/// bank's seal marks it `sealed`; activating the bank removes it. A record
/// without an `update_id` is a part cache, not a held update.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagingRecord {
    /// Record layout version, `1`.
    pub version: u32,
    /// The client's update this staging belongs to, when the executor was
    /// told it.
    pub update_id: Option<String>,
    /// The node boot id the staging (re)started in.
    pub node_boot_id: Option<String>,
    /// Wall-clock seconds when the staging (re)started.
    pub started_unix: u64,
    /// The parts the bank holds, each verified on intake.
    pub parts: Vec<StagedPart>,
    /// The parts of the manifest that were not delivered because the
    /// component holds them itself ([`HeldContent::holds`]): no file, not in
    /// `parts`, not covered by the seal. Absent (empty) in a record written
    /// before the field existed, and not written while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<StagedPart>,
    /// The bank is sealed over exactly `parts` and not yet activated: the
    /// update is prepared. Absent (`false`) in a record written before the
    /// field existed.
    #[serde(default)]
    pub sealed: bool,
    /// An activation of the staged update began: set, durably, before the
    /// bank's activator runs, and kept until the activation is recorded. On
    /// a single-bank component a record that still says so while no
    /// activation runs is an activation that failed or was cut — the update
    /// stays staged and a new execute runs it again. Absent (`false`) in a
    /// record written before the field existed.
    #[serde(default)]
    pub activating: bool,
}

impl StagingRecord {
    /// The layout version this crate writes.
    pub const VERSION: u32 = 1;
}

/// One part an unsealed bank holds: its on-medium name, size and SHA-256
/// (lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedPart {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// One part an install delivered, as the engine received it: its on-medium
/// name and the size and SHA-256 of the bytes delivered for it. What
/// [`BankProvider::seal`] attests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredPart {
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Installed contents of each bank of one component, plus whether it is in a
/// trial. See [`BankProvider::banks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentBanks {
    /// The active bank and its contents (empty `images` when it has no
    /// readable manifest).
    pub active: BankContents,
    /// The other bank, `None` for a single-bank component or when the other
    /// bank has neither a readable manifest nor a staging record.
    pub inactive: Option<BankContents>,
    /// Whether the component runs a not-yet-committed install, including one
    /// staged in place ([`BankProvider::stage_in_place`]).
    pub in_trial: bool,
    /// The newly installed content needs a node reset that has not happened
    /// yet: the component's reset kind is `RequiresEcuReset` and the active
    /// bank's `install_boot_id` is `Some` and equal to the node's current boot
    /// id (also `Some`). Anything else, including an unknown boot id on
    /// either side, is `false`.
    pub pending_reset: bool,
}

/// [`BankProvider::banks`] together with what the component reports it holds,
/// both from one answer of the component. See [`BankProvider::banks_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanksReport {
    pub banks: ComponentBanks,
    /// What the component holds by its own report; an error when it could not
    /// be asked, `None` for one that does not hold its content itself.
    pub held: Option<Result<HeldBanks, HeldContentError>>,
    /// Of a component the manager switches, `None` for any other.
    pub selection: Option<BankSelection>,
}

/// The bank the node's boot vector names for a component the manager switches,
/// and the one the component says it runs. They differ until the node restart
/// after an execute or a rollback, and when the component did not follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankSelection {
    /// Its row; `None` before its first update.
    pub selector: Option<SelectorRow>,
    /// Of the same answer as [`BanksReport::held`].
    pub running: Result<Bank, HeldContentError>,
}

/// A component's row of the boot vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectorRow {
    pub bank: Bank,
    /// It awaits its verdict; else it is committed.
    pub trial: bool,
}

/// Errors from [`BankProvider`] operations.
#[derive(Debug)]
pub enum BankError {
    Io(std::io::Error),
    /// The bank was never flashed — no installed firmware to read.
    NotInstalled,
    /// The installed firmware exists but failed verification.
    Unverifiable(String),
    /// The payload names a part this bank does not declare. Fail-closed: a
    /// provider with a fixed part map (a raw-partition bank) refuses the name
    /// rather than staging the bytes somewhere nothing will ever read them.
    UnknownPart(String),
    /// The provider does not offer this operation (e.g. staging bytes before
    /// their part is known, on a medium whose parts are fixed devices).
    Unsupported(String),
    /// Any other kind-specific failure.
    Failed(String),
}

/// The provider's token for bytes staged by
/// [`BankProvider::open_staging_writer`] before their part is known; handed
/// back to [`BankProvider::commit_staged`] or [`BankProvider::discard_staged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingHandle(pub String);

impl std::fmt::Display for BankError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BankError::Io(e) => write!(f, "bank I/O error: {e}"),
            BankError::NotInstalled => write!(f, "bank not installed"),
            BankError::Unverifiable(m) => write!(f, "bank firmware unverifiable: {m}"),
            BankError::UnknownPart(p) => write!(f, "part not declared for this bank: {p}"),
            BankError::Unsupported(m) => write!(f, "bank operation not supported: {m}"),
            BankError::Failed(m) => write!(f, "bank operation failed: {m}"),
        }
    }
}

impl std::error::Error for BankError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BankError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for BankError {
    fn from(e: std::io::Error) -> Self {
        BankError::Io(e)
    }
}

/// The per-kind A/B storage + lifecycle seam. One impl per kind; the engine
/// holds an `Arc<dyn BankProvider>` and routes every bank operation through it.
///
/// Lifecycle the engine drives for an install:
/// `prune_target` (keep the parts the staging record proves) →
/// `open_staging_writer` + `commit_staged`, or `open_payload_writer`, per part
/// (each noted in the staging record) → `seal` (marks the record sealed) →
/// `activate` (removes the record) → (trial reboot) → `commit` | `rollback`.
///
/// An update whose parts are exactly what the active bank holds, under a new
/// identity, may instead run in place: `stage_in_place` → (trial, no restart)
/// → `commit_in_place` | `rollback_in_place`.
///
/// A single-bank component has no idle bank to stage into, so its update is
/// staged beside the live bank and the engine drives `activate` (the
/// activator runs on what is staged) → the NV install record → `promote`
/// (the staged update becomes the installed one, the record goes). Until
/// `activate` has returned `Ok` and `promote` has run, its
/// [`Self::read_installed`] returns the bank's previous record (or
/// `NotInstalled`), never the new one. (An A/B component stages into its
/// idle bank, whose record is the new one from its `seal`; the bank it runs
/// keeps its record throughout.)
pub trait BankProvider: Send + Sync {
    /// The bank currently booted / active.
    fn active_bank(&self) -> Bank;

    /// The bank the node's shared boot selector says to boot — the live boot
    /// authority — or `None` when no selector is wired (or it has no selection
    /// for this set). Unlike [`Self::active_bank`], this never falls back to the
    /// provider's own NV-seeded copy, so the caller can choose its OWN fallback
    /// (e.g. a fresher `running_bank` held elsewhere). Diagnostics serve the
    /// installed-manifest / identity from this when present. Default `None`
    /// (providers without a selector concept).
    fn selected_bank(&self) -> Option<Bank> {
        None
    }

    /// The bank the next install should target (A/B alternation off `active_bank`).
    fn target_bank(&self) -> Bank;

    /// Whether a reboot is OWED before a new install is safe: the boot selector's
    /// next-boot selection disagrees with the running bank (e.g. after a
    /// rollback-without-reboot, or a trial flip not yet booted). In that window the
    /// running bank is loopback-mounted (unwriteable) while the selector points
    /// elsewhere, so a flash target is ambiguous — the engine refuses the update
    /// until a reboot reconverges them. Default `false` (no selector concept ⇒
    /// running is always the single authority).
    fn pending_reboot(&self) -> bool {
        false
    }

    /// Ready `bank` for a fresh install — clear it / reclaim space, seed
    /// unchanged files from the active bank if the medium supports partial OTA.
    fn prepare_target(&self, bank: Bank) -> Result<(), BankError>;

    /// Ready `bank` for an install that keeps the parts named in `keep` (the
    /// staging record's parts, each re-verified by the engine): remove
    /// everything else the bank holds toward an install, and any torn staging
    /// leftovers. Default [`Self::prepare_target`] (keeps nothing).
    fn prune_target(&self, bank: Bank, keep: &[String]) -> Result<(), BankError> {
        let _ = keep;
        self.prepare_target(bank)
    }

    /// Open a sink for one payload whose part is not known yet: the engine
    /// hashes the bytes as they stream, then names the part by its digest
    /// ([`Self::commit_staged`]) or drops them ([`Self::discard_staged`]).
    /// Default `Unsupported`: the engine then takes parts in manifest order
    /// through [`Self::open_payload_writer`].
    fn open_staging_writer(
        &self,
        bank: Bank,
    ) -> Result<(Box<dyn std::io::Write + Send>, StagingHandle), BankError> {
        let _ = bank;
        Err(BankError::Unsupported(
            "staging a payload before its part is known".into(),
        ))
    }

    /// Place the bytes behind `handle` into `bank` as part `name`, replacing
    /// an older part of that name; durable on `Ok`. Default `Unsupported`.
    fn commit_staged(
        &self,
        bank: Bank,
        handle: StagingHandle,
        name: &str,
    ) -> Result<(), BankError> {
        let _ = (bank, handle, name);
        Err(BankError::Unsupported("committing a staged payload".into()))
    }

    /// Drop the bytes behind `handle` (a payload that matched no part, or
    /// failed on the way in). Default no-op.
    fn discard_staged(&self, bank: Bank, handle: StagingHandle) -> Result<(), BankError> {
        let _ = (bank, handle);
        Ok(())
    }

    /// Open a sink for one staged payload `name` in `bank`. The engine streams
    /// already-decrypted, hash-verified bytes; the provider decides where they
    /// land (a file in the bank dir, or a region of a raw partition).
    fn open_payload_writer(
        &self,
        bank: Bank,
        name: &str,
    ) -> Result<Box<dyn std::io::Write + Send>, BankError>;

    /// Finalize `bank` after the payloads are written: build + seal the
    /// installed-firmware record (IVD: hash the files, sign the CBOR with the
    /// `ivd-signing` key; raw kinds: write the selector/SHA sectors).
    ///
    /// `required` is the parts this install's manifest DECLARES — the
    /// complete inventory the sealed bank must hold — each with the size and
    /// SHA-256 the install delivered for it. A provider that stages into a
    /// bank dir uses the names to settle each declared part Ship-or-Reuse
    /// (already streamed in, else copied from the active bank); parts outside
    /// it are never copied, since they belong to a different manifest. A
    /// provider that cannot tell a part's length from its medium (a raw
    /// partition) attests the delivered `size` bytes and refuses a digest that
    /// differs. Empty when the install declares no payloads (CRL / disable /
    /// HSM keystore).
    fn seal(
        &self,
        bank: Bank,
        identity: FirmwareIdentity,
        gen: u64,
        required: &[RequiredPart],
    ) -> Result<(), BankError>;

    /// Read + verify the installed firmware for `bank`. `Err(NotInstalled)` when
    /// the bank was never flashed.
    fn read_installed(&self, bank: Bank) -> Result<InstalledFirmware, BankError>;

    /// Re-read a single staged payload `name` in `bank` and confirm its content
    /// is `size` bytes hashing to `expected_sha256` — catches on-disk
    /// corruption between the `open_payload_writer` write and finalize (the
    /// SOVD per-part verify). The provider knows where the bytes landed (a file
    /// in the bank dir for IVD, the first `size` bytes of a raw partition for
    /// other kinds); the engine only holds the `(bank, name)` it streamed and
    /// the size and digest the pipeline captured.
    fn verify_payload(
        &self,
        bank: Bank,
        name: &str,
        size: u64,
        expected_sha256: &[u8; 32],
    ) -> Result<(), BankError>;

    /// Open staged payload `name` in `bank` for reading back: exactly the
    /// bytes its writer placed there, read as they stand on the medium. A part
    /// that is not there is `Io` with `NotFound`. Default `Unsupported` (a
    /// medium the provider does not read parts back from).
    fn open_payload_reader(
        &self,
        bank: Bank,
        name: &str,
    ) -> Result<Box<dyn std::io::Read + Send>, BankError> {
        let _ = (bank, name);
        Err(BankError::Unsupported(
            "reading a staged payload back".into(),
        ))
    }

    /// Make `bank` the active image (symlink flip / partition-selector write /
    /// loader exec). Returns the reset needed to bring it up. Single-bank:
    /// the activator runs on the staged update; until this returns `Ok` and
    /// [`Self::promote`] has run, [`Self::read_installed`] returns `bank`'s
    /// previous record (or `NotInstalled`), never the one being activated.
    fn activate(&self, bank: Bank) -> Result<ResetKind, BankError>;

    /// Single-bank: the activation [`Self::activate`] ran on `bank` is
    /// recorded in NV — make the activated update `bank`'s installed
    /// firmware and drop its staging record. Called by the engine after the
    /// NV install record, never before, and only for a single-bank
    /// component. Required, not defaulted: a provider whose `activate` already
    /// installs what it activates answers `Ok`, and one that wraps another
    /// forwards it — forgetting to would leave a single-bank update
    /// activated and recorded but never installed.
    fn promote(&self, bank: Bank) -> Result<(), BankError>;

    /// Single-bank, before an activation: finish one NV already recorded
    /// but [`Self::promote`] did not complete (it failed in this process).
    /// `Ok(true)` when it installed that update now — the engine then
    /// activates nothing and writes no NV record again; `Ok(false)` when
    /// nothing was owed. Required for the same reason as `promote`: a
    /// provider with nothing to settle answers `Ok(false)`, one that wraps
    /// another forwards it.
    fn settle_recorded(&self, bank: Bank) -> Result<bool, BankError>;

    /// The node arming sealed the boot vector after this provider's
    /// `activate` of `bank` only staged its row there: settle what the seal
    /// makes final (a provider removes the staging record it kept for the
    /// arming). Default no-op (a provider that seals nothing).
    fn settle_armed(&self, _bank: Bank) {}

    /// Before an update of a component the manager switches (two banks, held
    /// content, no switch of its own) is installed: the boot vector must have
    /// a committed row for it, which a rollback of the trial returns to. When
    /// it has none, one is written and committed at NV's committed bank. An
    /// error refuses the update, NV untouched. Called with no node arming
    /// open, after the component said it runs that bank. Default no-op (no
    /// such component); a provider that wraps another forwards it.
    fn ensure_committed_row(&self) -> Result<(), BankError> {
        Ok(())
    }

    /// Commit the active (trial) bank to live: set committed, reset the
    /// trial-boot count, raise the anti-rollback floor.
    fn commit(&self) -> Result<(), BankError>;

    /// Roll back to the previously-committed bank.
    fn rollback(&self) -> Result<(), BankError>;

    /// Whether activating a new image needs a full node/ECU reset rather than a
    /// component-local one. (Absorbs `BankActivator::reset_kind`.)
    fn reset_kind(&self) -> ResetKind {
        ResetKind::Local
    }

    /// Whether [`Self::write_disabled_record`] could persist a disable right
    /// now: its refusals, checked without writing anything. The engine asks
    /// BEFORE it stops the component, so a disable that cannot be recorded is
    /// refused while the component still runs, not enacted and then lost.
    /// `Err` names what is missing.
    fn can_persist_disabled_record(&self) -> Result<(), BankError>;

    /// Persist "administratively disabled" for `bank` by rewriting its signed
    /// installed-firmware record as the sentinel (one entry:
    /// [`DISABLED_RECORD_PATH`], zero digest, size 0) at `gen`, identity carried
    /// over from the record being replaced. Must persist or return `Err` —
    /// never a silent no-op: an unsigned or unsignable record leaves nothing for
    /// the start gate to read. A provider may update its boot-vector row to
    /// name the sentinel; the disable does not depend on it.
    fn write_disabled_record(&self, bank: Bank, gen: u64) -> Result<(), BankError>;

    /// The gen of a SIGNATURE-VERIFIED sentinel record on `bank`, else
    /// `Ok(None)`: a real inventory, a missing record and a record whose
    /// signature does not verify all read `None` (the last with a warn). `Err`
    /// only when a record exists but cannot be read/decoded.
    fn disabled_record(&self, bank: Bank) -> Result<Option<u64>, BankError>;

    /// Installed contents of each bank as recorded by the installed manifests,
    /// for status reporting. Not a verification. Default `None` (a provider
    /// that does not report bank contents).
    fn banks(&self) -> Option<ComponentBanks> {
        None
    }

    /// `Some` when the component holds its content outside the provider's
    /// bank dir and answers for it (its activator's
    /// [`held_content`](crate::BankActivator::held_content)). A provider that
    /// wraps another forwards this, [`Self::held_report`],
    /// [`Self::banks_report`], [`Self::own_running_bank`] and
    /// [`Self::keep_manifest`]. Default `None`.
    fn held_content(&self) -> Option<&dyn HeldContent> {
        None
    }

    /// What the component of [`Self::held_content`] reports it holds, cached
    /// for a few seconds; the images of [`Self::banks`] come from it. `None`
    /// without held content. Default `None`.
    fn held_report(&self) -> Option<Result<HeldReport, HeldContentError>> {
        None
    }

    /// [`Self::banks`] and [`Self::held_report`] of one answer of the
    /// component, its stored manifests verified: what a status answer is
    /// built from. `None` as for `banks`.
    fn banks_report(&self) -> Option<BanksReport> {
        Some(BanksReport {
            banks: self.banks()?,
            held: self
                .held_report()
                .map(|report| report.map(|r| r.map_banks(HeldBank::unverified))),
            selection: None,
        })
    }

    /// The bank a two-bank component that holds its content itself reports it
    /// runs ([`HeldContent::running`]), asked now; `None` for any other, and
    /// when it does not say. A provider may limit how long it waits for the
    /// answer.
    fn own_running_bank(&self) -> Option<Result<Bank, HeldContentError>> {
        self.held_content()?
            .running(HeldCallContext::UNLIMITED)
            .transpose()
    }

    /// Keep the uploaded manifest of the update being staged for `bank`,
    /// durably, for the component that stores it with its content
    /// ([`HeldContent::store_manifest`]): beside the staging record and as
    /// long as it, so an activation after a restart has it. Called once the
    /// record names the update's parts. Default no-op (a provider without held
    /// content).
    fn keep_manifest(&self, _bank: Bank, _manifest: &[u8]) -> Result<(), BankError> {
        Ok(())
    }

    /// The staging record kept beside `bank`, `None` when there is none (or
    /// it cannot be read). Default `None` (a provider that keeps no record).
    fn staging_record(&self, _bank: Bank) -> Result<Option<StagingRecord>, BankError> {
        Ok(None)
    }

    /// Replace the staging record kept beside `bank`; `None` removes it.
    /// Durable on `Ok`. Default no-op (a provider that keeps no record).
    fn write_staging_record(
        &self,
        _bank: Bank,
        _record: Option<&StagingRecord>,
    ) -> Result<(), BankError> {
        Ok(())
    }

    /// Whether this provider can stage an update in place
    /// ([`Self::stage_in_place`]). The engine asks before it decides how to
    /// treat a manifest, so a provider that answers `true` must not answer
    /// `stage_in_place` with `Unsupported` without reason. Default `false`.
    fn supports_in_place(&self) -> bool {
        false
    }

    /// Stage an update that changes only the identity of what the active bank
    /// already holds — `required` is exactly the active bank's installed parts
    /// — beside the bank's installed firmware, in the same bank: nothing is
    /// copied, nothing activated, no generation, security floor or boot
    /// selection moves, the other bank is not touched. From `Ok` until
    /// [`Self::commit_in_place`] or [`Self::rollback_in_place`],
    /// [`Self::staged_in_place`] answers the staged firmware, the bank's
    /// installed firmware reads as it ([`Self::read_installed`]), and the
    /// component is in trial ([`Self::banks`]); this survives a restart.
    /// `update_id` is the client's update, when known. Default `Unsupported`.
    fn stage_in_place(
        &self,
        identity: FirmwareIdentity,
        required: &[String],
        update_id: Option<&str>,
    ) -> Result<(), BankError> {
        let _ = (identity, required, update_id);
        Err(BankError::Unsupported("staging an update in place".into()))
    }

    /// Make the firmware staged in place the bank's installed firmware. A
    /// provider may update its boot-vector row to name it first, making that
    /// write the commit point. Default `Unsupported`.
    fn commit_in_place(&self) -> Result<(), BankError> {
        Err(BankError::Unsupported(
            "committing an in-place update".into(),
        ))
    }

    /// Drop the firmware staged in place; the bank's installed firmware and
    /// content stay as they were. Default `Unsupported`.
    fn rollback_in_place(&self) -> Result<(), BankError> {
        Err(BankError::Unsupported(
            "rolling back an in-place update".into(),
        ))
    }

    /// The firmware staged in place and awaiting its verdict, `None` when
    /// there is none. Its presence is the durable fact that the component is
    /// in an in-place trial. Default `Ok(None)`.
    fn staged_in_place(&self) -> Result<Option<InstalledFirmware>, BankError> {
        Ok(None)
    }
}
