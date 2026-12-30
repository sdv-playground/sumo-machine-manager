//! `IvdBankProvider` — the IVD/A-B implementation of
//! [`machine_mgr::BankProvider`] for component-mgr bank sets.
//!
//! This is the default `BankProvider`: a signed CBOR IVD manifest living in
//! a bank dir, an optional activator (IFS write / partition swap) for
//! activation, and NV boot-state + the shared boot selector for the A/B +
//! trial + commit/rollback lifecycle. It owns every *bank touch*
//! the OTA engine used to inline — `ComponentBackend` now delegates to it through an
//! `Arc<dyn BankProvider>`.
//!
//! The bodies here were **moved** out of `backend.rs` / `ota.rs` (Phase 0
//! defined the trait; Phase 1 routes the mechanics through it). The engine
//! keeps its own concerns — the flash state machine, the DID cache + identData
//! serving, HSM enrolment arming, the health probe, and session/security.
//!
//! What the provider holds is exactly the state these methods need:
//! `nv`, `bank_set`, the bank-dir layout (`images_dir` + `dir_name`),
//! `single_bank`, `hsm`, `bank_activator`, and `running_bank`. It carries no
//! engine state, so a future host-os / RT provider is a sibling impl, not a
//! fork of the engine.

use std::collections::BTreeMap;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_store::block::BlockDevice;
use nv_store::store::NvStore;
use nv_store::types::{Bank, BankSet};

use machine_mgr::bank_provider::{
    BankContents, BankError, BankProvider, BankSelection, BanksReport, ComponentBanks,
    FirmwareIdentity, InstalledFile, InstalledFirmware, RequiredPart, SelectorRow, StagedPart,
    StagingHandle, StagingRecord,
};
use machine_mgr::{
    HeldBank, HeldBanks, HeldCallContext, HeldContent, HeldContentError, HeldManifest,
    HeldManifestState, HeldParts, HeldReport, ImageEntry, OwnSwitch, ResetKind, SealOutcome,
};

use crate::held_query::{Call, HeldQuery};
use crate::manifest_provider::ManifestProvider;
use crate::ota;

/// How long a component's own report of what it holds is served again before
/// the component is asked anew (an activation drops it at once).
const HELD_REPORT_TTL: Duration = Duration::from_secs(5);

/// How old that report may be when it is served while the component is being
/// asked anew.
const HELD_REPORT_STALE: Duration = Duration::from_secs(30);

/// A component's last answer: what it reports it holds, what that amounts to
/// with its stored manifests verified and, of one with two banks, the bank it
/// runs (`None`: any other, or it could not say).
#[derive(Clone)]
struct HeldAnswer {
    report: Result<HeldReport, HeldContentError>,
    held: Result<HeldBanks, HeldContentError>,
    running: Option<Bank>,
}

#[derive(Default)]
struct HeldReportCache {
    /// The component's last answer and when it was given.
    last: Option<(Instant, HeldAnswer)>,
    /// A caller is asking the component now.
    asking: bool,
    /// How often the last answer was forgotten: an answer asked for before
    /// the latest is not kept.
    forgotten: u64,
}

/// A caller is asking the component; no longer when this is dropped, a panic
/// while its answer is judged included.
struct Asking<'a>(&'a Mutex<HeldReportCache>);

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.lock().expect("held_report poisoned").asking = false;
    }
}

/// The IVD/A-B [`BankProvider`]: signed CBOR manifest in a bank dir, optional
/// activator, NV boot-state + boot selector. Backs VMs, host-os and hsm bank
/// sets.
pub struct IvdBankProvider<D: BlockDevice + Send + 'static> {
    nv: Arc<Mutex<NvStore<D>>>,
    bank_set: BankSet,
    /// The component id this provider's entry in the boot vector is keyed by.
    /// Defaults to `dir_name`; the factory sets it via
    /// [`with_component_id`](Self::with_component_id).
    component_id: String,
    /// Whether this bank set is single-banked (HSM — always bank A, no trial).
    single_bank: bool,
    /// Root under which `<dir_name>/bank_{a,b}` live. `None` for in-memory
    /// test backends — the provider then has no on-disk bank to touch.
    images_dir: Option<PathBuf>,
    /// On-disk dir name for this set (`vm1`, `host-os`, ...), from the
    /// backend's `BankSetSpec`.
    dir_name: String,
    /// HSM provider — the provisioning authority `seal` gates on
    /// (`is_provisioned()`); IVD signing itself goes through `hsm_crypto`.
    hsm: Option<Arc<Mutex<dyn hsm::HsmProvider>>>,
    /// Crypto handle (e.g. the host's shared link-B `LinkBClient`, or a SimHsm)
    /// `seal` uses to sign the IVD manifest via `ivd::sign_bank_crypto`. Required
    /// for sealing a real bank — `seal` errors when it's `None`. The
    /// `is_provisioned()` pre-sign guard stays on `hsm`. Set via
    /// [`with_hsm_crypto`](Self::with_hsm_crypto).
    hsm_crypto: Option<Arc<dyn hsm::HsmCryptoProvider>>,
    /// Activator invoked by `activate()` (RT launcher, IFS write, ...) — runs
    /// before the boot selector is sealed so a failure leaves NV/selector
    /// pointing at the previously-active bank. `None` for VMs whose qvm/process
    /// cycle is the activation.
    bank_activator: Option<Arc<dyn machine_mgr::BankActivator>>,
    /// The bank the ECU is actually running on. Seeded from NV at construction
    /// (NV `active_bank` may differ after install — that's the *next-boot*
    /// bank). The engine keeps its own running-bank for its read paths; this
    /// copy backs only `active_bank()` / `target_bank()` as the **fallback**
    /// when no shared boot selector is injected.
    running_bank: Mutex<Bank>,
    /// The node's shared, signed boot selector — the **write** handle
    /// (`Arc<RwLock<SystemBankManager>>`). When present it is the **PRIMARY**
    /// source for `active_bank()` / `target_bank()` (`running_bank` / NV
    /// `active_bank` are the fallback) AND the OTA write path stages / seals /
    /// commits / rolls it back so it tracks the real bank. `None` for tests and
    /// the inline construction in `backend.rs` (no selector wired), which
    /// preserves the prior NV-only fallback behaviour.
    ///
    /// Held as the full `SharedSystemBankState` (not the read-only
    /// `BootSelector` view) precisely because the OTA path now mutates it:
    /// `activate`/`commit`/`rollback` take a short-lived `.write()` lock. Reads
    /// take a `.read()` lock. Behaviour-preserving by design: the selector
    /// tracks the same bank NV does (dual-write), so a populated selector
    /// yields the same bank the fallback would. A later piece removes the
    /// symlink fallback once the selector is the sole authority.
    selector: Option<machine_mgr::SharedSystemBankState>,
    /// The node's current boot id, recorded in the boot vector's transaction
    /// header when `activate` arms a trial. `None` = unknown (stored as zero).
    node_boot_id: Option<String>,
    /// Whether this component's boot-vector row is the digest of its bank's
    /// manifest (one image, [`hsm::ivd::IVD_MANIFEST_FILE`]) instead of the
    /// manifest's per-file list. Set via
    /// [`with_manifest_row`](Self::with_manifest_row); default off.
    manifest_row: bool,
    /// Built by [`read_only`](Self::read_only): another process owns the
    /// bank, so a read reports what is on disk and finishes nothing (no
    /// [`hsm::ivd::finish_interrupted_commit`]).
    read_only: bool,
    /// The last answer of the component that holds its content itself — an
    /// error too, so a component that is down is not asked on every poll.
    /// Never locked while the component is asked.
    held_report: Mutex<HeldReportCache>,
    /// That component as this provider calls it, each call for a limited time.
    held: Option<HeldQuery>,
    /// Of a component that switches itself: the start-up step
    /// ([`settle_own_trial`](Self::settle_own_trial)) is still to be done. It
    /// has not said yet which bank it runs, or NV could not record it. Locked
    /// while the step is done.
    trial_unsettled: Mutex<bool>,
    /// Verifies the manifests that component stores with its content. Set via
    /// [`with_manifest_provider`](Self::with_manifest_provider).
    manifest_provider: Option<Arc<dyn ManifestProvider>>,
    /// Test seam: fails a single-bank activation at a step boundary.
    #[cfg(test)]
    step_hook: Option<StepHook>,
}

/// The step boundaries of a single-bank activation, in order — where a test
/// injects a cut (`IvdBankProvider::at`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// The staging record is marked activating; the activator has not run.
    Marked,
    /// The activator returned `Ok`; NV not written.
    Activated,
    /// `promote` was called: NV records the install; nothing renamed.
    Promoting,
    /// The live bank is `bank_a.old`; `pending/` not renamed yet.
    Retired,
    /// `pending/` is the live bank; `bank_a.old` still there.
    Installed,
    /// `bank_a.old` removed; the staging record not yet.
    RetiredRemoved,
    /// Not an activation: a component that switches itself has rolled back;
    /// NV not written.
    OwnRolledBack,
}

#[cfg(test)]
pub(crate) type StepHook = Arc<dyn Fn(Step) -> std::io::Result<()> + Send + Sync>;

impl<D: BlockDevice + Send + 'static> IvdBankProvider<D> {
    /// Build a provider from the backend's current state. `running_bank` is
    /// seeded the same way `ComponentBackend::with_options` seeds its own copy:
    /// `Bank::A` for single-bank, else NV `active_bank`.
    ///
    /// `selector` is the node's shared boot selector **write** handle. `Some`
    /// makes it the PRIMARY source for `active_bank()` / `target_bank()` with
    /// the NV/symlink path as fallback, AND the destination the OTA path writes
    /// (`activate` seals, `commit`/`rollback` follow `ota::*`); `None` keeps
    /// today's NV/symlink-only behaviour (the inline construction in
    /// `backend.rs` and all tests pass `None`).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nv: Arc<Mutex<NvStore<D>>>,
        bank_set: BankSet,
        single_bank: bool,
        images_dir: Option<PathBuf>,
        dir_name: String,
        hsm: Option<Arc<Mutex<dyn hsm::HsmProvider>>>,
        bank_activator: Option<Arc<dyn machine_mgr::BankActivator>>,
        selector: Option<machine_mgr::SharedSystemBankState>,
    ) -> Self {
        let provider = Self::unsettled(
            nv,
            bank_set,
            single_bank,
            images_dir,
            dir_name,
            hsm,
            bank_activator,
            selector,
        );
        // Whether the activator's held content also switches itself.
        let switches = provider
            .bank_activator
            .as_ref()
            .and_then(|a| a.held_content())
            .map(|c| c.switch().is_some());
        match switches {
            // The component factory refuses this configuration; here there is
            // no error to return.
            Some(true) if single_bank => tracing::error!(
                component = %provider.component_id,
                "the component switches itself and is configured single-bank — its switch is not \
                 used; configure it with two banks"
            ),
            // Nothing of a component that switches itself is in the boot vector.
            Some(true) => {
                let provider = Self {
                    selector: None,
                    trial_unsettled: Mutex::new(true),
                    ..provider
                };
                if let Some(Err(e)) = provider.own_running_bank() {
                    tracing::warn!(component = %provider.component_id, error = %e, "the bank the component runs is not settled with NV — NV left as it is until the component answers again");
                }
                return provider;
            }
            _ => {}
        }
        provider.settle_pending();
        provider
    }

    /// A provider for a component this process only reads (`updates: false`):
    /// as [`new`](Self::new), with no activator and without the start-up
    /// recovery, so building it changes nothing — another process owns the
    /// bank and may be mid-update. Its reads are pure: an in-place commit the
    /// owner cut between its two renames is reported as the committed record
    /// the files on disk already form (the live manifest with the staged
    /// signature, as [`hsm::ivd::read_manifest_unverified`] pairs them), not
    /// finished. Only its read paths are meant to be driven; the backend
    /// refuses every request that would reach a write path.
    pub fn read_only(
        nv: Arc<Mutex<NvStore<D>>>,
        bank_set: BankSet,
        single_bank: bool,
        images_dir: Option<PathBuf>,
        dir_name: String,
        hsm: Option<Arc<Mutex<dyn hsm::HsmProvider>>>,
        selector: Option<machine_mgr::SharedSystemBankState>,
    ) -> Self {
        Self {
            read_only: true,
            ..Self::unsettled(
                nv,
                bank_set,
                single_bank,
                images_dir,
                dir_name,
                hsm,
                None,
                selector,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn unsettled(
        nv: Arc<Mutex<NvStore<D>>>,
        bank_set: BankSet,
        single_bank: bool,
        images_dir: Option<PathBuf>,
        dir_name: String,
        hsm: Option<Arc<Mutex<dyn hsm::HsmProvider>>>,
        bank_activator: Option<Arc<dyn machine_mgr::BankActivator>>,
        selector: Option<machine_mgr::SharedSystemBankState>,
    ) -> Self {
        let running_bank = if single_bank {
            Bank::A
        } else {
            let nv_guard = nv.lock().unwrap();
            nv_guard
                .read_boot_state()
                .map(|s| s.banks[bank_set.as_index()].active_bank)
                .unwrap_or(Bank::A)
        };
        Self {
            nv,
            bank_set,
            component_id: dir_name.clone(),
            single_bank,
            images_dir,
            dir_name,
            hsm,
            hsm_crypto: None,
            held: bank_activator.as_ref().and_then(HeldQuery::new),
            trial_unsettled: Mutex::new(false),
            bank_activator,
            running_bank: Mutex::new(running_bank),
            selector,
            node_boot_id: None,
            manifest_row: false,
            read_only: false,
            held_report: Mutex::default(),
            manifest_provider: None,
            #[cfg(test)]
            step_hook: None,
        }
    }

    /// Test seam: `hook` sees every step boundary of a single-bank
    /// activation; an `Err` fails the step there.
    #[cfg(test)]
    pub(crate) fn with_step_hook(mut self, hook: StepHook) -> Self {
        self.step_hook = Some(hook);
        self
    }

    /// Test seam: the component's last answer was given `by` earlier.
    #[cfg(test)]
    pub(crate) fn age_held_answer(&self, by: Duration) {
        let mut cache = self.held_report.lock().unwrap();
        cache.last.as_mut().expect("an answer").0 -= by;
    }

    /// Inject the crypto handle (e.g. the host's shared link-B `LinkBClient`, or
    /// a SimHsm) [`seal`](Self::seal) signs the IVD manifest with, via
    /// `ivd::sign_bank_crypto` (its lone `sign` op over `HsmCryptoProvider`); the
    /// `is_provisioned()` pre-sign guard stays on `hsm`. Required for sealing a
    /// real bank — `seal` errors when this is unset. Threaded from
    /// `FactoryDeps::hsm_crypto` by the component factory.
    pub fn with_hsm_crypto(mut self, crypto: Arc<dyn hsm::HsmCryptoProvider>) -> Self {
        self.hsm_crypto = Some(crypto);
        self
    }

    /// The trust anchors the manifests are verified with that a component
    /// holding its content itself stores with it. Without one, every signed
    /// manifest it reports reads as invalid.
    pub fn with_manifest_provider(mut self, provider: Arc<dyn ManifestProvider>) -> Self {
        self.manifest_provider = Some(provider);
        self
    }

    /// How long a component that holds its content itself is waited for when
    /// it is asked what it holds or which bank it runs. Default
    /// [`HELD_STATUS_LIMIT`](machine_mgr::HELD_STATUS_LIMIT), which is also
    /// what the start-up question of [`new`](Self::new) waits, and what the
    /// component takes its own bounds from: a shorter one ends its calls
    /// before it does.
    pub fn with_held_query_limit(mut self, limit: Duration) -> Self {
        if let Some(held) = &mut self.held {
            held.limits.status = limit;
        }
        self
    }

    /// Test seam: how long the component is waited for, per call.
    #[cfg(test)]
    pub(crate) fn with_held_limits(mut self, limits: crate::held_query::Limits) -> Self {
        self.held.as_mut().expect("held content").limits = limits;
        self
    }

    /// The node's current boot id, armed into the boot vector's transaction
    /// header by `activate`. Threaded from `FactoryDeps::node_boot_id`.
    pub fn with_node_boot_id(mut self, id: Option<String>) -> Self {
        self.node_boot_id = id;
        self
    }

    /// Key this provider's boot-vector entry by `id` (the component id).
    pub fn with_component_id(mut self, id: impl Into<String>) -> Self {
        self.component_id = id.into();
        self
    }

    /// Keep the manifest digest as this component's boot-vector row. Default off.
    ///
    /// On: the row is one image, [`hsm::ivd::IVD_MANIFEST_FILE`] with the size
    /// and SHA-256 of the bank's manifest bytes, and it follows the manifest —
    /// `activate` seals it, a disable re-pins it to the sentinel (when no
    /// trial stands), a commit in place pins the staged manifest before its
    /// renames. [`check_manifest_row`] compares a bank with it before launch;
    /// [`settle_manifest_row`](Self::settle_manifest_row) is the start-up step.
    /// What the bank reports (`banks`, identity, SOVD) still comes from the
    /// manifest's per-file list. A component that switches itself has no row.
    pub fn with_manifest_row(mut self, on: bool) -> Self {
        self.manifest_row = on && self.own_switch().is_none();
        self
    }

    /// [`banks`](BankProvider::banks) for a component whose reset kind is
    /// `reset_kind`: a wrapping provider that overrides
    /// [`reset_kind`](BankProvider::reset_kind) reports through this so
    /// `pending_reset` follows its kind, not this provider's activator.
    pub(crate) fn banks_for(&self, reset_kind: ResetKind) -> Option<ComponentBanks> {
        self.banks_with(reset_kind, self.held_answer())
    }

    /// [`banks_for`](Self::banks_for), of `held`, the component's answer.
    fn banks_with(
        &self,
        reset_kind: ResetKind,
        held: Option<HeldAnswer>,
    ) -> Option<ComponentBanks> {
        // Unverified manifest reads only (`read_bank`): this backs a status
        // poll, so it reports what each bank records, never re-hashes payloads.
        // One answer of the component for both, the bank it runs and what it
        // holds: a second could be another.
        let mut active = self.read_bank(match &held {
            Some(answer) if self.own_switch().is_some() => answer
                .running
                .unwrap_or_else(|| self.fallback_target_active()),
            Some(HeldAnswer {
                running: Some(running),
                ..
            }) => *running,
            _ => self.active_bank(),
        });
        // The boot the armed bank was sealed in: for one the manager switches,
        // which still runs the other until the restart, the bank its row names.
        let armed_boot = if self.manager_switched() {
            self.selected_bank()
                .and_then(|bank| self.read_bank(bank).install_boot_id)
        } else {
            active.install_boot_id.clone()
        };
        let inactive = if let Some(held) = held.map(|answer| answer.held) {
            // The component answers for its content, both of its banks; the
            // manifest here only for what the engine knows. No answer: no
            // images, never the manifest's.
            let (running, idle) = match held {
                Ok(held) => (held.active.images, held.inactive),
                Err(_) => (BTreeMap::new(), None),
            };
            active.images = running;
            let other = active.bank.other();
            // The other bank's manifest says which update it holds, unless
            // one is staged there now, which the component does not hold yet.
            let recorded = if !self.single_bank && self.read_staging_record(other).is_none() {
                self.read_bank(other)
            } else {
                BankContents {
                    bank: other,
                    images: BTreeMap::new(),
                    install_boot_id: None,
                    update_id: None,
                    sealed: false,
                }
            };
            // The bank the row names is reported even when the component says
            // nothing about it: the armed update is there, not in `active`.
            let armed = self.manager_switched() && self.selected_bank() == Some(other);
            idle.map(|bank| bank.images)
                .or_else(|| armed.then(BTreeMap::new))
                .map(|images| BankContents { images, ..recorded })
        } else if self.single_bank {
            None
        } else {
            let other = active.bank.other();
            Some(self.read_bank(other))
                .filter(|c| !c.images.is_empty())
                .or_else(|| self.staged_bank(other))
        };
        // With a boot vector attached, trial is structural: this component's
        // booted entry differs from its committed floor. Without one, the NV
        // committed flag for the set.
        let in_trial = match &self.selector {
            Some(sel) => sel
                .read()
                .expect("selector poisoned")
                .component_in_trial(&self.component_id),
            None => self
                .nv
                .lock()
                .ok()
                .and_then(|nv| nv.read_boot_state())
                .is_some_and(|s| !s.banks[self.bank_set.as_index()].committed),
        };
        // A rename staged in place is a trial of its own, owing no reset.
        let staged_in_place = self
            .target_bank_dir(active.bank)
            .is_some_and(|dir| matches!(self.staged_in_dir(&dir), Ok(Some(_))));
        let in_trial = in_trial || staged_in_place;
        // Sealed in the boot the node still runs: the install's reset is owed.
        // Or a verdict rollback discarded a trial the node still runs.
        let pending_reset = (!staged_in_place
            && reset_kind == ResetKind::RequiresEcuReset
            && armed_boot.is_some()
            && armed_boot == self.node_boot_id)
            || self.rollback_restart_owed();
        Some(ComponentBanks {
            active,
            inactive,
            in_trial,
            pending_reset,
        })
    }

    /// Whether a verdict rollback left this component owing the node restart:
    /// its durable reboot-owed bit is set (the rollback kept it) and the boot
    /// vector says the node still runs the trial the rollback discarded
    /// ([`SystemBankManager::rollback_restart_owed`]). Never for a
    /// single-bank component or without a boot vector.
    ///
    /// [`SystemBankManager::rollback_restart_owed`]: machine_mgr::system_bank_state::SystemBankManager::rollback_restart_owed
    fn rollback_restart_owed(&self) -> bool {
        let Some(sel) = self.selector.as_ref().filter(|_| !self.single_bank) else {
            return false;
        };
        sel.read()
            .expect("selector poisoned")
            .rollback_restart_owed(self.node_boot_id.as_deref())
            && self
                .nv
                .lock()
                .ok()
                .and_then(|nv| nv.read_update_session())
                .is_some_and(|s| s.owes(self.bank_set))
    }

    /// The active bank's dir, where an update is staged in place;
    /// `Unsupported` when this provider does not stage in place.
    fn in_place_dir(&self) -> Result<PathBuf, BankError> {
        self.target_bank_dir(self.active_bank())
            .filter(|_| self.supports_in_place())
            .ok_or_else(|| BankError::Unsupported("in-place updates".into()))
    }

    /// The node's current boot id, as given to [`with_node_boot_id`](Self::with_node_boot_id).
    pub fn node_boot_id(&self) -> Option<&str> {
        self.node_boot_id.as_deref()
    }

    /// The images sealed into `bank`, by part name, for its boot-vector entry.
    /// See [`read_bank`](Self::read_bank). With a manifest row, the one entry
    /// naming the live manifest ([`manifest_row_images`]).
    fn sealed_images(&self, bank: Bank) -> BTreeMap<String, ImageEntry> {
        self.sealed_images_in(bank, self.target_bank_dir(bank))
    }

    /// [`sealed_images`](Self::sealed_images) of the manifest in `dir`.
    fn sealed_images_in(&self, bank: Bank, dir: Option<PathBuf>) -> BTreeMap<String, ImageEntry> {
        if self.manifest_row {
            return dir.map(|dir| manifest_row_images(&dir)).unwrap_or_default();
        }
        self.read_bank_in(bank, dir).images
    }

    /// Seal `images` as this component's row on `bank` and commit the boot
    /// vector — stage, seal, commit — under one write lock of the vector, as
    /// [`activate`](BankProvider::activate) seals it (NV is not touched). Both the seal and the commit are proven possible before
    /// the first write. A pin is no update transaction: the seal keeps the
    /// transaction header as it is
    /// ([`SystemBankManager::seal_keeping_header`]). The vector's commit is
    /// global, so [`Pinned::Held`], nothing written, while a trial stands —
    /// the pin would commit it without its verdict. With no trial every other
    /// row is the same in both copies, and the commit leaves it so. No
    /// selector: nothing to pin.
    ///
    /// [`SystemBankManager::seal_keeping_header`]: machine_mgr::system_bank_state::SystemBankManager::seal_keeping_header
    fn pin_row(
        &self,
        bank: Bank,
        images: BTreeMap<String, ImageEntry>,
    ) -> Result<Pinned, BankError> {
        let Some(sel) = &self.selector else {
            return Ok(Pinned::Done);
        };
        let mut g = sel.write().expect("selector poisoned");
        if g.is_trial() {
            return Ok(Pinned::Held("a boot-vector trial stands"));
        }
        let fail = |what: &str, e: machine_mgr::system_bank_state::SelectorError| {
            BankError::Failed(format!(
                "boot-vector row of {} {what}: {e}",
                self.component_id
            ))
        };
        g.check_activate(
            &self.component_id,
            bank,
            images.clone(),
            self.node_boot_id.as_deref(),
        )
        .map_err(|e| fail("cannot be sealed — nothing written", e))?;
        g.check_commit()
            .map_err(|e| fail("cannot be committed — nothing written", e))?;
        g.stage(&self.component_id, bank, images);
        g.seal_keeping_header().map_err(|e| fail("not sealed", e))?;
        // A failure here leaves the row sealed in a trial of its own, which
        // NV does not hold: the next start's seed completes the commit.
        g.commit().map_err(|e| {
            fail(
                "sealed but not committed (the next start completes the commit)",
                e,
            )
        })?;
        tracing::info!(
            component = %self.component_id,
            bank = ?bank,
            generation = g.generation(),
            "boot-vector row pinned and committed"
        );
        Ok(Pinned::Done)
    }

    /// Whether this component's boot-vector row names the manifest staged in
    /// place in `bank_dir`.
    fn row_names_staged(&self, bank_dir: &Path) -> bool {
        let Some(sel) = &self.selector else {
            return false;
        };
        let row = sel
            .read()
            .expect("selector poisoned")
            .entry(&self.component_id)
            .and_then(manifest_row_image);
        matches!(
            (row, hsm::ivd::staged_manifest_digest(bank_dir)),
            (Some(row), Ok(Some((size, sha256)))) if row == ImageEntry { size, sha256 }
        )
    }

    /// Start-up step for a provider with a manifest row
    /// ([`with_manifest_row`](Self::with_manifest_row)); a no-op otherwise.
    /// Run once when the provider is built, before anything launches.
    ///
    /// Nothing while a trial stands. Otherwise, by what
    /// [`check_manifest_row`] says of the active bank:
    /// - `Staged` — an in-place commit cut after its vector commit: its
    ///   renames are finished;
    /// - `Unpinned` with an old-shape row (a missing row is left to the
    ///   start-up seed), or `Disabled` with a row that names another
    ///   manifest: the live manifest's signature is
    ///   verified and its digest pinned; a manifest that does not verify
    ///   leaves the row as it is;
    /// - `Live`: nothing; a mismatch is left for the launch gate to refuse.
    ///
    /// Every failure is logged and `Ok`: the launch gate decides on the bank.
    pub fn settle_manifest_row(&self) -> Result<(), BankError> {
        let Some(sel) = self.selector.as_ref().filter(|_| self.manifest_row) else {
            return Ok(());
        };
        let bank = self.active_bank();
        let Some(dir) = self.target_bank_dir(bank) else {
            return Ok(());
        };
        let row = {
            let g = sel.read().expect("selector poisoned");
            if g.is_trial() {
                tracing::info!(component = %self.component_id, "manifest row not settled: a trial stands");
                return Ok(());
            }
            g.entry(&self.component_id).cloned()
        };
        let state = match check_manifest_row(row.as_ref(), &dir) {
            Ok(state) => state,
            Err(ManifestRowError::Mismatch { row, manifest }) => {
                tracing::warn!(
                    component = %self.component_id,
                    row = %hex::encode(row),
                    manifest = %hex::encode(manifest),
                    "manifest row names another manifest — left for the launch gate"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::info!(component = %self.component_id, error = %e, "manifest row not settled");
                return Ok(());
            }
        };
        let pin = match state {
            ManifestRow::Live => false,
            ManifestRow::Staged => {
                match hsm::ivd::commit_staged(&dir) {
                    Ok(_) => tracing::warn!(
                        component = %self.component_id,
                        bank_dir = %dir.display(),
                        "commit in place cut after its boot-vector commit — finished"
                    ),
                    Err(e) => tracing::error!(
                        component = %self.component_id,
                        error = %e,
                        "commit in place cut after its boot-vector commit could not be finished"
                    ),
                }
                false
            }
            // A missing row is the start-up seed's to add, at the bank NV
            // names; only an existing row is converted.
            ManifestRow::Unpinned => row.is_some(),
            ManifestRow::Disabled => {
                let live = manifest_row_images(&dir);
                row.as_ref().and_then(manifest_row_image)
                    != live.get(hsm::ivd::IVD_MANIFEST_FILE).copied()
            }
        };
        if !pin {
            return Ok(());
        }
        let verified = match self.hsm_crypto.as_ref() {
            Some(crypto) => hsm::ivd::read_manifest_verified(crypto.as_ref(), &dir)
                .map_err(|e| e.to_string())
                .and_then(|m| {
                    (state != ManifestRow::Disabled || hsm::ivd::is_disabled_manifest(&m))
                        .then_some(())
                        .ok_or_else(|| "the manifest changed while it was read".to_string())
                }),
            None => Err("no HSM crypto handle to verify with".to_string()),
        };
        if let Err(e) = verified {
            tracing::warn!(
                component = %self.component_id,
                bank_dir = %dir.display(),
                error = %e,
                "manifest does not verify — boot-vector row left as it is"
            );
            return Ok(());
        }
        match self.pin_row(bank, manifest_row_images(&dir)) {
            Ok(Pinned::Done) => {}
            Ok(Pinned::Held(why)) => {
                tracing::info!(component = %self.component_id, reason = why, "manifest row not settled")
            }
            Err(e) => {
                tracing::warn!(component = %self.component_id, error = %e, "manifest row not settled")
            }
        }
        Ok(())
    }

    /// Whether [`activate`](BankProvider::activate) of `bank` can seal the
    /// boot vector now (see [`SystemBankManager::check_activate`]). Writes
    /// nothing; `Ok` without a selector. Run before any step the seal must
    /// follow and that cannot be undone.
    ///
    /// [`SystemBankManager::check_activate`]: machine_mgr::system_bank_state::SystemBankManager::check_activate
    pub(crate) fn check_activate(&self, bank: Bank) -> Result<(), BankError> {
        self.check_activate_images(bank, self.sealed_images(bank))
    }

    /// [`check_activate`](Self::check_activate) for a row of `images`.
    fn check_activate_images(
        &self,
        bank: Bank,
        images: BTreeMap<String, ImageEntry>,
    ) -> Result<(), BankError> {
        let Some(sel) = &self.selector else {
            return Ok(());
        };
        sel.read()
            .expect("selector poisoned")
            .check_activate(
                &self.component_id,
                bank,
                images,
                self.node_boot_id.as_deref(),
            )
            .map_err(|e| {
                BankError::Failed(format!(
                    "boot-vector activate cannot run — nothing activated: {e}"
                ))
            })
    }

    /// What `bank`'s signed manifest records, for its boot-vector entry and
    /// the [`banks`](BankProvider::banks) status report: each image's size +
    /// SHA-256 and the node boot id the bank was sealed in (read without an
    /// HSM check, like [`read_installed`](BankProvider::read_installed), which
    /// carries no size). The disable record is not an image. Empty images and
    /// no boot id when the bank has no readable manifest (in-memory test
    /// backends, a never-flashed bank). A manifest staged in place is the one
    /// read (see [`served_manifest`](Self::served_manifest)).
    fn read_bank(&self, bank: Bank) -> BankContents {
        self.read_bank_in(bank, self.target_bank_dir(bank))
    }

    /// [`read_bank`](Self::read_bank) of the manifest in `dir`.
    fn read_bank_in(&self, bank: Bank, dir: Option<PathBuf>) -> BankContents {
        let manifest = dir
            .ok_or_else(|| "no bank dir".to_string())
            .and_then(|dir| self.served_manifest(&dir).map_err(|e| e.to_string()));
        match manifest {
            Ok(vm) => BankContents {
                bank,
                images: vm
                    .manifest
                    .files
                    .iter()
                    .filter(|f| !hsm::ivd::is_disabled_record(f))
                    .map(|f| {
                        let mut sha256 = [0u8; 32];
                        let n = f.sha256.len().min(32);
                        sha256[..n].copy_from_slice(&f.sha256[..n]);
                        (
                            f.relative_path.clone(),
                            ImageEntry {
                                size: f.size,
                                sha256,
                            },
                        )
                    })
                    .collect(),
                install_boot_id: vm.manifest.install_boot_id,
                update_id: vm.manifest.update_id,
                sealed: true,
            },
            Err(e) => {
                tracing::debug!(
                    component = %self.component_id,
                    bank = ?bank,
                    error = %e,
                    "no sealed manifest — no images recorded for this bank"
                );
                BankContents {
                    bank,
                    images: BTreeMap::new(),
                    install_boot_id: None,
                    update_id: None,
                    sealed: false,
                }
            }
        }
    }

    /// What `bank`'s staging record says it holds toward an update not yet
    /// sealed: each verified part, and the update id when known. `None`
    /// without a record.
    fn staged_bank(&self, bank: Bank) -> Option<BankContents> {
        let record = self.read_staging_record(bank)?;
        let images = record
            .parts
            .iter()
            .filter_map(|p| {
                let sha256 = <[u8; 32]>::try_from(hex::decode(&p.sha256).ok()?).ok()?;
                Some((
                    p.name.clone(),
                    ImageEntry {
                        size: p.size,
                        sha256,
                    },
                ))
            })
            .collect();
        Some(BankContents {
            bank,
            images,
            install_boot_id: None,
            update_id: record.update_id,
            sealed: false,
        })
    }

    /// The set dir under `images_dir` — the one holding `bank_a/` and
    /// `bank_b/`. `None` when no images_dir is configured.
    fn set_dir(&self) -> Option<PathBuf> {
        self.images_dir
            .as_ref()
            .map(|images_dir| images_dir.join(&self.dir_name))
    }

    /// Where `bank`'s staging record lives: `<set>/staging-<bank>.cbor`,
    /// beside the bank, never inside it — the IVD signer attests every file
    /// in the bank dir.
    fn staging_record_path(&self, bank: Bank) -> Option<PathBuf> {
        self.set_dir().map(|set| staging_record_path(&set, bank))
    }

    /// The staging record for `bank`; an unreadable or undecodable record
    /// reads as absent (with a warn) — the next manifest rebuilds it.
    fn read_staging_record(&self, bank: Bank) -> Option<StagingRecord> {
        let path = self.staging_record_path(bank)?;
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "staging record unreadable — treated as absent");
                return None;
            }
        };
        match ciborium::from_reader::<StagingRecord, _>(bytes.as_slice()) {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "staging record undecodable — treated as absent");
                None
            }
        }
    }

    /// Remove the uploaded manifest kept for `bank`
    /// ([`keep_manifest`](BankProvider::keep_manifest)), if any. Gone before
    /// the staging record or the parts it belongs to are, so it is never found
    /// beside another update's.
    fn drop_kept_manifest(&self, bank: Bank) -> Result<(), BankError> {
        let Some(set) = self.set_dir() else {
            return Ok(());
        };
        match std::fs::remove_file(kept_manifest_path(&set, bank)) {
            Ok(()) => Ok(sync_dir(&set)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The uploaded manifest a component that holds its content itself is
    /// given with the update staged for `bank`; `None` for any other
    /// component, and when no manifest upload staged the update. An error for
    /// a staged update whose manifest is not there: it was staged by a version
    /// that did not keep it.
    fn manifest_to_store(&self, bank: Bank) -> Result<Option<Vec<u8>>, BankError> {
        let Some(set) = self.set_dir().filter(|_| self.held_content().is_some()) else {
            return Ok(None);
        };
        match std::fs::read(kept_manifest_path(&set, bank)) {
            Ok(manifest) => Ok(Some(manifest)),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && self.read_staging_record(bank).is_none() =>
            {
                tracing::warn!(component = %self.component_id, bank = ?bank, "activated without an uploaded manifest — none is stored with the content");
                Ok(None)
            }
            Err(e) => Err(BankError::Failed(format!(
                "the manifest of the staged update cannot be read ({e}) — nothing activated; send \
                 the manifest again"
            ))),
        }
    }

    /// Run the activator on `dir`, then have a component that holds its
    /// content itself store `manifest` with it.
    fn write_content(&self, dir: &Path, manifest: Option<&[u8]>) -> Result<(), String> {
        let Some(activator) = &self.bank_activator else {
            return Ok(());
        };
        activator.activate(dir).map_err(|e| e.to_string())?;
        match (manifest, self.held_content()) {
            (Some(manifest), Some(content)) => content
                .store_manifest(manifest, HeldCallContext::UNLIMITED)
                .map_err(|e| format!("manifest not stored: {e}")),
            _ => Ok(()),
        }
    }

    /// Replace (`Some`) or remove (`None`) the staging record for `bank`:
    /// written to a temp file, renamed over the record, then the set dir
    /// fsync'd, so a power cut leaves the old record or the new one. The
    /// uploaded manifest kept with the record goes with it.
    fn store_staging_record(
        &self,
        bank: Bank,
        record: Option<&StagingRecord>,
    ) -> Result<(), BankError> {
        let Some(path) = self.staging_record_path(bank) else {
            return Ok(());
        };
        let dir = path
            .parent()
            .expect("record path has a parent")
            .to_path_buf();
        match record {
            Some(record) => {
                use std::io::Write;
                let mut bytes = Vec::new();
                ciborium::into_writer(record, &mut bytes)
                    .map_err(|e| BankError::Failed(format!("encode staging record: {e}")))?;
                std::fs::create_dir_all(&dir)?;
                let tmp = staging_record_tmp_path(&path);
                let written = std::fs::File::create(&tmp)
                    .and_then(|mut f| {
                        f.write_all(&bytes)?;
                        f.sync_all()
                    })
                    .and_then(|()| std::fs::rename(&tmp, &path));
                if let Err(e) = written {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
            }
            None => {
                self.drop_kept_manifest(bank)?;
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if let Err(e) = std::fs::File::open(&dir).and_then(|d| d.sync_all()) {
            tracing::debug!(dir = %dir.display(), error = %e, "staging record dir fsync skipped");
        }
        Ok(())
    }

    /// Path of the target bank directory under `images_dir`. `None` when no
    /// images_dir is configured (tests / in-memory only). Exposed because the
    /// engine's streaming pipeline writes payloads to `target_bank_dir/<name>`
    /// directly (it owns the decrypt/decompress/hash stages).
    ///
    /// Always the bank itself: a single-bank component's install is staged
    /// in `<set>/pending/`, beside it.
    pub fn target_bank_dir(&self, target: Bank) -> Option<PathBuf> {
        self.images_dir
            .as_ref()
            .map(|images_dir| images_dir.join(&self.dir_name).join(bank_dir_name(target)))
    }

    /// Where an install into `bank` is staged and sealed: the bank dir for an
    /// A/B component (its target is the idle bank), `<set>/pending/` for a
    /// single-bank one, whose only bank is live — the staged update becomes
    /// the bank only when its activation is recorded
    /// ([`promote`](BankProvider::promote)).
    fn write_dir(&self, bank: Bank) -> Option<PathBuf> {
        if self.single_bank {
            self.set_dir().map(|set| set.join(PENDING_DIR))
        } else {
            self.target_bank_dir(bank)
        }
    }

    /// The booted bank from the **fallback** source used by `active_bank()`
    /// when no boot selector is injected: the `running_bank` copy seeded from
    /// NV at construction (only changes on `ecu_reset`). Unchanged from the
    /// pre-selector behaviour.
    fn fallback_active_bank(&self) -> Bank {
        *self.running_bank.lock().expect("running_bank poisoned")
    }

    /// The booted bank from the **fallback** source used by `target_bank()`
    /// when no boot selector is injected: NV `active_bank` (the *next-boot*
    /// bank), defaulting to `Bank::A` on a missing/unreadable boot state
    /// (first-ever flash). The boot selector is the authority when injected;
    /// this NV read is purely the un-injected fallback. Single-bank is handled
    /// by the caller (always targets `Bank::A`).
    fn fallback_target_active(&self) -> Bank {
        let nv = match self.nv.lock() {
            Ok(nv) => nv,
            Err(_) => return Bank::A,
        };
        nv.read_boot_state()
            .map(|s| s.banks[self.bank_set.as_index()].active_bank)
            .unwrap_or(Bank::A)
    }

    /// The bank a [`rollback`](BankProvider::rollback) will land on: the sibling
    /// of NV `active_bank`, read from the SAME boot state `ota::rollback` reads
    /// and swaps — never `active_bank()` (the selector / the `running_bank` copy
    /// cached at construction), which after an activate-without-reboot names a
    /// different bank. It fails exactly as the `rollback` it precedes would —
    /// same error for a missing boot state and for a committed set with no
    /// trial to discard. [`rollback`](BankProvider::rollback) relies on it as
    /// the NV precondition, checked before anything is written.
    pub fn rollback_target(&self) -> Result<Bank, BankError> {
        let nv = self
            .nv
            .lock()
            .map_err(|_| BankError::Failed("nv lock poisoned".into()))?;
        let state = nv
            .read_boot_state()
            .ok_or_else(|| BankError::Failed(ota::OtaError::NoBootState.to_string()))?;
        let bank = &state.banks[self.bank_set.as_index()];
        // Mirror `ota::rollback`'s precondition: a committed set has no trial to
        // discard. Refusing HERE — before the caller acts on the target — means
        // a refused rollback is refused with nothing done, and the error is the
        // one `rollback` itself would have returned.
        if bank.committed {
            return Err(BankError::Failed(ota::OtaError::NotInTrial.to_string()));
        }
        Ok(bank.active_bank.other())
    }

    /// Wipe the target bank dir (frees ~1 image worth of space) and remove any
    /// orphaned staged files left in `images_dir` root by previous flashes. A
    /// single-bank provider wipes its pending dir (`<set>/pending/`);
    /// the live bank is not touched.
    /// `pub` so the engine's thin `prepare_target_bank_dir` delegator (which a
    /// couple of call sites use directly, separately from the bundled
    /// `prepare_target`) can reach it.
    pub fn prepare_target_bank_dir(&self, target: Bank) -> Result<(), BankError> {
        self.prune_bank_dir(target, &[])
    }

    /// Where payloads stage for `bank` before their part is known:
    /// `<set>/staging/<bank>/`, beside the bank so a commit is a rename.
    fn staging_dir(&self, bank: Bank) -> Option<PathBuf> {
        self.set_dir()
            .map(|set| set.join(STAGING_DIR).join(bank_dir_name(bank)))
    }

    /// Record, durably, that the install `dir` was just sealed for (`bank`, or
    /// its `pending/`) is made under held content: the digest of its manifest
    /// in [`held_marker_path`]. The installed update of `bank` keeps its own
    /// entry, so both stand until the promotion.
    pub(crate) fn mark_held_install(&self, bank: Bank, dir: &Path) -> Result<(), BankError> {
        let Some(set) = self.set_dir() else {
            return Ok(());
        };
        let digest = |dir: &Path| hsm::ivd::manifest_digest(dir).map(|(_, sha)| hex::encode(sha));
        let sealed =
            digest(dir).map_err(|e| BankError::Failed(format!("mark held install: {e}")))?;
        let mut marker = format!("{sealed}\n");
        if let Some(live) = self
            .target_bank_dir(bank)
            .filter(|live| live != dir && self.is_held_install(bank))
            .and_then(|live| digest(&live).ok())
        {
            marker.push_str(&format!("{live}\n"));
        }
        Ok(replace_file(
            &held_marker_path(&set, bank),
            marker.as_bytes(),
        )?)
    }

    /// Whether the update installed in `bank` was sealed under held content
    /// ([`mark_held_install`](Self::mark_held_install)): the marker names its
    /// manifest. `false` for one installed before the component opted in, and
    /// for a factory bank.
    fn is_held_install(&self, bank: Bank) -> bool {
        let (Some(set), Some(live)) = (self.set_dir(), self.target_bank_dir(bank)) else {
            return false;
        };
        let marker = match std::fs::read_to_string(held_marker_path(&set, bank)) {
            Ok(marker) => marker,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(e) => {
                tracing::warn!(component = %self.component_id, bank = ?bank, error = %e, "held-install marker unreadable — treated as absent");
                return false;
            }
        };
        hsm::ivd::manifest_digest(&live)
            .is_ok_and(|(_, sha)| marker.lines().any(|line| line == hex::encode(sha)))
    }

    /// A component that holds its content itself needs the payload files only
    /// until its activation is installed: remove from `bank`, the one it now
    /// runs, the files its manifest names, keeping manifest and signature.
    /// Repeatable: run after every promotion (or switch) and at start, so a
    /// cut (or a file that could not be removed, logged) is made up for. Any
    /// other component, or a bank not installed under held content
    /// ([`is_held_install`](Self::is_held_install)): nothing.
    fn drop_held_payloads(&self, bank: Bank) {
        let Some(live) = self
            .target_bank_dir(bank)
            .filter(|_| self.held_content().is_some() && self.is_held_install(bank))
        else {
            return;
        };
        let Ok(installed) = hsm::ivd::read_manifest_unverified(&live) else {
            return;
        };
        let files = &installed.manifest.files;
        for f in files.iter().filter(|f| !hsm::ivd::is_disabled_record(f)) {
            let path = match removable_payload(&live, &f.relative_path) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(e) => {
                    tracing::error!(component = %self.component_id, file = %f.relative_path, error = %e, "inventory entry not removed");
                    continue;
                }
            };
            match std::fs::remove_file(path) {
                Ok(()) => {
                    tracing::info!(component = %self.component_id, file = %f.relative_path, "payload removed — the component holds it")
                }
                Err(e) => {
                    tracing::warn!(component = %self.component_id, file = %f.relative_path, error = %e, "payload not removed — the next start retries")
                }
            }
        }
    }

    /// Remove `bank`'s staging dir — torn uploads a crash left behind, or
    /// leftovers once the bank is sealed. Best-effort.
    fn clear_staging_dir(&self, bank: Bank) {
        let Some(dir) = self.staging_dir(bank) else {
            return;
        };
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => tracing::info!(dir = %dir.display(), "staging leftovers removed"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(dir = %dir.display(), error = %e, "staging leftovers not removed")
            }
        }
    }

    /// The update id `bank`'s staging record names — what its seal carries
    /// into the signed manifest.
    pub(crate) fn staged_update_id(&self, bank: Bank) -> Option<String> {
        self.read_staging_record(bank).and_then(|r| r.update_id)
    }

    /// The bank is sealed: its staging record is marked `sealed`, with the
    /// sealed manifest's images as its parts (the seal may have settled parts
    /// the stream did not ship), and the staging leftovers go. The record
    /// stays until the bank is activated — it is what makes the update
    /// prepared. Best-effort — a record left unmarked names parts the next
    /// manifest re-verifies anyway.
    pub(crate) fn seal_staging(&self, bank: Bank) {
        if let Some(mut record) = self.read_staging_record(bank) {
            record.sealed = true;
            record.parts = self
                .read_bank_in(bank, self.write_dir(bank))
                .images
                .into_iter()
                .map(|(name, img)| StagedPart {
                    name,
                    size: img.size,
                    sha256: hex::encode(img.sha256),
                })
                .collect();
            if let Err(e) = self.store_staging_record(bank, Some(&record)) {
                tracing::warn!(bank = ?bank, error = %e, "staging record not marked sealed");
            }
        }
        self.clear_staging_dir(bank);
    }

    /// [`prepare_target_bank_dir`](Self::prepare_target_bank_dir) that keeps
    /// the regular files named in `keep`, and removes torn staging leftovers.
    fn prune_bank_dir(&self, target: Bank, keep: &[String]) -> Result<(), BankError> {
        let Some(images_dir) = self.images_dir.as_ref() else {
            return Ok(());
        };
        self.clear_staging_dir(target);
        let set_name = &self.dir_name;
        let bank_dir = self.write_dir(target).expect("images_dir is set");
        if self.single_bank {
            // A staged update whose activation NV recorded is installed before
            // anything replaces it — NV is never left ahead of the live bank.
            // The parts the caller keeps were verified in `pending/`; if it
            // just became the live bank they are copied back.
            let set = self.set_dir().expect("images_dir is set");
            if self.settle_promotion(&set)? {
                let live = set.join(bank_dir_name(target));
                std::fs::create_dir_all(&bank_dir)?;
                for name in keep {
                    if live.join(name).is_file() {
                        std::fs::copy(live.join(name), bank_dir.join(name))?;
                    }
                }
                self.drop_held_payloads(target);
            }
        }
        self.drop_kept_manifest(target)?;
        std::fs::create_dir_all(&bank_dir).map_err(|e| {
            BankError::Failed(format!("create bank dir {}: {e}", bank_dir.display()))
        })?;
        let mut cleared = 0usize;
        if let Ok(entries) = std::fs::read_dir(&bank_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    // A part the staging record proves (re-verified by the
                    // engine): kept, so the update resumes instead of
                    // re-sending it.
                    if path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| keep.iter().any(|k| k == n))
                    {
                        continue;
                    }
                    if let Err(e) = std::fs::remove_file(&path) {
                        tracing::warn!("failed to clear {}: {e}", path.display());
                    } else {
                        cleared += 1;
                    }
                }
            }
        }
        tracing::info!(
            target = %bank_dir.display(),
            cleared,
            kept = keep.len(),
            "prepared target bank dir for {set_name}"
        );

        // Wipe legacy staged files in images_dir root (pre-refactor layout).
        for suffix in &[
            "staged.img",
            "kernel-staged.img",
            "config-staged.yaml",
            "qvm-config-staged.conf",
        ] {
            let p = images_dir.join(format!("{set_name}-{suffix}"));
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        // And any pre-refactor compressed-input scratch tmps.
        for n in 0..16 {
            let p = images_dir.join(format!("{set_name}-upload-{n}.tmp"));
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        Ok(())
    }

    /// Settle the parts `required` by the manifest being sealed: the ones the
    /// streaming step didn't ship are copied from the active bank, so a partial
    /// OTA ends with a complete target bank. Runs AFTER streaming finishes and
    /// BEFORE IVD signing so the signature covers the final bank contents.
    /// Files outside `required` are NEVER copied — they belong to a different
    /// manifest. `pub` so the engine's `seed_target_from_active` delegator (used
    /// directly by `bank_seed_integration_tests`) can reach it; `seal` also
    /// calls it just before signing.
    pub fn seed_target_from_active(
        &self,
        target: Bank,
        required: &[String],
    ) -> Result<(), BankError> {
        // A component that holds its content itself has no files here to copy.
        if self.single_bank || self.held_content().is_some() {
            return Ok(());
        }
        let Some(images_dir) = self.images_dir.as_ref() else {
            return Ok(());
        };

        let active = {
            let nv = self
                .nv
                .lock()
                .map_err(|_| BankError::Failed("nv lock".into()))?;
            let state = nv
                .read_boot_state()
                .ok_or_else(|| BankError::Failed("no boot state".into()))?;
            state.banks[self.bank_set.as_index()].active_bank
        };

        if active == target {
            // Defensive — target_bank is always active.other(); never self-seed.
            return Ok(());
        }

        let set_name = &self.dir_name;
        let source_dir = images_dir.join(set_name).join(bank_dir_name(active));
        let target_dir = images_dir.join(set_name).join(bank_dir_name(target));

        match crate::bank_seed::seed_missing_files(&source_dir, &target_dir, required) {
            Ok(outcome) => {
                if let Some(example) = outcome.foreign.first() {
                    // Cross-channel leftovers: the active bank was built from a
                    // manifest declaring other parts. Visible, never copied.
                    tracing::info!(
                        source = %source_dir.display(),
                        count = outcome.foreign.len(),
                        example = %example,
                        "bank seed: active bank holds files this manifest does not declare — left untouched"
                    );
                }
                if outcome.copied.is_empty() {
                    tracing::debug!(
                        target = %target_dir.display(),
                        source = %source_dir.display(),
                        required = required.len(),
                        "bank seed: no files copied (every declared part was shipped)"
                    );
                } else {
                    tracing::info!(
                        target = %target_dir.display(),
                        source = %source_dir.display(),
                        count = outcome.copied.len(),
                        paths = ?outcome.copied,
                        "bank seed: reused declared parts the stream didn't ship"
                    );
                }
                Ok(())
            }
            Err(e) => {
                tracing::error!(
                    target = %target_dir.display(),
                    source = %source_dir.display(),
                    error = %e,
                    "bank seed failed — refusing to sign/activate a partial bank"
                );
                Err(BankError::Failed(format!(
                    "bank seed from {} to {}: {e}",
                    source_dir.display(),
                    target_dir.display()
                )))
            }
        }
    }

    /// Record the activation of `bank` in the boot selector (the boot
    /// authority): stage this component's row and seal it. `Ok(true)` when a
    /// node arming holds the seal (the row is staged, the arming seals it).
    /// No selector: nothing written (warned).
    fn seal_row(&self, bank: Bank) -> Result<bool, BankError> {
        if let Some(sel) = &self.selector {
            let images = self.sealed_images(bank);
            let mut g = sel.write().expect("selector poisoned");
            g.stage(&self.component_id, bank, images);
            // Boot-vector (selector PRIMARY) write is the load-bearing step that makes
            // the just-activated bank the one the node boots. It was previously silent
            // — a skipped/failed seal left the selector missing this component's slot,
            // so on the next boot the VM/host defaulted to an empty bank and never
            // launched (no way to tell from the log). Log EVERY seal with the outcome
            // so a missing boot-vector write is diagnosable. A failed write fails the
            // activation, so the caller never arms NV for a bank the boot vector
            // does not name.
            match g.seal(self.node_boot_id.as_deref()) {
                // A node arming holds the seal: the row is staged, the arming
                // seals every member's row at once. The staging record stays
                // until then (`settle_armed`), so a failed arming leaves this
                // update prepared.
                Ok(SealOutcome::Held) => {
                    tracing::info!(
                        slot = self.bank_set.as_index(),
                        label = %self.dir_name,
                        bank_set = ?self.bank_set,
                        bank = ?bank,
                        "boot-vector row staged — the node arming seals it"
                    );
                    return Ok(true);
                }
                Ok(SealOutcome::Written) => tracing::info!(
                    slot = self.bank_set.as_index(),
                    label = %self.dir_name,
                    bank_set = ?self.bank_set,
                    bank = ?bank,
                    wrote = true,
                    generation = g.generation(),
                    is_trial = g.is_trial(),
                    "boot-vector write: sealed selector PRIMARY for the activated bank"
                ),
                Ok(SealOutcome::Nothing) => tracing::warn!(
                    slot = self.bank_set.as_index(),
                    label = %self.dir_name,
                    bank_set = ?self.bank_set,
                    bank = ?bank,
                    wrote = false,
                    generation = g.generation(),
                    is_trial = g.is_trial(),
                    "boot-vector NOT written — nothing staged at seal"
                ),
                Err(e) => {
                    return Err(BankError::Failed(format!(
                        "boot-vector write failed for {}: {e}",
                        self.dir_name
                    )))
                }
            }
        } else {
            tracing::warn!(
                slot = self.bank_set.as_index(),
                label = %self.dir_name,
                bank_set = ?self.bank_set,
                bank = ?bank,
                "boot-vector NOT written — no selector wired to this provider (the activated \
                 bank will not be reflected in the boot selector)"
            );
        }
        Ok(false)
    }

    /// Single-bank `activate`: the update staged in `pending` is made durable
    /// — every file in it and the dir itself fsync'd — then marked activating
    /// in its staging record, durably (a failed fsync of the set dir refuses
    /// the activation), and the activator runs on `pending`. NV, the boot
    /// selector and the live bank are not touched: the engine records the
    /// install in NV and then calls [`promote`](BankProvider::promote). An
    /// activator that fails leaves the mark: the update stays staged, and a
    /// record marked activating while no activation runs is one that did not
    /// complete.
    fn activate_pending(&self, bank: Bank, pending: &Path) -> Result<ResetKind, BankError> {
        self.check_activate_images(
            bank,
            self.sealed_images_in(bank, Some(pending.to_path_buf())),
        )?;
        // Sealed for the install NV records next (its gen + 1, 1 on a first
        // install); any other gen is stale — it would be installed at a gen
        // NV does not hold. Refused: a new manifest stages it again.
        if let Ok(staged) = hsm::ivd::read_manifest_unverified(pending) {
            let next = self.nv_gen()?.unwrap_or(0) + 1;
            if staged.manifest.gen != next {
                return Err(BankError::Failed(format!(
                    "{}: the staged update is sealed at gen {} and NV's next is {next} — stale; \
                     send the update again",
                    self.dir_name, staged.manifest.gen
                )));
            }
        }
        let manifest = self.manifest_to_store(bank)?;
        sync_dir_files(pending)?;
        let mut record = self.read_staging_record(bank).unwrap_or_else(|| {
            // Staged without a record (the legacy envelope path): what the
            // pending dir holds, as the seal recorded it.
            let images = self.read_bank_in(bank, Some(pending.to_path_buf()));
            StagingRecord {
                version: StagingRecord::VERSION,
                update_id: None,
                node_boot_id: self.node_boot_id.clone(),
                started_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                parts: images
                    .images
                    .into_iter()
                    .map(|(name, img)| StagedPart {
                        name,
                        size: img.size,
                        sha256: hex::encode(img.sha256),
                    })
                    .collect(),
                held: Vec::new(),
                sealed: images.sealed,
                activating: false,
            }
        });
        record.activating = true;
        self.store_staging_record(bank, Some(&record))?;
        if let Some(set) = pending.parent() {
            sync_dir(set)?;
        }
        self.at(Step::Marked)?;
        let activated = self.write_content(pending, manifest.as_deref());
        // Whatever it did, what the component holds may have changed.
        self.forget_held_answer();
        activated.map_err(|e| {
            tracing::error!(
                component = %self.component_id,
                pending = %pending.display(),
                error = %e,
                "activator failed — the staged update stays staged, the installed one stays"
            );
            BankError::Failed(format!("bank activation failed: {e}"))
        })?;
        self.at(Step::Activated)?;
        tracing::info!(
            component = %self.component_id,
            pending = %pending.display(),
            "staged update activated — awaiting its NV record"
        );
        Ok(self.reset_kind())
    }

    /// Make the staged update in `<set>/pending/` the live bank: rename the
    /// live bank to `bank_a.old`, `pending` to the live bank, fsync the set
    /// dir after each rename, remove `bank_a.old`. Every step is idempotent
    /// and resumes a promotion a power cut stopped at any point; at each point
    /// the old bank is whole (as the live bank or `bank_a.old`) until the new
    /// one is the live bank. Run only once the activation is recorded in NV —
    /// a `bank_a.old` beside a live bank is then the leftover of this
    /// promotion, and removed.
    fn promote_pending(&self, set: &Path) -> std::io::Result<()> {
        let live = set.join(bank_dir_name(Bank::A));
        let retired = set.join(RETIRED_DIR);
        let pending = set.join(PENDING_DIR);
        if pending.is_dir() {
            if live.is_dir() {
                if retired.exists() {
                    std::fs::remove_dir_all(&retired)?;
                }
                std::fs::rename(&live, &retired)?;
                sync_dir(set)?;
                self.at(Step::Retired)?;
            }
            std::fs::rename(&pending, &live)?;
            sync_dir(set)?;
            self.at(Step::Installed)?;
        } else if !live.is_dir() && retired.is_dir() {
            // Not reachable through the steps above (`pending` goes only by
            // becoming the live bank); kept so no state loses the old bank.
            std::fs::rename(&retired, &live)?;
            sync_dir(set)?;
        }
        if retired.exists() {
            std::fs::remove_dir_all(&retired)?;
            sync_dir(set)?;
            self.at(Step::RetiredRemoved)?;
        }
        Ok(())
    }

    /// Start-up recovery of a single-bank component's staged update, run when
    /// the provider is built: [`settle_promotion`](Self::settle_promotion),
    /// then a staging record left by the older layout. Failures are logged.
    ///
    /// A record not marked activating without `pending/` was written by a
    /// version that staged into the live bank. The half-staged update is
    /// discarded — the record goes, the client sends the update again — and
    /// the live bank's record is judged on its own:
    /// - a file it lists is missing or does not hash to it: the record is
    ///   untrue — removed, the bank reads `NotInstalled`;
    /// - all intact and its gen above NV's: never activated — removed;
    /// - all intact and its gen not above NV's: kept;
    /// - all intact and NV's gen unknown (no fw meta, or NV unusable): kept,
    ///   warned — NV cannot vouch for it, and a fielded unit's good record
    ///   is not removed for that.
    fn settle_pending(&self) {
        let Some(set) = self.set_dir().filter(|_| self.single_bank) else {
            return;
        };
        if let Err(e) = self.settle_promotion(&set) {
            tracing::error!(component = %self.component_id, error = %e, "single-bank staged update not settled");
        }
        if !set.join(PENDING_DIR).is_dir()
            && self
                .read_staging_record(Bank::A)
                .is_some_and(|r| !r.activating)
        {
            self.settle_old_layout_staging(&set.join(bank_dir_name(Bank::A)));
        }
        self.drop_held_payloads(Bank::A);
    }

    /// The switch of a component that changes between its two banks itself
    /// ([`HeldContent::switch`]). Such a provider has no boot selector.
    fn own_switch(&self) -> Option<&dyn OwnSwitch> {
        self.held_content()
            .filter(|_| !self.single_bank)
            .and_then(|content| content.switch())
    }

    /// Whether this is a two-bank component that holds its content itself and
    /// has no switch of its own: the boot vector's row for it says which bank
    /// it runs after the next node restart.
    fn manager_switched(&self) -> bool {
        !self.single_bank && self.held.is_some() && self.own_switch().is_none()
    }

    /// The boot vector's row of a component the manager switches, and the bank
    /// it runs by its `answer`. A booted copy of the vector that failed its
    /// check has no row; then it is the committed copy's, which starts next.
    fn selection(&self, answer: &HeldAnswer) -> Option<BankSelection> {
        let sel = self.selector.as_ref().filter(|_| self.manager_switched())?;
        let selector = {
            let sel = sel.read().expect("selector poisoned");
            sel.entry(&self.component_id)
                .or_else(|| sel.committed_entry(&self.component_id))
                .map(|row| SelectorRow {
                    bank: row.bank,
                    trial: sel.component_in_trial(&self.component_id),
                })
        };
        let running = match (answer.running, &answer.report) {
            (Some(running), _) => Ok(running),
            (None, Err(e)) => Err(e.clone()),
            (None, Ok(_)) => Err(HeldContentError::Unavailable(
                "it does not say which bank it runs".into(),
            )),
        };
        Some(BankSelection { selector, running })
    }

    /// First adoption of a component the manager switches, with any answer it
    /// gives: while neither copy of the boot vector has a row for it, the bank
    /// it reports it runs is NV's committed one
    /// ([`ota::adopt_reported_bank`]). Nothing is written to the vector: the
    /// first update adds the row. Not while an update is staged for that bank
    /// — its execute is refused, and the next upload asks again.
    fn adopt_running(&self, running: Bank) -> Result<(), String> {
        let Some(sel) = self.selector.as_ref().filter(|_| self.manager_switched()) else {
            return Ok(());
        };
        let has_row = sel
            .read()
            .expect("selector poisoned")
            .has_row(&self.component_id);
        if has_row || self.read_staging_record(running).is_some() {
            return Ok(());
        }
        let adopted = match self.nv.lock() {
            Ok(mut nv) => {
                ota::adopt_reported_bank(&mut nv, self.bank_set, running).map_err(|e| e.to_string())
            }
            Err(_) => Err("nv lock poisoned".to_string()),
        };
        match adopted {
            Ok(false) => Ok(()),
            Ok(true) => {
                tracing::warn!(component = %self.component_id, running = ?running, "no boot-vector row yet — the bank the component reports it runs is NV's committed one now");
                Ok(())
            }
            Err(e) => {
                tracing::error!(component = %self.component_id, running = ?running, error = %e, "the bank the component runs could not be recorded in NV — tried again at its next answer");
                Err(format!(
                    "it runs bank {running:?} and NV could not record it: {e}"
                ))
            }
        }
    }

    /// NV's row of this set: the active bank and whether it is committed.
    fn nv_row(&self) -> Option<(Bank, bool)> {
        let state = self.nv.lock().ok()?.read_boot_state()?;
        let row = &state.banks[self.bank_set.as_index()];
        Some((row.active_bank, row.committed))
    }

    /// Start-up step of a component that switches itself: its trial, as NV
    /// records it, against `running`, the bank it runs. Done with the first
    /// answer it gives, once in the life of this provider: when it is built,
    /// or, of a component that could not be asked then, at the first later
    /// question it answers. Until then NV stays as it is. An error is NV's:
    /// the step is not done, and the next answer does it. Every update asks
    /// the component before anything is installed and is refused on that
    /// error, so a trial of this process never starts before this is done.
    /// A rollback of the trial ends it instead
    /// ([`rollback_own`](Self::rollback_own)).
    /// - In trial on that bank: still in trial, whatever the number of
    ///   starts; what a cut left of the activation is finished.
    /// - In trial and it runs the other bank (it went back on its own, or the
    ///   activation was cut before its switch): the trial is over, recorded in
    ///   NV as rolled back. The component is never switched here.
    /// - Committed and it runs the other bank: logged; the next update targets
    ///   the bank it does not run.
    fn settle_own_trial(&self, running: Bank) -> Result<(), String> {
        let mut unsettled = self
            .trial_unsettled
            .lock()
            .expect("trial_unsettled poisoned");
        if !*unsettled {
            return Ok(());
        }
        let (active, committed) = self
            .nv_row()
            .ok_or_else(|| ota::OtaError::NoBootState.to_string())?;
        if running == active {
            if !committed {
                self.settle_armed(active);
            }
            self.drop_held_payloads(active);
        } else if committed {
            tracing::warn!(component = %self.component_id, nv = ?active, running = ?running, "the component runs the other bank than the one NV records as committed — nothing changed");
        } else {
            let recorded = match self.nv.lock() {
                Ok(mut nv) => ota::rollback(&mut nv, self.bank_set).map_err(|e| e.to_string()),
                Err(_) => Err("nv lock poisoned".to_string()),
            };
            recorded.map_err(|e| {
                tracing::error!(component = %self.component_id, trial = ?active, running = ?running, error = %e, "the component no longer runs its trial bank and NV could not record it — tried again at its next answer");
                format!("it no longer runs its trial bank {active:?} and NV could not record it: {e}")
            })?;
            tracing::warn!(component = %self.component_id, trial = ?active, running = ?running, "the component no longer runs its trial bank — trial recorded as rolled back");
        }
        *unsettled = false;
        Ok(())
    }

    /// Activate `bank` of a component that switches itself: the activator
    /// writes the delivered parts, the component stores the manifest with
    /// them, then it switches. No boot-vector row; the engine wrote NV before
    /// (in trial) and undoes that on an error. The payload files are not
    /// needed once it runs the bank.
    fn activate_own(&self, bank: Bank, switch: &dyn OwnSwitch) -> Result<ResetKind, BankError> {
        let manifest = self.manifest_to_store(bank)?;
        let written = match self.target_bank_dir(bank) {
            Some(dir) => self.write_content(&dir, manifest.as_deref()),
            None => Ok(()),
        };
        let switched = written.and_then(|()| {
            switch
                .switch(bank, HeldCallContext::UNLIMITED)
                .map_err(|e| e.to_string())
        });
        // Whatever it did, what the component holds and runs may have changed.
        self.forget_held_answer();
        switched.map_err(BankError::Failed)?;
        self.drop_held_payloads(bank);
        self.settle_armed(bank);
        tracing::info!(component = %self.component_id, bank = ?bank, "the component switched — in trial");
        Ok(ResetKind::None)
    }

    /// Commit the trial of a component that switches itself: the component
    /// first, then NV; an error leaves NV in trial. Refused when it runs
    /// another bank than the one in trial, which its commit would keep.
    /// Already committed: nothing to do, as for any commit.
    fn commit_own(&self, switch: &dyn OwnSwitch) -> Result<(), BankError> {
        let (active, committed) = self
            .nv_row()
            .ok_or_else(|| BankError::Failed(ota::OtaError::NoBootState.to_string()))?;
        if committed {
            return Ok(());
        }
        let failed =
            |e: HeldContentError| BankError::Failed(format!("commit failed, still in trial: {e}"));
        let running = self.ask_running(switch).map_err(failed)?;
        if running != active {
            return Err(BankError::Failed(format!(
                "commit refused: the component runs bank {running:?}, the trial is bank {active:?}"
            )));
        }
        let kept = switch.commit(HeldCallContext::UNLIMITED);
        self.forget_held_answer();
        kept.map_err(failed)?;
        let mut nv = self
            .nv
            .lock()
            .map_err(|_| BankError::Failed("nv lock poisoned".into()))?;
        ota::commit(&mut nv, self.bank_set).map_err(|e| BankError::Failed(e.to_string()))
    }

    /// Roll back the trial of a component that switches itself: the component
    /// first, then NV; an error leaves NV in trial. This ends the trial, not
    /// an answer the component gives meanwhile: the start-up step
    /// ([`settle_own_trial`](Self::settle_own_trial)) is not owed from here
    /// on, unless the component did not go back. No lock is held while it
    /// does. A commit needs none of this: it asks the component first, which
    /// does the step.
    fn rollback_own(&self, switch: &dyn OwnSwitch) -> Result<(), BankError> {
        let unsettled = || {
            self.trial_unsettled
                .lock()
                .expect("trial_unsettled poisoned")
        };
        let owed = std::mem::take(&mut *unsettled());
        let back = self.rollback_target().and_then(|previous| {
            switch
                .rollback(previous, HeldCallContext::UNLIMITED)
                .map_err(|e| BankError::Failed(format!("rollback failed, still in trial: {e}")))
        });
        self.forget_held_answer();
        if back.is_err() {
            *unsettled() |= owed;
        }
        back?;
        self.at(Step::OwnRolledBack)?;
        let mut nv = self
            .nv
            .lock()
            .map_err(|_| BankError::Failed("nv lock poisoned".into()))?;
        ota::rollback(&mut nv, self.bank_set)
            .map(|_| ())
            .map_err(|e| BankError::Failed(e.to_string()))
    }

    /// The bank a component that switches itself runs, asked now. `Failed`
    /// also when it answers and NV cannot record what that means for its trial.
    fn ask_running(&self, switch: &dyn OwnSwitch) -> Result<Bank, HeldContentError> {
        let running = switch.running(HeldCallContext::UNLIMITED)?;
        self.settle_own_trial(running)
            .map_err(HeldContentError::Failed)?;
        Ok(running)
    }

    /// One bank of the component's report, as it is served. A signed manifest
    /// stored with the content counts only when its signature verifies (the
    /// verification of an upload, without the security floor: this decides
    /// nothing), it is for this component and the bank holds every part it
    /// names; the images are then the parts it names.
    fn judge_bank(&self, parts: HeldParts, manifest: HeldManifest) -> HeldBank {
        let HeldManifest::Signed(envelope) = &manifest else {
            return HeldBank::unverified(parts, manifest);
        };
        match self.signed_images(envelope, &parts) {
            Ok((images, version)) => HeldBank {
                images,
                manifest: HeldManifestState::Signed,
                version,
                envelope: Some(envelope.clone()),
            },
            Err(why) => {
                tracing::warn!(component = %self.component_id, error = %why, "the manifest stored with the content does not hold — the bank reports no images");
                HeldBank::unverified(parts, manifest)
            }
        }
    }

    /// The parts `envelope` names and its version label, when it verifies, is
    /// for this component, names a part, and `parts` has each of them.
    fn signed_images(
        &self,
        envelope: &[u8],
        parts: &HeldParts,
    ) -> Result<(BTreeMap<String, ImageEntry>, Option<String>), String> {
        let provider = self
            .manifest_provider
            .as_ref()
            .ok_or("no trust anchors to verify it with")?;
        let validated = provider
            .validate_header_only(envelope, 0)
            .map_err(|e| e.to_string())?;
        let envelope = sumo_codec::decode::decode_envelope(envelope)
            .map_err(|e| format!("decode envelope: {e:?}"))?;
        let manifest = sumo_onboard::manifest::Manifest { envelope };
        let target = crate::dispatcher::target_component(&manifest).map_err(|e| e.to_string())?;
        if target != self.component_id {
            return Err(format!("it is for component '{target}'"));
        }
        let mut images = BTreeMap::new();
        for i in 0..manifest.component_count() {
            let Some((digest,)) = manifest.image_digest(i) else {
                continue;
            };
            let name = crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))
                .map_err(|e| e.to_string())?;
            let Some(img) = parts.get(&name).copied().flatten() else {
                return Err(format!("the bank does not report part '{name}'"));
            };
            if img.sha256.as_slice() != digest.bytes.as_slice()
                || manifest.image_size(i).is_some_and(|size| size != img.size)
            {
                return Err(format!("the bank reports another part '{name}'"));
            }
            images.insert(name, img);
        }
        if images.is_empty() {
            return Err("it names no part with a digest".into());
        }
        Ok((images, validated.release_version))
    }

    /// The component's last answer, asked anew once it is older than
    /// [`HELD_REPORT_TTL`]. `None` for a component without held content. One
    /// with two banks that cannot be asked which bank it runs reports nothing:
    /// its report could not be put to a bank.
    ///
    /// One caller asks at a time, with nothing locked. Any other meanwhile
    /// gets the last answer up to [`HELD_REPORT_STALE`], else `Unavailable`,
    /// at once. An answer given across a
    /// [`forget_held_answer`](Self::forget_held_answer) may be from before the
    /// change that caused it: dropped, `Unavailable` to its caller.
    fn held_answer(&self) -> Option<HeldAnswer> {
        self.held_content()?;
        let query = self.held.as_ref()?;
        let unavailable = |why: &str| {
            let e = HeldContentError::Unavailable(why.into());
            HeldAnswer {
                report: Err(e.clone()),
                held: Err(e),
                running: None,
            }
        };
        let forgotten = {
            let mut cache = self.held_report.lock().expect("held_report poisoned");
            let limit = if cache.asking {
                HELD_REPORT_STALE
            } else {
                HELD_REPORT_TTL
            };
            if let Some((_, answer)) = cache.last.as_ref().filter(|(at, _)| at.elapsed() < limit) {
                return Some(answer.clone());
            }
            if cache.asking {
                return Some(unavailable("asked, no answer yet"));
            }
            cache.asking = true;
            cache.forgotten
        };
        let asking = Asking(&self.held_report);
        let two_banks = !self.single_bank;
        let (running, report) = query
            .ask(Call::Report, move |content, ctx| {
                let running = if two_banks {
                    content.running(ctx.for_running())?
                } else {
                    None
                };
                Ok((running, content.report(ctx)))
            })
            .unwrap_or_else(|e| (None, Err(e)));
        let answer = HeldAnswer {
            held: report
                .clone()
                .map(|r| r.map_banks(|parts, manifest| self.judge_bank(parts, manifest))),
            report,
            running,
        };
        if let Err(e) = &answer.report {
            tracing::warn!(component = %self.component_id, error = %e, "the component does not answer for its content");
        }
        let mut cache = self.held_report.lock().expect("held_report poisoned");
        if cache.forgotten != forgotten {
            return Some(unavailable("it changed while it was asked"));
        }
        cache.last = Some((Instant::now(), answer.clone()));
        drop(cache);
        drop(asking);
        if let Some(running) = running {
            // An error is logged there, and refuses an update, not a report.
            let _ = self.settle_own_trial(running);
            let _ = self.adopt_running(running);
        }
        Some(answer)
    }

    /// The component's last answer no longer holds, nor does one it is giving
    /// now: it is asked again. Does not wait for the component.
    fn forget_held_answer(&self) {
        let mut cache = self.held_report.lock().expect("held_report poisoned");
        cache.last = None;
        cache.forgotten += 1;
    }

    /// Settle a single-bank activation that did not complete, by what the set
    /// dir holds — at start, and in-process before anything replaces or
    /// forgets the staged update (a prune, clearing the record's mark):
    /// - `bank_a.old` and no live bank: a promotion was cut — it only starts
    ///   after the NV record, so it is finished;
    /// - `bank_a.old` beside the live bank: a finished promotion's leftover,
    ///   removed; `pending/` is then judged as below;
    /// - `pending/` whose staging record is marked activating: NV recording
    ///   its install ([`nv_records_pending`](Self::nv_records_pending)) means
    ///   the promotion is finished; a gen at or below NV's that NV does not
    ///   record as its install (a disable ratcheted NV past it) is a stale
    ///   update, never installed; any other gen (normally NV gen + 1), no NV
    ///   record for the bank (a first install), or no sealed manifest means
    ///   the activation was cut before its NV record. Either way the update
    ///   stays staged, reported as an activation that did not complete, and
    ///   a new manifest may replace it. An unusable NV handle is an error:
    ///   nothing is promoted or removed;
    /// - a record marked activating without `pending/`: the promotion
    ///   finished and only the record's removal was cut — it goes.
    ///
    /// `Ok(true)` when `pending/` became the live bank here. The boot-vector
    /// row is not sealed here.
    fn settle_promotion(&self, set: &Path) -> Result<bool, BankError> {
        let live = set.join(bank_dir_name(Bank::A));
        let retired = set.join(RETIRED_DIR);
        let pending = set.join(PENDING_DIR);
        let mut promoted = false;
        if retired.exists() {
            if live.is_dir() {
                std::fs::remove_dir_all(&retired)?;
                sync_dir(set)?;
            } else {
                promoted = pending.is_dir();
                self.promote_pending(set)?;
                tracing::warn!(
                    component = %self.component_id,
                    "single-bank promotion cut after its NV record — finished"
                );
            }
        }
        let activating = self
            .read_staging_record(Bank::A)
            .is_some_and(|r| r.activating);
        if !activating {
            return Ok(promoted);
        }
        if !pending.is_dir() {
            self.store_staging_record(Bank::A, None)?;
            return Ok(promoted);
        }
        let staged_gen = hsm::ivd::read_manifest_unverified(&pending)
            .ok()
            .map(|m| m.manifest.gen);
        let nv_gen = self.nv_gen()?;
        match (staged_gen, nv_gen) {
            (Some(gen), _) if self.nv_records_pending(set, gen)? => {
                self.promote_pending(set)?;
                tracing::warn!(
                    component = %self.component_id,
                    gen,
                    "single-bank activation cut after its NV record — staged update installed"
                );
                self.store_staging_record(Bank::A, None)?;
                Ok(true)
            }
            (Some(gen), Some(nv_gen)) if gen <= nv_gen => {
                tracing::warn!(
                    component = %self.component_id,
                    staged_gen = gen,
                    nv_gen,
                    "single-bank staged update is stale (NV's gen is not its install) — never \
                     installed; a new manifest replaces it"
                );
                Ok(promoted)
            }
            (staged_gen, nv_gen) => {
                tracing::warn!(
                    component = %self.component_id,
                    ?staged_gen,
                    ?nv_gen,
                    "single-bank activation interrupted before its NV record — the update stays \
                     staged; execute it again"
                );
                Ok(promoted)
            }
        }
    }

    /// Whether NV's record of bank A is the install of the update staged in
    /// `<set>/pending/`, sealed at `staged_gen` — the one test every
    /// promotion in [`settle_promotion`](Self::settle_promotion) passes.
    /// True only if NV's gen is `staged_gen` AND the live bank's own record
    /// (its installed manifest or a disable sentinel) is not at that gen; no
    /// live record (a first install) is not at it.
    ///
    /// It binds NV to `pending/` by gen and by which bank holds it, not by
    /// content: NV's fw meta carries no digest of the staged update. It relies
    /// on this invariant — every writer of bank A's NV gen other than a
    /// single-bank install puts the live bank's record at that gen first:
    /// - `ota::install` / `install_precomputed` (single-bank): the gen of the
    ///   update staged in `pending/`, which only then becomes the live bank;
    /// - the disable (`enact_disable_manifest`): writes the sentinel at
    ///   gen + 1 into the live bank, THEN ratchets NV to it — a cut between
    ///   the two leaves NV below `staged_gen`, never promotable;
    /// - `ota::commit` and app-mgr's commit raise only the security floor,
    ///   never the gen;
    /// - an A/B install writes the idle bank's fw meta, never a single-bank
    ///   set's bank A.
    fn nv_records_pending(&self, set: &Path, staged_gen: u64) -> Result<bool, BankError> {
        if self.nv_gen()? != Some(staged_gen) {
            return Ok(false);
        }
        let live_gen = hsm::ivd::read_manifest_unverified(&set.join(bank_dir_name(Bank::A)))
            .ok()
            .map(|m| m.manifest.gen);
        Ok(live_gen != Some(staged_gen))
    }

    /// See [`settle_pending`](Self::settle_pending): a staging record from a
    /// version that staged a single-bank update into the live bank.
    fn settle_old_layout_staging(&self, live: &Path) {
        tracing::warn!(
            component = %self.component_id,
            "staging record of an update staged into the live bank (older layout) — discarded; \
             the update is sent again"
        );
        self.drop_staging_record();
        // Installed under held content: no files in the bank is how it stands,
        // not a sign of the older layout.
        if self.is_held_install(Bank::A) {
            return;
        }
        let Ok(installed) = hsm::ivd::read_manifest_unverified(live) else {
            return;
        };
        // Hashed with no NV lock held.
        let intact = installed
            .manifest
            .files
            .iter()
            .filter(|f| !hsm::ivd::is_disabled_record(f))
            .all(|f| {
                std::fs::File::open(live.join(&f.relative_path))
                    .map_err(|e| e.to_string())
                    .and_then(|file| crate::streaming::hash_reader(std::io::BufReader::new(file)))
                    .is_ok_and(|(len, sha)| len == f.size && sha.as_slice() == f.sha256)
            });
        let gen = installed.manifest.gen;
        let why = match self.nv_gen() {
            _ if !intact => "a file it lists is missing or changed",
            Ok(Some(nv_gen)) if gen > nv_gen => "it was sealed and never activated",
            Ok(Some(_)) => return,
            Ok(None) | Err(_) => {
                tracing::warn!(
                    component = %self.component_id,
                    gen,
                    "NV holds no readable gen for the live bank — its record, intact, is kept"
                );
                return;
            }
        };
        tracing::warn!(
            component = %self.component_id,
            gen,
            "the live bank's record is removed ({why}) — the bank reads NotInstalled"
        );
        for name in [hsm::ivd::IVD_MANIFEST_FILE, hsm::ivd::IVD_SIGNATURE_FILE] {
            match std::fs::remove_file(live.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::error!(
                    component = %self.component_id,
                    error = %e,
                    "stale live record not removed"
                ),
            }
        }
    }

    /// Bank A's gen in NV: what a single-bank update's seal ratchets from,
    /// and what its NV record raises. `Ok(None)`: NV records no install for
    /// the bank — never written, or a record that does not read back (the
    /// store cannot tell the two apart). `Err`: the NV handle is unusable.
    fn nv_gen(&self) -> Result<Option<u64>, BankError> {
        let nv = self
            .nv
            .lock()
            .map_err(|_| BankError::Failed("nv lock poisoned".into()))?;
        Ok(nv.read_fw_meta(self.bank_set, Bank::A).map(|m| m.gen))
    }

    /// Remove bank A's staging record, logging a failure.
    fn drop_staging_record(&self) {
        if let Err(e) = self.store_staging_record(Bank::A, None) {
            tracing::warn!(component = %self.component_id, error = %e, "staging record not removed");
        }
    }

    /// A step boundary of a single-bank activation: a test's fault hook may
    /// fail it, as a power cut there would stop the activation.
    fn at(&self, step: Step) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(hook) = &self.step_hook {
            return hook(step);
        }
        let _ = step;
        Ok(())
    }

    /// The HSM half of the disable-record gate, shared by
    /// `write_disabled_record` and `can_persist_disabled_record` so the probe
    /// refuses exactly where the writer would: an attached, provisioned HSM and
    /// a crypto handle to sign with. `what` names the bank (or set) in the
    /// error.
    fn disabled_record_crypto(
        &self,
        what: &str,
    ) -> Result<&Arc<dyn hsm::HsmCryptoProvider>, BankError> {
        let hsm_arc = self.hsm.as_ref().ok_or_else(|| {
            BankError::Failed(format!(
                "ivd disable {what}: no HSM provider attached — disable record cannot be signed"
            ))
        })?;
        let provisioned = hsm_arc
            .lock()
            .map_err(|_| BankError::Failed("ivd disable: hsm mutex poisoned".into()))?
            .is_provisioned()
            .map_err(|e| {
                BankError::Failed(format!(
                    "ivd disable {what}: hsm provisioning probe failed: {e}"
                ))
            })?;
        if !provisioned {
            return Err(BankError::Failed(format!(
                "ivd disable {what}: HSM not provisioned — disable record cannot be signed"
            )));
        }
        self.hsm_crypto.as_ref().ok_or_else(|| {
            BankError::Failed(format!(
                "ivd disable {what}: no HSM crypto handle attached — disable record cannot be signed"
            ))
        })
    }
}

/// Map the manifest's [`hsm::ivd::IvdIdentity`] onto the trait's
/// kind-agnostic [`FirmwareIdentity`]. Empty strings (the "not provided"
/// encoding in the CBOR) become `None`.
fn ivd_identity_to_firmware(id: &hsm::ivd::IvdIdentity) -> FirmwareIdentity {
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
    FirmwareIdentity {
        name: opt(&id.name),
        version: opt(&id.version),
        ecu_sw_number: opt(&id.ecu_sw_number),
        supplier_sw_number: opt(&id.supplier_sw_number),
        supplier_sw_version: opt(&id.supplier_sw_version),
        spare_part_number: opt(&id.spare_part_number),
        odx_file_id: opt(&id.odx_file_id),
        system_name: opt(&id.system_name),
        programming_date: opt(&id.programming_date),
        tester_serial: opt(&id.tester_serial),
        release_version: id.release_version.clone().filter(|v| !v.is_empty()),
    }
}

/// Inverse of [`ivd_identity_to_firmware`] for the `seal` call: the engine
/// hands a [`FirmwareIdentity`] (mapped from the SUIT `ImageMeta`), and the
/// IVD manifest stores readable CBOR text strings (`""` for absent fields).
pub(crate) fn firmware_to_ivd_identity(id: &FirmwareIdentity) -> hsm::ivd::IvdIdentity {
    let s = |o: &Option<String>| o.clone().unwrap_or_default();
    hsm::ivd::IvdIdentity {
        name: s(&id.name),
        version: s(&id.version),
        ecu_sw_number: s(&id.ecu_sw_number),
        supplier_sw_number: s(&id.supplier_sw_number),
        supplier_sw_version: s(&id.supplier_sw_version),
        spare_part_number: s(&id.spare_part_number),
        odx_file_id: s(&id.odx_file_id),
        system_name: s(&id.system_name),
        programming_date: s(&id.programming_date),
        tester_serial: s(&id.tester_serial),
        release_version: id.release_version.clone().filter(|v| !v.is_empty()),
    }
}

impl<D: BlockDevice + Send + 'static> IvdBankProvider<D> {
    /// The pair staged in place in `bank_dir`, report-only; a commit cut
    /// between its two renames is finished first (see
    /// `hsm::ivd::IVD_STAGED_MANIFEST_FILE`) — unless this provider is
    /// [`read_only`](Self::read_only), which leaves it: that state reads as
    /// nothing staged either way.
    fn staged_in_dir(
        &self,
        bank_dir: &Path,
    ) -> Result<Option<hsm::ivd::VerifiedManifest>, hsm::ivd::IvdError> {
        if !self.read_only {
            hsm::ivd::finish_interrupted_commit(bank_dir)?;
        }
        hsm::ivd::read_staged_manifest_unverified(bank_dir)
    }

    /// What `bank_dir` serves as its installed manifest, report-only: the
    /// manifest staged in place while there is one (the update on trial), else
    /// the live one. A staged pair that cannot be read is warned about and the
    /// live one served.
    fn served_manifest(
        &self,
        bank_dir: &Path,
    ) -> Result<hsm::ivd::VerifiedManifest, hsm::ivd::IvdError> {
        match self.staged_in_dir(bank_dir) {
            Ok(Some(staged)) => return Ok(staged),
            Ok(None) => {}
            Err(e) => tracing::warn!(
                bank_dir = %bank_dir.display(),
                error = %e,
                "manifest staged in place unreadable — serving the live one",
            ),
        }
        hsm::ivd::read_manifest_unverified(bank_dir)
    }
}

impl<D: BlockDevice + Send + 'static> BankProvider for IvdBankProvider<D> {
    fn active_bank(&self) -> Bank {
        // PRIMARY: the node's shared boot selector, when injected. FALLBACK:
        // the `running_bank` copy seeded from NV. The selector is seeded from
        // `NvBootState`, so a populated selector returns the same bank the
        // fallback would — behaviour-preserving. An absent selection for this
        // set (e.g. selector not yet seeded for it) falls through to NV too.
        // A component that switches itself says which bank it runs; when it
        // cannot be asked, NV's active bank. So for one the manager switches
        // that has no row yet: NV follows its report then.
        self.selected_bank().unwrap_or_else(|| {
            if self.own_switch().is_some() || self.manager_switched() {
                self.fallback_target_active()
            } else {
                self.fallback_active_bank()
            }
        })
    }

    fn selected_bank(&self) -> Option<Bank> {
        if self.own_switch().is_some() {
            return self.held_answer()?.running;
        }
        // ONLY the shared boot selector's selection for this set — no NV /
        // symlink / `running_bank` fallback. `None` when no selector is wired
        // or it has no selection for this set, letting the caller pick its own
        // fallback. This is the live boot authority the diagnostics serve path
        // (`ComponentBackend::serving_bank`) prefers.
        self.selector.as_ref().and_then(|s| {
            s.read()
                .expect("selector poisoned")
                .active_bank(&self.component_id)
        })
    }

    fn pending_reboot(&self) -> bool {
        // A reboot is OWED when a verdict rollback discarded a trial the node
        // still runs (see `rollback_restart_owed`): the selector and NV
        // `active_bank` both name the restored bank, yet the trial bank is the
        // one running, and `target_bank` (the sibling of NV `active_bank`) is
        // that running bank. Also when the boot selector's NEXT-boot selection
        // disagrees with NV `active_bank` (a selector moved without NV
        // following). Either way a flash can't safely pick a target: the
        // caller refuses the update until the reboot reconverges the two.
        // No selector ⇒ no reboot pending.
        // A component that switches itself never waits for a reboot.
        if self.own_switch().is_some() {
            return false;
        }
        if self.rollback_restart_owed() {
            return true;
        }
        match self.selected_bank() {
            Some(selected) => selected != self.fallback_target_active(),
            None => false,
        }
    }

    fn target_bank(&self) -> Bank {
        // Single-bank (HSM) always targets bank A.
        if self.single_bank {
            return Bank::A;
        }
        // Target the sibling of the RUNNING bank — NV `active_bank`, which tracks
        // the bank that physically booted (boot updates it) and is therefore the
        // one currently loopback-mounted + UNWRITEABLE. We must NOT anchor to the
        // boot selector here: the selector is the NEXT-boot INTENT, and after a
        // rollback-without-reboot it points at the committed-floor bank while the
        // device still runs the other one. Anchoring to the selector then computed
        // target = the running bank → `open partition … : Resource busy` (observed
        // on the rig). NV-active is physical reality; matches `ota::install`, which
        // also targets `state.banks[idx].active_bank.other()`. (A pending reboot —
        // selector ≠ NV-active — is refused up front at flash-start; see
        // `ensure_no_pending_reboot`.)
        self.fallback_target_active().other()
    }

    fn prepare_target(&self, bank: Bank) -> Result<(), BankError> {
        // Wipe + space-reclaim the target dir. Seeding from the active bank
        // happens at `seal` time (after the engine has streamed its payloads),
        // mirroring the old `prepare_target_bank_dir` → stream → seed → sign
        // order — seeding here, before any payload arrives, would copy the
        // active files only to have the stream overwrite them.
        self.prepare_target_bank_dir(bank)
    }

    fn prune_target(&self, bank: Bank, keep: &[String]) -> Result<(), BankError> {
        self.prune_bank_dir(bank, keep)
    }

    fn open_staging_writer(
        &self,
        bank: Bank,
    ) -> Result<(Box<dyn std::io::Write + Send>, StagingHandle), BankError> {
        let dir = self
            .staging_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))?;
        std::fs::create_dir_all(&dir)?;
        let name = format!("upload-{}.part", uuid::Uuid::new_v4());
        let file = std::fs::File::create(dir.join(&name))?;
        // Same 4 MiB buffer as `open_payload_writer`.
        const WRITE_BUF: usize = 4 * 1024 * 1024;
        Ok((
            Box::new(BufWriter::with_capacity(WRITE_BUF, file)),
            StagingHandle(name),
        ))
    }

    fn commit_staged(
        &self,
        bank: Bank,
        handle: StagingHandle,
        name: &str,
    ) -> Result<(), BankError> {
        let staged = self
            .staging_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))?
            .join(&handle.0);
        let bank_dir = self
            .write_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))?;
        let dest = bank_dir.join(name);
        let dest_dir = dest.parent().unwrap_or(&bank_dir).to_path_buf();
        std::fs::create_dir_all(&dest_dir)?;
        // The rename replaces an older part of that name in one step.
        std::fs::rename(&staged, &dest).map_err(|e| {
            BankError::Failed(format!(
                "commit staged {} as {}: {e}",
                staged.display(),
                dest.display()
            ))
        })?;
        if let Err(e) = std::fs::File::open(&dest_dir).and_then(|d| d.sync_all()) {
            tracing::debug!(dir = %dest_dir.display(), error = %e, "bank dir fsync skipped");
        }
        Ok(())
    }

    fn discard_staged(&self, bank: Bank, handle: StagingHandle) -> Result<(), BankError> {
        let Some(dir) = self.staging_dir(bank) else {
            return Ok(());
        };
        match std::fs::remove_file(dir.join(&handle.0)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn open_payload_writer(
        &self,
        bank: Bank,
        name: &str,
    ) -> Result<Box<dyn std::io::Write + Send>, BankError> {
        let bank_dir = self
            .write_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))?;
        std::fs::create_dir_all(&bank_dir)?;
        let path = bank_dir.join(name);
        let file = std::fs::File::create(&path)?;
        // 4 MiB buffer (vs the 8 KiB default): the OTA pipeline writes the
        // decompressed bank in 64 KiB chunks, and after the decrypt+decompress
        // speedups the eMMC write became the #1 upload stage (~80 MB/s). Larger,
        // fewer write() syscalls give the device better sequential-write
        // throughput. Flushed by the pipeline before the sink is dropped.
        const WRITE_BUF: usize = 4 * 1024 * 1024;
        Ok(Box::new(BufWriter::with_capacity(WRITE_BUF, file)))
    }

    fn seal(
        &self,
        bank: Bank,
        identity: FirmwareIdentity,
        gen: u64,
        required: &[RequiredPart],
    ) -> Result<(), BankError> {
        // Settle the declared parts the stream didn't ship, from the active
        // bank, so the signature below covers a complete bank, not a partial
        // one. No-op for full updates / single-bank / factory. This is the seed
        // step that used to sit right before `ivd_sign_staged_bank` at every
        // engine call site. A file bank's sizes come from its files, so the
        // names are all the seal reads here.
        // Parts the component holds itself have no file: the seal attests the
        // delivered files only, and a set of nothing but held parts is sealed
        // over an empty inventory (its gen, identity and update id). A
        // component that no longer answers for its content cannot vouch for
        // parts an earlier staging recorded as held.
        let held = self
            .read_staging_record(bank)
            .is_some_and(|r| !r.held.is_empty());
        if held && self.held_content().is_none() {
            return Err(BankError::Failed(format!(
                "{}: the staged update counts parts as held by the component, which does not hold \
                 its content itself — not sealed; send the update again",
                self.dir_name
            )));
        }
        let names: Vec<String> = required.iter().map(|p| p.name.clone()).collect();
        self.seed_target_from_active(bank, &names)?;

        // (1) Test-mode / legitimate no-op skips first — independent of HSM
        //     state (mirrors `ivd_sign_staged_bank`).
        let Some(bank_dir) = self.write_dir(bank) else {
            tracing::debug!("ivd sign: no images_dir; skipping (in-memory test mode)");
            return Ok(());
        };
        if !bank_dir.exists() {
            tracing::debug!(
                bank_dir = %bank_dir.display(),
                "ivd sign: bank dir absent; skipping (pre-streaming path)",
            );
            return Ok(());
        }
        if bank_dir_is_payload_empty(&bank_dir) && !held {
            tracing::debug!(
                bank_dir = %bank_dir.display(),
                "ivd sign: bank dir has no payload files; skipping (HSM bank / out-of-band attestation)",
            );
            return Ok(());
        }

        let bank_id = format!(
            "{}/{}",
            &self.dir_name,
            bank_dir.file_name().and_then(|n| n.to_str()).unwrap_or("")
        );

        // (2) Real bank with real payloads → HSM attachment required.
        let hsm_arc = self.hsm.as_ref().ok_or_else(|| {
            BankError::Failed(format!(
                "ivd sign {bank_id}: no HSM provider attached — wiring bug"
            ))
        })?;
        let hsm = hsm_arc
            .lock()
            .map_err(|_| BankError::Failed("ivd sign: hsm mutex poisoned".into()))?;

        // (3) Pre-provisioning exception: HSM reachable but no `ivd-signing`
        //     key yet → skip with a warning (bank intentionally un-sealed).
        match hsm.is_provisioned() {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    bank_id = %bank_id,
                    "ivd sign: HSM not yet provisioned — skipping (bank is not boot-eligible until re-flashed post-provision)",
                );
                return Ok(());
            }
            Err(e) => {
                return Err(BankError::Failed(format!(
                    "ivd sign {bank_id}: hsm provisioning probe failed: {e}"
                )));
            }
        }

        let identity = firmware_to_ivd_identity(&identity);

        // Walk the bank dir + hash every file. The streamed-files fast path
        // (skip the re-hash using the digests the OTA pipeline already
        // computed) re-wires through the `open_payload_writer` seam once the
        // generic engine owns streaming; for now the dir walk produces an
        // identical signed manifest.
        // Sign over the crypto handle (`HsmCryptoProvider`); the `hsm` guard
        // above stays the provisioning authority (the `is_provisioned()` gate).
        // The crypto handle is the only signing path now — `None` while the HSM
        // is provisioned is a wiring bug, surfaced as a clear error.
        let crypto = self.hsm_crypto.as_ref().ok_or_else(|| {
            BankError::Failed(format!(
                "ivd sign {bank_id}: no HSM crypto handle attached — IVD signing needs an HsmCryptoProvider (wiring bug)"
            ))
        })?;
        hsm::ivd::sign_bank_crypto_at(
            crypto.as_ref(),
            &bank_dir,
            gen,
            identity,
            self.node_boot_id.as_deref(),
            self.staged_update_id(bank).as_deref(),
        )
        .map_err(|e| BankError::Failed(format!("ivd sign {bank_id}: {e}")))?;
        tracing::info!(
            bank_id = %bank_id,
            bank_dir = %bank_dir.display(),
            gen,
            "ivd sign OK",
        );
        if self.held_content().is_some() {
            self.mark_held_install(bank, &bank_dir)?;
        }
        self.seal_staging(bank);
        Ok(())
    }

    fn read_installed(&self, bank: Bank) -> Result<InstalledFirmware, BankError> {
        let bank_dir = self.target_bank_dir(bank).ok_or(BankError::NotInstalled)?;

        // Report-only read: decode + return the on-disk signed manifest
        // WITHOUT an HSM signature check. We report what the bank is
        // supposed to have installed; the served object carries the raw
        // bytes + signature so the client verifies independently. The real
        // gate (install/boot/launch) stays in `verify_bank`. This path
        // deliberately never touches the HSM, so a diagnostic read keeps
        // working even when the live HSM verify is unavailable (e.g. the
        // IVD public key changed after a guest re-enroll) — the manifest
        // bytes on disk are still intact. While an update is staged in place
        // its manifest is the one served — what the bank runs under on trial.
        match self.served_manifest(&bank_dir) {
            Ok(vm) => Ok(installed_firmware(bank, &vm)),
            // Manifest / signature file absent → never flashed (or unsigned).
            Err(hsm::ivd::IvdError::Io(e, _)) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(BankError::NotInstalled)
            }
            // Any other failure (corrupt/undecodable CBOR, unsupported
            // version, non-NotFound I/O) — there is no `SignatureInvalid`
            // outcome on the report-only path.
            Err(e) => Err(BankError::Failed(format!("read_installed: {e}"))),
        }
    }

    fn verify_payload(
        &self,
        bank: Bank,
        name: &str,
        size: u64,
        expected_sha256: &[u8; 32],
    ) -> Result<(), BankError> {
        let bank_dir = self
            .write_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))?;
        let path = bank_dir.join(name);
        // Stream the hash in 64 KiB chunks — NEVER `std::fs::read` the whole
        // image into a Vec. A rootfs is hundreds of MB; the one-shot read
        // pre-sizes a contiguous Vec to the file length and OOMs a
        // memory-pressured ECU (`verify_payload read …: out of memory`), which
        // then surfaces as a bank/verify failure. `hash_reader` is O(64 KiB)
        // resident — same idiom as the upload pipeline's `process_plain`.
        let file = std::fs::File::open(&path).map_err(|e| {
            BankError::Failed(format!("verify_payload read {}: {e}", path.display()))
        })?;
        let (len, recomputed) = crate::streaming::hash_reader(std::io::BufReader::new(file))
            .map_err(|e| {
                BankError::Failed(format!("verify_payload read {}: {e}", path.display()))
            })?;
        if len != size {
            return Err(BankError::Unverifiable(format!(
                "{name}: {len} bytes on disk vs {size} delivered"
            )));
        }
        if &recomputed == expected_sha256 {
            Ok(())
        } else {
            Err(BankError::Unverifiable(format!(
                "{name}: inner sha256 mismatch on disk — recomputed {} vs captured {}",
                hex::encode(recomputed),
                hex::encode(expected_sha256)
            )))
        }
    }

    fn open_payload_reader(
        &self,
        bank: Bank,
        name: &str,
    ) -> Result<Box<dyn std::io::Read + Send>, BankError> {
        let bank_dir = self
            .write_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))?;
        Ok(Box::new(std::fs::File::open(bank_dir.join(name))?))
    }

    fn activate(&self, bank: Bank) -> Result<ResetKind, BankError> {
        if let Some(switch) = self.own_switch() {
            return self.activate_own(bank, switch);
        }
        // Single-bank: the update staged beside the live bank is what is
        // activated; the bank itself moves only at `promote`.
        if let Some(pending) = self
            .write_dir(bank)
            .filter(|dir| self.single_bank && dir.is_dir())
        {
            return self.activate_pending(bank, &pending);
        }
        // The activator below cannot be undone, and the seal must follow it,
        // so the boot vector proves first that its seal can run (its copies
        // read and verify, what it writes can be signed): a vector that
        // cannot seal fails the activation with nothing activated.
        self.check_activate(bank)?;
        let manifest = self.manifest_to_store(bank)?;
        // Run the activator (IFS write, partition swap, RT launcher …) before
        // the seal so a failure short-circuits with `?` BEFORE the selector
        // below is sealed: the engine can then roll NV back without the boot
        // selector pointing at a half-activated bank. A component that holds
        // its content itself stores the manifest with it here too, so the row
        // never names a bank without its manifest.
        //
        // For VMs (`bank_activator == None`) the block does nothing — VMs have
        // no activator; their qvm/process cycle is the activation. This matches
        // the finalize block that is skipped when no activator is configured.
        if let Some(bank_dir) = self.target_bank_dir(bank) {
            let written = self.write_content(&bank_dir, manifest.as_deref());
            // Whatever it did, what the component holds may have changed.
            self.forget_held_answer();
            written.map_err(|e| BankError::Failed(format!("bank activation failed: {e}")))?;
        }
        // Record the activation in the boot selector (the boot authority): stage
        // + seal so the selector's PRIMARY now reflects the just-activated bank.
        // VMs (no activator) skip the block above but still record the new bank
        // here — the selector tracks the activation regardless of how it
        // physically happened.
        //
        // The selector's seal/commit/rollback are GLOBAL (whole blob): a
        // commit or rollback settles every component in trial on the vector,
        // not this one alone. A component on the shared vector is therefore
        // settled only by the node operation, which applies one verdict to
        // all of them (every component's verdict scope is `Node`, so a
        // per-update verdict is refused on `/v1`). The node commit holds the
        // vector's commit while its members settle and commits it once after
        // them (`SystemBankManager::hold_commit`), so `commit` below then
        // writes nothing to the vector itself.
        if self.seal_row(bank)? {
            return Ok(self.reset_kind());
        }
        self.drop_held_payloads(bank);
        // The bank is armed: the update is no longer staged or prepared, and
        // its record is no longer a fact about it. Best-effort — the bank's
        // seal and the trial state carry the update from here.
        if let Err(e) = self.store_staging_record(bank, None) {
            tracing::warn!(bank = ?bank, error = %e, "staging record not removed at activate");
        }
        Ok(self.reset_kind())
    }

    fn settle_armed(&self, bank: Bank) {
        // As at the end of `activate`: the bank is armed now that the node
        // arming sealed its row. Until then a failed arming leaves the update
        // prepared, its payload files included.
        self.drop_held_payloads(bank);
        if let Err(e) = self.store_staging_record(bank, None) {
            tracing::warn!(bank = ?bank, error = %e, "staging record not removed at arming");
        }
    }

    fn ensure_committed_row(&self) -> Result<(), BankError> {
        let Some(sel) = self.selector.as_ref().filter(|_| self.manager_switched()) else {
            return Ok(());
        };
        let has_row = sel
            .read()
            .expect("selector poisoned")
            .committed_entry(&self.component_id)
            .is_some();
        if has_row {
            return Ok(());
        }
        let bank = match self.nv_row() {
            Some((bank, true)) => bank,
            Some((_, false)) => return Err(BankError::Failed("NV holds a trial of it".into())),
            None => return Err(BankError::Failed(ota::OtaError::NoBootState.to_string())),
        };
        // Sealed by an earlier execute whose commit failed: that row is the
        // vector's only trial, on the bank NV has committed. Only the commit
        // is left to do.
        {
            let mut g = sel.write().expect("selector poisoned");
            if g.active_bank(&self.component_id) == Some(bank)
                && g.trial_only_in(&[&self.component_id])
            {
                return g.commit().map_err(|e| {
                    BankError::Failed(format!("its sealed row is still not committed: {e}"))
                });
            }
        }
        // No images, as in a row the seed writes: what that bank holds was not
        // delivered by an update this vector armed.
        match self.pin_row(bank, BTreeMap::new())? {
            Pinned::Done => Ok(()),
            Pinned::Held(why) => Err(BankError::Failed(why.into())),
        }
    }

    /// Single-bank: [`settle_promotion`](Self::settle_promotion); when it
    /// installed an update the boot selector records it, as `promote` does.
    fn settle_recorded(&self, bank: Bank) -> Result<bool, BankError> {
        let Some(set) = self.set_dir().filter(|_| self.single_bank) else {
            return Ok(false);
        };
        if !self.settle_promotion(&set)? {
            return Ok(false);
        }
        self.drop_held_payloads(bank);
        self.seal_row(bank)?;
        Ok(true)
    }

    /// Single-bank: the staged update becomes the live bank
    /// (`promote_pending`), its staging record goes, and the boot selector
    /// records the activation, as `activate` does for an A/B bank. Nothing
    /// staged (a provider with two banks, or an activation that ran on the
    /// live bank): nothing to do.
    fn promote(&self, bank: Bank) -> Result<(), BankError> {
        let Some(set) = self.set_dir().filter(|set| {
            self.single_bank && (set.join(PENDING_DIR).is_dir() || set.join(RETIRED_DIR).exists())
        }) else {
            return Ok(());
        };
        self.at(Step::Promoting)
            .and_then(|()| self.promote_pending(&set))
            .map_err(|e| {
                BankError::Failed(format!(
                    "promote the staged update of {} to its live bank: {e}",
                    self.dir_name
                ))
            })?;
        tracing::info!(component = %self.component_id, "staged update installed");
        self.drop_held_payloads(bank);
        self.drop_staging_record();
        self.seal_row(bank).map(|_| ())
    }

    fn commit(&self) -> Result<(), BankError> {
        if let Some(switch) = self.own_switch() {
            return self.commit_own(switch);
        }
        let mut nv = self
            .nv
            .lock()
            .map_err(|_| BankError::Failed("nv lock poisoned".into()))?;
        // The NV commit raises the security floor and cannot be undone, so the
        // boot vector proves first that its commit can follow (its copies
        // read and verify, its write can be signed): a vector that cannot
        // commit fails the verdict with NV untouched.
        let mut selector = self
            .selector
            .as_ref()
            .map(|sel| sel.write().expect("selector poisoned"));
        if let Some(sel) = &selector {
            sel.check_commit().map_err(|e| {
                BankError::Failed(format!(
                    "boot-vector commit cannot run — nothing committed: {e}"
                ))
            })?;
        }
        match ota::commit(&mut nv, self.bank_set) {
            Ok(()) => {}
            // CRL / idempotent commit — already committed is fine.
            Err(ota::OtaError::AlreadyCommitted) => {}
            Err(e) => return Err(BankError::Failed(e.to_string())),
        }
        // Dual-write: promote the selector's PRIMARY to SECONDARY (rollback
        // floor) — see the GLOBAL-op caveat on `activate`. A failure here
        // leaves NV committed and the vector in trial: a retry completes it
        // (the NV step is idempotent), and so does the next start's seed.
        if let Some(sel) = &mut selector {
            sel.commit().map_err(|e| {
                BankError::Failed(format!(
                    "boot-vector commit failed after NV committed — NV is committed, the boot vector \
                     is still in trial; retry the commit (the next start completes it): {e}"
                ))
            })?;
        }
        Ok(())
    }

    fn rollback(&self) -> Result<(), BankError> {
        if let Some(switch) = self.own_switch() {
            return self.rollback_own(switch);
        }
        // The NV precondition first, before anything is written: a committed
        // set is refused with the error `ota::rollback` would give.
        let _target = self.rollback_target()?;
        // Dual-write, the vector first: it is the authority, so it rolls its
        // PRIMARY back to the committed floor (SECONDARY) and NV follows only
        // on success — the same order `MachineRegistry::observe_node_boot`
        // uses. A vector rollback that cannot find a trial (`NoTrial`, e.g.
        // its committed copy is torn) therefore leaves NV in trial too,
        // instead of splitting NV from the vector. See the GLOBAL-op caveat on
        // `activate`.
        if let Some(sel) = &self.selector {
            sel.write()
                .expect("selector poisoned")
                .rollback(machine_mgr::system_bank_state::Reason::Verdict)
                .map_err(|e| BankError::Failed(format!("boot-vector rollback failed: {e}")))?;
        }
        let mut nv = self
            .nv
            .lock()
            .map_err(|_| BankError::Failed("nv lock poisoned".into()))?;
        ota::rollback(&mut nv, self.bank_set)
            .map(|_| ())
            .map_err(|e| BankError::Failed(e.to_string()))
    }

    fn can_persist_disabled_record(&self) -> Result<(), BankError> {
        // `write_disabled_record`'s refusals, minus the write: an images_dir,
        // then the shared HSM gate.
        if self.images_dir.is_none() {
            return Err(BankError::Failed(format!(
                "ivd disable {}: no images_dir — cannot persist disable",
                self.dir_name
            )));
        }
        self.disabled_record_crypto(&self.dir_name).map(|_| ())
    }

    fn write_disabled_record(&self, bank: Bank, gen: u64) -> Result<(), BankError> {
        let bank_id = format!("{}/{}", &self.dir_name, bank_dir_name(bank));

        // Unlike `seal`, nothing here is skippable: no in-memory skip, no
        // payload-empty skip, no pre-provisioning skip. A disable that is not
        // signed onto disk is one the start gate never sees.
        let bank_dir = self.target_bank_dir(bank).ok_or_else(|| {
            BankError::Failed(format!(
                "ivd disable {bank_id}: no images_dir — cannot persist disable"
            ))
        })?;
        let crypto = self.disabled_record_crypto(&bank_id)?;

        // Carry the replaced record's identity over, so the identification
        // DIDs still name the firmware on a disabled bank — only from a record
        // whose signature verifies: a string read from an unverified file is
        // never signed into the sentinel.
        let identity = hsm::ivd::read_manifest_verified(crypto.as_ref(), &bank_dir)
            .map(|m| m.identity)
            .unwrap_or_default();
        hsm::ivd::sign_disabled_record_crypto(crypto.as_ref(), &bank_dir, gen, identity)
            .map_err(|e| BankError::Failed(format!("ivd disable {bank_id}: {e}")))?;
        tracing::info!(bank_id = %bank_id, gen, "ivd disable record written");
        // The row follows the sentinel unless a trial stands. The disable
        // stands without it — a sentinel needs no row's consent — so a row
        // left behind is logged and re-pinned at the next start.
        if self.manifest_row {
            match self.pin_row(bank, manifest_row_images(&bank_dir)) {
                Ok(Pinned::Done) => {}
                Ok(Pinned::Held(why)) => tracing::info!(
                    bank_id = %bank_id,
                    reason = why,
                    "boot-vector row left on the replaced manifest — re-pinned at the next start"
                ),
                Err(e) => tracing::warn!(
                    bank_id = %bank_id,
                    error = %e,
                    "boot-vector row left on the replaced manifest — re-pinned at the next start"
                ),
            }
        }
        Ok(())
    }

    fn disabled_record(&self, bank: Bank) -> Result<Option<u64>, BankError> {
        let Some(bank_dir) = self.target_bank_dir(bank) else {
            return Ok(None);
        };
        // Only a signature-verified sentinel counts as disabled. A record that
        // does not verify reads as "not disabled" here and is left to the
        // launch gate, which refuses it.
        let Some(crypto) = self.hsm_crypto.as_ref() else {
            tracing::debug!(
                bank_dir = %bank_dir.display(),
                "ivd disable record: no HSM crypto handle to verify with; reading as not disabled",
            );
            return Ok(None);
        };
        match hsm::ivd::read_manifest_verified(crypto.as_ref(), &bank_dir) {
            Ok(m) => Ok(hsm::ivd::is_disabled_manifest(&m).then_some(m.gen)),
            // Never sealed (or never flashed): no record, nothing disabled.
            Err(hsm::ivd::IvdError::Io(e, _)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(hsm::ivd::IvdError::SignatureInvalid) => {
                tracing::warn!(
                    bank_dir = %bank_dir.display(),
                    "ivd disable record: signature does not verify; reading as not disabled",
                );
                Ok(None)
            }
            Err(e) => Err(BankError::Failed(format!(
                "disabled_record {}: {e}",
                bank_dir.display()
            ))),
        }
    }

    fn reset_kind(&self) -> ResetKind {
        if self.own_switch().is_some() {
            return ResetKind::None;
        }
        self.bank_activator
            .as_ref()
            .map(|a| a.reset_kind())
            .unwrap_or(ResetKind::Local)
    }

    fn banks(&self) -> Option<ComponentBanks> {
        self.banks_for(self.reset_kind())
    }

    fn held_content(&self) -> Option<&dyn HeldContent> {
        self.held.as_ref().map(|held| held as &dyn HeldContent)
    }

    fn held_report(&self) -> Option<Result<HeldReport, HeldContentError>> {
        Some(self.held_answer()?.report)
    }

    fn banks_report(&self) -> Option<BanksReport> {
        let answer = self.held_answer();
        Some(BanksReport {
            held: answer.as_ref().map(|a| a.held.clone()),
            selection: answer.as_ref().and_then(|a| self.selection(a)),
            banks: self.banks_with(self.reset_kind(), answer)?,
        })
    }

    fn own_running_bank(&self) -> Option<Result<Bank, HeldContentError>> {
        if let Some(switch) = self.own_switch() {
            return Some(self.ask_running(switch));
        }
        let content = self.held_content().filter(|_| !self.single_bank)?;
        let running = content.running(HeldCallContext::UNLIMITED).transpose()?;
        Some(running.and_then(|running| {
            self.adopt_running(running)
                .map_err(HeldContentError::Failed)?;
            Ok(running)
        }))
    }

    fn keep_manifest(&self, bank: Bank, manifest: &[u8]) -> Result<(), BankError> {
        let Some(set) = self.set_dir().filter(|_| self.held_content().is_some()) else {
            return Ok(());
        };
        Ok(replace_file(&kept_manifest_path(&set, bank), manifest)?)
    }

    fn staging_record(&self, bank: Bank) -> Result<Option<StagingRecord>, BankError> {
        Ok(self.read_staging_record(bank))
    }

    /// Single-bank: a write that clears an activation's mark (an abort, a
    /// new record) first settles it — an activation NV recorded is installed
    /// first, one NV cannot vouch for is refused.
    fn write_staging_record(
        &self,
        bank: Bank,
        record: Option<&StagingRecord>,
    ) -> Result<(), BankError> {
        if self.single_bank
            && !record.is_some_and(|r| r.activating)
            && self.read_staging_record(bank).is_some_and(|r| r.activating)
        {
            if let Some(set) = self.set_dir() {
                if self.settle_promotion(&set)? {
                    self.drop_held_payloads(bank);
                }
            }
        }
        self.store_staging_record(bank, record)
    }

    /// A bank dir on disk, two banks and a signer: the staged pair is a
    /// signed manifest beside the live one in the active bank dir. Not for a
    /// component that holds its content itself: its manifest lists only what
    /// was delivered.
    fn supports_in_place(&self) -> bool {
        !self.single_bank
            && self.images_dir.is_some()
            && self.hsm_crypto.is_some()
            && self.held_content().is_none()
    }

    /// Sign `identity` over the active bank's installed inventory, at its
    /// gen, as the staged pair in that bank dir (`hsm::ivd::sign_staged_crypto`).
    /// NV, the boot selector and the other bank are not touched; `required`
    /// must name exactly the parts the bank's installed manifest lists.
    fn stage_in_place(
        &self,
        identity: FirmwareIdentity,
        required: &[String],
        update_id: Option<&str>,
    ) -> Result<(), BankError> {
        let (Some(crypto), Some(dir)) = (
            self.hsm_crypto
                .as_ref()
                .filter(|_| self.supports_in_place()),
            self.target_bank_dir(self.active_bank()),
        ) else {
            return Err(BankError::Unsupported(
                "staging in place needs two banks on disk and a signer".into(),
            ));
        };
        let live = hsm::ivd::read_manifest_unverified(&dir)
            .map_err(|e| BankError::Failed(format!("stage in place: {e}")))?;
        let mut held: Vec<&str> = live
            .manifest
            .files
            .iter()
            .map(|f| f.relative_path.as_str())
            .collect();
        let mut wanted: Vec<&str> = required.iter().map(String::as_str).collect();
        held.sort_unstable();
        wanted.sort_unstable();
        if held != wanted {
            return Err(BankError::Failed(format!(
                "stage in place: the update declares {wanted:?}, the bank holds {held:?}"
            )));
        }
        let staged = hsm::ivd::sign_staged_crypto(
            crypto.as_ref(),
            &dir,
            firmware_to_ivd_identity(&identity),
            update_id,
        )
        .map_err(|e| BankError::Failed(format!("stage in place {}: {e}", dir.display())))?;
        tracing::info!(
            component = %self.component_id,
            bank_dir = %dir.display(),
            gen = staged.gen,
            "update staged in place — on trial, no restart owed",
        );
        Ok(())
    }

    /// With a manifest row, the boot vector is the commit point: the row is
    /// pinned to the staged manifest first, then the staged pair renamed over
    /// the live one. A cut between the two leaves a bank the launch check
    /// reads as [`ManifestRow::Staged`]; the next start finishes the renames.
    fn commit_in_place(&self) -> Result<(), BankError> {
        let dir = self.in_place_dir()?;
        if self.manifest_row {
            let staged = hsm::ivd::staged_manifest_digest(&dir)
                .map_err(|e| BankError::Failed(format!("commit in place: {e}")))?;
            if let Some((size, sha256)) = staged {
                let images = BTreeMap::from([(
                    hsm::ivd::IVD_MANIFEST_FILE.to_string(),
                    ImageEntry { size, sha256 },
                )]);
                if let Pinned::Held(why) = self.pin_row(self.active_bank(), images)? {
                    return Err(BankError::Failed(format!(
                        "commit in place: {why} — nothing committed; retry once it is resolved"
                    )));
                }
            }
        }
        match hsm::ivd::commit_staged(&dir) {
            Ok(true) => {
                tracing::info!(component = %self.component_id, bank_dir = %dir.display(), "update staged in place committed");
                Ok(())
            }
            Ok(false) => Err(BankError::Failed(
                "commit in place: nothing staged in place".into(),
            )),
            Err(e) => Err(BankError::Failed(format!("commit in place: {e}"))),
        }
    }

    /// Removes the staged pair only: the bank's content and live pair stay.
    /// With a manifest row that already names the staged manifest, the commit
    /// in place passed its commit point: it is finished instead, and, as
    /// `hsm::ivd::discard_staged` does for a cut commit, nothing is staged to
    /// roll back.
    fn rollback_in_place(&self) -> Result<(), BankError> {
        let dir = self.in_place_dir()?;
        if self.manifest_row && self.row_names_staged(&dir) {
            hsm::ivd::commit_staged(&dir)
                .map_err(|e| BankError::Failed(format!("roll back in place: {e}")))?;
            tracing::warn!(component = %self.component_id, bank_dir = %dir.display(), "update staged in place was already committed in the boot vector — commit finished, nothing rolled back");
            return Err(BankError::Failed(
                "roll back in place: nothing staged in place".into(),
            ));
        }
        match hsm::ivd::discard_staged(&dir) {
            Ok(true) => {
                tracing::info!(component = %self.component_id, bank_dir = %dir.display(), "update staged in place rolled back");
                Ok(())
            }
            Ok(false) => Err(BankError::Failed(
                "roll back in place: nothing staged in place".into(),
            )),
            Err(e) => Err(BankError::Failed(format!("roll back in place: {e}"))),
        }
    }

    fn staged_in_place(&self) -> Result<Option<InstalledFirmware>, BankError> {
        if !self.supports_in_place() {
            return Ok(None);
        }
        let bank = self.active_bank();
        let dir = self.in_place_dir()?;
        self.staged_in_dir(&dir)
            .map(|staged| staged.map(|vm| installed_firmware(bank, &vm)))
            .map_err(|e| BankError::Failed(format!("staged in place: {e}")))
    }
}

/// On-disk dir name for a bank (`bank_a` / `bank_b`).
pub fn bank_dir_name(bank: Bank) -> &'static str {
    match bank {
        Bank::A => "bank_a",
        Bank::B => "bank_b",
    }
}

/// The set-level dir payloads stage under: `<set>/staging/<bank>/`.
const STAGING_DIR: &str = "staging";

/// Where a single-bank component's update is staged and sealed, beside its
/// live bank: `<set>/pending/`.
const PENDING_DIR: &str = "pending";

/// The live bank of a single-bank component while a promotion replaces it:
/// `<set>/bank_a.old/`.
const RETIRED_DIR: &str = "bank_a.old";

/// `<set>/staging-<bank>.cbor` — `bank`'s staging record.
fn staging_record_path(set_dir: &Path, bank: Bank) -> PathBuf {
    set_dir.join(format!("staging-{}.cbor", bank_dir_name(bank)))
}

/// `<set>/held-<bank>` — the installs of `bank` made under held content, one
/// manifest SHA-256 a line. Beside the bank, never inside it: the bank dir is
/// what the seal attests and the activator is handed.
fn held_marker_path(set_dir: &Path, bank: Bank) -> PathBuf {
    set_dir.join(format!("held-{}", bank_dir_name(bank)))
}

/// `<set>/staging-<bank>.suit` — the uploaded manifest of the update staged
/// for `bank`, byte for byte, kept as long as its staging record. Not in
/// `pending/` or the bank, which the seal attests and the activator is handed.
fn kept_manifest_path(set_dir: &Path, bank: Bank) -> PathBuf {
    set_dir.join(format!("staging-{}.suit", bank_dir_name(bank)))
}

/// The temp file [`replace_file`] writes `path`'s new content to.
fn replace_tmp_path(path: &Path) -> PathBuf {
    path.with_extension("tmp")
}

/// Write `path` durably: a power cut leaves what it held or `bytes`.
fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = replace_tmp_path(path);
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    path.parent().map_or(Ok(()), sync_dir)
}

/// fsync `dir` — its entries (a rename into it, a file created in it).
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// fsync every regular file directly in `dir`, then `dir` itself: what was
/// written there survives a power cut.
fn sync_dir_files(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_file() {
            std::fs::File::open(&path)?.sync_all()?;
        }
    }
    sync_dir(dir)
}

/// The temp file a staging record is written to before its rename.
fn staging_record_tmp_path(record: &Path) -> PathBuf {
    record.with_extension("cbor.tmp")
}

/// Forget `set_dir`'s staging state: both banks' staging records and the
/// uploaded manifests kept with them, the held-install markers (and any temp
/// file a torn write of these left), the whole `staging/` dir, a
/// single-bank update staged in `pending/` and a promotion's leftover
/// `bank_a.old/`, each only if present, then fsync
/// `set_dir`. For a factory reset or any
/// "forget this set" path; the bank dirs themselves are the caller's.
pub fn wipe_staging(set_dir: &Path) -> std::io::Result<()> {
    let ignore_absent = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    };
    for bank in [Bank::A, Bank::B] {
        let record = staging_record_path(set_dir, bank);
        ignore_absent(std::fs::remove_file(&record))?;
        ignore_absent(std::fs::remove_file(staging_record_tmp_path(&record)))?;
        for path in [
            kept_manifest_path(set_dir, bank),
            held_marker_path(set_dir, bank),
        ] {
            ignore_absent(std::fs::remove_file(&path))?;
            ignore_absent(std::fs::remove_file(replace_tmp_path(&path)))?;
        }
    }
    ignore_absent(std::fs::remove_dir_all(set_dir.join(STAGING_DIR)))?;
    ignore_absent(std::fs::remove_dir_all(set_dir.join(PENDING_DIR)))?;
    ignore_absent(std::fs::remove_dir_all(set_dir.join(RETIRED_DIR)))?;
    if let Err(e) = std::fs::File::open(set_dir).and_then(|d| d.sync_all()) {
        tracing::debug!(dir = %set_dir.display(), error = %e, "staging wipe dir fsync skipped");
    }
    Ok(())
}

/// The file an inventory entry names under `bank_dir`, for its removal.
/// `Ok(None)`: there is none. The inventory is read unverified, so an entry
/// that names the manifest pair, or anything but a regular file inside
/// `bank_dir` reached without a symlink, is refused.
fn removable_payload(bank_dir: &Path, relative_path: &str) -> std::io::Result<Option<PathBuf>> {
    let refused = |why| Err(std::io::Error::other(why));
    let relative = Path::new(relative_path);
    if [hsm::ivd::IVD_MANIFEST_FILE, hsm::ivd::IVD_SIGNATURE_FILE]
        .iter()
        .any(|name| relative == Path::new(name))
    {
        return refused("refused: names the manifest or its signature");
    }
    let mut components = relative.components().peekable();
    if components.peek().is_none()
        || !relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return refused("refused: not a path inside the bank directory");
    }
    let mut path = bank_dir.to_path_buf();
    while let Some(component) = components.next() {
        path.push(component);
        let kind = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta.file_type(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let expected = match components.peek() {
            Some(_) => kind.is_dir(),
            None => kind.is_file(),
        };
        if !expected {
            return refused("refused: not a regular file inside the bank directory");
        }
    }
    Ok(Some(path))
}

/// `true` if `bank_dir` has no files that IVD signing would attest to. Skips
/// IVD's own outputs (manifest + signature) so a re-sign doesn't trip on a
/// previous run's artefacts.
fn bank_dir_is_payload_empty(bank_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(bank_dir) else {
        return true;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if hsm::ivd::is_ivd_record_file(name) {
            continue;
        }
        return false;
    }
    true
}

/// The boot-vector row images naming `bank_dir`'s live manifest: one entry,
/// [`hsm::ivd::IVD_MANIFEST_FILE`], with the manifest's size and SHA-256.
/// Empty when the manifest cannot be read (a never-sealed bank), as the
/// per-file row of such a bank is.
fn manifest_row_images(bank_dir: &Path) -> BTreeMap<String, ImageEntry> {
    match hsm::ivd::manifest_digest(bank_dir) {
        Ok((size, sha256)) => BTreeMap::from([(
            hsm::ivd::IVD_MANIFEST_FILE.to_string(),
            ImageEntry { size, sha256 },
        )]),
        Err(e) => {
            tracing::debug!(
                bank_dir = %bank_dir.display(),
                error = %e,
                "no manifest to digest — no images recorded for this bank"
            );
            BTreeMap::new()
        }
    }
}

/// The manifest a row names, if it is a manifest row.
fn manifest_row_image(row: &machine_mgr::ComponentEntry) -> Option<ImageEntry> {
    row.images.get(hsm::ivd::IVD_MANIFEST_FILE).copied()
}

/// What [`IvdBankProvider::pin_row`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pinned {
    /// The row is sealed and committed (or there is no boot vector).
    Done,
    /// Nothing written: a trial stands (the reason given).
    Held(&'static str),
}

/// What [`check_manifest_row`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestRow {
    /// The row names no manifest (absent, or a per-file row): nothing to compare.
    Unpinned,
    /// The row names the bank's live manifest.
    Live,
    /// The row names the manifest staged in place: a commit in place cut
    /// after its boot-vector commit, before its renames.
    Staged,
    /// The bank's live manifest is the disable sentinel. A sentinel only ever
    /// disables, so it needs no row's consent.
    Disabled,
}

/// Why [`check_manifest_row`] refuses a bank.
#[derive(Debug)]
pub enum ManifestRowError {
    /// The row names a manifest the bank does not hold, live or staged.
    Mismatch { row: [u8; 32], manifest: [u8; 32] },
    /// The bank's manifest could not be read.
    Manifest(hsm::ivd::IvdError),
}

impl std::fmt::Display for ManifestRowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mismatch { row, manifest } => write!(
                f,
                "boot-vector row names manifest {} but the bank holds {}",
                hex::encode(row),
                hex::encode(manifest)
            ),
            Self::Manifest(e) => write!(f, "bank manifest unreadable: {e}"),
        }
    }
}

impl std::error::Error for ManifestRowError {}

/// Compare the bank about to launch (`bank_dir`) with its boot-vector row
/// (`row`, the vector's entry for the component). Read-only, no HSM: the
/// launch gate still verifies the bank itself. In order: a live disable
/// sentinel is [`ManifestRow::Disabled`] whatever the row says; a row that
/// names no manifest is [`ManifestRow::Unpinned`]; a row naming the live
/// manifest (size and digest) is [`ManifestRow::Live`], one naming the
/// manifest staged in place [`ManifestRow::Staged`]; anything else is
/// [`ManifestRowError::Mismatch`].
pub fn check_manifest_row(
    row: Option<&machine_mgr::ComponentEntry>,
    bank_dir: &Path,
) -> Result<ManifestRow, ManifestRowError> {
    let live = hsm::ivd::read_manifest_unverified(bank_dir).map_err(ManifestRowError::Manifest)?;
    if hsm::ivd::is_disabled_manifest(&live.manifest) {
        return Ok(ManifestRow::Disabled);
    }
    let Some(pinned) = row.and_then(manifest_row_image) else {
        return Ok(ManifestRow::Unpinned);
    };
    let (size, sha256) = hsm::ivd::manifest_digest(bank_dir).map_err(ManifestRowError::Manifest)?;
    if pinned == (ImageEntry { size, sha256 }) {
        return Ok(ManifestRow::Live);
    }
    let staged = hsm::ivd::staged_manifest_digest(bank_dir).map_err(ManifestRowError::Manifest)?;
    if staged.is_some_and(|(size, sha256)| pinned == ImageEntry { size, sha256 }) {
        return Ok(ManifestRow::Staged);
    }
    Err(ManifestRowError::Mismatch {
        row: pinned.sha256,
        manifest: sha256,
    })
}

/// The report-only [`InstalledFirmware`] of `bank` from its manifest `vm`.
fn installed_firmware(bank: Bank, vm: &hsm::ivd::VerifiedManifest) -> InstalledFirmware {
    let m = &vm.manifest;
    let files = m
        .files
        .iter()
        .map(|f| {
            let mut sha = [0u8; 32];
            let n = f.sha256.len().min(32);
            sha[..n].copy_from_slice(&f.sha256[..n]);
            InstalledFile {
                name: f.relative_path.clone(),
                sha256: sha,
            }
        })
        .collect();
    InstalledFirmware {
        bank,
        gen: m.gen,
        files,
        identity: ivd_identity_to_firmware(&m.identity),
        signature: Some(vm.signature.clone()),
        raw: Some(vm.manifest_bytes.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use machine_mgr::system_bank_state::{
        InMemorySelectorStore, SelectorStore, SharedSystemBankState, SystemBankManager,
    };
    use nv_store::block::MemBlockDevice;
    use nv_store::slots;
    use nv_store::store::{NvStore, MIN_NV_DEVICE_SIZE};
    use nv_store::types::NvBootState;
    use std::sync::RwLock;

    /// NV with `active_bank` set to `active` for `set`, so the
    /// `running_bank`/symlink fallback resolves to a known bank distinct from
    /// the selector's choice.
    fn nv_with_active(set: BankSet, active: Bank) -> Arc<Mutex<NvStore<MemBlockDevice>>> {
        let dev = MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize);
        let mut nv = NvStore::new(dev);
        let mut state = NvBootState::default();
        state.banks[set.as_index()].active_bank = active;
        nv.write_boot_state(&mut state).unwrap();
        Arc::new(Mutex::new(nv))
    }

    /// A shared boot selector seeded so `id` boots from `bank` (PRIMARY).
    fn selector_with(id: &str, bank: Bank) -> SharedSystemBankState {
        let mgr = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        let shared: SharedSystemBankState = Arc::new(RwLock::new(mgr));
        {
            let mut g = shared.write().unwrap();
            g.stage(id, bank, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
            assert_eq!(g.active_bank(id), Some(bank));
        }
        shared
    }

    fn provider(
        nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
        set: BankSet,
        selector: Option<SharedSystemBankState>,
    ) -> IvdBankProvider<MemBlockDevice> {
        IvdBankProvider::new(nv, set, false, None, "vm1".into(), None, None, selector)
    }

    #[test]
    fn selector_is_serving_authority_but_target_anchors_to_running_bank() {
        let set = slots::VM1;
        // The desync a rollback-without-reboot leaves: NV/running says A (what
        // physically booted + is loopback-mounted), the selector says B (next-boot
        // intent). These MUST resolve differently for their two purposes.
        let nv = nv_with_active(set, Bank::A);
        let selector = selector_with("vm1", Bank::B);
        let p = provider(nv, set, Some(selector));

        // SERVING authority = the selector (what boot will honour): B.
        assert_eq!(
            p.active_bank(),
            Bank::B,
            "active/serving bank follows the selector (B)"
        );
        // WRITE target = sibling of the RUNNING bank (NV active = A), NOT the
        // sibling of the selector. Anchoring to the selector would target A = the
        // running, loopback-mounted, UNWRITEABLE bank (the rig `Resource busy` bug).
        assert_eq!(
            p.target_bank(),
            Bank::B,
            "target is the sibling of the RUNNING bank (NV A), never the running bank"
        );
        // …and because selector (B) ≠ running (A), a reboot is owed: a flash in
        // this window is refused up front.
        assert!(
            p.pending_reboot(),
            "selector disagrees with running bank → reboot pending"
        );
    }

    #[test]
    fn no_pending_reboot_when_selector_matches_running() {
        let set = slots::VM1;
        // Consistent state: selector and NV/running both A → no reboot owed,
        // target is the clean sibling (B).
        let nv = nv_with_active(set, Bank::A);
        let selector = selector_with("vm1", Bank::A);
        let p = provider(nv, set, Some(selector));
        assert!(
            !p.pending_reboot(),
            "selector == running → no reboot pending"
        );
        assert_eq!(p.target_bank(), Bank::B, "target is the inactive sibling");
    }

    #[test]
    fn no_selector_falls_back_to_running_bank() {
        let set = slots::VM1;
        // No selector injected → active_bank reads the NV-seeded running_bank.
        let nv = nv_with_active(set, Bank::B);
        let p = provider(nv, set, None);

        assert_eq!(
            p.active_bank(),
            Bank::B,
            "fallback: running_bank seeded from NV active_bank (B)"
        );
        assert_eq!(p.target_bank(), Bank::A, "fallback target is the sibling");
    }

    #[test]
    fn selector_without_entry_for_set_falls_back_to_nv() {
        // Selector populated for a DIFFERENT set leaves this set unselected →
        // active_bank falls through to the NV/running_bank fallback.
        let set = slots::VM1;
        let nv = nv_with_active(set, Bank::B);
        let selector = selector_with("vm2", Bank::A);
        let p = provider(nv, set, Some(selector));

        assert_eq!(
            p.active_bank(),
            Bank::B,
            "no selection for Vm1 → NV fallback (B)"
        );
    }

    #[test]
    fn activate_writes_selector_primary() {
        // The OTA write path: a provider holding the shared selector (VM shape
        // — no activator/images_dir, so `activate` only does the selector
        // dual-write) must move the selector's PRIMARY to the activated bank.
        let set = slots::VM1;
        // Selector + NV both start at A; activate(B) must flip PRIMARY to B.
        let nv = nv_with_active(set, Bank::A);
        let selector = selector_with("vm1", Bank::A);
        // Keep a write-handle clone so we can read PRIMARY back after activate.
        let p = provider(nv, set, Some(Arc::clone(&selector)));
        assert_eq!(
            selector.read().unwrap().active_bank("vm1"),
            Some(Bank::A),
            "precondition: selector PRIMARY is A"
        );

        p.activate(Bank::B).expect("activate B");

        assert_eq!(
            selector.read().unwrap().active_bank("vm1"),
            Some(Bank::B),
            "activate(B) wrote the selector PRIMARY to B (OTA dual-write)"
        );
        // And the provider now reads B as active through the same selector.
        assert_eq!(p.active_bank(), Bank::B);
    }

    /// [`selector_with`] that also hands back its store, so a test can make
    /// the store's writes fail.
    fn selector_with_store(id: &str, bank: Bank) -> (SharedSystemBankState, InMemorySelectorStore) {
        let store = InMemorySelectorStore::new();
        let mut mgr = SystemBankManager::load(Box::new(store.clone())).unwrap();
        mgr.stage(id, bank, BTreeMap::new());
        assert_eq!(mgr.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        mgr.commit().unwrap();
        (Arc::new(RwLock::new(mgr)), store)
    }

    #[test]
    fn activate_with_failing_selector_errs_and_leaves_nv_unchanged() {
        let set = slots::VM1;
        let nv = nv_with_active(set, Bank::A);
        let before = nv.lock().unwrap().read_boot_state();
        let (selector, store) = selector_with_store("vm1", Bank::A);
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        store.set_fail_writes(true);
        assert!(p.activate(Bank::B).is_err(), "failed seal fails activate");

        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::A));
        assert_eq!(
            nv.lock().unwrap().read_boot_state(),
            before,
            "NV boot state untouched — the caller arms NV only after activate succeeds"
        );
    }

    #[test]
    fn commit_with_failing_selector_errs_after_nv_commit_and_retry_succeeds() {
        let set = slots::VM1;
        // NV in trial on B; selector trial B over floor A.
        let nv = nv_with_active(set, Bank::B);
        {
            let mut g = nv.lock().unwrap();
            let mut state = g.read_boot_state().unwrap();
            state.banks[set.as_index()].committed = false;
            g.write_boot_state(&mut state).unwrap();
        }
        let (selector, store) = selector_with_store("vm1", Bank::A);
        {
            let mut g = selector.write().unwrap();
            g.stage("vm1", Bank::B, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        }
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        store.set_fail_writes(true);
        assert!(
            p.commit().is_err(),
            "failed vector commit fails the verdict"
        );
        // NV commits first (order unchanged), so NV is now one step ahead of
        // the boot vector, whose floor is still A.
        let nv_state = nv.lock().unwrap().read_boot_state().unwrap();
        assert!(nv_state.banks[set.as_index()].committed);
        assert!(selector.read().unwrap().is_trial());

        // A retry succeeds: `ota::commit` folds AlreadyCommitted into Ok and
        // the vector commit now lands.
        store.set_fail_writes(false);
        p.commit().expect("retry commit");
        assert!(!selector.read().unwrap().is_trial());
    }

    /// Put `set` of `nv` into trial (`committed = false`) on `active`.
    fn nv_enter_trial(nv: &Arc<Mutex<NvStore<MemBlockDevice>>>, set: BankSet, active: Bank) {
        let mut g = nv.lock().unwrap();
        let mut state = g.read_boot_state().unwrap();
        state.banks[set.as_index()].active_bank = active;
        state.banks[set.as_index()].committed = false;
        g.write_boot_state(&mut state).unwrap();
    }

    /// `(active_bank, committed)` of `set` as NV reads it.
    fn nv_bank_state(nv: &Arc<Mutex<NvStore<MemBlockDevice>>>, set: BankSet) -> (Bank, bool) {
        let state = nv.lock().unwrap().read_boot_state().unwrap();
        let b = &state.banks[set.as_index()];
        (b.active_bank, b.committed)
    }

    #[test]
    fn rollback_rolls_the_vector_back_then_nv() {
        let set = slots::VM1;
        let nv = nv_with_active(set, Bank::B);
        nv_enter_trial(&nv, set, Bank::B);
        // Vector trial on B over the committed floor A.
        let (selector, _store) = selector_with_store("vm1", Bank::A);
        {
            let mut g = selector.write().unwrap();
            g.stage("vm1", Bank::B, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        }
        assert!(selector.read().unwrap().is_trial());
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        p.rollback().expect("rollback");

        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::A));
        assert!(!selector.read().unwrap().is_trial());
        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
    }

    #[test]
    fn rollback_leaves_nv_in_trial_when_the_vector_rollback_fails() {
        let set = slots::VM1;
        let nv = nv_with_active(set, Bank::B);
        nv_enter_trial(&nv, set, Bank::B);
        // Sealed on B but never committed: no committed copy, so the vector
        // is in trial yet has nothing to roll back to.
        let selector = selector_with("vm1", Bank::B);
        assert!(selector.read().unwrap().is_trial());
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        let err = p.rollback().expect_err("vector rollback must fail");

        assert!(
            err.to_string().contains("boot-vector rollback failed"),
            "unexpected error: {err}"
        );
        assert_eq!(
            nv_bank_state(&nv, set),
            (Bank::B, false),
            "NV untouched: still in trial on B"
        );
        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::B));
    }

    #[test]
    fn rollback_refuses_a_committed_set_before_touching_the_vector() {
        let set = slots::VM1;
        // NV committed on A.
        let nv = nv_with_active(set, Bank::A);
        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
        // Vector in a real trial: committed A, primary B.
        let (selector, _store) = selector_with_store("vm1", Bank::A);
        {
            let mut g = selector.write().unwrap();
            g.stage("vm1", Bank::B, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        }
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        let err = p.rollback().expect_err("committed set refuses rollback");

        assert!(
            err.to_string()
                .contains(&ota::OtaError::NotInTrial.to_string()),
            "unexpected error: {err}"
        );
        assert!(
            selector.read().unwrap().is_trial(),
            "vector not rolled back"
        );
        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::B));
        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
    }

    /// A boot selector over an in-memory boot record routing `vm1`, its side
    /// files in `dir`. Clones of `record` share its copies, so a manager loaded
    /// again over the same record and dir sees what the previous one left.
    fn record_selector(record: &nv_store::InMemoryBootRecord, dir: &Path) -> SharedSystemBankState {
        let store = nv_store::RecordSelectorStore::over(
            record.clone(),
            dir,
            Box::new(nv_store::TestSigner),
        );
        Arc::new(RwLock::new(
            SystemBankManager::load(Box::new(store)).unwrap(),
        ))
    }

    /// NV + a boot record with `vm1` committed on A, then an update to B
    /// installed into NV and activated through a provider: the trial is armed
    /// in both stores. The provider and its manager are dropped on return.
    fn trial_armed_on_b(
        set: BankSet,
        record: &nv_store::InMemoryBootRecord,
        dir: &Path,
    ) -> Arc<Mutex<NvStore<MemBlockDevice>>> {
        let nv = nv_with_active(set, Bank::A);
        let selector = record_selector(record, dir);
        {
            let mut g = selector.write().unwrap();
            g.stage("vm1", Bank::A, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
            g.commit().unwrap();
        }
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));
        let installed = ota::install(
            &mut nv.lock().unwrap(),
            set,
            b"img",
            &ota::ImageMeta::default(),
            false,
        )
        .unwrap();
        assert_eq!(installed.target_bank, Bank::B);
        p.activate(Bank::B).expect("activate B");
        assert!(selector.read().unwrap().component_in_trial("vm1"));
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        nv
    }

    /// The start-up repair, as the factory runs it before building a provider.
    fn settle(
        nv: &Arc<Mutex<NvStore<MemBlockDevice>>>,
        set: BankSet,
        selector: &SharedSystemBankState,
        id: &str,
    ) -> Option<Bank> {
        ota::settle_ended_trial(&mut nv.lock().unwrap(), set, &selector.read().unwrap(), id)
            .unwrap()
    }

    #[test]
    fn a_trial_the_boot_stage_ended_while_the_node_was_down_is_settled_in_nv_at_start() {
        let set = slots::VM1;
        let dir = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["vm1"]);
        let nv = trial_armed_on_b(set, &record, dir.path());

        // The node fails to start the trial: the boot stage restores the
        // committed copy while it is down.
        record.boot_stage_rollback();
        let selector = record_selector(&record, dir.path());
        assert_eq!(
            selector.read().unwrap().transaction().unwrap().resolution,
            Some(nv_store::Resolution {
                outcome: nv_store::Outcome::RolledBack,
                reason: nv_store::Reason::BootStage,
            })
        );
        assert_eq!(settle(&nv, set, &selector, "vm1"), Some(Bank::A));
        let p = provider(Arc::clone(&nv), set, Some(selector));

        assert!(!p.pending_reboot(), "no reboot owed: NV follows the vector");
        assert_eq!(p.target_bank(), Bank::B);
        assert_eq!(p.active_bank(), Bank::A);
        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
    }

    #[test]
    fn a_standing_trial_is_left_in_nv_at_start() {
        let set = slots::VM1;
        let dir = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["vm1"]);
        let nv = trial_armed_on_b(set, &record, dir.path());

        let selector = record_selector(&record, dir.path());
        assert_eq!(settle(&nv, set, &selector, "vm1"), None);
        let p = provider(Arc::clone(&nv), set, Some(selector));

        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        assert!(!p.pending_reboot());
    }

    /// A provider for `rt` over `images_dir`, running in node boot `boot-a`.
    fn rt_provider(
        nv: &Arc<Mutex<NvStore<MemBlockDevice>>>,
        images_dir: &Path,
        selector: &SharedSystemBankState,
    ) -> IvdBankProvider<MemBlockDevice> {
        IvdBankProvider::new(
            Arc::clone(nv),
            slots::RT,
            false,
            Some(images_dir.to_path_buf()),
            "rt".into(),
            None,
            None,
            Some(Arc::clone(selector)),
        )
        .with_node_boot_id(Some("boot-a".into()))
    }

    /// NV + a boot record routing `os` and `rt`, with `os` committed on A and
    /// `rt` never installed; then a first install of `rt` (bank B signed in
    /// `images_dir`) installed into NV and activated in boot `boot-a`, its
    /// restart owed in the update session armed in that boot — as finalize
    /// leaves a component that resets the node. Returns NV and the keystore
    /// (to clean up); `name` keys the keystore.
    fn first_install_armed_on_b(
        name: &str,
        record: &nv_store::InMemoryBootRecord,
        dir: &Path,
        images_dir: &Path,
    ) -> (Arc<Mutex<NvStore<MemBlockDevice>>>, PathBuf) {
        let set = slots::RT;
        let nv = nv_with_active(set, Bank::A);
        let selector = record_selector(record, dir);
        {
            let mut g = selector.write().unwrap();
            g.stage("os", Bank::A, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
            g.commit().unwrap();
        }
        assert_eq!(selector.read().unwrap().active_bank("rt"), None);
        let (_hsm, keystore) = sign_bank_dir(name, &images_dir.join("rt").join("bank_b"), 1);
        let p = rt_provider(&nv, images_dir, &selector);
        let installed = ota::install(
            &mut nv.lock().unwrap(),
            set,
            b"img",
            &ota::ImageMeta::default(),
            false,
        )
        .unwrap();
        assert_eq!(installed.target_bank, Bank::B);
        p.activate(Bank::B).expect("activate B");
        assert!(selector.read().unwrap().component_in_trial("rt"));
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        {
            let mut nv = nv.lock().unwrap();
            let mut s = nv.read_update_session().unwrap_or_default();
            s.set_owed(set, true);
            s.record_armed_boot_id(Some("boot-a"));
            nv.write_update_session(&mut s).unwrap();
        }
        (nv, keystore)
    }

    fn owes(nv: &Arc<Mutex<NvStore<MemBlockDevice>>>, set: BankSet) -> bool {
        nv.lock()
            .unwrap()
            .read_update_session()
            .is_some_and(|s| s.owes(set))
    }

    #[test]
    fn a_first_install_the_boot_stage_rolled_back_is_settled_in_nv_at_start() {
        let set = slots::RT;
        let dir = tempfile::tempdir().unwrap();
        let images = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["os", "rt"]);
        let (nv, keystore) = first_install_armed_on_b(
            "first-install-boot-stage",
            &record,
            dir.path(),
            images.path(),
        );

        // The boot stage restores the committed copy, which has no rt row.
        record.boot_stage_rollback();
        let selector = record_selector(&record, dir.path());
        assert_eq!(
            selector.read().unwrap().transaction().unwrap().resolution,
            Some(nv_store::Resolution {
                outcome: nv_store::Outcome::RolledBack,
                reason: nv_store::Reason::BootStage,
            })
        );
        assert_eq!(selector.read().unwrap().active_bank("rt"), None);
        assert_eq!(settle(&nv, set, &selector, "rt"), Some(Bank::A));
        let p = rt_provider(&nv, images.path(), &selector);

        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
        assert!(!owes(&nv, set), "the boot stage's reset was the restart");
        assert_eq!(p.active_bank(), Bank::A);
        assert!(!p.banks().unwrap().in_trial);
        assert!(!p.pending_reboot());
        assert!(matches!(
            p.read_installed(p.active_bank()),
            Err(BankError::NotInstalled)
        ));
        // The trial's content stays on B until the next flash prepares it.
        assert!(p.read_installed(Bank::B).is_ok());
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn a_missing_entry_without_a_header_is_left_in_nv_at_start() {
        let set = slots::RT;
        let dir = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["os", "rt"]);
        let nv = nv_with_active(set, Bank::A);
        nv_enter_trial(&nv, set, Bank::B);
        let before = nv.lock().unwrap().read_boot_state();
        let selector = record_selector(&record, dir.path());
        assert!(selector.read().unwrap().transaction().is_none());

        assert_eq!(settle(&nv, set, &selector, "rt"), None);
        assert_eq!(nv.lock().unwrap().read_boot_state(), before);
        assert!(nv.lock().unwrap().read_update_session().is_none());
    }

    #[test]
    fn a_missing_entry_after_a_verdict_rollback_is_left_in_nv_at_start() {
        let set = slots::RT;
        let dir = tempfile::tempdir().unwrap();
        let images = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["os", "rt"]);
        let (nv, keystore) =
            first_install_armed_on_b("first-install-verdict", &record, dir.path(), images.path());
        // The vector step of a verdict rollback landed; the NV step did not.
        {
            let selector = record_selector(&record, dir.path());
            selector
                .write()
                .unwrap()
                .rollback(nv_store::Reason::Verdict)
                .unwrap();
        }
        let selector = record_selector(&record, dir.path());
        assert_eq!(selector.read().unwrap().active_bank("rt"), None);

        assert_eq!(settle(&nv, set, &selector, "rt"), None);
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        assert!(owes(&nv, set));
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn a_boot_stage_rollback_of_another_trial_leaves_a_missing_entry_in_nv() {
        let set = slots::RT;
        let dir = tempfile::tempdir().unwrap();
        let images = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["os", "rt"]);
        let (nv, keystore) = first_install_armed_on_b(
            "first-install-other-trial",
            &record,
            dir.path(),
            images.path(),
        );
        // The session was armed in another boot than the rolled-back trial.
        {
            let mut nv = nv.lock().unwrap();
            let mut s = nv.read_update_session().unwrap();
            s.record_armed_boot_id(Some("boot-older"));
            nv.write_update_session(&mut s).unwrap();
        }
        record.boot_stage_rollback();
        let selector = record_selector(&record, dir.path());

        assert_eq!(settle(&nv, set, &selector, "rt"), None);
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        assert!(owes(&nv, set));
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn a_standing_first_install_is_left_in_nv_at_start() {
        let set = slots::RT;
        let dir = tempfile::tempdir().unwrap();
        let images = tempfile::tempdir().unwrap();
        let record = nv_store::InMemoryBootRecord::routing(["os", "rt"]);
        let (nv, keystore) =
            first_install_armed_on_b("first-install-standing", &record, dir.path(), images.path());

        let selector = record_selector(&record, dir.path());
        assert!(selector
            .read()
            .unwrap()
            .transaction()
            .unwrap()
            .resolution
            .is_none());
        assert_eq!(settle(&nv, set, &selector, "rt"), None);
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        assert!(owes(&nv, set));
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn the_start_up_repair_is_keyed_by_the_component_id_not_the_dir_name() {
        let set = slots::VM1;
        let nv = nv_with_active(set, Bank::B);
        nv_enter_trial(&nv, set, Bank::B);
        let before = nv.lock().unwrap().read_boot_state();
        let (selector, _store) = selector_with_store("vm-one", Bank::A);

        assert_eq!(
            settle(&nv, set, &selector, "vm1"),
            None,
            "no entry for the dir name"
        );
        assert_eq!(nv.lock().unwrap().read_boot_state(), before);
        assert_eq!(settle(&nv, set, &selector, "vm-one"), Some(Bank::A));

        let p = provider(Arc::clone(&nv), set, Some(selector)).with_component_id("vm-one");
        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
        assert_eq!(p.active_bank(), Bank::A);
        assert!(!p.pending_reboot());
    }

    #[test]
    fn building_a_provider_leaves_an_ended_trial_in_nv_until_it_is_settled() {
        let set = slots::VM1;
        let nv = nv_with_active(set, Bank::B);
        nv_enter_trial(&nv, set, Bank::B);
        let before = nv.lock().unwrap().read_boot_state();
        let (selector, _store) = selector_with_store("vm-one", Bank::A);

        let p = provider(Arc::clone(&nv), set, Some(selector)).with_component_id("vm-one");

        assert_eq!(
            nv.lock().unwrap().read_boot_state(),
            before,
            "construction writes nothing"
        );
        assert!(p.pending_reboot());
    }

    // ---------------------------------------------------------------------
    // read_installed is REPORT-ONLY: decode the on-disk signed manifest with
    // no HSM verify. It must report even when the signature would not verify,
    // and never call into the HSM.
    // ---------------------------------------------------------------------

    /// Provision a `SimHsm`, sign `gen` into `bank_dir`, and return the HSM +
    /// keystore path (to clean up). Mirrors hsm's own `provisioned_sim`.
    fn sign_bank_dir(name: &str, bank_dir: &Path, gen: u64) -> (hsm_sim_backend::SimHsm, PathBuf) {
        let (hsm, keystore) = provisioned_sim(name);
        std::fs::create_dir_all(bank_dir).unwrap();
        std::fs::write(bank_dir.join("kernel"), b"kernel bytes").unwrap();
        // Non-empty identity so the manifest's final CBOR byte is string
        // content — flipping it in the tamper test keeps the CBOR decodable.
        let identity = hsm::ivd::IvdIdentity {
            version: "1.2.0".into(),
            ecu_sw_number: "VM1-SW-001".into(),
            tester_serial: "SOVD-OTA".into(),
            ..Default::default()
        };
        hsm::ivd::sign_bank_crypto(&hsm, bank_dir, gen, identity).unwrap();
        (hsm, keystore)
    }

    /// A `SimHsm` provisioned with the `ivd-signing` key, and its keystore path
    /// (to clean up).
    fn provisioned_sim(name: &str) -> (hsm_sim_backend::SimHsm, PathBuf) {
        use hsm::payload::*;
        let keystore = std::env::temp_dir().join(format!("component-mgr-readinstalled-ks-{name}"));
        let _ = std::fs::remove_dir_all(&keystore);
        std::fs::create_dir_all(&keystore).unwrap();

        let hsm = hsm_sim_backend::SimHsm::new(keystore.clone());
        let ks = HsmKeystore {
            schema_version: SCHEMA_VERSION,
            security_version: 1,
            identities: vec![],
            slots: vec![KeySlot {
                key_id: hsm::ivd::IVD_KEY_ID.to_string(),
                key_kind: KEY_TYPE_EC_P256,
                anchor_public_key: None,
                allowed_guests: None,
                allowed_ops: Some(vec![OP_SIGN, OP_VERIFY, OP_GET_PUBKEY]),
            }],
            certificates: Vec::new(),
            trust_anchors: Vec::new(),
        };
        hsm.write_keystore(&ks).unwrap();
        std::fs::write(keystore.join("provision_state"), b"1\n").unwrap();
        (hsm, keystore)
    }

    /// An `images_dir`-backed provider with NO HSM wired — proves the
    /// report-only read needs none.
    fn disk_provider_no_hsm(images_dir: PathBuf) -> IvdBankProvider<MemBlockDevice> {
        let nv = nv_with_active(slots::VM1, Bank::A);
        IvdBankProvider::new(
            nv,
            slots::VM1,
            false,
            Some(images_dir),
            "vm1".into(),
            None, // <- no HSM
            None,
            None,
        )
    }

    #[test]
    fn activate_stages_the_sealed_images_under_the_component_id() {
        use sha2::{Digest, Sha256};

        let images_dir = std::env::temp_dir().join("component-mgr-activate-images");
        let _ = std::fs::remove_dir_all(&images_dir);
        let bank_dir = images_dir.join("vm1").join("bank_b");
        let (_hsm, keystore) = sign_bank_dir("activate-images", &bank_dir, 3);

        let (selector, store) = selector_with_store("vm-one", Bank::A);
        let p = IvdBankProvider::new(
            nv_with_active(slots::VM1, Bank::A),
            slots::VM1,
            false,
            Some(images_dir.clone()),
            "vm1".into(),
            None,
            None,
            Some(Arc::clone(&selector)),
        )
        .with_component_id("vm-one");

        p.activate(Bank::B).expect("activate B");

        let g = selector.read().unwrap();
        assert_eq!(g.active_bank("vm-one"), Some(Bank::B));
        assert_eq!(g.active_bank("vm1"), None, "keyed by id, not dir name");
        drop(g);
        assert_eq!(p.selected_bank(), Some(Bank::B));
        let primary = store.read_primary().unwrap().expect("PRIMARY sealed");
        assert_eq!(
            primary.entries["vm-one"].images,
            BTreeMap::from([(
                "kernel".to_string(),
                ImageEntry {
                    size: b"kernel bytes".len() as u64,
                    sha256: Sha256::digest(b"kernel bytes").into(),
                },
            )])
        );

        let _ = std::fs::remove_dir_all(&images_dir);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// Activator that needs a node reset to apply an activated bank.
    struct NodeResetActivator;
    impl machine_mgr::BankActivator for NodeResetActivator {
        fn activate(&self, _dir: &Path) -> Result<(), machine_mgr::BankActivatorError> {
            Ok(())
        }
        fn reset_kind(&self) -> ResetKind {
            ResetKind::RequiresEcuReset
        }
    }

    /// A sealing provider over `images_dir` (component `vm1`, NV active A)
    /// running in node boot `boot_id`, signing with the SimHsm at `keystore`.
    fn boot_id_provider(
        images_dir: &Path,
        keystore: &Path,
        selector: Option<SharedSystemBankState>,
        activator: Option<Arc<dyn machine_mgr::BankActivator>>,
        boot_id: Option<&str>,
    ) -> IvdBankProvider<MemBlockDevice> {
        let hsm: Arc<Mutex<dyn hsm::HsmProvider>> = Arc::new(Mutex::new(
            hsm_sim_backend::SimHsm::new(keystore.to_path_buf()),
        ));
        IvdBankProvider::new(
            nv_with_active(slots::VM1, Bank::A),
            slots::VM1,
            false,
            Some(images_dir.to_path_buf()),
            "vm1".into(),
            Some(hsm),
            activator,
            selector,
        )
        .with_hsm_crypto(Arc::new(hsm_sim_backend::SimHsm::new(
            keystore.to_path_buf(),
        )))
        .with_node_boot_id(boot_id.map(str::to_owned))
    }

    /// Seal bank B of `vm1` (a fresh `kernel`) and activate it, in boot `boot-a`.
    fn seal_and_activate_b(
        name: &str,
        activator: Option<Arc<dyn machine_mgr::BankActivator>>,
    ) -> (PathBuf, PathBuf, SharedSystemBankState) {
        let images_dir = std::env::temp_dir().join(format!("component-mgr-boot-id-{name}"));
        let _ = std::fs::remove_dir_all(&images_dir);
        let bank_dir = images_dir.join("vm1").join("bank_b");
        std::fs::create_dir_all(&bank_dir).unwrap();
        std::fs::write(bank_dir.join("kernel"), b"kernel bytes").unwrap();
        let (_hsm, keystore) = provisioned_sim(&format!("boot-id-{name}"));
        let (selector, _store) = selector_with_store("vm1", Bank::A);

        let p = boot_id_provider(
            &images_dir,
            &keystore,
            Some(Arc::clone(&selector)),
            activator,
            Some("boot-a"),
        );
        p.seal(Bank::B, FirmwareIdentity::default(), 2, &[])
            .expect("seal B");
        p.activate(Bank::B).expect("activate B");
        (images_dir, keystore, selector)
    }

    #[test]
    fn banks_reports_pending_reset_for_a_node_reset_install_sealed_this_boot() {
        let (images_dir, keystore, selector) =
            seal_and_activate_b("pending", Some(Arc::new(NodeResetActivator)));
        let p = boot_id_provider(
            &images_dir,
            &keystore,
            Some(selector),
            Some(Arc::new(NodeResetActivator)),
            Some("boot-a"),
        );

        let b = p.banks().expect("banks");
        assert_eq!(b.active.bank, Bank::B);
        assert_eq!(b.active.install_boot_id.as_deref(), Some("boot-a"));
        assert!(b.pending_reset);

        let _ = std::fs::remove_dir_all(&images_dir);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn banks_no_pending_reset_for_a_local_reset_component() {
        let (images_dir, keystore, selector) = seal_and_activate_b("local", None);
        let p = boot_id_provider(&images_dir, &keystore, Some(selector), None, Some("boot-a"));

        let b = p.banks().expect("banks");
        assert_eq!(b.active.bank, Bank::B);
        assert_eq!(b.active.install_boot_id.as_deref(), Some("boot-a"));
        assert!(!b.pending_reset);

        let _ = std::fs::remove_dir_all(&images_dir);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn banks_no_pending_reset_once_the_node_booted_again() {
        let (images_dir, keystore, selector) =
            seal_and_activate_b("rebooted", Some(Arc::new(NodeResetActivator)));
        let p = boot_id_provider(
            &images_dir,
            &keystore,
            Some(selector),
            Some(Arc::new(NodeResetActivator)),
            Some("boot-b"),
        );

        let b = p.banks().expect("banks");
        assert_eq!(b.active.install_boot_id.as_deref(), Some("boot-a"));
        assert!(!b.pending_reset);

        let _ = std::fs::remove_dir_all(&images_dir);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn banks_no_pending_reset_when_the_manifest_records_no_boot_id() {
        let images_dir = std::env::temp_dir().join("component-mgr-boot-id-absent");
        let _ = std::fs::remove_dir_all(&images_dir);
        // NV active is A; sealed with the old sign fn, so no boot id recorded.
        let (_hsm, keystore) =
            sign_bank_dir("boot-id-absent", &images_dir.join("vm1").join("bank_a"), 1);
        let p = boot_id_provider(
            &images_dir,
            &keystore,
            None,
            Some(Arc::new(NodeResetActivator)),
            Some("boot-a"),
        );

        let b = p.banks().expect("banks");
        assert_eq!(b.active.bank, Bank::A);
        assert!(!b.active.images.is_empty());
        assert_eq!(b.active.install_boot_id, None);
        assert!(!b.pending_reset);

        let _ = std::fs::remove_dir_all(&images_dir);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn read_installed_reports_even_when_signature_would_not_verify_and_without_hsm() {
        let images_dir = std::env::temp_dir().join("component-mgr-readinstalled-tamper");
        let _ = std::fs::remove_dir_all(&images_dir);
        let bank_dir = images_dir.join("vm1").join("bank_b");
        let (_hsm, keystore) = sign_bank_dir("tamper", &bank_dir, 7);

        // Tamper a byte: still decodable, but the signature no longer matches.
        let mpath = bank_dir.join(hsm::ivd::IVD_MANIFEST_FILE);
        let mut bytes = std::fs::read(&mpath).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&mpath, &bytes).unwrap();

        // Provider has NO HSM — read_installed still reports the bank.
        let p = disk_provider_no_hsm(images_dir.clone());
        let fw = p
            .read_installed(Bank::B)
            .expect("report-only read_installed must succeed with a bad signature and no HSM");
        assert_eq!(fw.bank, Bank::B);
        assert_eq!(fw.gen, 7);
        // The raw artefacts are handed up for the client to verify itself, and
        // they are the exact tampered on-disk bytes.
        assert_eq!(fw.raw.as_deref(), Some(bytes.as_slice()));
        assert!(fw.signature.is_some());

        let _ = std::fs::remove_dir_all(&images_dir);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn read_installed_not_installed_when_manifest_absent() {
        let images_dir = std::env::temp_dir().join("component-mgr-readinstalled-absent");
        let _ = std::fs::remove_dir_all(&images_dir);
        // Create the bank dir + a payload file but NO signed manifest.
        let bank_dir = images_dir.join("vm1").join("bank_b");
        std::fs::create_dir_all(&bank_dir).unwrap();
        std::fs::write(bank_dir.join("kernel"), b"kernel bytes").unwrap();

        let p = disk_provider_no_hsm(images_dir.clone());
        match p.read_installed(Bank::B) {
            Err(BankError::NotInstalled) => {}
            other => panic!("expected NotInstalled, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&images_dir);
    }

    /// A zero-payload manifest (administrative disable / CRL) declares no parts.
    /// `seal` must still succeed — and must leave the active bank's files right
    /// where they are: the pre-fix seed blanket-walked them into the target
    /// bank, which contaminated it with parts outside its manifest and, on the
    /// rig, failed the seal outright when a running guest held one of those
    /// images through devb-loopback (QNX second-opener EBUSY).
    #[test]
    fn seal_with_no_declared_parts_never_touches_the_active_bank() {
        let images_dir = std::env::temp_dir().join("component-mgr-seal-zero-payload");
        let _ = std::fs::remove_dir_all(&images_dir);
        let active_dir = images_dir.join("vm1").join("bank_a");
        std::fs::create_dir_all(&active_dir).unwrap();
        std::fs::write(active_dir.join("kernel"), b"running kernel").unwrap();
        std::fs::write(active_dir.join("rootfs.img"), b"running rootfs").unwrap();

        // NV active is A (see `nv_with_active`), so the seal targets sibling B.
        let p = disk_provider_no_hsm(images_dir.clone());
        p.seal(Bank::B, FirmwareIdentity::default(), 1, &[])
            .expect("a payload-less manifest must seal cleanly");

        let target_dir = images_dir.join("vm1").join("bank_b");
        assert!(
            !target_dir.join("kernel").exists() && !target_dir.join("rootfs.img").exists(),
            "nothing declared ⇒ nothing seeded into the target bank"
        );

        let _ = std::fs::remove_dir_all(&images_dir);
    }

    /// verify_payload streams the hash (no whole-file read) and passes when the
    /// on-disk bytes match the captured digest. Uses a payload comfortably
    /// larger than the 64 KiB chunk so the multi-iteration loop is exercised.
    #[test]
    fn verify_payload_matches_streamed_hash() {
        use sha2::{Digest, Sha256};
        let images_dir = std::env::temp_dir().join("component-mgr-verify-match");
        let _ = std::fs::remove_dir_all(&images_dir);
        let bank_dir = images_dir.join("vm1").join("bank_b");
        std::fs::create_dir_all(&bank_dir).unwrap();
        // 200 KiB: > 3 chunks, proves the loop (not a single read) is correct.
        let payload = vec![0xABu8; 200 * 1024];
        std::fs::write(bank_dir.join("rootfs.img"), &payload).unwrap();
        let expected: [u8; 32] = Sha256::digest(&payload).into();

        let p = disk_provider_no_hsm(images_dir.clone());
        p.verify_payload(Bank::B, "rootfs.img", payload.len() as u64, &expected)
            .expect("streamed hash of matching bytes must verify");

        let _ = std::fs::remove_dir_all(&images_dir);
    }

    /// A file whose length is not the delivered size → Unverifiable, even
    /// when its digest is the one captured.
    #[test]
    fn verify_payload_size_mismatch_is_unverifiable() {
        use sha2::{Digest, Sha256};
        let images_dir = std::env::temp_dir().join("component-mgr-verify-size");
        let _ = std::fs::remove_dir_all(&images_dir);
        let bank_dir = images_dir.join("vm1").join("bank_b");
        std::fs::create_dir_all(&bank_dir).unwrap();
        let payload = vec![0x22u8; 4096];
        std::fs::write(bank_dir.join("rootfs.img"), &payload).unwrap();
        let expected: [u8; 32] = Sha256::digest(&payload).into();

        let p = disk_provider_no_hsm(images_dir.clone());
        match p.verify_payload(Bank::B, "rootfs.img", 4095, &expected) {
            Err(BankError::Unverifiable(_)) => {}
            other => panic!("expected Unverifiable on size mismatch, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&images_dir);
    }

    /// A one-byte mismatch → Unverifiable (a clean digest failure), not Failed.
    #[test]
    fn verify_payload_mismatch_is_unverifiable() {
        use sha2::{Digest, Sha256};
        let images_dir = std::env::temp_dir().join("component-mgr-verify-mismatch");
        let _ = std::fs::remove_dir_all(&images_dir);
        let bank_dir = images_dir.join("vm1").join("bank_b");
        std::fs::create_dir_all(&bank_dir).unwrap();
        let payload = vec![0x11u8; 100 * 1024];
        std::fs::write(bank_dir.join("rootfs.img"), &payload).unwrap();
        // Digest of DIFFERENT bytes → mismatch on disk.
        let wrong: [u8; 32] = Sha256::digest(b"not the payload").into();

        let p = disk_provider_no_hsm(images_dir.clone());
        match p.verify_payload(Bank::B, "rootfs.img", payload.len() as u64, &wrong) {
            Err(BankError::Unverifiable(_)) => {}
            other => panic!("expected Unverifiable on digest mismatch, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&images_dir);
    }

    /// A missing payload file → Failed with the `verify_payload read …` prefix
    /// (the same error shape the OOM used to take — now only real I/O errors,
    /// never allocation failure, land here).
    #[test]
    fn verify_payload_missing_file_is_failed() {
        let images_dir = std::env::temp_dir().join("component-mgr-verify-missing");
        let _ = std::fs::remove_dir_all(&images_dir);
        std::fs::create_dir_all(images_dir.join("vm1").join("bank_b")).unwrap();

        let p = disk_provider_no_hsm(images_dir.clone());
        match p.verify_payload(Bank::B, "absent.img", 0, &[0u8; 32]) {
            Err(BankError::Failed(msg)) => {
                assert!(msg.contains("verify_payload read"), "got: {msg}");
            }
            other => panic!("expected Failed on missing file, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&images_dir);
    }

    fn sample_record(update_id: Option<&str>) -> StagingRecord {
        StagingRecord {
            version: StagingRecord::VERSION,
            update_id: update_id.map(str::to_owned),
            node_boot_id: Some("boot-a".into()),
            started_unix: 1_700_000_000,
            parts: vec![StagedPart {
                name: "rootfs.img".into(),
                size: 4,
                sha256: "00".repeat(32),
            }],
            held: Vec::new(),
            sealed: false,
            activating: false,
        }
    }

    /// The record round-trips beside the bank (never inside it), `None`
    /// removes it, and a corrupt file reads as absent.
    #[test]
    fn staging_record_round_trips_beside_the_bank() {
        let tmp = tempfile::tempdir().unwrap();
        let p = disk_provider_no_hsm(tmp.path().to_path_buf());
        assert_eq!(p.staging_record(Bank::B).unwrap(), None);

        let rec = sample_record(Some("upd-1"));
        p.write_staging_record(Bank::B, Some(&rec)).unwrap();
        assert_eq!(p.staging_record(Bank::B).unwrap(), Some(rec));
        let path = tmp.path().join("vm1").join("staging-bank_b.cbor");
        assert!(
            path.is_file(),
            "the record lives at <set>/staging-<bank>.cbor"
        );
        assert!(
            !tmp.path().join("vm1").join("bank_b").exists(),
            "nothing lands in the bank"
        );
        assert_eq!(p.staging_record(Bank::A).unwrap(), None, "per bank");

        p.write_staging_record(Bank::B, None).unwrap();
        assert!(!path.exists());
        assert_eq!(p.staging_record(Bank::B).unwrap(), None);
        // Removing an absent record is not an error.
        p.write_staging_record(Bank::B, None).unwrap();

        std::fs::write(&path, b"not cbor at all").unwrap();
        assert_eq!(
            p.staging_record(Bank::B).unwrap(),
            None,
            "corrupt reads as absent"
        );
    }

    /// `wipe_staging` removes both records and the staging dir (a torn
    /// payload included), a single-bank `pending/` and a promotion's leftover
    /// `bank_a.old/`, and leaves the bank dirs alone; a set without
    /// staging state wipes as Ok.
    #[test]
    fn wipe_staging_forgets_only_the_staging_state() {
        let tmp = tempfile::tempdir().unwrap();
        let p = disk_provider_no_hsm(tmp.path().to_path_buf());
        let set = tmp.path().join("vm1");
        for bank in [Bank::A, Bank::B] {
            let dir = set.join(bank_dir_name(bank));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("rootfs.img"), b"bank").unwrap();
            p.write_staging_record(bank, Some(&sample_record(Some("upd-1"))))
                .unwrap();
        }
        let torn = p.staging_dir(Bank::B).unwrap();
        std::fs::create_dir_all(&torn).unwrap();
        std::fs::write(torn.join("torn.part"), b"half").unwrap();
        for leftover in [PENDING_DIR, RETIRED_DIR] {
            std::fs::create_dir_all(set.join(leftover)).unwrap();
            std::fs::write(set.join(leftover).join("rootfs.img"), b"left").unwrap();
        }

        wipe_staging(&set).unwrap();

        assert_eq!(p.staging_record(Bank::A).unwrap(), None);
        assert_eq!(p.staging_record(Bank::B).unwrap(), None);
        let mut left: Vec<_> = std::fs::read_dir(&set)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["bank_a", "bank_b"]);
        for bank in [Bank::A, Bank::B] {
            let file = set.join(bank_dir_name(bank)).join("rootfs.img");
            assert_eq!(std::fs::read(file).unwrap(), b"bank");
        }

        wipe_staging(&set).unwrap();
    }

    // --- a boot-vector signer that could not decide ---

    /// Every file in `dir`, by name, with its bytes.
    fn snapshot(dir: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect()
    }

    /// A file-backed boot vector under `signer`: vm1 committed on A, in trial
    /// on B. NV in trial on B for `set`, with a security version above the
    /// floor for bank B so a commit would raise the floor.
    fn file_trial(
        dir: &std::path::Path,
        signer: &machine_mgr::system_bank_state::SwitchableSigner,
        set: BankSet,
    ) -> (SharedSystemBankState, Arc<Mutex<NvStore<MemBlockDevice>>>) {
        use machine_mgr::system_bank_state::FileSelectorStore;
        let mut m = SystemBankManager::load(Box::new(FileSelectorStore::new(
            dir,
            Box::new(signer.clone()),
        )))
        .unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        let nv = nv_with_active(set, Bank::B);
        nv_enter_trial(&nv, set, Bank::B);
        let mut meta = nv_store::types::NvFwMeta {
            fw_secver: 7,
            min_security_ver: 3,
            ..Default::default()
        };
        nv.lock()
            .unwrap()
            .write_fw_meta(set, Bank::B, &mut meta)
            .unwrap();
        (Arc::new(RwLock::new(m)), nv)
    }

    /// The security floor NV records for `set`'s bank B.
    fn floor(nv: &Arc<Mutex<NvStore<MemBlockDevice>>>, set: BankSet) -> u32 {
        nv.lock()
            .unwrap()
            .read_fw_meta(set, Bank::B)
            .unwrap()
            .min_security_ver
    }

    #[test]
    fn commit_with_the_signer_unavailable_errs_before_nv_commits() {
        use machine_mgr::system_bank_state::{SignerMode, SwitchableSigner};
        let set = slots::VM1;
        let tmp = tempfile::tempdir().unwrap();
        let signer = SwitchableSigner::new();
        let (selector, nv) = file_trial(tmp.path(), &signer, set);
        let files = snapshot(tmp.path());
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        for (sign, verify) in [
            (SignerMode::Unavailable, SignerMode::Unavailable),
            (SignerMode::Unavailable, SignerMode::Ok),
        ] {
            signer.set_sign(sign);
            signer.set_verify(verify);
            let err = p.commit().expect_err("the vector cannot commit");
            assert!(err.to_string().contains("nothing committed"), "{err}");
            assert_eq!(
                nv_bank_state(&nv, set),
                (Bank::B, false),
                "NV not committed"
            );
            assert_eq!(floor(&nv, set), 3, "the security floor is not raised");
            assert_eq!(snapshot(tmp.path()), files);
            assert!(selector.read().unwrap().is_trial());
        }

        signer.set(SignerMode::Ok);
        p.commit().expect("commit");
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, true));
        assert_eq!(floor(&nv, set), 7);
        assert!(!selector.read().unwrap().is_trial());
    }

    #[test]
    fn commit_whose_signer_goes_away_after_nv_committed_says_so_and_a_retry_completes_it() {
        use machine_mgr::system_bank_state::{SignerMode, SwitchableSigner};
        let set = slots::VM1;
        let tmp = tempfile::tempdir().unwrap();
        let signer = SwitchableSigner::new();
        let (selector, nv) = file_trial(tmp.path(), &signer, set);
        let files = snapshot(tmp.path());
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        // The signer answers the pre-flight, then goes away.
        let calls = signer.calls();
        selector.read().unwrap().check_commit().unwrap();
        signer.unavailable_after(signer.calls() - calls);
        let err = p.commit().expect_err("the vector commit fails");
        assert!(err.to_string().contains("NV is committed"), "{err}");
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, true));
        assert_eq!(snapshot(tmp.path()), files, "the vector is unchanged");
        assert!(selector.read().unwrap().is_trial());

        signer.set(SignerMode::Ok);
        p.commit().expect("retry");
        assert!(!selector.read().unwrap().is_trial());
    }

    #[test]
    fn activate_with_the_signer_unavailable_errs_and_writes_nothing() {
        use machine_mgr::system_bank_state::{SignerMode, SwitchableSigner};
        let set = slots::VM1;
        let tmp = tempfile::tempdir().unwrap();
        let signer = SwitchableSigner::new();
        let (selector, nv) = file_trial(tmp.path(), &signer, set);
        selector.write().unwrap().commit().unwrap();
        let (files, before) = (snapshot(tmp.path()), nv.lock().unwrap().read_boot_state());
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        signer.set(SignerMode::Unavailable);
        assert!(p.activate(Bank::A).is_err());
        assert_eq!(snapshot(tmp.path()), files);
        assert_eq!(nv.lock().unwrap().read_boot_state(), before);
        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::B));
    }

    /// An activator that counts its calls.
    #[derive(Default)]
    struct CountingActivator(std::sync::atomic::AtomicUsize);
    impl CountingActivator {
        fn calls(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl machine_mgr::BankActivator for CountingActivator {
        fn activate(&self, _dir: &Path) -> Result<(), machine_mgr::BankActivatorError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn reset_kind(&self) -> ResetKind {
            ResetKind::RequiresEcuReset
        }
    }

    /// A committed file-backed vector (vm1 on B) under `signer`, and a
    /// provider over it running `activator`.
    fn activator_provider(
        vector: &Path,
        images_dir: &Path,
        signer: &machine_mgr::system_bank_state::SwitchableSigner,
        activator: &Arc<CountingActivator>,
    ) -> (
        IvdBankProvider<MemBlockDevice>,
        SharedSystemBankState,
        Arc<Mutex<NvStore<MemBlockDevice>>>,
    ) {
        let set = slots::VM1;
        let (selector, nv) = file_trial(vector, signer, set);
        selector.write().unwrap().commit().unwrap();
        let p = IvdBankProvider::new(
            Arc::clone(&nv),
            set,
            false,
            Some(images_dir.to_path_buf()),
            "vm1".into(),
            None,
            Some(Arc::clone(activator) as Arc<dyn machine_mgr::BankActivator>),
            Some(Arc::clone(&selector)),
        );
        (p, selector, nv)
    }

    #[test]
    fn activate_with_the_signer_unavailable_runs_no_activator_and_writes_nothing() {
        use machine_mgr::system_bank_state::{SignerMode, SwitchableSigner};
        let (vector, images) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let signer = SwitchableSigner::new();
        let activator = Arc::new(CountingActivator::default());
        let (p, selector, nv) =
            activator_provider(vector.path(), images.path(), &signer, &activator);
        let (files, before) = (
            snapshot(vector.path()),
            nv.lock().unwrap().read_boot_state(),
        );

        for (sign, verify) in [
            (SignerMode::Unavailable, SignerMode::Unavailable),
            (SignerMode::Unavailable, SignerMode::Ok),
        ] {
            signer.set_sign(sign);
            signer.set_verify(verify);
            let err = p.activate(Bank::A).expect_err("the vector cannot seal");
            assert!(err.to_string().contains("nothing activated"), "{err}");
            assert_eq!(activator.calls(), 0, "the activator did not run");
            assert_eq!(
                snapshot(vector.path()),
                files,
                "every boot-vector file unchanged"
            );
            assert_eq!(nv.lock().unwrap().read_boot_state(), before, "NV untouched");
            assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::B));
        }

        signer.set(SignerMode::Ok);
        p.activate(Bank::A).expect("activate");
        assert_eq!(activator.calls(), 1);
        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::A));
    }

    /// What the pre-flight cannot cover: a signer that answers it and goes
    /// away before the seal. The activation fails as before the pre-flight
    /// existed — the activator has run, the vector is unchanged — and a
    /// retry completes it.
    #[test]
    fn activate_whose_signer_goes_away_after_the_pre_flight_fails_after_the_activator() {
        use machine_mgr::system_bank_state::{SignerMode, SwitchableSigner};
        let (vector, images) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let signer = SwitchableSigner::new();
        let activator = Arc::new(CountingActivator::default());
        let (p, selector, _nv) =
            activator_provider(vector.path(), images.path(), &signer, &activator);
        let files = snapshot(vector.path());

        let calls = signer.calls();
        p.check_activate(Bank::A).unwrap();
        signer.unavailable_after(signer.calls() - calls);
        let err = p.activate(Bank::A).expect_err("the seal fails");
        assert!(
            err.to_string().contains("boot-vector write failed"),
            "{err}"
        );
        assert_eq!(activator.calls(), 1, "the activator ran before the seal");
        assert_eq!(snapshot(vector.path()), files, "the vector is unchanged");
        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::B));

        signer.set(SignerMode::Ok);
        p.activate(Bank::A).expect("retry");
        assert_eq!(selector.read().unwrap().active_bank("vm1"), Some(Bank::A));
    }

    #[test]
    fn rollback_with_the_signer_unavailable_errs_and_changes_nothing() {
        use machine_mgr::system_bank_state::{SignerMode, SwitchableSigner};
        let set = slots::VM1;
        let tmp = tempfile::tempdir().unwrap();
        let signer = SwitchableSigner::new();
        let (selector, nv) = file_trial(tmp.path(), &signer, set);
        let files = snapshot(tmp.path());
        let p = provider(Arc::clone(&nv), set, Some(Arc::clone(&selector)));

        signer.set(SignerMode::Unavailable);
        let err = p.rollback().expect_err("the vector cannot roll back");
        assert!(!err.to_string().contains("nothing to roll back"), "{err}");
        assert_eq!(snapshot(tmp.path()), files);
        assert_eq!(nv_bank_state(&nv, set), (Bank::B, false));
        assert!(selector.read().unwrap().is_trial());

        signer.set(SignerMode::Ok);
        p.rollback().expect("rollback");
        assert_eq!(nv_bank_state(&nv, set), (Bank::A, true));
    }

    // --- a boot-vector row that names the bank's manifest ---

    /// `vm1` on a boot record routing it: committed on A with an old-shape
    /// (empty) row, bank A signed at gen 1, NV committed on A. One SimHsm
    /// keystore signs every bank.
    struct RowRig {
        _tmp: tempfile::TempDir,
        images: PathBuf,
        vector: PathBuf,
        keystore: PathBuf,
        hsm: hsm_sim_backend::SimHsm,
        record: nv_store::InMemoryBootRecord,
        nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
        selector: SharedSystemBankState,
    }

    impl RowRig {
        fn new(name: &str) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let images = tmp.path().join("images");
            let vector = tmp.path().join("vector");
            let (hsm, keystore) = provisioned_sim(&format!("row-{name}"));
            let record = nv_store::InMemoryBootRecord::routing(["vm1"]);
            let selector = record_selector(&record, &vector);
            {
                let mut g = selector.write().unwrap();
                g.stage("vm1", Bank::A, BTreeMap::new());
                assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
                g.commit().unwrap();
            }
            let nv = nv_with_active(slots::VM1, Bank::A);
            {
                let mut nv = nv.lock().unwrap();
                let mut state = nv.read_boot_state().unwrap();
                state.banks[slots::VM1.as_index()].committed = true;
                nv.write_boot_state(&mut state).unwrap();
            }
            let rig = Self {
                _tmp: tmp,
                images,
                vector,
                keystore,
                hsm,
                record,
                nv,
                selector,
            };
            rig.fill(Bank::A, b"kernel one", 1);
            rig
        }

        fn bank(&self, bank: Bank) -> PathBuf {
            self.images.join("vm1").join(bank_dir_name(bank))
        }

        /// Write `kernel` into `bank` and sign it at `gen`.
        fn fill(&self, bank: Bank, kernel: &[u8], gen: u64) {
            let dir = self.bank(bank);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("kernel"), kernel).unwrap();
            hsm::ivd::sign_bank_crypto(&self.hsm, &dir, gen, hsm::ivd::IvdIdentity::default())
                .unwrap();
        }

        fn provider(&self, manifest_row: bool) -> IvdBankProvider<MemBlockDevice> {
            let hsm: Arc<Mutex<dyn hsm::HsmProvider>> = Arc::new(Mutex::new(
                hsm_sim_backend::SimHsm::new(self.keystore.clone()),
            ));
            IvdBankProvider::new(
                Arc::clone(&self.nv),
                slots::VM1,
                false,
                Some(self.images.clone()),
                "vm1".into(),
                Some(hsm),
                None,
                Some(Arc::clone(&self.selector)),
            )
            .with_hsm_crypto(Arc::new(hsm_sim_backend::SimHsm::new(
                self.keystore.clone(),
            )))
            .with_node_boot_id(Some("boot-1".into()))
            .with_manifest_row(manifest_row)
        }

        /// The manifest `vm1`'s booted row names, if it names one.
        fn row(&self) -> Option<ImageEntry> {
            self.selector
                .read()
                .unwrap()
                .entry("vm1")
                .and_then(manifest_row_image)
        }

        fn committed_row(&self) -> Option<ImageEntry> {
            self.selector
                .read()
                .unwrap()
                .committed_entry("vm1")
                .and_then(manifest_row_image)
        }

        /// What a node start reads: a manager loaded again over the record.
        fn reload(&mut self) {
            self.selector = record_selector(&self.record, &self.vector);
        }

        /// Both record copies and every side file.
        fn vector_state(
            &self,
        ) -> (
            Option<nv_store::BootVector>,
            Option<nv_store::BootVector>,
            BTreeMap<String, Vec<u8>>,
        ) {
            use nv_store::{BootRecord, RecordCopy};
            (
                self.record.read(RecordCopy::Primary).unwrap(),
                self.record.read(RecordCopy::Secondary).unwrap(),
                snapshot(&self.vector),
            )
        }

        /// Another component's update armed as a vector trial.
        fn other_in_trial(&self) {
            let mut g = self.selector.write().unwrap();
            g.stage("vm2", Bank::B, BTreeMap::new());
            assert_eq!(
                g.seal(Some("boot-1")).unwrap(),
                machine_mgr::SealOutcome::Written
            );
            assert!(g.is_trial());
        }

        /// Pin `vm1`'s row on A to the manifest staged in place — the
        /// in-place commit's vector step, without its renames.
        fn pin_staged(&self, p: &IvdBankProvider<MemBlockDevice>) {
            let (size, sha256) = hsm::ivd::staged_manifest_digest(&self.bank(Bank::A))
                .unwrap()
                .unwrap();
            let images = BTreeMap::from([(
                hsm::ivd::IVD_MANIFEST_FILE.to_string(),
                ImageEntry { size, sha256 },
            )]);
            assert_eq!(p.pin_row(Bank::A, images).unwrap(), Pinned::Done);
        }

        fn stage_rename(&self, p: &IvdBankProvider<MemBlockDevice>) {
            let identity = FirmwareIdentity {
                name: Some("renamed".into()),
                ..Default::default()
            };
            p.stage_in_place(identity, &["kernel".to_string()], Some("u2"))
                .expect("stage in place");
        }
    }

    impl Drop for RowRig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.keystore);
        }
    }

    /// The row a bank's live manifest makes.
    fn live_row(dir: &Path) -> ImageEntry {
        let (size, sha256) = hsm::ivd::manifest_digest(dir).unwrap();
        ImageEntry { size, sha256 }
    }

    fn manifest_entry(bank: Bank, image: ImageEntry) -> machine_mgr::ComponentEntry {
        machine_mgr::ComponentEntry::new(
            bank,
            BTreeMap::from([(hsm::ivd::IVD_MANIFEST_FILE.to_string(), image)]),
        )
    }

    /// Without the opt-in the row is the per-file list, and a disable or a
    /// commit in place writes nothing to the boot vector — both copies and
    /// every side file stay byte-for-byte what they were.
    #[test]
    fn a_provider_without_manifest_row_is_unchanged() {
        let rig = RowRig::new("off");
        let p = rig.provider(false);
        rig.fill(Bank::B, b"kernel two", 2);
        p.activate(Bank::B).expect("activate B");
        rig.selector.write().unwrap().commit().unwrap();
        let entry = rig.selector.read().unwrap().entry("vm1").cloned().unwrap();
        assert_eq!(
            entry.images.keys().collect::<Vec<_>>(),
            vec!["kernel"],
            "the per-file row"
        );

        rig.stage_rename(&p);
        let before = rig.vector_state();
        p.commit_in_place().expect("commit in place");
        assert_eq!(rig.vector_state(), before, "commit in place writes no row");
        p.settle_manifest_row().unwrap();
        assert_eq!(rig.vector_state(), before, "settle is a no-op");

        p.write_disabled_record(Bank::B, 3).expect("disable");
        assert_eq!(rig.vector_state(), before, "a disable writes no row");
    }

    #[test]
    fn activate_stages_one_manifest_entry_when_opted_in() {
        let rig = RowRig::new("activate");
        let p = rig.provider(true);
        rig.fill(Bank::B, b"kernel two", 2);
        p.activate(Bank::B).expect("activate B");

        let g = rig.selector.read().unwrap();
        assert_eq!(
            g.entry("vm1").unwrap(),
            &manifest_entry(Bank::B, live_row(&rig.bank(Bank::B)))
        );
        assert!(g.component_in_trial("vm1"));
    }

    /// The row round-trips through the record and its side files, and the
    /// trial structure (booted vs committed entry) clears on commit.
    #[test]
    fn component_in_trial_clears_after_commit_with_a_manifest_row() {
        let mut rig = RowRig::new("trial");
        let p = rig.provider(true);
        ota::install(
            &mut rig.nv.lock().unwrap(),
            slots::VM1,
            b"img",
            &ota::ImageMeta::default(),
            false,
        )
        .unwrap();
        rig.fill(Bank::B, b"kernel two", 2);
        p.activate(Bank::B).expect("activate B");
        assert!(rig.selector.read().unwrap().component_in_trial("vm1"));
        p.commit().expect("commit");
        assert!(!rig.selector.read().unwrap().component_in_trial("vm1"));

        rig.reload();
        let g = rig.selector.read().unwrap();
        assert!(!g.component_in_trial("vm1"));
        assert!(!g.is_trial());
        assert_eq!(
            g.committed_entry("vm1").unwrap(),
            &manifest_entry(Bank::B, live_row(&rig.bank(Bank::B)))
        );
    }

    #[test]
    fn banks_still_report_per_file_images_with_a_manifest_row() {
        let rig = RowRig::new("banks");
        let p = rig.provider(true);
        rig.fill(Bank::B, b"kernel two", 2);
        p.activate(Bank::B).expect("activate B");

        let banks = p.banks().unwrap();
        assert_eq!(banks.active.bank, Bank::B);
        assert_eq!(
            banks.active.images,
            BTreeMap::from([(
                "kernel".to_string(),
                ImageEntry {
                    size: b"kernel two".len() as u64,
                    sha256: {
                        use sha2::{Digest, Sha256};
                        Sha256::digest(b"kernel two").into()
                    },
                },
            )])
        );
        assert_eq!(
            banks.inactive.unwrap().images.keys().collect::<Vec<_>>(),
            vec!["kernel"]
        );
        let installed = p.read_installed(Bank::B).unwrap();
        assert_eq!(installed.files.len(), 1);
        assert_eq!(installed.files[0].name, "kernel");
    }

    #[test]
    fn disable_moves_the_row_to_the_sentinel_digest_in_both_copies() {
        let mut rig = RowRig::new("disable");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        assert_eq!(rig.row(), Some(live_row(&rig.bank(Bank::A))));

        p.write_disabled_record(Bank::A, 2).expect("disable");
        let sentinel = live_row(&rig.bank(Bank::A));
        assert_eq!(rig.row(), Some(sentinel));
        assert_eq!(rig.committed_row(), Some(sentinel));
        assert!(!rig.selector.read().unwrap().is_trial());
        assert_eq!(
            check_manifest_row(
                rig.selector.read().unwrap().entry("vm1"),
                &rig.bank(Bank::A)
            )
            .unwrap(),
            ManifestRow::Disabled
        );

        rig.reload();
        assert_eq!(rig.row(), Some(sentinel));
        assert_eq!(rig.committed_row(), Some(sentinel));
    }

    #[test]
    fn disable_while_a_trial_stands_succeeds_and_leaves_the_row() {
        let rig = RowRig::new("disable-trial");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        let pinned = rig.row();
        rig.other_in_trial();
        let before = rig.vector_state();

        p.write_disabled_record(Bank::A, 2).expect("disable");
        let m = hsm::ivd::read_manifest_unverified(&rig.bank(Bank::A)).unwrap();
        assert!(hsm::ivd::is_disabled_manifest(&m.manifest));
        assert_eq!(rig.vector_state(), before, "nothing written to the vector");
        assert_eq!(rig.row(), pinned);
        assert!(rig.selector.read().unwrap().is_trial());
    }

    #[test]
    fn settle_repins_a_disabled_bank_after_the_trial() {
        let mut rig = RowRig::new("disable-settle");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        rig.other_in_trial();
        p.write_disabled_record(Bank::A, 2).expect("disable");
        let sentinel = live_row(&rig.bank(Bank::A));
        assert_ne!(rig.row(), Some(sentinel));

        rig.selector.write().unwrap().commit().unwrap();
        rig.reload();
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        assert_eq!(rig.row(), Some(sentinel));
        assert_eq!(rig.committed_row(), Some(sentinel));
    }

    /// A verdict rollback the node still owes a restart for is recorded in
    /// the transaction header. A disable then pins the row all the same — a
    /// pin is no update transaction — and leaves that header, and so the owed
    /// restart, exactly as they were; vm2's row is untouched.
    #[test]
    fn disable_while_a_rollback_owes_the_restart_pins_the_row_and_keeps_the_header() {
        let mut rig = RowRig::new("disable-owed");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        rig.other_in_trial();
        {
            let mut g = rig.selector.write().unwrap();
            g.observe_node_boot("boot-2").unwrap();
            g.rollback(machine_mgr::system_bank_state::Reason::Verdict)
                .unwrap();
            assert!(g.rollback_restart_owed(Some("boot-2")));
        }
        {
            let mut nv = rig.nv.lock().unwrap();
            let mut session = nv.read_update_session().unwrap_or_default();
            session.set_owed(slots::VM2, true);
            session.armed_boot_id = nv_store::types::NvUpdateSession::boot_id_digest("boot-1");
            nv.write_update_session(&mut session).unwrap();
        }
        let header = rig.selector.read().unwrap().transaction().cloned();
        let vm2 = rig.selector.read().unwrap().entry("vm2").cloned();
        let vm2_committed = rig.selector.read().unwrap().committed_entry("vm2").cloned();

        p.write_disabled_record(Bank::A, 2).expect("disable");
        let sentinel = live_row(&rig.bank(Bank::A));
        assert_eq!(rig.row(), Some(sentinel));
        assert_eq!(rig.committed_row(), Some(sentinel));
        for reloaded in [false, true] {
            if reloaded {
                rig.reload();
            }
            let g = rig.selector.read().unwrap();
            assert_eq!(g.transaction().cloned(), header, "reloaded: {reloaded}");
            assert!(
                g.rollback_restart_owed(Some("boot-2")),
                "reloaded: {reloaded}"
            );
            assert!(!g.is_trial());
            assert_eq!(g.entry("vm2").cloned(), vm2);
            assert_eq!(g.committed_entry("vm2").cloned(), vm2_committed);
        }
        // The start-up release reads the header as before: in the boot that
        // owes it, the restart stays owed.
        assert!(!ota::settle_rollback_restart(
            &mut rig.nv.lock().unwrap(),
            slots::VM2,
            &rig.selector.read().unwrap(),
            Some("boot-2"),
        )
        .unwrap());
        assert!(owes(&rig.nv, slots::VM2));
        // …and the next boot releases it.
        assert!(ota::settle_rollback_restart(
            &mut rig.nv.lock().unwrap(),
            slots::VM2,
            &rig.selector.read().unwrap(),
            Some("boot-3"),
        )
        .unwrap());
        assert!(!owes(&rig.nv, slots::VM2));
    }

    #[test]
    fn stage_and_rollback_in_place_leave_the_vector_untouched() {
        let rig = RowRig::new("in-place-stage");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        let live = std::fs::read(rig.bank(Bank::A).join(hsm::ivd::IVD_MANIFEST_FILE)).unwrap();
        let before = rig.vector_state();

        rig.stage_rename(&p);
        assert_eq!(rig.vector_state(), before);
        assert_eq!(
            check_manifest_row(
                rig.selector.read().unwrap().entry("vm1"),
                &rig.bank(Bank::A)
            )
            .unwrap(),
            ManifestRow::Live
        );
        p.rollback_in_place().expect("rollback in place");
        assert_eq!(rig.vector_state(), before);
        assert!(p.staged_in_place().unwrap().is_none());
        assert_eq!(
            std::fs::read(rig.bank(Bank::A).join(hsm::ivd::IVD_MANIFEST_FILE)).unwrap(),
            live
        );
    }

    #[test]
    fn commit_in_place_pins_the_row_before_the_rename() {
        let rig = RowRig::new("in-place-commit");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        rig.stage_rename(&p);
        let staged = hsm::ivd::staged_manifest_digest(&rig.bank(Bank::A))
            .unwrap()
            .unwrap();
        let live = rig.row();

        // The vector cannot be written: nothing is renamed.
        rig.record.set_fail_writes(true);
        p.commit_in_place().expect_err("the vector cannot pin");
        assert_eq!(rig.row(), live);
        assert!(p.staged_in_place().unwrap().is_some(), "still staged");
        rig.record.set_fail_writes(false);

        p.commit_in_place().expect("commit in place");
        let pinned = ImageEntry {
            size: staged.0,
            sha256: staged.1,
        };
        assert_eq!(rig.row(), Some(pinned));
        assert_eq!(rig.committed_row(), Some(pinned));
        assert_eq!(
            live_row(&rig.bank(Bank::A)),
            pinned,
            "the staged manifest is live"
        );
        assert!(p.staged_in_place().unwrap().is_none());
        assert!(!rig.selector.read().unwrap().is_trial());
    }

    /// While another component's trial stands, a pin would commit that trial
    /// without its verdict: the commit in place is refused, nothing changes.
    #[test]
    fn commit_in_place_while_a_trial_stands_is_refused_and_changes_nothing() {
        let rig = RowRig::new("in-place-trial");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        rig.stage_rename(&p);
        rig.other_in_trial();
        let before = rig.vector_state();
        let bank = snapshot(&rig.bank(Bank::A));

        let err = p.commit_in_place().expect_err("refused");
        assert!(err.to_string().contains("nothing committed"), "{err}");
        assert_eq!(rig.vector_state(), before);
        assert_eq!(snapshot(&rig.bank(Bank::A)), bank);
    }

    #[test]
    fn commit_in_place_cut_after_the_vector_commit_is_accepted_as_staged_and_finished_by_settle() {
        let mut rig = RowRig::new("in-place-cut");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        rig.stage_rename(&p);
        rig.pin_staged(&p);
        let dir = rig.bank(Bank::A);
        let row = rig.selector.read().unwrap().entry("vm1").cloned();
        assert_eq!(
            check_manifest_row(row.as_ref(), &dir).unwrap(),
            ManifestRow::Staged
        );

        rig.reload();
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        assert!(p.staged_in_place().unwrap().is_none(), "renames finished");
        let row = rig.selector.read().unwrap().entry("vm1").cloned();
        assert_eq!(
            check_manifest_row(row.as_ref(), &dir).unwrap(),
            ManifestRow::Live
        );
        assert_eq!(
            p.read_installed(Bank::A).unwrap().identity.name.as_deref(),
            Some("renamed")
        );
    }

    /// The pin cut between its seal and its commit, and the boot stage then
    /// restores the committed copy: the row names the live manifest again and
    /// the update stays staged, launchable.
    #[test]
    fn a_boot_stage_rollback_of_a_cut_in_place_commit_leaves_it_staged_and_launchable() {
        let mut rig = RowRig::new("in-place-boot-stage");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        let live = rig.row();
        rig.stage_rename(&p);
        let (size, sha256) = hsm::ivd::staged_manifest_digest(&rig.bank(Bank::A))
            .unwrap()
            .unwrap();
        {
            let mut g = rig.selector.write().unwrap();
            g.stage(
                "vm1",
                Bank::A,
                BTreeMap::from([(
                    hsm::ivd::IVD_MANIFEST_FILE.to_string(),
                    ImageEntry { size, sha256 },
                )]),
            );
            assert_eq!(
                g.seal(Some("boot-1")).unwrap(),
                machine_mgr::SealOutcome::Written
            );
        }
        rig.record.boot_stage_rollback();
        rig.reload();
        assert_eq!(rig.row(), live);
        let p = rig.provider(true);
        let row = rig.selector.read().unwrap().entry("vm1").cloned();
        assert_eq!(
            check_manifest_row(row.as_ref(), &rig.bank(Bank::A)).unwrap(),
            ManifestRow::Live
        );
        assert!(p.staged_in_place().unwrap().is_some(), "still staged");
        hsm::ivd::verify_bank_crypto(
            &rig.hsm,
            &rig.bank(Bank::A),
            hsm::ivd::VerifyPins::default(),
        )
        .expect("the launch gate accepts the bank");
    }

    #[test]
    fn rollback_in_place_after_the_row_named_the_staged_manifest_finishes_the_commit() {
        let rig = RowRig::new("in-place-rollback-cut");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        rig.stage_rename(&p);
        let staged =
            std::fs::read(rig.bank(Bank::A).join(hsm::ivd::IVD_STAGED_MANIFEST_FILE)).unwrap();
        rig.pin_staged(&p);

        let err = p.rollback_in_place().expect_err("nothing to roll back");
        assert!(err.to_string().contains("nothing staged in place"), "{err}");
        assert_eq!(
            std::fs::read(rig.bank(Bank::A).join(hsm::ivd::IVD_MANIFEST_FILE)).unwrap(),
            staged
        );
        assert!(p.staged_in_place().unwrap().is_none());
        let row = rig.selector.read().unwrap().entry("vm1").cloned();
        assert_eq!(
            check_manifest_row(row.as_ref(), &rig.bank(Bank::A)).unwrap(),
            ManifestRow::Live
        );
    }

    #[test]
    fn settle_converts_an_old_shape_row() {
        // An empty row (reseeded from NV) …
        let mut rig = RowRig::new("settle-old");
        assert_eq!(rig.row(), None);
        rig.provider(true).settle_manifest_row().unwrap();
        let live = live_row(&rig.bank(Bank::A));
        assert_eq!(rig.row(), Some(live));
        assert_eq!(rig.committed_row(), Some(live));
        assert!(!rig.selector.read().unwrap().is_trial());

        // … and a per-file row both become the manifest row.
        rig.fill(Bank::B, b"kernel two", 2);
        rig.provider(false).activate(Bank::B).unwrap();
        rig.selector.write().unwrap().commit().unwrap();
        assert_eq!(rig.row(), None);
        rig.reload();
        rig.provider(true).settle_manifest_row().unwrap();
        assert_eq!(rig.row(), Some(live_row(&rig.bank(Bank::B))));
    }

    /// A component with no row at all is the start-up seed's to add.
    #[test]
    fn settle_leaves_a_missing_row_to_the_seed() {
        let rig = RowRig::new("settle-missing");
        let before = rig.vector_state();
        rig.provider(true)
            .with_component_id("vm-missing")
            .settle_manifest_row()
            .unwrap();
        assert_eq!(rig.vector_state(), before);
    }

    #[test]
    fn settle_does_nothing_during_a_trial() {
        let rig = RowRig::new("settle-trial");
        rig.other_in_trial();
        let before = rig.vector_state();
        rig.provider(true).settle_manifest_row().unwrap();
        assert_eq!(rig.vector_state(), before);
        assert_eq!(rig.row(), None);
    }

    /// A manifest that verifies is still not pinned over a row naming another
    /// one: that is the launch gate's refusal.
    #[test]
    fn settle_never_repins_a_mismatching_manifest() {
        let rig = RowRig::new("settle-mismatch");
        let p = rig.provider(true);
        p.settle_manifest_row().unwrap();
        let pinned = rig.row();
        rig.fill(Bank::A, b"kernel swapped", 1);
        let before = rig.vector_state();

        p.settle_manifest_row().unwrap();
        assert_eq!(rig.vector_state(), before);
        assert_eq!(rig.row(), pinned);
        let row = rig.selector.read().unwrap().entry("vm1").cloned();
        assert!(matches!(
            check_manifest_row(row.as_ref(), &rig.bank(Bank::A)),
            Err(ManifestRowError::Mismatch { .. })
        ));
    }

    /// A manifest whose signature does not verify is never pinned.
    #[test]
    fn settle_leaves_the_row_when_the_manifest_does_not_verify() {
        let rig = RowRig::new("settle-unverified");
        let sig = rig.bank(Bank::A).join(hsm::ivd::IVD_SIGNATURE_FILE);
        let mut bytes = std::fs::read(&sig).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&sig, bytes).unwrap();
        let before = rig.vector_state();

        rig.provider(true).settle_manifest_row().unwrap();
        assert_eq!(rig.vector_state(), before);
        assert_eq!(rig.row(), None);
    }

    #[test]
    fn check_manifest_row_unpinned() {
        let rig = RowRig::new("check-unpinned");
        let dir = rig.bank(Bank::A);
        assert_eq!(
            check_manifest_row(None, &dir).unwrap(),
            ManifestRow::Unpinned
        );
        let per_file = machine_mgr::ComponentEntry::new(
            Bank::A,
            BTreeMap::from([(
                "kernel".to_string(),
                ImageEntry {
                    size: 1,
                    sha256: [1; 32],
                },
            )]),
        );
        assert_eq!(
            check_manifest_row(Some(&per_file), &dir).unwrap(),
            ManifestRow::Unpinned
        );
    }

    #[test]
    fn check_manifest_row_live() {
        let rig = RowRig::new("check-live");
        let dir = rig.bank(Bank::A);
        let row = manifest_entry(Bank::A, live_row(&dir));
        assert_eq!(
            check_manifest_row(Some(&row), &dir).unwrap(),
            ManifestRow::Live
        );
        // The size is part of the row.
        let row = manifest_entry(
            Bank::A,
            ImageEntry {
                size: live_row(&dir).size + 1,
                ..live_row(&dir)
            },
        );
        assert!(matches!(
            check_manifest_row(Some(&row), &dir),
            Err(ManifestRowError::Mismatch { .. })
        ));
    }

    #[test]
    fn check_manifest_row_staged() {
        let rig = RowRig::new("check-staged");
        let p = rig.provider(true);
        rig.stage_rename(&p);
        let dir = rig.bank(Bank::A);
        let (size, sha256) = hsm::ivd::staged_manifest_digest(&dir).unwrap().unwrap();
        let row = manifest_entry(Bank::A, ImageEntry { size, sha256 });
        assert_eq!(
            check_manifest_row(Some(&row), &dir).unwrap(),
            ManifestRow::Staged
        );
    }

    #[test]
    fn check_manifest_row_disabled() {
        let rig = RowRig::new("check-disabled");
        let dir = rig.bank(Bank::A);
        let old = manifest_entry(Bank::A, live_row(&dir));
        rig.provider(false)
            .write_disabled_record(Bank::A, 2)
            .expect("disable");
        // Whatever the row says: the old manifest, none, or garbage.
        let garbage = manifest_entry(
            Bank::A,
            ImageEntry {
                size: 7,
                sha256: [7; 32],
            },
        );
        for row in [Some(&old), None, Some(&garbage)] {
            assert_eq!(
                check_manifest_row(row, &dir).unwrap(),
                ManifestRow::Disabled
            );
        }
    }

    #[test]
    fn check_manifest_row_mismatch() {
        let rig = RowRig::new("check-mismatch");
        let dir = rig.bank(Bank::A);
        let old = live_row(&dir);
        rig.fill(Bank::A, b"kernel swapped", 1);
        let row = manifest_entry(Bank::A, old);
        match check_manifest_row(Some(&row), &dir) {
            Err(ManifestRowError::Mismatch { row, manifest }) => {
                assert_eq!(row, old.sha256);
                assert_eq!(manifest, live_row(&dir).sha256);
            }
            other => panic!("expected a mismatch, got {other:?}"),
        }
    }

    #[test]
    fn check_manifest_row_missing_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let row = manifest_entry(
            Bank::A,
            ImageEntry {
                size: 1,
                sha256: [1; 32],
            },
        );
        for row in [Some(&row), None] {
            assert!(matches!(
                check_manifest_row(row, tmp.path()),
                Err(ManifestRowError::Manifest(_))
            ));
        }
    }
}
