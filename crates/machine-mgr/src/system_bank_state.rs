//! SystemBankState — the node's single signed, generation-counted boot
//! vector.
//!
//! This is `nv_store::NvBootState` *grown up*. Where `NvBootState` records a
//! per-bank-set `(active_bank, committed, boot_count)` triple with no global
//! ordering and no attestation, `SystemBankState` is the **one** answer to
//! "which bank does each component boot from", keyed by component id. Each
//! entry carries the bank and what was sealed into it (image sizes + SHA-256
//! by part name), and the vector as a whole carries:
//!
//! - a **global generation** counter (anti-rollback across the whole node, not
//!   per-bank-set), monotonic on `seal`;
//! - an **HSM signature** over the selector contents (anti-forge — a bootloader
//!   verifies before honouring the selector);
//! - an explicit **PRIMARY / SECONDARY** split:
//!   - `PRIMARY`  = the **booted** selector (`current`);
//!   - `SECONDARY` = the **rollback floor** (`committed`) — the selector the
//!     node falls back to if a trial fails.
//!
//! It is written atomically at exactly **one** point — [`SystemBankManager::seal`]
//! — and a failed write leaves the in-memory selector where it was and is
//! reported to the caller. It is intentionally **separate** from each component's per-bank IVD
//! manifest. `BankProvider::read_installed` (the signed CBOR manifest in a bank
//! dir) stays untouched: that answers "what firmware *is* installed in bank X",
//! this answers "which bank does the node *boot*". A provider may make its row
//! name that manifest instead of the parts: one image, `ivd-manifest.cbor`,
//! its size and SHA-256 — the row then follows the manifest (install, disable,
//! a commit in place), and a launch compares the bank with the row
//! (`component_mgr::bank_provider::check_manifest_row`).
//!
//! # Layering
//!
//! The selector STORAGE primitives — the on-medium [`SelectorBlob`], the
//! store contract ([`SelectorStore`] + stub / in-memory / file impls; the
//! store issues the generation and authenticates its contents) and the
//! attestation seam ([`Signer`] + stub / test impls) — now live
//! one crate down in [`nv_store::selector`], so a lower crate (e.g. `vm-boot`)
//! can read the selector without depending **up** on `machine-mgr`. They are
//! re-exported here so the `machine_mgr::system_bank_state::*` import surface is
//! unchanged. The transition engine ([`SystemBankManager`]) and the read-only
//! [`BootSelector`] view stay here.
//!
//! # Status: the boot / VM-launch authority
//!
//! This IS the authority for "which bank does each component boot from" on the
//! host: the OTA path
//! stages/seals/commits/rolls it back on every bank move, and boot + VM-launch
//! read it (`vm-boot::process_boot` reports from it; the host's auto-start
//! loop launches from `selector.active_bank`). `NvBootState` is NOT a
//! second boot authority — it holds the RUNNING-bank / OTA-target anchor and the
//! trial statistics (`boot_count` / `committed`), which the selector deliberately
//! does not duplicate (it derives trial structurally from PRIMARY ≠ SECONDARY).
//!
//! Storage today is [`FileSelectorStore`] (JSON files, human-inspectable): the
//! [`RecordSelectorStore`] over a file record. A host store is the same adapter
//! over its own [`BootRecord`]; the [`SelectorStore`] seam is the single swap point. The cache + transitions are unit-
//! tested against the in-memory seam (`InMemorySelectorStore`, gated behind
//! `test-seams`). `StubSelectorStore` remains the loud no-op default for
//! builds that wire no store.

use std::collections::BTreeMap;

use nv_store::types::Bank;

// The selector STORAGE primitives moved down into `nv-store` so a lower crate
// can read the selector without depending up on `machine-mgr`. Re-exported here
// so existing `machine_mgr::system_bank_state::*` paths still resolve.
pub use nv_store::selector::{
    boot_id_digest, BootVector, ComponentEntry, FileSelectorStore, ImageEntry, Outcome, Reason,
    Resolution, SelectorBlob, SelectorError, SelectorStore, Signer, SignerError, SlotSelect,
    StubSelectorStore, StubSigner, Transaction,
};
// In-memory test seams: only for test builds (this crate's own unit tests, or
// downstream cfg(test) users via the forwarding `test-seams` feature).
#[cfg(any(test, feature = "test-seams"))]
pub use nv_store::selector::{InMemorySelectorStore, SignerMode, SwitchableSigner, TestSigner};
// The boot-stage record seam and the one store over it.
#[cfg(any(test, feature = "test-seams"))]
pub use nv_store::boot_record::InMemoryBootRecord;
pub use nv_store::boot_record::{BootRecord, FileBootRecord, RecordCopy, RecordSelectorStore};

/// Compact one-line render of a boot vector's entries for logs, e.g.
/// `{os:A vm1:B}`. Order is
/// ascending component id. Keeps the mutation logs greppable + diffable across
/// boots so a lost/reverted slot is obvious at a glance.
fn render_slots(m: &BTreeMap<String, ComponentEntry>) -> String {
    let mut s = String::from("{");
    for (i, (id, entry)) in m.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{id}:{:?}", entry.bank));
    }
    s.push('}');
    s
}

// ---------------------------------------------------------------------------
// The manager
// ---------------------------------------------------------------------------

/// How [`SystemBankManager::load_retrying`] retries a load that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadRetry {
    /// Loads attempted in all, at least one.
    pub attempts: u32,
    /// Wait between two attempts.
    pub delay: std::time::Duration,
}

impl Default for LoadRetry {
    /// Five attempts one second apart.
    fn default() -> Self {
        Self {
            attempts: 5,
            delay: std::time::Duration::from_secs(1),
        }
    }
}

/// What [`SystemBankManager::observe_node_boot`] saw. It counts; it never
/// decides on a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootObservation {
    /// No armed trial: not in trial, no header, or no armed boot id.
    NotArmed,
    /// This boot is the arming boot or was already counted.
    AlreadyCounted { trial_boots: u8 },
    /// This boot was counted now; `trial_boots` is the new count.
    Counted { trial_boots: u8 },
}

/// In-memory view + transition engine over the selector partition.
///
/// Three selector maps model the lifecycle:
/// - `current`   = PRIMARY  = the booted selection;
/// - `committed` = SECONDARY = the rollback floor;
/// - `pending`   = in-memory staging that has **not** been written anywhere.
///
/// `generation` is the global counter of the *current* (PRIMARY) selection.
///
/// The crucial property: [`stage`](Self::stage) writes nothing — a reboot
/// between `stage` and [`seal`](Self::seal) boots the **old** selection,
/// because only `seal` touches PRIMARY. This is verified by the
/// reboot-mid-stage unit test.
pub struct SystemBankManager {
    store: Box<dyn SelectorStore>,
    /// PRIMARY / booted selection.
    current: BTreeMap<String, ComponentEntry>,
    /// Generation of `current`.
    generation: u64,
    /// SECONDARY / rollback-floor selection (+ its own generation).
    committed: BTreeMap<String, ComponentEntry>,
    committed_generation: u64,
    /// The transaction header recorded for `generation`. Meaningful only
    /// while in trial or when it carries a resolution.
    transaction: Option<Transaction>,
    /// In-memory staging; `None` until `stage` is called. Never persisted until
    /// `seal`.
    pending: Option<BTreeMap<String, ComponentEntry>>,
    /// Inside a [`hold_commit`](Self::hold_commit) window: `commit` writes
    /// nothing.
    commit_held: bool,
    /// A `commit` was asked for inside the window; the release runs it.
    commit_owed: bool,
    /// Inside a [`hold_seal`](Self::hold_seal) window: `seal` writes
    /// nothing.
    seal_held: bool,
    /// A `seal` was asked for inside the window, with this armed boot id; the
    /// release runs it.
    seal_owed: Option<Option<String>>,
}

/// What [`SystemBankManager::seal`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealOutcome {
    /// The staged selection is the PRIMARY now.
    Written,
    /// Inside a [`hold_seal`](SystemBankManager::hold_seal) window: nothing
    /// written; the release seals.
    Held,
    /// Nothing was staged; nothing written.
    Nothing,
}

impl SystemBankManager {
    /// Reconstruct on startup from the store. PRIMARY → `current` (+ its
    /// generation); SECONDARY → `committed`; the transaction header iff it was
    /// recorded for the primary generation; `pending = None`. Nothing is
    /// re-read after load.
    ///
    /// The store is chosen at runtime (a boxed trait object) so the same
    /// manager type backs both the production stub and a real file- or
    /// record-backed store without a generic parameter rippling through
    /// `MachineRegistry`.
    ///
    /// The store authenticates its contents: a copy that fails its check reads
    /// as absent. An absent PRIMARY (the stub case) yields empty maps at
    /// generation 0; an absent SECONDARY, an empty committed copy at
    /// generation 0. A copy or header the store could not read — including one
    /// its signer could not verify — is `Err`: nothing is loaded, so an
    /// unreadable record is never taken for an empty vector (and never
    /// reseeded). See [`Self::load_retrying`].
    ///
    /// A header recorded above the primary generation, on a committed vector
    /// and with no resolution, can only mean the boot stage restored the
    /// committed copy while the node was down (the store never leaves a header
    /// above the primary — see [`SelectorStore`]). It is recorded as resolved
    /// `rolled_back` / [`Reason::BootStage`], boot ids and count kept, for the
    /// primary generation — written first, adopted after; if the write fails,
    /// no header is adopted. An unreadable record never reaches this rule: it
    /// is `Err` before the header is read. Any other header recorded for
    /// another generation is stale and ignored.
    pub fn load(store: Box<dyn SelectorStore>) -> Result<Self, SelectorError> {
        let (current, generation) = match store.read_primary()? {
            Some(v) => (v.entries, v.generation),
            None => (BTreeMap::new(), 0),
        };
        let (committed, committed_generation) = match store.read_secondary()? {
            Some(v) => (v.entries, v.generation),
            None => (BTreeMap::new(), 0),
        };
        let transaction = match store.read_transaction()? {
            Some((gen, header)) if gen == generation => Some(header),
            Some((gen, header))
                if gen > generation && current == committed && header.resolution.is_none() =>
            {
                let header = Transaction {
                    resolution: Some(Resolution {
                        outcome: Outcome::RolledBack,
                        reason: Reason::BootStage,
                    }),
                    ..header
                };
                match store.write_transaction(generation, &header) {
                    Ok(()) => {
                        tracing::warn!(
                            trial_generation = gen,
                            generation,
                            trial_boots = header.trial_boots,
                            "boot-vector: trial ended by the boot stage — primary restored to the committed copy; recorded"
                        );
                        Some(header)
                    }
                    Err(e) => {
                        tracing::error!(
                            trial_generation = gen,
                            generation,
                            error = %e,
                            "boot-vector: boot-stage rollback could not be recorded"
                        );
                        None
                    }
                }
            }
            Some((gen, _)) => {
                tracing::warn!(
                    header_generation = gen,
                    generation,
                    "boot-vector: stale transaction header ignored"
                );
                None
            }
            None => None,
        };

        Ok(Self {
            store,
            current,
            generation,
            committed,
            committed_generation,
            transaction,
            pending: None,
            commit_held: false,
            commit_owed: false,
            seal_held: false,
            seal_owed: None,
        })
    }

    /// [`Self::load`] over a store from `make_store`, retried up to
    /// `retry.attempts` times `retry.delay` apart while it fails — a store
    /// whose signer is still coming up reads as unreadable, never as empty.
    /// Returns the last error once the attempts are spent: the caller then
    /// fails closed (exits non-zero) instead of serving or seeding over a
    /// vector it could not read. Blocks the calling thread while it waits.
    pub fn load_retrying(
        make_store: impl Fn() -> Box<dyn SelectorStore>,
        retry: LoadRetry,
    ) -> Result<Self, SelectorError> {
        let attempts = retry.attempts.max(1);
        let mut attempt = 1;
        loop {
            match Self::load(make_store()) {
                Ok(manager) => return Ok(manager),
                Err(e) if attempt < attempts => {
                    tracing::error!(
                        attempt,
                        attempts,
                        error = %e,
                        "boot-vector: the boot vector could not be read — retrying; nothing is seeded over it"
                    );
                    std::thread::sleep(retry.delay);
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Stage `bank` (with the `images` sealed into it, by part name) for
    /// `component_id` in the **in-memory** pending selection. The first
    /// `stage` since the last `seal`/`rollback` clones `current` as the base so
    /// the staged selection is a full boot vector, then overlays this entry.
    ///
    /// **Nothing is written** — neither PRIMARY nor SECONDARY changes. This is
    /// exactly why a reboot here boots the old selection.
    pub fn stage(&mut self, component_id: &str, bank: Bank, images: BTreeMap<String, ImageEntry>) {
        self.pending = Some(self.staged(component_id, bank, images));
    }

    /// The pending selection a [`stage`](Self::stage) of these arguments
    /// leaves.
    fn staged(
        &self,
        component_id: &str,
        bank: Bank,
        images: BTreeMap<String, ImageEntry>,
    ) -> BTreeMap<String, ComponentEntry> {
        let mut pending = self.pending.clone().unwrap_or_else(|| self.current.clone());
        pending.insert(component_id.to_string(), ComponentEntry::new(bank, images));
        pending
    }

    /// The header [`seal`](Self::seal) arms: armed at `armed_boot_id` (`None`
    /// ⇒ unknown, stored as zero), no boots counted, no resolution.
    fn armed_header(armed_boot_id: Option<&str>) -> Transaction {
        Transaction {
            armed_boot_id: armed_boot_id.map_or([0; 16], boot_id_digest),
            trial_boots: 0,
            counted_boot_id: [0; 16],
            resolution: None,
        }
    }

    /// Whether a [`stage`](Self::stage) of these arguments followed by a
    /// [`seal`](Self::seal) at `armed_boot_id` can write now (see
    /// [`SelectorStore::check_activate`]). Writes nothing and stages nothing;
    /// run it before a step the seal must follow and that cannot be undone.
    pub fn check_activate(
        &self,
        component_id: &str,
        bank: Bank,
        images: BTreeMap<String, ImageEntry>,
        armed_boot_id: Option<&str>,
    ) -> Result<(), SelectorError> {
        self.store.check_activate(
            &self.staged(component_id, bank, images),
            &Self::armed_header(armed_boot_id),
        )
    }

    /// Atomically promote the staged selection to PRIMARY (booted).
    ///
    /// Requires a prior `stage`. Activates `pending` in the store with a fresh
    /// transaction header armed at `armed_boot_id` (`None` ⇒ unknown, stored as
    /// zero), no boots counted, no resolution; the store issues the new
    /// generation (strictly above both copies) and the manager adopts it, then
    /// makes `pending` the new `current`. SECONDARY (the rollback floor) is
    /// deliberately untouched.
    ///
    /// Returns `Ok(Nothing)` (no-op, nothing written) when there is nothing
    /// staged. A failed activation returns `Err` with `pending`, `current` and
    /// `generation` untouched, so a retry seals the same selection.
    ///
    /// Inside a [`hold_seal`](Self::hold_seal) window it writes nothing: it
    /// remembers `armed_boot_id` and that a seal is owed, leaves `pending` in
    /// place and returns `Ok(Held)`; [`release_seal`](Self::release_seal)
    /// runs it.
    pub fn seal(&mut self, armed_boot_id: Option<&str>) -> Result<SealOutcome, SelectorError> {
        if self.seal_held {
            self.seal_owed = Some(armed_boot_id.map(str::to_string));
            return Ok(SealOutcome::Held);
        }
        self.seal_with(Self::armed_header(armed_boot_id))
            .map(|written| {
                if written {
                    SealOutcome::Written
                } else {
                    SealOutcome::Nothing
                }
            })
    }

    /// Open a window in which [`seal`](Self::seal) only stages: the node
    /// arming holds the seal while its members activate, so the shared vector
    /// is sealed once, with every member's row, by
    /// [`release_seal`](Self::release_seal) — or not at all,
    /// [`discard_pending`](Self::discard_pending). Until then the stored
    /// state is what `current`, `generation`, `is_trial` and
    /// `component_in_trial` report.
    pub fn hold_seal(&mut self) {
        self.seal_held = true;
    }

    /// Close the [`hold_seal`](Self::hold_seal) window. If a seal was asked
    /// for inside it and rows are staged, the one seal runs now, armed at the
    /// last boot id given: `Ok(Written)`; `Ok(Nothing)` otherwise. A failed
    /// seal still closes the window and leaves `pending` as it was — the
    /// caller discards it.
    pub fn release_seal(&mut self) -> Result<SealOutcome, SelectorError> {
        self.seal_held = false;
        let Some(armed_boot_id) = self.seal_owed.take() else {
            return Ok(SealOutcome::Nothing);
        };
        self.seal(armed_boot_id.as_deref())
    }

    /// Drop the staged rows and any owed seal without a store write, close a
    /// [`hold_seal`](Self::hold_seal) window, and tell the store
    /// ([`SelectorStore::discard_staged`]) so a store keeping staged state of
    /// its own drops it too.
    pub fn discard_pending(&mut self) {
        self.pending = None;
        self.seal_owed = None;
        self.seal_held = false;
        self.store.discard_staged();
    }

    /// [`seal`](Self::seal) for rows re-pinned outside an update transaction
    /// (a provider moving its row to follow its bank, not a new bank): the
    /// staged selection is activated with the transaction header the manager
    /// holds, unchanged — its boot ids, trial-boot count and resolution — so
    /// whatever reads that header (the owed restart of a verdict rollback, the
    /// start-up repairs) reads the same after it. With no header held, an
    /// unarmed one (unknown boot ids, nothing counted, no resolution). The
    /// header is re-recorded for the new generation; [`commit`](Self::commit)
    /// does not touch it.
    ///
    /// Refused inside a [`hold_seal`](Self::hold_seal) window, nothing
    /// written: a row pin there would seal the arming's rows early.
    pub fn seal_keeping_header(&mut self) -> Result<bool, SelectorError> {
        if self.seal_held {
            return Err(SelectorError::Unsignable(
                "a row re-pin inside a node arming — the arming seals the vector".into(),
            ));
        }
        let header = self
            .transaction
            .clone()
            .unwrap_or_else(|| Self::armed_header(None));
        self.seal_with(header)
    }

    fn seal_with(&mut self, header: Transaction) -> Result<bool, SelectorError> {
        let Some(pending) = self.pending.clone() else {
            return Ok(false);
        };
        let gen = self.store.activate(&pending, &header)?;
        self.pending = None;
        self.current = pending;
        self.generation = gen;
        self.transaction = Some(header);
        tracing::info!(
            op = "seal",
            generation = gen,
            slots = %render_slots(&self.current),
            "boot-selector SEAL → PRIMARY (new booted selection)"
        );
        Ok(true)
    }

    /// Promote the booted (PRIMARY) selection to the rollback floor (SECONDARY)
    /// — "the trial is over, this is now the floor" — at the *current*
    /// generation. PRIMARY is untouched. A failed commit returns `Err` with the
    /// floor untouched. Idempotent.
    ///
    /// Inside a [`hold_commit`](Self::hold_commit) window it writes nothing:
    /// it records that a commit is owed and returns `Ok`, and
    /// [`release_commit`](Self::release_commit) runs it.
    pub fn commit(&mut self) -> Result<(), SelectorError> {
        if self.commit_held {
            self.commit_owed = true;
            return Ok(());
        }
        self.store.commit()?;
        self.committed = self.current.clone();
        self.committed_generation = self.generation;
        tracing::info!(
            op = "commit",
            generation = self.generation,
            slots = %render_slots(&self.committed),
            "boot-selector COMMIT → SECONDARY (PRIMARY copied to rollback floor)"
        );
        Ok(())
    }

    /// Whether [`commit`](Self::commit) can run now (see
    /// [`SelectorStore::check_commit`]). Writes nothing; run it before a step
    /// the commit must follow and that cannot be undone.
    pub fn check_commit(&self) -> Result<(), SelectorError> {
        self.store.check_commit()
    }

    /// Open a window in which [`commit`](Self::commit) only records that a
    /// commit is owed. The node verdict holds the commit while it settles its
    /// members: the vector is shared, so one store commit settles all of them,
    /// and each member asking for its own would write the same commit again.
    /// The trial still stands inside the window — `is_trial` and
    /// `component_in_trial` report what the store holds.
    pub fn hold_commit(&mut self) {
        self.commit_held = true;
    }

    /// Close the [`hold_commit`](Self::hold_commit) window. If a commit was
    /// asked for inside it, it runs now, once: `Ok(true)`; `Ok(false)` when
    /// none was. A failed commit still closes the window and forgets the owed
    /// commit — a retry of the verdict asks for it again.
    pub fn release_commit(&mut self) -> Result<bool, SelectorError> {
        self.commit_held = false;
        if !std::mem::take(&mut self.commit_owed) {
            return Ok(false);
        }
        self.commit().map(|()| true)
    }

    /// Roll the booted (PRIMARY) selection back to the committed floor
    /// (SECONDARY): the store restores the secondary as the primary and records
    /// the transaction header resolved as rolled back for `reason` (boot ids and
    /// count kept) against the restored generation it reports; the manager
    /// adopts that generation, makes `committed` the new `current`, and clears
    /// any pending staging. A failed rollback returns `Err` with `current`,
    /// `generation`, the header and `pending` untouched.
    ///
    /// When the node is not in trial this writes nothing and keeps the
    /// recorded resolution (so a later verdict rollback does not overwrite the
    /// reason of an earlier one); it only drops pending staging.
    pub fn rollback(&mut self, reason: Reason) -> Result<(), SelectorError> {
        if !self.is_trial() {
            self.pending = None;
            return Ok(());
        }
        let header = Transaction {
            resolution: Some(Resolution {
                outcome: Outcome::RolledBack,
                reason,
            }),
            ..self.transaction.clone().unwrap_or(Transaction {
                armed_boot_id: [0; 16],
                trial_boots: 0,
                counted_boot_id: [0; 16],
                resolution: None,
            })
        };
        let gen = self.store.rollback(&header)?;
        // WARN, not info: a rollback DISCARDS the trial (overwrites PRIMARY with
        // the SECONDARY floor). If a freshly-sealed VM slot vanishes across a
        // reboot, THIS line firing is the smoking gun (active revert); its
        // ABSENCE means the loss was cache/durability, not a rollback.
        tracing::warn!(
            op = "rollback",
            generation = gen,
            slots = %render_slots(&self.committed),
            "boot-selector ROLLBACK → PRIMARY overwritten with SECONDARY floor (trial discarded)"
        );
        self.current = self.committed.clone();
        self.generation = gen;
        self.transaction = Some(header);
        self.pending = None;
        Ok(())
    }

    /// Count this node boot against the armed trial. `NotArmed` when the node
    /// is not in trial or PRIMARY carries no armed boot id; `AlreadyCounted`
    /// when `current_boot_id` is the arming boot or the last counted one (so a
    /// process restart within one boot counts nothing); otherwise the count
    /// goes up by one (saturating) and the header is rewritten for the same
    /// generation — neither copy is touched — persisted first, memory after,
    /// so a failed write leaves everything untouched. Never decides on a limit.
    pub fn observe_node_boot(
        &mut self,
        current_boot_id: &str,
    ) -> Result<BootObservation, SelectorError> {
        let Some(t) = self.transaction.as_ref().filter(|_| self.is_trial()) else {
            return Ok(BootObservation::NotArmed);
        };
        if t.armed_boot_id == [0; 16] {
            return Ok(BootObservation::NotArmed);
        }
        let id = boot_id_digest(current_boot_id);
        if id == t.armed_boot_id || id == t.counted_boot_id {
            return Ok(BootObservation::AlreadyCounted {
                trial_boots: t.trial_boots,
            });
        }
        let header = Transaction {
            trial_boots: t.trial_boots.saturating_add(1),
            counted_boot_id: id,
            ..t.clone()
        };
        self.store.write_transaction(self.generation, &header)?;
        let trial_boots = header.trial_boots;
        tracing::info!(
            op = "count_boot",
            generation = self.generation,
            trial_boots,
            "boot-selector trial boot counted → transaction header"
        );
        self.transaction = Some(header);
        Ok(BootObservation::Counted { trial_boots })
    }

    /// The transaction header recorded for the primary generation, if any.
    pub fn transaction(&self) -> Option<&Transaction> {
        self.transaction.as_ref()
    }

    /// Whether the node has rebooted since the trial was armed: `None` when
    /// there is no header, the armed id is unknown, or `current` is `None`.
    pub fn rebooted_since_arming(&self, current: Option<&str>) -> Option<bool> {
        let t = self.transaction.as_ref()?;
        if t.armed_boot_id == [0; 16] {
            return None;
        }
        Some(t.armed_boot_id != boot_id_digest(current?))
    }

    /// Whether a verdict rollback owes the node a restart: the header records
    /// the trial rolled back by a verdict, and `current` is the boot that was
    /// counted as a trial boot (known, not the arming boot) — the node still
    /// runs the content the rollback discarded. A rollback given before the
    /// node restarted into the trial, a boot-stage rollback, an unknown boot
    /// id on either side, or any later boot owes nothing.
    pub fn rollback_restart_owed(&self, current: Option<&str>) -> bool {
        let (Some(t), Some(current)) = (self.transaction.as_ref(), current) else {
            return false;
        };
        let id = boot_id_digest(current);
        t.resolution
            == Some(Resolution {
                outcome: Outcome::RolledBack,
                reason: Reason::Verdict,
            })
            && t.armed_boot_id != [0; 16]
            && id != t.armed_boot_id
            && id == t.counted_boot_id
    }

    /// The booted bank for `component_id` (from PRIMARY / `current`), or `None`
    /// if the node has no selection for that component.
    pub fn active_bank(&self, component_id: &str) -> Option<Bank> {
        self.current.get(component_id).map(|e| e.bank)
    }

    /// The booted entry for `component_id` (from PRIMARY / `current`), or
    /// `None` if the node has no selection for that component.
    pub fn entry(&self, component_id: &str) -> Option<&ComponentEntry> {
        self.current.get(component_id)
    }

    /// The committed-floor entry for `component_id` (from SECONDARY /
    /// `committed`), or `None` if the floor has no selection for it.
    pub fn committed_entry(&self, component_id: &str) -> Option<&ComponentEntry> {
        self.committed.get(component_id)
    }

    /// Whether the vector holds an entry for `component_id` in either copy. A
    /// PRIMARY that failed the store's check reads as absent while the
    /// committed floor still names the component's bank.
    pub fn has_row(&self, component_id: &str) -> bool {
        self.entry(component_id).is_some() || self.committed_entry(component_id).is_some()
    }

    /// Whether `component_id` is in a trial: its booted entry (PRIMARY) differs
    /// from its committed-floor entry (SECONDARY). An absent floor entry counts
    /// as different; a component with no booted entry is never in a trial.
    pub fn component_in_trial(&self, component_id: &str) -> bool {
        match self.entry(component_id) {
            Some(entry) => self.committed_entry(component_id) != Some(entry),
            None => false,
        }
    }

    /// Whether the node is in a trial: the booted selection (PRIMARY) differs
    /// from the committed floor (SECONDARY).
    pub fn is_trial(&self) -> bool {
        self.current != self.committed
    }

    /// Whether every component whose booted entry differs from its committed
    /// one (either side absent counts) is among `ids`.
    pub fn trial_only_in(&self, ids: &[&str]) -> bool {
        self.current
            .keys()
            .chain(self.committed.keys())
            .filter(|id| self.current.get(*id) != self.committed.get(*id))
            .all(|id| ids.contains(&id.as_str()))
    }

    /// The generation of the currently-booted (PRIMARY) selection.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The generation of the committed copy (SECONDARY); 0 when there is no
    /// committed copy.
    pub fn committed_generation(&self) -> u64 {
        self.committed_generation
    }

    /// Whether the node has **no** booted selection at all (PRIMARY is the
    /// empty map). True on a fresh node whose selector has never been sealed
    /// (the stub case, or before the first seed). A later bootstrap-if-empty
    /// path uses this; harmless today.
    pub fn is_empty(&self) -> bool {
        self.current.is_empty()
    }

    /// The ids among `ids` with no entry in the booted selection (PRIMARY).
    pub fn missing_entries<'a>(&self, ids: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        ids.into_iter()
            .filter(|id| !self.current.contains_key(*id))
            .map(str::to_string)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Shared handle + read-only selector view
// ---------------------------------------------------------------------------

/// A shared, interior-mutable handle to the one [`SystemBankManager`].
///
/// The manager is a single node-wide resource that the OTA/seed path mutates
/// (`stage`/`seal`/`commit`/`rollback`) while many readers only need
/// `active_bank` / `is_trial`. Wrapping it in `Arc<RwLock<…>>` lets
/// [`MachineRegistry`](crate::machine::MachineRegistry) hand out cheap clones:
/// a write handle ([`MachineRegistry::shared_selector`](crate::machine::MachineRegistry::shared_selector))
/// to the seed/OTA path and a read handle
/// ([`BootSelector`], via
/// [`MachineRegistry::boot_selector`](crate::machine::MachineRegistry::boot_selector))
/// to the read-mostly future consumers.
pub type SharedSystemBankState = std::sync::Arc<std::sync::RwLock<SystemBankManager>>;

/// Cheap, cloneable **read-only** view of the node's boot selector.
///
/// Hands future readers (vm-service, the providers) the two questions they
/// actually ask — "which bank does this component boot from?" and "are we in a
/// trial?" — without exposing any mutation seam. Each call takes a short-lived
/// read lock on the shared [`SystemBankManager`]; a poisoned lock is a
/// programming bug (a panic while a writer held the lock) and panics here too,
/// matching the in-memory store seams.
///
/// Additive: holding a `BootSelector` does **not** make a reader consult the
/// selector for a boot/bank decision — wiring readers to it is a later piece.
#[derive(Clone)]
pub struct BootSelector(SharedSystemBankState);

impl BootSelector {
    pub fn new(inner: SharedSystemBankState) -> Self {
        Self(inner)
    }

    /// The booted bank for `component_id` (PRIMARY), or `None` if the node has
    /// no selection for that component. See [`SystemBankManager::active_bank`].
    pub fn active_bank(&self, component_id: &str) -> Option<Bank> {
        self.0
            .read()
            .expect("selector poisoned")
            .active_bank(component_id)
    }

    /// The booted entry for `component_id` (PRIMARY), or `None` if the node
    /// has no selection for that component. See [`SystemBankManager::entry`].
    pub fn entry(&self, component_id: &str) -> Option<ComponentEntry> {
        self.0
            .read()
            .expect("selector poisoned")
            .entry(component_id)
            .cloned()
    }

    /// Whether the node is in a trial (PRIMARY differs from SECONDARY). See
    /// [`SystemBankManager::is_trial`].
    pub fn is_trial(&self) -> bool {
        self.0.read().expect("selector poisoned").is_trial()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mgr() -> SystemBankManager {
        SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap()
    }

    /// A row re-pinned after a verdict rollback the node still owes a restart
    /// for: the header — boot ids, count, resolution — is the same after the
    /// seal, after the commit, and after a reload; the owed restart stands.
    #[test]
    fn seal_keeping_header_leaves_the_transaction_header_as_it_was() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.stage("vm2", Bank::A, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written);
        m.commit().unwrap();
        m.stage("vm2", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(Some("boot-1")).unwrap(), SealOutcome::Written);
        m.observe_node_boot("boot-2").unwrap();
        m.rollback(Reason::Verdict).unwrap();
        assert!(m.rollback_restart_owed(Some("boot-2")));
        let header = m.transaction().cloned();

        let image = BTreeMap::from([(
            "ivd-manifest.cbor".to_string(),
            ImageEntry {
                size: 9,
                sha256: [9; 32],
            },
        )]);
        m.stage("vm1", Bank::A, image.clone());
        assert!(m.seal_keeping_header().unwrap());
        assert_eq!(m.transaction().cloned(), header, "after the seal");
        m.commit().unwrap();
        assert!(!m.is_trial());
        assert_eq!(m.transaction().cloned(), header, "after the commit");
        assert!(m.rollback_restart_owed(Some("boot-2")));

        let m = SystemBankManager::load(Box::new(store)).unwrap();
        assert_eq!(m.transaction().cloned(), header, "after a reload");
        assert!(m.rollback_restart_owed(Some("boot-2")));
        assert_eq!(m.entry("vm1").unwrap().images, image);
        assert_eq!(m.committed_entry("vm1").unwrap().images, image);
        assert_eq!(
            m.entry("vm2").unwrap().bank,
            Bank::A,
            "other rows as they were"
        );
    }

    /// No header held: the seal records an unarmed one.
    #[test]
    fn seal_keeping_header_without_a_header_records_an_unarmed_one() {
        let mut m = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        assert!(m.seal_keeping_header().unwrap());
        let t = m.transaction().unwrap();
        assert_eq!(t.armed_boot_id, [0; 16]);
        assert_eq!(t.trial_boots, 0);
        assert!(t.resolution.is_none());
    }

    #[test]
    fn stage_then_seal_writes_primary_only_and_enters_trial() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();

        // Establish a committed floor at A so the staged change is observable.
        m.stage("vm1", Bank::A, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written);
        m.commit().unwrap();
        assert!(!m.is_trial());

        // Stage B, seal.
        m.stage("vm1", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written);

        assert_eq!(m.active_bank("vm1"), Some(Bank::B));
        assert!(m.is_trial(), "current(B) != committed(A) => trial");

        // In-memory sectors: PRIMARY == new (B), SECONDARY == old (A).
        let primary = store.read_primary().unwrap().expect("primary written");
        let secondary = store.read_secondary().unwrap().expect("secondary written");
        assert_eq!(primary.entries["vm1"].bank, Bank::B);
        assert_eq!(secondary.entries["vm1"].bank, Bank::A);
    }

    #[test]
    fn stage_seal_commit_clears_trial_and_both_sectors_match() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();

        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();

        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();

        assert!(!m.is_trial());
        let primary = store.read_primary().unwrap().unwrap();
        let secondary = store.read_secondary().unwrap().unwrap();
        assert_eq!(primary.entries["vm1"].bank, Bank::B);
        assert_eq!(secondary.entries["vm1"].bank, Bank::B);
    }

    #[test]
    fn stage_seal_rollback_returns_to_floor() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();

        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap(); // floor = A

        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap(); // trial = B
        assert_eq!(m.active_bank("vm1"), Some(Bank::B));

        m.rollback(Reason::Verdict).unwrap();
        assert_eq!(m.active_bank("vm1"), Some(Bank::A));
        assert!(!m.is_trial());
        let primary = store.read_primary().unwrap().unwrap();
        assert_eq!(
            primary.entries["vm1"].bank,
            Bank::A,
            "PRIMARY rewritten to floor on rollback"
        );
    }

    #[test]
    fn reboot_mid_stage_boots_old() {
        // The load-bearing safety property: a reboot AFTER stage but BEFORE
        // seal boots the OLD selection, because stage writes nothing.
        let store = InMemorySelectorStore::new();

        {
            let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
            m.stage("vm1", Bank::A, BTreeMap::new());
            m.seal(None).unwrap();
            m.commit().unwrap(); // committed floor = A, PRIMARY = A

            // Stage B but DO NOT seal, then drop the manager (== reboot).
            m.stage("vm1", Bank::B, BTreeMap::new());
            assert_eq!(
                m.active_bank("vm1"),
                Some(Bank::A),
                "pre-seal, current still reflects A"
            );
        }

        // Fresh load from the SAME store: must see the old (A) selection,
        // because the staged B was never persisted.
        let m2 = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert_eq!(
            m2.active_bank("vm1"),
            Some(Bank::A),
            "reboot mid-stage boots old selection"
        );
        assert!(!m2.is_trial());
    }

    #[test]
    fn component_in_trial_true_when_floor_lacks_entry() {
        let mut m = mgr();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        assert!(m.committed_entry("vm1").is_none());
        assert!(m.component_in_trial("vm1"));
    }

    #[test]
    fn component_in_trial_true_when_banks_differ() {
        let mut m = mgr();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.stage("vm2", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        assert_eq!(m.entry("vm1").map(|e| e.bank), Some(Bank::B));
        assert_eq!(m.committed_entry("vm1").map(|e| e.bank), Some(Bank::A));
        assert!(m.component_in_trial("vm1"));
        assert!(!m.component_in_trial("vm2"), "vm2 unchanged since commit");
    }

    #[test]
    fn component_in_trial_false_when_equal() {
        let mut m = mgr();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        assert!(!m.component_in_trial("vm1"));
    }

    #[test]
    fn component_in_trial_false_when_primary_lacks_entry() {
        let mut m = mgr();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        assert!(m.entry("vm2").is_none());
        assert!(!m.component_in_trial("vm2"));
    }

    #[test]
    fn generation_increments_on_seal() {
        let mut m = mgr();
        assert_eq!(m.generation(), 0);

        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        assert_eq!(m.generation(), 1);

        m.stage("vm2", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        assert_eq!(m.generation(), 2);

        // commit doesn't bump the PRIMARY generation.
        m.commit().unwrap();
        assert_eq!(m.generation(), 2);
    }

    #[test]
    fn stub_seams_are_loud_and_nonfatal() {
        // The production stubs must not panic and must behave as "empty,
        // accept-all": load yields empty/gen-0, seal no-ops to a None read.
        let mut m = SystemBankManager::load(Box::new(StubSelectorStore)).unwrap();
        assert_eq!(m.generation(), 0);
        assert_eq!(m.active_bank("vm1"), None);
        assert_eq!(
            m.seal(None).unwrap(),
            SealOutcome::Nothing,
            "nothing staged => seal is a no-op"
        );

        m.stage("vm1", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written); // writes are dropped by the stub, but in-mem state advances
        assert_eq!(m.active_bank("vm1"), Some(Bank::B));
        assert_eq!(m.generation(), 1);
    }

    // --- a failed store write leaves the in-memory selector where it was ---

    #[test]
    fn failed_seal_leaves_state_untouched_and_retry_uses_same_generation() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap(); // floor = A at gen 1

        m.stage("vm1", Bank::B, BTreeMap::new());
        store.set_fail_writes(true);
        assert!(m.seal(None).is_err());
        assert_eq!(m.active_bank("vm1"), Some(Bank::A), "current untouched");
        assert_eq!(m.generation(), 1, "generation untouched");
        assert!(m.pending.is_some(), "pending kept for the retry");
        assert_eq!(store.read_primary().unwrap().unwrap().generation, 1);

        store.set_fail_writes(false);
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written);
        assert_eq!(m.active_bank("vm1"), Some(Bank::B));
        assert_eq!(
            m.generation(),
            2,
            "same gen the first attempt would have had"
        );
        assert!(m.pending.is_none());
        assert_eq!(store.read_primary().unwrap().unwrap().generation, 2);
    }

    #[test]
    fn failed_commit_leaves_floor_untouched() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap(); // trial B over floor A

        store.set_fail_writes(true);
        assert!(m.commit().is_err());
        assert_eq!(m.committed["vm1"].bank, Bank::A);
        assert_eq!(m.committed_generation, 1);
        assert!(m.is_trial(), "still in trial");
        assert_eq!(store.read_secondary().unwrap().unwrap().generation, 1);
    }

    #[test]
    fn failed_rollback_leaves_state_untouched() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap(); // trial B at gen 2
        m.stage("vm2", Bank::B, BTreeMap::new()); // something pending

        store.set_fail_writes(true);
        assert!(m.rollback(Reason::Verdict).is_err());
        assert_eq!(m.active_bank("vm1"), Some(Bank::B));
        assert_eq!(m.generation(), 2);
        assert!(m.pending.is_some(), "pending untouched");
        assert_eq!(store.read_primary().unwrap().unwrap().generation, 2);
    }

    #[test]
    fn seal_with_nothing_staged_writes_nothing() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Nothing);
        assert_eq!(store.write_count(), 0);
        assert!(store.read_primary().unwrap().is_none());
    }

    #[test]
    fn commit_twice_is_ok_with_one_write_each() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        let before = store.write_count();

        m.commit().unwrap();
        assert_eq!(store.write_count(), before + 1);
        m.commit().unwrap();
        assert_eq!(store.write_count(), before + 2);
        assert!(!m.is_trial());
        assert_eq!(store.read_secondary().unwrap().unwrap().generation, 1);
    }

    // --- the held commit of a node verdict ---

    /// Floor vm1=A, trial vm1=B.
    fn in_trial() -> (InMemorySelectorStore, SystemBankManager) {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        (store, m)
    }

    #[test]
    fn commits_inside_a_held_window_write_nothing_and_the_release_writes_once() {
        let (store, mut m) = in_trial();
        let before = store.write_count();
        m.hold_commit();
        m.commit().unwrap();
        m.commit().unwrap();
        assert_eq!(store.write_count(), before, "nothing written in the window");
        assert!(m.is_trial(), "the trial stands in the window");
        assert!(m.component_in_trial("vm1"));
        assert_eq!(m.committed_generation(), 1);

        assert!(m.release_commit().unwrap());
        assert_eq!(store.write_count(), before + 1, "one commit");
        assert!(!m.is_trial());
        assert_eq!(m.committed_generation(), 2);
        assert_eq!(store.read_secondary().unwrap().unwrap().generation, 2);

        // The window is closed: a commit writes again.
        m.commit().unwrap();
        assert_eq!(store.write_count(), before + 2);
    }

    #[test]
    fn a_release_with_nothing_owed_writes_nothing() {
        let (store, mut m) = in_trial();
        let before = store.write_count();
        m.hold_commit();
        assert!(!m.release_commit().unwrap());
        assert_eq!(store.write_count(), before);
        assert!(m.is_trial());
    }

    #[test]
    fn a_failed_release_closes_the_window_and_forgets_the_owed_commit() {
        let (store, mut m) = in_trial();
        let before = store.write_count();
        m.hold_commit();
        m.commit().unwrap();
        store.set_fail_writes(true);
        assert!(m.release_commit().is_err());
        assert!(m.is_trial(), "still in trial");
        assert_eq!(m.committed_generation(), 1);
        store.set_fail_writes(false);

        assert!(!m.release_commit().unwrap(), "nothing owed any more");
        assert_eq!(store.write_count(), before);
        m.commit().unwrap();
        assert_eq!(store.write_count(), before + 1, "the window is closed");
        assert!(!m.is_trial());
    }

    // --- the held seal of a node arming ---

    /// A store that counts [`SelectorStore::discard_staged`] calls.
    struct DiscardCounting {
        inner: InMemorySelectorStore,
        discards: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SelectorStore for DiscardCounting {
        fn read_primary(&self) -> Result<Option<BootVector>, SelectorError> {
            self.inner.read_primary()
        }
        fn read_secondary(&self) -> Result<Option<BootVector>, SelectorError> {
            self.inner.read_secondary()
        }
        fn activate(
            &self,
            entries: &BTreeMap<String, ComponentEntry>,
            header: &Transaction,
        ) -> Result<u64, SelectorError> {
            self.inner.activate(entries, header)
        }
        fn commit(&self) -> Result<(), SelectorError> {
            self.inner.commit()
        }
        fn rollback(&self, header: &Transaction) -> Result<u64, SelectorError> {
            self.inner.rollback(header)
        }
        fn read_transaction(&self) -> Result<Option<(u64, Transaction)>, SelectorError> {
            self.inner.read_transaction()
        }
        fn write_transaction(
            &self,
            generation: u64,
            header: &Transaction,
        ) -> Result<(), SelectorError> {
            self.inner.write_transaction(generation, header)
        }
        fn discard_staged(&self) {
            self.discards
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// vm1 and vm2 committed on A.
    fn committed_pair() -> (InMemorySelectorStore, SystemBankManager) {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.stage("vm2", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        (store, m)
    }

    #[test]
    fn seals_inside_a_held_window_write_nothing_and_the_release_seals_once() {
        let (store, mut m) = committed_pair();
        let before = store.write_count();
        m.hold_seal();
        m.stage("vm1", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(Some("boot-x")).unwrap(), SealOutcome::Held);
        m.stage("vm2", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(Some("boot-a")).unwrap(), SealOutcome::Held);
        assert_eq!(store.write_count(), before, "nothing written in the window");
        assert_eq!(m.generation(), 1);
        assert!(!m.is_trial(), "the stored state stands in the window");
        assert!(!m.component_in_trial("vm1"));
        assert_eq!(m.active_bank("vm1"), Some(Bank::A));

        assert_eq!(m.release_seal().unwrap(), SealOutcome::Written);
        assert_eq!(store.write_count(), before + 1, "one seal");
        let primary = store.read_primary().unwrap().unwrap();
        assert_eq!(primary.entries["vm1"].bank, Bank::B);
        assert_eq!(primary.entries["vm2"].bank, Bank::B);
        assert!(m.component_in_trial("vm1") && m.component_in_trial("vm2"));
        assert_eq!(
            m.transaction().unwrap().armed_boot_id,
            boot_id_digest("boot-a"),
            "armed at the last boot id given"
        );

        // The window is closed: a seal writes again.
        m.stage("vm1", Bank::A, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written);
        assert_eq!(store.write_count(), before + 2);
    }

    #[test]
    fn a_release_with_no_seal_owed_writes_nothing() {
        let (store, mut m) = committed_pair();
        let before = store.write_count();
        m.hold_seal();
        assert_eq!(m.release_seal().unwrap(), SealOutcome::Nothing);
        assert_eq!(store.write_count(), before);
    }

    #[test]
    fn a_failed_release_closes_the_window_and_keeps_pending() {
        let (store, mut m) = committed_pair();
        m.hold_seal();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        store.set_fail_writes(true);
        assert!(m.release_seal().is_err());
        store.set_fail_writes(false);
        assert_eq!(m.active_bank("vm1"), Some(Bank::A));
        // `pending` is still there: a seal outside the window writes it.
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Written);
        assert_eq!(m.active_bank("vm1"), Some(Bank::B));
    }

    #[test]
    fn discard_pending_writes_nothing_and_tells_the_store() {
        let discards = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let inner = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(DiscardCounting {
            inner: inner.clone(),
            discards: discards.clone(),
        }))
        .unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        let before = inner.write_count();

        m.hold_seal();
        m.stage("vm1", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Held);
        m.discard_pending();
        assert_eq!(inner.write_count(), before, "nothing written");
        assert_eq!(discards.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(m.release_seal().unwrap(), SealOutcome::Nothing);
        // The window is closed and nothing is staged.
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Nothing);
        assert_eq!(m.active_bank("vm1"), Some(Bank::A));
    }

    #[test]
    fn a_row_repin_inside_a_held_window_is_refused() {
        let (store, mut m) = committed_pair();
        let before = store.write_count();
        m.hold_seal();
        m.stage("vm1", Bank::A, BTreeMap::new());
        assert!(m.seal_keeping_header().is_err());
        assert_eq!(store.write_count(), before);
        m.discard_pending();
        assert!(
            !m.seal_keeping_header().unwrap(),
            "outside the window again"
        );
    }

    // --- the PRIMARY transaction header ---

    /// A node in trial: floor vm1=A committed, then vm1=B sealed armed at
    /// `armed`.
    fn armed_trial(armed: Option<&str>) -> (InMemorySelectorStore, SystemBankManager) {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(armed).unwrap();
        (store, m)
    }

    #[test]
    fn seal_arms_the_primary_header_and_the_backup_never_carries_one() {
        let (store, mut m) = armed_trial(Some("boot-a"));
        let want = Transaction {
            armed_boot_id: boot_id_digest("boot-a"),
            trial_boots: 0,
            counted_boot_id: [0; 16],
            resolution: None,
        };
        assert_eq!(m.transaction(), Some(&want));
        assert_eq!(
            store.read_transaction().unwrap(),
            Some((m.generation(), want.clone())),
            "the header is recorded for the primary generation"
        );

        m.commit().unwrap();
        assert_eq!(
            store.read_secondary().unwrap(),
            store.read_primary().unwrap(),
            "the backup is a plain vector"
        );
        assert_eq!(
            store.read_transaction().unwrap(),
            Some((m.generation(), want)),
            "header untouched by commit"
        );

        // The header survives a reload.
        let m2 = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert_eq!(m2.transaction(), m.transaction());
    }

    #[test]
    fn rollback_records_the_reason_and_is_a_no_op_when_not_in_trial() {
        let (store, mut m) = armed_trial(Some("boot-a"));
        m.rollback(Reason::TrialBootLimit).unwrap();
        let resolved = Some(Resolution {
            outcome: Outcome::RolledBack,
            reason: Reason::TrialBootLimit,
        });
        let primary = store.read_primary().unwrap().unwrap();
        assert_eq!(primary.entries["vm1"].bank, Bank::A);
        let (gen, t) = store.read_transaction().unwrap().unwrap();
        assert_eq!(gen, primary.generation);
        assert_eq!(t.resolution, resolved);
        assert_eq!(t.armed_boot_id, boot_id_digest("boot-a"), "ids kept");
        assert_eq!(m.transaction().unwrap().resolution, resolved);

        // Not in trial any more: a verdict rollback writes nothing and keeps
        // the recorded reason.
        let writes = store.write_count();
        m.rollback(Reason::Verdict).unwrap();
        assert_eq!(store.write_count(), writes);
        assert_eq!(m.transaction().unwrap().resolution, resolved);
        assert_eq!(
            store.read_transaction().unwrap().unwrap().1.resolution,
            resolved
        );
    }

    #[test]
    fn rebooted_since_arming_follows_the_header() {
        assert_eq!(mgr().rebooted_since_arming(Some("x")), None, "no header");
        let (_, m) = armed_trial(None);
        assert_eq!(m.rebooted_since_arming(Some("x")), None, "armed unknown");
        let (_, m) = armed_trial(Some("boot-a"));
        assert_eq!(m.rebooted_since_arming(None), None);
        assert_eq!(m.rebooted_since_arming(Some("boot-a")), Some(false));
        assert_eq!(m.rebooted_since_arming(Some("boot-b")), Some(true));
    }

    #[test]
    fn rollback_restart_owed_only_in_the_counted_trial_boot() {
        // Rolled back by a verdict in the boot counted as a trial boot: owed
        // there, and also after a reload of the store in that boot.
        let (store, mut m) = armed_trial(Some("boot-a"));
        m.observe_node_boot("boot-b").unwrap();
        assert!(!m.rollback_restart_owed(Some("boot-b")), "a trial is open");
        m.rollback(Reason::Verdict).unwrap();
        assert!(m.rollback_restart_owed(Some("boot-b")));
        assert!(!m.rollback_restart_owed(None), "boot id unknown");
        assert!(!m.rollback_restart_owed(Some("boot-a")), "the arming boot");
        assert!(!m.rollback_restart_owed(Some("boot-c")), "a later boot");
        let m = SystemBankManager::load(Box::new(store)).unwrap();
        assert!(m.rollback_restart_owed(Some("boot-b")), "reloaded");

        // Rolled back in the arming boot: nothing owed.
        let (_, mut m) = armed_trial(Some("boot-a"));
        m.rollback(Reason::Verdict).unwrap();
        assert!(!m.rollback_restart_owed(Some("boot-a")));

        // Armed at an unknown boot: nothing owed.
        let (_, mut m) = armed_trial(None);
        m.rollback(Reason::Verdict).unwrap();
        assert!(!m.rollback_restart_owed(Some("boot-b")));

        // Any other reason: nothing owed.
        let (_, mut m) = armed_trial(Some("boot-a"));
        m.observe_node_boot("boot-b").unwrap();
        m.rollback(Reason::BootStage).unwrap();
        assert!(!m.rollback_restart_owed(Some("boot-b")));
    }

    #[test]
    fn observe_node_boot_not_armed_outside_a_trial_or_without_an_armed_id() {
        let mut m = mgr();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(Some("boot-a")).unwrap();
        m.commit().unwrap();
        assert_eq!(
            m.observe_node_boot("boot-b").unwrap(),
            BootObservation::NotArmed
        );

        let (_, mut m) = armed_trial(None);
        assert_eq!(
            m.observe_node_boot("boot-b").unwrap(),
            BootObservation::NotArmed
        );
    }

    #[test]
    fn observe_node_boot_counts_each_distinct_boot_once() {
        let (store, mut m) = armed_trial(Some("boot-a"));
        let gen = m.generation();
        assert_eq!(
            m.observe_node_boot("boot-a").unwrap(),
            BootObservation::AlreadyCounted { trial_boots: 0 },
            "the arming boot is not a trial boot"
        );
        assert_eq!(
            m.observe_node_boot("boot-b").unwrap(),
            BootObservation::Counted { trial_boots: 1 }
        );
        let writes = store.write_count();
        assert_eq!(
            m.observe_node_boot("boot-b").unwrap(),
            BootObservation::AlreadyCounted { trial_boots: 1 }
        );
        assert_eq!(store.write_count(), writes, "a repeat writes nothing");
        assert_eq!(
            m.observe_node_boot("boot-c").unwrap(),
            BootObservation::Counted { trial_boots: 2 }
        );

        let primary = store.read_primary().unwrap().unwrap();
        assert_eq!(primary.generation, gen, "same generation");
        assert_eq!(primary.entries["vm1"].bank, Bank::B, "same entries");
        let (header_gen, t) = store.read_transaction().unwrap().unwrap();
        assert_eq!(header_gen, gen, "header recorded for the same generation");
        assert_eq!(t.trial_boots, 2);
        assert_eq!(t.counted_boot_id, boot_id_digest("boot-c"));
        assert!(m.is_trial());
    }

    #[test]
    fn failed_observe_node_boot_leaves_memory_unchanged() {
        let (store, mut m) = armed_trial(Some("boot-a"));
        let before = m.transaction().cloned();
        store.set_fail_writes(true);
        assert!(m.observe_node_boot("boot-b").is_err());
        assert_eq!(m.transaction().cloned(), before);
        store.set_fail_writes(false);
        assert_eq!(
            m.observe_node_boot("boot-b").unwrap(),
            BootObservation::Counted { trial_boots: 1 }
        );
    }

    #[test]
    fn seal_adopts_the_generation_the_store_issued() {
        let store = InMemorySelectorStore::new();
        store.set_next_generation(42);
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();

        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        assert_eq!(m.generation(), 42);
        m.commit().unwrap();

        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        assert_eq!(m.generation(), 43);
        assert_eq!(store.read_transaction().unwrap().unwrap().0, 43);
    }

    #[test]
    fn stale_transaction_header_is_ignored_on_load() {
        let store = InMemorySelectorStore::new();
        let h = Transaction {
            armed_boot_id: boot_id_digest("x"),
            trial_boots: 0,
            counted_boot_id: [0; 16],
            resolution: None,
        };
        let h2 = Transaction {
            trial_boots: 4,
            ..h.clone()
        };
        let e = BTreeMap::from([(
            "vm1".to_string(),
            ComponentEntry::new(Bank::A, BTreeMap::new()),
        )]);
        assert_eq!(store.activate(&e, &h).unwrap(), 1);
        assert_eq!(store.activate(&e, &h).unwrap(), 2);

        // A header below the primary generation.
        store.write_transaction(1, &h2).unwrap();
        let writes = store.write_count();
        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert!(m.transaction().is_none(), "stale header dropped");
        assert_eq!(m.generation(), 2);
        assert_eq!(m.rebooted_since_arming(Some("x")), None);
        assert_eq!(store.write_count(), writes, "load wrote nothing");

        // A header above the primary while in trial (no committed copy) is
        // not the boot stage's doing: dropped too.
        store.write_transaction(5, &h2).unwrap();
        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert!(m.is_trial());
        assert!(m.transaction().is_none(), "stale header dropped");

        // The same header recorded for the primary generation is kept.
        store.write_transaction(2, &h2).unwrap();
        let m = SystemBankManager::load(Box::new(store)).unwrap();
        assert_eq!(m.transaction(), Some(&h2));
    }

    /// A committed vector at generation 1 and a trial at generation 2 whose
    /// header has counted three boots — the state the boot stage acts on.
    fn trial_with_three_counted_boots() -> (InMemorySelectorStore, Transaction) {
        let store = InMemorySelectorStore::new();
        let h = Transaction {
            armed_boot_id: boot_id_digest("boot-a"),
            trial_boots: 0,
            counted_boot_id: [0; 16],
            resolution: None,
        };
        assert_eq!(store.activate(&entries("vm1", Bank::A), &h).unwrap(), 1);
        store.commit().unwrap();
        assert_eq!(store.activate(&entries("vm1", Bank::B), &h).unwrap(), 2);
        let counted = Transaction {
            trial_boots: 3,
            counted_boot_id: boot_id_digest("boot-d"),
            ..h
        };
        store.write_transaction(2, &counted).unwrap();
        (store, counted)
    }

    #[test]
    fn boot_stage_rollback_is_recorded_at_load_with_the_count_kept() {
        let (store, counted) = trial_with_three_counted_boots();
        store.boot_stage_rollback();

        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        let recorded = Transaction {
            resolution: Some(Resolution {
                outcome: Outcome::RolledBack,
                reason: Reason::BootStage,
            }),
            ..counted
        };
        assert_eq!(m.generation(), 1);
        assert!(!m.is_trial());
        assert_eq!(m.transaction(), Some(&recorded));
        assert_eq!(
            store.read_transaction().unwrap(),
            Some((1, recorded.clone())),
            "persisted for the restored generation"
        );

        let writes = store.write_count();
        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert_eq!(m.transaction(), Some(&recorded), "read back as recorded");
        assert_eq!(store.write_count(), writes, "a second load writes nothing");
    }

    #[test]
    fn boot_stage_rollback_record_failure_leaves_no_header() {
        let (store, _) = trial_with_three_counted_boots();
        store.boot_stage_rollback();
        store.set_fail_writes(true);

        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert!(m.transaction().is_none());
        assert_eq!(m.generation(), 1);
    }

    #[test]
    fn observe_node_boot_rewrites_only_the_header() {
        let (store, mut m) = armed_trial(Some("boot-a"));
        let writes = store.write_count();
        let (primary, secondary) = (
            store.read_primary().unwrap(),
            store.read_secondary().unwrap(),
        );

        assert_eq!(
            m.observe_node_boot("boot-b").unwrap(),
            BootObservation::Counted { trial_boots: 1 }
        );

        assert_eq!(store.write_count(), writes + 1, "exactly one write");
        assert_eq!(store.read_primary().unwrap(), primary, "primary untouched");
        assert_eq!(
            store.read_secondary().unwrap(),
            secondary,
            "secondary untouched"
        );
        let (gen, t) = store.read_transaction().unwrap().unwrap();
        assert_eq!(gen, m.generation());
        assert_eq!(t.trial_boots, 1);
        assert_eq!(t.counted_boot_id, boot_id_digest("boot-b"));
    }

    #[test]
    fn rollback_restores_the_committed_generation_the_store_reports() {
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        assert_eq!(m.generation(), 1);
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        assert_eq!(m.generation(), 2);

        m.rollback(Reason::Verdict).unwrap();

        assert_eq!(m.generation(), 1);
        assert!(!m.is_trial());
        assert_eq!(
            m.transaction().unwrap().resolution,
            Some(Resolution {
                outcome: Outcome::RolledBack,
                reason: Reason::Verdict
            })
        );
        assert_eq!(
            store.read_primary().unwrap(),
            store.read_secondary().unwrap()
        );
        assert_eq!(store.read_transaction().unwrap().unwrap().0, 1);
    }

    // --- over a boot stage record that routes part of the vector ---

    fn raw_file(dir: &std::path::Path, name: &str) -> SelectorBlob {
        serde_json::from_slice(&std::fs::read(dir.join(name)).unwrap()).unwrap()
    }

    fn partial_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "sumo-partial-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    /// `{os: A, vm1: vm1}` staged and sealed through a manager.
    fn stage_os_vm1(m: &mut SystemBankManager, os: Bank, vm1: Bank) {
        m.stage("os", os, BTreeMap::new());
        m.stage("vm1", vm1, BTreeMap::new());
        m.seal(None).unwrap();
    }

    #[test]
    fn unreadable_record_fails_the_load_and_is_never_loaded_as_empty() {
        let dir = partial_dir("unreadable-load");
        let record = InMemoryBootRecord::routing(["os"]);
        let store = RecordSelectorStore::over(record.clone(), &dir, Box::new(TestSigner));
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        stage_os_vm1(&mut m, Bank::A, Bank::A);

        record.set_fail_reads(true);
        assert!(store.read_primary().is_err());
        assert!(
            store.commit().is_err(),
            "never Ok over an unreadable primary"
        );
        assert!(matches!(
            SystemBankManager::load(Box::new(store.clone())),
            Err(SelectorError::Unreadable(_))
        ));

        record.set_fail_reads(false);
        let m = SystemBankManager::load(Box::new(store)).unwrap();
        assert_eq!(m.active_bank("vm1"), Some(Bank::A));
        assert_eq!(m.committed_generation(), 0, "nothing was committed");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn boot_stage_rollback_makes_manager_rows_follow_the_committed_copy_and_is_recorded() {
        let dir = partial_dir("boot-stage-rollback");
        let record = InMemoryBootRecord::routing(["os"]);
        let store = RecordSelectorStore::over(record.clone(), &dir, Box::new(TestSigner));

        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        stage_os_vm1(&mut m, Bank::A, Bank::A);
        m.commit().unwrap();
        let floor = m.generation();
        // A vm1-only change arms a trial; two boots were counted.
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(Some("boot-a")).unwrap();
        let trial = m.generation();
        assert!(trial > floor);
        let mut counted = m.transaction().unwrap().clone();
        counted.trial_boots = 2;
        store.write_transaction(trial, &counted).unwrap();

        // The boot stage gives up on the trial while the node is down.
        record.boot_stage_rollback();
        assert_eq!(
            store.read_primary().unwrap(),
            store.read_secondary().unwrap()
        );
        let restored = store.read_primary().unwrap().unwrap();
        assert_eq!(restored.generation, floor);
        assert_eq!(restored.entries["vm1"].bank, Bank::A);

        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert_eq!(m.generation(), floor);
        let tx = m
            .transaction()
            .expect("the boot-stage rollback is recorded");
        assert_eq!(
            tx.resolution,
            Some(Resolution {
                outcome: Outcome::RolledBack,
                reason: Reason::BootStage
            })
        );
        assert_eq!(tx.trial_boots, 2);
        assert_eq!(raw_file(&dir, "transaction").generation, floor);
        let rows = raw_file(&dir, "rows");
        assert_eq!(rows.generation, trial, "the trial's rows are untouched");
        assert_eq!(rows.entries["vm1"].bank, Bank::B);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_header_without_rows_at_its_generation_is_not_a_boot_stage_rollback() {
        let dir = partial_dir("header-without-rows");
        let record = InMemoryBootRecord::routing(["os"]);
        let store = RecordSelectorStore::over(record.clone(), &dir, Box::new(TestSigner));
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        stage_os_vm1(&mut m, Bank::A, Bank::A);
        m.commit().unwrap();
        let g = m.generation();

        // A header left by an older layout: above the primary, no rows there.
        let blob = SelectorBlob::signed(
            g + 5,
            BTreeMap::new(),
            Some(Transaction {
                armed_boot_id: [0; 16],
                trial_boots: 1,
                counted_boot_id: [0; 16],
                resolution: None,
            }),
            &TestSigner,
        )
        .unwrap();
        std::fs::write(
            dir.join("transaction"),
            serde_json::to_vec_pretty(&blob).unwrap(),
        )
        .unwrap();
        let file = std::fs::read(dir.join("transaction")).unwrap();
        let writes = record.write_count();

        assert_eq!(store.read_transaction().unwrap(), None);
        let m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        assert!(m.transaction().is_none());
        assert_eq!(record.write_count(), writes);
        assert_eq!(std::fs::read(dir.join("transaction")).unwrap(), file);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_entries_lists_ids_without_an_entry() {
        let mut m = mgr();
        m.stage("os", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();

        assert_eq!(
            m.missing_entries(["os", "vm1", "hsm"]),
            vec!["vm1".to_string(), "hsm".to_string()]
        );
        assert!(m.missing_entries(["os"]).is_empty());
    }

    /// One component's entries with a sealed kernel image.
    fn entries(id: &str, bank: Bank) -> BTreeMap<String, ComponentEntry> {
        let images = BTreeMap::from([(
            "kernel".to_string(),
            ImageEntry {
                size: 4096,
                sha256: [0xAB; 32],
            },
        )]);
        BTreeMap::from([(id.to_string(), ComponentEntry::new(bank, images))])
    }

    #[test]
    fn file_store_round_trips_both_slots() {
        // Unique per-run dir under the system temp dir so concurrent test
        // binaries don't collide.
        let dir = std::env::temp_dir().join(format!(
            "sumo-selector-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let header = Transaction {
            armed_boot_id: [0; 16],
            trial_boots: 0,
            counted_boot_id: [0; 16],
            resolution: None,
        };

        // Write through one store...
        let writer = FileSelectorStore::new(&dir, Box::new(TestSigner));
        assert_eq!(
            writer.activate(&entries("vm2", Bank::A), &header).unwrap(),
            1
        );
        writer.commit().unwrap();
        assert_eq!(
            writer.activate(&entries("vm1", Bank::B), &header).unwrap(),
            2
        );

        // ...read back through a fresh one (no shared in-process state).
        let reader = FileSelectorStore::new(&dir, Box::new(TestSigner));
        let vector = |generation, entries| {
            Some(BootVector {
                generation,
                entries,
            })
        };
        assert_eq!(
            reader.read_primary().unwrap(),
            vector(2, entries("vm1", Bank::B))
        );
        assert_eq!(
            reader.read_secondary().unwrap(),
            vector(1, entries("vm2", Bank::A))
        );
        assert_eq!(reader.read_transaction().unwrap(), Some((2, header)));

        // The slots are the named files, not the .tmp staging files.
        assert!(dir.join("primary").exists());
        assert!(dir.join("secondary").exists());

        // Digest + signature serialize as hex strings, not JSON byte arrays.
        let raw = std::fs::read_to_string(dir.join("primary")).unwrap();
        assert!(
            raw.contains("\"sha256\": \""),
            "sha256 is a hex string:\n{raw}"
        );
        assert!(
            !raw.contains("\"sha256\": ["),
            "sha256 must not be a byte array"
        );
        assert!(
            raw.contains("\"signature\": \""),
            "signature is a hex string"
        );
        // One key per line; no legacy slot map unless configured.
        assert!(
            raw.contains("\"size\": 4096,\n"),
            "image size is a number:\n{raw}"
        );
        assert!(!raw.contains("selectors"), "no legacy slot map:\n{raw}");

        std::fs::remove_dir_all(&dir).expect("cleanup temp dir");
    }

    /// A partial record that counts [`BootRecord::discard_staged`] calls.
    #[derive(Clone)]
    struct DiscardCountingRecord {
        inner: InMemoryBootRecord,
        discards: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl BootRecord for DiscardCountingRecord {
        fn routes(&self, component_id: &str) -> bool {
            self.inner.routes(component_id)
        }
        fn read(&self, copy: RecordCopy) -> Result<Option<BootVector>, SelectorError> {
            self.inner.read(copy)
        }
        fn activate(&self, rows: &BTreeMap<String, ComponentEntry>) -> Result<u64, SelectorError> {
            self.inner.activate(rows)
        }
        fn commit(&self) -> Result<(), SelectorError> {
            self.inner.commit()
        }
        fn rollback(&self) -> Result<u64, SelectorError> {
            self.inner.rollback()
        }
        fn discard_staged(&self) {
            self.discards
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn discard_pending_over_a_record_store_tells_the_record() {
        let dir = partial_dir("discard-pending");
        let record = DiscardCountingRecord {
            inner: InMemoryBootRecord::routing(["os"]),
            discards: std::sync::Arc::default(),
        };
        let store = RecordSelectorStore::over(record.clone(), &dir, Box::new(TestSigner));
        let mut m = SystemBankManager::load(Box::new(store)).unwrap();
        stage_os_vm1(&mut m, Bank::A, Bank::A);
        let before = record.inner.write_count();

        m.hold_seal();
        m.stage("os", Bank::B, BTreeMap::new());
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Held);
        m.discard_pending();
        assert_eq!(record.discards.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(record.inner.write_count(), before, "nothing written");
        assert_eq!(m.seal(None).unwrap(), SealOutcome::Nothing);
        assert_eq!(m.active_bank("os"), Some(Bank::A));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
