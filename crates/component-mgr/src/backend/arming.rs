//! Node arming — arming is a node operation: the first execute on a node
//! arms every prepared banked member, under one boot-vector seal, and a later
//! execute on a member armed so finds its work done. A failed or cut arming
//! arms nothing: every member reads prepared again.
use super::*;

use machine_mgr::node_update::{ArmingMember, MemberState, NodeCoordinator};
use machine_mgr::system_bank_state::{SealOutcome, SharedSystemBankState};

/// The held seal of one node arming: open from the first member's activation
/// to the one seal. Dropped while open — the arming's future was dropped
/// mid-way — it discards the staged rows and ends the arming. It cannot undo
/// the members' own work: that is async (each member's `undo` is a future
/// over its NV and session state) and a drop can neither await nor block on
/// it. The vector then names none of their new banks, and the next start
/// settles any NV trial the vector does not name (`ota::settle_ended_trial`).
struct ArmingWindow {
    coord: Arc<NodeCoordinator>,
    vector: SharedSystemBankState,
    open: bool,
}

impl ArmingWindow {
    fn open(coord: &Arc<NodeCoordinator>, vector: &SharedSystemBankState) -> Self {
        coord.set_arming(true);
        vector.write().expect("selector poisoned").hold_seal();
        Self {
            coord: coord.clone(),
            vector: vector.clone(),
            open: true,
        }
    }

    /// The arming failed and its members are undone: drop the staged rows,
    /// end the arming.
    fn discard(mut self) {
        self.vector
            .write()
            .expect("selector poisoned")
            .discard_pending();
        self.close();
    }

    /// End the arming.
    fn close(&mut self) {
        self.coord.set_arming(false);
        self.open = false;
    }
}

impl Drop for ArmingWindow {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        tracing::error!(
            "node arming cut before its seal — staged boot-vector rows discarded; members may \
             hold NV state the next start settles"
        );
        if let Ok(mut v) = self.vector.write() {
            v.discard_pending();
        }
        self.close();
    }
}

impl<D: BlockDevice + Send + 'static> ComponentBackend<D> {
    /// Where this component stands for the node arming.
    pub(crate) fn member_state(&self) -> MemberState {
        let transfer = self
            .flash_transfer
            .lock()
            .unwrap()
            .as_ref()
            .map(|t| t.state);
        if transfer == Some(FlashState::AwaitingReboot) {
            return MemberState::Armed;
        }
        let session = self.flash_session.lock().unwrap();
        let Some(session) = session.as_ref() else {
            return MemberState::None;
        };
        // Not on the boot vector's shared seal: it activates on its own.
        if self.config.single_bank || self.owns_switch() {
            return MemberState::Other;
        }
        match session {
            // A disable manifest, and an update that may run in place, whose
            // own execute decides whether it does.
            FlashSessionState::AwaitingPayload { validated, .. }
                if validated.disable_target.is_some() =>
            {
                MemberState::Other
            }
            FlashSessionState::AwaitingPayload { in_place: true, .. } => MemberState::Other,
            FlashSessionState::Complete if transfer == Some(FlashState::AwaitingActivation) => {
                MemberState::Prepared
            }
            // Complete with parts the component holds itself, whose payloads it
            // still takes until an execute.
            FlashSessionState::AwaitingPayload { parts, present, .. }
                if self.manager_switched()
                    && transfer == Some(FlashState::AwaitingActivation)
                    && !parts.is_empty()
                    && absent_parts(parts, present).is_empty() =>
            {
                MemberState::Prepared
            }
            // Staged in place, or settled.
            FlashSessionState::Complete => MemberState::Other,
            FlashSessionState::AwaitingManifest | FlashSessionState::AwaitingPayload { .. } => {
                MemberState::Open
            }
        }
    }

    /// This component's part in the node arming: the closures hold it weakly.
    pub(crate) fn arming_member(self: &Arc<Self>) -> ArmingMember
    where
        D: Sync,
    {
        let weak = Arc::downgrade(self);
        let (state, ready) = (weak.clone(), weak.clone());
        let (arm, undo, settle) = (weak.clone(), weak.clone(), weak);
        ArmingMember {
            state: Arc::new(move || {
                state
                    .upgrade()
                    .map_or(MemberState::None, |b| b.member_state())
            }),
            ready: Arc::new(move || match ready.upgrade() {
                Some(b) => b.ready_to_arm().map_err(|e| e.to_string()),
                None => Err("component dropped".into()),
            }),
            arm: Arc::new(move || {
                let b = arm.upgrade();
                Box::pin(async move {
                    match b {
                        Some(b) => b.finalize_local().await.map_err(|e| e.to_string()),
                        None => Err("component dropped".into()),
                    }
                })
            }),
            undo: Arc::new(move || {
                let b = undo.upgrade();
                Box::pin(async move {
                    if let Some(b) = b {
                        b.undo_local();
                    }
                })
            }),
            settle: Arc::new(move || {
                if let Some(b) = settle.upgrade() {
                    b.settle_local();
                }
            }),
        }
    }

    /// The other registered members an arming by this component arms: the
    /// prepared ones, in registry order. Refused (`Busy`, naming them) while
    /// another member is still open — the arming is all members or none. The
    /// one rule for [`arm_node`](Self::arm_node) and for the members named to
    /// SOVDd before the execute starts (`execute_members`).
    pub(super) fn prepared_siblings(
        &self,
        coord: &NodeCoordinator,
    ) -> BackendResult<Vec<(String, ArmingMember)>> {
        let mut others = Vec::new();
        let mut open = Vec::new();
        for (id, member) in coord.members() {
            if id == self.entity_info.id {
                continue;
            }
            match (member.state)() {
                MemberState::Prepared => others.push((id, member)),
                MemberState::Open => open.push(id),
                _ => {}
            }
        }
        if !open.is_empty() {
            return Err(BackendError::Busy(format!(
                "arming refused: {} not prepared — prepare or delete them first",
                open.join(", ")
            )));
        }
        Ok(others)
    }

    /// Before this component's update is installed, and before a node arming
    /// holds the vector's seal: a component the manager switches runs the bank
    /// NV holds as committed, and has a committed boot-vector row naming it
    /// (`BankProvider::ensure_committed_row`), so a trial that ends, however
    /// it ends, ends on that row. An error refuses the update with NV and the
    /// other rows as they were. Any other component: nothing.
    pub(super) fn ready_to_arm(&self) -> BackendResult<()> {
        if !self.manager_switched() {
            return Ok(());
        }
        self.ensure_target_is_idle()?;
        self.bank_provider.ensure_committed_row().map_err(|e| {
            BackendError::Internal(format!(
                "update refused: '{}' has no committed boot-vector row to roll back to, and none \
                 was committed: {e}",
                self.entity_info.id
            ))
        })
    }

    /// Arm the node: this component, then every other prepared member in
    /// registry order, each running its own execute work while the shared
    /// vector holds its seal; then the one seal with every member's row, and
    /// the members settle. Refused, nothing armed, while another member is
    /// still open or a member is not ready
    /// ([`ready_to_arm`](Self::ready_to_arm)). The first failure — a member's
    /// or the seal's — undoes every member processed, in reverse, and
    /// discards the staged rows: nothing is armed, every member reads
    /// prepared again.
    pub(super) async fn arm_node(
        &self,
        coord: &Arc<NodeCoordinator>,
        vector: &SharedSystemBankState,
    ) -> BackendResult<()> {
        let me = &self.entity_info.id;
        let others = self.prepared_siblings(coord)?;
        self.ready_to_arm()?;
        for (id, member) in &others {
            (member.ready)().map_err(|e| {
                BackendError::Internal(format!("node arming failed at {id}: {e} — nothing armed"))
            })?;
        }

        let window = ArmingWindow::open(coord, vector);
        if let Err(e) = self.finalize_local().await {
            self.undo_local();
            window.discard();
            return Err(e);
        }
        for (i, (id, member)) in others.iter().enumerate() {
            if let Err(e) = (member.arm)().await {
                undo_all(&others[..=i]).await;
                self.undo_local();
                window.discard();
                return Err(BackendError::Internal(format!(
                    "node arming failed at {id}: {e} — nothing armed"
                )));
            }
        }
        let sealed = vector.write().expect("selector poisoned").release_seal();
        if !matches!(sealed, Ok(SealOutcome::Written)) {
            undo_all(&others).await;
            self.undo_local();
            window.discard();
            let why = match sealed {
                Err(e) => e.to_string(),
                Ok(_) => "no row staged".into(),
            };
            return Err(BackendError::Internal(format!(
                "boot vector not sealed for the node arming: {why} — nothing armed"
            )));
        }
        self.settle_local();
        for (_, member) in &others {
            (member.settle)();
        }
        let mut window = window;
        window.close();
        let members: Vec<&str> = std::iter::once(me.as_str())
            .chain(others.iter().map(|(id, _)| id.as_str()))
            .collect();
        tracing::info!(
            members = ?members,
            generation = vector.read().expect("selector poisoned").generation(),
            "node armed — one boot-vector seal for every prepared member"
        );
        Ok(())
    }

    /// Reverse this component's [`finalize_local`](Self::finalize_local)
    /// back to prepared: NV rolled back only if its install moved it, the
    /// reboot-owed bit cleared, the transfer awaiting activation again and the
    /// session complete. Its staging record is still there: a held seal does
    /// not remove it. What a bank activator wrote is not reversed — it wrote
    /// the inactive bank (slot), which nothing names once the staged rows are
    /// discarded.
    pub(crate) fn undo_local(&self) {
        if self.arm_installed.swap(false, Ordering::SeqCst) {
            let rolled = self.nv_write().and_then(|mut nv| {
                ota::rollback(&mut *nv, self.bank_set)
                    .map_err(|e| BackendError::Internal(format!("{e:?}")))
            });
            if let Err(e) = rolled {
                tracing::error!(bank_set = ?self.bank_set, error = %e, "arming undo: NV rollback failed");
            }
        }
        let mut ft = self.flash_transfer.lock().unwrap();
        let Some(t) = ft
            .as_mut()
            .filter(|t| t.state == FlashState::AwaitingReboot)
        else {
            return;
        };
        t.state = FlashState::AwaitingActivation;
        drop(ft);
        *self.flash_session.lock().unwrap() = Some(FlashSessionState::Complete);
        if let Err(e) = self.set_reboot_owed(false) {
            tracing::error!(bank_set = ?self.bank_set, error = %e, "arming undo: reboot-owed not cleared");
        }
    }

    /// After the arming's one seal: the bank this component activated is
    /// armed — its staging record goes (`BankProvider::settle_armed`).
    pub(crate) fn settle_local(&self) {
        let bank = self
            .nv
            .lock()
            .ok()
            .and_then(|nv| nv.read_boot_state())
            .map(|s| s.banks[self.bank_set.as_index()].active_bank);
        if let Some(bank) = bank {
            self.bank_provider.settle_armed(bank);
        }
    }

    /// This component's own execute work for a banked update: reconcile a
    /// manifest-only push, install into NV, activate the bank (seal its
    /// boot-vector row — or, inside a node arming, stage it on the held
    /// vector), the armed state, the reboot-owed bit. `finalize_flash` runs it
    /// alone for a component without a node arming, and as the first member
    /// of one; a sibling's arming runs it through this component's
    /// [`ArmingMember`].
    pub(super) async fn finalize_local(&self) -> BackendResult<()> {
        self.arm_installed.store(false, Ordering::SeqCst);
        self.ensure_target_is_idle()?;
        // Single-bank: in `activate_single_bank`, once an update NV has
        // recorded already is installed.
        if !self.config.single_bank {
            self.ensure_still_held(self.determine_target_bank()?)?;
        }
        // An update complete with parts the component holds itself still took
        // their payloads: no more once it executes.
        {
            let mut session = self.flash_session.lock().unwrap();
            if matches!(session.as_ref(), Some(FlashSessionState::AwaitingPayload { parts, present, .. })
                if !parts.is_empty() && absent_parts(parts, present).is_empty())
            {
                *session = Some(FlashSessionState::Complete);
            }
        }
        // Manifest-only / partial push reconciliation. The orchestrator pushed
        // the L2 manifest but no payload for some components — "the vehicle
        // already has these" (push path) or "fetch them yourself" (pull path).
        // Those components were never streamed, so the seal/sign that the
        // final payload upload normally fires never ran — finalize would
        // otherwise activate an empty, unsigned target bank (the guest can't
        // boot it → trial-boot exhaustion → auto-rollback). Detect the
        // un-pushed (absent) components and reconcile
        // it per part: copy-forward from the active bank (digest-verified),
        // else fetch by the signed content-address when the pull route
        // provided a session source; then seal the now-complete bank. Only
        // meaningful with an on-disk bank (`images_dir`); in-memory test
        // backends have no bank to reconcile and keep their prior behaviour.
        let manifest_only = if self.images_dir.is_some() {
            let session = self.flash_session.lock().unwrap();
            match session.as_ref() {
                Some(FlashSessionState::AwaitingPayload {
                    manifest_bytes,
                    parts,
                    present,
                    ..
                }) => Some((manifest_bytes.clone(), absent_parts(parts, present)))
                    .filter(|(_, absent)| !absent.is_empty()),
                _ => None,
            }
        } else {
            None
        };
        if let Some((manifest_bytes, absent)) = manifest_only {
            let target = self.determine_target_bank()?;
            let reconciled = self
                .reconcile_unpushed(&manifest_bytes, &absent, target)
                .await?;
            // Fold the reconciled files into the transfer inventory (parity with
            // the streamed path) — that inventory IS the declared part list the
            // seal below settles — then seal the now-complete bank. `seal`'s own
            // seed no-ops the just-written files and IVD-signs the full bank so
            // external secure boot / commit accept it.
            {
                let mut ft = self.flash_transfer.lock().unwrap();
                if let Some(ref mut t) = *ft {
                    t.streamed_files.extend(reconciled);
                }
            }
            self.ivd_sign_staged_bank(target)?;
            // Content-complete: advance exactly like the final payload upload would.
            *self.flash_session.lock().unwrap() = Some(FlashSessionState::Complete);
            {
                let mut ft = self.flash_transfer.lock().unwrap();
                if let Some(ref mut t) = *ft {
                    t.state = FlashState::AwaitingActivation;
                }
            }
            tracing::info!(
                bank_set = ?self.bank_set,
                target = ?target,
                reconciled_components = absent.len(),
                "manifest-only push reconciled: un-pushed components copied forward or fetched; target sealed",
            );
        }

        // Process staged package (HSM keys, firmware OTA install)
        let package_id = {
            let ft = self.flash_transfer.lock().unwrap();
            ft.as_ref()
                .map(|t| t.package_id.clone())
                .unwrap_or_default()
        };

        let mut single_bank_install = None;
        if !package_id.is_empty() {
            let packages = self.packages.lock().unwrap();
            if let Some(p) = packages.get(&package_id) {
                let manifest_type = p.validated.manifest_type;
                let raw_envelope = p.validated.raw_envelope.clone();
                drop(packages);

                // HSM key provisioning
                if manifest_type == ManifestType::HsmKeys {
                    if let Some(envelope) = raw_envelope.as_deref() {
                        if let Some(ref hsm) = self.hsm_provider {
                            let mut hsm_guard = hsm
                                .lock()
                                .map_err(|_| BackendError::Internal("HSM lock".into()))?;
                            hsm_guard.provision(envelope).map_err(|e| {
                                BackendError::Internal(format!("HSM provision: {e}"))
                            })?;

                            // Reload the HSM so it picks up the freshly-written
                            // keystore. The daemon's lifecycle is owned externally
                            // now (the host spawns the link-B backend); when a
                            // `post_provision_reload` hook is set, call it so the
                            // orchestrator reloads against the new keystore. There
                            // is no in-process daemon restart anymore.
                            if let Some(ref reload) = self.post_provision_reload {
                                reload();
                                tracing::info!(
                                    "HSM reloaded via post-provision hook (external daemon lifecycle)"
                                );
                            }

                            // Load keys from HSM into manifest provider.
                            // Public trust anchors come out as bytes;
                            // the device decryption key stays inside
                            // the HSM and is invoked via HsmKeyUnwrap.
                            let ka = hsm_guard.get_public_key(hsm::KeyRole::KeyAuthority).ok();
                            match hsm_guard.get_public_key(hsm::KeyRole::SoftwareAuthority) {
                                Ok(sw_key) => {
                                    drop(hsm_guard);
                                    // CEK unwrap routes through the crypto handle
                                    // (`HsmCryptoProvider`); the device key never
                                    // leaves the HSM. No crypto handle while
                                    // provisioned is a wiring bug.
                                    let Some(crypto) = self.hsm_crypto.as_ref() else {
                                        return Err(BackendError::Internal(
                                            "HSM provisioned but no HsmCryptoProvider attached — CEK unwrap requires crypto".into(),
                                        ));
                                    };
                                    let unwrap: std::sync::Arc<
                                        dyn sumo_onboard::decryptor::KeyUnwrap + Send + Sync,
                                    > = std::sync::Arc::new(hsm::HsmKeyUnwrap::from_crypto(
                                        crypto.clone(),
                                        hsm::KeyRole::DeviceDecryption.handle(),
                                    ));
                                    self.manifest_provider.update_keys(sw_key, Some(unwrap), ka);
                                    tracing::info!(
                                        "HSM keys provisioned; CEK unwrap routed through HSM"
                                    );
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "HSM provisioned but failed to load sw-authority: {e}"
                                    );
                                }
                            }
                        }
                    }
                }

                // Firmware OTA: run install (rename staged files, update NV)
                if manifest_type == ManifestType::Firmware {
                    // Staged files already written during payload uploads.
                    // OTA install (NV update + rename) happens here.
                    let (meta, sha, size) = {
                        let pkg = self.packages.lock().unwrap();
                        let p = pkg.get(&package_id);
                        (
                            p.map(|p| p.validated.image_meta.clone()),
                            p.and_then(|p| p.validated.image_sha256),
                            p.and_then(|p| p.validated.image_size).unwrap_or(0),
                        )
                    };
                    if self.config.single_bank {
                        // Single-bank: recorded only once the activator has
                        // run (`activate_single_bank` below).
                        single_bank_install = meta.map(|meta| (sha.unwrap_or([0; 32]), size, meta));
                    } else if let Some(meta) = meta {
                        let mut nv = self.nv_write()?;
                        match crate::ota::install_precomputed(
                            &mut *nv,
                            self.bank_set,
                            sha.unwrap_or([0; 32]),
                            size,
                            &meta,
                            self.config.single_bank,
                        ) {
                            Ok(_) => self.arm_installed.store(true, Ordering::SeqCst),
                            Err(e) => tracing::warn!(
                                bank_set = ?self.bank_set,
                                error = %e,
                                "install_precomputed failed during finalize (NV metadata not updated)"
                            ),
                        }
                    }
                }
            }
        }

        // Bank activation: route through the provider's `activate`, which runs
        // the activator (if any) then records the activation in the boot
        // selector. Read NV.active_bank directly — install_precomputed (above,
        // when it ran) just flipped it to the just-installed bank, which is
        // exactly the bank that has the payloads the activator needs.
        // determine_target_bank() would return the OTHER bank (active.other())
        // on first flash — that's empty and would make the activator fail with
        // "firmware not found". See 2c9d2d8 for the original fix to this race;
        // d25d967 re-introduced the determine_target_bank() call and reopened
        // the bug for first-ever-flash on activator-backed components. For VMs
        // (no activator) `activate` only seals the selector, so this runs
        // unconditionally.
        //
        // Single-bank: the activator runs on the staged update first, NV
        // records the install only after it returned `Ok`, and only then does
        // the staged update become the installed one.
        if self.config.single_bank {
            let meta = single_bank_install.as_ref().map(|(_, _, meta)| meta);
            self.activate_single_bank(meta, |nv| match &single_bank_install {
                Some((sha, size, meta)) => {
                    crate::ota::install_precomputed(nv, self.bank_set, *sha, *size, meta, true)
                        .map(|_| ())
                        .map_err(map_ota_error)
                }
                None => Ok(()),
            })?;
        } else {
            let wrote_to = {
                let nv = self
                    .nv
                    .lock()
                    .map_err(|_| BackendError::Internal("nv lock".into()))?;
                let state = nv
                    .read_boot_state()
                    .ok_or_else(|| BackendError::Internal("no boot state".into()))?;
                state.banks[self.bank_set.as_index()].active_bank
            };
            // Without the install in NV that is the bank the component runs,
            // with no trial to roll back: it is not switched.
            if self.reports_its_bank() && !self.arm_installed.load(Ordering::SeqCst) {
                return Err(BackendError::Internal(
                    "bank activation failed: the install is not recorded in NV — nothing \
                     activated; send the manifest again"
                        .into(),
                ));
            }
            if let Err(e) = self.bank_provider.activate(wrote_to) {
                tracing::error!(
                    bank_set = ?self.bank_set,
                    bank = ?wrote_to,
                    error = %e,
                    "bank activation failed during finalize — rolling back"
                );
                let rolled = self.nv_write().and_then(|mut nv| {
                    match ota::rollback(&mut *nv, self.bank_set) {
                        // Not in trial: the install above was not
                        // recorded, there is nothing to put back.
                        Ok(_) | Err(ota::OtaError::NotInTrial) => Ok(()),
                        Err(e) => Err(map_ota_error(e)),
                    }
                });
                self.arm_installed.store(false, Ordering::SeqCst);
                if let Err(nv_err) = rolled {
                    tracing::error!(
                        bank_set = ?self.bank_set,
                        bank = ?wrote_to,
                        error = %nv_err,
                        "NV could not be put back after the failed activation — it still records the bank as active, in trial"
                    );
                    return Err(BackendError::Internal(format!(
                        "bank activation failed: {e}; NV could not be put back, it still records \
                         bank {wrote_to:?} in trial: {nv_err}"
                    )));
                }
                return Err(BackendError::Internal(format!(
                    "bank activation failed: {e}"
                )));
            }
            // It runs the new bank already; the served DIDs follow.
            if self.owns_switch() {
                self.reread_running_bank();
            }
        }

        let mut ft = self.flash_transfer.lock().unwrap();
        if let Some(ref mut t) = *ft {
            // Single-bank components (HSM): finalize *writes* the new keys
            // immediately to the live store. There's no reboot trial — the
            // new state is in effect now. Skip AwaitingReboot and report
            // Activated directly so the orchestrator/viewer don't see a
            // theatrical "awaiting reboot" step that never happens.
            //
            // Dual-bank (boot, hypervisor, vm1, vm2): finalize flips the
            // next-boot bank pointer; new code starts running after the
            // orchestrator-driven `ecu_reset`. Not so a component that
            // switches itself: it runs the new bank now, in trial.
            t.state = if self.config.single_bank || self.owns_switch() {
                FlashState::Activated
            } else {
                FlashState::AwaitingReboot
            };
        }

        // Any component that owes a full node ECU reset to run its just-armed
        // state marks the durable reboot-owed bit — the only record of "a node
        // reboot is owed" that survives a power cycle (or a failed/refused
        // reset), which the in-memory flash state does not. It stays set until
        // the trial is resolved (commit/rollback/abort →
        // `resolve_node_transaction`) — except a rollback of a trial the node
        // already runs, which keeps it until the node boots again
        // (`ota::settle_rollback_restart` at start-up). It is the
        // durable "this node transaction is unresolved and needed a node reboot"
        // marker the flash gate refuses on, reported on
        // `x-ota-update-state.reboot_owed`, with `rebooted_since_arming` (from the
        // node boot id recorded here) saying whether the reboot has happened.
        //
        // This now covers BANKED `RequiresEcuReset` components (host-os), not
        // just write-through singleshots (rt). Why banked needs it: after arm,
        // `committed == false` alone reads as phase `Trial` (commit-allowed),
        // but the node hasn't rebooted into the armed bank yet — and a trial
        // that falls back to the recovery bank never will. The owed bit keeps
        // the transaction unresolved from arm until the verdict. `Local`-reset
        // components (VMs: qvm/process cycle) never owe a node reboot and are
        // excluded. Sibling-safe: the orchestrator
        // stages every component before any finalize (the ordering rt's
        // existing mark already relies on), so marking here never refuses a
        // not-yet-started sibling. See docs/design/node-update-state.md.
        if self.reset_kind() == machine_mgr::ResetKind::RequiresEcuReset {
            self.set_reboot_owed(true)?;
        }
        // The install is applied — the session-scoped pull source has served
        // its purpose (a later commit/rollback never fetches).
        *self.install_source.lock().unwrap() = None;
        Ok(())
    }

    /// Activate a single-bank component's staged update in the order its
    /// installed record follows: first every refusal the NV install record
    /// could answer for `meta` (`ota::check_install` — in trial, below the
    /// security floor, no boot state) is asked, before anything that cannot
    /// be undone; then the provider marks the update activating
    /// and runs the activator on it (`BankProvider::activate`); only after
    /// that returns `Ok` does `record_install` write the NV install record
    /// (gen, security floor, fw meta); only then does the staged update
    /// become the installed one (`BankProvider::promote`). A failed
    /// activator leaves NV and the live bank as they were and the update
    /// staged, marked as an activation that did not complete: an execute
    /// runs it again, no upload needed. After the activator, the NV record
    /// can fail only on NV I/O.
    pub(super) fn activate_single_bank(
        &self,
        meta: Option<&crate::ota::ImageMeta>,
        record_install: impl FnOnce(&mut NvStore<D>) -> BackendResult<()>,
    ) -> BackendResult<()> {
        // An update NV recorded whose promotion failed in this process: the
        // execute of it again installs it, and activates and records nothing.
        if self
            .bank_provider
            .settle_recorded(Bank::A)
            .map_err(|e| BackendError::Internal(format!("settle the staged update: {e}")))?
        {
            tracing::info!(bank_set = ?self.bank_set, "single-bank update NV had recorded — installed");
            self.refresh_did_cache();
            return Ok(());
        }
        self.ensure_still_held(Bank::A)?;
        if let Some(meta) = meta {
            crate::ota::check_install(&*self.nv_write()?, self.bank_set, meta).map_err(|e| {
                tracing::error!(
                    bank_set = ?self.bank_set,
                    error = %e,
                    "single-bank update refused before its activation — nothing changed"
                );
                map_ota_error(e)
            })?;
        }
        self.activation_running.store(true, Ordering::SeqCst);
        let activated = (|| {
            if let Err(e) = self.bank_provider.activate(Bank::A) {
                tracing::error!(
                    bank_set = ?self.bank_set,
                    error = %e,
                    "single-bank activation failed — NV and the installed bank unchanged, the update stays staged"
                );
                return Err(BackendError::Internal(format!(
                    "bank activation failed: {e}"
                )));
            }
            record_install(&mut *self.nv_write()?)?;
            self.bank_provider.promote(Bank::A).map_err(|e| {
                BackendError::Internal(format!(
                    "update activated and recorded in NV but not installed (the next start \
                     finishes it): {e}"
                ))
            })?;
            self.refresh_did_cache();
            Ok(())
        })();
        self.activation_running.store(false, Ordering::SeqCst);
        activated
    }
}

/// Undo `members`, in reverse order.
async fn undo_all(members: &[(String, ArmingMember)]) {
    for (_, member) in members.iter().rev() {
        (member.undo)().await;
    }
}
