use super::*;

/// What [`ComponentBackend::reconcile_staging`] found without an upload: the
/// staged parts kept (component index, file) and the component indices of the
/// parts the component holds itself.
type SettledParts = (Vec<(usize, hsm::ivd::IvdFile)>, Vec<usize>);

/// The part id a client uploads the manifest itself under.
const MANIFEST_PART_ID: &str = "manifest";

impl<D: BlockDevice + Send + 'static> ComponentBackend<D> {
    /// Reconcile the manifested-but-un-pushed components `absent` (component
    /// indices, in manifest order) so the target bank is
    /// content-complete, each part DIGEST-VERIFIED against the manifest's
    /// declared plaintext image digest. Per part, in order:
    ///
    /// 1. **Copy-forward** from the active bank when its on-disk content hashes
    ///    to exactly what the manifest declared ("the vehicle already has
    ///    this" — the push path's manifest-only case, and the pull path's
    ///    cheap local half of copy-vs-fetch).
    /// 2. **Fetch by content-address** when copy-forward can't satisfy the
    ///    part AND the pull route provided a session [`machine_mgr::InstallSource`]
    ///    AND the (T2-signed) manifest URI carries a content-address: the blob
    ///    streams from the untrusted CAS through the two-checksum pipeline
    ///    (outer = signed content-address, inner = manifest `image_digest`)
    ///    straight into the target bank.
    /// 3. Otherwise FAIL the install rather than sealing a bank whose bytes
    ///    don't match the manifest's promise.
    ///
    /// Returns the copied files as an [`hsm::ivd::IvdFile`] inventory so the caller
    /// can fold them into the flash transfer's `streamed_files` (parity with the
    /// pushed path). A no-op returning empty when there are no un-pushed components.
    pub(super) async fn reconcile_unpushed(
        &self,
        manifest_bytes: &[u8],
        absent: &[usize],
        target: Bank,
    ) -> BackendResult<Vec<hsm::ivd::IvdFile>> {
        if absent.is_empty() {
            return Ok(Vec::new());
        }
        let images_dir = self.images_dir.as_ref().ok_or_else(|| {
            BackendError::Internal(
                "manifest-only push needs an images_dir to reconcile the target bank".into(),
            )
        })?;

        // Resolve the active bank from NV; `target` is its sibling (never self-copy).
        let active = {
            let nv = self
                .nv
                .lock()
                .map_err(|_| BackendError::Internal("nv lock".into()))?;
            let state = nv
                .read_boot_state()
                .ok_or_else(|| BackendError::Internal("no boot state".into()))?;
            state.banks[self.bank_set.as_index()].active_bank
        };
        if active == target {
            return Err(BackendError::Internal(
                "copy-forward: target bank == active bank — refusing to self-copy".into(),
            ));
        }

        let set_name = self.bank_spec.dir_name.as_str();
        let active_dir = images_dir
            .join(set_name)
            .join(crate::bank_provider::bank_dir_name(active));
        let target_dir = images_dir
            .join(set_name)
            .join(crate::bank_provider::bank_dir_name(target));

        // Decode the stored manifest — `validated.image_sha256` is None for a
        // header-only manifest, so the per-component expected digest comes from
        // the SUIT manifest itself.
        let envelope = sumo_codec::decode::decode_envelope(manifest_bytes)
            .map_err(|e| BackendError::Internal(format!("reconcile decode manifest: {e:?}")))?;
        let manifest = sumo_onboard::manifest::Manifest { envelope };

        // One puller per reconcile pass, built lazily on the first part that
        // needs a fetch — push-path finalizes never pay for it.
        let mut cas_puller: Option<puller::Puller> = None;

        let mut done = Vec::with_capacity(absent.len());
        for &i in absent {
            let expected = manifest
                .image_digest(i)
                .map(|d| d.0.bytes.clone())
                .ok_or_else(|| {
                    BackendError::Internal(format!(
                        "reconcile: manifest has no image_digest for component {i}"
                    ))
                })?;
            // Name from the component-id part, not the (content-address) uri.
            let name = crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))?;

            match crate::bank_seed::copy_forward_file(&active_dir, &target_dir, &name, &expected) {
                Ok((sha256, size)) => {
                    tracing::info!(
                        component = i,
                        file = %name,
                        size,
                        "reconcile: active bank content matches manifest digest — copied to target",
                    );
                    done.push(hsm::ivd::IvdFile {
                        relative_path: name,
                        sha256: sha256.to_vec(),
                        size,
                    });
                }
                Err(copy_err) => {
                    // Copy-forward can't satisfy this part — fall back to
                    // fetching it by content-address IF the pull route provided
                    // a session source and the (signed) manifest URI carries an
                    // address. Otherwise the copy-forward refusal stands: never
                    // seal a bank whose bytes don't match the manifest promise.
                    let source = self.install_source.lock().unwrap().clone();
                    let uri = manifest.uri(i).map(str::to_owned);
                    let fetchable = source
                        .zip(uri)
                        .filter(|(_, u)| puller::content_address_sha256(u).is_some());
                    let Some((src, uri)) = fetchable else {
                        return Err(BackendError::Internal(format!(
                            "reconcile refused for component {i}: {copy_err}; \
                             no fetch source / content-addressed uri to fall back to"
                        )));
                    };
                    if cas_puller.is_none() {
                        cas_puller = Some(
                            puller::Puller::new(&src.cas_base_url, &src.trust_anchor).map_err(
                                |e| BackendError::Internal(format!("reconcile: build puller: {e}")),
                            )?,
                        );
                    }
                    let p = cas_puller.as_ref().unwrap();
                    // `sha256:<hex>` names content but isn't fetchable as-is —
                    // map it onto the repo's blob path. The mapped path still
                    // carries the content-address for the outer verify.
                    let path = puller::cas_fetch_path(&uri);
                    let outer_size = p.blob_size(&path).await.map_err(|e| {
                        BackendError::Internal(format!(
                            "reconcile: blob size for component {i}: {e}"
                        ))
                    })?;
                    // CAS temp lives beside the bank dirs (NOT inside the
                    // target bank) so the bank's prune at the next manifest
                    // never destroys a resumable partial.
                    let cas_tmp = images_dir.join(set_name).join("cas");
                    std::fs::create_dir_all(&cas_tmp).map_err(|e| {
                        BackendError::Internal(format!("reconcile: create cas tmp dir: {e}"))
                    })?;
                    let writer = self
                        .bank_provider
                        .open_payload_writer(target, &name)
                        .map_err(|e| {
                            sink_error(&format!("reconcile: open bank writer for {name}"), e)
                        })?;
                    let key_unwrap = self.manifest_provider.key_unwrap_for_decryption();
                    let fetched = crate::streaming::fetch_and_install_component(
                        p,
                        &path,
                        outer_size,
                        manifest_bytes,
                        i,
                        key_unwrap,
                        &expected,
                        writer,
                        &cas_tmp,
                    )
                    .await;
                    let (size, sha256) = match fetched {
                        Ok(x) => x,
                        Err(e) => {
                            // `open_payload_writer` pre-created the bank file;
                            // a failed fetch must not leave even a partial
                            // artifact in the target bank (mirror of
                            // copy_forward_file's remove-on-mismatch). The
                            // resumable ciphertext partial in `cas/` is kept.
                            let _ = std::fs::remove_file(target_dir.join(&name));
                            return Err(e);
                        }
                    };
                    tracing::info!(
                        component = i,
                        file = %name,
                        size,
                        uri = %uri,
                        "reconcile: fetched by content-address into the target bank \
                         (copy-forward said: {copy_err})",
                    );
                    done.push(hsm::ivd::IvdFile {
                        relative_path: name,
                        sha256: sha256.to_vec(),
                        size: size as u64,
                    });
                }
            }
        }
        Ok(done)
    }

    /// Drop any in-flight flash session state. Safe to call when no session
    /// is in flight (no-op). Does NOT undo a finalized install (bank pointer
    /// stays where it was) — that's the caller's responsibility, gated by
    /// `FlashCaps.abortable_after_finalize`.
    pub fn clear_flash_session(&self) {
        *self.flash_session.lock().unwrap() = None;
        *self.flash_transfer.lock().unwrap() = None;
        *self.upload_phase.lock().unwrap() = None;
        *self.install_source.lock().unwrap() = None;
        self.packages.lock().unwrap().clear();
        self.manifests.lock().unwrap().clear();
        self.payloads.lock().unwrap().clear();
        self.manifest_describe.lock().unwrap().clear();
        self.uploaded_parts.lock().unwrap().clear();
    }

    /// Terminal session teardown shared by every abort path: drop the staging
    /// session AND resolve this component's node-transaction membership (the
    /// gate staged it at `start_flash`). Pre-finalize only — callers reject
    /// post-finalize aborts first. The verified parts the target bank holds
    /// stay, with the staging record; the record forgets the update id (and,
    /// single-bank, an activation that did not complete), so it is a part
    /// cache now, not a held update. The next manifest keeps the parts it can
    /// re-verify and removes the rest — a re-registration aborts the session
    /// it replaces, so discarding them would break its resume. A single-bank
    /// component's live bank is never touched here: its update is staged
    /// beside it. Best-effort: a record error logs but doesn't mask the
    /// abort.
    pub fn abort_session(&self) -> BackendResult<()> {
        self.ensure_updatable()?;
        let had_session = self.flash_session.lock().unwrap().is_some();
        self.clear_flash_session();
        *self.update_id.lock().unwrap() = None;
        // Only touch the record when a session was actually in flight: with
        // no session, target_bank() may be the LIVE bank (single-bank
        // components target their only bank) and this is called as a
        // stale-DELETE no-op.
        if had_session {
            let bank = self.bank_provider.target_bank();
            let forgotten = self
                .bank_provider
                .staging_record(bank)
                .and_then(|rec| match rec {
                    Some(mut rec) if rec.update_id.is_some() || rec.activating => {
                        rec.update_id = None;
                        rec.activating = false;
                        self.bank_provider.write_staging_record(bank, Some(&rec))
                    }
                    _ => Ok(()),
                });
            if let Err(e) = forgotten {
                tracing::warn!(error = %e, "abort: staging record still names the update");
            }
        }
        self.resolve_node_transaction()
    }

    /// A fresh staging record for `parts`, stamped with this session's update
    /// id, the node boot id and the time now.
    pub(super) fn new_staging_record(&self, parts: Vec<StagedPart>) -> StagingRecord {
        StagingRecord {
            version: StagingRecord::VERSION,
            update_id: self.update_id.lock().unwrap().clone(),
            node_boot_id: self.node_boot_id.clone(),
            started_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            parts,
            held: Vec::new(),
            sealed: false,
            activating: false,
        }
    }

    /// Refuse a manifest with a part named [`MANIFEST_PART_ID`] for a
    /// component that holds its content itself: its `needs` says that name for
    /// the manifest. Any other component: nothing.
    fn ensure_no_part_is_named_manifest(
        &self,
        manifest: &sumo_onboard::manifest::Manifest,
    ) -> BackendResult<()> {
        if self.bank_provider.held_content().is_none() {
            return Ok(());
        }
        for i in (0..manifest.component_count()).filter(|&i| manifest.image_digest(i).is_some()) {
            if crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))
                .is_ok_and(|name| name == MANIFEST_PART_ID)
            {
                return Err(BackendError::InvalidRequest(format!(
                    "manifest part name '{MANIFEST_PART_ID}' is reserved for the manifest itself, \
                     for a component that holds its content itself"
                )));
            }
        }
        Ok(())
    }

    /// Settle `bank` against a freshly validated manifest before any payload
    /// arrives. Each part the staging record names is kept when it is the
    /// on-medium part of a manifest component, its recorded digest is that
    /// component's `image_digest`, and the bytes still hash to it; anything
    /// else the bank holds toward an install goes (`prune_target`), and torn
    /// staging leftovers with it. The record is rewritten with the kept parts
    /// — or removed when the manifest owes no payload.
    ///
    /// A part not kept is then asked of a component that holds its content
    /// itself ([`resolve_held`](Self::resolve_held)); the ones it holds are
    /// recorded as `held`.
    ///
    /// Returns the kept parts as the transfer's inventory, with the component
    /// index each one settles, and the component indices of the held parts.
    pub(super) fn reconcile_staging(
        &self,
        bank: Bank,
        manifest: &sumo_onboard::manifest::Manifest,
        parts: &[usize],
    ) -> BackendResult<SettledParts> {
        let record = self
            .bank_provider
            .staging_record(bank)
            .map_err(|e| BackendError::Internal(format!("read staging record: {e}")))?;
        let mut kept: Vec<(usize, hsm::ivd::IvdFile)> = Vec::new();
        for staged in record.iter().flat_map(|r| r.parts.iter()) {
            let component = parts.iter().copied().find(|&i| {
                !kept.iter().any(|(k, _)| *k == i)
                    && crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))
                        .is_ok_and(|n| n == staged.name)
                    && manifest
                        .image_digest(i)
                        .is_some_and(|d| hex::encode(&d.0.bytes) == staged.sha256)
            });
            let Some(i) = component else {
                tracing::info!(part = %staged.name, "staged part is not a part of this manifest — dropped");
                continue;
            };
            let declared = &manifest.image_digest(i).expect("matched on digest").0.bytes;
            let Ok(digest) = <[u8; 32]>::try_from(declared.as_slice()) else {
                continue;
            };
            match self
                .bank_provider
                .verify_payload(bank, &staged.name, staged.size, &digest)
            {
                Ok(()) => {
                    tracing::info!(component = i, part = %staged.name, "staged part kept — re-verified by digest");
                    kept.push((
                        i,
                        hsm::ivd::IvdFile {
                            relative_path: staged.name.clone(),
                            sha256: digest.to_vec(),
                            size: staged.size,
                        },
                    ));
                }
                Err(e) => {
                    tracing::warn!(part = %staged.name, error = %e, "staged part no longer verifies — dropped");
                }
            }
        }
        // Asked before anything is removed: a component that does not answer
        // in time leaves the bank and its record as they were.
        let staged: BTreeSet<usize> = kept.iter().map(|(i, _)| *i).collect();
        let (held, held_parts): (Vec<usize>, Vec<StagedPart>) = self
            .resolve_held(manifest, &absent_parts(parts, &staged))?
            .into_iter()
            .unzip();
        let keep: Vec<String> = kept.iter().map(|(_, f)| f.relative_path.clone()).collect();
        self.bank_provider
            .prune_target(bank, &keep)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let record = (!parts.is_empty()).then(|| StagingRecord {
            held: held_parts,
            ..self.new_staging_record(
                kept.iter()
                    .map(|(_, f)| StagedPart {
                        name: f.relative_path.clone(),
                        size: f.size,
                        sha256: hex::encode(&f.sha256),
                    })
                    .collect(),
            )
        });
        self.bank_provider
            .write_staging_record(bank, record.as_ref())
            .map_err(|e| BackendError::Internal(format!("write staging record: {e}")))?;
        Ok((kept, held))
    }

    /// The parts of `absent` (component indices) that a component holding its
    /// content itself says it holds: such an update needs no payload for
    /// them. A component that cannot be asked holds nothing, nor is a part
    /// asked about whose manifest entry states no size or no SHA-256 — the
    /// client delivers. One that does not answer in time is an error: the
    /// question may still occupy it, so the next part is not asked about.
    /// Empty for a component without held content.
    fn resolve_held(
        &self,
        manifest: &sumo_onboard::manifest::Manifest,
        absent: &[usize],
    ) -> BackendResult<Vec<(usize, StagedPart)>> {
        let Some(content) = self.bank_provider.held_content() else {
            return Ok(Vec::new());
        };
        let part_of = |i: usize| -> Option<machine_mgr::HeldPart> {
            Some(machine_mgr::HeldPart {
                name: crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))
                    .ok()?,
                sha256: manifest
                    .image_digest(i)?
                    .0
                    .bytes
                    .as_slice()
                    .try_into()
                    .ok()?,
                size: manifest.image_size(i)?,
            })
        };
        let mut held = Vec::new();
        for &i in absent {
            let Some(part) = part_of(i) else {
                continue;
            };
            match content.holds(&part) {
                Ok(true) => {
                    tracing::info!(component = i, part = %part.name, "part held by the component — no payload needed");
                    held.push((
                        i,
                        StagedPart {
                            name: part.name,
                            size: part.size,
                            sha256: hex::encode(part.sha256),
                        },
                    ));
                }
                Ok(false) => {}
                Err(e) if crate::held_query::is_not_in_time(&e) => {
                    return Err(BackendError::Transport(format!(
                        "update refused: '{}' does not say whether it holds part '{}': {e}",
                        self.entity_info.id, part.name
                    )));
                }
                Err(e) => {
                    tracing::warn!(component = i, part = %part.name, error = %e, "component not asked for its part — the payload is needed");
                }
            }
        }
        Ok(held)
    }

    /// Before the update staged for `bank` is executed: the component must
    /// still hold each part the staging record counts as held, asked now — its
    /// bank may have been written since the manifest upload. A part that is
    /// staged is not asked about. Refused, naming the parts, when it does not
    /// hold one or cannot be asked; the first question not answered in time
    /// ends it, as in [`resolve_held`](Self::resolve_held). Any component
    /// without held content: nothing.
    pub(super) fn ensure_still_held(&self, bank: Bank) -> BackendResult<()> {
        let Some(content) = self.bank_provider.held_content() else {
            return Ok(());
        };
        let record = self
            .bank_provider
            .staging_record(bank)
            .map_err(|e| BackendError::Internal(format!("read staging record: {e}")))?;
        let id = &self.entity_info.id;
        let mut gone = Vec::new();
        for part in record.map(|r| r.held).unwrap_or_default() {
            let sha256 = hex::decode(&part.sha256)
                .ok()
                .and_then(|sha| sha.try_into().ok())
                .ok_or_else(|| {
                    BackendError::Internal(format!("staging record: digest of '{}'", part.name))
                })?;
            let asked = machine_mgr::HeldPart {
                name: part.name,
                sha256,
                size: part.size,
            };
            match content.holds(&asked) {
                Ok(true) => {}
                Ok(false) => gone.push(format!("'{}'", asked.name)),
                Err(e) => {
                    return Err(BackendError::Transport(format!(
                        "execute refused: '{id}' does not say whether it still holds part '{}': \
                         {e} — nothing activated; send the update again",
                        asked.name
                    )));
                }
            }
        }
        if gone.is_empty() {
            return Ok(());
        }
        Err(BackendError::PreconditionFailed(format!(
            "execute refused: '{id}' no longer holds part {} — nothing activated; send the update \
             again",
            gone.join(", ")
        )))
    }

    /// The components of `parts` that `bank`'s staging record counts as held
    /// by the component itself. Empty for a component without held content.
    fn held_components(
        &self,
        bank: Bank,
        manifest: &sumo_onboard::manifest::Manifest,
        parts: &[usize],
    ) -> BackendResult<BTreeSet<usize>> {
        if self.bank_provider.held_content().is_none() {
            return Ok(BTreeSet::new());
        }
        let record = self
            .bank_provider
            .staging_record(bank)
            .map_err(|e| BackendError::Internal(format!("read staging record: {e}")))?;
        let held = record.map(|r| r.held).unwrap_or_default();
        Ok(parts
            .iter()
            .copied()
            .filter(|&i| {
                crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))
                    .is_ok_and(|n| held.iter().any(|p| p.name == n))
            })
            .collect())
    }

    /// The payload of a held part (`component`, on-medium `name`) arrived
    /// after all and is about to be placed in `bank`: until it is verified
    /// there the part is neither staged nor held and the update not sealed,
    /// so an execute cannot run on it.
    pub(super) fn unhold_part(
        &self,
        bank: Bank,
        component: usize,
        name: &str,
    ) -> BackendResult<()> {
        let record = self
            .bank_provider
            .staging_record(bank)
            .map_err(|e| BackendError::Internal(format!("read staging record: {e}")))?;
        if let Some(mut record) = record {
            record.held.retain(|p| p.name != name);
            record.sealed = false;
            self.bank_provider
                .write_staging_record(bank, Some(&record))
                .map_err(|e| BackendError::Internal(format!("write staging record: {e}")))?;
        }
        if let Some(FlashSessionState::AwaitingPayload { present, .. }) =
            self.flash_session.lock().unwrap().as_mut()
        {
            present.remove(&component);
        }
        if let Some(t) = self.flash_transfer.lock().unwrap().as_mut() {
            t.state = FlashState::Transferring;
        }
        Ok(())
    }

    /// The parts of the staged update's manifest still to be sent: neither
    /// staged nor held by the component. Empty when the update is complete;
    /// `None` when nothing is staged — also after a restart in the middle of
    /// an upload, whose manifest is gone: the client sends it again. A
    /// component that switches itself needs its manifest again
    /// (`["manifest"]`) for a complete update too when the process restarted
    /// since: the execute records the install from it, and refuses without.
    pub(crate) fn staged_needs(&self) -> Option<Vec<String>> {
        if !self.config.updates {
            return None;
        }
        let complete = {
            let session = self.flash_session.lock().unwrap();
            match session.as_ref() {
                Some(FlashSessionState::AwaitingPayload { in_place: true, .. }) => {
                    return Some(Vec::new())
                }
                Some(FlashSessionState::AwaitingPayload {
                    manifest_bytes,
                    parts,
                    present,
                    ..
                }) if !parts.is_empty() => {
                    let envelope = sumo_codec::decode::decode_envelope(manifest_bytes).ok()?;
                    let manifest = sumo_onboard::manifest::Manifest { envelope };
                    return Some(
                        absent_parts(parts, present)
                            .into_iter()
                            .filter_map(|i| {
                                crate::bank_spec::payload_target_name_for_id(
                                    manifest.component_id(i),
                                )
                                .ok()
                            })
                            .collect(),
                    );
                }
                session => matches!(session, Some(FlashSessionState::Complete)),
            }
        };
        // No payload awaited: a sealed update not yet activated needs nothing.
        // Without a session, a record without an id is a part cache.
        self.bank_provider
            .staging_record(self.bank_provider.target_bank())
            .ok()
            .flatten()
            .filter(|r| r.sealed && (complete || r.update_id.is_some()))
            .map(|_| {
                if !complete && self.owns_switch() {
                    vec![MANIFEST_PART_ID.to_string()]
                } else {
                    Vec::new()
                }
            })
    }

    /// Note one verified part in `bank`'s staging record, BEFORE the upload
    /// is acknowledged: a part the record names survives a restart.
    pub(super) fn record_staged_part(
        &self,
        bank: Bank,
        part: &hsm::ivd::IvdFile,
    ) -> BackendResult<()> {
        let mut record = self
            .bank_provider
            .staging_record(bank)
            .map_err(|e| BackendError::Internal(format!("read staging record: {e}")))?
            .unwrap_or_else(|| self.new_staging_record(Vec::new()));
        record.update_id = self.update_id.lock().unwrap().clone();
        record.parts.retain(|p| p.name != part.relative_path);
        record.parts.push(StagedPart {
            name: part.relative_path.clone(),
            size: part.size,
            sha256: hex::encode(&part.sha256),
        });
        self.bank_provider
            .write_staging_record(bank, Some(&record))
            .map_err(|e| BackendError::Internal(format!("write staging record: {e}")))
    }

    /// Whether the update `manifest` declares may run in place — staged beside
    /// the active bank's installed firmware instead of installed into the
    /// other bank: every part (`parts`) is exactly a part the active bank's
    /// installed manifest lists, under the same name and digest, the bank
    /// lists no other, the security version is the active bank's, and the
    /// provider stages in place. Only the identity can differ.
    pub(super) fn runs_in_place(
        &self,
        manifest: &sumo_onboard::manifest::Manifest,
        parts: &[usize],
        meta: &crate::ota::ImageMeta,
    ) -> bool {
        if parts.is_empty() || !self.bank_provider.supports_in_place() {
            return false;
        }
        let active = self.bank_provider.active_bank();
        let same_secver = self
            .nv
            .lock()
            .ok()
            .and_then(|nv| nv.read_fw_meta(self.bank_set, active))
            .is_some_and(|m| m.fw_secver == meta.fw_secver);
        let Ok(installed) = self.bank_provider.read_installed(active) else {
            return false;
        };
        same_secver
            && installed.files.len() == parts.len()
            && parts.iter().all(|&i| {
                let name = crate::bank_spec::payload_target_name_for_id(manifest.component_id(i));
                let digest = manifest.image_digest(i);
                installed.files.iter().any(|f| {
                    name.as_ref().is_ok_and(|n| *n == f.name)
                        && digest.is_some_and(|d| d.0.bytes.as_slice() == f.sha256.as_slice())
                })
            })
    }

    /// The update the session holds was taken as one that may run in place,
    /// and it does not: settle the target bank exactly as the manifest upload
    /// does for any other update (`reconcile_staging`, then the seal when the
    /// bank holds every part already), before a payload streams into it or
    /// finalize copies forward. No-op for any other session.
    pub(super) fn settle_deferred_target(&self) -> BackendResult<()> {
        let (manifest_bytes, parts) = match self.flash_session.lock().unwrap().as_ref() {
            Some(FlashSessionState::AwaitingPayload {
                manifest_bytes,
                parts,
                in_place: true,
                ..
            }) => (manifest_bytes.clone(), parts.clone()),
            _ => return Ok(()),
        };
        let target = self.determine_target_bank()?;
        let envelope = sumo_codec::decode::decode_envelope(&manifest_bytes)
            .map_err(|e| BackendError::Internal(format!("decode manifest: {e:?}")))?;
        // Only a two-bank component runs in place; it holds nothing itself.
        let (kept, _) = self.reconcile_staging(
            target,
            &sumo_onboard::manifest::Manifest { envelope },
            &parts,
        )?;
        let all_present = {
            let mut session = self.flash_session.lock().unwrap();
            let all_present = match session.as_mut() {
                Some(FlashSessionState::AwaitingPayload {
                    parts,
                    present,
                    in_place,
                    ..
                }) => {
                    *in_place = false;
                    present.extend(kept.iter().map(|(i, _)| *i));
                    absent_parts(parts, present).is_empty()
                }
                _ => false,
            };
            if all_present {
                *session = Some(FlashSessionState::Complete);
            }
            all_present
        };
        {
            let mut ft = self.flash_transfer.lock().unwrap();
            if let Some(ref mut t) = *ft {
                t.streamed_files = kept.into_iter().map(|(_, f)| f).collect();
                // The manifest upload settled the transfer for an update owing
                // none; this one owes the parts still absent, as any other.
                t.state = if all_present {
                    FlashState::AwaitingActivation
                } else {
                    FlashState::Transferring
                };
            }
        }
        tracing::info!(target = ?target, "update does not run in place — target bank settled");
        if all_present {
            self.ivd_sign_staged_bank(target)?;
        }
        Ok(())
    }

    /// Finalize an update that may run in place and got no payload: stage it
    /// in place (`BankProvider::stage_in_place`) — nothing copied, nothing
    /// activated, no NV, boot-selector or reboot-owed write, the other bank
    /// untouched — and leave it Activated: on trial, owing no restart, until
    /// the verdict. `Ok(true)` when staged; `Ok(false)` for any other session,
    /// and when the provider turns it down as `Unsupported`, after settling
    /// the target bank so the install proceeds as any other.
    pub(super) fn finalize_in_place(&self) -> BackendResult<bool> {
        let (manifest_bytes, parts) = match self.flash_session.lock().unwrap().as_ref() {
            Some(FlashSessionState::AwaitingPayload {
                manifest_bytes,
                parts,
                in_place: true,
                ..
            }) => (manifest_bytes.clone(), parts.clone()),
            _ => return Ok(false),
        };
        let envelope = sumo_codec::decode::decode_envelope(&manifest_bytes)
            .map_err(|e| BackendError::Internal(format!("decode manifest: {e:?}")))?;
        let manifest = sumo_onboard::manifest::Manifest { envelope };
        let required = parts
            .iter()
            .map(|&i| crate::bank_spec::payload_target_name_for_id(manifest.component_id(i)))
            .collect::<BackendResult<Vec<String>>>()?;
        let update_id = self.update_id.lock().unwrap().clone();
        match self.bank_provider.stage_in_place(
            self.current_install_identity(),
            &required,
            update_id.as_deref(),
        ) {
            Ok(()) => {}
            Err(BankError::Unsupported(why)) => {
                tracing::info!(reason = %why, "update not staged in place — installing into the target bank");
                self.settle_deferred_target()?;
                return Ok(false);
            }
            Err(e) => return Err(BackendError::Internal(format!("stage in place: {e}"))),
        }
        *self.flash_session.lock().unwrap() = Some(FlashSessionState::Complete);
        if let Some(ref mut t) = *self.flash_transfer.lock().unwrap() {
            t.state = FlashState::Activated;
        }
        *self.install_source.lock().unwrap() = None;
        // The served installed manifest is the staged one now.
        {
            let nv = self
                .nv
                .lock()
                .map_err(|_| BackendError::Internal("nv lock".into()))?;
            self.refresh_did_cache_locked(&nv);
        }
        tracing::info!(
            bank_set = ?self.bank_set,
            bank = ?self.bank_provider.active_bank(),
            "update staged in place — on trial, awaiting the verdict, no restart owed",
        );
        Ok(true)
    }

    /// Whether a flash session is currently in flight.
    ///
    /// Used by destructive ops (e.g. factory_reset) that must refuse rather
    /// than corrupt mid-write banks.
    pub fn flash_in_progress(&self) -> bool {
        self.flash_session.lock().unwrap().is_some()
    }

    /// True if the in-flight flash session has progressed past finalize
    /// (i.e. the staged bank is now the next-boot bank, awaiting reset).
    pub fn flash_is_finalized(&self) -> bool {
        let ft = self.flash_transfer.lock().unwrap();
        match ft.as_ref().map(|t| t.state) {
            Some(FlashState::AwaitingReboot)
            | Some(FlashState::Activated)
            | Some(FlashState::Committed)
            | Some(FlashState::RolledBack) => true,
            _ => false,
        }
    }

    /// Refuse a software update of this component when it is read-only
    /// (`updates: false`): `NotSupported`, which the SOVD server answers 501
    /// `not-supported`. Called FIRST by every update entry point, before any
    /// staging record, staging dir, update NV state, bank or boot-record
    /// touch, so a refusal leaves everything as it was. Diagnostics (data
    /// writes, fault clears, restart) are independent of `updates` and never
    /// call it.
    pub fn ensure_updatable(&self) -> BackendResult<()> {
        if self.config.updates {
            return Ok(());
        }
        Err(BackendError::NotSupported(format!(
            "component '{}' is read-only here (updates: false)",
            self.entity_info.id
        )))
    }

    pub fn ensure_flash_can_start(&self) -> BackendResult<()> {
        self.ensure_updatable()?;
        // A disabled component is admitted here, and nothing is cleared: a flash
        // re-enables structurally. It seals a real IVD into the target bank and
        // `activate` moves the selector there, so the serving bank reads a real
        // inventory; a rollback returns to the sentinel bank, disabled again.
        // "Disabled ⇒ never uncommitted" holds because the disable enact refuses
        // a component mid-trial, not by refusing the flash.

        let in_trial =
            || !self.config.single_bank && self.bank_provider.banks().is_some_and(|b| b.in_trial);
        // Whether the trial of a component that switches itself still stands
        // is the component's to say: NV's is settled with its first answer.
        if in_trial() && (self.own_running_bank()?.is_none() || in_trial()) {
            return Err(BackendError::Busy(format!(
                "bank set {:?} is in trial mode (active={:?}, uncommitted) — \
                 commit or rollback the pending upgrade before starting a new one",
                self.bank_set,
                self.bank_provider.active_bank()
            )));
        }
        self.settle_running_bank()?;

        // Node-level update-transaction gate (see `machine_mgr::node_update`):
        // refuse a new flash while any component is pending a node reset, in
        // trial, or being armed — an armed node is closed: its arming armed
        // every prepared member, so every member of a campaign step opens its
        // session before the first execute. On admit, this component joins the
        // staging set. No-op until `vm-sovd` injects the coordinator.
        if let Some(coord) = &self.node_coordinator {
            coord
                .gate_new_session(&self.entity_info.id)
                .map_err(|r| BackendError::Busy(r.to_string()))?;
        }

        Ok(())
    }

    // =================================================================
    // Separate manifest + payload upload methods (new flash path)
    // =================================================================

    /// Upload a manifest (small CBOR envelope without integrated payloads).
    /// Validates signature + anti-rollback + target component. Returns manifest_id.
    pub fn receive_manifest(&self, data: &[u8]) -> BackendResult<String> {
        self.ensure_updatable()?;
        let min_security_ver = {
            let nv = self
                .nv
                .lock()
                .map_err(|_| BackendError::Internal("lock".into()))?;
            let rb = *self.running_bank.lock().unwrap();
            nv.read_fw_meta(self.bank_set, rb)
                .map(|m| m.min_security_ver)
                .unwrap_or(0)
        };

        let _validated = crate::streaming::validate_manifest(
            data,
            self.manifest_provider.as_ref(),
            min_security_ver,
            &self.entity_info.id,
        )?;

        let id = self.next_id();
        let mut manifests = self.manifests.lock().unwrap();
        manifests.insert(
            id.clone(),
            StoredManifest {
                raw_bytes: data.to_vec(),
            },
        );

        tracing::info!(manifest_id = %id, "manifest uploaded and validated");
        Ok(id)
    }

    /// Upload a raw payload (encrypted bytes, no CBOR).
    /// Streams to disk + computes SHA256. Returns payload_id.
    pub async fn receive_payload_stream(
        &self,
        stream: PackageStream,
        filename: Option<&str>,
    ) -> BackendResult<String> {
        self.ensure_updatable()?;
        let id = self.next_id();
        let dir = self
            .images_dir
            .as_ref()
            .ok_or_else(|| BackendError::Internal("no images_dir configured".into()))?;

        let fname = filename.unwrap_or("payload");
        let path = dir.join(format!("upload-{id}-{fname}"));

        let (size, _sha256) = crate::streaming::save_raw_payload(stream, &path).await?;

        let mut payloads = self.payloads.lock().unwrap();
        payloads.insert(id.clone(), StoredPayload { path });

        tracing::info!(payload_id = %id, size, "payload uploaded to disk");
        Ok(id)
    }

    /// Flash using a pre-uploaded manifest + payload(s).
    /// Processes each payload through decrypt → decompress → verify → write.
    pub fn start_flash_multi(
        &self,
        manifest_id: &str,
        payload_ids: &std::collections::HashMap<String, String>, // uri → payload_id
    ) -> BackendResult<String> {
        self.ensure_updatable()?;
        let manifests = self.manifests.lock().unwrap();
        let manifest = manifests.get(manifest_id).ok_or_else(|| {
            BackendError::InvalidRequest(format!("manifest {manifest_id} not found"))
        })?;

        let payloads = self.payloads.lock().unwrap();

        // Parse manifest to get component info
        let envelope = sumo_codec::decode::decode_envelope(&manifest.raw_bytes)
            .map_err(|e| BackendError::Internal(format!("decode manifest: {e:?}")))?;
        let suit_manifest = sumo_onboard::manifest::Manifest { envelope };

        let key_unwrap = self.manifest_provider.key_unwrap_for_decryption();

        let target_bank = self.determine_target_bank()?;

        // Process each payload
        for (uri, payload_id) in payload_ids {
            let stored_payload = payloads.get(payload_id).ok_or_else(|| {
                BackendError::InvalidRequest(format!("payload {payload_id} not found"))
            })?;

            // Find component index by URI
            let comp_count = suit_manifest.component_count();
            let comp_idx = (0..comp_count)
                .find(|&i| {
                    suit_manifest
                        .uri(i)
                        .map(|u| u == uri.as_str())
                        .unwrap_or(false)
                })
                .ok_or_else(|| {
                    BackendError::InvalidRequest(format!("no component with uri={uri} in manifest"))
                })?;

            let expected_digest = suit_manifest
                .image_digest(comp_idx)
                .map(|d| d.0.bytes.clone())
                .ok_or_else(|| {
                    BackendError::Internal(format!("no digest for component {comp_idx}"))
                })?;

            // Name from the component-id part, not the (possibly content-address)
            // uri — see `payload_target_name_for_id`.
            let target_name =
                crate::bank_spec::payload_target_name_for_id(suit_manifest.component_id(comp_idx))?;

            // Open the payload sink through the bank provider — it owns where
            // the bytes land and creates the bank dir as needed.
            let writer = self
                .bank_provider
                .open_payload_writer(target_bank, &target_name)
                .map_err(|e| sink_error(&format!("open payload sink {target_name}"), e))?;

            tracing::info!(
                uri = %uri,
                component = comp_idx,
                payload = %stored_payload.path.display(),
                output = %target_name,
                "processing payload"
            );

            // `size` is the input file (compressed); the function returns the
            // uncompressed/written size. Cheap fs::metadata for context.
            let compressed = std::fs::metadata(&stored_payload.path)
                .map(|m| m.len())
                .unwrap_or(0);
            let process_started = std::time::Instant::now();
            let (image_size, _hash) = crate::streaming::process_raw_payload(
                &stored_payload.path,
                &manifest.raw_bytes,
                comp_idx,
                key_unwrap.as_deref(),
                &expected_digest,
                writer,
            )
            .map_err(|e| BackendError::Internal(format!("payload processing ({uri}): {e}")))?;
            let process_elapsed = process_started.elapsed();

            let compressed_mb = compressed as f64 / 1_048_576.0;
            let uncompressed_mb = image_size as f64 / 1_048_576.0;
            let secs = process_elapsed.as_secs_f64();
            let mb_per_sec = if secs > 0.0 {
                uncompressed_mb / secs
            } else {
                0.0
            };
            tracing::info!(
                uri = %uri,
                elapsed_ms = process_elapsed.as_millis() as u64,
                "payload written: {} ({:.2} MB compressed → {:.2} MB at {:.2} MB/s)",
                target_name,
                compressed_mb, uncompressed_mb, mb_per_sec,
            );
        }

        // Create a validated result for the OTA install
        let transfer_id = self.next_id();
        Ok(transfer_id)
    }

    /// Handle manifest upload (first file in flash session).
    pub(super) async fn handle_manifest_upload(
        &self,
        stream: PackageStream,
        _content_length: Option<u64>,
    ) -> BackendResult<String> {
        use futures::StreamExt;

        // Buffer the manifest entirely (it's small, <100KB).  Hash
        // as we go so `verify_part` can compare against the SOVD
        // layer's upload-time SHA-256.
        use sha2::Digest;
        let mut data = Vec::new();
        let mut hasher = sha2::Sha256::new();
        let mut stream = stream;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| BackendError::Internal(format!("stream: {e}")))?;
            hasher.update(&bytes);
            data.extend_from_slice(&bytes);
            if data.len() > 100 * 1024 {
                return Err(BackendError::InvalidRequest(
                    "manifest too large (>100KB)".into(),
                ));
            }
        }

        tracing::info!(size = data.len(), "manifest uploaded, validating");

        // Validate against the bank NV names before the running bank is
        // settled: a manifest refused there writes nothing. The floor that
        // counts is the running bank's, so when the settle moved to the other
        // bank and that one's is higher, validate again.
        let floor = || -> BackendResult<u32> {
            let nv = self
                .nv
                .lock()
                .map_err(|_| BackendError::Internal("lock".into()))?;
            let rb = *self.running_bank.lock().unwrap();
            Ok(nv
                .read_fw_meta(self.bank_set, rb)
                .map(|m| m.min_security_ver)
                .unwrap_or(0))
        };
        let validate = |min_security_ver| {
            crate::streaming::validate_manifest(
                &data,
                self.manifest_provider.as_ref(),
                min_security_ver,
                &self.entity_info.id,
            )
        };
        let named_floor = floor()?;
        let mut validated = validate(named_floor)?;
        // Check if this is an integrated envelope (has inline payloads)
        let envelope = sumo_codec::decode::decode_envelope(&data)
            .map_err(|e| BackendError::Internal(format!("decode manifest: {e:?}")))?;
        let has_integrated = !envelope.integrated_payloads.is_empty();
        let manifest = sumo_onboard::manifest::Manifest { envelope };
        self.ensure_no_part_is_named_manifest(&manifest)?;
        self.settle_running_bank()?;
        let min_security_ver = floor()?;
        if min_security_ver != named_floor {
            validated = validate(min_security_ver)?;
        }

        let total_components = manifest.component_count();
        // Detached payload PARTS — not the same thing as components. A part
        // exists only where the manifest declares an `image_digest`, which is
        // exactly what `handle_payload_upload` and `reconcile_unpushed` demand
        // per part. An administrative-disable manifest carries one component and
        // NO digest, so it owes ZERO uploads; counting components instead told
        // the session to await a payload that could never arrive.
        let parts: Vec<usize> = (0..total_components)
            .filter(|i| manifest.image_digest(*i).is_some())
            .collect();
        let payload_parts = parts.len();
        // Fail-closed pre-flight for a bank that declares its parts (a
        // raw-partition bank): a manifest naming a part this bank does not have
        // is refused HERE — before the session moves out of AwaitingManifest and
        // before the operator uploads a single payload byte. The provider would
        // refuse the sink anyway, but only after the whole image had crossed the
        // link. 415 is the same answer the F.D3 dispatcher gives a package
        // addressed to the wrong component: retrying these bytes cannot help.
        if let Some(declared) = &self.declared_parts {
            for i in 0..total_components {
                if manifest.image_digest(i).is_none() {
                    continue; // no payload owed (disable / policy component)
                }
                let name = crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))?;
                if !declared.contains(&name) {
                    return Err(BackendError::UnsupportedMediaType(format!(
                        "manifest part '{name}' is not a part of bank '{}' (declared: {})",
                        self.entity_info.id,
                        declared
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
            }
        }
        // Header-only validation is the SHARED metadata extraction and leaves
        // `disable_target` to whoever has the parsed manifest in hand (as
        // `SuitProvider::validate` and the streaming path both do). Fill it in
        // here when the provider had no opinion — `finalize_flash` reads it off
        // the parked session to route a disable manifest to enact, not install.
        if validated.disable_target.is_none() {
            validated.disable_target = manifest.disable_target();
        }

        // The target bank is settled against this manifest now, not at
        // `start_flash`: the parts an earlier staging left and that still
        // verify against this manifest's digests are kept; the rest of the
        // bank is cleared. An integrated envelope carries its payloads inline,
        // so it keeps nothing. A manifest that may run in place leaves the
        // target bank as it stands until it turns out not to
        // (`settle_deferred_target`).
        let target_bank = self.determine_target_bank()?;
        let in_place =
            !has_integrated && self.runs_in_place(&manifest, &parts, &validated.image_meta);
        let (kept, held) = if in_place {
            tracing::info!(
                "manifest declares exactly what the active bank holds — may run in place, \
                 target bank left as it stands"
            );
            (Vec::new(), Vec::new())
        } else {
            let settled = self.reconcile_staging(
                target_bank,
                &manifest,
                if has_integrated { &[] } else { &parts },
            )?;
            // A disable activates nothing its manifest would be stored with.
            if validated.disable_target.is_none() {
                self.bank_provider
                    .keep_manifest(target_bank, &data)
                    .map_err(|e| BackendError::Internal(format!("keep the manifest: {e}")))?;
            }
            settled
        };

        let id = self.next_id();

        // Cache the SUIT-derived Table-261 facts keyed by this upload's
        // file_id, so `describe_update_package` can enrich GET /updates/{id}
        // later (the raw envelope is dropped after this; describe-time
        // re-parsing isn't possible). `id` is exactly the file_id the SOVD
        // wire records for the `"manifest"` part.
        {
            let meta = extract_describe_meta(&manifest, &validated.version_display);
            self.manifest_describe
                .lock()
                .unwrap()
                .insert(id.clone(), meta);
        }

        if has_integrated {
            // Integrated envelope (HSM keys, small packages) — all data present.
            // Validate and stage. Actual installation happens at ecu_reset.
            tracing::info!(manifest_id = %id, "integrated envelope — validating and staging");

            let full_validated = self
                .manifest_provider
                .validate(&data, min_security_ver)
                .inspect_err(|e| self.ratchet_time_floor_on_reject(e))
                .map_err(|e| BackendError::InvalidRequest(format!("manifest: {e}")))?;

            // Store as verified+staged package (ready for install at reset time)
            {
                let mut packages = self.packages.lock().unwrap();
                packages.insert(
                    id.clone(),
                    StoredPackage {
                        id: id.clone(),
                        validated: full_validated,
                        status: PackageStatus::Verified,
                    },
                );
            }
            let upload_sha256: [u8; 32] = hasher.clone().finalize().into();
            self.uploaded_parts.lock().unwrap().insert(
                id.clone(),
                UploadedPartLocation::Manifest {
                    upload_sha256,
                    bytes: data.into(),
                },
            );

            // Session complete — no payload uploads needed
            {
                let mut session = self.flash_session.lock().unwrap();
                *session = Some(FlashSessionState::Complete);
            }

            // Flash transfer → AwaitingActivation (staged, ready for finalize + reset)
            {
                let mut ft = self.flash_transfer.lock().unwrap();
                if let Some(ref mut t) = *ft {
                    t.state = FlashState::AwaitingActivation;
                    t.package_id = id.clone();
                }
            }

            // Self-sign the staged bank so external secure boot can
            // validate it before launch. `ivd_sign_staged_bank` (via the
            // provider's `seal`) first seeds unstreamed files from the active
            // bank so the signature covers a complete bank, then signs;
            // soft-skips when the HSM has no ivd-signing slot yet.
            self.ivd_sign_staged_bank(target_bank)?;

            return Ok(id);
        } else {
            // Manifest-only — wait for separate payload uploads.
            if payload_parts == 0 {
                tracing::info!(
                    manifest_id = %id,
                    components = total_components,
                    "manifest validated — declares no payload, nothing to transfer",
                );
            } else {
                tracing::info!(
                    manifest_id = %id,
                    components = total_components,
                    kept = kept.len(),
                    held = held.len(),
                    "manifest validated — awaiting {} payload(s)",
                    payload_parts - kept.len() - held.len(),
                );
            }
            let present: BTreeSet<usize> = kept
                .iter()
                .map(|(i, _)| *i)
                .chain(held.iter().copied())
                .collect();
            let all_present = payload_parts > 0 && present.len() == payload_parts;

            // Store as package so finalize_flash can find it
            {
                let mut packages = self.packages.lock().unwrap();
                packages.insert(
                    id.clone(),
                    StoredPackage {
                        id: id.clone(),
                        validated: validated.clone(),
                        status: PackageStatus::Verified,
                    },
                );
            }
            let upload_sha256: [u8; 32] = hasher.clone().finalize().into();
            self.uploaded_parts.lock().unwrap().insert(
                id.clone(),
                UploadedPartLocation::Manifest {
                    upload_sha256,
                    bytes: data.clone().into(),
                },
            );

            // Set package_id on flash transfer. With no payload part owed there
            // is nothing left to transfer, so settle the transfer HERE:
            // no upload will ever arrive to advance it, and the caller's
            // flash-settled wait would otherwise burn its whole window and time
            // out. The session still parks in `AwaitingPayload` — that is what
            // `finalize_flash` reads at execute to route a disable to enact.
            //
            // The kept parts are the transfer's inventory from the start; when
            // they are every part, the bank is content-complete already and is
            // sealed here, exactly as the final payload upload would. An update
            // that may run in place owes no transfer either; should a payload
            // follow after all, `settle_deferred_target` takes the settle back.
            {
                let mut ft = self.flash_transfer.lock().unwrap();
                if let Some(ref mut t) = *ft {
                    t.package_id = id.clone();
                    t.streamed_files = kept.into_iter().map(|(_, f)| f).collect();
                    if payload_parts == 0 || all_present || in_place {
                        t.state = FlashState::AwaitingActivation;
                    }
                }
            }

            // With held parts the session keeps taking payloads although the
            // update is complete: the client may send a held part after all.
            // The execute closes it (`finalize_local`).
            if all_present && held.is_empty() {
                *self.flash_session.lock().unwrap() = Some(FlashSessionState::Complete);
            } else {
                *self.flash_session.lock().unwrap() = Some(FlashSessionState::AwaitingPayload {
                    manifest_bytes: data,
                    validated,
                    parts,
                    present,
                    in_place,
                });
            }
            if all_present {
                tracing::info!("every part already staged or held — ready for transferexit");
                self.ivd_sign_staged_bank(target_bank)?;
            }
        }

        Ok(id)
    }

    /// Handle payload upload (subsequent files in flash session).
    /// Streams directly through decrypt → decompress → verify → write to bank.
    ///
    /// A part the client names (`addressed`, a component index resolved by
    /// [`resolve_part`]) is taken as that component: one the bank already
    /// holds is accepted without a byte written; an absent one streams under
    /// its declared digest — through a staging file renamed into the bank on
    /// a provider that stages (a file bank), straight to its part on one that
    /// cannot (fixed devices). Either way, parts arrive in any order.
    ///
    /// An unnamed part keeps the older intake: a provider that can stage bytes
    /// before their part is known takes the payload by CONTENT — the stream
    /// lands in a staging file, its inner digest names the manifest component
    /// it is, and only then is it renamed into the bank as that component's
    /// part. A provider that cannot takes them in manifest order, each
    /// streamed straight to its part.
    pub(super) async fn handle_payload_upload(
        &self,
        stream: PackageStream,
        addressed: Option<usize>,
    ) -> BackendResult<String> {
        // A payload for an update that might have run in place: it does not.
        // Settle the target bank before anything streams into it.
        self.settle_deferred_target()?;
        // Extract session state
        let (manifest_bytes, parts, present) = {
            let session = self.flash_session.lock().unwrap();
            match session.as_ref() {
                Some(FlashSessionState::AwaitingPayload {
                    manifest_bytes,
                    parts,
                    present,
                    ..
                }) => (manifest_bytes.clone(), parts.clone(), present.clone()),
                _ => {
                    return Err(BackendError::InvalidRequest(
                        "no active flash session".into(),
                    ))
                }
            }
        };
        let total = parts.len();

        let key_unwrap = self.manifest_provider.key_unwrap_for_decryption();

        // Parse manifest for this component's info
        let envelope = sumo_codec::decode::decode_envelope(&manifest_bytes)
            .map_err(|e| BackendError::Internal(format!("decode manifest: {e:?}")))?;
        let manifest = sumo_onboard::manifest::Manifest { envelope };
        let digest_of = |i: usize| -> BackendResult<Vec<u8>> {
            manifest
                .image_digest(i)
                .map(|d| d.0.bytes.clone())
                .ok_or_else(|| BackendError::Internal(format!("no digest for component {i}")))
        };

        let target_bank = self.determine_target_bank()?;

        // A part the component holds itself has no staged bytes to accept its
        // payload against: sent after all, it streams like an absent one. The
        // parts really owed come first.
        let mut held = self.held_components(target_bank, &manifest, &parts)?;
        let present: BTreeSet<usize> = present.difference(&held).copied().collect();
        let mut absent = absent_parts(&parts, &present);
        absent.sort_by_key(|i| held.contains(i));

        // A part the bank already holds, sent again: accepted as it stands,
        // nothing written. `as_received`: this upload's bytes are the staged
        // bytes.
        let already_staged = |i: usize,
                              image_hash: [u8; 32],
                              as_received: bool|
         -> BackendResult<String> {
            let name = crate::bank_spec::payload_target_name_for_id(manifest.component_id(i))?;
            tracing::info!(component = i, part = %name, "payload is a part already staged — accepted, discarded");
            // A present part is in the transfer's inventory, with the size
            // it was staged at: kept from the staging record or streamed in.
            let size = self
                .flash_transfer
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|t| t.streamed_files.iter().find(|f| f.relative_path == name))
                .map(|f| f.size)
                .ok_or_else(|| {
                    BackendError::Internal(format!("staged part {name} has no recorded size"))
                })?;
            let id = self.next_id();
            self.uploaded_parts.lock().unwrap().insert(
                id.clone(),
                UploadedPartLocation::OnDisk {
                    bank: target_bank,
                    name,
                    size,
                    inner_sha256: image_hash,
                    as_received,
                },
            );
            Ok(id)
        };
        if let Some(i) = addressed.filter(|i| present.contains(i)) {
            use futures::StreamExt;
            use sha2::Digest;
            // Hashed only to tell whether the bytes received are the staged
            // bytes (then `read_part` may serve them).
            let mut hasher = sha2::Sha256::new();
            let mut stream = stream;
            while let Some(chunk) = stream.next().await {
                hasher.update(chunk.map_err(|e| BackendError::Internal(format!("stream: {e}")))?);
            }
            let digest = <[u8; 32]>::try_from(digest_of(i)?.as_slice())
                .map_err(|_| BackendError::Internal(format!("digest of component {i}")))?;
            let received: [u8; 32] = hasher.finalize().into();
            return already_staged(i, digest, received == digest);
        }

        // The part this upload streams as: the one named, else the next in
        // manifest order — what a sequential intake expects, and whose
        // decryption context a content-addressed intake uses.
        let Some(next) = addressed.or_else(|| absent.first().copied()) else {
            return Err(BackendError::InvalidRequest(
                "every part of the manifest is already staged".into(),
            ));
        };

        // Stream straight through: network → decrypt → decompress →
        // hash → sink. No on-disk ciphertext scratch — flash I/O
        // is the dominant cost on the device and writing the payload
        // twice (once as .tmp, once unpacked) doubles it for nothing.
        let process_started = std::time::Instant::now();
        let (comp_idx, target_name, inbound, image_size, image_hash, as_received) = match self
            .bank_provider
            .open_staging_writer(target_bank)
        {
            Ok((writer, handle)) => {
                tracing::info!(
                    "processing payload ({} of {} parts still owed) — {}",
                    absent.len(),
                    total,
                    if addressed.is_some() {
                        "addressed by name"
                    } else {
                        "matched by content"
                    },
                );
                let processed = crate::streaming::process_payload_stream(
                    stream,
                    manifest_bytes.clone(),
                    next,
                    key_unwrap.clone(),
                    addressed.map(digest_of).transpose()?,
                    writer,
                )
                .await;
                let (inbound, image_size, image_hash, as_received) = match processed {
                    Ok(x) => x,
                    Err(e) => {
                        let _ = self.bank_provider.discard_staged(target_bank, handle);
                        return Err(e);
                    }
                };
                let matches = |i: &usize| {
                    manifest
                        .image_digest(*i)
                        .is_some_and(|d| d.0.bytes.as_slice() == image_hash.as_slice())
                };
                let found = addressed.or_else(|| absent.iter().copied().find(matches));
                let Some(comp_idx) = found else {
                    let _ = self.bank_provider.discard_staged(target_bank, handle);
                    if let Some(i) = parts.iter().copied().find(matches) {
                        return already_staged(i, image_hash, as_received);
                    }
                    return Err(BackendError::Internal(
                        "payload matches no component of the manifest".into(),
                    ));
                };
                let target_name =
                    crate::bank_spec::payload_target_name_for_id(manifest.component_id(comp_idx))?;
                if held.remove(&comp_idx) {
                    self.unhold_part(target_bank, comp_idx, &target_name)?;
                }
                if let Err(e) =
                    self.bank_provider
                        .commit_staged(target_bank, handle.clone(), &target_name)
                {
                    let _ = self.bank_provider.discard_staged(target_bank, handle);
                    return Err(sink_error(&format!("commit staged {target_name}"), e));
                }
                (
                    comp_idx,
                    target_name,
                    inbound,
                    image_size,
                    image_hash,
                    as_received,
                )
            }
            Err(BankError::Unsupported(_)) => {
                let comp_idx = next;
                // Name the bank file from the component-id part, NOT the
                // payload uri: the uri is the content-address fetch
                // reference (sha256:<outer>) and would otherwise land the
                // file as `sha256:…` (un-bootable).
                let target_name =
                    crate::bank_spec::payload_target_name_for_id(manifest.component_id(comp_idx))?;
                if held.remove(&comp_idx) {
                    self.unhold_part(target_bank, comp_idx, &target_name)?;
                }
                // Open the payload sink through the bank provider — it owns
                // where the bytes land and creates the bank dir as needed.
                let writer = self
                    .bank_provider
                    .open_payload_writer(target_bank, &target_name)
                    .map_err(|e| sink_error(&format!("open payload sink {target_name}"), e))?;
                tracing::info!(
                    component = comp_idx,
                    target = %target_name,
                    "processing payload {}/{}",
                    comp_idx + 1,
                    total,
                );
                let (inbound, image_size, image_hash, as_received) =
                    crate::streaming::process_payload_stream(
                        stream,
                        manifest_bytes.clone(),
                        comp_idx,
                        key_unwrap.clone(),
                        Some(digest_of(comp_idx)?),
                        writer,
                    )
                    .await?;
                (
                    comp_idx,
                    target_name,
                    inbound,
                    image_size,
                    image_hash,
                    as_received,
                )
            }
            Err(e) => return Err(sink_error("open staging sink", e)),
        };
        let process_elapsed = process_started.elapsed();
        let uri = manifest.uri(comp_idx).unwrap_or("#firmware").to_string();

        // Readback-verify BEFORE this upload is acked: re-hash the bytes now on
        // the medium and confirm they match what the streaming pipeline wrote.
        // A short/interrupted write (e.g. the node reset that raced the "staged"
        // ack on the rig) is caught HERE as a staging failure, so we never seal +
        // ack a bank the post-reset boot can't mount. Mirrors `verify_part`'s
        // mapping: wrong bytes on disk = 4xx, read fault = 5xx.
        //
        // How much this proves DEPENDS ON THE SINK. The raw-partition sink is
        // `O_SYNC` + fsync (`PartitionBankProvider`), so there the re-hash really
        // does read the eMMC. The staging-FILE sink (VMs, hsm, rt) has no barrier,
        // so this re-hash can read straight back through the page cache it just
        // filled and pass with dirty bytes. Adding a per-file `fsync` here was
        // tried (sumo-machine-manager 26fc2d9) and REVERTED: it made rig reboots
        // hang far more often, and it turned an infallible `File::flush` into a
        // fallible one, so an `fsync` refusal failed the upload outright. The
        // durability barrier for file-backed banks is still an OPEN QUESTION and
        // belongs at ONE point before the reset, not interleaved per file here —
        // see tasks/vm-flash-durability-and-commit-witness.md.
        self.bank_provider
            .verify_payload(target_bank, &target_name, image_size as u64, &image_hash)
            .map_err(|e| sink_error(&format!("staging verify {target_name}"), e))?;

        // Note the part beside the bank BEFORE the upload is acked, then
        // record the freshly-hashed file for `ivd_sign_staged_bank` so it
        // doesn't need to re-walk + re-hash this payload from disk when
        // sealing the bank.
        let staged = hsm::ivd::IvdFile {
            relative_path: target_name.clone(),
            sha256: image_hash.to_vec(),
            size: image_size as u64,
        };
        self.record_staged_part(target_bank, &staged)?;
        {
            let mut ft = self.flash_transfer.lock().unwrap();
            if let Some(ref mut t) = *ft {
                t.streamed_files.push(staged);
            }
        }

        let compressed_mb = inbound as f64 / 1_048_576.0;
        let uncompressed_mb = image_size as f64 / 1_048_576.0;
        let secs = process_elapsed.as_secs_f64();
        // Throughput is uncompressed bytes per second — the sustained
        // decrypt+decompress+write rate, which is what determines wall time.
        let mb_per_sec = if secs > 0.0 {
            uncompressed_mb / secs
        } else {
            0.0
        };
        tracing::info!(
            component = comp_idx,
            uri = %uri,
            elapsed_ms = process_elapsed.as_millis() as u64,
            "payload written: {} ({:.2} MB compressed → {:.2} MB at {:.2} MB/s)",
            target_name,
            compressed_mb, uncompressed_mb, mb_per_sec,
        );

        // Advance session state
        let all_done = {
            let mut session = self.flash_session.lock().unwrap();
            let all_present = match *session {
                Some(FlashSessionState::AwaitingPayload {
                    ref parts,
                    ref mut present,
                    ..
                }) => {
                    present.insert(comp_idx);
                    absent_parts(parts, present).is_empty()
                }
                _ => false,
            };
            if all_present {
                // All payloads received (while parts are held, the session
                // still takes theirs)
                if held.is_empty() {
                    *session = Some(FlashSessionState::Complete);
                }
                tracing::info!("all payloads received — ready for transferexit");

                // Update flash transfer state to AwaitingActivation
                let mut ft = self.flash_transfer.lock().unwrap();
                if let Some(ref mut t) = *ft {
                    t.state = FlashState::AwaitingActivation;
                    t.image_size = image_size as u64;
                }
            }
            all_present
        };

        if all_done {
            // Bank dir is content-final; IVD-sign before the caller proceeds
            // to finalize_flash. `ivd_sign_staged_bank` (via the provider's
            // `seal`) seeds unstreamed files from the active bank first so the
            // signature covers a complete bank.
            self.ivd_sign_staged_bank(target_bank)?;
        }

        let id = self.next_id();
        self.uploaded_parts.lock().unwrap().insert(
            id.clone(),
            UploadedPartLocation::OnDisk {
                bank: target_bank,
                name: target_name.clone(),
                size: image_size as u64,
                inner_sha256: image_hash,
                as_received,
            },
        );
        Ok(id)
    }
}
