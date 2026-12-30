// ===========================================================================
// In-place updates — an update that only renames what the active bank holds
// is staged beside its installed manifest, on trial without a restart.
// ===========================================================================
use super::super::*;
use crate::manifest_provider::ManifestError;
use machine_mgr::bank_provider::{BankError, BankProvider, ComponentBanks, StagingHandle};
use machine_mgr::node_update::{NodeCoordinator, NodePhase};
use machine_mgr::system_bank_state::{
    InMemorySelectorStore, SharedSystemBankState, SystemBankManager,
};
use machine_mgr::Component as _;
use nv_store::block::MemBlockDevice;
use nv_store::slots;
use nv_store::store::MIN_NV_DEVICE_SIZE;
use sha2::{Digest, Sha256};
use std::sync::RwLock;
use sumo_offboard::image_builder::{ComponentSpec as SuitComponentSpec, MultiComponentBuilder};
use sumo_offboard::keygen;

/// What vm1's active bank holds, part by part.
pub(super) const VM1_PARTS: &[(&str, &[u8])] = &[
    ("kernel", b"vm1 kernel bytes"),
    ("rootfs.img", b"vm1 rootfs bytes"),
];
/// vm1's NV generation and security version for its active bank.
const VM1_GEN: u64 = 3;
pub(super) const SECVER: u32 = 1;

/// Validates any envelope for the component it targets, as an update of
/// `release` at security version `secver` — what happens after the SUIT check
/// is under test here.
pub(super) struct Canned {
    pub(super) secver: u32,
    pub(super) release: &'static str,
}
impl ManifestProvider for Canned {
    fn validate(&self, data: &[u8], _m: u32) -> Result<ValidatedFirmware, ManifestError> {
        let envelope = sumo_codec::decode::decode_envelope(data)
            .map_err(|e| ManifestError::ParseError(format!("{e:?}")))?;
        let manifest = sumo_onboard::manifest::Manifest { envelope };
        let mut image_meta = crate::ota::ImageMeta {
            fw_secver: self.secver,
            ..Default::default()
        };
        image_meta.fw_version[..self.release.len()].copy_from_slice(self.release.as_bytes());
        Ok(ValidatedFirmware {
            component_name: crate::dispatcher::target_component(&manifest)?,
            manifest_type: ManifestType::Firmware,
            image_meta,
            image_data: Vec::new(),
            version_display: self.release.into(),
            release_version: Some(self.release.into()),
            image_sha256: None,
            image_size: None,
            raw_envelope: None,
            streamed_files: Vec::new(),
            signing_time_secs: None,
            disable_target: None,
        })
    }
}

/// A detached manifest for `component` declaring one payload per part.
pub(super) fn manifest_for(component: &str, parts: &[(&str, &[u8])]) -> Vec<u8> {
    let key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let mut builder = MultiComponentBuilder::new()
        .signing_time(1_700_000_000)
        .sequence_number(2);
    for (name, content) in parts {
        builder = builder.add_component(SuitComponentSpec {
            id: vec![component.into(), (*name).into()],
            digest: Sha256::digest(content).to_vec(),
            size: content.len() as u64,
            uri: format!("#{name}"),
            encryption_info: None,
        });
    }
    builder.build(&key).unwrap()
}

pub(super) fn stream_of(data: Vec<u8>) -> PackageStream {
    Box::pin(futures::stream::iter(vec![Ok::<
        bytes::Bytes,
        Box<dyn std::error::Error + Send + Sync>,
    >(bytes::Bytes::from(data))]))
}

fn write_bank(dir: &Path, parts: &[(&str, &[u8])]) {
    std::fs::create_dir_all(dir).unwrap();
    for (name, content) in parts {
        std::fs::write(dir.join(name), content).unwrap();
    }
}

/// Every file of `dir`, by name.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}

/// One node: vm1 committed on bank A at gen 3 (bank B holds its previous,
/// signed release), vm2 committed on bank A with unsigned content, a boot
/// vector naming both, a provisioned HSM.
pub(super) struct Node {
    tmp: tempfile::TempDir,
    pub(super) nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
    pub(super) store: InMemorySelectorStore,
    pub(super) selector: SharedSystemBankState,
    pub(super) hsm: Arc<Mutex<dyn hsm::HsmProvider>>,
    pub(super) crypto: Arc<dyn hsm::HsmCryptoProvider>,
    keystore: PathBuf,
    pub(super) coord: Arc<NodeCoordinator>,
    /// The node boot id the components see; `None` = unknown.
    boot: Option<String>,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.keystore);
    }
}

impl Node {
    pub(super) fn new(tag: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (hsm, crypto, keystore) = provisioned_hsm(tag);

        let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
        let mut boot = NvBootState::default();
        for set in [slots::VM1, slots::VM2] {
            boot.banks[set.as_index()].active_bank = Bank::A;
            boot.banks[set.as_index()].committed = true;
        }
        nv.write_boot_state(&mut boot).unwrap();
        for (set, bank, gen) in [
            (slots::VM1, Bank::A, VM1_GEN),
            (slots::VM1, Bank::B, VM1_GEN - 1),
            (slots::VM2, Bank::A, 1),
        ] {
            let mut meta = NvFwMeta {
                fw_secver: SECVER,
                min_security_ver: SECVER,
                gen,
                ..Default::default()
            };
            nv.write_fw_meta(set, bank, &mut meta).unwrap();
        }

        let images = tmp.path();
        let identity = |release: &str| hsm::ivd::IvdIdentity {
            release_version: Some(release.into()),
            ..Default::default()
        };
        write_bank(&images.join("vm1/bank_a"), VM1_PARTS);
        hsm::ivd::sign_bank_crypto_at(
            crypto.as_ref(),
            &images.join("vm1/bank_a"),
            VM1_GEN,
            identity("1.0"),
            None,
            Some("u-installed"),
        )
        .unwrap();
        write_bank(
            &images.join("vm1/bank_b"),
            &[
                ("kernel", b"previous kernel"),
                ("rootfs.img", b"previous rootfs"),
            ],
        );
        hsm::ivd::sign_bank_crypto(
            crypto.as_ref(),
            &images.join("vm1/bank_b"),
            VM1_GEN - 1,
            identity("0.9"),
        )
        .unwrap();
        write_bank(&images.join("vm2/bank_a"), &[("rootfs.img", b"vm2 rootfs")]);

        let store = InMemorySelectorStore::new();
        let selector: SharedSystemBankState = Arc::new(RwLock::new(
            SystemBankManager::load(Box::new(store.clone())).unwrap(),
        ));
        {
            let mut g = selector.write().unwrap();
            g.stage("vm1", Bank::A, BTreeMap::new());
            g.stage("vm2", Bank::A, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
            g.commit().unwrap();
            assert!(!g.is_trial());
        }
        Self {
            tmp,
            nv: Arc::new(Mutex::new(nv)),
            store,
            selector: selector.clone(),
            hsm,
            crypto,
            keystore,
            coord: Arc::new(NodeCoordinator::new().with_boot_vector(selector.clone())),
            boot: None,
        }
    }

    pub(super) fn images(&self) -> PathBuf {
        self.tmp.path().to_path_buf()
    }

    /// The node restarted: the boot vector reloads from its store, the node
    /// coordinator starts empty. NV and the bank dirs are what they were.
    pub(super) fn restart(&mut self) {
        self.selector = Arc::new(RwLock::new(
            SystemBankManager::load(Box::new(self.store.clone())).unwrap(),
        ));
        self.coord = Arc::new(NodeCoordinator::new().with_boot_vector(self.selector.clone()));
    }

    /// The host process starts in node boot `boot`: the boot vector reloads
    /// and counts the boot, the coordinator reads it and the boot id, and
    /// each set's start-up release of a rollback's restart runs, as the
    /// factory runs it. The same `boot` again is a process restart.
    pub(super) fn start(&mut self, boot: &str) {
        self.restart();
        self.boot = Some(boot.into());
        self.selector
            .write()
            .unwrap()
            .observe_node_boot(boot)
            .unwrap();
        self.coord = Arc::new(
            NodeCoordinator::new()
                .with_node_boot_id(boot)
                .with_system_bank(self.selector.clone()),
        );
        for set in [slots::VM1, slots::VM2, slots::OS] {
            crate::ota::settle_rollback_restart(
                &mut self.nv.lock().unwrap(),
                set,
                &self.selector.read().unwrap(),
                Some(boot),
            )
            .unwrap();
        }
    }

    /// The IVD provider the factory wires for `id`: on the boot vector.
    fn provider(&self, set: BankSet, id: &str) -> IvdBankProvider<MemBlockDevice> {
        IvdBankProvider::new(
            self.nv.clone(),
            set,
            false,
            Some(self.images()),
            id.into(),
            Some(self.hsm.clone()),
            None,
            Some(self.selector.clone()),
        )
        .with_hsm_crypto(self.crypto.clone())
        .with_component_id(id)
        .with_node_boot_id(self.boot.clone())
    }

    /// A component backend for `id` (as at process start) whose manifests
    /// validate as `release` at `secver`, over `provider`, registered with
    /// the node coordinator.
    fn backend_with(
        &self,
        set: BankSet,
        id: &str,
        manifest: Canned,
        provider: Arc<dyn BankProvider>,
    ) -> Arc<ComponentBackend<MemBlockDevice>> {
        let backend = Arc::new(
            ComponentBackend::with_options(
                set,
                self.nv.clone(),
                Arc::new(manifest),
                ComponentConfig::default(),
                None,
                Some(self.images()),
                Some(self.hsm.clone()),
            )
            .with_id(id.into())
            .with_bank_spec(crate::bank_spec::BankSetSpec {
                dir_name: id.into(),
            })
            .with_hsm_crypto(self.crypto.clone())
            .with_node_coordinator(self.coord.clone())
            .with_bank_provider(provider),
        );
        crate::component_adapter::ComponentAdapter::new(backend.clone());
        backend
    }

    pub(super) fn backend(
        &self,
        set: BankSet,
        id: &str,
        secver: u32,
        release: &'static str,
    ) -> Arc<ComponentBackend<MemBlockDevice>> {
        let provider = Arc::new(self.provider(set, id));
        self.backend_with(set, id, Canned { secver, release }, provider)
    }

    pub(super) fn nv_bytes(&self) -> Vec<u8> {
        let nv = self.nv.lock().unwrap();
        let mut buf = vec![0u8; MIN_NV_DEVICE_SIZE as usize];
        nv.device().read(0, &mut buf).unwrap();
        buf
    }

    /// The boot vector's cells and its write count.
    pub(super) fn selector_state(&self) -> String {
        format!("{:?}", self.store)
    }

    /// The launch gate on vm1's active bank, with both pins as NV holds them.
    fn launch_gate(&self) -> hsm::ivd::IvdManifest {
        let (install_gen, committed_gen) = {
            let nv = self.nv.lock().unwrap();
            let state = nv.read_boot_state().unwrap();
            let active = state.banks[slots::VM1.as_index()].active_bank;
            (
                nv.read_fw_meta(slots::VM1, active).unwrap().gen,
                nv.read_fw_meta(slots::VM1, Bank::A).unwrap().gen,
            )
        };
        hsm::ivd::verify_bank_crypto(
            self.crypto.as_ref(),
            &self.images().join("vm1/bank_a"),
            hsm::ivd::VerifyPins {
                expected_install_gen: Some(install_gen),
                min_committed_gen: Some(committed_gen),
            },
        )
        .expect("launch gate")
    }
}

fn provisioned_hsm(
    tag: &str,
) -> (
    Arc<Mutex<dyn hsm::HsmProvider>>,
    Arc<dyn hsm::HsmCryptoProvider>,
    PathBuf,
) {
    use hsm::payload::*;
    use hsm_sim_backend::SimHsm;
    let keystore = std::env::temp_dir().join(format!("component-mgr-in-place-ks-{tag}"));
    let _ = std::fs::remove_dir_all(&keystore);
    std::fs::create_dir_all(&keystore).unwrap();
    let hsm = SimHsm::new(keystore.clone());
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
    hsm.ensure_device_keys().unwrap();
    std::fs::write(keystore.join("provision_state"), b"1\n").unwrap();
    let crypto: Arc<dyn hsm::HsmCryptoProvider> = Arc::new(SimHsm::new(keystore.clone()));
    (Arc::new(Mutex::new(hsm)), crypto, keystore)
}

/// Register `update_id`, open a session and upload `manifest`.
pub(super) async fn push_manifest(
    b: &ComponentBackend<MemBlockDevice>,
    update_id: &str,
    manifest: Vec<u8>,
) {
    DiagnosticBackend::note_update_id(b, update_id)
        .await
        .unwrap();
    DiagnosticBackend::start_flash(b).await.unwrap();
    DiagnosticBackend::receive_package_stream(b, stream_of(manifest), None)
        .await
        .unwrap();
}

/// Push a rename of vm1 (its parts as they are, released as `2.0`) and
/// finalize it.
async fn rename_vm1(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    DiagnosticBackend::finalize_flash(&*vm1)
        .await
        .expect("a rename finalizes in place");
    vm1
}

fn served(b: &ComponentBackend<MemBlockDevice>) -> Option<String> {
    b.serving_release_version().unwrap()
}

fn staged_files_exist(node: &Node) -> bool {
    let bank = node.images().join("vm1/bank_a");
    bank.join(hsm::ivd::IVD_STAGED_MANIFEST_FILE).exists()
        || bank.join(hsm::ivd::IVD_STAGED_SIGNATURE_FILE).exists()
}

/// The rename is staged in the active bank, served, and on trial owing no
/// restart: nothing else on the node moved — not NV, not the boot vector,
/// not the other bank (nor a staging record beside it), not the active
/// bank's content or live manifest.
#[tokio::test]
async fn a_rename_is_staged_in_place_and_on_trial_without_a_restart() {
    let node = Node::new("staged");
    let images = node.images();
    let other_before = snapshot(&images.join("vm1/bank_b"));
    let active_before = snapshot(&images.join("vm1/bank_a"));
    let nv_before = node.nv_bytes();
    let selector_before = node.selector_state();

    let vm1 = rename_vm1(&node).await;

    assert_eq!(
        served(&vm1).as_deref(),
        Some("2.0"),
        "the staged name is served"
    );
    assert_eq!(
        vm1.verified_bank_identity(Bank::A)
            .unwrap()
            .version
            .as_deref(),
        Some("2.0"),
        "…and the identity data items follow it"
    );
    assert_eq!(
        snapshot(&images.join("vm1/bank_b")),
        other_before,
        "other bank untouched"
    );
    assert!(
        !images.join("vm1/staging-bank_b.cbor").exists(),
        "no staging record written"
    );
    let mut active_after = snapshot(&images.join("vm1/bank_a"));
    assert!(active_after
        .remove(hsm::ivd::IVD_STAGED_MANIFEST_FILE)
        .is_some());
    assert!(active_after
        .remove(hsm::ivd::IVD_STAGED_SIGNATURE_FILE)
        .is_some());
    assert_eq!(
        active_after, active_before,
        "active bank content and live pair untouched"
    );
    assert_eq!(node.nv_bytes(), nv_before, "NV untouched");
    assert_eq!(
        node.selector_state(),
        selector_before,
        "boot vector untouched"
    );

    let banks = vm1.bank_provider.banks().unwrap();
    assert!(banks.in_trial && !banks.pending_reset);
    let state = DiagnosticBackend::get_activation_state(&*vm1)
        .await
        .unwrap();
    assert_eq!(state.state, FlashState::Activated);
    assert_eq!(
        format!("{:?}", state.reset_kind),
        format!(
            "{:?}",
            machine_mgr::reset_kind_to_sovd(machine_mgr::ResetKind::None)
        ),
        "this update needs no reset"
    );
    let node_state = node.coord.node_update_state();
    assert_eq!(node_state.phase, NodePhase::Trial);
    assert!(node_state.reboot_owed.is_empty());
    assert!(!super::bank_provider_injection_tests::nv_owes(&*vm1));

    let held = DiagnosticBackend::held_updates(&*vm1).await.unwrap();
    assert_eq!(held.len(), 1, "exactly one held update: {held:?}");
    assert_eq!(held[0].id, "u-rename");
    assert_eq!(held[0].bank, "A");
    assert!(matches!(held[0].state, HeldState::Executed));

    // A new flash is refused as during any trial.
    let err = DiagnosticBackend::start_flash(&*vm1)
        .await
        .expect_err("a new flash is refused during the in-place trial");
    assert!(
        matches!(err, BackendError::Busy(ref m) if m.contains("in trial")),
        "{err:?}"
    );
}

/// Commit: the staged manifest becomes the live one; the launch gate with
/// both pins passes before and after, NV and the boot vector never moved.
#[tokio::test]
async fn commit_makes_the_rename_live() {
    let node = Node::new("commit");
    let nv_before = node.nv_bytes();
    let selector_before = node.selector_state();
    let vm1 = rename_vm1(&node).await;
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("1.0")
    );

    let adapter = crate::component_adapter::ComponentAdapter::new(vm1.clone());
    adapter.preflight_commit().await.unwrap();
    adapter
        .commit_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();

    assert_eq!(served(&vm1).as_deref(), Some("2.0"));
    assert!(!staged_files_exist(&node));
    let live = node.launch_gate();
    assert_eq!(live.identity.release_version.as_deref(), Some("2.0"));
    assert_eq!(live.update_id.as_deref(), Some("u-rename"));
    assert_eq!(live.gen, VM1_GEN);
    assert!(!vm1.bank_provider.banks().unwrap().in_trial);
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Idle);
    assert_eq!(node.nv_bytes(), nv_before);
    assert_eq!(node.selector_state(), selector_before);
}

/// Rollback: the staged manifest goes; the old name is served and the active
/// bank is exactly what it was — nothing wiped, nothing pruned.
#[tokio::test]
async fn rollback_drops_the_rename_and_keeps_the_bank() {
    let node = Node::new("rollback");
    let images = node.images();
    let active_before = snapshot(&images.join("vm1/bank_a"));
    let other_before = snapshot(&images.join("vm1/bank_b"));
    let vm1 = rename_vm1(&node).await;

    crate::component_adapter::ComponentAdapter::new(vm1.clone())
        .rollback_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();

    assert_eq!(served(&vm1).as_deref(), Some("1.0"));
    assert_eq!(snapshot(&images.join("vm1/bank_a")), active_before);
    assert_eq!(snapshot(&images.join("vm1/bank_b")), other_before);
    assert!(!vm1.bank_provider.banks().unwrap().in_trial);
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("1.0")
    );
}

/// The trial is a fact on disk: a process restart and a node restart both
/// find vm1 still on trial, serving the staged name, awaiting its verdict.
#[tokio::test]
async fn a_restart_keeps_the_in_place_trial() {
    let mut node = Node::new("restart");
    drop(rename_vm1(&node).await);

    for restart in ["process", "node"] {
        if restart == "node" {
            node.restart();
        }
        let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
        assert_eq!(served(&vm1).as_deref(), Some("2.0"), "{restart} restart");
        assert!(
            vm1.bank_provider.banks().unwrap().in_trial,
            "{restart} restart"
        );
        let state = DiagnosticBackend::get_activation_state(&*vm1)
            .await
            .unwrap();
        assert_eq!(state.state, FlashState::Activated, "{restart} restart");
        assert_eq!(node.coord.node_update_state().phase, NodePhase::Trial);
        assert!(DiagnosticBackend::start_flash(&*vm1).await.is_err());
    }

    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    DiagnosticBackend::commit_flash(&*vm1).await.unwrap();
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("2.0")
    );
}

/// A commit cut between its two renames: the bank still passes the launch
/// gate (as the new name), and the next start finishes the commit — out of
/// trial, nothing staged left.
#[tokio::test]
async fn a_commit_cut_between_its_renames_leaves_a_verifiable_bank() {
    let node = Node::new("cut-commit");
    let nv_before = node.nv_bytes();
    drop(rename_vm1(&node).await);
    let bank = node.images().join("vm1/bank_a");
    // The first rename of the commit, then the power goes.
    std::fs::rename(
        bank.join(hsm::ivd::IVD_STAGED_MANIFEST_FILE),
        bank.join(hsm::ivd::IVD_MANIFEST_FILE),
    )
    .unwrap();
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("2.0")
    );

    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    assert!(!vm1.bank_provider.banks().unwrap().in_trial);
    assert!(!staged_files_exist(&node), "the commit was finished");
    assert_eq!(served(&vm1).as_deref(), Some("2.0"));
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("2.0")
    );
    assert_eq!(node.nv_bytes(), nv_before);
}

/// A rename of vm1 and a real install of vm2 in one campaign: vm2 owes its
/// restart, the staged rename persists across it, and one node verdict —
/// every candidate preflighted, then each settled — settles both.
async fn mixed_campaign(tag: &str, commit: bool) {
    let mut node = Node::new(tag);
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"vm2 rootfs")]),
    )
    .await;
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();
    assert!(!node.images().join("vm1/staging-bank_b.cbor").exists());
    assert_eq!(
        crate::ota::status(&node.nv.lock().unwrap(), slots::VM2)
            .unwrap()
            .active_bank,
        Bank::B,
        "vm2 installed into its other bank"
    );

    // The node restarts for vm2.
    drop((vm1, vm2));
    node.restart();
    let comps: Vec<Arc<dyn machine_mgr::Component>> = [
        node.backend(slots::VM1, "vm1", SECVER, "2.0"),
        node.backend(slots::VM2, "vm2", SECVER, "5.0"),
    ]
    .into_iter()
    .map(|b| Arc::new(crate::component_adapter::ComponentAdapter::new(b)) as _)
    .collect();
    assert_eq!(
        node.coord.node_update_state().components,
        vec!["vm1".to_string(), "vm2".to_string()],
        "both on trial after the restart"
    );
    for c in &comps {
        let st = c
            .activation_state()
            .await
            .unwrap()
            .expect("activation state");
        assert_eq!(
            st.state,
            FlashState::Activated,
            "{} is a verdict candidate",
            c.id()
        );
    }
    let id = machine_mgr::FlashId::new("");
    if commit {
        for c in &comps {
            c.preflight_commit().await.unwrap();
        }
        for c in &comps {
            c.commit_install(&id).await.unwrap();
        }
    } else {
        for c in &comps {
            c.rollback_install(&id).await.unwrap();
        }
    }

    assert!(!staged_files_exist(&node));
    let vm1_live = node.launch_gate().identity.release_version;
    let vm2 = crate::ota::status(&node.nv.lock().unwrap(), slots::VM2).unwrap();
    if commit {
        assert_eq!(vm1_live.as_deref(), Some("2.0"));
        assert_eq!((vm2.active_bank, vm2.committed), (Bank::B, true));
    } else {
        assert_eq!(vm1_live.as_deref(), Some("1.0"));
        assert_eq!((vm2.active_bank, vm2.committed), (Bank::A, true));
    }
    assert!(!node.selector.read().unwrap().is_trial());
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Idle);
}

#[tokio::test]
async fn one_node_verdict_commits_a_rename_and_a_banked_install() {
    mixed_campaign("mixed-commit", true).await;
}

#[tokio::test]
async fn one_node_verdict_rolls_back_a_rename_and_a_banked_install() {
    mixed_campaign("mixed-rollback", false).await;
}

/// A rename of vm1 whose boot-vector row names its manifest, and a banked
/// install of vm2, in one campaign; the node restarted for vm2. The
/// components come back in the registry's order: the in-place one first.
async fn mixed_campaign_with_a_manifest_row(
    tag: &str,
) -> (Node, Vec<Arc<dyn machine_mgr::Component>>) {
    let mut node = Node::new(tag);
    let vm1_backend = |node: &Node| {
        let provider = Arc::new(node.provider(slots::VM1, "vm1").with_manifest_row(true));
        node.backend_with(
            slots::VM1,
            "vm1",
            Canned {
                secver: SECVER,
                release: "2.0",
            },
            provider,
        )
    };
    let vm1 = vm1_backend(&node);
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"vm2 rootfs")]),
    )
    .await;
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();
    drop((vm1, vm2));
    node.restart();
    let comps: Vec<Arc<dyn machine_mgr::Component>> = [
        vm1_backend(&node),
        node.backend(slots::VM2, "vm2", SECVER, "5.0"),
    ]
    .into_iter()
    .map(|b| Arc::new(crate::component_adapter::ComponentAdapter::new(b)) as _)
    .collect();
    assert!(node.selector.read().unwrap().component_in_trial("vm2"));
    assert!(comps[0].staged_in_place());
    assert!(!comps[1].staged_in_place());
    (node, comps)
}

/// vm1's row and its bank's live manifest.
fn vm1_row_and_live(node: &Node) -> (Option<machine_mgr::ImageEntry>, machine_mgr::ImageEntry) {
    let row = node
        .selector
        .read()
        .unwrap()
        .entry("vm1")
        .and_then(|e| e.images.get(hsm::ivd::IVD_MANIFEST_FILE).copied());
    let (size, sha256) = hsm::ivd::manifest_digest(&node.images().join("vm1/bank_a")).unwrap();
    (row, machine_mgr::ImageEntry { size, sha256 })
}

/// Committed in the registry's order, the in-place commit comes while vm2's
/// trial stands on the vector: it is refused and nothing of vm1 changes;
/// once vm2 has committed, it goes through.
#[tokio::test]
async fn an_in_place_commit_before_the_banked_one_is_refused_with_a_manifest_row() {
    let (node, comps) = mixed_campaign_with_a_manifest_row("row-bad-order").await;
    let id = machine_mgr::FlashId::new("");
    let row_before = vm1_row_and_live(&node).0;
    let bank_before = snapshot(&node.images().join("vm1/bank_a"));

    let err = comps[0].commit_install(&id).await.expect_err("refused");
    assert!(err.to_string().contains("trial stands"), "{err}");
    assert_eq!(vm1_row_and_live(&node).0, row_before);
    assert_eq!(snapshot(&node.images().join("vm1/bank_a")), bank_before);
    assert!(comps[0].staged_in_place());

    comps[1].commit_install(&id).await.unwrap();
    comps[0].commit_install(&id).await.unwrap();
    let (row, live) = vm1_row_and_live(&node);
    assert_eq!(row, Some(live));
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("2.0")
    );
    assert!(!node.selector.read().unwrap().is_trial());
}

/// One node verdict over the same registry order commits the banked install
/// first and the in-place one after: both succeed.
#[tokio::test]
async fn one_node_verdict_commits_the_banked_install_before_the_in_place_one() {
    let (node, comps) = mixed_campaign_with_a_manifest_row("row-verdict").await;
    let out = crate::sovd::routes::run_verdict(
        &comps,
        crate::sovd::routes::Verdict::Commit,
        sovd_api::Tree::V1,
        &sovd_api::AppState::new(std::collections::HashMap::new()),
        Some(&node.selector),
    )
    .await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, vec!["vm2".to_string(), "vm1".to_string()]);
    let (row, live) = vm1_row_and_live(&node);
    assert_eq!(row, Some(live));
    assert_eq!(
        node.launch_gate().identity.release_version.as_deref(),
        Some("2.0")
    );
    assert!(!staged_files_exist(&node));
    let vm2 = crate::ota::status(&node.nv.lock().unwrap(), slots::VM2).unwrap();
    assert_eq!((vm2.active_bank, vm2.committed), (Bank::B, true));
    assert!(!node.selector.read().unwrap().is_trial());
}

/// The states SOVDd's prepare takes as a settled transfer — copied from
/// `await_flash_settled` in sovd-api `src/handlers/updates.rs` (tag v0.1.19).
const SETTLED: &[FlashState] = &[
    FlashState::AwaitingActivation,
    FlashState::Validated,
    FlashState::AwaitingReboot,
    FlashState::Activated,
    FlashState::Complete,
    FlashState::Committed,
];

/// The transfer state the `/updates` wire polls.
fn flash_state(b: &ComponentBackend<MemBlockDevice>) -> Option<FlashState> {
    b.flash_transfer.lock().unwrap().as_ref().map(|t| t.state)
}

/// Status and JSON body of `method uri`, sending `body`.
async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: axum::body::Body,
) -> (u16, serde_json::Value) {
    use tower::ServiceExt;
    let resp = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// Poll the update's status until `done` holds for it.
async fn status_until(
    router: &axum::Router,
    uri: &str,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    for _ in 0..2000 {
        let (status, body) = call(router, "GET", uri, axum::body::Body::empty()).await;
        assert_eq!(status, 200, "{body}");
        if done(&body) || body["status"] == "failed" {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{uri} never settled")
}

/// A rename over the server's own `/updates` wire, as a tester drives it:
/// register, upload the manifest, prepare (the transfer settles — nothing is
/// owed), execute (staged in place, awaiting the verdict), one node verdict
/// commits it and the new name is the live one.
#[tokio::test]
async fn a_rename_passes_prepare_and_commits_over_the_updates_wire() {
    let node = Node::new("wire");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let state = sovd_api::AppState::new(HashMap::from([(
        "vm1".to_string(),
        vm1.clone() as Arc<dyn DiagnosticBackend>,
    )]));
    let machine = machine_mgr::MachineRegistry::builder(machine_mgr::EntityInfo {
        id: "node".into(),
        name: "node".into(),
        entity_type: "node".into(),
        description: None,
        href: "/v1".into(),
        status: None,
    })
    .with(crate::component_adapter::ComponentAdapter::new(vm1.clone()))
    .build()
    .unwrap();
    let router = sovd_api::create_router(state.clone()).merge(
        crate::sovd::routes::node_verdict_router(Arc::new(machine), state),
    );
    let update = "/v1/components/vm1/updates/u-rename";
    let status = format!("{update}/status");

    let (code, body) = call(
        &router,
        "POST",
        "/v1/components/vm1/updates",
        axum::body::Body::from(r#"{"id":"u-rename"}"#),
    )
    .await;
    assert_eq!(code, 201, "register: {body}");
    let (code, body) = call(
        &router,
        "PUT",
        &format!("{update}/bulk-data/manifest"),
        axum::body::Body::from(manifest_for("vm1", VM1_PARTS)),
    )
    .await;
    assert_eq!(code, 201, "manifest upload: {body}");

    // A rename owes no transfer: prepare finds it settled at once.
    let (code, body) = call(
        &router,
        "PUT",
        &format!("{update}/prepare"),
        Default::default(),
    )
    .await;
    assert_eq!(code, 202, "prepare: {body}");
    let prepared = status_until(&router, &status, |b| b["status"] == "completed").await;
    assert_eq!(
        (&prepared["phase"], &prepared["status"]),
        (&"prepare".into(), &"completed".into()),
        "prepare: {prepared}"
    );

    let (code, body) = call(
        &router,
        "PUT",
        &format!("{update}/execute"),
        Default::default(),
    )
    .await;
    assert_eq!(code, 202, "execute: {body}");
    let paused = status_until(&router, &status, |b| {
        b["x-ota-substate"] == "awaiting-verdict"
    })
    .await;
    assert_eq!(
        paused["x-ota-substate"], "awaiting-verdict",
        "execute: {paused}"
    );
    assert_eq!(flash_state(&vm1), Some(FlashState::Activated));
    assert_eq!(served(&vm1).as_deref(), Some("2.0"));
    // The status states what the staged update owes, not what the component
    // declared when the update was registered: a client restarts nothing.
    assert_eq!(paused["x-ota-reset-kind"], "none", "execute: {paused}");
    assert_eq!(
        paused["x-update"]["reset_kind"], "none",
        "execute: {paused}"
    );

    let (code, body) = call(
        &router,
        "POST",
        "/v1/operations/x-update-commit/executions",
        axum::body::Body::from("{}"),
    )
    .await;
    assert_eq!(code, 200, "node verdict: {body}");
    assert_eq!(body["result"]["committed"], serde_json::json!(["vm1"]));
    let done = status_until(&router, &status, |b| b["status"] == "completed").await;
    assert_eq!(
        (&done["phase"], &done["status"]),
        (&"execute".into(), &"completed".into()),
        "verdict: {done}"
    );

    assert!(!vm1.bank_provider.banks().unwrap().in_trial);
    assert!(!staged_files_exist(&node));
    let live = node.launch_gate();
    assert_eq!(live.identity.release_version.as_deref(), Some("2.0"));
    assert_eq!(live.update_id.as_deref(), Some("u-rename"));
    assert_eq!(served(&vm1).as_deref(), Some("2.0"));
}

/// A mixed node over the `/updates` wire: vm1's rename (in place) and vm2's
/// banked update, both prepared; the node execute starts both in one
/// request and both await their verdict.
#[tokio::test]
async fn the_node_execute_starts_a_rename_and_a_banked_update() {
    let node = Node::new("wire-mixed");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    let state = sovd_api::AppState::new(HashMap::from([
        ("vm1".to_string(), vm1.clone() as Arc<dyn DiagnosticBackend>),
        ("vm2".to_string(), vm2.clone() as Arc<dyn DiagnosticBackend>),
    ]));
    let machine = machine_mgr::MachineRegistry::builder(machine_mgr::EntityInfo {
        id: "node".into(),
        name: "node".into(),
        entity_type: "node".into(),
        description: None,
        href: "/v1".into(),
        status: None,
    })
    .with(crate::component_adapter::ComponentAdapter::new(vm1.clone()))
    .with(crate::component_adapter::ComponentAdapter::new(vm2.clone()))
    .build()
    .unwrap();
    let router = sovd_api::create_router(state.clone()).merge(
        crate::sovd::routes::node_verdict_router(Arc::new(machine), state),
    );
    let rootfs: &[u8] = b"new vm2 rootfs";
    for (component, update, manifest, parts) in [
        ("vm1", "u-rename", manifest_for("vm1", VM1_PARTS), &[][..]),
        (
            "vm2",
            "u-vm2",
            manifest_for("vm2", &[("rootfs.img", rootfs)]),
            &[("rootfs.img", rootfs)][..],
        ),
    ] {
        let base = format!("/v1/components/{component}/updates");
        let (code, body) = call(
            &router,
            "POST",
            &base,
            axum::body::Body::from(format!(r#"{{"id":"{update}"}}"#)),
        )
        .await;
        assert_eq!(code, 201, "register {component}: {body}");
        let uri = format!("{base}/{update}");
        let (code, body) = call(
            &router,
            "PUT",
            &format!("{uri}/bulk-data/manifest"),
            axum::body::Body::from(manifest),
        )
        .await;
        assert_eq!(code, 201, "manifest {component}: {body}");
        for (name, content) in parts {
            let (code, body) = call(
                &router,
                "PUT",
                &format!("{uri}/bulk-data/{name}"),
                axum::body::Body::from(content.to_vec()),
            )
            .await;
            assert!(
                code == 201 || code == 200,
                "{component} {name}: {code} {body}"
            );
        }
        let (code, body) = call(
            &router,
            "PUT",
            &format!("{uri}/prepare"),
            Default::default(),
        )
        .await;
        assert_eq!(code, 202, "prepare {component}: {body}");
        let prepared = status_until(&router, &format!("{uri}/status"), |b| {
            b["status"] == "completed"
        })
        .await;
        assert_eq!(prepared["phase"], "prepare", "{component}: {prepared}");
    }

    let (code, body) = call(
        &router,
        "POST",
        "/v1/operations/x-update-execute/executions",
        axum::body::Body::from("{}"),
    )
    .await;
    assert_eq!(code, 200, "node execute: {body}");
    assert_eq!(body["result"]["armed"], serde_json::json!(["vm1", "vm2"]));
    for uri in [
        "/v1/components/vm1/updates/u-rename/status",
        "/v1/components/vm2/updates/u-vm2/status",
    ] {
        let paused =
            status_until(&router, uri, |b| b["x-ota-substate"] == "awaiting-verdict").await;
        assert_eq!(
            paused["x-ota-substate"], "awaiting-verdict",
            "{uri}: {paused}"
        );
    }
    assert_eq!(flash_state(&vm1), Some(FlashState::Activated));
    assert_armed(&node, &vm2, "vm2");
}

/// A provider (vm1's IVD one, the host's partition one), with in-place
/// staging as `supports` says and `stage_in_place` left at its `Unsupported`
/// default — a provider that does not offer it (`supports == false`), or one
/// that turns it down.
struct NoInPlace<P> {
    inner: P,
    supports: bool,
}
impl<P: BankProvider> BankProvider for NoInPlace<P> {
    fn active_bank(&self) -> Bank {
        self.inner.active_bank()
    }
    fn selected_bank(&self) -> Option<Bank> {
        self.inner.selected_bank()
    }
    fn target_bank(&self) -> Bank {
        self.inner.target_bank()
    }
    fn pending_reboot(&self) -> bool {
        self.inner.pending_reboot()
    }
    fn prepare_target(&self, bank: Bank) -> Result<(), BankError> {
        self.inner.prepare_target(bank)
    }
    fn prune_target(&self, bank: Bank, keep: &[String]) -> Result<(), BankError> {
        self.inner.prune_target(bank, keep)
    }
    fn open_staging_writer(
        &self,
        bank: Bank,
    ) -> Result<(Box<dyn std::io::Write + Send>, StagingHandle), BankError> {
        self.inner.open_staging_writer(bank)
    }
    fn commit_staged(&self, bank: Bank, h: StagingHandle, name: &str) -> Result<(), BankError> {
        self.inner.commit_staged(bank, h, name)
    }
    fn discard_staged(&self, bank: Bank, h: StagingHandle) -> Result<(), BankError> {
        self.inner.discard_staged(bank, h)
    }
    fn open_payload_writer(
        &self,
        bank: Bank,
        name: &str,
    ) -> Result<Box<dyn std::io::Write + Send>, BankError> {
        self.inner.open_payload_writer(bank, name)
    }
    fn seal(
        &self,
        bank: Bank,
        identity: FirmwareIdentity,
        gen: u64,
        required: &[machine_mgr::RequiredPart],
    ) -> Result<(), BankError> {
        self.inner.seal(bank, identity, gen, required)
    }
    fn read_installed(&self, bank: Bank) -> Result<InstalledFirmware, BankError> {
        self.inner.read_installed(bank)
    }
    fn verify_payload(
        &self,
        bank: Bank,
        name: &str,
        size: u64,
        sha: &[u8; 32],
    ) -> Result<(), BankError> {
        self.inner.verify_payload(bank, name, size, sha)
    }
    fn activate(&self, bank: Bank) -> Result<machine_mgr::ResetKind, BankError> {
        self.inner.activate(bank)
    }
    fn promote(&self, bank: Bank) -> Result<(), BankError> {
        self.inner.promote(bank)
    }
    fn settle_recorded(&self, bank: Bank) -> Result<bool, BankError> {
        self.inner.settle_recorded(bank)
    }
    fn commit(&self) -> Result<(), BankError> {
        self.inner.commit()
    }
    fn rollback(&self) -> Result<(), BankError> {
        self.inner.rollback()
    }
    fn can_persist_disabled_record(&self) -> Result<(), BankError> {
        self.inner.can_persist_disabled_record()
    }
    fn write_disabled_record(&self, bank: Bank, gen: u64) -> Result<(), BankError> {
        self.inner.write_disabled_record(bank, gen)
    }
    fn disabled_record(&self, bank: Bank) -> Result<Option<u64>, BankError> {
        self.inner.disabled_record(bank)
    }
    fn banks(&self) -> Option<ComponentBanks> {
        self.inner.banks()
    }
    fn staging_record(&self, bank: Bank) -> Result<Option<StagingRecord>, BankError> {
        self.inner.staging_record(bank)
    }
    fn write_staging_record(
        &self,
        bank: Bank,
        record: Option<&StagingRecord>,
    ) -> Result<(), BankError> {
        self.inner.write_staging_record(bank, record)
    }
    fn supports_in_place(&self) -> bool {
        self.supports
    }
}

/// The existing install of a manifest-only push of vm1: the other bank is
/// settled (its old files pruned), the parts copied forward and sealed, NV
/// armed on bank B, the transfer awaiting its reboot — and nothing staged in
/// place.
fn assert_installed_into_the_other_bank(node: &Node, vm1: &ComponentBackend<MemBlockDevice>) {
    let images = node.images();
    let other = snapshot(&images.join("vm1/bank_b"));
    for (name, content) in VM1_PARTS {
        assert_eq!(
            other.get(*name).map(Vec::as_slice),
            Some(*content),
            "{name} copied forward"
        );
    }
    assert!(
        other.contains_key(hsm::ivd::IVD_MANIFEST_FILE),
        "other bank sealed"
    );
    let s = crate::ota::status(&node.nv.lock().unwrap(), slots::VM1).unwrap();
    assert_eq!((s.active_bank, s.committed), (Bank::B, false));
    assert_eq!(
        vm1.flash_transfer.lock().unwrap().as_ref().map(|t| t.state),
        Some(FlashState::AwaitingReboot)
    );
    assert!(!staged_files_exist(node));
}

/// A provider that does not stage in place: the rename installs into the
/// other bank exactly as before.
#[tokio::test]
async fn without_in_place_support_a_rename_installs_as_before() {
    let node = Node::new("no-support");
    let provider = Arc::new(NoInPlace {
        inner: node.provider(slots::VM1, "vm1"),
        supports: false,
    });
    let vm1 = node.backend_with(
        slots::VM1,
        "vm1",
        Canned {
            secver: SECVER,
            release: "2.0",
        },
        provider,
    );
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    assert!(
        !snapshot(&node.images().join("vm1/bank_b")).contains_key(hsm::ivd::IVD_MANIFEST_FILE),
        "the manifest upload settled the other bank, as before"
    );
    assert_eq!(
        flash_state(&vm1),
        Some(FlashState::Transferring),
        "a manifest-only push owing its parts reports them owed, as before"
    );
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_installed_into_the_other_bank(&node, &vm1);
}

/// A provider that offers in-place staging and then turns it down
/// (`Unsupported`): the other bank is settled at finalize and the update
/// installs into it — the seal signs no leftover of the previous release.
#[tokio::test]
async fn a_provider_turning_the_stage_down_falls_through_to_the_install() {
    let node = Node::new("turned-down");
    let other_before = snapshot(&node.images().join("vm1/bank_b"));
    let provider = Arc::new(NoInPlace {
        inner: node.provider(slots::VM1, "vm1"),
        supports: true,
    });
    let vm1 = node.backend_with(
        slots::VM1,
        "vm1",
        Canned {
            secver: SECVER,
            release: "2.0",
        },
        provider,
    );
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    assert_eq!(
        snapshot(&node.images().join("vm1/bank_b")),
        other_before,
        "a candidate leaves the other bank as it stands until finalize"
    );
    let state = flash_state(&vm1).expect("a transfer");
    assert!(
        SETTLED.contains(&state),
        "a candidate owes no transfer: {state:?}"
    );
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_installed_into_the_other_bank(&node, &vm1);
    let sealed = hsm::ivd::read_manifest_unverified(&node.images().join("vm1/bank_b")).unwrap();
    assert_eq!(
        sealed.manifest.files.len(),
        VM1_PARTS.len(),
        "no leftover signed"
    );
}

/// A payload sent after all: the update does not run in place. The other
/// bank is settled before the payload streams into it, and the update
/// installs there.
#[tokio::test]
async fn a_payload_sent_after_all_installs_into_the_other_bank() {
    let node = Node::new("payload-sent");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    DiagnosticBackend::receive_package_part(
        &*vm1,
        "kernel",
        stream_of(VM1_PARTS[0].1.to_vec()),
        None,
    )
    .await
    .expect("the payload is taken");
    assert!(
        !snapshot(&node.images().join("vm1/bank_b")).contains_key(hsm::ivd::IVD_MANIFEST_FILE),
        "the other bank was settled before the payload streamed in"
    );
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_installed_into_the_other_bank(&node, &vm1);
}

/// A payload sent after all, part by part: once the first payload settles
/// the target bank, the candidate's transfer reports exactly what an ordinary
/// update's does in the same place — its parts owed until the last arrives,
/// settled after it. And an ordinary manifest-only push still settles at the
/// upload only when every part is staged already.
#[tokio::test]
async fn a_payload_sent_after_all_reports_what_an_ordinary_update_does() {
    let candidate_node = Node::new("states-candidate");
    let ordinary_node = Node::new("states-ordinary");
    let candidate = candidate_node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let ordinary_backend = |node: &Node| {
        let provider = Arc::new(NoInPlace {
            inner: node.provider(slots::VM1, "vm1"),
            supports: false,
        });
        let manifest = Canned {
            secver: SECVER,
            release: "2.0",
        };
        node.backend_with(slots::VM1, "vm1", manifest, provider)
    };
    let ordinary = ordinary_backend(&ordinary_node);
    push_manifest(&candidate, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    push_manifest(&ordinary, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    let state = flash_state(&candidate).expect("a transfer");
    assert!(
        SETTLED.contains(&state),
        "the candidate owes no transfer: {state:?}"
    );
    assert_eq!(flash_state(&ordinary), Some(FlashState::Transferring));

    for (i, (name, content)) in VM1_PARTS.iter().enumerate() {
        for b in [&candidate, &ordinary] {
            DiagnosticBackend::receive_package_part(&**b, name, stream_of(content.to_vec()), None)
                .await
                .expect("the payload is taken");
        }
        let expected = if i + 1 < VM1_PARTS.len() {
            FlashState::Transferring
        } else {
            FlashState::AwaitingActivation
        };
        assert_eq!(flash_state(&ordinary), Some(expected), "after {name}");
        assert_eq!(
            flash_state(&candidate),
            flash_state(&ordinary),
            "after {name}"
        );
    }

    // The ordinary push again after a process restart: every part is staged
    // already, so the manifest upload settles the transfer, as before.
    drop(ordinary);
    let again = ordinary_backend(&ordinary_node);
    push_manifest(&again, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    assert_eq!(flash_state(&again), Some(FlashState::AwaitingActivation));

    DiagnosticBackend::finalize_flash(&*candidate)
        .await
        .unwrap();
    assert_installed_into_the_other_bank(&candidate_node, &candidate);
    DiagnosticBackend::finalize_flash(&*again).await.unwrap();
    assert_installed_into_the_other_bank(&ordinary_node, &again);
}

/// A different security version: not a rename — the manifest upload settles
/// the other bank and finalize installs into it, as before.
#[tokio::test]
async fn a_different_security_version_installs_as_before() {
    let node = Node::new("secver");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER + 1, "2.0");
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    assert!(!snapshot(&node.images().join("vm1/bank_b")).contains_key(hsm::ivd::IVD_MANIFEST_FILE));
    assert_eq!(flash_state(&vm1), Some(FlashState::Transferring));
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_installed_into_the_other_bank(&node, &vm1);
}

/// One part's digest differs from what the active bank holds: not a rename.
/// The existing path stands — the manifest upload settles the other bank and
/// finalize refuses the part it cannot copy forward or fetch.
#[tokio::test]
async fn one_differing_digest_takes_the_existing_path() {
    let node = Node::new("digest");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let parts: &[(&str, &[u8])] = &[("kernel", b"a new kernel"), VM1_PARTS[1]];
    push_manifest(&vm1, "u-new", manifest_for("vm1", parts)).await;
    assert!(!snapshot(&node.images().join("vm1/bank_b")).contains_key(hsm::ivd::IVD_MANIFEST_FILE));
    let err = DiagnosticBackend::finalize_flash(&*vm1)
        .await
        .expect_err("the differing part has no source");
    assert!(
        matches!(err, BackendError::Internal(ref m) if m.contains("reconcile refused")),
        "{err:?}"
    );
    assert!(!staged_files_exist(&node));
}

/// A single-bank component never runs an update in place.
#[tokio::test]
async fn a_single_bank_provider_does_not_stage_in_place() {
    let node = Node::new("single-bank");
    let provider = IvdBankProvider::new(
        node.nv.clone(),
        slots::VM1,
        true,
        Some(node.images()),
        "vm1".into(),
        Some(node.hsm.clone()),
        None,
        None,
    )
    .with_hsm_crypto(node.crypto.clone());
    assert!(!provider.supports_in_place());
    assert!(matches!(
        provider.stage_in_place(FirmwareIdentity::default(), &[], None),
        Err(BankError::Unsupported(_))
    ));
    assert!(provider.staged_in_place().unwrap().is_none());
    assert!(!staged_files_exist(&node));
}

// ---------------------------------------------------------------------------
// A partition-backed component: the staged pair sits in the active bank's
// metadata dir; no partition is read or written.
// ---------------------------------------------------------------------------

/// What the host's active bank holds, one raw partition per part.
const HOST_PARTS: &[(&str, &[u8])] = &[
    ("application.img", b"host application image"),
    ("ifs", b"host ifs image"),
];
/// The host's NV generation for its active bank.
const HOST_GEN: u64 = 2;

impl Node {
    /// A node (see [`Node::new`]) that also runs a partition-backed `host`,
    /// committed on bank A at [`HOST_GEN`] with [`HOST_PARTS`] on its
    /// partitions; bank B's partitions hold its previous release, each the
    /// size of the current one (a partition-exact image). Both banks are
    /// sealed by the partition provider itself, so the live inventory is the
    /// one a real install signs.
    fn with_host(tag: &str) -> Self {
        let node = Self::new(tag);
        {
            let mut nv = node.nv.lock().unwrap();
            for (bank, gen) in [(Bank::A, HOST_GEN), (Bank::B, HOST_GEN - 1)] {
                let mut meta = NvFwMeta {
                    fw_secver: SECVER,
                    min_security_ver: SECVER,
                    gen,
                    ..Default::default()
                };
                nv.write_fw_meta(slots::OS, bank, &mut meta).unwrap();
            }
        }
        std::fs::create_dir_all(node.images().join("dev")).unwrap();
        let provider = node.host_provider();
        for (bank, gen, release) in [(Bank::A, HOST_GEN, "1.0"), (Bank::B, HOST_GEN - 1, "0.9")] {
            let mut parts = Vec::new();
            for (name, content) in HOST_PARTS {
                let bytes: Vec<u8> = match bank {
                    Bank::A => content.to_vec(),
                    // Partition-exact: the previous image has the size of
                    // the current one.
                    Bank::B => content.iter().map(|b| !b).collect(),
                };
                parts.push(machine_mgr::RequiredPart {
                    name: (*name).into(),
                    size: bytes.len() as u64,
                    sha256: Sha256::digest(&bytes).into(),
                });
                std::fs::write(node.device(name, bank), bytes).unwrap();
            }
            let identity = FirmwareIdentity {
                release_version: Some(release.into()),
                ..Default::default()
            };
            provider.seal(bank, identity, gen, &parts).unwrap();
        }
        {
            let mut g = node.selector.write().unwrap();
            g.stage("host", Bank::A, BTreeMap::new());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
            g.commit().unwrap();
        }
        node
    }

    /// `name`'s raw partition for `bank` (a file stands in for the device).
    fn device(&self, name: &str, bank: Bank) -> PathBuf {
        self.images().join("dev").join(format!(
            "{name}-{}",
            crate::bank_provider::bank_dir_name(bank)
        ))
    }

    /// Every host partition, by name and bank, with its bytes.
    fn partitions(&self) -> BTreeMap<String, Vec<u8>> {
        snapshot(&self.images().join("dev"))
    }

    /// The host's metadata dir for `bank`.
    fn host_metadata(&self, bank: Bank) -> PathBuf {
        self.images()
            .join("host")
            .join(crate::bank_provider::bank_dir_name(bank))
    }

    /// The partition provider the factory wires for the host: an IVD
    /// provider for the bookkeeping, on the boot vector, and the part map.
    fn host_provider(
        &self,
    ) -> crate::partition_bank_provider::PartitionBankProvider<MemBlockDevice> {
        let parts = HOST_PARTS
            .iter()
            .map(|(name, _)| crate::partition_bank_provider::PartitionPart {
                file: (*name).into(),
                partition_a: self.device(name, Bank::A).to_string_lossy().into(),
                partition_b: self.device(name, Bank::B).to_string_lossy().into(),
            })
            .collect();
        crate::partition_bank_provider::PartitionBankProvider::new(
            self.provider(slots::OS, "host"),
            parts,
            Some(self.hsm.clone()),
            Some(self.crypto.clone()),
        )
    }

    /// A backend for the host over its partition provider, releasing `release`.
    fn host(&self, release: &'static str) -> Arc<ComponentBackend<MemBlockDevice>> {
        self.backend_with(
            slots::OS,
            "host",
            Canned {
                secver: SECVER,
                release,
            },
            Arc::new(self.host_provider()),
        )
    }

    /// The host's live manifest on bank A, signature verified.
    fn host_live(&self) -> hsm::ivd::IvdManifest {
        hsm::ivd::read_manifest_verified(self.crypto.as_ref(), &self.host_metadata(Bank::A))
            .expect("host live manifest verifies")
    }
}

/// Push a rename of the host (its parts as they are, released as `2.0`)
/// and finalize it.
async fn rename_host(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    let host = node.host("2.0");
    push_manifest(&host, "u-rename", manifest_for("host", HOST_PARTS)).await;
    DiagnosticBackend::finalize_flash(&*host)
        .await
        .expect("a rename finalizes in place");
    host
}

/// The partition provider's live inventory is what the manifest's parts map
/// to — names and digests — so the rename is staged in the active bank's
/// metadata dir, served, and on trial owing no restart. No partition, nor
/// the other metadata dir, NV or the boot vector moved.
#[tokio::test]
async fn a_partition_rename_is_staged_in_place_and_on_trial_without_a_restart() {
    let node = Node::with_host("host-staged");
    let partitions_before = node.partitions();
    let other_before = snapshot(&node.host_metadata(Bank::B));
    let active_before = snapshot(&node.host_metadata(Bank::A));
    let nv_before = node.nv_bytes();
    let selector_before = node.selector_state();

    let host = rename_host(&node).await;

    assert_eq!(
        served(&host).as_deref(),
        Some("2.0"),
        "the staged name is served"
    );
    let installed = host.bank_provider.read_installed(Bank::A).unwrap();
    assert_eq!(installed.identity.release_version.as_deref(), Some("2.0"));
    let inventory: Vec<(String, [u8; 32])> = installed
        .files
        .iter()
        .map(|f| (f.name.clone(), f.sha256))
        .collect();
    let declared: Vec<(String, [u8; 32])> = HOST_PARTS
        .iter()
        .map(|(n, c)| ((*n).to_string(), Sha256::digest(c).into()))
        .collect();
    assert_eq!(
        inventory, declared,
        "the staged pair covers the live inventory"
    );
    assert!(host.bank_provider.staged_in_place().unwrap().is_some());

    assert_eq!(node.partitions(), partitions_before, "no partition written");
    assert_eq!(
        snapshot(&node.host_metadata(Bank::B)),
        other_before,
        "other metadata dir untouched"
    );
    assert!(
        !node.images().join("host/staging-bank_b.cbor").exists(),
        "no staging record written"
    );
    let mut active_after = snapshot(&node.host_metadata(Bank::A));
    assert!(active_after
        .remove(hsm::ivd::IVD_STAGED_MANIFEST_FILE)
        .is_some());
    assert!(active_after
        .remove(hsm::ivd::IVD_STAGED_SIGNATURE_FILE)
        .is_some());
    assert_eq!(active_after, active_before, "live pair untouched");
    assert_eq!(node.nv_bytes(), nv_before, "NV untouched");
    assert_eq!(
        node.selector_state(),
        selector_before,
        "boot vector untouched"
    );

    let banks = host.bank_provider.banks().unwrap();
    assert!(
        banks.in_trial && !banks.pending_reset,
        "on trial, no reset owed although the component resets the ECU"
    );
    assert_eq!(banks.active.images.len(), HOST_PARTS.len());
    let state = DiagnosticBackend::get_activation_state(&*host)
        .await
        .unwrap();
    assert_eq!(state.state, FlashState::Activated);
    assert_eq!(
        format!("{:?}", state.reset_kind),
        format!(
            "{:?}",
            machine_mgr::reset_kind_to_sovd(machine_mgr::ResetKind::None)
        ),
        "this update needs no reset"
    );
    let node_state = node.coord.node_update_state();
    assert_eq!(node_state.phase, NodePhase::Trial);
    assert!(node_state.reboot_owed.is_empty());
}

/// Commit: the staged manifest becomes the live one, at the same gen over
/// the same inventory; no partition, nor the other metadata dir, NV or the
/// boot vector moved.
#[tokio::test]
async fn a_partition_rename_commits() {
    let node = Node::with_host("host-commit");
    let partitions_before = node.partitions();
    let other_before = snapshot(&node.host_metadata(Bank::B));
    let live_before = node.host_live();
    let nv_before = node.nv_bytes();
    let selector_before = node.selector_state();
    let host = rename_host(&node).await;

    let adapter = crate::component_adapter::ComponentAdapter::new(host.clone());
    adapter.preflight_commit().await.unwrap();
    adapter
        .commit_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();

    assert_eq!(served(&host).as_deref(), Some("2.0"));
    let live = node.host_live();
    assert_eq!(live.identity.release_version.as_deref(), Some("2.0"));
    assert_eq!(live.update_id.as_deref(), Some("u-rename"));
    assert_eq!(live.gen, HOST_GEN);
    let files = |m: &hsm::ivd::IvdManifest| -> Vec<(String, Vec<u8>, u64)> {
        m.files
            .iter()
            .map(|f| (f.relative_path.clone(), f.sha256.clone(), f.size))
            .collect()
    };
    assert_eq!(files(&live), files(&live_before), "same inventory");
    assert!(host.bank_provider.staged_in_place().unwrap().is_none());
    assert!(!host.bank_provider.banks().unwrap().in_trial);
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Idle);
    assert_eq!(node.partitions(), partitions_before);
    assert_eq!(snapshot(&node.host_metadata(Bank::B)), other_before);
    assert_eq!(node.nv_bytes(), nv_before);
    assert_eq!(node.selector_state(), selector_before);
}

/// Rollback: the staged pair goes; the metadata dirs, the partitions, NV and
/// the boot vector are exactly what they were.
#[tokio::test]
async fn a_partition_rename_rolls_back() {
    let node = Node::with_host("host-rollback");
    let partitions_before = node.partitions();
    let active_before = snapshot(&node.host_metadata(Bank::A));
    let other_before = snapshot(&node.host_metadata(Bank::B));
    let nv_before = node.nv_bytes();
    let selector_before = node.selector_state();
    let host = rename_host(&node).await;

    crate::component_adapter::ComponentAdapter::new(host.clone())
        .rollback_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();

    assert_eq!(served(&host).as_deref(), Some("1.0"));
    assert_eq!(snapshot(&node.host_metadata(Bank::A)), active_before);
    assert_eq!(snapshot(&node.host_metadata(Bank::B)), other_before);
    assert_eq!(node.partitions(), partitions_before);
    assert!(!host.bank_provider.banks().unwrap().in_trial);
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Idle);
    assert_eq!(node.nv_bytes(), nv_before);
    assert_eq!(node.selector_state(), selector_before);
}

/// A process restart and a node restart both find the host still on trial,
/// serving the staged name; the verdict after them commits it.
#[tokio::test]
async fn a_restart_keeps_the_partition_in_place_trial() {
    let mut node = Node::with_host("host-restart");
    drop(rename_host(&node).await);

    for restart in ["process", "node"] {
        if restart == "node" {
            node.restart();
        }
        let host = node.host("2.0");
        assert_eq!(served(&host).as_deref(), Some("2.0"), "{restart} restart");
        let banks = host.bank_provider.banks().unwrap();
        assert!(banks.in_trial && !banks.pending_reset, "{restart} restart");
        let state = DiagnosticBackend::get_activation_state(&*host)
            .await
            .unwrap();
        assert_eq!(state.state, FlashState::Activated, "{restart} restart");
        assert_eq!(node.coord.node_update_state().phase, NodePhase::Trial);
        assert!(DiagnosticBackend::start_flash(&*host).await.is_err());
    }

    let host = node.host("2.0");
    DiagnosticBackend::commit_flash(&*host).await.unwrap();
    assert_eq!(
        node.host_live().identity.release_version.as_deref(),
        Some("2.0")
    );
}

/// The host installed into bank B the partition way: `contents` streamed
/// onto B's partitions, B's metadata dir sealed over exactly them, NV armed
/// on B; bank A's partitions and metadata as `active_before` / the fixture
/// left them, and nothing staged in place.
fn assert_host_installed_into_bank_b(
    node: &Node,
    host: &ComponentBackend<MemBlockDevice>,
    contents: &[(&str, &[u8])],
    active_before: &BTreeMap<String, Vec<u8>>,
) {
    for (name, content) in contents {
        assert_eq!(
            std::fs::read(node.device(name, Bank::B)).unwrap(),
            *content,
            "{name} streamed onto bank B's partition"
        );
        assert_eq!(
            std::fs::read(node.device(name, Bank::A)).unwrap(),
            HOST_PARTS.iter().find(|(n, _)| n == name).unwrap().1,
            "{name}: bank A's partition untouched"
        );
    }
    let sealed =
        hsm::ivd::read_manifest_verified(node.crypto.as_ref(), &node.host_metadata(Bank::B))
            .expect("bank B sealed");
    let mut sealed: Vec<(String, Vec<u8>)> = sealed
        .files
        .into_iter()
        .map(|f| (f.relative_path, f.sha256))
        .collect();
    sealed.sort();
    let mut expected: Vec<(String, Vec<u8>)> = contents
        .iter()
        .map(|(n, c)| ((*n).to_string(), Sha256::digest(c).to_vec()))
        .collect();
    expected.sort();
    assert_eq!(
        sealed, expected,
        "bank B attests exactly what streamed onto it"
    );
    let s = crate::ota::status(&node.nv.lock().unwrap(), slots::OS).unwrap();
    assert_eq!((s.active_bank, s.committed), (Bank::B, false));
    assert_eq!(&snapshot(&node.host_metadata(Bank::A)), active_before);
    assert!(host.bank_provider.staged_in_place().unwrap().is_none());
}

/// A payload sent after all: the update does not run in place. Bank B is
/// settled before the payload streams onto its partition, and the update
/// installs there as any partition install does.
#[tokio::test]
async fn a_payload_sent_after_all_installs_onto_the_other_partitions() {
    let node = Node::with_host("host-payload-sent");
    let active_before = snapshot(&node.host_metadata(Bank::A));
    let host = node.host("2.0");
    push_manifest(&host, "u-rename", manifest_for("host", HOST_PARTS)).await;
    assert!(
        snapshot(&node.host_metadata(Bank::B)).contains_key(hsm::ivd::IVD_MANIFEST_FILE),
        "a candidate leaves bank B as it stands"
    );
    for (name, content) in HOST_PARTS {
        DiagnosticBackend::receive_package_part(&*host, name, stream_of(content.to_vec()), None)
            .await
            .expect("the payload is taken");
    }
    DiagnosticBackend::finalize_flash(&*host).await.unwrap();
    assert_host_installed_into_bank_b(&node, &host, HOST_PARTS, &active_before);
}

/// One part's digest differs from what the active bank holds: not a rename.
/// The manifest upload settles bank B, and the update installs onto its
/// partitions as before.
#[tokio::test]
async fn one_differing_partition_digest_takes_the_existing_path() {
    let node = Node::with_host("host-digest");
    let active_before = snapshot(&node.host_metadata(Bank::A));
    let host = node.host("2.0");
    let parts: &[(&str, &[u8])] = &[
        ("application.img", b"HOST APPLICATION IMAGE"),
        HOST_PARTS[1],
    ];
    push_manifest(&host, "u-new", manifest_for("host", parts)).await;
    assert!(
        !snapshot(&node.host_metadata(Bank::B)).contains_key(hsm::ivd::IVD_MANIFEST_FILE),
        "the manifest upload settled bank B"
    );
    for (name, content) in parts {
        DiagnosticBackend::receive_package_part(&*host, name, stream_of(content.to_vec()), None)
            .await
            .unwrap();
    }
    DiagnosticBackend::finalize_flash(&*host).await.unwrap();
    assert_host_installed_into_bank_b(&node, &host, parts, &active_before);
}

/// The partition provider offering in-place staging and then turning it
/// down: finalize settles bank B and takes the existing partition path,
/// which cannot copy a part forward between raw partitions — so the
/// payload-less push is refused, with nothing staged in place and no
/// partition written.
#[tokio::test]
async fn a_partition_provider_turning_the_stage_down_falls_through_to_the_install() {
    let node = Node::with_host("host-turned-down");
    let partitions_before = node.partitions();
    let provider = Arc::new(NoInPlace {
        inner: node.host_provider(),
        supports: true,
    });
    let host = node.backend_with(
        slots::OS,
        "host",
        Canned {
            secver: SECVER,
            release: "2.0",
        },
        provider,
    );
    push_manifest(&host, "u-rename", manifest_for("host", HOST_PARTS)).await;
    let err = DiagnosticBackend::finalize_flash(&*host)
        .await
        .expect_err("no source for the parts on raw partitions");
    assert!(
        matches!(err, BackendError::Internal(ref m) if m.contains("reconcile refused")),
        "{err:?}"
    );
    assert!(
        !snapshot(&node.host_metadata(Bank::B)).contains_key(hsm::ivd::IVD_MANIFEST_FILE),
        "bank B was settled at finalize"
    );
    assert_eq!(node.partitions(), partitions_before);
    assert!(!node
        .host_metadata(Bank::A)
        .join(hsm::ivd::IVD_STAGED_MANIFEST_FILE)
        .exists());
}

/// A rename of the partition-backed host and a real install of vm2 in one
/// campaign: the staged rename persists across vm2's restart and one node
/// verdict settles both.
async fn partition_mixed_campaign(tag: &str, commit: bool) {
    let mut node = Node::with_host(tag);
    let partitions_before = node.partitions();
    let host = node.host("2.0");
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    push_manifest(&host, "u-rename", manifest_for("host", HOST_PARTS)).await;
    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"vm2 rootfs")]),
    )
    .await;
    DiagnosticBackend::finalize_flash(&*host).await.unwrap();
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();

    drop((host, vm2));
    node.restart();
    let comps: Vec<Arc<dyn machine_mgr::Component>> = [
        node.host("2.0"),
        node.backend(slots::VM2, "vm2", SECVER, "5.0"),
    ]
    .into_iter()
    .map(|b| Arc::new(crate::component_adapter::ComponentAdapter::new(b)) as _)
    .collect();
    assert_eq!(
        node.coord.node_update_state().components,
        vec!["host".to_string(), "vm2".to_string()],
        "both on trial after the restart"
    );
    let id = machine_mgr::FlashId::new("");
    if commit {
        for c in &comps {
            c.preflight_commit().await.unwrap();
        }
        for c in &comps {
            c.commit_install(&id).await.unwrap();
        }
    } else {
        for c in &comps {
            c.rollback_install(&id).await.unwrap();
        }
    }

    assert!(!node
        .host_metadata(Bank::A)
        .join(hsm::ivd::IVD_STAGED_MANIFEST_FILE)
        .exists());
    assert_eq!(node.partitions(), partitions_before);
    let host_live = node.host_live().identity.release_version;
    let vm2 = crate::ota::status(&node.nv.lock().unwrap(), slots::VM2).unwrap();
    if commit {
        assert_eq!(host_live.as_deref(), Some("2.0"));
        assert_eq!((vm2.active_bank, vm2.committed), (Bank::B, true));
    } else {
        assert_eq!(host_live.as_deref(), Some("1.0"));
        assert_eq!((vm2.active_bank, vm2.committed), (Bank::A, true));
    }
    assert!(!node.selector.read().unwrap().is_trial());
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Idle);
}

#[tokio::test]
async fn one_node_verdict_commits_a_partition_rename_and_a_banked_install() {
    partition_mixed_campaign("host-mixed-commit", true).await;
}

#[tokio::test]
async fn one_node_verdict_rolls_back_a_partition_rename_and_a_banked_install() {
    partition_mixed_campaign("host-mixed-rollback", false).await;
}

/// `x-ota-update-mode` of `b`.
async fn update_mode(b: &ComponentBackend<MemBlockDevice>) -> serde_json::Value {
    DiagnosticBackend::read_data(b, &[UPDATE_MODE_PARAM_ID.to_string()])
        .await
        .unwrap()
        .remove(0)
        .value
}

/// The update mode states whether a rename runs in place: true for a
/// two-bank directory component with a signer and for the partition-backed
/// host, false for a single-bank one.
#[tokio::test]
async fn update_mode_states_whether_a_rename_runs_in_place() {
    let node = Node::with_host("update-mode");
    assert_eq!(
        update_mode(&node.backend(slots::VM1, "vm1", SECVER, "1.0")).await,
        serde_json::json!({
            "update_mode": "banked",
            "supports_rollback": true,
            "dual_bank": true,
            "reset_kind": "local",
            "rename_in_place": true,
        })
    );
    assert_eq!(
        update_mode(&node.host("1.0")).await["rename_in_place"],
        serde_json::json!(true)
    );

    let single = IvdBankProvider::new(
        node.nv.clone(),
        slots::VM1,
        true,
        Some(node.images()),
        "vm1".into(),
        Some(node.hsm.clone()),
        None,
        None,
    )
    .with_hsm_crypto(node.crypto.clone());
    let single = node.backend_with(
        slots::VM1,
        "vm1",
        Canned {
            secver: SECVER,
            release: "1.0",
        },
        Arc::new(single),
    );
    assert_eq!(
        update_mode(&single).await["rename_in_place"],
        serde_json::json!(false)
    );
}

// ---------------------------------------------------------------------------
// A rollback of a trial the node runs owes the node restart.
// ---------------------------------------------------------------------------

/// What a content update of the host delivers: one part differs from what
/// bank A holds.
const HOST_UPDATE: &[(&str, &[u8])] = &[
    ("application.img", b"HOST APPLICATION IMAGE"),
    ("ifs", b"host ifs image"),
];

/// Install [`HOST_UPDATE`] onto the host's bank B, released as `2.0`.
async fn install_host(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    let host = prepare_host(node).await;
    DiagnosticBackend::finalize_flash(&*host).await.unwrap();
    host
}

/// Deliver [`HOST_UPDATE`], released as `2.0`, not yet executed.
async fn prepare_host(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    let host = node.host("2.0");
    push_manifest(&host, "u-host", manifest_for("host", HOST_UPDATE)).await;
    for (name, content) in HOST_UPDATE {
        DiagnosticBackend::receive_package_part(&*host, name, stream_of(content.to_vec()), None)
            .await
            .unwrap();
    }
    host
}

/// The reset kind `get_activation_state` reports for `b`.
async fn reported_reset_kind(b: &ComponentBackend<MemBlockDevice>) -> String {
    let state = DiagnosticBackend::get_activation_state(b).await.unwrap();
    format!("{:?}", state.reset_kind)
}

fn sovd_reset_kind(kind: machine_mgr::ResetKind) -> String {
    format!("{:?}", machine_mgr::reset_kind_to_sovd(kind))
}

/// The node owes the restart for `host` because of a rollback: listed,
/// refused a new update on any component, the host's target refused, the
/// restart reported as the node's, the previous release served.
async fn assert_rollback_restart_owed(node: &Node, host: &ComponentBackend<MemBlockDevice>) {
    let st = node.coord.node_update_state();
    assert_eq!(st.phase, NodePhase::RebootPending);
    assert_eq!(st.reboot_owed, vec!["host".to_string()]);
    assert_eq!(
        st.reboot_reason.map(|r| r.as_str()),
        Some("rollback"),
        "{st:?}"
    );
    assert!(super::bank_provider_injection_tests::nv_owes(host));
    assert!(host.bank_provider.pending_reboot());
    assert!(host.determine_target_bank().is_err());
    assert_eq!(
        reported_reset_kind(host).await,
        sovd_reset_kind(machine_mgr::ResetKind::RequiresEcuReset)
    );
    assert_eq!(served(host).as_deref(), Some("1.0"));
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    let err = DiagnosticBackend::start_flash(&*vm2)
        .await
        .expect_err("a new update waits for the restart");
    assert!(matches!(err, BackendError::Busy(_)), "{err:?}");
}

/// The forward path: after the activation the restart is the activation's.
#[tokio::test]
async fn an_activation_owes_the_restart_as_an_activation() {
    let mut node = Node::with_host("owed-activation");
    node.start("boot-a");
    let host = install_host(&node).await;
    let st = node.coord.node_update_state();
    assert_eq!(st.phase, NodePhase::RebootPending);
    assert_eq!(st.reboot_owed, vec!["host".to_string()]);
    assert_eq!(st.reboot_reason.map(|r| r.as_str()), Some("activation"));
    assert!(!host.bank_provider.pending_reboot());
}

/// Rolled back in the boot that runs the trial: the restart stays owed — in
/// that boot, across a process restart within it — and the next boot ends
/// it: Idle, the bit cleared, a new update admitted, aimed at the sibling of
/// the running bank.
#[tokio::test]
async fn a_rollback_of_a_trial_the_node_runs_owes_the_restart() {
    let mut node = Node::with_host("owed-rollback");
    node.start("boot-a");
    drop(install_host(&node).await);

    node.start("boot-b");
    let host = node.host("2.0");
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Trial);
    crate::component_adapter::ComponentAdapter::new(host.clone())
        .rollback_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();
    assert_rollback_restart_owed(&node, &host).await;

    // A process restart within the same boot keeps it.
    drop(host);
    node.start("boot-b");
    let host = node.host("2.0");
    assert_rollback_restart_owed(&node, &host).await;

    // The node boots again: nothing owed.
    drop(host);
    node.start("boot-c");
    let host = node.host("2.0");
    let st = node.coord.node_update_state();
    assert_eq!(st.phase, NodePhase::Idle);
    assert_eq!(st.reboot_reason, None);
    assert!(!super::bank_provider_injection_tests::nv_owes(&*host));
    assert!(!host.bank_provider.pending_reboot());
    assert_eq!(host.determine_target_bank().unwrap(), Bank::B);
    assert_eq!(
        crate::ota::status(&node.nv.lock().unwrap(), slots::OS)
            .unwrap()
            .active_bank,
        Bank::A,
        "running on the restored bank"
    );
    DiagnosticBackend::start_flash(&*host)
        .await
        .expect("a new update is admitted");
}

/// Rolled back before the node restarted into the trial: nothing owed.
#[tokio::test]
async fn a_rollback_before_the_trial_boot_owes_nothing() {
    let mut node = Node::with_host("owed-before-boot");
    node.start("boot-a");
    let host = install_host(&node).await;
    crate::component_adapter::ComponentAdapter::new(host.clone())
        .rollback_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();
    let st = node.coord.node_update_state();
    assert_eq!(st.phase, NodePhase::Idle);
    assert_eq!(st.reboot_reason, None);
    assert!(!super::bank_provider_injection_tests::nv_owes(&*host));
    assert!(!host.bank_provider.pending_reboot());
}

/// A rename rolled back after a node restart: nothing owed.
#[tokio::test]
async fn a_rename_rolled_back_after_a_restart_owes_nothing() {
    let mut node = Node::with_host("owed-rename");
    node.start("boot-a");
    drop(rename_host(&node).await);
    node.start("boot-b");
    let host = node.host("2.0");
    crate::component_adapter::ComponentAdapter::new(host.clone())
        .rollback_install(&machine_mgr::FlashId::new(""))
        .await
        .unwrap();
    assert_eq!(node.coord.node_update_state().phase, NodePhase::Idle);
    assert!(!super::bank_provider_injection_tests::nv_owes(&*host));
    assert!(!host.bank_provider.pending_reboot());
    assert_eq!(served(&host).as_deref(), Some("1.0"));
}

/// A content update of the host and a rename of vm1 in one trial, rolled
/// back after the trial boot: only the host owes the restart.
#[tokio::test]
async fn a_mixed_rollback_owes_the_restart_for_the_content_member_only() {
    let mut node = Node::with_host("owed-mixed");
    node.start("boot-a");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    // Every session opens before the first execute: an armed node is closed.
    let host = prepare_host(&node).await;
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    DiagnosticBackend::finalize_flash(&*host).await.unwrap();
    drop((vm1, host));

    node.start("boot-b");
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let host = node.host("2.0");
    let id = machine_mgr::FlashId::new("");
    for b in [&vm1, &host] {
        crate::component_adapter::ComponentAdapter::new(b.clone())
            .rollback_install(&id)
            .await
            .unwrap();
    }
    assert_eq!(served(&vm1).as_deref(), Some("1.0"));
    assert!(!super::bank_provider_injection_tests::nv_owes(&*vm1));
    assert!(!vm1.bank_provider.pending_reboot());
    assert_rollback_restart_owed(&node, &host).await;
}

// ---------------------------------------------------------------------------
// The node arming — the first execute arms every prepared member under one
// boot-vector seal; a failed or cut arming arms nothing.
// ---------------------------------------------------------------------------

/// A new vm1 release: its parts differ from what bank A holds.
const VM1_UPDATE: &[(&str, &[u8])] = &[
    ("kernel", b"new vm1 kernel"),
    ("rootfs.img", b"new vm1 rootfs"),
];

/// What one boot-vector seal costs the node's store.
fn one_seal_cost() -> usize {
    let store = InMemorySelectorStore::new();
    let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
    m.stage("vm1", Bank::B, BTreeMap::new());
    m.seal(None).unwrap();
    store.write_count()
}

/// Deliver [`VM1_UPDATE`] to vm1 over `provider`, not yet executed.
async fn prepare_vm1_with(
    node: &Node,
    provider: Arc<dyn BankProvider>,
) -> Arc<ComponentBackend<MemBlockDevice>> {
    let vm1 = node.backend_with(
        slots::VM1,
        "vm1",
        Canned {
            secver: SECVER,
            release: "2.0",
        },
        provider,
    );
    push_manifest(&vm1, "u-vm1", manifest_for("vm1", VM1_UPDATE)).await;
    for (name, content) in VM1_UPDATE {
        DiagnosticBackend::receive_package_part(&*vm1, name, stream_of(content.to_vec()), None)
            .await
            .unwrap();
    }
    vm1
}

async fn prepare_vm1(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    prepare_vm1_with(node, Arc::new(node.provider(slots::VM1, "vm1"))).await
}

/// Deliver a new vm2 rootfs over `provider`, not yet executed.
async fn prepare_vm2_with(
    node: &Node,
    provider: Arc<dyn BankProvider>,
) -> Arc<ComponentBackend<MemBlockDevice>> {
    let vm2 = node.backend_with(
        slots::VM2,
        "vm2",
        Canned {
            secver: SECVER,
            release: "5.0",
        },
        provider,
    );
    let rootfs: &[u8] = b"new vm2 rootfs";
    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", rootfs)]),
    )
    .await;
    DiagnosticBackend::receive_package_part(&*vm2, "rootfs.img", stream_of(rootfs.to_vec()), None)
        .await
        .unwrap();
    vm2
}

async fn prepare_vm2(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    prepare_vm2_with(node, Arc::new(node.provider(slots::VM2, "vm2"))).await
}

/// Nothing is staged on the vector: a seal outside a window writes nothing.
fn assert_no_rows_staged(node: &Node) {
    assert_eq!(
        node.selector.write().unwrap().seal(None).unwrap(),
        machine_mgr::SealOutcome::Nothing
    );
}

fn staging_record_exists(node: &Node, id: &str) -> bool {
    node.images()
        .join(format!("{id}/staging-bank_b.cbor"))
        .exists()
}

/// `b` (component `id`) is prepared: NV committed on A, no reboot owed, the
/// transfer awaiting activation, the staging record beside bank B.
fn assert_prepared(node: &Node, b: &ComponentBackend<MemBlockDevice>, id: &str) {
    assert_eq!(
        b.member_state(),
        machine_mgr::node_update::MemberState::Prepared,
        "{id}"
    );
    let s = crate::ota::status(&node.nv.lock().unwrap(), b.bank_set).unwrap();
    assert_eq!((s.active_bank, s.committed), (Bank::A, true), "{id}");
    assert!(!super::bank_provider_injection_tests::nv_owes(b), "{id}");
    assert_eq!(flash_state(b), Some(FlashState::AwaitingActivation), "{id}");
    assert!(staging_record_exists(node, id), "{id}: staging record");
    assert!(
        !node.selector.read().unwrap().component_in_trial(id),
        "{id}"
    );
}

/// `b` (component `id`) is armed: NV in trial on B, the vector names B and
/// holds it in trial, the transfer awaits the reboot, the staging record is
/// gone, and its banks report it as an armed member.
fn assert_armed(node: &Node, b: &ComponentBackend<MemBlockDevice>, id: &str) {
    let s = crate::ota::status(&node.nv.lock().unwrap(), b.bank_set).unwrap();
    assert_eq!((s.active_bank, s.committed), (Bank::B, false), "{id}");
    let primary = machine_mgr::SelectorStore::read_primary(&node.store)
        .unwrap()
        .unwrap();
    assert_eq!(primary.entries[id].bank, Bank::B, "{id}");
    assert!(node.selector.read().unwrap().component_in_trial(id), "{id}");
    assert_eq!(flash_state(b), Some(FlashState::AwaitingReboot), "{id}");
    assert!(
        !staging_record_exists(node, id),
        "{id}: staging record gone"
    );
    assert!(b.bank_provider.banks().unwrap().in_trial, "{id}");
}

#[tokio::test]
async fn one_execute_arms_every_prepared_member_with_one_seal() {
    let node = Node::new("arm-both");
    let vm1 = prepare_vm1(&node).await;
    let vm2 = prepare_vm2(&node).await;
    assert_prepared(&node, &vm1, "vm1");
    assert_prepared(&node, &vm2, "vm2");
    let before = node.store.write_count();

    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();

    assert_eq!(
        node.store.write_count(),
        before + one_seal_cost(),
        "one seal"
    );
    assert_armed(&node, &vm1, "vm1");
    assert_armed(&node, &vm2, "vm2");
    assert!(!node.coord.is_arming());

    // vm2's execute finds its work done.
    let state = node.selector_state();
    let nv = node.nv_bytes();
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();
    assert_eq!(node.selector_state(), state, "no store write");
    assert_eq!(node.nv_bytes(), nv, "nothing changed");
    assert_armed(&node, &vm2, "vm2");
}

#[tokio::test]
async fn a_lone_member_arms_with_one_seal() {
    let node = Node::new("arm-one");
    let vm1 = prepare_vm1(&node).await;
    let before = node.store.write_count();
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_eq!(node.store.write_count(), before + one_seal_cost());
    assert_armed(&node, &vm1, "vm1");
}

#[tokio::test]
async fn an_open_sibling_refuses_the_arming() {
    let node = Node::new("arm-open");
    let vm1 = prepare_vm1(&node).await;
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    // vm2 owes a payload: still uploading.
    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"new vm2 rootfs")]),
    )
    .await;
    assert_eq!(
        vm2.member_state(),
        machine_mgr::node_update::MemberState::Open
    );
    let state = node.selector_state();

    let err = DiagnosticBackend::finalize_flash(&*vm1)
        .await
        .expect_err("refused");
    assert!(
        matches!(err, BackendError::Busy(ref m) if m.contains("vm2") && m.contains("not prepared")),
        "{err:?}"
    );
    assert_eq!(node.selector_state(), state, "no store write");
    assert_prepared(&node, &vm1, "vm1");
}

/// The members named to SOVDd for an execute: a prepared component names its
/// prepared siblings.
#[tokio::test]
async fn execute_members_names_the_prepared_siblings() {
    let node = Node::new("members-both");
    let vm1 = prepare_vm1(&node).await;
    let vm2 = prepare_vm2(&node).await;
    assert_eq!(vm1.execute_members().unwrap(), ["vm2"]);
    assert_eq!(vm2.execute_members().unwrap(), ["vm1"]);
}

/// An open sibling refuses with the arming's message; one without a session
/// is not a member.
#[tokio::test]
async fn execute_members_refuses_an_open_sibling() {
    let node = Node::new("members-open");
    let vm1 = prepare_vm1(&node).await;
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    assert_eq!(vm1.execute_members().unwrap(), Vec::<String>::new());

    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"new vm2 rootfs")]),
    )
    .await;
    let err = vm1.execute_members().expect_err("vm2 open");
    assert!(
        matches!(err, BackendError::Busy(ref m)
            if m == "arming refused: vm2 not prepared — prepare or delete them first"),
        "{err:?}"
    );
}

/// A component that is not prepared names no member: its execute is its own.
#[tokio::test]
async fn execute_members_is_empty_unless_this_component_is_prepared() {
    let node = Node::new("members-self");
    let vm2 = prepare_vm2(&node).await;

    // No session.
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    assert_eq!(vm1.execute_members().unwrap(), Vec::<String>::new());

    // An update that may run in place.
    push_manifest(&vm1, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    assert_eq!(
        vm1.member_state(),
        machine_mgr::node_update::MemberState::Other
    );
    assert_eq!(vm1.execute_members().unwrap(), Vec::<String>::new());

    // Armed.
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();
    assert_eq!(
        vm2.member_state(),
        machine_mgr::node_update::MemberState::Armed
    );
    assert_eq!(vm2.execute_members().unwrap(), Vec::<String>::new());
}

/// Without a node coordinator a component arms alone.
#[tokio::test]
async fn execute_members_is_empty_without_a_coordinator() {
    let node = Node::new("members-alone");
    let _vm2 = prepare_vm2(&node).await;
    let vm1 = Arc::new(
        ComponentBackend::with_options(
            slots::VM1,
            node.nv.clone(),
            Arc::new(Canned {
                secver: SECVER,
                release: "2.0",
            }),
            ComponentConfig::default(),
            None,
            Some(node.images()),
            Some(node.hsm.clone()),
        )
        .with_id("vm1".into())
        .with_bank_spec(crate::bank_spec::BankSetSpec {
            dir_name: "vm1".into(),
        })
        .with_hsm_crypto(node.crypto.clone())
        .with_bank_provider(Arc::new(node.provider(slots::VM1, "vm1"))),
    );
    push_manifest(&vm1, "u-vm1", manifest_for("vm1", VM1_UPDATE)).await;
    for (name, content) in VM1_UPDATE {
        DiagnosticBackend::receive_package_part(&*vm1, name, stream_of(content.to_vec()), None)
            .await
            .unwrap();
    }
    assert_eq!(
        vm1.member_state(),
        machine_mgr::node_update::MemberState::Prepared
    );
    assert_eq!(vm1.execute_members().unwrap(), Vec::<String>::new());
}

/// Fails every activation.
struct FailingActivator;
impl machine_mgr::BankActivator for FailingActivator {
    fn activate(&self, _bank_dir: &Path) -> Result<(), machine_mgr::BankActivatorError> {
        Err(machine_mgr::BankActivatorError::Failed(
            "synthetic activation failure".into(),
        ))
    }
}

#[tokio::test]
async fn a_failing_member_arms_nothing() {
    let node = Node::new("arm-fail");
    let vm1 = prepare_vm1(&node).await;
    let failing = IvdBankProvider::new(
        node.nv.clone(),
        slots::VM2,
        false,
        Some(node.images()),
        "vm2".into(),
        Some(node.hsm.clone()),
        Some(Arc::new(FailingActivator)),
        Some(node.selector.clone()),
    )
    .with_hsm_crypto(node.crypto.clone())
    .with_component_id("vm2");
    let vm2 = prepare_vm2_with(&node, Arc::new(failing)).await;
    assert_prepared(&node, &vm2, "vm2");
    let before = node.store.write_count();

    let err = DiagnosticBackend::finalize_flash(&*vm1)
        .await
        .expect_err("the arming fails");
    assert!(
        matches!(err, BackendError::Internal(ref m) if m.contains("failed at vm2")),
        "{err:?}"
    );
    assert_eq!(node.store.write_count(), before, "no store write");
    assert_prepared(&node, &vm1, "vm1");
    assert_prepared(&node, &vm2, "vm2");
    assert_no_rows_staged(&node);
    assert!(!node.coord.is_arming());

    // vm2's session aborted: vm1 arms alone, with one seal.
    DiagnosticBackend::abort_flash(&*vm2, "").await.unwrap();
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_eq!(node.store.write_count(), before + one_seal_cost());
    assert_armed(&node, &vm1, "vm1");
}

/// Succeeds, and counts its activations.
struct CountingActivator(Arc<std::sync::atomic::AtomicUsize>);
impl machine_mgr::BankActivator for CountingActivator {
    fn activate(&self, _bank_dir: &Path) -> Result<(), machine_mgr::BankActivatorError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// An IVD provider for `id` over `set` with `activator`.
fn provider_with_activator(
    node: &Node,
    set: BankSet,
    id: &str,
    activator: Arc<dyn machine_mgr::BankActivator>,
) -> Arc<dyn BankProvider> {
    Arc::new(
        IvdBankProvider::new(
            node.nv.clone(),
            set,
            false,
            Some(node.images()),
            id.into(),
            Some(node.hsm.clone()),
            Some(activator),
            Some(node.selector.clone()),
        )
        .with_hsm_crypto(node.crypto.clone())
        .with_component_id(id),
    )
}

#[tokio::test]
async fn a_failing_member_undoes_the_siblings_armed_before_it() {
    let node = Node::new("arm-fail-third");
    // A third banked member on the OS slot, committed on A like the others.
    {
        let mut nv = node.nv.lock().unwrap();
        let mut boot = nv.read_boot_state().unwrap();
        boot.banks[slots::OS.as_index()].active_bank = Bank::A;
        boot.banks[slots::OS.as_index()].committed = true;
        nv.write_boot_state(&mut boot).unwrap();
        let mut meta = NvFwMeta {
            fw_secver: SECVER,
            min_security_ver: SECVER,
            gen: 1,
            ..Default::default()
        };
        nv.write_fw_meta(slots::OS, Bank::A, &mut meta).unwrap();
    }
    write_bank(
        &node.images().join("os/bank_a"),
        &[("rootfs.img", b"os rootfs")],
    );
    node.selector
        .write()
        .unwrap()
        .stage("os", Bank::A, BTreeMap::new());
    node.selector.write().unwrap().seal(None).unwrap();
    node.selector.write().unwrap().commit().unwrap();

    // Registry order: vm1 (the initiator), vm2 (arms), os (fails).
    let vm1 = prepare_vm1(&node).await;
    let armed_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let vm2 = prepare_vm2_with(
        &node,
        provider_with_activator(
            &node,
            slots::VM2,
            "vm2",
            Arc::new(CountingActivator(armed_calls.clone())),
        ),
    )
    .await;
    let os = node.backend_with(
        slots::OS,
        "os",
        Canned {
            secver: SECVER,
            release: "7.0",
        },
        provider_with_activator(&node, slots::OS, "os", Arc::new(FailingActivator)),
    );
    let rootfs: &[u8] = b"new os rootfs";
    push_manifest(&os, "u-os", manifest_for("os", &[("rootfs.img", rootfs)])).await;
    DiagnosticBackend::receive_package_part(&*os, "rootfs.img", stream_of(rootfs.to_vec()), None)
        .await
        .unwrap();
    assert_prepared(&node, &vm1, "vm1");
    assert_prepared(&node, &vm2, "vm2");
    assert_prepared(&node, &os, "os");
    let before = node.store.write_count();

    let err = DiagnosticBackend::finalize_flash(&*vm1)
        .await
        .expect_err("the arming fails");
    assert!(
        matches!(err, BackendError::Internal(ref m) if m.contains("failed at os")),
        "{err:?}"
    );

    // vm2 armed before os failed ...
    assert_eq!(
        armed_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "vm2's arm ran before the failure"
    );
    // ... and is prepared again, as is the initiator.
    assert_eq!(node.store.write_count(), before, "no store write");
    for (b, id) in [(&vm1, "vm1"), (&vm2, "vm2"), (&os, "os")] {
        assert_prepared(&node, b, id);
        assert!(
            matches!(
                *b.flash_session.lock().unwrap(),
                Some(FlashSessionState::Complete)
            ),
            "{id}: session complete"
        );
        assert!(!b.bank_provider.banks().unwrap().in_trial, "{id}");
    }
    assert_no_rows_staged(&node);
    assert!(!node.coord.is_arming());
}

#[tokio::test]
async fn a_failing_seal_arms_nothing_and_a_retry_arms_both() {
    let node = Node::new("arm-seal-fail");
    let vm1 = prepare_vm1(&node).await;
    let vm2 = prepare_vm2(&node).await;
    let before = node.store.write_count();

    node.store.set_fail_writes(true);
    let err = DiagnosticBackend::finalize_flash(&*vm1)
        .await
        .expect_err("the seal fails");
    assert!(err.to_string().contains("boot vector"), "{err}");
    node.store.set_fail_writes(false);
    assert_eq!(node.store.write_count(), before);
    assert_prepared(&node, &vm1, "vm1");
    assert_prepared(&node, &vm2, "vm2");
    assert_no_rows_staged(&node);
    assert!(!node.coord.is_arming());

    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
    assert_eq!(node.store.write_count(), before + one_seal_cost());
    assert_armed(&node, &vm1, "vm1");
    assert_armed(&node, &vm2, "vm2");
}

/// A prepared member registered as `id` whose arming waits for the sender.
fn parked_member(node: &Node, id: &str) -> futures::channel::oneshot::Sender<()> {
    use machine_mgr::node_update::{ArmingMember, MemberState};
    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    let rx = Arc::new(Mutex::new(Some(rx)));
    node.coord.register_member(
        id,
        ArmingMember {
            state: Arc::new(|| MemberState::Prepared),
            ready: Arc::new(|| Ok(())),
            arm: Arc::new(move || {
                let rx = rx.lock().unwrap().take();
                Box::pin(async move {
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    Ok(())
                })
            }),
            undo: Arc::new(|| Box::pin(async {})),
            settle: Arc::new(|| {}),
        },
    );
    tx
}

/// Disables nothing, reports no reboot owed.
struct NoopDeactivator(std::sync::atomic::AtomicUsize);
impl machine_mgr::Deactivator for NoopDeactivator {
    fn deactivate(&self) -> Result<machine_mgr::DeactivateOutcome, machine_mgr::DeactivateError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(machine_mgr::DeactivateOutcome {
            reboot_required: false,
        })
    }
}

/// Validates anything as a disable manifest.
struct CannedDisable;
impl ManifestProvider for CannedDisable {
    fn validate(&self, d: &[u8], m: u32) -> Result<ValidatedFirmware, ManifestError> {
        let mut v = Canned {
            secver: SECVER,
            release: "1.0",
        }
        .validate(d, m)?;
        v.component_name = "vm2".into();
        v.disable_target = Some(0);
        Ok(v)
    }
}

#[tokio::test]
async fn a_disable_waits_for_the_arming() {
    let node = Node::new("arm-disable");
    let vm1 = prepare_vm1(&node).await;
    let deactivator = Arc::new(NoopDeactivator(Default::default()));
    let vm2 = Arc::new(
        ComponentBackend::with_options(
            slots::VM2,
            node.nv.clone(),
            Arc::new(CannedDisable),
            ComponentConfig::default(),
            None,
            Some(node.images()),
            Some(node.hsm.clone()),
        )
        .with_id("vm2".into())
        .with_bank_spec(crate::bank_spec::BankSetSpec {
            dir_name: "vm2".into(),
        })
        .with_hsm_crypto(node.crypto.clone())
        .with_node_coordinator(node.coord.clone())
        .with_deactivator(deactivator.clone())
        .with_bank_provider(Arc::new(node.provider(slots::VM2, "vm2"))),
    );
    crate::component_adapter::ComponentAdapter::new(vm2.clone());
    push_manifest(
        &vm2,
        "u-disable",
        manifest_for("vm2", &[("rootfs.img", b"not delivered")]),
    )
    .await;
    assert_eq!(
        vm2.member_state(),
        machine_mgr::node_update::MemberState::Other
    );
    let release = parked_member(&node, "parked");
    let before = node.store.write_count();

    let mut arming = Box::pin(DiagnosticBackend::finalize_flash(&*vm1));
    assert!(futures::poll!(&mut arming).is_pending(), "parked");
    assert!(node.coord.is_arming());
    let mut disable = Box::pin(DiagnosticBackend::finalize_flash(&*vm2));
    for _ in 0..3 {
        assert!(futures::poll!(&mut disable).is_pending(), "waits");
        tokio::task::yield_now().await;
    }
    assert_eq!(deactivator.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        node.store.write_count(),
        before,
        "vm1's row not sealed early"
    );

    release.send(()).unwrap();
    arming.await.unwrap();
    assert_eq!(node.store.write_count(), before + one_seal_cost());
    assert_armed(&node, &vm1, "vm1");
    disable.await.unwrap();
    assert_eq!(deactivator.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_cut_arming_closes_the_window() {
    let node = Node::new("arm-cut");
    let vm1 = prepare_vm1(&node).await;
    let _release = parked_member(&node, "parked");
    let before = node.store.write_count();

    let mut arming = Box::pin(DiagnosticBackend::finalize_flash(&*vm1));
    assert!(futures::poll!(&mut arming).is_pending(), "parked");
    assert!(node.coord.is_arming());
    drop(arming);

    assert!(!node.coord.is_arming());
    assert_eq!(node.store.write_count(), before);
    assert_no_rows_staged(&node);
    // The window is closed: a seal writes.
    let mut g = node.selector.write().unwrap();
    g.stage("vm2", Bank::A, BTreeMap::new());
    assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
}

#[tokio::test]
async fn an_armed_node_rolls_back_as_one_and_refuses_a_commit_before_the_restart() {
    let node = Node::new("arm-verdict");
    let vm1 = prepare_vm1(&node).await;
    let vm2 = prepare_vm2(&node).await;
    DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();

    // A new session on a third component is refused before any restart.
    let host = node.backend(slots::OS, "host", SECVER, "2.0");
    let err = DiagnosticBackend::start_flash(&*host)
        .await
        .expect_err("an armed node is closed");
    assert!(
        matches!(err, BackendError::Busy(ref m) if m.contains("vm1") && m.contains("vm2")),
        "{err:?}"
    );

    let backends: std::collections::HashMap<String, Arc<dyn DiagnosticBackend>> = [
        ("vm1".to_string(), vm1.clone() as Arc<dyn DiagnosticBackend>),
        ("vm2".to_string(), vm2.clone() as Arc<dyn DiagnosticBackend>),
    ]
    .into_iter()
    .collect();
    let state = sovd_api::AppState::new(backends);
    let comps: Vec<Arc<dyn machine_mgr::Component>> = [vm1.clone(), vm2.clone()]
        .into_iter()
        .map(|b| Arc::new(crate::component_adapter::ComponentAdapter::new(b)) as _)
        .collect();

    let out = crate::sovd::routes::run_verdict(
        &comps,
        crate::sovd::routes::Verdict::Commit,
        sovd_api::Tree::V1,
        &state,
        Some(&node.selector),
    )
    .await;
    assert!(out.acted.is_empty(), "{:?}", out.acted);
    assert!(out.all_errors_busy);
    for id in ["vm1", "vm2"] {
        assert!(
            out.errors
                .iter()
                .any(|e| e.starts_with(id) && e.contains("commit refused")),
            "{id}: {:?}",
            out.errors
        );
    }

    let out = crate::sovd::routes::run_verdict(
        &comps,
        crate::sovd::routes::Verdict::Rollback,
        sovd_api::Tree::V1,
        &state,
        Some(&node.selector),
    )
    .await;
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, vec!["vm1".to_string(), "vm2".to_string()]);
    for set in [slots::VM1, slots::VM2] {
        let s = crate::ota::status(&node.nv.lock().unwrap(), set).unwrap();
        assert_eq!((s.active_bank, s.committed), (Bank::A, true), "{set:?}");
    }
    assert!(!node.selector.read().unwrap().is_trial());
}
