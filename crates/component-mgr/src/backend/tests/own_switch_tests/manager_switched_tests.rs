// ===========================================================================
// A two-bank component that holds its content itself and is switched by the
// manager (no `HeldContent::switch`): its bank is a row of the node's boot
// vector, sealed, committed and rolled back with the other members'; the
// switch is the node restart.
// ===========================================================================
use super::*;
use machine_mgr::SharedSystemBankState;

/// What the component says when it is asked which bank it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Says {
    /// The bank it runs.
    Runs,
    /// Nothing about it.
    Nothing,
}

/// [`Device`] without a switch of its own.
struct Managed {
    device: Arc<Device>,
    says: Mutex<Says>,
    vector: Mutex<Option<SharedSystemBankState>>,
    /// The vector's row for it, at each `store_manifest`.
    row_at_store: Mutex<Vec<Option<Bank>>>,
}

impl Managed {
    fn new(idle: &[(&str, &[u8])]) -> Arc<Self> {
        Arc::new(Self {
            device: Device::new(idle),
            says: Mutex::new(Says::Runs),
            vector: Mutex::new(None),
            row_at_store: Mutex::new(Vec::new()),
        })
    }
}

impl BankActivator for Managed {
    fn activate(&self, dir: &Path) -> Result<(), BankActivatorError> {
        self.device.activate(dir)
    }
    fn reset_kind(&self) -> ResetKind {
        ResetKind::RequiresEcuReset
    }
    fn held_content(&self) -> Option<&dyn HeldContent> {
        Some(self)
    }
}

impl HeldContent for Managed {
    fn holds(&self, part: &HeldPart) -> Result<bool, HeldContentError> {
        self.device.holds(part)
    }
    fn report(&self) -> Result<HeldReport, HeldContentError> {
        self.device.report()
    }
    fn store_manifest(&self, manifest: &[u8]) -> Result<(), HeldContentError> {
        if let Some(vector) = &*self.vector.lock().unwrap() {
            let row = vector.read().unwrap().active_bank("nad");
            self.row_at_store.lock().unwrap().push(row);
        }
        self.device.store_manifest(manifest)
    }
    fn running(&self) -> Result<Option<Bank>, HeldContentError> {
        let running = OwnSwitch::running(&*self.device)?;
        Ok((*self.says.lock().unwrap() == Says::Runs).then_some(running))
    }
}

/// The node (re)starts in boot `boot`, as the factory starts it.
fn start(node: &mut Node, boot: &str) {
    node.start(boot);
    let mut nv = node.nv.lock().unwrap();
    let vector = node.selector.read().unwrap();
    crate::ota::settle_ended_trial(&mut nv, SET, &vector, "nad").unwrap();
    crate::ota::settle_rollback_restart(&mut nv, SET, &vector, Some(boot)).unwrap();
}

fn node(tag: &str) -> Node {
    let mut node = Node::new(tag);
    start(&mut node, "boot-1");
    node
}

fn provider(node: &Node, managed: &Arc<Managed>, boot: &str) -> IvdBankProvider<MemBlockDevice> {
    IvdBankProvider::new(
        node.nv.clone(),
        SET,
        false,
        Some(node.images()),
        "nad".into(),
        Some(node.hsm.clone()),
        Some(managed.clone()),
        Some(node.selector.clone()),
    )
    .with_hsm_crypto(node.crypto.clone())
    .with_component_id("nad")
    .with_node_boot_id(Some(boot.into()))
    .with_manifest_provider(Arc::new(Canned {
        secver: SECVER,
        release: "2.0",
    }))
}

/// The component `nad` as the node starts it in boot `boot`.
fn managed_nad(node: &Node, managed: &Arc<Managed>, boot: &str) -> Backend {
    nad_with(node, provider(node, managed, boot))
}

/// The bank the vector names for the component, and the one in its committed
/// copy.
fn vector_row(node: &Node) -> (Option<Bank>, Option<Bank>) {
    let vector = node.selector.read().unwrap();
    (
        vector.active_bank("nad"),
        vector.committed_entry("nad").map(|e| e.bank),
    )
}

const VM1_UPDATE: &[(&str, &[u8])] = &[
    ("kernel", b"new vm1 kernel"),
    ("rootfs.img", b"new vm1 rootfs"),
];

/// An update of `vm1`, an ordinary routed member, prepared.
async fn prepare_vm1(node: &Node) -> Backend {
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    push_manifest(&vm1, "u-vm1", manifest_for("vm1", VM1_UPDATE)).await;
    for (name, content) in VM1_UPDATE {
        vm1.receive_package_part(name, stream_of(content.to_vec()), None)
            .await
            .unwrap();
    }
    vm1
}

/// NV's row of vm1.
fn vm1_row(node: &Node) -> (Bank, bool) {
    let s = crate::ota::status(&node.nv.lock().unwrap(), slots::VM1).unwrap();
    (s.active_bank, s.committed)
}

/// A node restarted into the trial of one update of both `vm1` and the
/// component, which runs its trial bank B.
async fn both_in_trial(tag: &str) -> (Node, Arc<Managed>, Backend, Backend) {
    let mut node = node(tag);
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    let vm1 = prepare_vm1(&node).await;
    prepare(&b).await;
    vm1.finalize_flash().await.unwrap();
    assert_eq!(vector_row(&node), (Some(Bank::B), None), "armed by vm1");
    drop((b, vm1));

    start(&mut node, "boot-2");
    managed.device.run(Bank::B);
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    let b = managed_nad(&node, &managed, "boot-2");
    assert_eq!(
        (row(&node), vm1_row(&node)),
        ((Bank::B, false), (Bank::B, false))
    );
    (node, managed, vm1, b)
}

#[tokio::test]
async fn an_update_is_armed_in_the_vector_and_committed_after_the_node_restart() {
    let mut node = node("mgr-happy");
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    assert!(b.manager_switched() && !b.owns_switch());
    prepare(&b).await;
    assert_eq!(b.member_state(), MemberState::Prepared, "armed with others");
    assert_eq!(
        b.held_updates().await.unwrap()[0].state,
        sovd_core::HeldState::Prepared
    );

    b.finalize_flash().await.unwrap();

    assert_eq!(b.member_state(), MemberState::Armed);
    assert_eq!(
        managed.device.0.lock().unwrap().handed,
        [PAIR[0], PAIR[1], "rootfs"]
    );
    assert!(managed.device.calls().is_empty(), "it is not switched");
    assert_eq!(vector_row(&node), (Some(Bank::B), None));
    assert_eq!(row(&node), (Bank::B, false));
    assert_eq!(bank_files(&node, "bank_b"), PAIR, "the payload is gone");
    assert_eq!(b.bank_provider().staging_record(Bank::B).unwrap(), None);
    assert_eq!(b.reset_kind(), ResetKind::RequiresEcuReset);
    assert_eq!(node.coord.node_update_state().reboot_owed, ["nad"]);
    // It still runs the old bank, and says so; the update is the idle one's.
    let banks = b.bank_provider().banks().unwrap();
    assert!(banks.in_trial && banks.pending_reset);
    assert_eq!(banks.active.bank, Bank::A);
    assert_eq!(banks.active.images["kernel"], entry(OLD.1));
    let idle = banks.inactive.unwrap();
    assert_eq!(idle.bank, Bank::B);
    assert_eq!(idle.update_id.as_deref(), Some("u-nad"));
    assert_eq!(idle.images["rootfs"], entry(ROOTFS.1));
    let held = b.held_updates().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].id.as_str(), held[0].bank.as_str()), ("u-nad", "B"));
    assert_eq!(held[0].state, sovd_core::HeldState::Executing);
    drop(b);

    start(&mut node, "boot-2");
    managed.device.run(Bank::B);
    let b = managed_nad(&node, &managed, "boot-2");
    let banks = b.bank_provider().banks().unwrap();
    assert!(banks.in_trial && !banks.pending_reset);
    assert_eq!(banks.active.bank, Bank::B);
    assert_eq!(banks.active.update_id.as_deref(), Some("u-nad"));
    let state = b.get_activation_state().await.unwrap();
    assert_eq!(state.state, FlashState::Activated);

    let out = verdict(&node, &[component(&b)], Verdict::Commit).await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, ["nad"]);
    assert_eq!(vector_row(&node), (Some(Bank::B), Some(Bank::B)));
    assert_eq!(row(&node), (Bank::B, true));
    assert!(!b.bank_provider().banks().unwrap().in_trial);
    assert!(b.held_updates().await.unwrap().is_empty());
    assert!(managed.device.calls().is_empty(), "never switched");

    // The next update targets the bank it does not run now.
    push_manifest(&b, "u-next", manifest_for("nad", &[OLD])).await;
    b.finalize_flash().await.unwrap();
    assert_eq!(vector_row(&node), (Some(Bank::A), Some(Bank::B)));
}

/// Activated on its own, the seal is written in the activation: the manifest
/// was stored before it.
#[tokio::test]
async fn the_manifest_is_stored_before_the_row_is_sealed() {
    let node = node("mgr-order");
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    let manifest = manifest_for("nad", &[KERNEL, ROOTFS]);
    prepare_manifest(&b, &manifest).await;
    *managed.vector.lock().unwrap() = Some(node.selector.clone());

    b.bank_provider().activate(Bank::B).unwrap();

    assert_eq!(*managed.row_at_store.lock().unwrap(), [None], "stored once");
    assert_eq!(vector_row(&node).0, Some(Bank::B));
    let device = managed.device.0.lock().unwrap();
    assert_eq!(device.steps, ["activate", "store"]);
    assert_eq!(device.manifests[1], HeldManifest::Signed(manifest));
    drop(device);
    assert_eq!(bank_files(&node, "bank_b"), PAIR, "the payload is gone");
    assert!(!kept_manifest(&node).exists());
}

/// The component cannot store the manifest: no member is armed, and its update
/// stays prepared with its payload.
#[tokio::test]
async fn a_manifest_that_is_not_stored_arms_nothing() {
    let node = node("mgr-store-fails");
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    let vm1 = prepare_vm1(&node).await;
    prepare(&b).await;
    let vector = node.selector_state();
    managed.device.set_fails(Some(Fails::Store));

    let e = vm1.finalize_flash().await.expect_err("not stored");

    assert!(e.to_string().contains("manifest not stored"), "{e}");
    assert_eq!(node.selector_state(), vector, "no vector write");
    assert_eq!(
        (row(&node), vm1_row(&node)),
        ((Bank::A, true), (Bank::A, true))
    );
    assert_eq!(b.member_state(), MemberState::Prepared);
    assert_eq!(bank_files(&node, "bank_b"), [PAIR[0], PAIR[1], "rootfs"]);
    managed.device.set_fails(None);
    vm1.finalize_flash().await.unwrap();
    assert_eq!(vector_row(&node), (Some(Bank::B), None));
}

#[tokio::test]
async fn one_verdict_commits_it_with_an_ordinary_member() {
    let (node, _managed, vm1, b) = both_in_trial("mgr-both-commit").await;

    let out = verdict(&node, &[component(&vm1), component(&b)], Verdict::Commit).await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, ["vm1", "nad"]);
    assert_eq!(
        (row(&node), vm1_row(&node)),
        ((Bank::B, true), (Bank::B, true))
    );
    assert_eq!(vector_row(&node), (Some(Bank::B), Some(Bank::B)));
    assert!(!node.selector.read().unwrap().is_trial());
}

/// It reports the old bank, no answer, or does not say: the verdict commits no
/// member, the trial stays, and a rollback is not refused for it.
#[tokio::test]
async fn a_commit_is_refused_for_all_unless_it_reports_the_trial_bank() {
    for (tag, wants) in [
        ("mgr-veto-old", "it reports bank A"),
        ("mgr-veto-down", "no answer"),
        ("mgr-veto-silent", "no answer"),
    ] {
        let (node, managed, vm1, b) = both_in_trial(tag).await;
        match tag {
            "mgr-veto-old" => managed.device.run(Bank::A),
            "mgr-veto-down" => managed.device.set_fails(Some(Fails::Running)),
            _ => *managed.says.lock().unwrap() = Says::Nothing,
        }
        let (vector, nv) = (node.selector_state(), node.nv_bytes());
        let both = [component(&vm1), component(&b)];

        let out = verdict(&node, &both, Verdict::Commit).await;

        assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
        let e = &out.errors[0];
        assert!(
            e.contains("'nad'") && e.contains("trial bank B") && e.contains(wants),
            "{e}"
        );
        assert!(out.all_errors_busy, "a conflict, not a failure");
        assert!(out.acted.is_empty());
        assert_eq!(node.selector_state(), vector, "vector untouched");
        assert_eq!(node.nv_bytes(), nv, "NV untouched");
        assert!(b.bank_provider().banks().unwrap().in_trial);

        let out = verdict(&node, &both, Verdict::Rollback).await;

        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(out.acted, ["vm1", "nad"]);
        assert_eq!(
            (row(&node), vm1_row(&node)),
            ((Bank::A, true), (Bank::A, true))
        );
        assert_eq!(vector_row(&node), (None, None), "no row again");
    }
}

/// The verdict asked it before it committed any member: a component that goes
/// silent in between does not leave the others committed without it. The
/// answer counts for one commit.
#[tokio::test]
async fn a_component_that_answered_the_verdict_is_not_asked_again() {
    let (node, managed, _vm1, b) = both_in_trial("mgr-asked-once").await;
    b.preflight_commit().unwrap();
    managed.device.set_fails(Some(Fails::Running));

    b.commit_flash().await.unwrap();

    assert_eq!(row(&node), (Bank::B, true));

    // A commit nobody asked it for asks.
    let (node, managed, _vm1, b) = both_in_trial("mgr-asked-direct").await;
    managed.device.set_fails(Some(Fails::Running));
    let e = b.commit_flash().await.expect_err("no answer");
    assert!(matches!(e, BackendError::Busy(_)), "{e:?}");
    assert_eq!(row(&node), (Bank::B, false));
}

/// A node with the component committed on bank B by an update, which it runs.
async fn committed_on_b(tag: &str) -> (Node, Arc<Managed>, Backend) {
    let (node, managed, vm1, b) = both_in_trial(tag).await;
    let out = verdict(&node, &[component(&vm1), component(&b)], Verdict::Commit).await;
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    (node, managed, b)
}

#[tokio::test]
async fn an_upload_is_refused_when_it_does_not_run_the_committed_bank() {
    let (node, managed, b) = committed_on_b("mgr-drift").await;
    b.start_flash().await.unwrap();
    managed.device.run(Bank::A);
    let nv = node.nv_bytes();

    let upload = b
        .receive_package_stream(stream_of(manifest_for("nad", &[KERNEL])), None)
        .await
        .expect_err("runs A");
    b.abort_session().unwrap();
    let session = b.start_flash().await.expect_err("runs A");

    for e in [upload, session] {
        let e = e.to_string();
        assert!(
            e.contains("'nad'") && e.contains("runs bank A") && e.contains("committed bank B"),
            "{e}"
        );
    }
    assert_eq!(node.nv_bytes(), nv, "NV does not follow it");
    assert_eq!(b.bank_provider().staging_record(Bank::A).unwrap(), None);

    // No answer refuses it too, as for one that switches itself.
    managed.device.run(Bank::B);
    managed.device.set_fails(Some(Fails::Running));
    let e = b.start_flash().await.expect_err("no answer");
    assert!(matches!(e, BackendError::Transport(_)), "{e:?}");
    managed.device.set_fails(None);
    b.start_flash().await.unwrap();
}

#[tokio::test]
async fn an_execute_is_refused_when_it_runs_the_target_bank() {
    let (node, managed, b) = committed_on_b("mgr-execute-drift").await;
    push_manifest(&b, "u-next", manifest_for("nad", &[OLD])).await;
    let (vector, nv) = (node.selector_state(), node.nv_bytes());
    managed.device.run(Bank::A);

    let e = b.finalize_flash().await.expect_err("runs its target");

    assert!(e.to_string().contains("runs bank A"), "{e}");
    assert_eq!((node.selector_state(), node.nv_bytes()), (vector, nv));
}

/// Its bank before any update of this node is the one it reports. Nothing is
/// written to the vector for that; its first update adds the row, and a
/// rollback of that takes it away.
#[tokio::test]
async fn a_component_without_a_row_is_adopted_from_its_report() {
    let mut node = node("mgr-adopt");
    let vector = node.selector_state();
    let managed = Managed::new(&[]);
    managed.device.run(Bank::B);
    assert_eq!(row(&node), (Bank::A, true));

    let b = managed_nad(&node, &managed, "boot-1");

    assert_eq!(row(&node), (Bank::B, true));
    assert_eq!(*b.running_bank.lock().unwrap(), Bank::B);
    let banks = b.bank_provider().banks().unwrap();
    assert_eq!((banks.active.bank, banks.in_trial), (Bank::B, false));
    assert_eq!(node.selector_state(), vector, "no vector write");
    assert_eq!(vector_row(&node), (None, None));

    push_manifest(&b, "u-first", manifest_for("nad", &[OLD])).await;
    assert_eq!(b.staged_needs(), Some(vec![]), "bank A holds it");
    b.finalize_flash().await.unwrap();
    assert_eq!(vector_row(&node), (Some(Bank::A), None));
    assert_eq!(row(&node), (Bank::A, false));
    drop(b);

    start(&mut node, "boot-2");
    managed.device.run(Bank::A);
    let b = managed_nad(&node, &managed, "boot-2");
    let out = verdict(&node, &[component(&b)], Verdict::Rollback).await;
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(vector_row(&node), (None, None), "no row again");
    assert_eq!(row(&node), (Bank::B, true));

    // It still runs the bank that was rolled back: not adopted, by a poll or
    // by the next upload, and after a restart it does not leave either.
    b.bank_provider().banks().unwrap();
    b.start_flash().await.expect_err("the restart is owed");
    assert_eq!(row(&node), (Bank::B, true));
    drop(b);
    start(&mut node, "boot-3");
    let b = managed_nad(&node, &managed, "boot-3");
    let e = b.start_flash().await.expect_err("runs A").to_string();
    assert!(e.contains("runs bank A") && e.contains("committed bank B"));
    assert_eq!(row(&node), (Bank::B, true));
    assert_eq!(vector_row(&node), (None, None));

    // Back on the adopted bank it takes updates again.
    managed.device.run(Bank::B);
    push_manifest(&b, "u-again", manifest_for("nad", &[OLD])).await;
    assert_eq!(b.bank_provider().target_bank(), Bank::A);
}

/// A component that is down when the node starts is adopted with its first
/// answer, and one with an older update staged for the bank it runs with the
/// next upload.
#[tokio::test]
async fn a_component_is_adopted_with_its_first_answer() {
    let node = node("mgr-adopt-late");
    let managed = Managed::new(&[KERNEL]);
    managed.device.run(Bank::B);
    managed.device.set_fails(Some(Fails::Running));
    let p = Arc::new(provider(&node, &managed, "boot-1"));
    let b = nad_with(&node, p.clone());
    b.bank_provider().banks().unwrap();
    assert_eq!(row(&node), (Bank::A, true));
    b.start_flash().await.expect_err("no answer");

    managed.device.set_fails(None);
    p.age_held_answer(Duration::from_secs(6));
    b.bank_provider().banks().unwrap();

    assert_eq!(row(&node), (Bank::B, true));
    b.get_activation_state().await.unwrap();
    assert_eq!(*b.running_bank.lock().unwrap(), Bank::B);

    // Staged for bank A, and then the component runs that one.
    push_manifest(&b, "u-stale", manifest_for("nad", &[OLD])).await;
    managed.device.run(Bank::A);
    for _ in 0..2 {
        let e = b.finalize_flash().await.expect_err("runs its target");
        assert!(e.to_string().contains("runs bank A"), "{e}");
    }
    assert_eq!(row(&node), (Bank::B, true), "not under a staged update");
    b.abort_session().unwrap();
    push_manifest(&b, "u-new", manifest_for("nad", &[KERNEL])).await;
    assert_eq!(row(&node), (Bank::A, true));
    assert_eq!(b.bank_provider().target_bank(), Bank::B);
}

/// The boot stage ends its first trial: no row again, and NV follows at the
/// start.
#[tokio::test]
async fn a_first_trial_the_boot_stage_ends_leaves_no_row() {
    let mut node = node("mgr-boot-stage");
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    prepare(&b).await;
    b.finalize_flash().await.unwrap();
    drop(b);
    node.selector
        .write()
        .unwrap()
        .rollback(machine_mgr::system_bank_state::Reason::BootStage)
        .unwrap();

    start(&mut node, "boot-2");
    let b = managed_nad(&node, &managed, "boot-2");

    assert_eq!(vector_row(&node), (None, None));
    assert_eq!(row(&node), (Bank::A, true));
    b.start_flash().await.unwrap();
}

/// Neither copies files between its bank dirs nor stages in place: they hold
/// only what was delivered.
#[tokio::test]
async fn it_is_not_seeded_and_not_updated_in_place() {
    let (node, managed, b) = committed_on_b("mgr-no-seed").await;
    let p = provider(&node, &managed, "boot-2");
    assert!(!p.supports_in_place());
    let bank_b = node.images().join("nad/bank_b");
    std::fs::write(bank_b.join("stray"), b"a file").unwrap();
    std::fs::create_dir_all(node.images().join("nad/bank_a")).unwrap();
    p.seed_target_from_active(Bank::A, &["stray".into()])
        .unwrap();
    assert_eq!(bank_files(&node, "bank_a"), [""; 0]);

    // The very parts it runs: an ordinary update of the other bank.
    push_manifest(&b, "u-same", manifest_for("nad", &[KERNEL, ROOTFS])).await;
    assert_eq!(
        b.staged_needs(),
        Some(vec!["kernel".into(), "rootfs".into()])
    );
}

/// What is installed is answered for the bank it runs, before and after the
/// restart; the status names both banks' manifests.
#[tokio::test]
async fn the_installed_manifest_is_that_of_the_bank_it_runs() {
    let mut node = node("mgr-installed");
    let managed = Managed::new(&[KERNEL]);
    managed.device.0.lock().unwrap().manifests[0] = HeldManifest::Unsigned {
        version: Some("factory-7".into()),
    };
    let b = managed_nad(&node, &managed, "boot-1");
    prepare(&b).await;
    b.finalize_flash().await.unwrap();
    let param = [INSTALLED_MANIFEST_PARAM_ID.to_string()];

    let v = b.read_data(&param).await.unwrap().remove(0).value;
    assert_eq!(
        (&v["manifest"], &v["version"]),
        (&"unsigned".into(), &"factory-7".into())
    );
    let states = |b: &Backend| {
        let held = b.bank_provider().banks_report().unwrap().held;
        let HeldBanks { active, inactive } = held.unwrap().unwrap();
        (active.manifest, inactive.unwrap().manifest)
    };
    assert_eq!(
        states(&b),
        (HeldManifestState::Unsigned, HeldManifestState::Signed)
    );
    drop(b);

    start(&mut node, "boot-2");
    managed.device.run(Bank::B);
    let b = managed_nad(&node, &managed, "boot-2");
    let v = b.read_data(&param).await.unwrap().remove(0).value;
    assert_eq!(
        (&v["manifest"], &v["content"]),
        (&"signed".into(), &"component".into())
    );
    assert_eq!(v["files"].as_array().unwrap().len(), 2, "kernel and rootfs");
    assert_eq!(
        states(&b),
        (HeldManifestState::Signed, HeldManifestState::Unsigned)
    );
}

/// The process restarted between the upload and the execute: NV would not
/// record the install, so the manifest is needed again.
#[tokio::test]
async fn an_execute_after_a_process_restart_needs_the_manifest_again() {
    let mut node = node("mgr-manifest-again");
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    prepare(&b).await;
    drop(b);
    start(&mut node, "boot-1");
    let b = managed_nad(&node, &managed, "boot-1");
    let vector = node.selector_state();

    assert_eq!(b.staged_needs(), Some(vec!["manifest".into()]));
    let e = b.finalize_flash().await.expect_err("no install");

    assert!(e.to_string().contains("send the manifest again"), "{e}");
    assert_eq!(node.selector_state(), vector, "no vector write");
    push_manifest(&b, "u-nad", manifest_for("nad", &[KERNEL, ROOTFS])).await;
    assert_eq!(b.staged_needs(), Some(vec![]), "no part is sent again");
    b.finalize_flash().await.unwrap();
    assert_eq!(vector_row(&node), (Some(Bank::B), None));
}

/// Cut after the vector's seal and before the staged files went: the next
/// start removes them.
#[tokio::test]
async fn the_start_finishes_an_arming_cut_after_its_seal() {
    let mut node = node("mgr-cut");
    let managed = Managed::new(&[KERNEL]);
    let b = managed_nad(&node, &managed, "boot-1");
    prepare(&b).await;
    let record = b.bank_provider().staging_record(Bank::B).unwrap();
    b.finalize_flash().await.unwrap();
    b.bank_provider()
        .write_staging_record(Bank::B, record.as_ref())
        .unwrap();
    std::fs::write(node.images().join("nad/bank_b/rootfs"), ROOTFS.1).unwrap();
    drop(b);

    start(&mut node, "boot-2");
    managed.device.run(Bank::B);
    let b = managed_nad(&node, &managed, "boot-2");

    assert_eq!(b.bank_provider().staging_record(Bank::B).unwrap(), None);
    assert_eq!(bank_files(&node, "bank_b"), PAIR);
}
