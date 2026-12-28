// ===========================================================================
// A two-bank component that holds its content itself and switches between its
// banks itself (`HeldContent::switch`): in trial, committed and rolled back
// like any A/B component, by its own means — with nothing in the boot vector.
// ===========================================================================
use super::super::*;
use super::in_place_tests::{manifest_for, push_manifest, stream_of, Canned, Node, SECVER};
use super::single_bank_steps_tests::Rig;
use crate::component_adapter::ComponentAdapter;
use crate::manifest_provider::ManifestError;
use crate::sovd::routes::{run_verdict, Verdict, VerdictOutcome};
use crate::suit_provider::SuitProvider;
use machine_mgr::node_update::MemberState;
use machine_mgr::{
    BankActivator, BankActivatorError, HeldBanks, HeldContent, HeldContentError, HeldManifest,
    HeldManifestState, HeldPart, HeldParts, HeldReport, ImageEntry, OwnSwitch, ResetKind,
};
use nv_store::block::MemBlockDevice;
use nv_store::slots;
use sha2::{Digest, Sha256};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use sumo_offboard::keygen;

const SET: BankSet = slots::RT;
const KERNEL: (&str, &[u8]) = ("kernel", b"the kernel");
const ROOTFS: (&str, &[u8]) = ("rootfs", b"the root filesystem");
const OLD: (&str, &[u8]) = ("kernel", b"the kernel before");
const PAIR: [&str; 2] = [hsm::ivd::IVD_MANIFEST_FILE, hsm::ivd::IVD_SIGNATURE_FILE];

type Backend = Arc<ComponentBackend<MemBlockDevice>>;

/// The call that fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fails {
    Running,
    Switch,
    Commit,
    Rollback,
    Store,
}

struct State {
    running: Bank,
    /// The parts of bank A and of bank B.
    banks: [HeldParts; 2],
    fails: Option<Fails>,
    /// `switch` / `commit` / `rollback` as they were called.
    calls: Vec<String>,
    /// The files each activation was handed.
    handed: Vec<String>,
    /// Set by a `switch` that fails: NV writes fail from then on.
    nv_fails: Option<Arc<AtomicBool>>,
    /// The next `report` says it was asked, and answers when told to.
    gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    /// The next `running` answers once the other end is dropped.
    running_gate: Option<mpsc::Receiver<()>>,
    /// The manifest stored with bank A and with bank B.
    manifests: [HeldManifest; 2],
    /// The steps of the activations, in order.
    steps: Vec<&'static str>,
    /// How often `report` was called.
    reports: usize,
}

/// A device with two banks and a switch of its own.
struct Device(Mutex<State>);

fn index(bank: Bank) -> usize {
    usize::from(bank == Bank::B)
}

fn entry(bytes: &[u8]) -> ImageEntry {
    ImageEntry {
        size: bytes.len() as u64,
        sha256: Sha256::digest(bytes).into(),
    }
}

fn parts(of: &[(&str, &[u8])]) -> HeldParts {
    of.iter()
        .map(|(name, bytes)| (name.to_string(), Some(entry(bytes))))
        .collect()
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

impl Device {
    /// Runs bank A with [`OLD`]; bank B holds `idle`.
    fn new(idle: &[(&str, &[u8])]) -> Arc<Self> {
        Arc::new(Self(Mutex::new(State {
            running: Bank::A,
            banks: [parts(&[OLD]), parts(idle)],
            fails: None,
            calls: Vec::new(),
            handed: Vec::new(),
            nv_fails: None,
            gate: None,
            running_gate: None,
            manifests: Default::default(),
            steps: Vec::new(),
            reports: 0,
        })))
    }

    /// Hold the next `report` back: `(asked, answer)`.
    fn hold_report(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (asked, was_asked) = mpsc::channel();
        let (answer, may_answer) = mpsc::channel();
        self.0.lock().unwrap().gate = Some((asked, may_answer));
        (was_asked, answer)
    }

    fn set_fails(&self, call: Option<Fails>) {
        self.0.lock().unwrap().fails = call;
    }

    fn run(&self, bank: Bank) {
        self.0.lock().unwrap().running = bank;
    }

    fn runs(&self) -> Bank {
        self.0.lock().unwrap().running
    }

    fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().calls.clone()
    }

    fn call(&self, fails: Fails, call: String) -> Result<(), HeldContentError> {
        let mut s = self.0.lock().unwrap();
        s.calls.push(call);
        if s.fails == Some(fails) {
            if let Some(nv_fails) = &s.nv_fails {
                nv_fails.store(true, Ordering::SeqCst);
            }
            return Err(HeldContentError::Failed(format!("{fails:?} fails")));
        }
        Ok(())
    }
}

impl BankActivator for Device {
    fn activate(&self, dir: &Path) -> Result<(), BankActivatorError> {
        let mut s = self.0.lock().unwrap();
        s.handed = files_in(dir);
        s.steps.push("activate");
        let idle = index(s.running.other());
        s.manifests[idle] = HeldManifest::None;
        for name in s.handed.clone() {
            if !PAIR.contains(&name.as_str()) {
                let bytes = std::fs::read(dir.join(&name)).unwrap();
                s.banks[idle].insert(name, Some(entry(&bytes)));
            }
        }
        Ok(())
    }

    // Not what the node owes: the component's switch is not a node restart.
    fn reset_kind(&self) -> ResetKind {
        ResetKind::RequiresEcuReset
    }

    fn held_content(&self) -> Option<&dyn HeldContent> {
        Some(self)
    }
}

impl HeldContent for Device {
    fn holds(&self, part: &HeldPart) -> Result<bool, HeldContentError> {
        let s = self.0.lock().unwrap();
        Ok(s.banks[index(s.running.other())]
            .get(&part.name)
            .is_some_and(|img| img.is_some_and(|i| i.sha256 == part.sha256)))
    }

    fn report(&self) -> Result<HeldReport, HeldContentError> {
        let mut s = self.0.lock().unwrap();
        s.reports += 1;
        let report = HeldReport {
            active: s.banks[index(s.running)].clone(),
            inactive: Some(s.banks[index(s.running.other())].clone()),
            active_manifest: s.manifests[index(s.running)].clone(),
            inactive_manifest: s.manifests[index(s.running.other())].clone(),
        };
        let gate = s.gate.take();
        drop(s);
        if let Some((asked, may_answer)) = gate {
            asked.send(()).unwrap();
            may_answer.recv().unwrap();
        }
        Ok(report)
    }

    fn store_manifest(&self, manifest: &[u8]) -> Result<(), HeldContentError> {
        let mut s = self.0.lock().unwrap();
        s.steps.push("store");
        if s.fails == Some(Fails::Store) {
            return Err(HeldContentError::Failed("Store fails".into()));
        }
        let idle = index(s.running.other());
        s.manifests[idle] = HeldManifest::Signed(manifest.to_vec());
        Ok(())
    }

    fn switch(&self) -> Option<&dyn OwnSwitch> {
        Some(self)
    }
}

impl OwnSwitch for Device {
    fn running(&self) -> Result<Bank, HeldContentError> {
        let gate = self.0.lock().unwrap().running_gate.take();
        if let Some(gate) = gate {
            let _ = gate.recv();
        }
        let s = self.0.lock().unwrap();
        if s.fails == Some(Fails::Running) {
            return Err(HeldContentError::Unavailable("link down".into()));
        }
        Ok(s.running)
    }
    fn switch(&self, to: Bank) -> Result<(), HeldContentError> {
        self.0.lock().unwrap().steps.push("switch");
        self.call(Fails::Switch, format!("switch {to:?}"))?;
        self.run(to);
        Ok(())
    }
    fn commit(&self) -> Result<(), HeldContentError> {
        self.call(Fails::Commit, "commit".into())
    }
    fn rollback(&self, to: Bank) -> Result<(), HeldContentError> {
        self.call(Fails::Rollback, format!("rollback {to:?}"))?;
        self.run(to);
        Ok(())
    }
}

/// The provider of `nad` over `device`: offered the node's boot vector like
/// any other component's.
fn nad_provider(node: &Node, device: &Arc<Device>) -> IvdBankProvider<MemBlockDevice> {
    IvdBankProvider::new(
        node.nv.clone(),
        SET,
        false,
        Some(node.images()),
        "nad".into(),
        Some(node.hsm.clone()),
        Some(device.clone()),
        Some(node.selector.clone()),
    )
    .with_hsm_crypto(node.crypto.clone())
    .with_component_id("nad")
    .with_manifest_provider(Arc::new(Canned {
        secver: SECVER,
        release: "2.0",
    }))
}

/// The component `nad` over `device`, as the node starts it.
fn nad(node: &Node, device: &Arc<Device>) -> Backend {
    nad_with(node, nad_provider(node, device))
}

fn nad_with(node: &Node, provider: IvdBankProvider<MemBlockDevice>) -> Backend {
    let manifests = Canned {
        secver: SECVER,
        release: "2.0",
    };
    nad_validating(node, provider, Arc::new(manifests))
}

/// [`nad_with`], its uploaded manifests validated by `manifests`.
fn nad_validating(
    node: &Node,
    provider: IvdBankProvider<MemBlockDevice>,
    manifests: Arc<dyn ManifestProvider>,
) -> Backend {
    let backend = Arc::new(
        ComponentBackend::with_options(
            SET,
            node.nv.clone(),
            manifests,
            ComponentConfig::default(),
            None,
            Some(node.images()),
            Some(node.hsm.clone()),
        )
        .with_id("nad".into())
        .with_bank_spec(crate::bank_spec::BankSetSpec {
            dir_name: "nad".into(),
        })
        .with_hsm_crypto(node.crypto.clone())
        .with_node_coordinator(node.coord.clone())
        .with_bank_provider(Arc::new(provider)),
    );
    ComponentAdapter::new(backend.clone());
    backend
}

fn component(b: &Backend) -> Arc<dyn machine_mgr::Component> {
    Arc::new(ComponentAdapter::new(b.clone()))
}

/// NV's row of the component: active bank, committed.
fn row(node: &Node) -> (Bank, bool) {
    let s = crate::ota::status(&node.nv.lock().unwrap(), SET).unwrap();
    (s.active_bank, s.committed)
}

fn bank_files(node: &Node, bank: &str) -> Vec<String> {
    files_in(&node.images().join("nad").join(bank))
}

/// Stage the update of [`KERNEL`] and [`ROOTFS`], the part the idle bank
/// lacks delivered.
async fn prepare(b: &Backend) {
    push_manifest(b, "u-nad", manifest_for("nad", &[KERNEL, ROOTFS])).await;
    assert_eq!(b.staged_needs(), Some(vec!["rootfs".into()]));
    b.receive_package_part("rootfs", stream_of(ROOTFS.1.to_vec()), None)
        .await
        .unwrap();
    assert_eq!(b.staged_needs(), Some(vec![]));
}

/// A node whose component is in trial on bank B.
async fn in_trial(tag: &str) -> (Node, Arc<Device>, Backend) {
    let node = Node::new(tag);
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    b.finalize_flash().await.unwrap();
    assert_eq!(row(&node), (Bank::B, false));
    (node, device, b)
}

async fn verdict(
    node: &Node,
    components: &[Arc<dyn machine_mgr::Component>],
    v: Verdict,
) -> VerdictOutcome {
    run_verdict(
        components,
        v,
        sovd_api::Tree::V1,
        &sovd_api::AppState::new(std::collections::HashMap::new()),
        Some(&node.selector),
    )
    .await
}

#[tokio::test]
async fn an_activation_switches_the_component_and_leaves_it_in_trial() {
    let node = Node::new("own-activate");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    let vector = node.selector_state();
    prepare(&b).await;
    assert_eq!(b.member_state(), MemberState::Other, "not armed by others");

    b.finalize_flash().await.unwrap();
    b.validate().await.unwrap();
    DiagnosticBackend::activate(&*b).await.unwrap();

    assert_eq!(device.calls(), ["switch B"]);
    assert_eq!(
        device.0.lock().unwrap().handed,
        [PAIR[0], PAIR[1], "rootfs"]
    );
    assert_eq!(row(&node), (Bank::B, false));
    assert_eq!(*b.running_bank.lock().unwrap(), Bank::B);
    assert_eq!(bank_files(&node, "bank_b"), PAIR, "the payload is gone");
    assert_eq!(
        b.bank_provider().staging_record(Bank::B).unwrap(),
        None,
        "nothing staged any more"
    );
    let state = b.get_activation_state().await.unwrap();
    assert_eq!(state.state, FlashState::Activated);
    assert_eq!(b.reset_kind(), ResetKind::None);
    assert!(!b.bank_provider().pending_reboot());

    let banks = b.bank_provider().banks().unwrap();
    assert!(banks.in_trial && !banks.pending_reset);
    assert_eq!(banks.active.bank, Bank::B);
    assert_eq!(banks.active.update_id.as_deref(), Some("u-nad"));
    assert_eq!(banks.active.images["kernel"], entry(KERNEL.1));
    assert_eq!(banks.active.images["rootfs"], entry(ROOTFS.1));
    let idle = banks.inactive.unwrap();
    assert_eq!((idle.bank, idle.images["kernel"]), (Bank::A, entry(OLD.1)));

    assert_eq!(node.selector_state(), vector, "no vector write");
    assert!(node.coord.node_update_state().reboot_owed.is_empty());
    assert_eq!(node.selector.read().unwrap().active_bank("nad"), None);
}

#[tokio::test]
async fn an_open_trial_blocks_new_updates_of_the_node() {
    let (node, _device, b) = in_trial("own-blocks").await;
    let vm1 = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    for b in [&vm1, &b] {
        let e = DiagnosticBackend::start_flash(&**b)
            .await
            .expect_err("busy");
        assert!(matches!(e, BackendError::Busy(_)), "{e:?}");
    }
}

#[tokio::test]
async fn a_commit_verdict_commits_the_component_then_nv() {
    let (node, device, b) = in_trial("own-commit").await;
    let vector = node.selector_state();

    let out = verdict(&node, &[component(&b)], Verdict::Commit).await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, ["nad"]);
    assert_eq!(device.calls(), ["switch B", "commit"]);
    assert_eq!(row(&node), (Bank::B, true));
    assert!(!b.bank_provider().banks().unwrap().in_trial);
    assert_eq!(node.selector_state(), vector, "no vector write");
    assert!(node.coord.node_update_state().reboot_owed.is_empty());

    // The next update targets the bank it does not run now.
    push_manifest(&b, "u-next", manifest_for("nad", &[OLD])).await;
    assert_eq!(b.staged_needs(), Some(vec![]), "bank A still holds it");
    b.finalize_flash().await.unwrap();
    assert_eq!((device.runs(), row(&node)), (Bank::A, (Bank::A, false)));
}

#[tokio::test]
async fn a_rollback_verdict_puts_the_component_back_then_nv() {
    let (node, device, b) = in_trial("own-rollback").await;
    let vector = node.selector_state();

    let out = verdict(&node, &[component(&b)], Verdict::Rollback).await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, ["nad"]);
    assert_eq!(device.calls(), ["switch B", "rollback A"]);
    assert_eq!((device.runs(), row(&node)), (Bank::A, (Bank::A, true)));
    assert_eq!(*b.running_bank.lock().unwrap(), Bank::A);
    assert_eq!(bank_files(&node, "bank_b"), [""; 0], "trial bank wiped");
    let banks = b.bank_provider().banks().unwrap();
    assert_eq!((banks.active.bank, banks.in_trial), (Bank::A, false));
    assert!(!banks.pending_reset);
    assert_eq!(node.selector_state(), vector, "no vector write");
    assert!(node.coord.node_update_state().reboot_owed.is_empty());
}

#[tokio::test]
async fn a_failed_switch_leaves_no_trial() {
    let node = Node::new("own-switch-fails");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    device.set_fails(Some(Fails::Switch));

    let e = b.finalize_flash().await.expect_err("the switch fails");

    assert!(e.to_string().contains("Switch fails"), "{e}");
    assert_eq!((device.runs(), row(&node)), (Bank::A, (Bank::A, true)));
    assert_eq!(*b.running_bank.lock().unwrap(), Bank::A);
    assert!(!b.bank_provider().banks().unwrap().in_trial);
    assert_eq!(
        bank_files(&node, "bank_b"),
        [PAIR[0], PAIR[1], "rootfs"],
        "still prepared, payload included"
    );

    // Executed again: nothing is sent again.
    device.set_fails(None);
    b.finalize_flash().await.unwrap();
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
}

/// NV cannot be written after the switch failed: the execute's error says
/// both. The next start records what the component runs.
#[tokio::test]
async fn a_failed_switch_says_when_nv_could_not_be_put_back() {
    let rig = Rig::new();
    let images = rig.tmp.path().join("images");
    let device = Device::new(&[KERNEL]);
    let provider = || {
        let sim = || hsm_sim_backend::SimHsm::new(rig.keystore());
        IvdBankProvider::new(
            rig.nv.clone(),
            SET,
            false,
            Some(images.clone()),
            "nad".into(),
            Some(Arc::new(Mutex::new(sim()))),
            Some(device.clone()),
            None,
        )
        .with_hsm_crypto(Arc::new(sim()))
    };
    let b = ComponentBackend::with_options(
        SET,
        rig.nv.clone(),
        Arc::new(Canned {
            secver: SECVER,
            release: "2.0",
        }),
        ComponentConfig::default(),
        None,
        Some(images.clone()),
        None,
    )
    .with_id("nad".into())
    .with_bank_provider(Arc::new(provider()));
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream_of(manifest_for("nad", &[KERNEL])), None)
        .await
        .unwrap();
    device.set_fails(Some(Fails::Switch));
    device.0.lock().unwrap().nv_fails = Some(rig.nv_fails.clone());

    let e = b.finalize_flash().await.expect_err("fails").to_string();

    assert!(e.contains("Switch fails"), "{e}");
    assert!(e.contains("NV could not be put back"), "{e}");
    assert!(e.contains("injected NV write failure"), "{e}");
    let row = || {
        let s = crate::ota::status(&rig.nv.lock().unwrap(), SET).unwrap();
        (s.active_bank, s.committed)
    };
    assert_eq!(row(), (Bank::B, false));
    rig.nv_fails.store(false, Ordering::SeqCst);
    provider();
    assert_eq!(row(), (Bank::A, true));
}

/// Run `f` on a thread of its own; it must not wait for the component.
fn promptly<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(20)).expect("waits")
}

/// While the component does not answer one caller, another is told so at once
/// and an activation goes through. What it then answers is from before the
/// activation: not reported, not kept.
#[test]
fn a_component_that_does_not_answer_blocks_nobody_else() {
    let node = Node::new("own-hangs");
    let device = Device::new(&[KERNEL]);
    let p = Arc::new(nad_provider(&node, &device));
    let (asked, answer) = device.hold_report();
    let first = std::thread::spawn({
        let p = p.clone();
        move || p.banks().unwrap()
    });
    asked.recv().unwrap();

    let q = p.clone();
    let (banks, report) = promptly(move || (q.banks().unwrap(), q.held_report().unwrap()));
    assert_eq!(banks.active.bank, Bank::A);
    assert!(banks.active.images.is_empty() && banks.inactive.is_none());
    assert!(matches!(report, Err(HeldContentError::Unavailable(_))));
    let q = p.clone();
    promptly(move || q.activate(Bank::B)).unwrap();

    answer.send(()).unwrap();
    let first = first.join().unwrap();
    assert!(first.active.images.is_empty() && first.inactive.is_none());
    let banks = p.banks().unwrap();
    assert_eq!(banks.active.bank, Bank::B);
    assert_eq!(banks.active.images["kernel"], entry(KERNEL.1));
}

/// The last answer stands in for one being asked for, for a while.
#[test]
fn the_last_answer_is_served_while_the_component_is_asked() {
    let node = Node::new("own-slow");
    let device = Device::new(&[KERNEL]);
    let p = Arc::new(nad_provider(&node, &device));
    let last = p.held_report().unwrap().unwrap();
    p.age_held_answer(Duration::from_secs(6));
    let (asked, answer) = device.hold_report();
    let first = std::thread::spawn({
        let p = p.clone();
        move || p.held_report().unwrap()
    });
    asked.recv().unwrap();

    let q = p.clone();
    assert_eq!(promptly(move || q.held_report().unwrap()), Ok(last.clone()));
    p.age_held_answer(Duration::from_secs(30));
    let q = p.clone();
    promptly(move || q.held_report().unwrap()).expect_err("too old");

    answer.send(()).unwrap();
    assert_eq!(first.join().unwrap(), Ok(last.clone()));
    assert_eq!(p.held_report().unwrap(), Ok(last));
}

/// A bank written before the component held its content itself, a factory
/// one, keeps its files.
#[test]
fn a_factory_bank_keeps_its_files() {
    let node = Node::new("own-factory");
    let bank_a = node.images().join("nad/bank_a");
    std::fs::create_dir_all(&bank_a).unwrap();
    std::fs::write(bank_a.join("rootfs"), ROOTFS.1).unwrap();
    hsm::ivd::sign_bank_crypto(node.crypto.as_ref(), &bank_a, 1, Default::default()).unwrap();
    nad(&node, &Device::new(&[]));
    assert_eq!(files_in(&bank_a), [PAIR[0], PAIR[1], "rootfs"]);
}

#[tokio::test]
async fn a_verdict_the_component_fails_leaves_it_in_trial() {
    let (node, device, b) = in_trial("own-verdict-fails").await;
    for (fails, v) in [
        (Fails::Commit, Verdict::Commit),
        (Fails::Rollback, Verdict::Rollback),
    ] {
        device.set_fails(Some(fails));
        let out = verdict(&node, &[component(&b)], v).await;
        assert!(out.acted.is_empty(), "{:?}", out.acted);
        assert!(
            out.errors.len() == 1 && out.errors[0].contains(&format!("{fails:?} fails")),
            "{:?}",
            out.errors
        );
        assert_eq!(row(&node), (Bank::B, false), "{fails:?}");
        assert_eq!(bank_files(&node, "bank_b"), PAIR, "{fails:?}");
        assert!(b.bank_provider().banks().unwrap().in_trial, "{fails:?}");
    }
    device.set_fails(None);
    let out = verdict(&node, &[component(&b)], Verdict::Commit).await;
    assert_eq!(out.acted, ["nad"]);
}

/// The component went back on its own while the node runs: its commit would
/// keep the wrong bank.
#[tokio::test]
async fn a_commit_is_refused_when_the_component_left_its_trial_bank() {
    let (node, device, b) = in_trial("own-commit-drift").await;
    device.run(Bank::A);
    let e = b.bank_provider().commit().expect_err("not the trial bank");
    assert!(e.to_string().contains("runs bank A"), "{e}");
    assert_eq!(device.calls(), ["switch B"]);
    assert_eq!(row(&node), (Bank::B, false));
}

/// At start the trial is what NV records, against the bank the component
/// runs: still in trial however often it starts; over when the component went
/// back, which is recorded and never undone; as it was when it cannot be
/// asked.
#[tokio::test]
async fn a_start_settles_the_trial_by_the_bank_the_component_runs() {
    let (mut node, device, _) = in_trial("own-start").await;
    for _ in 0..20 {
        node.restart();
        let b = nad(&node, &device);
        assert!(b.bank_provider().banks().unwrap().in_trial);
        let state = b.get_activation_state().await.unwrap();
        assert_eq!(state.state, FlashState::Activated);
    }
    assert_eq!(row(&node), (Bank::B, false));

    device.set_fails(Some(Fails::Running));
    let nv = node.nv_bytes();
    let b = nad(&node, &device);
    assert_eq!(node.nv_bytes(), nv, "nothing written");
    let banks = b.bank_provider().banks().unwrap();
    assert_eq!((banks.active.bank, banks.in_trial), (Bank::B, true));
    assert!(banks.active.images.is_empty() && banks.inactive.is_none());
    assert!(b.bank_provider().held_report().unwrap().is_err());

    device.set_fails(None);
    device.run(Bank::A);
    let b = nad(&node, &device);
    assert_eq!(row(&node), (Bank::A, true), "recorded as rolled back");
    assert_eq!(*b.running_bank.lock().unwrap(), Bank::A);
    assert!(!b.bank_provider().banks().unwrap().in_trial);
    assert_eq!(device.calls(), ["switch B"], "never switched again");
}

/// A cut after the switch and before the payload went: the start finishes it.
#[tokio::test]
async fn a_start_finishes_an_activation_cut_after_the_switch() {
    let (node, device, _) = in_trial("own-start-cut").await;
    let bank_b = node.images().join("nad/bank_b");
    // The delivered part, as it was before it was removed.
    std::fs::write(bank_b.join("rootfs"), ROOTFS.1).unwrap();
    nad(&node, &device);
    assert_eq!(files_in(&bank_b), PAIR);
}

/// Committed and found on the other bank: a start changes nothing; the next
/// update targets the bank the component does not run, under the same
/// security floor.
#[tokio::test]
async fn an_update_targets_the_bank_the_component_does_not_run() {
    let node = Node::new("own-drift");
    let device = Device::new(&[KERNEL]);
    let meta = |bank| node.nv.lock().unwrap().read_fw_meta(SET, bank);
    node.nv
        .lock()
        .unwrap()
        .write_fw_meta(
            SET,
            Bank::A,
            &mut NvFwMeta {
                min_security_ver: SECVER,
                gen: 4,
                ..Default::default()
            },
        )
        .unwrap();
    device.run(Bank::B);
    let nv = node.nv_bytes();
    let b = nad(&node, &device);
    assert_eq!(node.nv_bytes(), nv, "nothing written at start");
    assert_eq!(b.bank_provider().banks().unwrap().active.bank, Bank::B);

    push_manifest(&b, "u-drift", manifest_for("nad", &[OLD])).await;
    assert_eq!(row(&node), (Bank::B, true));
    assert_eq!(meta(Bank::B).unwrap().min_security_ver, SECVER);
    b.finalize_flash().await.unwrap();
    assert_eq!(device.calls(), ["switch A"]);
    assert_eq!((device.runs(), row(&node)), (Bank::A, (Bank::A, false)));
}

/// [`Canned`] at [`SECVER`], with the security floor enforced.
struct Floored;
impl ManifestProvider for Floored {
    fn validate(&self, data: &[u8], min: u32) -> Result<ValidatedFirmware, ManifestError> {
        if SECVER < min {
            return Err(ManifestError::RollbackRejected {
                seq: SECVER.into(),
                min: min.into(),
                signing_time_secs: None,
            });
        }
        Canned {
            secver: SECVER,
            release: "2.0",
        }
        .validate(data, min)
    }
}

/// A component with an open flash session, found on bank B since; NV names
/// bank A.
async fn drifted_in_session(
    tag: &str,
    manifests: Arc<dyn ManifestProvider>,
) -> (Node, Arc<Device>, Backend) {
    let node = Node::new(tag);
    let device = Device::new(&[KERNEL]);
    let b = nad_validating(&node, nad_provider(&node, &device), manifests);
    b.start_flash().await.unwrap();
    device.run(Bank::B);
    (node, device, b)
}

fn set_floor(node: &Node, bank: Bank, min_security_ver: u32) {
    let mut meta = NvFwMeta {
        min_security_ver,
        ..Default::default()
    };
    let mut nv = node.nv.lock().unwrap();
    nv.write_fw_meta(SET, bank, &mut meta).unwrap();
}

/// A manifest that is refused does not settle the running bank: nothing is
/// written.
#[tokio::test]
async fn a_refused_manifest_does_not_settle_the_running_bank() {
    // Trusts another key than the one that signs the manifest.
    let other_key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let foreign = SuitProvider::new(other_key.public_key_bytes());
    foreign.update_keys(other_key.public_key_bytes(), None, None);
    let floored: Arc<dyn ManifestProvider> = Arc::new(Floored);
    for (tag, manifests, target, floor, why) in [
        ("target", floored.clone(), "vm1", 0, "targets 'vm1'"),
        ("signature", Arc::new(foreign), "nad", 0, "signature"),
        ("floor", floored, "nad", SECVER + 1, "rollback rejected"),
    ] {
        let (node, device, b) = drifted_in_session(&format!("own-refused-{tag}"), manifests).await;
        set_floor(&node, Bank::A, floor);
        let nv = node.nv_bytes();

        let e = b
            .receive_package_stream(stream_of(manifest_for(target, &[OLD])), None)
            .await
            .expect_err("refused");

        assert!(matches!(e, BackendError::InvalidRequest(_)), "{tag}: {e:?}");
        assert!(e.to_string().contains(why), "{tag}: {e}");
        assert_eq!(node.nv_bytes(), nv, "{tag}: nothing written");
        assert_eq!(row(&node), (Bank::A, true), "{tag}");
        assert_eq!(*b.running_bank.lock().unwrap(), Bank::A, "{tag}");
        assert_eq!(device.runs(), Bank::B, "{tag}");
        assert!(!node.images().join("nad").exists(), "{tag}: nothing staged");
    }
}

/// A valid manifest settles the running bank, and is then held to that
/// bank's security floor where it is the higher one.
#[tokio::test]
async fn a_valid_manifest_settles_the_running_bank_and_meets_its_floor() {
    for (tag, floor, admitted) in [("met", SECVER, true), ("higher", SECVER + 1, false)] {
        let (node, _device, b) =
            drifted_in_session(&format!("own-settle-{tag}"), Arc::new(Floored)).await;
        set_floor(&node, Bank::B, floor);

        let r = b
            .receive_package_stream(stream_of(manifest_for("nad", &[OLD])), None)
            .await;

        assert_eq!(row(&node), (Bank::B, true), "{tag}");
        assert_eq!(*b.running_bank.lock().unwrap(), Bank::B, "{tag}");
        if admitted {
            r.unwrap();
            assert_eq!(b.staged_needs(), Some(vec![]), "bank A holds it");
        } else {
            let e = r.expect_err("below the floor of bank B");
            assert!(e.to_string().contains("rollback rejected"), "{e}");
            assert!(!node.images().join("nad").exists(), "nothing staged");
        }
    }
}

#[tokio::test]
async fn an_update_is_refused_when_the_component_does_not_say_what_it_runs() {
    let node = Node::new("own-down");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    let nv = node.nv_bytes();
    device.set_fails(Some(Fails::Running));
    let e = b.start_flash().await.expect_err("refused");
    assert!(matches!(e, BackendError::Transport(_)), "{e:?}");

    // Down only once the session is open: the manifest is refused.
    device.set_fails(None);
    b.start_flash().await.unwrap();
    device.set_fails(Some(Fails::Running));
    let manifest = manifest_for("nad", &[KERNEL]);
    b.receive_package_stream(stream_of(manifest), None)
        .await
        .expect_err("refused");
    assert_eq!(node.nv_bytes(), nv);
    assert!(!node.images().join("nad").exists(), "nothing staged");
}

/// The bank an update was staged for became the running one: not executed.
#[tokio::test]
async fn an_update_staged_for_the_running_bank_is_not_executed() {
    let node = Node::new("own-staged-drift");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    let nv = node.nv_bytes();
    device.run(Bank::B);
    let e = b.finalize_flash().await.expect_err("refused");
    assert!(e.to_string().contains("send the update again"), "{e}");
    assert_eq!(node.nv_bytes(), nv);
    assert!(device.calls().is_empty());
}

/// One verdict over a component on the vector and one with its own switch:
/// each settled by its own means.
#[tokio::test]
async fn a_verdict_settles_vector_and_own_switch_members_together() {
    for (tag, v, vm1_bank) in [
        ("own-mixed-commit", Verdict::Commit, Bank::B),
        ("own-mixed-rollback", Verdict::Rollback, Bank::A),
    ] {
        let mut node = Node::new(tag);
        let device = Device::new(&[KERNEL]);
        let (vm1, b) = (
            node.backend(slots::VM1, "vm1", SECVER, "2.0"),
            nad(&node, &device),
        );
        let part: (&str, &[u8]) = ("kernel", b"new vm1 kernel");
        push_manifest(&vm1, "u-vm1", manifest_for("vm1", &[part])).await;
        DiagnosticBackend::receive_package_part(&*vm1, "kernel", stream_of(part.1.to_vec()), None)
            .await
            .unwrap();
        prepare(&b).await;
        // Executed in either order: neither carries the other along.
        if vm1_bank == Bank::B {
            DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
            assert_eq!(row(&node), (Bank::A, true), "not armed with the node");
            b.finalize_flash().await.unwrap();
        } else {
            b.finalize_flash().await.unwrap();
            assert!(!node.selector.read().unwrap().is_trial());
            DiagnosticBackend::finalize_flash(&*vm1).await.unwrap();
        }
        assert_eq!(device.calls(), ["switch B"], "{tag}");
        assert!(node.selector.read().unwrap().is_trial(), "{tag}");

        node.restart();
        let comps = [
            component(&nad(&node, &device)),
            component(&node.backend(slots::VM1, "vm1", SECVER, "2.0")),
        ];
        let out = verdict(&node, &comps, v).await;

        assert!(out.errors.is_empty(), "{tag}: {:?}", out.errors);
        assert_eq!(out.acted, ["nad", "vm1"], "{tag}");
        let vm1 = crate::ota::status(&node.nv.lock().unwrap(), slots::VM1).unwrap();
        assert_eq!((vm1.active_bank, vm1.committed), (vm1_bank, true), "{tag}");
        assert_eq!(row(&node), (vm1_bank, true), "{tag}");
        assert_eq!(device.runs(), vm1_bank, "{tag}");
        let g = node.selector.read().unwrap();
        assert!(!g.is_trial(), "{tag}");
        assert_eq!(g.active_bank("vm1"), Some(vm1_bank), "{tag}");
    }
}

/// A verdict over the component alone leaves a vector it is not on alone,
/// also one in trial.
#[tokio::test]
async fn a_verdict_over_the_component_alone_leaves_the_vector_in_trial() {
    let (node, _device, b) = in_trial("own-alone").await;
    {
        let mut g = node.selector.write().unwrap();
        g.stage("vm2", Bank::B, BTreeMap::new());
        g.seal(None).unwrap();
    }
    let vector = node.selector_state();
    let out = verdict(&node, &[component(&b)], Verdict::Commit).await;
    assert_eq!(out.acted, ["nad"]);
    assert_eq!(node.selector_state(), vector);
    assert!(node.selector.read().unwrap().is_trial());
}

/// Where the uploaded manifest of the update staged for bank B is kept.
fn kept_manifest(node: &Node) -> PathBuf {
    node.images().join("nad/staging-bank_b.suit")
}

/// Stage `manifest`, one of [`KERNEL`] and [`ROOTFS`], as [`prepare`] does.
async fn prepare_manifest(b: &Backend, manifest: &[u8]) {
    push_manifest(b, "u-nad", manifest.to_vec()).await;
    b.receive_package_part("rootfs", stream_of(ROOTFS.1.to_vec()), None)
        .await
        .unwrap();
}

/// The uploaded envelope, byte for byte, is stored with the content before
/// the component switches, and is what the bank is then reported by.
#[tokio::test]
async fn the_manifest_is_stored_between_the_activator_and_the_switch() {
    let node = Node::new("own-manifest");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    let manifest = manifest_for("nad", &[KERNEL, ROOTFS]);
    prepare_manifest(&b, &manifest).await;
    assert_eq!(std::fs::read(kept_manifest(&node)).unwrap(), manifest);
    assert!(!bank_files(&node, "bank_b")
        .iter()
        .any(|f| f.contains("suit")));

    b.finalize_flash().await.unwrap();

    {
        let s = device.0.lock().unwrap();
        assert_eq!(s.steps, ["activate", "store", "switch"]);
        assert_eq!(
            s.manifests,
            [HeldManifest::None, HeldManifest::Signed(manifest)]
        );
    }
    assert!(!kept_manifest(&node).exists(), "gone with the record");
    let report = b.bank_provider().banks_report().unwrap();
    let held = report.held.unwrap().unwrap();
    assert_eq!(held.active.manifest, HeldManifestState::Signed);
    assert_eq!(held.active.version.as_deref(), Some("2.0"));
    assert_eq!(held.active.images, report.banks.active.images);
    assert_eq!(held.inactive.unwrap().manifest, HeldManifestState::None);
}

/// One part delivered, two held: the installed manifest names all three, by
/// the stored envelope; the unit's own statement covers the delivered one.
#[tokio::test]
async fn the_installed_manifest_names_the_held_parts_too() {
    use base64::Engine;
    const MODEM: (&str, &[u8]) = ("modem", b"the modem firmware");
    let b64 = |v: &serde_json::Value| {
        base64::engine::general_purpose::STANDARD
            .decode(v.as_str().unwrap())
            .unwrap()
    };
    let node = Node::new("own-installed");
    let device = Device::new(&[KERNEL, MODEM]);
    let b = nad(&node, &device);
    let manifest = manifest_for("nad", &[KERNEL, ROOTFS, MODEM]);
    prepare_manifest(&b, &manifest).await;
    b.finalize_flash().await.unwrap();

    let param = [INSTALLED_MANIFEST_PARAM_ID.to_string()];
    let v = b.read_data(&param).await.unwrap().remove(0).value;
    let file = |(name, bytes): (&str, &[u8])| serde_json::json!({ "path": name, "sha256": hex::encode(Sha256::digest(bytes)) });
    assert_eq!(
        v["files"],
        serde_json::json!([file(KERNEL), file(MODEM), file(ROOTFS)])
    );
    assert_eq!(v["content"], "component");
    assert_eq!(v["manifest"], "signed");
    assert_eq!(b64(&v["held_manifest_b64"]), manifest);
    let own = hsm::ivd::decode_manifest(&b64(&v["manifest_b64"])).unwrap();
    let delivered: Vec<_> = own.files.iter().map(|f| f.relative_path.as_str()).collect();
    assert_eq!(delivered, ["rootfs"]);

    // The bank it runs has no statement of the unit: 404, as for any other.
    device.run(Bank::A);
    b.bank_provider().rollback().unwrap();
    let e = b
        .read_data(&param)
        .await
        .expect_err("bank A was never installed");
    assert!(matches!(e, BackendError::EntityNotFound(_)), "{e:?}");
}

/// The node restarted between the upload and the execute.
#[tokio::test]
async fn the_manifest_survives_a_restart() {
    let mut node = Node::new("own-manifest-restart");
    let device = Device::new(&[KERNEL]);
    let manifest = manifest_for("nad", &[KERNEL, ROOTFS]);
    prepare_manifest(&nad(&node, &device), &manifest).await;
    node.restart();
    nad_provider(&node, &device).activate(Bank::B).unwrap();
    let s = device.0.lock().unwrap();
    assert_eq!(s.manifests[1], HeldManifest::Signed(manifest));
}

/// A manifest the component does not store fails the execute before the
/// switch; executed again, nothing is sent again.
#[tokio::test]
async fn a_manifest_not_stored_fails_the_activation() {
    let node = Node::new("own-manifest-fails");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    device.set_fails(Some(Fails::Store));

    let e = b.finalize_flash().await.expect_err("not stored");

    assert!(e.to_string().contains("Store fails"), "{e}");
    assert!(device.calls().is_empty(), "not switched");
    assert_eq!((device.runs(), row(&node)), (Bank::A, (Bank::A, true)));
    device.set_fails(None);
    b.finalize_flash().await.unwrap();
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
    assert!(matches!(
        device.0.lock().unwrap().manifests[1],
        HeldManifest::Signed(_)
    ));
}

/// Staged by a version that did not keep the manifest: nothing is written.
#[tokio::test]
async fn a_staged_update_without_its_manifest_is_not_activated() {
    let node = Node::new("own-manifest-missing");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    std::fs::remove_file(kept_manifest(&node)).unwrap();
    let e = b.finalize_flash().await.expect_err("missing");
    assert!(e.to_string().contains("send the manifest again"), "{e}");
    assert!(device.0.lock().unwrap().steps.is_empty());
    assert_eq!(row(&node), (Bank::A, true));

    prepare_manifest(&b, &manifest_for("nad", &[KERNEL, ROOTFS])).await;
    b.finalize_flash().await.unwrap();
}

fn unavailable<T: std::fmt::Debug>(answer: Result<T, HeldContentError>) -> bool {
    matches!(answer, Err(HeldContentError::Unavailable(_)))
}

/// A component that does not answer: its caller is told so when the time is
/// up, any other at once and without a second question, and what it says in
/// the end is dropped.
#[test]
fn a_question_not_answered_in_time_is_given_up() {
    const LIMIT: Duration = Duration::from_secs(1);
    let node = Node::new("own-overrun");
    let device = Device::new(&[KERNEL]);
    let p = nad_provider(&node, &device).with_held_query_limit(LIMIT);
    let (_asked, answer) = device.hold_report();
    let reports = || device.0.lock().unwrap().reports;

    let start = Instant::now();
    assert!(unavailable(p.held_report().unwrap()));
    assert!(start.elapsed() >= LIMIT && start.elapsed() < 10 * LIMIT);

    p.age_held_answer(Duration::from_secs(6));
    let start = Instant::now();
    assert!(unavailable(p.held_report().unwrap()));
    assert!(unavailable(p.own_running_bank().unwrap()));
    assert!(start.elapsed() < LIMIT / 2, "{:?}", start.elapsed());
    assert_eq!(reports(), 1, "not asked twice at a time");

    // The late answer is of bank A.
    device.run(Bank::B);
    answer.send(()).unwrap();
    let start = Instant::now();
    while p.own_running_bank().unwrap() != Ok(Bank::B) {
        assert!(start.elapsed() < 20 * LIMIT, "never free again");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(unavailable(p.held_report().unwrap()), "kept as given up");
    p.age_held_answer(Duration::from_secs(6));
    let report = p.held_report().unwrap().unwrap();
    assert_eq!((report.active, reports()), (parts(&[KERNEL]), 2));
}

/// A question while another is being answered in time waits for its turn.
#[test]
fn a_question_waits_for_the_one_before_it() {
    let node = Node::new("own-turn");
    let device = Device::new(&[KERNEL]);
    let p = Arc::new(nad_provider(&node, &device));
    let (asked, answer) = device.hold_report();
    let first = std::thread::spawn({
        let p = p.clone();
        move || p.held_report().unwrap()
    });
    asked.recv().unwrap();
    let second = std::thread::spawn({
        let p = p.clone();
        move || p.own_running_bank().unwrap()
    });
    answer.send(()).unwrap();
    first.join().unwrap().unwrap();
    assert_eq!(second.join().unwrap(), Ok(Bank::A));
}

/// The component stops answering before a session is opened: the session is
/// refused within the limit, nothing written.
#[tokio::test]
async fn a_session_is_refused_when_the_running_bank_is_not_said_in_time() {
    let node = Node::new("own-overrun-open");
    let device = Device::new(&[KERNEL]);
    let provider = nad_provider(&node, &device).with_held_query_limit(Duration::from_millis(300));
    let b = nad_with(&node, provider);
    b.bank_provider().banks().unwrap();
    let nv = node.nv_bytes();
    let (_never, gate) = mpsc::channel();
    device.0.lock().unwrap().running_gate = Some(gate);
    let start = Instant::now();
    let e = b.start_flash().await.expect_err("refused");
    assert!(matches!(e, BackendError::Transport(_)), "{e:?}");
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(node.nv_bytes(), nv);
}

/// The images, the bank they are put to and the status are of one answer,
/// also when that answer is dropped: the component is not asked for another.
#[test]
fn a_banks_report_is_one_answer_of_the_component() {
    let node = Node::new("own-one-answer");
    let device = Device::new(&[KERNEL]);
    let p = Arc::new(nad_provider(&node, &device));
    let (asked, answer) = device.hold_report();
    let first = std::thread::spawn({
        let p = p.clone();
        move || p.banks_report().unwrap()
    });
    asked.recv().unwrap();
    p.activate(Bank::B).unwrap();
    answer.send(()).unwrap();
    let report = first.join().unwrap();
    assert!(unavailable(report.held.unwrap()));
    assert!(report.banks.active.images.is_empty() && report.banks.inactive.is_none());
    assert_eq!(device.0.lock().unwrap().reports, 1);

    let report = p.banks_report().unwrap();
    let HeldBanks { active, inactive } = report.held.unwrap().unwrap();
    assert_eq!(report.banks.active.bank, Bank::B);
    assert_eq!(report.banks.active.images, active.images);
    assert_eq!(
        report.banks.inactive.unwrap().images,
        inactive.unwrap().images
    );
}

/// Built by hand on a single bank (the factory refuses it), the switch is
/// not used: the content is still the component's.
#[test]
fn a_single_bank_provider_does_not_use_the_switch() {
    let node = Node::new("own-single");
    let device = Device::new(&[KERNEL]);
    let p = IvdBankProvider::new(
        node.nv.clone(),
        SET,
        true,
        Some(node.images()),
        "nad".into(),
        None,
        Some(device.clone()),
        None,
    );
    device.run(Bank::B);
    assert!(p.held_content().is_some());
    assert_eq!(p.active_bank(), Bank::A);
    assert_eq!(p.reset_kind(), ResetKind::RequiresEcuReset);
}
