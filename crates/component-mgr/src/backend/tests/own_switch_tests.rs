// ===========================================================================
// A two-bank component that holds its content itself and switches between its
// banks itself (`HeldContent::switch`): in trial, committed and rolled back
// like any A/B component, by its own means — with nothing in the boot vector.
// ===========================================================================
use super::super::*;
use super::in_place_tests::{manifest_for, push_manifest, stream_of, Canned, Node, SECVER};
use super::single_bank_steps_tests::Rig;
use crate::component_adapter::ComponentAdapter;
use crate::sovd::routes::{run_verdict, Verdict, VerdictOutcome};
use machine_mgr::node_update::MemberState;
use machine_mgr::{
    BankActivator, BankActivatorError, HeldContent, HeldContentError, HeldPart, HeldParts,
    HeldReport, ImageEntry, OwnSwitch, ResetKind,
};
use nv_store::block::MemBlockDevice;
use nv_store::slots;
use sha2::{Digest, Sha256};
use std::sync::mpsc;
use std::time::Duration;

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
        let idle = index(s.running.other());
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
        let report = HeldReport {
            active: s.banks[index(s.running)].clone(),
            inactive: Some(s.banks[index(s.running.other())].clone()),
        };
        let gate = s.gate.take();
        drop(s);
        if let Some((asked, may_answer)) = gate {
            asked.send(()).unwrap();
            may_answer.recv().unwrap();
        }
        Ok(report)
    }

    fn switch(&self) -> Option<&dyn OwnSwitch> {
        Some(self)
    }
}

impl OwnSwitch for Device {
    fn running(&self) -> Result<Bank, HeldContentError> {
        let s = self.0.lock().unwrap();
        if s.fails == Some(Fails::Running) {
            return Err(HeldContentError::Unavailable("link down".into()));
        }
        Ok(s.running)
    }
    fn switch(&self, to: Bank) -> Result<(), HeldContentError> {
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
}

/// The component `nad` over `device`, as the node starts it.
fn nad(node: &Node, device: &Arc<Device>) -> Backend {
    let provider = nad_provider(node, device);
    let backend = Arc::new(
        ComponentBackend::with_options(
            SET,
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
