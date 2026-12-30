// ===========================================================================
// A two-bank component that holds its content itself and switches between its
// banks itself (`HeldContent::switch`): in trial, committed and rolled back
// like any A/B component, by its own means — with nothing in the boot vector.
// ===========================================================================
use super::super::*;
use super::in_place_tests::{manifest_for, push_manifest, stream_of, Canned, Node, SECVER};
use super::single_bank_steps_tests::{FlakyDev, Rig};
use crate::bank_provider::Step;
use crate::component_adapter::ComponentAdapter;
use crate::held_query::Limits;
use crate::manifest_provider::ManifestError;
use crate::sovd::routes::{run_verdict, Verdict, VerdictOutcome};
use crate::suit_provider::SuitProvider;
use machine_mgr::node_update::{MemberState, NodePhase};
use machine_mgr::{
    BankActivator, BankActivatorError, HeldBanks, HeldCallContext, HeldContent, HeldContentError,
    HeldManifest, HeldManifestState, HeldPart, HeldParts, HeldReport, ImageEntry, OwnSwitch,
    ResetKind,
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
    /// `holds`, by a time limit of the component's own.
    HoldsInTime,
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
    /// The next call of that name returns once the other end is dropped.
    hangs: Option<(&'static str, mpsc::Receiver<()>)>,
    /// Every call as it came in, with the name of the thread it is on.
    entered: Vec<(&'static str, Option<String>)>,
    /// Per call of `entered`: how long its caller still waited when it came
    /// in, and until when.
    waits: Vec<(Duration, Instant)>,
    /// The parts `holds` was asked about.
    asked_for: Vec<String>,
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
            hangs: None,
            entered: Vec::new(),
            waits: Vec::new(),
            asked_for: Vec::new(),
        })))
    }

    /// The next `call` does not return until what this returns is dropped.
    fn hang(&self, call: &'static str) -> mpsc::Sender<()> {
        let (release, released) = mpsc::channel();
        self.0.lock().unwrap().hangs = Some((call, released));
        release
    }

    /// `call` came in with `ctx`: the engine limits every one.
    fn enter(&self, call: &'static str, ctx: HeldCallContext) {
        let thread = std::thread::current().name().map(str::to_string);
        let mut s = self.0.lock().unwrap();
        s.entered.push((call, thread));
        s.waits
            .push((ctx.remaining().expect(call), ctx.deadline().expect(call)));
        let hang = s.hangs.take_if(|(name, _)| *name == call);
        drop(s);
        if let Some((_, released)) = hang {
            let _ = released.recv();
        }
    }

    /// How often `call` came in.
    fn times(&self, call: &str) -> usize {
        let s = self.0.lock().unwrap();
        s.entered.iter().filter(|(name, _)| *name == call).count()
    }

    fn entered(&self) -> usize {
        self.0.lock().unwrap().entered.len()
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
    fn holds(&self, part: &HeldPart, ctx: HeldCallContext) -> Result<bool, HeldContentError> {
        self.enter("holds", ctx);
        let mut s = self.0.lock().unwrap();
        s.asked_for.push(part.name.clone());
        if s.fails == Some(Fails::HoldsInTime) {
            return Err(HeldContentError::NotInTime("still hashing".into()));
        }
        Ok(s.banks[index(s.running.other())]
            .get(&part.name)
            .is_some_and(|img| img.is_some_and(|i| i.sha256 == part.sha256)))
    }

    fn report(&self, ctx: HeldCallContext) -> Result<HeldReport, HeldContentError> {
        self.enter("report", ctx);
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

    fn store_manifest(
        &self,
        manifest: &[u8],
        ctx: HeldCallContext,
    ) -> Result<(), HeldContentError> {
        self.enter("store_manifest", ctx);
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
    fn running(&self, ctx: HeldCallContext) -> Result<Bank, HeldContentError> {
        self.enter("running", ctx);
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
    fn switch(&self, to: Bank, ctx: HeldCallContext) -> Result<(), HeldContentError> {
        self.enter("switch", ctx);
        self.0.lock().unwrap().steps.push("switch");
        self.call(Fails::Switch, format!("switch {to:?}"))?;
        self.run(to);
        Ok(())
    }
    fn commit(&self, ctx: HeldCallContext) -> Result<(), HeldContentError> {
        self.enter("commit", ctx);
        self.call(Fails::Commit, "commit".into())
    }
    fn rollback(&self, to: Bank, ctx: HeldCallContext) -> Result<(), HeldContentError> {
        self.enter("rollback", ctx);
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

fn nad_with(node: &Node, provider: impl Into<Arc<IvdBankProvider<MemBlockDevice>>>) -> Backend {
    let manifests = Canned {
        secver: SECVER,
        release: "2.0",
    };
    nad_validating(node, provider, Arc::new(manifests))
}

/// [`nad_with`], its uploaded manifests validated by `manifests`.
fn nad_validating(
    node: &Node,
    provider: impl Into<Arc<IvdBankProvider<MemBlockDevice>>>,
    manifests: Arc<dyn ManifestProvider>,
) -> Backend {
    let provider: Arc<IvdBankProvider<MemBlockDevice>> = provider.into();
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
        .with_bank_provider(provider),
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

/// The provider of a component `nad` over `device` on `rig`, whose NV writes
/// can fail.
fn rig_provider(rig: &Rig, device: &Arc<Device>) -> IvdBankProvider<FlakyDev> {
    let sim = || hsm_sim_backend::SimHsm::new(rig.keystore());
    IvdBankProvider::new(
        rig.nv.clone(),
        SET,
        false,
        Some(rig.tmp.path().join("images")),
        "nad".into(),
        Some(Arc::new(Mutex::new(sim()))),
        Some(device.clone()),
        None,
    )
    .with_hsm_crypto(Arc::new(sim()))
}

/// The backend of that component.
fn rig_backend(rig: &Rig, device: &Arc<Device>) -> ComponentBackend<FlakyDev> {
    ComponentBackend::with_options(
        SET,
        rig.nv.clone(),
        Arc::new(Canned {
            secver: SECVER,
            release: "2.0",
        }),
        ComponentConfig::default(),
        None,
        Some(rig.tmp.path().join("images")),
        None,
    )
    .with_id("nad".into())
    .with_bank_provider(Arc::new(rig_provider(rig, device)))
}

/// That backend, an update of [`KERNEL`], which the component holds, prepared.
async fn rig_prepared(rig: &Rig, device: &Arc<Device>) -> ComponentBackend<FlakyDev> {
    let b = rig_backend(rig, device);
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream_of(manifest_for("nad", &[KERNEL])), None)
        .await
        .unwrap();
    b
}

fn rig_row(rig: &Rig) -> (Bank, bool) {
    let s = crate::ota::status(&rig.nv.lock().unwrap(), SET).unwrap();
    (s.active_bank, s.committed)
}

/// NV cannot be written after the switch failed: the execute's error says
/// both. The next start records what the component runs.
#[tokio::test]
async fn a_failed_switch_says_when_nv_could_not_be_put_back() {
    let rig = Rig::new();
    let device = Device::new(&[KERNEL]);
    let b = rig_prepared(&rig, &device).await;
    device.set_fails(Some(Fails::Switch));
    device.0.lock().unwrap().nv_fails = Some(rig.nv_fails.clone());

    let e = b.finalize_flash().await.expect_err("fails").to_string();

    assert!(e.contains("Switch fails"), "{e}");
    assert!(e.contains("NV could not be put back"), "{e}");
    assert!(e.contains("injected NV write failure"), "{e}");
    assert_eq!(rig_row(&rig), (Bank::B, false));
    rig.nv_fails.store(false, Ordering::SeqCst);
    rig_provider(&rig, &device);
    assert_eq!(rig_row(&rig), (Bank::A, true));
}

/// The component went back and NV cannot record it: the verdict is an error,
/// not a success with NV still in trial; given again it completes.
#[tokio::test]
async fn a_rollback_verdict_nv_does_not_record_is_an_error() {
    let rig = Rig::new();
    let device = Device::new(&[KERNEL]);
    let b = Arc::new(rig_prepared(&rig, &device).await);
    b.finalize_flash().await.unwrap();
    assert_eq!(rig_row(&rig), (Bank::B, false));
    let components: [Arc<dyn machine_mgr::Component>; 1] =
        [Arc::new(ComponentAdapter::new(b.clone()))];
    let state = sovd_api::AppState::new(std::collections::HashMap::new());
    let roll_back = || {
        run_verdict(
            &components,
            Verdict::Rollback,
            sovd_api::Tree::V1,
            &state,
            None,
        )
    };

    rig.nv_fails.store(true, Ordering::SeqCst);
    let out = roll_back().await;
    assert!(out.acted.is_empty(), "{:?}", out.acted);
    assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
    assert_eq!(rig_row(&rig), (Bank::B, false));

    rig.nv_fails.store(false, Ordering::SeqCst);
    let out = roll_back().await;
    assert_eq!(out.acted, ["nad"], "{:?}", out.errors);
    assert_eq!((device.runs(), rig_row(&rig)), (Bank::A, (Bank::A, true)));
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

    // The bank it runs has no statement of the unit: the component's own.
    device.run(Bank::A);
    b.bank_provider().rollback().unwrap();
    let v = b.read_data(&param).await.unwrap().remove(0).value;
    assert_eq!(
        v,
        serde_json::json!({ "files": [file(OLD)], "content": "component", "manifest": "none" })
    );
}

/// A component that was never updated here, only written at the factory: the
/// installed manifest is its own report, marked as that, with nothing in it
/// that a signed one has. It is listed; no identity is.
#[tokio::test]
async fn a_factory_bank_is_reported_by_the_component_as_unsigned() {
    let node = Node::new("own-installed-factory");
    let device = Device::new(&[]);
    let p = Arc::new(nad_provider(&node, &device));
    let b = nad_with(&node, p.clone());
    let param = [INSTALLED_MANIFEST_PARAM_ID.to_string()];
    let files = serde_json::json!([
        { "path": OLD.0, "sha256": hex::encode(Sha256::digest(OLD.1)) }
    ]);
    let unsigned = |version: Option<&str>| HeldManifest::Unsigned {
        version: version.map(str::to_string),
    };
    for (stored, body) in [
        (
            unsigned(Some("factory-7")),
            serde_json::json!({ "files": files, "content": "component", "manifest": "unsigned", "version": "factory-7" }),
        ),
        (
            unsigned(None),
            serde_json::json!({ "files": files, "content": "component", "manifest": "unsigned" }),
        ),
        // One that does not verify attests nothing.
        (
            HeldManifest::Signed(b"no envelope".to_vec()),
            serde_json::json!({ "files": [], "content": "component", "manifest": "invalid" }),
        ),
    ] {
        device.0.lock().unwrap().manifests[0] = stored;
        p.banks().unwrap();
        p.age_held_answer(Duration::from_secs(6));
        let item = b.read_data(&param).await.unwrap().remove(0);
        assert_eq!(item.value, body);
        assert!(!item.name.contains("signed IVD"), "{}", item.name);
    }
    let listed = b.list_parameters().await.unwrap();
    let item = listed.iter().find(|p| p.id == param[0]).expect("listed");
    assert!(!item.name.contains("signed IVD"), "{}", item.name);
    assert!(!listed.iter().any(|p| p.did.as_deref() == Some("F189")));

    // It does not answer: not the same as nothing installed.
    device.set_fails(Some(Fails::Running));
    p.age_held_answer(Duration::from_secs(60));
    let e = b.read_data(&param).await.expect_err("no answer");
    assert!(matches!(e, BackendError::Transport(_)), "{e:?}");
    assert!(e.to_string().contains("link down"), "{e}");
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
    use HeldContentError::{NotInTime, Unavailable};
    matches!(answer, Err(Unavailable(_) | NotInTime(_)))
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

const SHORT: Duration = Duration::from_millis(300);

/// As the engine calls its own query, which sets the limit.
const NO_LIMIT: HeldCallContext = HeldCallContext::UNLIMITED;

/// Every call is given up after [`SHORT`].
fn short_limits() -> Limits {
    Limits {
        status: SHORT,
        holds: SHORT,
        store_manifest: SHORT,
        operation: SHORT,
    }
}

/// `f` until it answers `Ok`.
fn until_ok<T, E: std::fmt::Debug>(mut f: impl FnMut() -> Result<T, E>) -> T {
    let start = Instant::now();
    loop {
        match f() {
            Ok(v) => return v,
            Err(e) if start.elapsed() > Duration::from_secs(20) => panic!("never: {e:?}"),
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// Each call into the component has a limit of its own.
#[test]
fn the_limits_the_calls_have() {
    let limits = Limits::default();
    let secs = [
        limits.status,
        limits.holds,
        limits.store_manifest,
        limits.operation,
    ]
    .map(|d| d.as_secs());
    assert_eq!(secs, [10, 120, 120, 45 * 60]);
}

/// Every call into the component that does not return is given up at its
/// limit, with an error that names both; it is not made again before it has
/// returned, by any provider built for the component; and none is made on the
/// caller's thread.
#[test]
fn a_call_that_does_not_return_is_given_up_and_not_made_twice() {
    fn call(p: &IvdBankProvider<MemBlockDevice>, name: &str) -> Result<(), HeldContentError> {
        let content = p.held_content().unwrap();
        let switch = HeldContent::switch(content).unwrap();
        let part = HeldPart {
            name: KERNEL.0.into(),
            sha256: entry(KERNEL.1).sha256,
            size: entry(KERNEL.1).size,
        };
        match name {
            "holds" => content.holds(&part, NO_LIMIT).map(|held| assert!(held)),
            "report" => content.report(NO_LIMIT).map(drop),
            "store_manifest" => content.store_manifest(b"manifest", NO_LIMIT),
            "running" => p.own_running_bank().unwrap().map(drop),
            "switch" => switch.switch(Bank::A, NO_LIMIT),
            "commit" => switch.commit(NO_LIMIT),
            _ => switch.rollback(Bank::A, NO_LIMIT),
        }
    }
    let node = Node::new("own-call-limits");
    for name in [
        "holds",
        "report",
        "store_manifest",
        "running",
        "switch",
        "commit",
        "rollback",
    ] {
        let device = Device::new(&[KERNEL]);
        let provider = || nad_provider(&node, &device).with_held_limits(short_limits());
        let (p, other) = (provider(), provider());
        let before = device.times(name);
        let release = device.hang(name);

        let start = Instant::now();
        let e = call(&p, name).expect_err(name).to_string();
        assert!(start.elapsed() >= SHORT, "{name}");
        assert!(start.elapsed() < 20 * SHORT, "{name}");
        assert!(e.contains(&format!("`{name}`")), "{e}");
        assert!(e.contains(&format!("{SHORT:?}")), "{e}");

        let start = Instant::now();
        for p in [&p, &other] {
            let e = call(p, name).expect_err(name).to_string();
            assert!(e.contains("has not returned"), "{e}");
        }
        assert!(start.elapsed() < SHORT, "{name}: told at once");
        assert_eq!(device.times(name), before + 1, "{name}: made once");

        drop(release);
        until_ok(|| call(&other, name));
        let s = device.0.lock().unwrap();
        for (call, thread) in &s.entered {
            assert_eq!(thread.as_deref(), Some("held-query"), "{call}");
        }
    }
}

/// The component is free, but the caller's time is up, as when the call before
/// it returns just as the wait for it ends: the call is not made, since its
/// caller is told that it failed. With no time at all it is so every time.
#[test]
fn a_call_whose_turn_comes_too_late_is_not_made() {
    let node = Node::new("own-too-late");
    let device = Device::new(&[KERNEL]);
    let limits = Limits {
        operation: Duration::ZERO,
        ..Limits::default()
    };
    let p = nad_provider(&node, &device).with_held_limits(limits);
    let switch = || HeldContent::switch(p.held_content().unwrap()).unwrap();

    for (name, given) in [
        ("switch", switch().switch(Bank::B, NO_LIMIT)),
        ("commit", switch().commit(NO_LIMIT)),
        ("rollback", switch().rollback(Bank::A, NO_LIMIT)),
    ] {
        let e = given.expect_err(name);
        assert!(matches!(e, HeldContentError::NotInTime(_)), "{e:?}");
        let e = e.to_string();
        assert!(e.contains(&format!("`{name}` not called")), "{e}");
    }

    // The next call has its turn at once, and is the only one made.
    let before = device.times("running");
    assert_eq!(p.own_running_bank().unwrap(), Ok(Bank::A));
    assert_eq!(device.times("running"), before + 1);
    for name in ["switch", "commit", "rollback"] {
        assert_eq!(device.times(name), 0, "{name}");
    }
}

/// While the component switches, commits or rolls back it is asked nothing,
/// by any provider, and a caller is told so at once. A part being hashed keeps
/// an operation out; a status question does not.
#[test]
fn an_operation_and_a_question_do_not_meet_in_the_component() {
    let node = Node::new("own-lanes");
    let device = Device::new(&[KERNEL]);
    let provider = || nad_provider(&node, &device).with_held_limits(short_limits());
    let (p, other) = (provider(), provider());
    let part = HeldPart {
        name: KERNEL.0.into(),
        sha256: entry(KERNEL.1).sha256,
        size: entry(KERNEL.1).size,
    };
    let content = || p.held_content().unwrap();
    let switch = || HeldContent::switch(content()).unwrap();

    let release = device.hang("commit");
    switch().commit(NO_LIMIT).expect_err("given up");
    let made = device.entered();
    let start = Instant::now();
    assert!(unavailable(other.own_running_bank().unwrap()));
    assert!(unavailable(other.held_report().unwrap()));
    assert!(start.elapsed() < SHORT);
    assert_eq!(device.entered(), made);
    drop(release);
    until_ok(|| other.own_running_bank().unwrap());

    let release = device.hang("holds");
    content().holds(&part, NO_LIMIT).expect_err("given up");
    let made = device.entered();
    switch().commit(NO_LIMIT).expect_err("still hashing");
    assert_eq!(device.entered(), made);
    drop(release);
    until_ok(|| content().holds(&part, NO_LIMIT));

    let release = device.hang("running");
    assert!(unavailable(p.own_running_bank().unwrap()));
    switch().commit(NO_LIMIT).unwrap();
    drop(release);
}

/// A question is refused at once behind an operation that is under way, well
/// within its limit.
#[test]
fn a_question_does_not_wait_for_an_operation() {
    let node = Node::new("own-no-wait");
    let device = Device::new(&[KERNEL]);
    let p = Arc::new(nad_provider(&node, &device));
    let release = device.hang("commit");
    let commit = std::thread::spawn({
        let p = p.clone();
        move || {
            HeldContent::switch(p.held_content().unwrap())
                .unwrap()
                .commit(NO_LIMIT)
        }
    });
    until_ok(|| (device.times("commit") == 1).then_some(()).ok_or("commit"));

    let start = Instant::now();
    let e = p.own_running_bank().unwrap().expect_err("refused");
    assert!(start.elapsed() < Limits::default().status / 2, "{e}");
    assert!(
        e.to_string()
            .contains("`running` not called, the component has not returned from `commit`"),
        "{e}"
    );
    drop(release);
    commit.join().unwrap().unwrap();
}

/// A `report` whose turn comes when half of its `limit` is over, behind a
/// `holds`, and the `holds` of the next part, which waits for it. The report
/// is not answered yet and its caller has given up.
struct LateReport {
    _node: Node,
    device: Arc<Device>,
    p: Arc<IvdBankProvider<MemBlockDevice>>,
    /// Before the report's turn came.
    turn: Instant,
    /// Lets the component answer the report.
    answer: mpsc::Sender<()>,
    /// What the `holds` after it gives.
    next: mpsc::Receiver<Result<bool, HeldContentError>>,
}

fn ask_holds(p: &IvdBankProvider<MemBlockDevice>) -> Result<bool, HeldContentError> {
    let part = HeldPart {
        name: KERNEL.0.into(),
        sha256: entry(KERNEL.1).sha256,
        size: entry(KERNEL.1).size,
    };
    p.held_content().unwrap().holds(&part, NO_LIMIT)
}

fn late_report(tag: &str, limit: Duration) -> LateReport {
    let node = Node::new(tag);
    let device = Device::new(&[KERNEL]);
    let p = Arc::new(nad_provider(&node, &device).with_held_query_limit(limit));
    let release = device.hang("holds");
    let (asked, answer) = device.hold_report();
    let first = std::thread::spawn({
        let p = p.clone();
        move || ask_holds(&p)
    });
    until_ok(|| (device.times("holds") == 1).then_some(()).ok_or("holds"));
    let report = std::thread::spawn({
        let p = p.clone();
        move || p.held_content().unwrap().report(NO_LIMIT)
    });
    std::thread::sleep(limit / 2);
    let turn = Instant::now();
    drop(release);
    assert_eq!(first.join().unwrap(), Ok(true));
    asked
        .recv_timeout(Duration::from_secs(20))
        .expect("the report's turn");

    let (given, next) = mpsc::channel();
    std::thread::spawn({
        let p = p.clone();
        move || given.send(ask_holds(&p))
    });
    let e = report.join().unwrap().expect_err("given up").to_string();
    assert!(e.contains("no answer to `report`"), "{e}");
    LateReport {
        _node: node,
        device,
        p,
        turn,
        answer,
        next,
    }
}

/// A call given up because its turn came late is not one the component hangs
/// in: the next waits for it, and is made when it has returned.
#[test]
fn a_call_given_up_for_its_late_turn_does_not_refuse_the_next() {
    let late = late_report("own-late-turn", Duration::from_secs(2));
    let waits = late.next.recv_timeout(Duration::from_millis(100));
    assert_eq!(waits, Err(mpsc::RecvTimeoutError::Timeout), "not refused");
    late.answer.send(()).unwrap();
    let next = late.next.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(next, Ok(true));
}

/// The component is told until when the engine waits: at most the call's limit
/// from when the engine was asked, however late the call's turn came. A
/// question of two calls divides its time between them.
#[test]
fn each_call_is_given_the_instant_its_caller_stops_waiting() {
    let node = Node::new("own-deadlines");
    let device = Device::new(&[KERNEL]);
    let p = nad_provider(&node, &device);
    let limits = Limits::default();
    let last = |call: &str| {
        let s = device.0.lock().unwrap();
        let at = s.entered.iter().rposition(|(name, _)| *name == call);
        s.waits[at.expect("called")]
    };
    let switch = || HeldContent::switch(p.held_content().unwrap()).unwrap();
    let store = || p.held_content().unwrap().store_manifest(b"m", NO_LIMIT);

    for (call, limit, given) in [
        ("holds", limits.holds, ask_holds(&p).map(drop)),
        ("store_manifest", limits.store_manifest, store()),
        (
            "switch",
            limits.operation,
            switch().switch(Bank::A, NO_LIMIT),
        ),
        ("commit", limits.operation, switch().commit(NO_LIMIT)),
        (
            "rollback",
            limits.operation,
            switch().rollback(Bank::A, NO_LIMIT),
        ),
    ] {
        given.unwrap();
        let (left, _) = last(call);
        assert!(left <= limit && left > limit / 2, "{call}: {left:?}");
    }
    p.held_report().unwrap().unwrap();
    // Of the one question `running` has the first third, `report` the rest.
    let share = |left: Duration| left <= limits.status / 3 && left > limits.status / 6;
    let ((running, ends), (left, deadline)) = (last("running"), last("report"));
    assert!(share(running), "{running:?}");
    assert!(ends + limits.status / 2 < deadline);
    assert!(left <= limits.status && left > limits.status / 2);
    // Asked alone it has no more.
    p.own_running_bank().unwrap().unwrap();
    let (running, _) = last("running");
    assert!(share(running), "{running:?}");

    // Its turn came when half of its limit was over.
    const LIMIT: Duration = Duration::from_secs(2);
    let late = late_report("own-late-deadline", LIMIT);
    let s = late.device.0.lock().unwrap();
    let at = s.entered.iter().rposition(|(name, _)| *name == "report");
    let (left, _) = s.waits[at.unwrap()];
    assert!(left <= LIMIT / 2, "{left:?}");
}

/// A call that does not return: the one waiting for it is refused when it has
/// had its whole limit in the component, not before, and a later one at once.
#[test]
fn a_call_that_hangs_has_its_whole_limit_before_the_next_is_refused() {
    const LIMIT: Duration = Duration::from_secs(1);
    const REFUSED: &str = "`holds` not called, the component has not returned from `report`";
    let late = late_report("own-late-hang", LIMIT);
    let next = late.next.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(late.turn.elapsed() >= LIMIT, "{:?}", late.turn.elapsed());
    let e = next.expect_err("refused").to_string();
    assert!(e.contains(REFUSED), "{e}");

    let start = Instant::now();
    let e = ask_holds(&late.p).expect_err("refused").to_string();
    assert!(e.contains(REFUSED), "{e}");
    assert!(start.elapsed() < LIMIT, "told at once");
}

/// A switch that takes long does not hold up the tokio worker its execute is
/// on: another task of the only worker runs meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_long_switch_does_not_hold_up_the_worker() {
    let node = Node::new("own-worker");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    let release = device.hang("switch");
    let execute = tokio::spawn({
        let b = b.clone();
        async move { b.finalize_flash().await }
    });
    let start = Instant::now();
    while device.times("switch") == 0 {
        assert!(start.elapsed() < Duration::from_secs(20), "never switched");
        std::thread::sleep(Duration::from_millis(5));
    }

    let (ran, has_run) = mpsc::channel();
    tokio::spawn(async move { ran.send(()) });
    has_run
        .recv_timeout(Duration::from_secs(10))
        .expect("the worker is held up");
    assert!(!execute.is_finished());
    drop(release);
    execute.await.unwrap().unwrap();
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
}

/// The component does not say whether it holds a part: the manifest upload is
/// refused within the limit, no other part is asked about, and what was
/// staged before is as it was. Once it answers again the manifest is taken.
#[tokio::test]
async fn a_manifest_is_refused_when_holds_does_not_return() {
    let node = Node::new("own-holds-hangs");
    let device = Device::new(&[KERNEL]);
    let limits = Limits {
        holds: SHORT,
        ..Limits::default()
    };
    let b = nad_with(&node, nad_provider(&node, &device).with_held_limits(limits));
    prepare(&b).await;
    b.abort_flash("").await.unwrap();
    let record = b.bank_provider().staging_record(Bank::B).unwrap();
    assert!(record.is_some());
    let files = bank_files(&node, "bank_b");
    let asked = device.times("holds");
    let release = device.hang("holds");

    b.start_flash().await.unwrap();
    let manifest = manifest_for("nad", &[KERNEL, OLD_ROOTFS]);
    let start = Instant::now();
    let e = b
        .receive_package_stream(stream_of(manifest.clone()), None)
        .await
        .expect_err("refused");

    assert!(start.elapsed() < Duration::from_secs(8), "{e}");
    assert!(matches!(e, BackendError::Transport(_)), "{e:?}");
    let e = e.to_string();
    assert!(
        e.contains("`holds`") && e.contains(&format!("{SHORT:?}")),
        "{e}"
    );
    assert_eq!(device.times("holds"), asked + 1, "one part asked about");
    assert_eq!(b.bank_provider().staging_record(Bank::B).unwrap(), record);
    assert_eq!(bank_files(&node, "bank_b"), files);
    assert!(kept_manifest(&node).exists());

    drop(release);
    until_ok(|| b.bank_provider().own_running_bank().unwrap());
    b.receive_package_stream(stream_of(manifest), None)
        .await
        .unwrap();
    assert_eq!(b.staged_needs(), Some(vec!["rootfs".into()]));
}

/// A component that gives a `holds` up itself, before the engine does: refused
/// all the same, not taken for a part to be sent.
#[tokio::test]
async fn a_manifest_is_refused_when_the_component_gives_holds_up_itself() {
    let node = Node::new("own-holds-given-up");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    device.set_fails(Some(Fails::HoldsInTime));

    b.start_flash().await.unwrap();
    let e = b
        .receive_package_stream(stream_of(manifest_for("nad", &[KERNEL, ROOTFS])), None)
        .await
        .expect_err("refused");

    assert!(matches!(e, BackendError::Transport(_)), "{e:?}");
    assert!(e.to_string().contains("not in time: still hashing"), "{e}");
    assert_eq!(device.times("holds"), 1, "one part asked about");
    assert_eq!(b.staged_needs(), None);
}

/// Another content of the part [`ROOTFS`] is.
const OLD_ROOTFS: (&str, &[u8]) = ("rootfs", b"the root filesystem before");

/// The node starts while the component does not answer: the stored state is
/// shown and a session is refused, saying so. The first time it answers,
/// whatever asks it, its trial is settled as at a start.
#[tokio::test]
async fn a_component_unreachable_at_start_is_settled_when_it_answers() {
    for way in ["poll", "session", "data", "commit"] {
        let (mut node, device, _) = in_trial(&format!("own-late-{way}")).await;
        // Back on its own, not reachable when the node starts.
        device.run(Bank::A);
        device.set_fails(Some(Fails::Running));
        node.restart();
        let nv = node.nv_bytes();
        let p = Arc::new(nad_provider(&node, &device));
        let b = nad_with(&node, p.clone());

        let state = b.get_activation_state().await.unwrap();
        assert_eq!(state.state, FlashState::Activated, "{way}");
        let e = b.start_flash().await.expect_err("refused");
        assert!(matches!(e, BackendError::Transport(_)), "{way}: {e:?}");
        assert!(e.to_string().contains("has not answered yet"), "{e}");
        assert_eq!(node.nv_bytes(), nv, "{way}: nothing written");

        device.set_fails(None);
        p.age_held_answer(Duration::from_secs(6));
        match way {
            "poll" => {
                let state = b.get_activation_state().await.unwrap();
                assert_eq!(state.state, FlashState::Complete);
            }
            "session" => {
                b.start_flash().await.unwrap();
            }
            "data" => {
                p.banks().unwrap();
                b.read_data(&[UPDATE_MODE_PARAM_ID.to_string()])
                    .await
                    .unwrap();
            }
            _ => {
                // Nothing is in trial any more: nothing to commit.
                let out = verdict(&node, &[component(&b)], Verdict::Commit).await;
                assert!(out.acted.is_empty() && out.errors.is_empty());
            }
        }
        assert_eq!(row(&node), (Bank::A, true), "{way}: as at a start");
        assert_eq!(*b.running_bank.lock().unwrap(), Bank::A, "{way}");
        assert_eq!(device.calls(), ["switch B"], "{way}: never switched");
    }
}

/// Settled late and still on its trial bank, it is still in trial, and what a
/// cut left of the activation is finished. It is settled once: a component
/// that goes back afterwards is not, as after any start.
#[tokio::test]
async fn a_late_answer_settles_the_trial_once() {
    let (mut node, device, _) = in_trial("own-late-once").await;
    let bank_b = node.images().join("nad/bank_b");
    std::fs::write(bank_b.join("rootfs"), ROOTFS.1).unwrap();
    device.set_fails(Some(Fails::Running));
    node.restart();
    let p = nad_provider(&node, &device);
    assert_eq!(files_in(&bank_b), [PAIR[0], PAIR[1], "rootfs"]);

    device.set_fails(None);
    assert_eq!(p.own_running_bank().unwrap(), Ok(Bank::B));
    assert_eq!(files_in(&bank_b), PAIR);
    assert_eq!(row(&node), (Bank::B, false));

    device.run(Bank::A);
    assert_eq!(p.own_running_bank().unwrap(), Ok(Bank::A));
    assert_eq!(row(&node), (Bank::B, false), "not settled again");
}

/// The component answers for the first time since the start between its
/// rollback and NV's: the verdict ends the trial, not that answer. It
/// succeeds, once, with the trial bank's dir wiped and the node transaction
/// resolved.
#[tokio::test]
async fn an_answer_during_a_rollback_verdict_does_not_settle_the_trial() {
    let (mut node, device, _) = in_trial("own-late-rollback").await;
    device.set_fails(Some(Fails::Running));
    node.restart();
    // The node transaction the verdict resolves; no component is known yet
    // that would refuse it.
    node.coord.gate_new_session("nad").unwrap();
    let polled = Arc::new(Mutex::new(Vec::new()));
    let p = Arc::new_cyclic(|p: &std::sync::Weak<IvdBankProvider<MemBlockDevice>>| {
        let (p, device, polled) = (p.clone(), device.clone(), polled.clone());
        nad_provider(&node, &device.clone()).with_step_hook(Arc::new(move |step| {
            assert_eq!(step, Step::OwnRolledBack);
            device.set_fails(None);
            let running = p.upgrade().unwrap().own_running_bank().unwrap();
            polled.lock().unwrap().push(running);
            Ok(())
        }))
    });
    let b = nad_with(&node, p.clone());
    let nad = [component(&b)];

    let out = verdict(&node, &nad, Verdict::Rollback).await;

    assert_eq!(*polled.lock().unwrap(), [Ok(Bank::A)], "polled in between");
    assert_eq!(out.acted, ["nad"], "{:?}", out.errors);
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!((device.runs(), row(&node)), (Bank::A, (Bank::A, true)));
    let bank_b = node.images().join("nad/bank_b");
    assert!(files_in(&bank_b).is_empty(), "the trial bank is wiped");
    let phase = || node.coord.node_update_state().phase;
    assert_eq!(phase(), NodePhase::Idle, "the node transaction is resolved");

    // Neither an answer nor the verdict given again does any of it again.
    std::fs::write(bank_b.join("later"), b"").unwrap();
    node.coord.gate_new_session("nad").unwrap();
    assert_eq!(p.own_running_bank().unwrap(), Ok(Bank::A));
    let out = verdict(&node, &nad, Verdict::Rollback).await;
    assert!(out.acted.is_empty() && out.errors.is_empty());
    assert_eq!(files_in(&bank_b), ["later"]);
    assert_eq!(phase(), NodePhase::Staging);
    assert_eq!(device.calls(), ["switch B", "rollback A"]);
}

/// The component does not carry the verdict's rollback out: its trial is
/// still settled with its first answer.
#[tokio::test]
async fn a_failed_rollback_leaves_the_trial_to_the_first_answer() {
    let (mut node, device, _) = in_trial("own-late-rollback-fails").await;
    device.set_fails(Some(Fails::Running));
    node.restart();
    let p = nad_provider(&node, &device);
    device.set_fails(Some(Fails::Rollback));
    p.rollback().expect_err("the rollback fails");
    assert_eq!(row(&node), (Bank::B, false));

    device.run(Bank::A);
    device.set_fails(None);
    assert_eq!(p.own_running_bank().unwrap(), Ok(Bank::A));
    assert_eq!(row(&node), (Bank::A, true));
}

/// NV cannot record that the trial is over when the component first answers:
/// a new session is refused, naming NV, and the next answer records it.
#[tokio::test]
async fn a_settle_nv_does_not_record_is_done_at_the_next_answer() {
    let rig = Rig::new();
    let device = Device::new(&[KERNEL]);
    rig_prepared(&rig, &device)
        .await
        .finalize_flash()
        .await
        .unwrap();
    device.run(Bank::A);
    rig.nv_fails.store(true, Ordering::SeqCst);
    let b = rig_backend(&rig, &device);
    assert_eq!(rig_row(&rig), (Bank::B, false));

    let e = b.start_flash().await.expect_err("refused").to_string();
    assert!(e.contains("injected NV write failure"), "{e}");
    assert!(!e.contains("has not answered yet"), "{e}");
    assert_eq!(rig_row(&rig), (Bank::B, false));

    rig.nv_fails.store(false, Ordering::SeqCst);
    b.start_flash().await.unwrap();
    assert_eq!(rig_row(&rig), (Bank::A, true));
    assert_eq!(device.calls(), ["switch B"], "never switched");
}

/// `needs` says `manifest` for the manifest itself: no part of a component
/// that holds its content itself can have that name. Refused with nothing
/// written.
#[tokio::test]
async fn a_part_named_manifest_is_refused() {
    let node = Node::new("own-part-name");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    b.start_flash().await.unwrap();
    // A manifest that is taken would set NV's committed bank to this one.
    device.run(Bank::B);
    let nv = node.nv_bytes();
    let manifest = manifest_for("nad", &[KERNEL, ("manifest", b"a part")]);

    let e = b
        .receive_package_stream(stream_of(manifest), None)
        .await
        .expect_err("refused");

    assert!(matches!(e, BackendError::InvalidRequest(_)), "{e:?}");
    assert!(e.to_string().contains("'manifest' is reserved"), "{e}");
    assert_eq!(node.nv_bytes(), nv);
    assert!(!node.images().join("nad").exists(), "nothing staged");
    assert_eq!(device.times("holds"), 0);
}

/// The node restarted since a complete upload: what is needed and what the
/// execute says agree — the manifest again, and nothing is activated without
/// it. Sent again, no part is.
#[tokio::test]
async fn a_restart_after_the_upload_needs_the_manifest_again() {
    let mut node = Node::new("own-restart-needs");
    let device = Device::new(&[KERNEL]);
    prepare(&nad(&node, &device)).await;
    node.restart();
    let b = nad(&node, &device);

    assert_eq!(b.staged_needs(), Some(vec!["manifest".into()]));
    let e = b.finalize_flash().await.expect_err("refused").to_string();
    assert!(e.contains("send the manifest again"), "{e}");
    assert!(device.0.lock().unwrap().steps.is_empty(), "not activated");
    assert_eq!(row(&node), (Bank::A, true));

    let manifest = manifest_for("nad", &[KERNEL, ROOTFS]);
    push_manifest(&b, "u-nad", manifest).await;
    assert_eq!(b.staged_needs(), Some(vec![]));
    b.finalize_flash().await.unwrap();
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
}

/// Panics on the first manifest it is given.
struct PanicsOnce(AtomicBool);
impl ManifestProvider for PanicsOnce {
    fn validate(&self, data: &[u8], min: u32) -> Result<ValidatedFirmware, ManifestError> {
        assert!(self.0.swap(true, Ordering::SeqCst), "judging panics");
        Canned {
            secver: SECVER,
            release: "2.0",
        }
        .validate(data, min)
    }
}

/// A panic while the component's stored manifest is judged fails that read;
/// the next one asks the component again.
#[test]
fn a_panic_while_judging_a_manifest_does_not_end_the_reports() {
    let node = Node::new("own-judge-panics");
    let device = Device::new(&[]);
    device.0.lock().unwrap().manifests[0] = HeldManifest::Signed(manifest_for("nad", &[OLD]));
    let p = nad_provider(&node, &device)
        .with_manifest_provider(Arc::new(PanicsOnce(AtomicBool::new(false))));

    let read = std::panic::AssertUnwindSafe(|| p.banks_report());
    std::panic::catch_unwind(read).expect_err("the judging panics");

    let held = p.banks_report().unwrap().held.unwrap().unwrap();
    assert_eq!(held.active.manifest, HeldManifestState::Signed);
    assert_eq!(device.times("report"), 2, "asked again");
}

/// In trial, and the component is found on the other bank: a manifest upload
/// does not make that one the committed bank, which would end the trial
/// without a verdict.
#[tokio::test]
async fn a_manifest_does_not_settle_the_running_bank_in_trial() {
    let node = Node::new("own-trial-drift");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    b.start_flash().await.unwrap();
    {
        let mut nv = node.nv.lock().unwrap();
        let mut state = nv.read_boot_state().unwrap();
        state.banks[SET.as_index()].active_bank = Bank::B;
        state.banks[SET.as_index()].committed = false;
        nv.write_boot_state(&mut state).unwrap();
    }
    let nv = node.nv_bytes();

    b.receive_package_stream(stream_of(manifest_for("nad", &[KERNEL])), None)
        .await
        .expect_err("in trial");

    assert_eq!(row(&node), (Bank::B, false));
    assert_eq!(node.nv_bytes(), nv, "nothing written");
    assert!(!node.images().join("nad").exists(), "nothing staged");
}

/// The same device without a switch of its own: the manager switches it.
mod manager_switched_tests;

/// A verdict over the component alone neither proves nor holds the vector's
/// commit: a vector that cannot commit does not fail it.
#[tokio::test]
async fn a_verdict_over_the_component_alone_does_not_need_the_vector() {
    use machine_mgr::{FileSelectorStore, SignerMode, SwitchableSigner, SystemBankManager};
    let (node, device, b) = in_trial("own-vector-down").await;
    let signer = SwitchableSigner::new();
    let store = FileSelectorStore::new(node.images().join("vector"), Box::new(signer.clone()));
    let mut vector = SystemBankManager::load(Box::new(store)).unwrap();
    vector.stage("vm1", Bank::B, BTreeMap::new());
    vector.seal(None).unwrap();
    signer.set(SignerMode::Unavailable);
    vector.check_commit().expect_err("cannot commit");
    let asked = signer.calls();
    let vector = Arc::new(std::sync::RwLock::new(vector));

    let out = run_verdict(
        &[component(&b)],
        Verdict::Commit,
        sovd_api::Tree::V1,
        &sovd_api::AppState::new(std::collections::HashMap::new()),
        Some(&vector),
    )
    .await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, ["nad"]);
    assert_eq!(device.calls(), ["switch B", "commit"]);
    assert_eq!(row(&node), (Bank::B, true));
    assert_eq!(signer.calls(), asked, "the vector is not touched");
    assert!(vector.read().unwrap().is_trial());
}

/// Committed already: the component is not called.
#[tokio::test]
async fn a_commit_when_committed_does_not_call_the_component() {
    let (node, device, b) = in_trial("own-commit-twice").await;
    b.bank_provider().commit().unwrap();
    let made = device.entered();
    device.set_fails(Some(Fails::Commit));
    b.bank_provider().commit().unwrap();
    assert_eq!(device.entered(), made);
    assert_eq!(device.calls(), ["switch B", "commit"]);
    assert_eq!(row(&node), (Bank::B, true));
}

/// A second upload cut between its staging record and its manifest: the first
/// one's manifest went with the parts it named, so the new record is not
/// activated with it.
#[tokio::test]
async fn a_kept_manifest_does_not_outlive_the_update_it_is_of() {
    let node = Node::new("own-kept-torn");
    let device = Device::new(&[KERNEL]);
    prepare(&nad(&node, &device)).await;
    assert!(kept_manifest(&node).exists());

    let p = nad_provider(&node, &device);
    let record = p.staging_record(Bank::B).unwrap().unwrap();
    p.prune_target(Bank::B, &[]).unwrap();
    p.write_staging_record(Bank::B, Some(&record)).unwrap();
    // Cut here: the new record is there, its manifest is not kept yet.
    let p = nad_provider(&node, &device);
    let e = p.activate(Bank::B).expect_err("no manifest").to_string();

    assert!(e.contains("send the manifest again"), "{e}");
    assert!(device.0.lock().unwrap().steps.is_empty());
    assert_eq!(device.runs(), Bank::A);
}

/// At the execute the component is asked again for each part it was to hold,
/// and for no other. One it does not hold any more refuses the execute before
/// anything is written; sent again, the update needs that part.
#[tokio::test]
async fn an_execute_is_refused_when_a_held_part_is_gone() {
    let node = Node::new("own-gone");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    let nv = node.nv_bytes();
    let files = bank_files(&node, "bank_b");
    {
        let mut s = device.0.lock().unwrap();
        s.banks[1] = parts(&[OLD]);
        s.asked_for.clear();
    }

    let e = b.finalize_flash().await.expect_err("refused").to_string();

    assert!(
        e.contains("'kernel'") && e.contains("send the update again"),
        "{e}"
    );
    assert!(!e.contains("rootfs"), "{e}");
    assert_eq!(device.0.lock().unwrap().asked_for, ["kernel"]);
    assert!(device.0.lock().unwrap().steps.is_empty(), "nothing written");
    assert!(device.calls().is_empty(), "not switched");
    assert_eq!(node.nv_bytes(), nv, "NV as it was");
    assert_eq!(bank_files(&node, "bank_b"), files, "still prepared");
    let state = b.get_activation_state().await.unwrap();
    assert_eq!(state.state, FlashState::AwaitingActivation);

    push_manifest(&b, "u-nad", manifest_for("nad", &[KERNEL, ROOTFS])).await;
    assert_eq!(b.staged_needs(), Some(vec!["kernel".into()]));
    b.receive_package_part("kernel", stream_of(KERNEL.1.to_vec()), None)
        .await
        .unwrap();
    device.0.lock().unwrap().asked_for.clear();
    b.finalize_flash().await.unwrap();
    assert!(device.0.lock().unwrap().asked_for.is_empty(), "all sent");
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
}

/// The component still holds what it held: executed as before, asked once per
/// part that was not sent.
#[tokio::test]
async fn an_execute_asks_once_for_each_held_part() {
    let node = Node::new("own-still-held");
    let device = Device::new(&[KERNEL]);
    let b = nad(&node, &device);
    prepare(&b).await;
    device.0.lock().unwrap().asked_for.clear();
    b.finalize_flash().await.unwrap();
    assert_eq!(device.0.lock().unwrap().asked_for, ["kernel"]);
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
}

/// The component does not say at the execute whether it still holds a part:
/// refused within the limit of the question, nothing written.
#[tokio::test]
async fn an_execute_is_refused_when_holds_does_not_return() {
    let node = Node::new("own-gone-silent");
    let device = Device::new(&[KERNEL]);
    let limits = Limits {
        holds: SHORT,
        ..Limits::default()
    };
    let b = nad_with(&node, nad_provider(&node, &device).with_held_limits(limits));
    prepare(&b).await;
    let nv = node.nv_bytes();
    let release = device.hang("holds");

    let start = Instant::now();
    let e = b.finalize_flash().await.expect_err("refused").to_string();

    assert!(start.elapsed() < Duration::from_secs(8), "{e}");
    assert!(
        e.contains("'kernel'") && e.contains("send the update again"),
        "{e}"
    );
    assert!(e.contains(&format!("{SHORT:?}")), "{e}");
    assert!(device.0.lock().unwrap().steps.is_empty(), "nothing written");
    assert!(device.calls().is_empty(), "not switched");
    assert_eq!(node.nv_bytes(), nv, "NV as it was");
    drop(release);
    until_ok(|| b.bank_provider().own_running_bank().unwrap());
    b.finalize_flash().await.unwrap();
    assert_eq!((device.runs(), row(&node)), (Bank::B, (Bank::B, false)));
}
