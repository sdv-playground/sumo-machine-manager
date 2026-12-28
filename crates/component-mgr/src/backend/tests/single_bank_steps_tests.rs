// ===========================================================================
// Single-bank activation, cut at every step through the real code path: the
// provider's step hook (`IvdBankProvider::with_step_hook`) fails the step as
// a power cut would stop it, NV writes fail on demand, and a fresh provider
// over the same dirs is what the restart sees. The hand-built states live in
// `tests/single_bank_activation.rs`.
// ===========================================================================
use super::super::*;
use crate::bank_provider::{bank_dir_name, IvdBankProvider, Step, StepHook};
use crate::manifest_provider::{ManifestError, ManifestType};
use crate::ota::ImageMeta;
use machine_mgr::bank_provider::BankProvider;
use machine_mgr::{
    BankActivator, BankActivatorError, HeldContent, HeldContentError, HeldReport, ImageEntry,
};
use nv_store::block::{BlockError, MemBlockDevice};
use nv_store::slots;
use nv_store::store::MIN_NV_DEVICE_SIZE;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use sumo_offboard::image_builder::{ComponentSpec as SuitComponentSpec, MultiComponentBuilder};
use sumo_offboard::{keygen, ImageManifestBuilder};

pub(super) const SET: BankSet = slots::RT;
pub(super) const PART: &str = "firmware";

/// An NV device whose writes fail while `fail` is set.
pub(super) struct FlakyDev {
    inner: MemBlockDevice,
    fail: Arc<AtomicBool>,
}

impl BlockDevice for FlakyDev {
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, BlockError> {
        self.inner.read(offset, buf)
    }
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), BlockError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(BlockError::Io(std::io::Error::other(
                "injected NV write failure",
            )));
        }
        self.inner.write(offset, data)
    }
    fn sync(&mut self) -> Result<(), BlockError> {
        self.inner.sync()
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
}

pub(super) type SharedNv = Arc<Mutex<NvStore<FlakyDev>>>;

/// One node: its dirs, its NV, and what the tests switch.
pub(super) struct Rig {
    pub(super) tmp: tempfile::TempDir,
    pub(super) nv: SharedNv,
    nv_fails: Arc<AtomicBool>,
    activator: Arc<Activator>,
}

/// Counts its runs; fails NV writes from inside its run when told to (so
/// the NV record after it fails on I/O). Keeps the files each run was handed,
/// and holds its content itself once `held` is set.
#[derive(Default)]
struct Activator {
    runs: AtomicUsize,
    nv_fails_after: Mutex<Option<Arc<AtomicBool>>>,
    handed: Mutex<Vec<String>>,
    held: OnceLock<FakeDevice>,
}

impl BankActivator for Activator {
    fn activate(&self, dir: &Path) -> Result<(), BankActivatorError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        *self.handed.lock().unwrap() = files_in(dir);
        if let Some(fail) = self.nv_fails_after.lock().unwrap().take() {
            fail.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn held_content(&self) -> Option<&dyn HeldContent> {
        self.held.get().map(|d| d as &dyn HeldContent)
    }
}

/// A device holding its content itself: the digests its idle bank has, its
/// report, and whether it can be asked.
#[derive(Default)]
struct FakeDevice {
    idle: Mutex<Vec<[u8; 32]>>,
    report: Mutex<HeldReport>,
    down: AtomicBool,
    asked: AtomicUsize,
}

impl FakeDevice {
    fn answer(&self) -> Result<(), HeldContentError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(HeldContentError::Unavailable("link down".into()));
        }
        Ok(())
    }
}

impl HeldContent for FakeDevice {
    fn holds(&self, part: &machine_mgr::HeldPart) -> Result<bool, HeldContentError> {
        self.answer()?;
        Ok(self.idle.lock().unwrap().contains(&part.sha256))
    }
    fn report(&self) -> Result<HeldReport, HeldContentError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.answer()?;
        Ok(self.report.lock().unwrap().clone())
    }
}

/// The names of the files in `dir`, sorted.
fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

impl Rig {
    pub(super) fn new() -> Self {
        let nv_fails = Arc::new(AtomicBool::new(false));
        let mut nv = NvStore::new(FlakyDev {
            inner: MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize),
            fail: nv_fails.clone(),
        });
        nv.write_boot_state(&mut NvBootState::default()).unwrap();
        Rig {
            tmp: tempfile::tempdir().unwrap(),
            nv: Arc::new(Mutex::new(nv)),
            nv_fails,
            activator: Arc::default(),
        }
    }

    pub(super) fn set(&self) -> PathBuf {
        self.tmp.path().join("images").join("rt")
    }

    fn keystore(&self) -> PathBuf {
        use hsm::payload::*;
        let ks_dir = self.tmp.path().join("keystore");
        if !ks_dir.exists() {
            std::fs::create_dir_all(&ks_dir).unwrap();
            hsm_sim_backend::SimHsm::new(ks_dir.clone())
                .write_keystore(&HsmKeystore {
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
                })
                .unwrap();
            std::fs::write(ks_dir.join("provision_state"), b"1\n").unwrap();
        }
        ks_dir
    }

    /// The provider a (re)start builds — its construction recovers a cut
    /// activation — with `hook` at the step boundaries.
    pub(super) fn provider(&self, hook: Option<StepHook>) -> Arc<IvdBankProvider<FlakyDev>> {
        let ks = self.keystore();
        let hsm: Arc<Mutex<dyn hsm::HsmProvider>> =
            Arc::new(Mutex::new(hsm_sim_backend::SimHsm::new(ks.clone())));
        let p = IvdBankProvider::new(
            self.nv.clone(),
            SET,
            true,
            Some(self.tmp.path().join("images")),
            "rt".into(),
            Some(hsm),
            Some(self.activator.clone()),
            None,
        )
        .with_hsm_crypto(Arc::new(hsm_sim_backend::SimHsm::new(ks)));
        Arc::new(match hook {
            Some(hook) => p.with_step_hook(hook),
            None => p,
        })
    }

    pub(super) fn backend(
        &self,
        secver: u32,
        provider: Arc<IvdBankProvider<FlakyDev>>,
    ) -> ComponentBackend<FlakyDev> {
        ComponentBackend::with_options(
            SET,
            self.nv.clone(),
            Arc::new(Firmware { secver }),
            ComponentConfig {
                supports_rollback: false,
                single_bank: true,
                entity_type: "rt".into(),
                ..ComponentConfig::default()
            },
            None,
            None,
            None,
        )
        .with_id("rt".to_string())
        .with_bank_provider(provider)
    }

    /// Bank A's NV gen, security floor and image digest.
    fn nv_state(&self) -> Option<(u64, u32, [u8; 32])> {
        self.nv
            .lock()
            .unwrap()
            .read_fw_meta(SET, Bank::A)
            .map(|m| (m.gen, m.min_security_ver, m.image_sha256))
    }

    fn manifest_gen(&self, dir: &str) -> Option<u64> {
        hsm::ivd::read_manifest_unverified(&self.set().join(dir))
            .ok()
            .map(|m| m.manifest.gen)
    }

    /// Install `image` at `secver` through the engine, no faults.
    pub(super) async fn install(&self, image: &[u8], secver: u32) {
        let b = self.backend(secver, self.provider(None));
        upload(&b, image).await;
        b.finalize_flash().await.unwrap();
    }
}

/// Installed gen and the part's digest; `None` for `NotInstalled`.
fn installed<D: BlockDevice + Send + 'static>(p: &IvdBankProvider<D>) -> Option<(u64, [u8; 32])> {
    match p.read_installed(Bank::A) {
        Ok(fw) => Some((
            fw.gen,
            fw.files
                .iter()
                .find(|f| f.name == PART)
                .map(|f| f.sha256)
                .unwrap_or_default(),
        )),
        Err(BankError::NotInstalled) => None,
        Err(e) => panic!("read_installed: {e}"),
    }
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A hook failing `step`, `times` times.
pub(super) fn cut_at(step: Step, times: usize) -> StepHook {
    let left = Arc::new(AtomicUsize::new(times));
    Arc::new(move |at| {
        if at == step
            && left
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            Err(std::io::Error::other(format!("cut at {at:?}")))
        } else {
            Ok(())
        }
    })
}

pub(super) struct Firmware {
    pub(super) secver: u32,
}

impl ManifestProvider for Firmware {
    fn validate(&self, _data: &[u8], _min: u32) -> Result<ValidatedFirmware, ManifestError> {
        Ok(ValidatedFirmware {
            component_name: "rt".into(),
            manifest_type: ManifestType::Firmware,
            image_meta: ImageMeta {
                fw_seq: self.secver,
                fw_secver: self.secver,
                ..Default::default()
            },
            image_data: Vec::new(),
            version_display: format!("{}", self.secver),
            release_version: None,
            image_sha256: None,
            image_size: None,
            raw_envelope: None,
            streamed_files: Vec::new(),
            signing_time_secs: None,
            disable_target: None,
        })
    }
}

pub(super) fn stream(data: Vec<u8>) -> PackageStream {
    Box::pin(futures::stream::iter(vec![Ok::<
        bytes::Bytes,
        Box<dyn std::error::Error + Send + Sync>,
    >(bytes::Bytes::from(data))]))
}

pub(super) async fn upload<D: BlockDevice + Send + 'static>(b: &ComponentBackend<D>, image: &[u8]) {
    let key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let envelope = ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec!["rt".into(), PART.into()])
        .sequence_number(2)
        .payload_digest(&Sha256::digest(image), image.len() as u64)
        .payload_uri(format!("#{PART}"))
        .build(&key)
        .unwrap();
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream(envelope), None)
        .await
        .unwrap();
    b.receive_package_stream(stream(image.to_vec()), None)
        .await
        .unwrap();
}

/// The engine's execute of a single-bank update, cut at each step of its
/// activation: before NV recorded it, the restart keeps the old update
/// installed and NV as it was, reports the new one as an activation that
/// did not complete, and an execute installs it with no upload; after,
/// the restart installs it. Never neither.
#[tokio::test]
async fn an_execute_cut_at_each_step_recovers_at_restart() {
    for (step, nv_recorded) in [
        (Step::Marked, false),
        (Step::Activated, false),
        (Step::Promoting, true),
        (Step::Retired, true),
        (Step::Installed, true),
        (Step::RetiredRemoved, true),
    ] {
        let rig = Rig::new();
        rig.install(b"old firmware", 1).await;
        let nv_old = rig.nv_state();

        let b = rig.backend(2, rig.provider(Some(cut_at(step, 1))));
        upload(&b, b"new firmware").await;
        b.finalize_flash().await.expect_err("cut");
        drop(b);

        // On disk, before any recovery: the old update or the new one whole.
        let live = rig.manifest_gen(bank_dir_name(Bank::A));
        let retired = rig.manifest_gen("bank_a.old");
        let pending = rig.manifest_gen("pending");
        assert!(
            live == Some(2) || ((live == Some(1) || retired == Some(1)) && pending == Some(2)),
            "{step:?}: live {live:?}, bank_a.old {retired:?}, pending {pending:?}"
        );

        let p = rig.provider(None);
        let b = rig.backend(2, p.clone());
        if nv_recorded {
            assert_eq!(installed(&p), Some((2, sha(b"new firmware"))), "{step:?}");
            assert_eq!(rig.nv_state().unwrap().0, 2, "{step:?}");
            assert_eq!(p.staging_record(Bank::A).unwrap(), None, "{step:?}");
        } else {
            assert_eq!(installed(&p), Some((1, sha(b"old firmware"))), "{step:?}");
            assert_eq!(rig.nv_state(), nv_old, "{step:?}");
            assert_eq!(
                b.get_activation_state().await.unwrap().state,
                FlashState::Failed,
                "{step:?}"
            );
            // The client sends the manifest again (the part is kept) and
            // executes.
            b.start_flash().await.unwrap();
            let key = keygen::generate_signing_key(keygen::ES256).unwrap();
            let envelope = ImageManifestBuilder::new()
                .signing_time(1_700_000_000)
                .component_id(vec!["rt".into(), PART.into()])
                .sequence_number(2)
                .payload_digest(&Sha256::digest(b"new firmware"), 12)
                .payload_uri(format!("#{PART}"))
                .build(&key)
                .unwrap();
            b.receive_package_stream(stream(envelope), None)
                .await
                .unwrap();
            b.finalize_flash().await.unwrap();
            assert_eq!(installed(&p), Some((2, sha(b"new firmware"))), "{step:?}");
        }
        assert!(!rig.set().join("bank_a.old").exists(), "{step:?}");
    }
}

/// The NV record after a successful activator fails on NV I/O: nothing is
/// installed, NV is as it was, and the restart reports an activation that
/// did not complete; an execute then installs it.
#[tokio::test]
async fn an_nv_write_failing_after_the_activator_leaves_the_old_update() {
    let rig = Rig::new();
    rig.install(b"old firmware", 1).await;
    let nv_old = rig.nv_state();

    let b = rig.backend(2, rig.provider(None));
    upload(&b, b"new firmware").await;
    *rig.activator.nv_fails_after.lock().unwrap() = Some(rig.nv_fails.clone());
    b.finalize_flash().await.expect_err("NV write fails");
    rig.nv_fails.store(false, Ordering::SeqCst);
    drop(b);

    let p = rig.provider(None);
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(rig.nv_state(), nv_old);
    assert_eq!(rig.manifest_gen("pending"), Some(2));
    let b = rig.backend(2, p.clone());
    assert_eq!(
        b.get_activation_state().await.unwrap().state,
        FlashState::Failed
    );
    p.activate(Bank::A).unwrap();
    crate::ota::install_precomputed(
        &mut rig.nv.lock().unwrap(),
        SET,
        sha(b"new firmware"),
        12,
        &ImageMeta {
            fw_secver: 2,
            ..Default::default()
        },
        true,
    )
    .unwrap();
    p.promote(Bank::A).unwrap();
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
}

/// `promote` fails once in-process, after NV recorded the activation; a new
/// manifest then arrives in the same process. The update NV recorded is
/// installed first — NV is never left ahead of the live bank — and the new
/// one stages beside it.
#[tokio::test]
async fn a_new_manifest_after_a_failed_promote_installs_the_recorded_update_first() {
    let rig = Rig::new();
    rig.install(b"old firmware", 1).await;

    let p = rig.provider(Some(cut_at(Step::Promoting, 1)));
    let b = rig.backend(2, p.clone());
    upload(&b, b"new firmware").await;
    b.finalize_flash().await.expect_err("promote fails");
    assert_eq!(rig.nv_state().unwrap().0, 2, "NV recorded it");
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    drop(b);

    let b = rig.backend(3, p.clone());
    upload(&b, b"newer firmware").await;
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    assert_eq!(
        rig.manifest_gen("pending"),
        Some(3),
        "the new one is sealed beside it"
    );
    assert!(!p.staging_record(Bank::A).unwrap().unwrap().activating);
    b.finalize_flash().await.unwrap();
    assert_eq!(installed(&p), Some((3, sha(b"newer firmware"))));
    assert_eq!(rig.nv_state().unwrap().0, 3);
}

/// The same, but the new manifest names the part the recorded update holds:
/// the part, verified in `pending/` before it became the live bank, is kept
/// for the new update and needs no upload.
#[tokio::test]
async fn a_kept_part_survives_the_promotion_a_new_manifest_finishes() {
    let rig = Rig::new();
    rig.install(b"old firmware", 1).await;

    let p = rig.provider(Some(cut_at(Step::Promoting, 1)));
    let b = rig.backend(2, p.clone());
    upload(&b, b"new firmware").await;
    b.finalize_flash().await.expect_err("promote fails");
    drop(b);

    let b = rig.backend(2, p.clone());
    b.start_flash().await.unwrap();
    let key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let envelope = ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec!["rt".into(), PART.into()])
        .sequence_number(2)
        .payload_digest(&Sha256::digest(b"new firmware"), 12)
        .payload_uri(format!("#{PART}"))
        .build(&key)
        .unwrap();
    b.receive_package_stream(stream(envelope), None)
        .await
        .unwrap();
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    assert_eq!(
        std::fs::read(rig.set().join("pending").join(PART)).unwrap(),
        b"new firmware"
    );
}

/// `promote` fails once in-process, after NV recorded the activation; the
/// same update is executed again in the same process. The execute finishes
/// the owed promotion and stops there: the activator does not run again and
/// NV is written once, not twice.
#[tokio::test]
async fn an_execute_after_a_failed_promote_installs_without_a_second_nv_record() {
    let rig = Rig::new();
    rig.install(b"old firmware", 1).await;

    let p = rig.provider(Some(cut_at(Step::Promoting, 1)));
    let b = rig.backend(2, p.clone());
    upload(&b, b"new firmware").await;
    b.finalize_flash().await.expect_err("promote fails");
    let recorded = rig.nv_state();
    assert_eq!(recorded.unwrap().0, 2);
    let runs = rig.activator.runs.load(Ordering::SeqCst);

    b.finalize_flash().await.expect("execute again");
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    assert_eq!(rig.nv_state(), recorded, "NV written once");
    assert_eq!(rig.activator.runs.load(Ordering::SeqCst), runs);
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
}

// ---------------------------------------------------------------------------
// A component that holds its content itself (`BankActivator::held_content`).
// ---------------------------------------------------------------------------

const PAIR: [&str; 2] = [hsm::ivd::IVD_MANIFEST_FILE, hsm::ivd::IVD_SIGNATURE_FILE];
const KERNEL: (&str, &[u8]) = ("kernel", b"the kernel");
const ROOTFS: (&str, &[u8]) = ("rootfs", b"the root filesystem");

impl Rig {
    /// A rig whose component holds its content itself, `idle` in the bank an
    /// activation would write.
    fn holding(idle: &[(&str, &[u8])]) -> Self {
        let rig = Rig::new();
        let device = FakeDevice::default();
        *device.idle.lock().unwrap() = idle.iter().map(|(_, bytes)| sha(bytes)).collect();
        assert!(rig.activator.held.set(device).is_ok());
        rig
    }

    fn device(&self) -> &FakeDevice {
        self.activator.held.get().unwrap()
    }

    fn live_files(&self) -> Vec<String> {
        files_in(&self.set().join(bank_dir_name(Bank::A)))
    }

    /// The signed live inventory verifies as signed; which parts it names.
    fn signed_parts(&self, dir: &str) -> Vec<String> {
        let hsm = hsm_sim_backend::SimHsm::new(self.keystore());
        hsm::ivd::read_manifest_verified(&hsm, &self.set().join(dir))
            .unwrap()
            .files
            .into_iter()
            .map(|f| f.relative_path)
            .collect()
    }
}

/// Open a session and send a manifest of `parts`.
async fn send_manifest(b: &ComponentBackend<FlakyDev>, parts: &[(&str, &[u8])]) {
    let key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let mut builder = MultiComponentBuilder::new()
        .signing_time(1_700_000_000)
        .sequence_number(2);
    for (name, bytes) in parts {
        builder = builder.add_component(SuitComponentSpec {
            id: vec!["rt".into(), (*name).into()],
            digest: sha(bytes).to_vec(),
            size: bytes.len() as u64,
            uri: format!("#{name}"),
            encryption_info: None,
        });
    }
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream(builder.build(&key).unwrap()), None)
        .await
        .unwrap();
}

async fn send_part(b: &ComponentBackend<FlakyDev>, (name, bytes): (&str, &[u8])) {
    let id = b
        .receive_package_part(name, stream(bytes.to_vec()), None)
        .await
        .unwrap();
    assert!(!id.is_empty());
}

fn transfer_state(b: &ComponentBackend<FlakyDev>) -> FlashState {
    b.flash_transfer.lock().unwrap().as_ref().unwrap().state
}

/// The component's entry in `/v1`'s `x-update-state`.
async fn update_state_entry(b: ComponentBackend<FlakyDev>) -> serde_json::Value {
    let component = crate::component_adapter::ComponentAdapter::new(Arc::new(b));
    let machine = machine_mgr::MachineRegistry::builder(EntityInfo {
        id: "node".into(),
        name: "node".into(),
        entity_type: "node".into(),
        description: None,
        href: "/v1".into(),
        status: None,
    })
    .with_arc(Arc::new(component))
    .build()
    .unwrap();
    let data = crate::sovd::routes::UpdateStateData::new(
        Arc::new(machine_mgr::node_update::NodeCoordinator::new()),
        Arc::new(machine),
    );
    let value = sovd_core::NodeData::read_data(&data, "x-update-state")
        .await
        .unwrap()
        .value;
    value["banks"][0].clone()
}

/// Every part held: the update seals without a payload — over an empty
/// inventory, which the launch verify accepts as the files that are there —
/// and activates; the live bank then has the manifest pair and nothing else.
#[tokio::test]
async fn an_update_whose_parts_are_all_held_needs_no_payload() {
    let rig = Rig::holding(&[KERNEL, ROOTFS]);
    let p = rig.provider(None);
    let b = rig.backend(2, p.clone());
    b.note_update_id("upd-1").await.unwrap();
    send_manifest(&b, &[KERNEL, ROOTFS]).await;

    assert_eq!(transfer_state(&b), FlashState::AwaitingActivation);
    assert_eq!(b.staged_needs(), Some(vec![]));
    let rec = p.staging_record(Bank::A).unwrap().unwrap();
    assert!(rec.sealed && rec.parts.is_empty(), "{rec:?}");
    let held: Vec<_> = rec.held.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(held, ["kernel", "rootfs"]);
    assert_eq!(files_in(&rig.set().join("pending")), PAIR);
    let hsm = hsm_sim_backend::SimHsm::new(rig.keystore());
    let signed = hsm::ivd::verify_bank_crypto(
        &hsm,
        &rig.set().join("pending"),
        hsm::ivd::VerifyPins::default(),
    )
    .unwrap();
    assert!(signed.files.is_empty());
    assert_eq!(signed.update_id.as_deref(), Some("upd-1"));

    b.finalize_flash().await.unwrap();
    assert_eq!(rig.activator.runs.load(Ordering::SeqCst), 1);
    assert_eq!(*rig.activator.handed.lock().unwrap(), PAIR);
    assert_eq!(rig.live_files(), PAIR);
    assert_eq!(p.read_installed(Bank::A).unwrap().gen, 1);
    assert_eq!(b.staged_needs(), None, "nothing staged any more");
    // Executed: a late payload is not taken into the next update's staging.
    b.receive_package_part("kernel", stream(KERNEL.1.to_vec()), None)
        .await
        .expect_err("no session");
    assert_eq!(rig.live_files(), PAIR);
}

/// Some held: exactly the others are needed; their upload completes and
/// seals the update, the seal names the delivered parts only, and the
/// delivered payload goes once the update is installed.
#[tokio::test]
async fn only_the_parts_not_held_are_needed() {
    let rig = Rig::holding(&[KERNEL]);
    let p = rig.provider(None);
    let b = rig.backend(2, p.clone());
    send_manifest(&b, &[KERNEL, ROOTFS]).await;
    assert_eq!(transfer_state(&b), FlashState::Transferring);
    assert_eq!(b.staged_needs(), Some(vec!["rootfs".into()]));
    assert!(!p.staging_record(Bank::A).unwrap().unwrap().sealed);

    // Unnamed, as an older client sends it: it is matched by its content.
    b.receive_package_stream(stream(ROOTFS.1.to_vec()), None)
        .await
        .unwrap();
    assert_eq!(transfer_state(&b), FlashState::AwaitingActivation);
    assert_eq!(b.staged_needs(), Some(vec![]));
    assert_eq!(rig.signed_parts("pending"), ["rootfs"]);

    b.finalize_flash().await.unwrap();
    assert_eq!(
        *rig.activator.handed.lock().unwrap(),
        [PAIR[0], PAIR[1], "rootfs"]
    );
    assert_eq!(rig.live_files(), PAIR, "payload only during the update");
    assert_eq!(rig.signed_parts(bank_dir_name(Bank::A)), ["rootfs"]);
}

/// A held part sent anyway, after the update sealed: wrong bytes are refused
/// and change nothing; the right ones are verified, sealed in and handed to
/// the activator. The other held part may follow.
#[tokio::test]
async fn a_held_part_delivered_anyway_is_verified_and_activated() {
    let rig = Rig::holding(&[KERNEL, ROOTFS]);
    let p = rig.provider(None);
    let b = rig.backend(2, p.clone());
    send_manifest(&b, &[KERNEL, ROOTFS]).await;

    b.receive_package_part("kernel", stream(b"not the kernel".to_vec()), None)
        .await
        .expect_err("wrong digest");
    assert_eq!(transfer_state(&b), FlashState::AwaitingActivation);
    assert_eq!(p.staging_record(Bank::A).unwrap().unwrap().held.len(), 2);
    assert_eq!(files_in(&rig.set().join("pending")), PAIR);

    send_part(&b, KERNEL).await;
    assert_eq!(transfer_state(&b), FlashState::AwaitingActivation);
    let rec = p.staging_record(Bank::A).unwrap().unwrap();
    assert!(rec.sealed);
    assert_eq!((rec.parts.len(), rec.held.len()), (1, 1), "{rec:?}");
    assert_eq!(rig.signed_parts("pending"), ["kernel"]);
    send_part(&b, ROOTFS).await;
    assert_eq!(rig.signed_parts("pending"), ["kernel", "rootfs"]);

    b.finalize_flash().await.unwrap();
    assert_eq!(
        *rig.activator.handed.lock().unwrap(),
        [PAIR[0], PAIR[1], "kernel", "rootfs"]
    );
    assert_eq!(rig.live_files(), PAIR);
}

/// While a held part's payload is taken in, the update is not complete: were
/// its place in the bank not verified, the part is needed again.
#[tokio::test]
async fn a_held_part_being_replaced_is_needed_until_verified() {
    let rig = Rig::holding(&[KERNEL, ROOTFS]);
    let p = rig.provider(None);
    let mut b = rig.backend(2, p.clone());
    // As on a node: without an images dir an incomplete update is not judged.
    b.images_dir = Some(rig.tmp.path().join("images"));
    send_manifest(&b, &[KERNEL, ROOTFS]).await;
    b.unhold_part(Bank::A, 0, "kernel").unwrap();
    assert_eq!(b.staged_needs(), Some(vec!["kernel".into()]));
    assert_eq!(transfer_state(&b), FlashState::Transferring);
    assert!(!p.staging_record(Bank::A).unwrap().unwrap().sealed);
    b.finalize_flash().await.expect_err("not complete");
    assert_eq!(rig.activator.runs.load(Ordering::SeqCst), 0);
    send_part(&b, KERNEL).await;
    b.finalize_flash().await.unwrap();
}

/// A component that cannot be asked holds nothing: every part is needed.
#[tokio::test]
async fn a_component_that_cannot_be_asked_needs_every_part() {
    let rig = Rig::holding(&[KERNEL, ROOTFS]);
    rig.device().down.store(true, Ordering::SeqCst);
    let b = rig.backend(2, rig.provider(None));
    send_manifest(&b, &[KERNEL, ROOTFS]).await;
    assert_eq!(transfer_state(&b), FlashState::Transferring);
    assert_eq!(
        b.staged_needs(),
        Some(vec!["kernel".into(), "rootfs".into()])
    );
}

/// `x-update-state` lists what the component reports, both its banks, a part
/// it does not know without a digest — and nothing when it cannot be asked,
/// never the kept manifest's digests.
#[tokio::test]
async fn the_update_state_is_the_components_own_report() {
    let rig = Rig::holding(&[]);
    rig.install(b"old firmware", 1).await;
    let image = |bytes: &[u8]| ImageEntry {
        size: bytes.len() as u64,
        sha256: sha(bytes),
    };
    *rig.device().report.lock().unwrap() = HeldReport {
        active: BTreeMap::from([("kernel".into(), Some(image(b"running")))]),
        inactive: Some(BTreeMap::from([
            ("kernel".into(), Some(image(b"idle"))),
            ("rootfs".into(), None),
        ])),
    };
    let entry = update_state_entry(rig.backend(2, rig.provider(None))).await;
    assert_eq!(
        entry,
        serde_json::json!({
            "id": "rt",
            "active": {
                "bank": "A",
                "images": { "kernel": { "size": 7, "sha256": hex::encode(sha(b"running")) } },
                "install_boot_id": null,
                "sealed": true,
            },
            "inactive": {
                "bank": "B",
                "images": {
                    "kernel": { "size": 4, "sha256": hex::encode(sha(b"idle")) },
                    "rootfs": {},
                },
                "install_boot_id": null,
                "sealed": false,
            },
            "in_trial": false,
            "pending_reset": false,
            "content": "component",
        })
    );

    rig.device().down.store(true, Ordering::SeqCst);
    let b = rig.backend(2, rig.provider(None));
    send_manifest(&b, &[KERNEL]).await;
    let entry = update_state_entry(b).await;
    assert_eq!(entry["content"], "unavailable");
    assert_eq!(entry["active"]["images"], serde_json::json!({}));
    assert_eq!(entry["active"]["sealed"], true);
    assert_eq!(entry["inactive"], serde_json::Value::Null);
    assert_eq!(entry["needs"], serde_json::json!(["kernel"]));
}

/// The report is asked for once per few seconds, an unavailable component
/// too, and anew after an activation.
#[tokio::test]
async fn the_report_is_cached_until_an_activation() {
    let rig = Rig::holding(&[KERNEL]);
    let p = rig.provider(None);
    let asked = || rig.device().asked.load(Ordering::SeqCst);
    p.banks().unwrap();
    p.held_report().unwrap().unwrap();
    rig.device().down.store(true, Ordering::SeqCst);
    p.held_report().unwrap().unwrap();
    assert_eq!(asked(), 1);
    rig.device().down.store(false, Ordering::SeqCst);

    let b = rig.backend(2, p.clone());
    send_manifest(&b, &[KERNEL]).await;
    b.finalize_flash().await.unwrap();
    rig.device().down.store(true, Ordering::SeqCst);
    let before = asked();
    p.held_report().unwrap().unwrap_err();
    p.held_report().unwrap().unwrap_err();
    assert_eq!(asked(), before + 1);
}

/// Cut between the promotion and the removal of the payload: the next start
/// finds the update installed and removes it. So it does for a bank that has
/// no payload already, which is not taken for the older layout.
#[tokio::test]
async fn a_cut_before_the_payload_removal_is_completed_at_restart() {
    let rig = Rig::holding(&[]);
    rig.install(b"old firmware", 1).await;
    assert_eq!(rig.live_files(), PAIR);

    let b = rig.backend(2, rig.provider(Some(cut_at(Step::RetiredRemoved, 1))));
    upload(&b, b"new firmware").await;
    b.finalize_flash().await.expect_err("cut");
    drop(b);
    assert_eq!(rig.live_files(), [PART, PAIR[0], PAIR[1]]);

    let p = rig.provider(None);
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    assert_eq!(rig.live_files(), PAIR);

    // A record not activating and no `pending/`: the older layout's trace.
    let b = rig.backend(3, p.clone());
    send_manifest(&b, &[KERNEL]).await;
    drop(b);
    std::fs::remove_dir_all(rig.set().join("pending")).unwrap();
    let p = rig.provider(None);
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
}

/// A new manifest that finishes an owed promotion keeps a part the promoted
/// update delivered, although the live bank's copy goes.
#[tokio::test]
async fn a_kept_part_survives_the_payload_removal() {
    let rig = Rig::holding(&[]);
    let p = rig.provider(Some(cut_at(Step::Promoting, 1)));
    let b = rig.backend(2, p.clone());
    send_manifest(&b, &[KERNEL]).await;
    send_part(&b, KERNEL).await;
    b.finalize_flash().await.expect_err("promote fails");
    drop(b);

    let b = rig.backend(2, p.clone());
    send_manifest(&b, &[KERNEL]).await;
    assert_eq!(rig.live_files(), PAIR);
    assert_eq!(b.staged_needs(), Some(vec![]));
    assert_eq!(
        std::fs::read(rig.set().join("pending/kernel")).unwrap(),
        KERNEL.1
    );
    b.finalize_flash().await.unwrap();
    assert_eq!(p.read_installed(Bank::A).unwrap().gen, 2);
}

/// Disabling a component that holds its content itself writes the sentinel
/// from the kept manifest pair alone.
#[tokio::test]
async fn a_bank_without_payloads_can_be_disabled() {
    let rig = Rig::holding(&[]);
    rig.install(b"old firmware", 1).await;
    let p = rig.provider(None);
    p.write_disabled_record(Bank::A, 2).unwrap();
    assert_eq!(p.disabled_record(Bank::A).unwrap(), Some(2));
    assert_eq!(
        rig.provider(None).disabled_record(Bank::A).unwrap(),
        Some(2)
    );
}

/// The default activator: the payload stays, no `content`; `needs` says what
/// a staged update misses and is absent when nothing is staged.
#[tokio::test]
async fn a_component_without_held_content_reports_as_before() {
    let rig = Rig::new();
    rig.install(b"old firmware", 1).await;
    assert_eq!(rig.live_files(), [PART, PAIR[0], PAIR[1]]);
    let entry = update_state_entry(rig.backend(2, rig.provider(None))).await;
    assert_eq!(
        entry,
        serde_json::json!({
            "id": "rt",
            "active": {
                "bank": "A",
                "images": { PART: { "size": 12, "sha256": hex::encode(sha(b"old firmware")) } },
                "install_boot_id": null,
                "sealed": true,
            },
            "inactive": null,
            "in_trial": false,
            "pending_reset": false,
        })
    );
    let b = rig.backend(2, rig.provider(None));
    send_manifest(&b, &[KERNEL, ROOTFS]).await;
    send_part(&b, ROOTFS).await;
    let entry = update_state_entry(b).await;
    assert_eq!(entry["needs"], serde_json::json!(["kernel"]));
    assert!(entry.get("content").is_none());
}
