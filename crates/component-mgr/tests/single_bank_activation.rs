//! Integration tests: a single-bank component's installed record names
//! exactly the update whose activation last returned `Ok`, and NV gen,
//! security floor and fw meta move only with it — across an activator that
//! fails and a power cut at every step of the activation.
//!
//! The update is staged and sealed in `<set>/pending/` beside the live bank;
//! the activator runs on it, NV records the install, and only then does it
//! become the live bank (`promote`). A fresh `IvdBankProvider` over the same
//! dirs is what a restart sees: its construction recovers a cut activation.
//!
//! The keystore fixture reproduces `tests/disable_record_tests.rs`'s
//! `provisioned_keystore` (an integration test can't reach another test
//! crate's helpers).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use nv_store::block::MemBlockDevice;
use nv_store::slots;
use nv_store::store::{NvStore, MIN_NV_DEVICE_SIZE};
use nv_store::types::{Bank, BankSet, NvBootState};

use machine_mgr::bank_provider::{
    BankError, BankProvider, FirmwareIdentity, RequiredPart, StagedPart, StagingRecord,
};
use machine_mgr::{BankActivator, BankActivatorError};
use sovd_core::{DiagnosticBackend, FlashState, PackageStream};

use component_mgr::backend::{ComponentBackend, ComponentConfig};
use component_mgr::bank_provider::{bank_dir_name, IvdBankProvider};
use component_mgr::manifest_provider::{
    ManifestError, ManifestProvider, ManifestType, ValidatedFirmware,
};
use component_mgr::ota::{self, ImageMeta};
use sumo_offboard::{keygen, ImageManifestBuilder};

type SharedNv = Arc<Mutex<NvStore<MemBlockDevice>>>;

const SET: BankSet = slots::RT;
const PART: &str = "firmware";

// --- Harness ---------------------------------------------------------------

fn provisioned_keystore(tmp: &Path) -> PathBuf {
    use hsm::payload::*;
    let ks_dir = tmp.join("keystore");
    std::fs::create_dir_all(&ks_dir).unwrap();
    let hsm = hsm_sim_backend::SimHsm::new(ks_dir.clone());
    hsm.write_keystore(&HsmKeystore {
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
    ks_dir
}

fn make_nv() -> SharedNv {
    let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
    nv.write_boot_state(&mut NvBootState::default()).unwrap();
    Arc::new(Mutex::new(nv))
}

/// An activator that fails while told to, and records the dirs it ran on
/// and what the payload held there.
#[derive(Default)]
struct SwitchActivator {
    fail: AtomicBool,
    runs: Mutex<Vec<(PathBuf, Option<Vec<u8>>)>>,
}

impl SwitchActivator {
    fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }
    fn runs(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        self.runs.lock().unwrap().clone()
    }
}

impl BankActivator for SwitchActivator {
    fn activate(&self, bank_dir: &Path) -> Result<(), BankActivatorError> {
        self.runs.lock().unwrap().push((
            bank_dir.to_path_buf(),
            std::fs::read(bank_dir.join(PART)).ok(),
        ));
        if self.fail.load(Ordering::SeqCst) {
            Err(BankActivatorError::Failed("switched to fail".into()))
        } else {
            Ok(())
        }
    }
}

/// A single-bank (`rt`-shaped) provider over `images` signing with the
/// keystore under `tmp`.
fn provider(
    nv: &SharedNv,
    tmp: &Path,
    activator: Arc<SwitchActivator>,
    single_bank: bool,
) -> Arc<IvdBankProvider<MemBlockDevice>> {
    let ks = provisioned_keystore(tmp);
    let hsm: Arc<Mutex<dyn hsm::HsmProvider>> =
        Arc::new(Mutex::new(hsm_sim_backend::SimHsm::new(ks.clone())));
    Arc::new(
        IvdBankProvider::new(
            nv.clone(),
            SET,
            single_bank,
            Some(tmp.join("images")),
            "rt".into(),
            Some(hsm),
            Some(activator),
            None,
        )
        .with_hsm_crypto(Arc::new(hsm_sim_backend::SimHsm::new(ks))),
    )
}

fn set_dir(tmp: &Path) -> PathBuf {
    tmp.join("images").join("rt")
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Bank A's NV state an activation may move only with the installed record:
/// gen, security floor, security version, image digest.
fn nv_state(nv: &SharedNv) -> Option<(u64, u32, u32, [u8; 32])> {
    nv.lock()
        .unwrap()
        .read_fw_meta(SET, Bank::A)
        .map(|m| (m.gen, m.min_security_ver, m.fw_secver, m.image_sha256))
}

fn meta(secver: u32) -> ImageMeta {
    ImageMeta {
        fw_seq: secver,
        fw_secver: secver,
        ..Default::default()
    }
}

/// The NV install record of a single-bank update, as the engine writes it.
fn record_install(nv: &SharedNv, image: &[u8], secver: u32) {
    ota::install_precomputed(
        &mut nv.lock().unwrap(),
        SET,
        sha(image),
        image.len() as u64,
        &meta(secver),
        true,
    )
    .unwrap();
}

/// Stage `image` through the provider and seal it at NV gen + 1, with a
/// staging record naming it, as an upload leaves a prepared update.
fn stage(p: &IvdBankProvider<MemBlockDevice>, nv: &SharedNv, image: &[u8]) -> u64 {
    use std::io::Write;
    p.prune_target(Bank::A, &[]).unwrap();
    let mut sink = p.open_payload_writer(Bank::A, PART).unwrap();
    sink.write_all(image).unwrap();
    sink.flush().unwrap();
    drop(sink);
    p.write_staging_record(
        Bank::A,
        Some(&StagingRecord {
            version: StagingRecord::VERSION,
            update_id: Some("upd".into()),
            node_boot_id: None,
            started_unix: 1,
            parts: vec![StagedPart {
                name: PART.into(),
                size: image.len() as u64,
                sha256: hex::encode(sha(image)),
            }],
            held: Vec::new(),
            sealed: false,
            activating: false,
        }),
    )
    .unwrap();
    let gen = nv_state(nv).map_or(0, |s| s.0) + 1;
    p.seal(
        Bank::A,
        FirmwareIdentity::default(),
        gen,
        &[RequiredPart {
            name: PART.into(),
            size: image.len() as u64,
            sha256: sha(image),
        }],
    )
    .unwrap();
    gen
}

/// A full single-bank install of `image`, the engine's order.
fn install(p: &IvdBankProvider<MemBlockDevice>, nv: &SharedNv, image: &[u8], secver: u32) {
    stage(p, nv, image);
    p.activate(Bank::A).unwrap();
    record_install(nv, image, secver);
    p.promote(Bank::A).unwrap();
}

/// The installed record's gen and its one part's digest; `None` for
/// `NotInstalled`.
fn installed(p: &IvdBankProvider<MemBlockDevice>) -> Option<(u64, [u8; 32])> {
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

fn manifest_gen(dir: &Path) -> Option<u64> {
    hsm::ivd::read_manifest_unverified(dir)
        .ok()
        .map(|m| m.manifest.gen)
}

/// On disk, before any recovery: the old update is whole (as the live bank
/// or `bank_a.old`) or the new one is the live bank — never neither.
fn assert_not_lost(set: &Path, old_gen: u64, new_gen: u64) {
    let live = manifest_gen(&set.join(bank_dir_name(Bank::A)));
    let retired = manifest_gen(&set.join("bank_a.old"));
    let pending = manifest_gen(&set.join("pending"));
    let old_whole = live == Some(old_gen) || retired == Some(old_gen);
    let new_whole = live == Some(new_gen) || pending == Some(new_gen);
    assert!(
        live == Some(new_gen) || (old_whole && new_whole),
        "both lost: live {live:?}, bank_a.old {retired:?}, pending {pending:?}"
    );
}

// --- Provider: crash injection at each step --------------------------------

/// Where the activation is cut.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Cut {
    /// The staging record is marked activating; the activator never ran.
    AfterRecord,
    /// The activator returned `Ok`; NV not written.
    AfterActivator,
    /// NV records the install; nothing renamed.
    AfterNv,
    /// The live bank is `bank_a.old`; `pending` not yet renamed.
    BetweenRenames,
    /// Both renames done; `bank_a.old` still there.
    AfterRenames,
    /// The promotion is done; only the staging record's removal was cut.
    BeforeRecordRemoval,
}

/// Install `old` (gen 1), stage `new` (gen 2), cut the activation of `new`
/// at `cut`, check nothing is lost on disk, then restart (a fresh provider)
/// and return it with the NV handle.
fn cut_at(
    tmp: &Path,
    cut: Cut,
    first_install: bool,
) -> (
    Arc<IvdBankProvider<MemBlockDevice>>,
    SharedNv,
    Arc<SwitchActivator>,
) {
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp, activator.clone(), true);
    if !first_install {
        install(&p, &nv, b"old firmware", 1);
    }
    let new_gen = stage(&p, &nv, b"new firmware");
    let set = set_dir(tmp);
    let live = set.join(bank_dir_name(Bank::A));
    let retired = set.join("bank_a.old");
    let pending = set.join("pending");
    if cut == Cut::AfterRecord {
        let mut rec = p.staging_record(Bank::A).unwrap().unwrap();
        rec.activating = true;
        p.write_staging_record(Bank::A, Some(&rec)).unwrap();
    } else {
        p.activate(Bank::A).unwrap();
    }
    if matches!(
        cut,
        Cut::AfterNv | Cut::BetweenRenames | Cut::AfterRenames | Cut::BeforeRecordRemoval
    ) {
        record_install(&nv, b"new firmware", 2);
    }
    if matches!(
        cut,
        Cut::BetweenRenames | Cut::AfterRenames | Cut::BeforeRecordRemoval
    ) && live.exists()
    {
        std::fs::rename(&live, &retired).unwrap();
    }
    if matches!(cut, Cut::AfterRenames | Cut::BeforeRecordRemoval) {
        std::fs::rename(&pending, &live).unwrap();
    }
    if cut == Cut::BeforeRecordRemoval && retired.exists() {
        std::fs::remove_dir_all(&retired).unwrap();
    }
    if !first_install {
        assert_not_lost(&set, 1, new_gen);
    }
    drop(p);
    let restarted = provider(&nv, tmp, activator.clone(), true);
    (restarted, nv, activator)
}

/// Cut before NV recorded the activation: the restart keeps the old update
/// installed and the new one staged, marked as an activation that did not
/// complete, and a new activation installs it with no new upload.
#[test]
fn a_cut_before_the_nv_record_keeps_the_old_update_and_runs_again() {
    for cut in [Cut::AfterRecord, Cut::AfterActivator] {
        let tmp = tempfile::tempdir().unwrap();
        let (p, nv, _) = cut_at(tmp.path(), cut, false);
        let set = set_dir(tmp.path());
        assert_eq!(installed(&p), Some((1, sha(b"old firmware"))), "{cut:?}");
        assert_eq!(nv_state(&nv).unwrap().0, 1, "{cut:?}: NV gen");
        assert_eq!(manifest_gen(&set.join("pending")), Some(2), "{cut:?}");
        let rec = p.staging_record(Bank::A).unwrap().expect("record kept");
        assert!(rec.activating && rec.sealed, "{cut:?}: {rec:?}");

        p.activate(Bank::A).unwrap();
        record_install(&nv, b"new firmware", 2);
        p.promote(Bank::A).unwrap();
        assert_eq!(installed(&p), Some((2, sha(b"new firmware"))), "{cut:?}");
        assert_eq!(p.staging_record(Bank::A).unwrap(), None, "{cut:?}");
    }
}

/// Cut once NV recorded the activation, anywhere in the promotion: the
/// restart finishes it — the new update is installed, nothing is left.
#[test]
fn a_cut_after_the_nv_record_is_finished_at_restart() {
    for cut in [
        Cut::AfterNv,
        Cut::BetweenRenames,
        Cut::AfterRenames,
        Cut::BeforeRecordRemoval,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (p, nv, _) = cut_at(tmp.path(), cut, false);
        let set = set_dir(tmp.path());
        assert_eq!(installed(&p), Some((2, sha(b"new firmware"))), "{cut:?}");
        assert_eq!(nv_state(&nv).unwrap().0, 2, "{cut:?}: NV gen");
        assert!(!set.join("pending").exists(), "{cut:?}");
        assert!(!set.join("bank_a.old").exists(), "{cut:?}");
        assert_eq!(p.staging_record(Bank::A).unwrap(), None, "{cut:?}");
    }
}

/// The first-ever install (no live bank yet), cut before and after its NV
/// record: not installed, then installed — never a half state.
#[test]
fn a_first_install_cut_at_any_step_recovers() {
    let tmp = tempfile::tempdir().unwrap();
    let (p, _, _) = cut_at(tmp.path(), Cut::AfterActivator, true);
    assert_eq!(installed(&p), None);
    assert_eq!(manifest_gen(&set_dir(tmp.path()).join("pending")), Some(1));

    for cut in [Cut::AfterNv, Cut::BetweenRenames, Cut::AfterRenames] {
        let tmp = tempfile::tempdir().unwrap();
        let (p, _, _) = cut_at(tmp.path(), cut, true);
        assert_eq!(installed(&p), Some((1, sha(b"new firmware"))), "{cut:?}");
    }
}

/// Staging, sealing and a failed activation never touch the live bank, and
/// the activator is handed the staged update's dir, not the live one.
#[test]
fn the_activator_runs_on_the_staged_update_and_a_failure_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    let live = set_dir(tmp.path()).join(bank_dir_name(Bank::A));
    let live_before: Vec<_> = [
        PART,
        hsm::ivd::IVD_MANIFEST_FILE,
        hsm::ivd::IVD_SIGNATURE_FILE,
    ]
    .iter()
    .map(|f| std::fs::read(live.join(f)).unwrap())
    .collect();
    let nv_before = nv_state(&nv);

    stage(&p, &nv, b"new firmware");
    activator.set_fail(true);
    assert!(p.activate(Bank::A).is_err());
    let live_after: Vec<_> = [
        PART,
        hsm::ivd::IVD_MANIFEST_FILE,
        hsm::ivd::IVD_SIGNATURE_FILE,
    ]
    .iter()
    .map(|f| std::fs::read(live.join(f)).unwrap())
    .collect();
    assert_eq!(live_after, live_before, "the live bank is untouched");
    assert_eq!(nv_state(&nv), nv_before);
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    let (dir, payload) = activator.runs().last().cloned().unwrap();
    assert_eq!(dir, set_dir(tmp.path()).join("pending"));
    assert_eq!(payload.as_deref(), Some(&b"new firmware"[..]));
    assert!(p.staging_record(Bank::A).unwrap().unwrap().activating);
}

/// The provider-generic contract (`machine_contract::contract`) holds for
/// the single-bank `IvdBankProvider`.
#[test]
fn ivd_single_bank_provider_passes_the_activation_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    let bytes = b"contract firmware";
    machine_contract::contract::exercise_single_bank_activation(
        p.as_ref(),
        machine_contract::contract::SingleBankUpdate {
            bank: Bank::A,
            part: PART,
            bytes,
            sha256: sha(bytes),
            gen: 2,
            fail_activator: &|fail| activator.set_fail(fail),
            record_install: &|| record_install(&nv, bytes, 2),
            nv_state: &|| nv_state(&nv),
        },
    );
}

// --- Provider: compatibility with the older layout -------------------------

/// A staging record as the version before `activating` wrote it.
#[derive(serde::Serialize)]
struct OldStagingRecord {
    version: u32,
    update_id: Option<String>,
    node_boot_id: Option<String>,
    started_unix: u64,
    parts: Vec<StagedPart>,
    sealed: bool,
}

fn write_old_record(tmp: &Path, image: &[u8], sealed: bool) {
    let rec = OldStagingRecord {
        version: 1,
        update_id: Some("upd-old".into()),
        node_boot_id: None,
        started_unix: 1,
        parts: vec![StagedPart {
            name: PART.into(),
            size: image.len() as u64,
            sha256: hex::encode(sha(image)),
        }],
        sealed,
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&rec, &mut bytes).unwrap();
    std::fs::write(set_dir(tmp).join("staging-bank_a.cbor"), bytes).unwrap();
}

/// A record written before the field existed reads `activating: false`.
#[test]
fn an_old_staging_record_reads_as_not_activating() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    stage(&p, &nv, b"new firmware");
    write_old_record(tmp.path(), b"new firmware", true);
    drop(p);
    let p = provider(&nv, tmp.path(), activator, true);
    let rec = p.staging_record(Bank::A).unwrap().expect("record read");
    assert!(rec.sealed && !rec.activating, "{rec:?}");
    assert_eq!(rec.update_id.as_deref(), Some("upd-old"));
}

/// Upgraded mid-upload from the layout that staged into the live bank: the
/// half-staged update is discarded (its record goes), and the live bank,
/// whose payload the upload overwrote, no longer claims its old record — it
/// reads `NotInstalled`.
#[test]
fn an_old_layout_upload_into_the_live_bank_is_discarded_and_reads_not_installed() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    drop(p);
    let live = set_dir(tmp.path()).join(bank_dir_name(Bank::A));
    std::fs::write(live.join(PART), b"new fir").unwrap();
    write_old_record(tmp.path(), b"new firmware", false);

    let p = provider(&nv, tmp.path(), activator, true);
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
    assert_eq!(installed(&p), None);
    assert_eq!(nv_state(&nv).unwrap().0, 1, "NV untouched");
}

/// The same upgrade where the old upload left the live bank's listed
/// payloads intact: the live record stays.
#[test]
fn an_old_layout_record_beside_an_intact_live_bank_keeps_the_record() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    drop(p);
    write_old_record(tmp.path(), b"new firmware", false);

    let p = provider(&nv, tmp.path(), activator, true);
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
}

/// An old-layout prepared update — sealed into the live bank, never
/// activated (its gen is above NV's) — is no installed record either.
#[test]
fn an_old_layout_prepared_update_in_the_live_bank_reads_not_installed() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    // What the old code left: the new update sealed into the live bank.
    stage(&p, &nv, b"new firmware");
    drop(p);
    let set = set_dir(tmp.path());
    let live = set.join(bank_dir_name(Bank::A));
    std::fs::remove_dir_all(&live).unwrap();
    std::fs::rename(set.join("pending"), &live).unwrap();
    write_old_record(tmp.path(), b"new firmware", true);

    let p = provider(&nv, tmp.path(), activator, true);
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
    assert_eq!(installed(&p), None);
}

// --- Provider: A/B unchanged ------------------------------------------------

/// An A/B provider stages and seals in its idle bank, activates it there and
/// never creates `pending/`; `promote` is a no-op.
#[test]
fn an_ab_provider_stages_in_its_idle_bank_as_before() {
    use std::io::Write;
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), false);
    assert_eq!(p.target_bank(), Bank::B);
    p.prune_target(Bank::B, &[]).unwrap();
    let mut sink = p.open_payload_writer(Bank::B, PART).unwrap();
    sink.write_all(b"b firmware").unwrap();
    sink.flush().unwrap();
    drop(sink);
    p.seal(
        Bank::B,
        FirmwareIdentity::default(),
        1,
        &[RequiredPart {
            name: PART.into(),
            size: 10,
            sha256: sha(b"b firmware"),
        }],
    )
    .unwrap();
    let set = set_dir(tmp.path());
    assert_eq!(manifest_gen(&set.join(bank_dir_name(Bank::B))), Some(1));
    p.activate(Bank::B).unwrap();
    p.promote(Bank::B).unwrap();
    assert_eq!(activator.runs()[0].0, set.join(bank_dir_name(Bank::B)));
    assert!(!set.join("pending").exists());
    assert_eq!(p.read_installed(Bank::B).unwrap().gen, 1);
}

// --- Engine: execute, fail, execute again -----------------------------------

/// A firmware manifest that validates to `secver` (no SUIT keys involved).
struct Firmware {
    secver: u32,
}

impl ManifestProvider for Firmware {
    fn validate(&self, _data: &[u8], _min: u32) -> Result<ValidatedFirmware, ManifestError> {
        Ok(ValidatedFirmware {
            component_name: "rt".into(),
            manifest_type: ManifestType::Firmware,
            image_meta: meta(self.secver),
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

fn firmware_envelope(image: &[u8]) -> Vec<u8> {
    let key = keygen::generate_signing_key(keygen::ES256).unwrap();
    ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec!["rt".into(), PART.into()])
        .sequence_number(2)
        .payload_digest(&Sha256::digest(image), image.len() as u64)
        .payload_uri(format!("#{PART}"))
        .build(&key)
        .unwrap()
}

fn stream(data: Vec<u8>) -> PackageStream {
    Box::pin(futures::stream::iter(vec![Ok::<
        bytes::Bytes,
        Box<dyn std::error::Error + Send + Sync>,
    >(bytes::Bytes::from(data))]))
}

fn backend(
    nv: &SharedNv,
    secver: u32,
    provider: Arc<IvdBankProvider<MemBlockDevice>>,
) -> ComponentBackend<MemBlockDevice> {
    ComponentBackend::with_options(
        SET,
        nv.clone(),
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

/// Upload `image` (manifest + payload): the update is prepared.
async fn upload(b: &ComponentBackend<MemBlockDevice>, image: &[u8]) {
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream(firmware_envelope(image)), None)
        .await
        .unwrap();
    b.receive_package_stream(stream(image.to_vec()), None)
        .await
        .unwrap();
}

/// An activator that fails leaves the installed record, NV gen, security
/// floor and fw meta as they were, and is reported apart from a fresh
/// prepared update; a second execute, with no new upload, installs it.
#[tokio::test]
async fn a_failed_activation_changes_nothing_and_a_second_execute_installs() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);

    // First-ever install through the engine.
    let first = backend(&nv, 1, p.clone());
    upload(&first, b"old firmware").await;
    first.finalize_flash().await.unwrap();
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(nv_state(&nv).unwrap().1, 1, "floor raised with the install");
    drop(first);

    let b = backend(&nv, 3, p.clone());
    upload(&b, b"new firmware").await;
    let nv_before = nv_state(&nv);
    activator.set_fail(true);
    b.finalize_flash().await.expect_err("the activator fails");
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(nv_state(&nv), nv_before, "gen, floor and fw meta unchanged");
    assert_eq!(
        b.get_activation_state().await.unwrap().state,
        FlashState::Failed,
        "reported apart from a fresh prepared update"
    );

    activator.set_fail(false);
    b.finalize_flash().await.expect("execute again, no upload");
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    let (gen, floor, secver, _) = nv_state(&nv).unwrap();
    assert_eq!((gen, floor, secver), (2, 3, 3));
    assert_eq!(
        b.get_activation_state().await.unwrap().state,
        FlashState::Activated
    );
    let runs = activator.runs();
    assert_eq!(runs.len(), 3);
    assert!(runs[1..]
        .iter()
        .all(|(dir, payload)| dir.ends_with("pending")
            && payload.as_deref() == Some(&b"new firmware"[..])));
}

/// An abort after a failed activation forgets the update and its failed
/// activation: the live bank stays, the staged parts stay as a part cache.
#[tokio::test]
async fn an_abort_after_a_failed_activation_forgets_it() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);

    let b = backend(&nv, 2, p.clone());
    upload(&b, b"new firmware").await;
    activator.set_fail(true);
    b.finalize_flash().await.expect_err("the activator fails");
    b.abort_flash("t").await.unwrap();

    let rec = p.staging_record(Bank::A).unwrap().expect("part cache kept");
    assert!(!rec.activating && rec.update_id.is_none(), "{rec:?}");
    assert_ne!(
        b.get_activation_state().await.unwrap().state,
        FlashState::Failed
    );
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
}

/// Cut after the activator, before NV: after the restart the update is
/// reported as an activation that did not complete; the client sends the
/// manifest again (no payload — the staged part is kept) and executes.
#[tokio::test]
async fn an_interrupted_activation_resumes_after_a_restart_without_upload() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    let b = backend(&nv, 2, p.clone());
    upload(&b, b"new firmware").await;
    p.activate(Bank::A).unwrap(); // the execute, cut right after its activator
    drop(b);
    drop(p);

    let p = provider(&nv, tmp.path(), activator.clone(), true);
    let b = backend(&nv, 2, p.clone());
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(
        b.get_activation_state().await.unwrap().state,
        FlashState::Failed
    );
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream(firmware_envelope(b"new firmware")), None)
        .await
        .unwrap();
    b.finalize_flash().await.expect("execute, no payload sent");
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
    assert_eq!(nv_state(&nv).unwrap().0, 2);
}

/// A half-staged upload resumes as before: the manifest again, and only the
/// parts not yet staged.
#[tokio::test]
async fn a_half_staged_upload_resumes_after_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    let b = backend(&nv, 2, p.clone());
    upload(&b, b"new firmware").await;
    drop(b);
    drop(p);

    let p = provider(&nv, tmp.path(), activator, true);
    let b = backend(&nv, 2, p.clone());
    b.start_flash().await.unwrap();
    b.receive_package_stream(stream(firmware_envelope(b"new firmware")), None)
        .await
        .unwrap();
    assert_eq!(
        b.get_activation_state().await.unwrap().state,
        FlashState::AwaitingActivation,
        "the kept part completes the update"
    );
    b.finalize_flash().await.unwrap();
    assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
}

/// A package NV would refuse — below the security floor — is refused before
/// its activation: the activator never runs, the bank and NV are as before.
#[tokio::test]
async fn a_package_below_the_security_floor_is_refused_before_its_activator() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 3);
    let runs = activator.runs().len();
    let nv_before = nv_state(&nv);

    let b = backend(&nv, 2, p.clone());
    upload(&b, b"older firmware").await;
    b.finalize_flash().await.expect_err("below the floor");
    assert_eq!(activator.runs().len(), runs, "the activator never ran");
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(nv_state(&nv), nv_before);
    assert!(
        !p.staging_record(Bank::A).unwrap().unwrap().activating,
        "no activation began"
    );
}

/// Restarted with `bank_a.old`, the live bank and `pending/` all present: the
/// live bank is whole, so `bank_a.old` is only a leftover — removed — and
/// `pending/` is judged by the gen rule alone: not promoted while NV has not
/// recorded it, promoted once it has.
#[test]
fn a_leftover_retired_bank_never_promotes_pending_without_the_nv_gen() {
    for recorded in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let nv = make_nv();
        let activator = Arc::new(SwitchActivator::default());
        let p = provider(&nv, tmp.path(), activator.clone(), true);
        install(&p, &nv, b"old firmware", 1);
        stage(&p, &nv, b"new firmware");
        p.activate(Bank::A).unwrap();
        if recorded {
            record_install(&nv, b"new firmware", 2);
        }
        drop(p);
        let set = set_dir(tmp.path());
        std::fs::create_dir_all(set.join("bank_a.old")).unwrap();
        std::fs::write(set.join("bank_a.old").join(PART), b"older firmware").unwrap();

        let p = provider(&nv, tmp.path(), activator, true);
        assert!(!set.join("bank_a.old").exists(), "recorded {recorded}");
        if recorded {
            assert_eq!(installed(&p), Some((2, sha(b"new firmware"))));
            assert!(!set.join("pending").exists());
        } else {
            assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
            assert_eq!(manifest_gen(&set.join("pending")), Some(2));
            assert!(p.staging_record(Bank::A).unwrap().unwrap().activating);
        }
    }
}

/// Poison `nv`'s lock, as a thread that panicked holding it leaves it.
fn poison(nv: &SharedNv) {
    let held = nv.clone();
    let _ = std::thread::spawn(move || {
        let _guard = held.lock().unwrap();
        panic!("poison the NV lock");
    })
    .join();
    assert!(nv.is_poisoned());
}

/// A staged update marked activating while the NV handle is unusable
/// (poisoned): whether NV recorded it cannot be read, so it is neither
/// installed nor discarded — a prune and clearing the mark are refused.
#[test]
fn an_unusable_nv_neither_installs_nor_discards_the_staged_update() {
    let tmp = tempfile::tempdir().unwrap();
    let (p, nv, activator) = cut_at(tmp.path(), Cut::AfterActivator, false);
    drop(p);
    poison(&nv);
    let set = set_dir(tmp.path());
    let p = provider(&nv, tmp.path(), activator, true);
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(manifest_gen(&set.join("pending")), Some(2));
    assert!(p.prune_target(Bank::A, &[]).is_err(), "not replaced");
    let mut cleared = p.staging_record(Bank::A).unwrap().unwrap();
    cleared.activating = false;
    assert!(
        p.write_staging_record(Bank::A, Some(&cleared)).is_err(),
        "the mark is not cleared"
    );
    assert!(p.staging_record(Bank::A).unwrap().unwrap().activating);
    assert_eq!(manifest_gen(&set.join("pending")), Some(2));
}

/// A first install cut after its activator, before NV: NV records nothing
/// for the bank, which is "not recorded" — never "unknown". After the
/// restart it reads `Failed`, and any of the three ways on works: the same
/// manifest again and an execute installs it; a different update replaces
/// it and installs; an abort clears the failure.
#[tokio::test]
async fn a_first_install_cut_before_nv_never_gets_stuck() {
    for way in ["same", "different", "abort"] {
        let tmp = tempfile::tempdir().unwrap();
        let (p, nv, _) = cut_at(tmp.path(), Cut::AfterActivator, true);
        assert_eq!(installed(&p), None, "{way}");
        let b = backend(&nv, 1, p.clone());
        assert_eq!(
            b.get_activation_state().await.unwrap().state,
            FlashState::Failed,
            "{way}"
        );
        match way {
            "same" => {
                b.start_flash().await.unwrap();
                b.receive_package_stream(stream(firmware_envelope(b"new firmware")), None)
                    .await
                    .unwrap();
                b.finalize_flash().await.unwrap();
                assert_eq!(installed(&p), Some((1, sha(b"new firmware"))));
            }
            "different" => {
                upload(&b, b"other firmware").await;
                b.finalize_flash().await.unwrap();
                assert_eq!(installed(&p), Some((1, sha(b"other firmware"))));
            }
            _ => {
                b.start_flash().await.unwrap();
                b.abort_flash("t").await.unwrap();
                assert_ne!(
                    b.get_activation_state().await.unwrap().state,
                    FlashState::Failed
                );
                assert_eq!(installed(&p), None);
            }
        }
        assert_eq!(
            nv_state(&nv).map(|s| s.0),
            (way != "abort").then_some(1),
            "{way}"
        );
    }
}

/// A first install whose activator always fails does not hold the
/// component: a different update is installed after it.
#[tokio::test]
async fn a_first_install_that_always_fails_does_not_block_another_update() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    let b = backend(&nv, 1, p.clone());
    upload(&b, b"bad firmware").await;
    activator.set_fail(true);
    b.finalize_flash().await.expect_err("the activator fails");
    b.finalize_flash().await.expect_err("and again");
    assert_eq!(nv_state(&nv), None);

    activator.set_fail(false);
    upload(&b, b"good firmware").await;
    b.finalize_flash().await.unwrap();
    assert_eq!(installed(&p), Some((1, sha(b"good firmware"))));
    assert_eq!(nv_state(&nv).unwrap().0, 1);
}

/// A staged update marked activating whose sealed gen is below NV's (NV
/// moved on past it): stale. The restart neither installs nor discards it,
/// an execute of it is refused (it would install at a gen NV does not
/// hold), and a new manifest replaces it.
#[test]
fn a_stale_staged_update_is_never_installed_and_a_new_manifest_replaces_it() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    stage(&p, &nv, b"new firmware");
    p.activate(Bank::A).unwrap();
    record_install(&nv, b"x", 2);
    record_install(&nv, b"y", 2);
    drop(p);

    let set = set_dir(tmp.path());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
    assert_eq!(manifest_gen(&set.join("pending")), Some(2));
    let runs = activator.runs().len();
    let err = p.activate(Bank::A).expect_err("stale");
    assert!(err.to_string().contains("stale"), "{err}");
    assert_eq!(activator.runs().len(), runs, "the activator never ran");

    let gen = stage(&p, &nv, b"newer firmware");
    assert_eq!(gen, 4);
    p.activate(Bank::A).unwrap();
    record_install(&nv, b"newer firmware", 2);
    p.promote(Bank::A).unwrap();
    assert_eq!(installed(&p), Some((4, sha(b"newer firmware"))));
}

/// An old-layout record beside an intact live bank whose gen NV cannot
/// vouch for (NV recreated, no fw meta): the staging record goes, the live
/// record is kept.
#[test]
fn an_old_layout_record_with_an_unknown_nv_gen_keeps_the_live_record() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    drop(p);
    write_old_record(tmp.path(), b"new firmware", false);

    let fresh_nv = make_nv();
    let p = provider(&fresh_nv, tmp.path(), activator, true);
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
    assert_eq!(installed(&p), Some((1, sha(b"old firmware"))));
}

/// The same with the live bank's payload changed: the record is untrue
/// whatever NV says — removed.
#[test]
fn an_old_layout_record_over_a_changed_payload_is_removed_even_with_an_unknown_nv_gen() {
    let tmp = tempfile::tempdir().unwrap();
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp.path(), activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    drop(p);
    let live = set_dir(tmp.path()).join(bank_dir_name(Bank::A));
    std::fs::remove_file(live.join(PART)).unwrap();
    write_old_record(tmp.path(), b"new firmware", false);

    let p = provider(&make_nv(), tmp.path(), activator, true);
    assert_eq!(p.staging_record(Bank::A).unwrap(), None);
    assert_eq!(installed(&p), None);
}

/// Install `old` (gen 1), stage `new` (sealed gen 2) and fail its activator
/// (the record stays marked), then disable the live bank as the disable
/// path does: the sentinel at gen 2 into the live bank, then — unless
/// `cut_before_nv` — NV ratcheted to gen 2.
fn disable_after_a_failed_activation(
    tmp: &Path,
    cut_before_nv: bool,
) -> (SharedNv, Arc<SwitchActivator>) {
    let nv = make_nv();
    let activator = Arc::new(SwitchActivator::default());
    let p = provider(&nv, tmp, activator.clone(), true);
    install(&p, &nv, b"old firmware", 1);
    stage(&p, &nv, b"new firmware");
    activator.set_fail(true);
    p.activate(Bank::A).expect_err("the activator fails");
    activator.set_fail(false);
    p.write_disabled_record(Bank::A, 2).unwrap();
    if !cut_before_nv {
        let mut nv = nv.lock().unwrap();
        let mut meta = nv.read_fw_meta(SET, Bank::A).unwrap();
        meta.gen = 2;
        nv.write_fw_meta(SET, Bank::A, &mut meta).unwrap();
    }
    (nv, activator)
}

/// What the disable left: the live bank's sentinel at gen 2 and its old
/// payload, untouched.
fn assert_disable_intact(p: &IvdBankProvider<MemBlockDevice>, tmp: &Path, what: &str) {
    assert_eq!(p.disabled_record(Bank::A).unwrap(), Some(2), "{what}");
    let live = set_dir(tmp).join(bank_dir_name(Bank::A));
    assert_eq!(
        std::fs::read(live.join(PART)).unwrap(),
        b"old firmware",
        "{what}"
    );
}

/// A disable that ratchets NV to the gen a failed update was sealed at does
/// not make NV record that update: it is never promoted over the live bank
/// and its sentinel — not at restart, not by a new manifest, not by an
/// abort. It stays staged, marked, until replaced.
#[test]
fn a_disable_after_a_failed_activation_never_promotes_it() {
    for way in ["restart", "new manifest", "abort"] {
        let tmp = tempfile::tempdir().unwrap();
        let (nv, activator) = disable_after_a_failed_activation(tmp.path(), false);
        let p = provider(&nv, tmp.path(), activator, true);
        assert_disable_intact(&p, tmp.path(), way);
        let set = set_dir(tmp.path());
        match way {
            "restart" => {
                assert_eq!(manifest_gen(&set.join("pending")), Some(2));
                assert!(p.staging_record(Bank::A).unwrap().unwrap().activating);
                assert!(p.activate(Bank::A).is_err(), "stale: never activated");
            }
            "new manifest" => p.prune_target(Bank::A, &[]).unwrap(),
            _ => {
                let mut cleared = p.staging_record(Bank::A).unwrap().unwrap();
                cleared.activating = false;
                p.write_staging_record(Bank::A, Some(&cleared)).unwrap();
            }
        }
        assert_disable_intact(&p, tmp.path(), way);
        assert_eq!(nv_state(&nv).unwrap().0, 2, "{way}");
    }
}

/// The disable cut between its sentinel and its NV ratchet, a failed update
/// staged: NV stays below the staged gen — not promoted at restart or by a
/// new manifest; the sentinel is intact.
#[test]
fn a_disable_cut_before_its_nv_ratchet_never_promotes_a_failed_update() {
    let tmp = tempfile::tempdir().unwrap();
    let (nv, activator) = disable_after_a_failed_activation(tmp.path(), true);
    let p = provider(&nv, tmp.path(), activator, true);
    assert_disable_intact(&p, tmp.path(), "restart");
    assert_eq!(manifest_gen(&set_dir(tmp.path()).join("pending")), Some(2));
    p.prune_target(Bank::A, &[]).unwrap();
    assert_disable_intact(&p, tmp.path(), "new manifest");
    assert_eq!(nv_state(&nv).unwrap().0, 1);
}
