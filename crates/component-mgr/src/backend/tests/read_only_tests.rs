// ===========================================================================
// A read-only component (`ComponentConfig::updates == false`): its bank is
// read as any other — a pure read, finishing nothing the owner left — and no
// software-update request changes it: every update entry point refuses
// `NotSupported` with the storage dir, NV and boot vector byte-identical.
// Its diagnostics (data write, fault clear, restart) are those of any
// component.
// ===========================================================================
use super::super::*;
use super::in_place_tests::{manifest_for, push_manifest, Canned, Node, SECVER, VM1_PARTS};
use super::single_bank_steps_tests::{cut_at, upload, Firmware, FlakyDev, Rig, PART, SET};
use crate::bank_provider::{IvdBankProvider, Step};
use crate::bank_spec::BankSetSpec;
use crate::component_adapter::ComponentAdapter;
use machine_mgr::bank_provider::BankProvider;
use machine_mgr::{Component as _, DidKind, FlashId, MachineError};
use nv_store::block::MemBlockDevice;
use nv_store::slots;
use std::path::Path;

/// Every entry under `dir` by path relative to it — a dir as an empty entry,
/// a file with its bytes. A missing dir is empty.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            if path.is_dir() {
                out.insert(rel, None);
                walk(root, &path, out);
            } else {
                out.insert(rel, Some(std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// The whole NV device.
fn nv_raw<D: BlockDevice>(nv: &Mutex<NvStore<D>>) -> Vec<u8> {
    let nv = nv.lock().unwrap();
    let mut buf = vec![0u8; nv.device().size() as usize];
    nv.device().read(0, &mut buf).unwrap();
    buf
}

fn stream_of(data: &[u8]) -> PackageStream {
    let data = bytes::Bytes::copy_from_slice(data);
    Box::pin(futures::stream::iter(vec![Ok::<
        bytes::Bytes,
        Box<dyn std::error::Error + Send + Sync>,
    >(data)]))
}

fn refused(what: &str, res: BackendResult<()>) {
    assert!(
        matches!(res, Err(BackendError::NotSupported(_))),
        "{what}: {res:?}"
    );
}

fn refused_by_component(what: &str, res: Result<(), MachineError>) {
    assert!(
        matches!(res, Err(MachineError::NotSupported(_))),
        "{what}: {res:?}"
    );
}

/// Every software-update request — the SOVD update lifecycle, the backend's
/// own upload and session entry points and the `Component` view's install
/// pipeline — is refused `NotSupported`.
/// `manifest` is one the component would otherwise accept.
async fn every_entry_point_is_refused<D: BlockDevice + Send + Sync + 'static>(
    b: &Arc<ComponentBackend<D>>,
    manifest: &[u8],
) {
    let d: &ComponentBackend<D> = b;
    refused(
        "note_update_id",
        DiagnosticBackend::note_update_id(d, "u-ro").await,
    );
    refused(
        "start_flash",
        DiagnosticBackend::start_flash(d).await.map(drop),
    );
    refused(
        "receive_package",
        DiagnosticBackend::receive_package(d, manifest)
            .await
            .map(drop),
    );
    refused(
        "receive_package_stream",
        DiagnosticBackend::receive_package_stream(d, stream_of(manifest), None)
            .await
            .map(drop),
    );
    for part in ["manifest", "rootfs.img"] {
        refused(
            part,
            DiagnosticBackend::receive_package_part(d, part, stream_of(manifest), None)
                .await
                .map(drop),
        );
    }
    refused("finalize_flash", DiagnosticBackend::finalize_flash(d).await);
    refused("validate", DiagnosticBackend::validate(d).await);
    refused("invalidate", DiagnosticBackend::invalidate(d).await);
    refused("activate", DiagnosticBackend::activate(d).await);
    refused("commit_flash", DiagnosticBackend::commit_flash(d).await);
    refused("rollback_flash", DiagnosticBackend::rollback_flash(d).await);
    refused("abort_flash", DiagnosticBackend::abort_flash(d, "1").await);
    refused(
        "delete_package",
        DiagnosticBackend::delete_package(d, "1").await,
    );

    refused("ensure_flash_can_start", d.ensure_flash_can_start());
    refused("receive_manifest", d.receive_manifest(manifest).map(drop));
    refused(
        "receive_payload_stream",
        d.receive_payload_stream(stream_of(b"payload"), Some("rootfs.img"))
            .await
            .map(drop),
    );
    refused(
        "start_flash_multi",
        d.start_flash_multi("1", &HashMap::new()).map(drop),
    );
    refused("abort_session", d.abort_session());
    refused("preflight_commit", d.preflight_commit());

    let c = ComponentAdapter::new(b.clone());
    let id = FlashId::new("1");
    refused_by_component("start_install", c.start_install().await.map(drop));
    refused_by_component("authorize_install", c.authorize_install().await);
    refused_by_component(
        "upload_envelope",
        c.upload_envelope(&id, stream_of(manifest)).await.map(drop),
    );
    refused_by_component("finalize_install", c.finalize_install(&id).await);
    refused_by_component("preflight_commit", c.preflight_commit().await);
    refused_by_component("commit_install", c.commit_install(&id).await);
    refused_by_component("rollback_install", c.rollback_install(&id).await);
    refused_by_component("abort_install", c.abort_install(&id).await);
}

/// What `b` states about itself: no software update, its diagnostics as any
/// component's; `x-ota-update-mode` says it is not updatable; idle; no update
/// held.
async fn states_read_only<D: BlockDevice + Send + Sync + 'static>(b: &Arc<ComponentBackend<D>>) {
    let d: &ComponentBackend<D> = b;
    let caps = DiagnosticBackend::capabilities(d);
    assert!(!caps.software_update);
    assert!(caps.read_data && caps.write_data && caps.faults && caps.clear_faults);

    let c = ComponentAdapter::new(b.clone());
    let caps = c.capabilities();
    assert!(caps.flash.is_none(), "no flash capability");
    assert!(caps.lifecycle.as_ref().unwrap().restartable);
    assert!(caps.did_store && caps.dtcs && caps.clear_dtcs);

    let mode = DiagnosticBackend::read_data(d, &[UPDATE_MODE_PARAM_ID.to_string()])
        .await
        .unwrap()
        .remove(0)
        .value;
    assert_eq!(mode["updatable"], false, "{mode}");
    assert_eq!(mode["supports_rollback"], false, "{mode}");
    assert_eq!(mode["reset_kind"], "none", "{mode}");
    assert_eq!(mode["rename_in_place"], false, "{mode}");

    let st = DiagnosticBackend::get_activation_state(d).await.unwrap();
    assert_eq!(st.state, FlashState::Complete);
    assert!(!st.supports_rollback);
    assert_eq!(st.reset_kind, sovd_core::ResetKind::None);
    assert!(DiagnosticBackend::held_updates(d).await.unwrap().is_empty());
}

/// The served `x-ota-installed-manifest`.
async fn installed_manifest<D: BlockDevice + Send + 'static>(
    b: &ComponentBackend<D>,
) -> serde_json::Value {
    DiagnosticBackend::read_data(b, &[INSTALLED_MANIFEST_PARAM_ID.to_string()])
        .await
        .unwrap()
        .remove(0)
        .value
}

/// vm1 read-only on `node`: its A/B bank through a read-only provider on the
/// node's boot vector, as the factory builds it.
fn read_only_vm1(node: &Node) -> Arc<ComponentBackend<MemBlockDevice>> {
    let provider = IvdBankProvider::read_only(
        node.nv.clone(),
        slots::VM1,
        false,
        Some(node.images()),
        "vm1".into(),
        Some(node.hsm.clone()),
        Some(node.selector.clone()),
    )
    .with_component_id("vm1");
    Arc::new(
        ComponentBackend::with_options(
            slots::VM1,
            node.nv.clone(),
            Arc::new(Canned {
                secver: SECVER,
                release: "3.0",
            }),
            ComponentConfig {
                updates: false,
                ..ComponentConfig::default()
            },
            None,
            Some(node.images()),
            Some(node.hsm.clone()),
        )
        .with_id("vm1".into())
        .with_bank_spec(BankSetSpec {
            dir_name: "vm1".into(),
        })
        .with_hsm_crypto(node.crypto.clone())
        .with_node_coordinator(node.coord.clone())
        .with_bank_provider(Arc::new(provider)),
    )
}

/// The installed manifest an updatable vm1 wrote — a rename, committed — is
/// served the same by the read-only one; every request that could change it
/// is refused, and its bank dirs, NV and the boot vector are unchanged.
#[tokio::test]
async fn an_ab_read_only_component_serves_its_bank_and_changes_nothing() {
    let node = Node::new("read-only-ab");
    let owner = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    push_manifest(&owner, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    DiagnosticBackend::finalize_flash(&*owner).await.unwrap();
    DiagnosticBackend::commit_flash(&*owner).await.unwrap();
    let served = installed_manifest(&owner).await;
    drop(owner);

    let vm1_dir = node.images().join("vm1");
    let (dir_before, nv_before, selector_before) =
        (tree(&vm1_dir), node.nv_bytes(), node.selector_state());

    let ro = read_only_vm1(&node);
    assert_eq!(installed_manifest(&*ro).await, served);
    assert_eq!(
        ro.serving_release_version().unwrap().as_deref(),
        Some("2.0")
    );

    every_entry_point_is_refused(&ro, &manifest_for("vm1", VM1_PARTS)).await;
    states_read_only(&ro).await;

    assert_eq!(tree(&vm1_dir), dir_before);
    assert_eq!(node.nv_bytes(), nv_before);
    assert_eq!(node.selector_state(), selector_before);
    assert_eq!(installed_manifest(&*ro).await, served);
}

/// A node verdict over a read-only vm1 and an updatable vm2 on trial acts on
/// vm2 alone and skips vm1 without an error; vm1 never joins the node's
/// update transaction, and its bank dirs do not change.
async fn verdict_skips_the_read_only_component(tag: &str, verdict: crate::sovd::routes::Verdict) {
    let mut node = Node::new(tag);
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"vm2 rootfs")]),
    )
    .await;
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();
    drop(vm2);
    node.restart();

    let comps: Vec<Arc<dyn machine_mgr::Component>> = [
        read_only_vm1(&node),
        node.backend(slots::VM2, "vm2", SECVER, "5.0"),
    ]
    .into_iter()
    .map(|b| Arc::new(ComponentAdapter::new(b)) as _)
    .collect();
    assert_eq!(
        node.coord.node_update_state().components,
        vec!["vm2".to_string()],
        "the read-only component is no member"
    );
    let vm1_before = tree(&node.images().join("vm1"));

    let out = crate::sovd::routes::run_verdict(
        &comps,
        verdict,
        sovd_api::Tree::V1,
        &sovd_api::AppState::new(HashMap::new()),
        Some(&node.selector),
    )
    .await;

    assert!(out.errors.is_empty(), "{:?}", out.errors);
    assert_eq!(out.acted, vec!["vm2".to_string()]);
    assert!(
        out.skipped.contains(&"vm1".to_string()),
        "{:?}",
        out.skipped
    );
    let vm2 = crate::ota::status(&node.nv.lock().unwrap(), slots::VM2).unwrap();
    let expected = match verdict {
        crate::sovd::routes::Verdict::Commit => Bank::B,
        crate::sovd::routes::Verdict::Rollback => Bank::A,
    };
    assert_eq!((vm2.active_bank, vm2.committed), (expected, true));
    assert_eq!(tree(&node.images().join("vm1")), vm1_before);
}

#[tokio::test]
async fn a_node_commit_skips_a_read_only_component() {
    verdict_skips_the_read_only_component("read-only-commit", crate::sovd::routes::Verdict::Commit)
        .await;
}

#[tokio::test]
async fn a_node_rollback_skips_a_read_only_component() {
    verdict_skips_the_read_only_component(
        "read-only-rollback",
        crate::sovd::routes::Verdict::Rollback,
    )
    .await;
}

/// rt read-only on `rig`, built as `with_options` builds its own provider:
/// the read-only default (no injected provider).
fn read_only_rt(rig: &Rig) -> Arc<ComponentBackend<FlakyDev>> {
    Arc::new(
        ComponentBackend::with_options(
            SET,
            rig.nv.clone(),
            Arc::new(Firmware { secver: 2 }),
            ComponentConfig {
                supports_rollback: false,
                single_bank: true,
                entity_type: "rt".into(),
                updates: false,
                ..ComponentConfig::default()
            },
            None,
            Some(rig.tmp.path().join("images")),
            None,
        )
        .with_id("rt".to_string())
        .with_bank_spec(BankSetSpec {
            dir_name: "rt".into(),
        }),
    )
}

/// A single-bank install by the owning (updatable) provider is served the
/// same by the read-only one; every request that could change it is refused
/// and its set dir and NV are unchanged.
#[tokio::test]
async fn a_single_bank_read_only_component_serves_its_bank_and_changes_nothing() {
    let rig = Rig::new();
    rig.install(b"firmware v1", 1).await;
    let owner = rig.backend(1, rig.provider(None));
    let served = installed_manifest(&owner).await;
    drop(owner);

    let (dir_before, nv_before) = (tree(&rig.set()), nv_raw(&rig.nv));

    let ro = read_only_rt(&rig);
    assert_eq!(installed_manifest(&*ro).await, served);

    every_entry_point_is_refused(&ro, &manifest_for("rt", &[(PART, b"firmware v2")])).await;
    states_read_only(&ro).await;

    assert_eq!(tree(&rig.set()), dir_before);
    assert_eq!(nv_raw(&rig.nv), nv_before);
}

/// The owning profile's activation was cut after its NV record: `pending/`
/// and a staging record marked activating are left. Building the read-only
/// component (and a read-only provider) over them changes nothing — the
/// owner's start-up recovery, which an updatable provider runs at
/// construction, finishes that promotion — and it reports idle, holding
/// nothing, serving the live bank.
#[tokio::test]
async fn building_a_read_only_component_leaves_the_owners_staged_update_alone() {
    let rig = Rig::new();
    rig.install(b"firmware v1", 1).await;
    let owner = rig.backend(2, rig.provider(Some(cut_at(Step::Promoting, 1))));
    upload(&owner, b"firmware v2").await;
    DiagnosticBackend::finalize_flash(&owner)
        .await
        .expect_err("cut");
    let served = installed_manifest(&owner).await;
    drop(owner);
    assert!(rig.set().join("pending").is_dir());

    let (dir_before, nv_before) = (tree(&rig.set()), nv_raw(&rig.nv));
    let p = IvdBankProvider::read_only(
        rig.nv.clone(),
        SET,
        true,
        Some(rig.tmp.path().join("images")),
        "rt".into(),
        None,
        None,
    );
    assert!(p.staging_record(Bank::A).unwrap().unwrap().activating);
    let ro = read_only_rt(&rig);
    assert_eq!(tree(&rig.set()), dir_before);
    assert_eq!(nv_raw(&rig.nv), nv_before);

    states_read_only(&ro).await;
    assert_eq!(installed_manifest(&*ro).await, served);
    assert_eq!(tree(&rig.set()), dir_before);

    // The owner's next start settles it.
    drop(rig.provider(None));
    assert!(!rig.set().join("pending").exists());
}

/// The update state of `set` in NV: its boot state, both banks' fw_meta (gen,
/// security floor) and the update session.
fn update_state<D: BlockDevice>(nv: &Mutex<NvStore<D>>, set: BankSet) -> String {
    let nv = nv.lock().unwrap();
    format!(
        "{:?}",
        (
            nv.read_boot_state(),
            nv.read_fw_meta(set, Bank::A),
            nv.read_fw_meta(set, Bank::B),
            nv.read_update_session(),
        )
    )
}

/// Drive `b`'s diagnostics — a data write and a fault clear through the SOVD
/// backend and the `Component` view, the restart — and render what each
/// returned, with what it states about them.
async fn diagnostics(b: &Arc<ComponentBackend<MemBlockDevice>>) -> String {
    let d: &ComponentBackend<MemBlockDevice> = b;
    let c = ComponentAdapter::new(b.clone());
    let caps = DiagnosticBackend::capabilities(d);
    let stated = (
        caps.write_data,
        caps.clear_faults,
        DiagnosticBackend::supports_restart(d),
        c.capabilities().clear_dtcs,
        c.capabilities().lifecycle.as_ref().map(|l| l.restartable),
    );
    let wrote = DiagnosticBackend::write_data(d, "runtime_0100", b"x").await;
    let read = c.read_did(0x0100, DidKind::Runtime).await;
    let cleared = DiagnosticBackend::clear_faults(d, None)
        .await
        .map(|r| r.cleared_count);
    let wrote_did = c.write_did(0x0101, DidKind::Runtime, b"y").await;
    let did = c.read_did(0x0101, DidKind::Runtime).await;
    let cleared_dtcs = c.clear_dtcs(None).await.map(|r| r.cleared_count);
    let restarted = c.restart().await;
    format!("{stated:?} {wrote:?} {read:?} {cleared:?} {wrote_did:?} {did:?} {cleared_dtcs:?} {restarted:?}")
}

/// `updates: false` governs software update only: a read-only vm1 takes a
/// data write, a fault clear and a restart exactly as an updatable one does,
/// and none of them touches the slot's update state in NV.
#[tokio::test]
async fn a_read_only_component_takes_data_writes_and_fault_clears_as_an_updatable_one() {
    let updatable = {
        let node = Node::new("read-only-diag-updatable");
        diagnostics(&node.backend(slots::VM1, "vm1", SECVER, "1.0")).await
    };

    let node = Node::new("read-only-diag");
    let (before, selector_before) = (update_state(&node.nv, slots::VM1), node.selector_state());
    let got = diagnostics(&read_only_vm1(&node)).await;

    assert_eq!(got, updatable);
    assert!(!got.contains("Err"), "{got}");
    assert_eq!(update_state(&node.nv, slots::VM1), before);
    assert_eq!(node.selector_state(), selector_before);
}

/// The owner's in-place commit cut between its two renames (the staged
/// manifest renamed over the live one, the staged signature not yet): the
/// read-only component serves the committed record those files form — what
/// the owner serves once it finishes the commit — and its reads rename
/// nothing.
#[tokio::test]
async fn a_read_only_read_of_an_in_place_commit_cut_between_its_renames_finishes_nothing() {
    let node = Node::new("read-only-cut-commit");
    let owner = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    push_manifest(&owner, "u-rename", manifest_for("vm1", VM1_PARTS)).await;
    DiagnosticBackend::finalize_flash(&*owner).await.unwrap();
    drop(owner);
    let bank = node.images().join("vm1/bank_a");
    std::fs::rename(
        bank.join(hsm::ivd::IVD_STAGED_MANIFEST_FILE),
        bank.join(hsm::ivd::IVD_MANIFEST_FILE),
    )
    .unwrap();
    assert!(bank.join(hsm::ivd::IVD_STAGED_SIGNATURE_FILE).exists());

    let before = tree(&node.images());
    let ro = read_only_vm1(&node);
    let served = installed_manifest(&*ro).await;
    let banks = ComponentAdapter::new(ro.clone()).banks().unwrap();
    assert!(banks.active.sealed);
    assert_eq!(
        ro.serving_release_version().unwrap().as_deref(),
        Some("2.0")
    );
    assert_eq!(tree(&node.images()), before, "a read renames nothing");

    // The owner's read finishes the commit and serves the same record.
    let owner = node.backend(slots::VM1, "vm1", SECVER, "2.0");
    assert_eq!(installed_manifest(&*owner).await, served);
    assert!(!bank.join(hsm::ivd::IVD_STAGED_SIGNATURE_FILE).exists());
}

/// The owner's single-bank promotion cut after it retired the live bank
/// (`bank_a.old` present, no `bank_a`): the read-only component reads
/// `NotInstalled` and touches nothing; the owner's next start settles it.
#[tokio::test]
async fn a_read_only_read_while_the_owner_is_mid_promotion_is_not_installed_and_touches_nothing() {
    let rig = Rig::new();
    rig.install(b"firmware v1", 1).await;
    let owner = rig.backend(2, rig.provider(Some(cut_at(Step::Retired, 1))));
    upload(&owner, b"firmware v2").await;
    DiagnosticBackend::finalize_flash(&owner)
        .await
        .expect_err("cut");
    drop(owner);
    assert!(rig.set().join("bank_a.old").is_dir());
    assert!(!rig.set().join("bank_a").exists());

    let (dir_before, nv_before) = (tree(&rig.set()), nv_raw(&rig.nv));
    let p = IvdBankProvider::read_only(
        rig.nv.clone(),
        SET,
        true,
        Some(rig.tmp.path().join("images")),
        "rt".into(),
        None,
        None,
    );
    assert!(matches!(
        p.read_installed(Bank::A),
        Err(machine_mgr::bank_provider::BankError::NotInstalled)
    ));
    let _ = p.banks();
    let ro = read_only_rt(&rig);
    let _ = DiagnosticBackend::read_data(&*ro, &[INSTALLED_MANIFEST_PARAM_ID.to_string()]).await;
    states_read_only(&ro).await;
    assert_eq!(tree(&rig.set()), dir_before);
    assert_eq!(nv_raw(&rig.nv), nv_before);

    drop(rig.provider(None));
    assert!(rig.set().join("bank_a").is_dir());
    assert!(!rig.set().join("bank_a.old").exists());
}

/// No storage dir at all: the read-only component reads `NotInstalled` and
/// creates nothing.
#[tokio::test]
async fn a_read_only_component_without_its_storage_dir_is_not_installed_and_creates_nothing() {
    let rig = Rig::new();
    let images = rig.tmp.path().join("images");
    assert!(!images.exists());
    let before = tree(rig.tmp.path());

    let p = IvdBankProvider::read_only(
        rig.nv.clone(),
        SET,
        true,
        Some(images.clone()),
        "rt".into(),
        None,
        None,
    );
    assert!(matches!(
        p.read_installed(Bank::A),
        Err(machine_mgr::bank_provider::BankError::NotInstalled)
    ));
    let _ = p.banks();
    let ro = read_only_rt(&rig);
    let _ = DiagnosticBackend::read_data(&*ro, &[INSTALLED_MANIFEST_PARAM_ID.to_string()]).await;
    states_read_only(&ro).await;

    assert!(!images.exists());
    assert_eq!(tree(rig.tmp.path()), before);
}

/// The shared boot vector shows vm1 on trial (its owner armed it): the
/// read-only vm1 reports that trial as the node runs it, but it is no member
/// of this node's update transaction — it owes this profile no reboot and
/// does not count as on trial for its gate — so an updatable vm2 still
/// flashes.
#[tokio::test]
async fn an_updatable_sibling_flashes_while_the_read_only_components_row_is_on_trial() {
    let node = Node::new("read-only-sibling");
    {
        let mut g = node.selector.write().unwrap();
        g.stage("vm1", Bank::B, BTreeMap::new());
        assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        assert!(g.component_in_trial("vm1"));
    }

    let ro = ComponentAdapter::new(read_only_vm1(&node));
    assert!(
        ro.banks().unwrap().in_trial,
        "the node's trial, as it stands"
    );
    let vm2 = node.backend(slots::VM2, "vm2", SECVER, "5.0");
    let _vm2 = ComponentAdapter::new(vm2.clone());
    assert!(node.coord.in_trial_labels().is_empty());
    assert!(node.coord.pending_reset_labels().is_empty());

    push_manifest(
        &vm2,
        "u-vm2",
        manifest_for("vm2", &[("rootfs.img", b"vm2 rootfs")]),
    )
    .await;
    DiagnosticBackend::finalize_flash(&*vm2).await.unwrap();
    assert_eq!(node.coord.in_trial_labels(), vec!["vm2".to_string()]);
}
