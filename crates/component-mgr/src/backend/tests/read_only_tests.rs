// ===========================================================================
// A read-only component (`ComponentConfig::updates == false`): its bank is
// read as any other, and no request changes it — every entry point refuses
// `NotSupported` with the storage dir, NV and boot vector byte-identical.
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

/// Every request that could change `b` — the SOVD update lifecycle, the data
/// write and fault clear, the backend's own upload and session entry points
/// and the `Component` view's install pipeline — is refused `NotSupported`.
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
    refused(
        "ecu_reset",
        DiagnosticBackend::ecu_reset(d, 1).await.map(drop),
    );
    refused(
        "ecu_reset_outcome",
        DiagnosticBackend::ecu_reset_outcome(d, 1).await.map(drop),
    );
    refused(
        "write_data",
        DiagnosticBackend::write_data(d, "runtime_0100", b"x").await,
    );
    refused(
        "clear_faults",
        DiagnosticBackend::clear_faults(d, None).await.map(drop),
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
    refused_by_component(
        "write_did",
        c.write_did(0x0100, DidKind::Runtime, b"x").await,
    );
    refused_by_component("clear_dtcs", c.clear_dtcs(None).await.map(drop));
    refused_by_component("restart", c.restart().await);
}

/// What `b` states about itself: no update, data write, fault clear or
/// restart; `x-ota-update-mode` says it is not updatable; idle; no update held.
async fn states_read_only<D: BlockDevice + Send + Sync + 'static>(b: &Arc<ComponentBackend<D>>) {
    let d: &ComponentBackend<D> = b;
    let caps = DiagnosticBackend::capabilities(d);
    assert!(caps.read_data && caps.faults);
    assert!(!caps.software_update && !caps.write_data && !caps.clear_faults);
    assert!(!DiagnosticBackend::supports_restart(d));

    let c = ComponentAdapter::new(b.clone());
    let caps = c.capabilities();
    assert!(caps.flash.is_none(), "no flash capability");
    assert!(!caps.lifecycle.as_ref().unwrap().restartable);
    assert!(caps.did_store && caps.dtcs && !caps.clear_dtcs);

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
