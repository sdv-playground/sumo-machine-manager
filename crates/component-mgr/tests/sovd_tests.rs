//! Integration tests for ComponentBackend via sovd-api.
//!
//! These test the full HTTP flow through sovd-api's router, ensuring
//! our DiagnosticBackend implementation works correctly with the
//! standard SOVD REST API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(feature = "legacy-tree")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
#[cfg(feature = "legacy-tree")]
use http_body_util::BodyExt;
use tower::ServiceExt;

use machine_mgr::bank_provider::BankProvider;
#[cfg(feature = "legacy-tree")]
use machine_mgr::node_update::NodeCoordinator;
use machine_mgr::system_bank_state::{boot_id_digest, SelectorStore};
#[cfg(feature = "legacy-tree")]
use machine_mgr::ImageEntry;
#[cfg(feature = "legacy-tree")]
use machine_mgr::{DeactivateError, DeactivateOutcome, Deactivator};
use machine_mgr::{
    EntityInfo, FileSelectorStore, InMemorySelectorStore, MachineRegistry, SharedSystemBankState,
    SystemBankManager, TestSigner,
};
use nv_store::block::MemBlockDevice;
use nv_store::slots;
use nv_store::store::{NvStore, MIN_NV_DEVICE_SIZE};
use nv_store::types::*;

use sovd_core::DiagnosticBackend;
#[cfg(feature = "legacy-tree")]
use sovd_core::FlashState;

use component_mgr::backend::{ComponentBackend, ComponentConfig};
use component_mgr::bank_provider::IvdBankProvider;
use component_mgr::component_adapter::ComponentAdapter;
use component_mgr::manifest_provider::ManifestProvider;
use component_mgr::suit_provider::SuitProvider;

use sumo_crypto::{CryptoBackend, RustCryptoBackend};
use sumo_offboard::keygen;
use sumo_offboard::ImageManifestBuilder;

// --- Test helpers ---

/// A fresh client update id. SOVDd refuses a registration without one, and
/// the id is the catalog key, so two registrations in one router never share it.
#[cfg(feature = "legacy-tree")]
fn next_update_id() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("upd-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

struct TestKeys {
    signing_key: sumo_offboard::CoseKey,
    trust_anchor: Vec<u8>,
}

fn generate_test_keys() -> TestKeys {
    let signing_key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let trust_anchor = signing_key.public_key_bytes();
    TestKeys {
        signing_key,
        trust_anchor,
    }
}

fn make_test_suit_envelope(keys: &TestKeys, component: &str, seq: u64, image: &[u8]) -> Vec<u8> {
    let crypto = RustCryptoBackend::new();
    let digest = crypto.sha256(image);
    ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec![component.to_string()])
        .sequence_number(seq)
        .payload_digest(&digest, image.len() as u64)
        .payload_uri("#firmware".to_string())
        .integrated_payload("#firmware".to_string(), image.to_vec())
        .build(&keys.signing_key)
        .unwrap()
}

/// Like `make_test_suit_envelope`, but sets the SUIT text fields
/// (model name, version, description) so the `/updates` catalog detail
/// (`describe_update_package`) has something to enrich from.
#[cfg(feature = "legacy-tree")]
fn make_test_suit_envelope_with_text(
    keys: &TestKeys,
    component: &str,
    seq: u64,
    image: &[u8],
    model_name: &str,
    version: &str,
    description: &str,
) -> Vec<u8> {
    let crypto = RustCryptoBackend::new();
    let digest = crypto.sha256(image);
    ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec![component.to_string()])
        .sequence_number(seq)
        .payload_digest(&digest, image.len() as u64)
        .payload_uri("#firmware".to_string())
        .integrated_payload("#firmware".to_string(), image.to_vec())
        .text_model_name(model_name)
        .text_version(version)
        .text_description(description)
        .build(&keys.signing_key)
        .unwrap()
}

fn make_router() -> (axum::Router, Arc<Mutex<NvStore<MemBlockDevice>>>, TestKeys) {
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    // In tests, same key is both provisioning authority and software authority
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);

    let dev = MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize);
    let mut nv = NvStore::new(dev);
    let mut boot_state = NvBootState::default();
    nv.write_boot_state(&mut boot_state).unwrap();
    let nv = Arc::new(Mutex::new(nv));

    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    let components: Vec<(&str, BankSet, ComponentConfig)> = vec![
        (
            "host",
            slots::OS,
            ComponentConfig {
                entity_type: "host_os".into(),
                ..ComponentConfig::default()
            },
        ),
        ("vm1", slots::VM1, ComponentConfig::default()),
        ("vm2", slots::VM2, ComponentConfig::default()),
        (
            "hsm",
            slots::HSM,
            ComponentConfig {
                supports_rollback: false,
                single_bank: true,
                entity_type: "hsm".into(),
                log_sources: Vec::new(),
                test_agent_url: None,
                diag_agent_url: None,
                host_diagnostics: false,
                updates: true,
            },
        ),
    ];
    for (id, set, config) in components {
        // Thread the configured id like the factory does (`build_component` ->
        // `with_id(spec.id)`), so the fixture exercises spec.id winning over the
        // bank-set table — the invariant `os_component_wire_id_is_host` guards.
        let backend = ComponentBackend::new(set, nv.clone(), manifest_provider.clone(), config)
            .with_id(id.to_string());
        backends.insert(id.to_string(), Arc::new(backend));
    }

    let state = sovd_api::AppState::new(backends);
    let router = sovd_api::create_router(state);
    (router, nv, keys)
}

#[cfg(feature = "legacy-tree")]
async fn get(router: &axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let resp = router
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[cfg(feature = "legacy-tree")]
async fn put_json(
    router: &axum::Router,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let resp = router
        .clone()
        .oneshot(
            Request::put(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[cfg(feature = "legacy-tree")]
async fn post_json(
    router: &axum::Router,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let resp = router
        .clone()
        .oneshot(
            Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[cfg(feature = "legacy-tree")]
async fn delete(router: &axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let resp = router
        .clone()
        .oneshot(Request::delete(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[cfg(feature = "legacy-tree")]
async fn put_bytes(
    router: &axum::Router,
    uri: &str,
    data: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    let resp = router
        .clone()
        .oneshot(
            Request::put(uri)
                .header("content-type", "application/octet-stream")
                .body(Body::from(data))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[cfg(feature = "legacy-tree")]
async fn put_empty(router: &axum::Router, uri: &str) -> (StatusCode, axum::http::HeaderMap) {
    let resp = router
        .clone()
        .oneshot(Request::put(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let _ = resp.into_body().collect().await;
    (status, headers)
}

/// Poll `GET /updates/{id}/status` until `(phase, status)` matches a
/// terminal state for the in-process spec wire (PUT prepare / execute /
/// commit return 202; the actual backend work runs in a tokio task).
/// Returns the final body.
#[cfg(feature = "legacy-tree")]
async fn poll_status_until_terminal(
    router: &axum::Router,
    component: &str,
    update_id: &str,
) -> serde_json::Value {
    for _ in 0..400 {
        let (status, body) = get(
            router,
            &format!("/vehicle/v1/components/{component}/updates/{update_id}/status"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        if matches!(body["status"].as_str(), Some("completed") | Some("failed")) {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("status never reached terminal")
}

/// Poll until the orchestrated execute task pauses at substate=awaiting-verdict.
#[cfg(feature = "legacy-tree")]
async fn poll_status_until_awaiting_verdict(
    router: &axum::Router,
    component: &str,
    update_id: &str,
) -> serde_json::Value {
    for _ in 0..400 {
        let (status, body) = get(
            router,
            &format!("/vehicle/v1/components/{component}/updates/{update_id}/status"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        if body["x-ota-substate"].as_str() == Some("awaiting-verdict")
            || matches!(body["status"].as_str(), Some("completed") | Some("failed"))
        {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("status never reached awaiting-verdict")
}

// ============================================================
// Health & Components
// ============================================================

#[tokio::test]
async fn health_check() {
    let (router, _, _) = make_router();
    let resp = router
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn list_components() {
    let (router, _, _) = make_router();
    let (status, json) = get(&router, "/vehicle/v1/components").await;
    assert_eq!(status, StatusCode::OK);
    let items = json["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn get_component_vm1() {
    let (router, _, _) = make_router();
    let (status, json) = get(&router, "/vehicle/v1/components/vm1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["id"], "vm1");
    // Native SOVD server — the UDS session/security (seed/key) surface is
    // retired; writes are authorized by the JWT bearer at the sovd-api layer.
    assert!(!json["capabilities"]["sessions"].as_bool().unwrap());
    assert!(!json["capabilities"]["security"].as_bool().unwrap());
    assert!(json["capabilities"]["software_update"].as_bool().unwrap());
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn os_component_wire_id_is_host() {
    // Regression guard for the host-os split-brain (field 2026-08-17): the OS
    // component's wire id MUST be the configured spec.id ("host"), never the
    // internal bank-set table's "host-os". The factory threads spec.id via
    // `ComponentBackend::with_id` (mirrored in make_router); assert both wire
    // surfaces the harness reaches — the registry listing and the entity body.
    let (router, _, _) = make_router();

    let (status, json) = get(&router, "/vehicle/v1/components").await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<&str> = json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert!(ids.contains(&"host"), "registry ids = {ids:?}");
    assert!(!ids.contains(&"host-os"), "leaked bank-set id: {ids:?}");

    // Entity body id — where the bank-set table used to override spec.id.
    let (status, json) = get(&router, "/vehicle/v1/components/host").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["id"], "host");
}

// ============================================================
// Data / Parameters
// ============================================================

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn list_parameters() {
    let (router, _, _) = make_router();
    let (status, json) = get(&router, "/vehicle/v1/components/vm1/data").await;
    assert_eq!(status, StatusCode::OK);
    let items = json["items"].as_array().unwrap();
    // vm1 here has no vm-service (health DIDs filtered) and no committed
    // manifest, so the 9 manifest-sourced SW-identity DIDs (F187–F19E) are NOT
    // listed (C-031: they'd 404 on read). What remains is the 7 hardware/factory
    // DIDs + 5 dynamic DIDs that read from NV regardless.
    assert!(items.len() >= 12, "got {} params", items.len());
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn read_active_bank() {
    let (router, _, _) = make_router();
    let (status, json) = get(&router, "/vehicle/v1/components/vm1/data/active_bank").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["value"], "A");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn read_committed() {
    let (router, _, _) = make_router();
    let (status, json) = get(&router, "/vehicle/v1/components/vm1/data/committed").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["value"], true);
}

// ============================================================
// Session / Security — retired surface
// ============================================================

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn session_security_modes_retired() {
    // Native SOVD server: privileged /updates writes are authorized by the
    // JWT bearer token at the sovd-api layer (ISO 17978-3 §5.4.4); in-vehicle
    // UDS seed/key unlock is transparent server-side in the UDS-device
    // handler (SOVDd). The classic session → seed/key dance is gone: both
    // mode routes answer the DiagnosticBackend default (NotSupported → 501).
    let (router, _, _) = make_router();
    for uri in [
        "/vehicle/v1/components/vm1/modes/session",
        "/vehicle/v1/components/vm1/modes/security",
    ] {
        let (status, _) = get(&router, uri).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "GET {uri}");
    }
    let (status, _) = put_json(
        &router,
        "/vehicle/v1/components/vm1/modes/session",
        serde_json::json!({"value": "programming"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let (status, _) = put_json(
        &router,
        "/vehicle/v1/components/vm1/modes/security",
        serde_json::json!({"value": "level1_requestseed"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
}

// ============================================================
// Flash full flow
// ============================================================

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn flash_full_suit_flow() {
    // Spec-wire round trip — register the update, upload the SUIT
    // envelope as the `manifest` part, drive prepare + execute(orchestrated),
    // then commit via the Phase B vendor verb.  Asserts every transition.
    // No mode preamble: the UDS session/security dance is retired.
    let (router, _, keys) = make_router();

    let image = vec![0xBB; 2048];
    let envelope = make_test_suit_envelope(&keys, "vm1", 2, &image);

    // 1. POST /updates — the client's id becomes the update_id; the server
    //    calls backend.start_flash up-front (puts ComponentBackend in
    //    AwaitingManifest so the upload goes through the staging
    //    pipeline, not the legacy integrated-envelope path).
    let (status, body) = post_json(
        &router,
        "/vehicle/v1/components/vm1/updates",
        serde_json::json!({"id": "upd-flash-full-suit-flow"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register_update: {body}");
    let update_id = body["update_id"].as_str().unwrap().to_string();

    // 2. PUT /bulk-data/manifest — uploads the SUIT envelope.  By
    //    convention the manifest is named "manifest" so the server's
    //    verify path can find it.
    let (status, _) = put_bytes(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/bulk-data/manifest"),
        envelope,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 3. PUT /prepare — async 202; poll /status to terminal.
    let (status, _) = put_empty(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/prepare"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let prepared = poll_status_until_terminal(&router, "vm1", &update_id).await;
    assert_eq!(
        prepared["phase"], "prepare",
        "after PUT /prepare: {prepared}"
    );
    assert_eq!(
        prepared["status"], "completed",
        "after PUT /prepare: {prepared}"
    );

    // 4. PUT /execute?x-ota-control=orchestrated — banked ComponentBackend
    //    runs finalize+validate+activate then pauses at
    //    substate=awaiting-verdict.
    let (status, _) = put_empty(
        &router,
        &format!(
            "/vehicle/v1/components/vm1/updates/{update_id}/execute?x-ota-control=orchestrated"
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let paused = poll_status_until_awaiting_verdict(&router, "vm1", &update_id).await;
    assert_eq!(paused["phase"], "execute");
    assert_eq!(paused["status"], "inProgress");
    assert_eq!(paused["x-ota-substate"], "awaiting-verdict");

    // 5. Restart into the selected bank, providing the commit boot witness.
    activation_reset(&router, "vm1").await;

    // 6. PUT /x-ota-commit — Phase B vendor verb.  Wakes the paused
    //    execute task; calls backend.commit_flash; transitions to
    //    execute/completed.
    let (status, _) = put_empty(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/x-ota-commit"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let final_body = poll_status_until_terminal(&router, "vm1", &update_id).await;
    assert_eq!(final_body["phase"], "execute");
    assert_eq!(final_body["status"], "completed");
    assert!(final_body.get("x-ota-substate").is_none());
}

// ============================================================
// Update catalog detail (ISO 17978-3 §7.18.3 Table 261)
// ============================================================

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn get_update_detail_enriched_from_suit_manifest() {
    // Phase 4: GET /updates/{id} is enriched from the uploaded SUIT
    // manifest (update_name + updated/affected components) instead of the
    // SUIT-agnostic default (update_name == the register-time id).
    let (router, _, keys) = make_router();

    let image = vec![0xCC; 2048];
    let envelope = make_test_suit_envelope_with_text(
        &keys,
        "vm1",
        3,
        &image,
        "Sumo VM1 Firmware",
        "4.2.0",
        "Quarterly security rollup",
    );

    // Register the update under the client's id (opens a flash session).
    let (status, body) = post_json(
        &router,
        "/vehicle/v1/components/vm1/updates",
        serde_json::json!({"id": "upd-update-detail"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register_update: {body}");
    let update_id = body["update_id"].as_str().unwrap().to_string();

    // Upload the SUIT envelope as the `manifest` part — this is where the
    // backend parses + caches the Table-261 facts keyed by the part file_id.
    let (status, _) = put_bytes(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/bulk-data/manifest"),
        envelope,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // GET /updates/{id} → describe_update_package → enriched descriptor.
    let (status, detail) = get(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET /updates/{{id}}: {detail}");

    // id is unchanged (still the register-time URL key).
    assert_eq!(detail["id"], update_id);

    // update_name is enriched from SUIT text (model name + version) — and
    // is NOT the bare id default.
    assert_eq!(detail["update_name"], "Sumo VM1 Firmware 4.2.0");
    assert_ne!(detail["update_name"], serde_json::json!(update_id));

    // notes carries the SUIT text description.
    assert_eq!(detail["notes"], "Quarterly security rollup");

    // The SUIT-named component shows up as updated + affected (entity-path).
    assert_eq!(
        detail["updated_components"],
        serde_json::json!(["/vehicle/v1/components/vm1"])
    );
    assert_eq!(
        detail["affected_components"],
        serde_json::json!(["/vehicle/v1/components/vm1"])
    );
}

// ============================================================
// Faults
// ============================================================

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn faults_empty_initially() {
    let (router, _, _) = make_router();
    let (status, json) = get(&router, "/vehicle/v1/components/vm1/faults").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["total_count"], 0);
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn faults_and_clear() {
    let (router, nv, _) = make_router();
    // Write a DTC directly
    {
        let mut nv = nv.lock().unwrap();
        let bs = nv.read_boot_state().unwrap();
        let active = bs.banks[slots::VM1.as_index()].active_bank;
        let mut runtime = nv.read_runtime(slots::VM1, active).unwrap_or_default();
        runtime.dtc_count = 1;
        runtime.dtcs[0] = DtcEntry {
            dtc_number: 0x00A301,
            status: 0x01,
        };
        nv.write_runtime(slots::VM1, active, &mut runtime).unwrap();
    }

    let (status, json) = get(&router, "/vehicle/v1/components/vm1/faults").await;
    assert_eq!(status, StatusCode::OK);
    let items = json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);

    // Clear — ISO 17978-3 §7.8 fault.delete returns 204 No Content
    // (Phase E quick-win 1 in SOVDd; the JSON body was non-spec).
    let (status, _) = delete(&router, "/vehicle/v1/components/vm1/faults").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

// ============================================================
// OTA via direct API (commit/rollback without flash upload)
// ============================================================

/// Drive register + manifest upload + prepare + orchestrated execute, leaving
/// the component paused at `awaiting-verdict`: its bank is ARMED (uncommitted,
/// next-boot pointer flipped) and the activation reboot has NOT happened yet.
/// Returns the update id, for the verdict verb that follows.
#[cfg(feature = "legacy-tree")]
async fn flash_to_awaiting_verdict(
    router: &axum::Router,
    component: &str,
    envelope: Vec<u8>,
) -> String {
    let update_id = prepare_update(router, component, envelope).await;
    execute_to_awaiting_verdict(router, component, &update_id).await;
    update_id
}

/// Register, upload the manifest and prepare an update of `component`, not
/// yet executed. Returns the update id.
#[cfg(feature = "legacy-tree")]
async fn prepare_update(router: &axum::Router, component: &str, envelope: Vec<u8>) -> String {
    let (status, body) = post_json(
        router,
        &format!("/vehicle/v1/components/{component}/updates"),
        serde_json::json!({"id": next_update_id()}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register_update: {body}");
    let update_id = body["update_id"].as_str().unwrap().to_string();

    let (status, _) = put_bytes(
        router,
        &format!("/vehicle/v1/components/{component}/updates/{update_id}/bulk-data/manifest"),
        envelope,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = put_empty(
        router,
        &format!("/vehicle/v1/components/{component}/updates/{update_id}/prepare"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let prepared = poll_status_until_terminal(router, component, &update_id).await;
    assert_eq!(prepared["status"], "completed", "prepare: {prepared}");
    update_id
}

/// Orchestrated execute of a prepared update, until it awaits its verdict.
#[cfg(feature = "legacy-tree")]
async fn execute_to_awaiting_verdict(router: &axum::Router, component: &str, update_id: &str) {
    let (status, _) = put_empty(
        router,
        &format!(
            "/vehicle/v1/components/{component}/updates/{update_id}\
             /execute?x-ota-control=orchestrated"
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    poll_status_until_awaiting_verdict(router, component, update_id).await;
}

/// One banked campaign step of vm1 and vm2: both prepared, then both
/// executed — the node is closed to a new session once armed.
#[cfg(feature = "legacy-tree")]
async fn flash_both_to_awaiting_verdict(router: &axum::Router, keys: &TestKeys) {
    let vm1 = prepare_update(
        router,
        "vm1",
        make_test_suit_envelope(keys, "vm1", 2, &vec![0xBB; 2048]),
    )
    .await;
    let vm2 = prepare_update(
        router,
        "vm2",
        make_test_suit_envelope(keys, "vm2", 2, &vec![0xCC; 2048]),
    )
    .await;
    execute_to_awaiting_verdict(router, "vm1", &vm1).await;
    execute_to_awaiting_verdict(router, "vm2", &vm2).await;
}

/// Drive a full prepare+execute+verdict cycle and return the
/// post-verdict `UpdateStatusBody`.  `verdict_verb` is one of
/// `x-ota-commit` / `x-ota-rollback`.
#[cfg(feature = "legacy-tree")]
async fn run_spec_cycle(
    router: &axum::Router,
    component: &str,
    envelope: Vec<u8>,
    verdict_verb: &str,
) -> serde_json::Value {
    let update_id = flash_to_awaiting_verdict(router, component, envelope).await;

    // Commit requires proof that the selected bank actually became the running
    // bank. Rollback deliberately remains available before that witness.
    if verdict_verb == "x-ota-commit" {
        activation_reset(router, component).await;
    }

    let (status, _) = put_empty(
        router,
        &format!("/vehicle/v1/components/{component}/updates/{update_id}/{verdict_verb}"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    poll_status_until_terminal(router, component, &update_id).await
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn ota_commit_via_sovd() {
    let (router, _, keys) = make_router();
    let envelope = make_test_suit_envelope(&keys, "vm1", 3, &vec![0xCC; 1024]);
    let final_body = run_spec_cycle(&router, "vm1", envelope, "x-ota-commit").await;
    assert_eq!(final_body["phase"], "execute");
    assert_eq!(final_body["status"], "completed");
    assert!(final_body.get("error").is_none());
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn ota_rollback_via_sovd() {
    let (router, _, keys) = make_router();
    let envelope = make_test_suit_envelope(&keys, "vm1", 4, &vec![0xDD; 1024]);
    let final_body = run_spec_cycle(&router, "vm1", envelope, "x-ota-rollback").await;
    assert_eq!(final_body["phase"], "execute");
    assert_eq!(final_body["status"], "failed");
    assert_eq!(
        final_body["error"]["error_code"], "x-ota-verdict-rollback",
        "rollback attribution: {final_body}"
    );
}

// ============================================================
// SUIT provider unit tests
// ============================================================

#[test]
fn suit_provider_validates_good_envelope() {
    let keys = generate_test_keys();
    let provider = SuitProvider::new(keys.trust_anchor.clone());
    // Software authority = same key as signing key (trust anchor) for tests
    provider.update_keys(keys.trust_anchor.clone(), None, None);
    let image = vec![0xDD; 4096];
    let envelope = make_test_suit_envelope(&keys, "vm1", 5, &image);

    let result = provider.validate(&envelope, 0).unwrap();
    assert_eq!(result.component_name, "vm1");
    assert_eq!(result.image_meta.fw_seq, 5);
    assert_eq!(result.image_data, image);
}

#[test]
fn suit_provider_rejects_wrong_key() {
    let keys = generate_test_keys();
    let other_keys = generate_test_keys();
    let provider = SuitProvider::new(other_keys.trust_anchor.clone());
    // Set wrong software authority — should reject firmware
    provider.update_keys(other_keys.trust_anchor.clone(), None, None);
    let image = vec![0xEE; 256];
    let envelope = make_test_suit_envelope(&keys, "vm1", 1, &image);
    assert!(provider.validate(&envelope, 0).is_err());
}

#[test]
fn suit_provider_rejects_rollback() {
    let keys = generate_test_keys();
    let provider = SuitProvider::new(keys.trust_anchor.clone());
    provider.update_keys(keys.trust_anchor.clone(), None, None);
    let image = vec![0xFF; 256];
    let envelope = make_test_suit_envelope(&keys, "vm1", 3, &image);
    assert!(provider.validate(&envelope, 5).is_err());
}

// =============================================================================
// F.D5 — ComponentBackend reports the lifecycle shape used by SOVDd's /campaigns
// =============================================================================

#[tokio::test]
async fn update_shape_reports_banked_for_ab_components() {
    let (_router, _, _) = make_router();
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);
    let dev = MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize);
    let nv = Arc::new(Mutex::new(NvStore::new(dev)));

    let banked = ComponentBackend::new(
        slots::VM1,
        nv.clone(),
        manifest_provider.clone(),
        ComponentConfig::default(),
    );
    assert_eq!(
        DiagnosticBackend::update_shape(&banked),
        "banked",
        "VM bank-set with single_bank=false must report banked"
    );

    let singleshot = ComponentBackend::new(
        slots::HSM,
        nv,
        manifest_provider,
        ComponentConfig {
            supports_rollback: false,
            single_bank: true,
            entity_type: "hsm".into(),
            log_sources: Vec::new(),
            test_agent_url: None,
            diag_agent_url: None,
            host_diagnostics: false,
            updates: true,
        },
    );
    assert_eq!(
        DiagnosticBackend::update_shape(&singleshot),
        "singleshot",
        "single_bank=true must report singleshot (HSM keystore semantics)"
    );
}

// =============================================================================
// Administrative disable over the real /updates wire
// =============================================================================

/// Recording deactivator — an equipped `Deactivator` is what makes a component
/// disableable, and its call count is the "did the enact actually run?" probe.
#[cfg(feature = "legacy-tree")]
struct CountingDeactivator(AtomicUsize);

#[cfg(feature = "legacy-tree")]
impl Deactivator for CountingDeactivator {
    fn deactivate(&self) -> Result<DeactivateOutcome, DeactivateError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(DeactivateOutcome {
            reboot_required: false,
        })
    }
}

/// Provision the IVD-signing slot in a fresh keystore dir. Reproduces
/// `partition_bank.rs`'s `provisioned_keystore` (an integration test can't
/// reach another test crate's helpers).
#[cfg(feature = "legacy-tree")]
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

/// The hsm component as component-factory builds it — its `ComponentBackend`
/// serving the keys of its `ComponentAdapter` over a provisioned SimHsm
/// keystore — read on `/v1` through SOVDd and on the legacy tree through
/// `hsm_router`: the `/v1` data item `keys` holds the legacy body.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn the_hsm_keys_item_holds_the_legacy_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let ks = provisioned_keystore(tmp.path());
    let nv = Arc::new(Mutex::new(NvStore::new(MemBlockDevice::new(
        MIN_NV_DEVICE_SIZE as usize,
    ))));
    let backend = Arc::new(
        ComponentBackend::new(
            BankSet(0),
            nv,
            Arc::new(SuitProvider::with_factory_authority()),
            ComponentConfig {
                single_bank: true,
                ..Default::default()
            },
        )
        .with_id("hsm".to_string()),
    );
    let component: Arc<dyn machine_mgr::Component> =
        Arc::new(ComponentAdapter::new(backend.clone()).with_csr_keystore(ks));
    backend.serve_keys_of(&component);
    let machine = MachineRegistry::builder(EntityInfo {
        id: "vehicle".into(),
        name: "vehicle".into(),
        entity_type: "vehicle".into(),
        description: None,
        href: "/vehicle/v1".into(),
        status: None,
    })
    .with_arc(component)
    .build()
    .unwrap();
    let backends: HashMap<String, Arc<dyn DiagnosticBackend>> =
        HashMap::from([("hsm".to_string(), backend as Arc<dyn DiagnosticBackend>)]);
    let router = sovd_api::create_router(sovd_api::AppState::new(backends))
        .merge(component_mgr::sovd::routes::hsm_router(Arc::new(machine)));

    let (status, legacy) = get(&router, "/vehicle/v1/components/hsm/data/keys").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy["items"][0]["id"], hsm::ivd::IVD_KEY_ID, "{legacy}");
    let (status, v1) = get(&router, "/v1/components/hsm/data/keys").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v1, serde_json::json!({ "id": "keys", "data": legacy }));
}

/// Where a disable lands: the provider (to read the record back) and the
/// tempdir holding its `images_dir` + keystore, kept alive for the test.
#[cfg(feature = "legacy-tree")]
type SigningBank = (Arc<IvdBankProvider<MemBlockDevice>>, tempfile::TempDir);

/// A single-component router wired for administrative disable: a `Deactivator`
/// (so the component is disableable) plus a selector-backed bank provider that
/// can sign — an on-disk `images_dir` and a provisioned SimHsm — so the
/// disable lands as the serving bank's sentinel record, read back through the
/// returned [`SigningBank`]. The serving bank (A) carries an installed-firmware
/// gen (1) for the disable to ratchet. `config.single_bank` picks the update
/// shape — banked (vm1) vs singleshot (rt, the field shape). Also hands back
/// the backend, so a test can read the flash transfer state the /updates wire
/// polls.
#[cfg(feature = "legacy-tree")]
fn make_disable_router(
    id: &str,
    set: BankSet,
    config: ComponentConfig,
) -> (
    axum::Router,
    TestKeys,
    SigningBank,
    Arc<CountingDeactivator>,
    Arc<ComponentBackend<MemBlockDevice>>,
) {
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);

    let dev = MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize);
    let mut nv = NvStore::new(dev);
    let mut boot_state = NvBootState::default();
    nv.write_boot_state(&mut boot_state).unwrap();
    let mut meta = NvFwMeta {
        gen: 1,
        ..Default::default()
    };
    nv.write_fw_meta(set, Bank::A, &mut meta).unwrap();
    let nv = Arc::new(Mutex::new(nv));

    // Sealed, committed booted selection for the component: bank A serves,
    // not in trial.
    let selector: SharedSystemBankState = Arc::new(std::sync::RwLock::new(
        SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap(),
    ));
    {
        let mut g = selector.write().unwrap();
        g.stage(id, Bank::A, Default::default());
        g.seal(None).unwrap();
        g.commit().unwrap();
    }

    let tmp = tempfile::tempdir().unwrap();
    let ks = provisioned_keystore(tmp.path());
    let hsm: Arc<Mutex<dyn hsm::HsmProvider>> =
        Arc::new(Mutex::new(hsm_sim_backend::SimHsm::new(ks.clone())));
    let provider = Arc::new(
        IvdBankProvider::new(
            nv.clone(),
            set,
            config.single_bank,
            Some(tmp.path().join("images")),
            id.into(),
            Some(hsm),
            None,
            Some(selector),
        )
        .with_hsm_crypto(Arc::new(hsm_sim_backend::SimHsm::new(ks))),
    );
    let deactivator = Arc::new(CountingDeactivator(AtomicUsize::new(0)));
    let backend = Arc::new(
        ComponentBackend::new(set, nv, manifest_provider, config)
            .with_id(id.to_string())
            .with_bank_provider(provider.clone())
            .with_deactivator(deactivator.clone()),
    );

    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert(id.to_string(), backend.clone());
    let router = sovd_api::create_router(sovd_api::AppState::new(backends));
    (router, keys, (provider, tmp), deactivator, backend)
}

/// A REAL signed administrative-disable manifest: one component, no payload
/// digest, `suit-directive-disable` in the shared sequence — the shape the
/// campaign minter emits (151 bytes on the wire).
#[cfg(feature = "legacy-tree")]
fn make_disable_envelope(keys: &TestKeys, component: &str, seq: u64) -> Vec<u8> {
    ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec![component.to_string()])
        .sequence_number(seq)
        .build_disable(&keys.signing_key)
        .unwrap()
}

/// A detached firmware manifest: declares one payload part (digest + uri) but
/// carries no integrated payload, so the upload must park awaiting that part.
#[cfg(feature = "legacy-tree")]
fn make_detached_firmware_envelope(keys: &TestKeys, component: &str, seq: u64) -> Vec<u8> {
    let image = vec![0xAA; 1024];
    let digest = RustCryptoBackend::new().sha256(&image);
    ImageManifestBuilder::new()
        .signing_time(1_700_000_000)
        .component_id(vec![component.to_string(), "firmware".to_string()])
        .sequence_number(seq)
        .payload_digest(&digest, image.len() as u64)
        .payload_uri("#firmware".to_string())
        .build(&keys.signing_key)
        .unwrap()
}

/// Register an update and upload `envelope` as the `manifest` part.
#[cfg(feature = "legacy-tree")]
async fn register_and_upload_manifest(
    router: &axum::Router,
    component: &str,
    envelope: Vec<u8>,
) -> String {
    let (status, body) = post_json(
        router,
        &format!("/vehicle/v1/components/{component}/updates"),
        serde_json::json!({"id": next_update_id()}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register_update: {body}");
    let update_id = body["update_id"].as_str().unwrap().to_string();

    let (status, _) = put_bytes(
        router,
        &format!("/vehicle/v1/components/{component}/updates/{update_id}/bulk-data/manifest"),
        envelope,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    update_id
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn disable_manifest_settles_prepare_and_enacts_at_execute() {
    // Field failure (S32G3 bench): the 151-byte signed disable manifest uploaded
    // fine, then PUT /prepare burned SOVDd's whole 30 s `await_flash_settled`
    // window and returned GatewayTimeout. The manifest declares NO payload part,
    // so nothing would ever arrive to move `flash_transfer.state` off
    // Transferring. Drives the real router end to end: upload → prepare (must
    // settle at once) → execute (must enact the disable).
    let (router, keys, (provider, _tmp), deact, backend) =
        make_disable_router("vm1", slots::VM1, ComponentConfig::default());
    assert!(!backend.admin_disabled(), "starts enabled");

    let update_id =
        register_and_upload_manifest(&router, "vm1", make_disable_envelope(&keys, "vm1", 5)).await;

    // Prepare must settle immediately — nothing to transfer. The elapsed bound
    // IS the regression: pre-fix this sat in `await_flash_settled` for 30 s.
    let started = std::time::Instant::now();
    let (status, _) = put_empty(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/prepare"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let prepared = poll_status_until_terminal(&router, "vm1", &update_id).await;
    assert_eq!(prepared["phase"], "prepare", "prepare: {prepared}");
    assert_eq!(prepared["status"], "completed", "prepare: {prepared}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "prepare took {:?} — a payload-less manifest must not wait on a transfer",
        started.elapsed(),
    );

    // Execute enacts: deactivate + the serving bank's sentinel record. The
    // banked follow-on validate/activate are no-ops on the already-Activated
    // transfer a disable parks, so the wire reports a clean execute/completed.
    let (status, _) = put_empty(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/execute"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let executed = poll_status_until_terminal(&router, "vm1", &update_id).await;
    assert_eq!(executed["phase"], "execute", "execute: {executed}");
    assert_eq!(executed["status"], "completed", "execute: {executed}");

    assert_eq!(
        deact.0.load(Ordering::SeqCst),
        1,
        "deactivate() ran exactly once, at execute"
    );
    assert!(
        backend.admin_disabled(),
        "admin_disabled() reads the sentinel"
    );
    assert_eq!(
        provider.disabled_record(Bank::A).unwrap(),
        Some(2),
        "the sentinel is on disk in the serving bank, at the ratcheted gen"
    );
    // A disable stages no bank content, so it must never open a trial: the bank
    // set stays committed and the component therefore enters NEITHER the
    // `x-ota-update-state` Trial set nor the node flash gate's live-trial set.
    let bank =
        backend.nv_lock().unwrap().read_boot_state().unwrap().banks[slots::VM1.as_index()].clone();
    assert!(
        bank.committed,
        "a disable owes no verdict — it must not put the bank set in trial: {bank:?}"
    );
    // And it is visible on the wire the operator reads.
    let (status, body) = get(&router, "/vehicle/v1/components/vm1/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["x-runtime"]["admin_state"], "disabled",
        "entity status read-back: {body}"
    );
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn firmware_manifest_still_awaits_its_payload() {
    // Counter-assertion to the settle above: a manifest that DOES declare a
    // payload part keeps parking — the transfer stays Transferring until the
    // part arrives, so `await_flash_settled` still means "the payload landed".
    let (router, keys, _bank, _deact, backend) =
        make_disable_router("vm1", slots::VM1, ComponentConfig::default());

    let _update_id = register_and_upload_manifest(
        &router,
        "vm1",
        make_detached_firmware_envelope(&keys, "vm1", 6),
    )
    .await;

    let flash = backend.get_flash_status("").await.unwrap();
    assert_eq!(
        flash.state,
        FlashState::Transferring,
        "a manifest declaring a payload part must stay Transferring until it arrives"
    );
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn singleshot_disable_settles_prepare_and_enacts_at_execute() {
    // The FIELD shape: `rt` is single-bank, so `update_shape` is "singleshot"
    // and the execute wire drives finalize → commit_flash, never
    // validate/activate. Same contract as the banked case — prepare settles at
    // once, execute enacts and terminates clean.
    let (router, keys, (provider, _tmp), deact, backend) = make_disable_router(
        "rt",
        slots::RT,
        ComponentConfig {
            supports_rollback: false,
            single_bank: true,
            entity_type: "rt".into(),
            ..ComponentConfig::default()
        },
    );
    assert_eq!(
        DiagnosticBackend::update_shape(backend.as_ref()),
        "singleshot",
        "fixture must reproduce the field component's shape"
    );

    let update_id =
        register_and_upload_manifest(&router, "rt", make_disable_envelope(&keys, "rt", 5)).await;

    let started = std::time::Instant::now();
    let (status, _) = put_empty(
        &router,
        &format!("/vehicle/v1/components/rt/updates/{update_id}/prepare"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let prepared = poll_status_until_terminal(&router, "rt", &update_id).await;
    assert_eq!(prepared["status"], "completed", "prepare: {prepared}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "prepare took {:?} — a payload-less manifest must not wait on a transfer",
        started.elapsed(),
    );

    let (status, _) = put_empty(
        &router,
        &format!("/vehicle/v1/components/rt/updates/{update_id}/execute"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let executed = poll_status_until_terminal(&router, "rt", &update_id).await;
    assert_eq!(executed["phase"], "execute", "execute: {executed}");
    assert_eq!(executed["status"], "completed", "execute: {executed}");

    assert_eq!(
        deact.0.load(Ordering::SeqCst),
        1,
        "deactivate() ran exactly once, at execute"
    );
    assert!(
        backend.admin_disabled(),
        "admin_disabled() reads the sentinel"
    );
    // Single bank: the sentinel lands in the one bank there is, bank_a.
    assert_eq!(
        provider.disabled_record(Bank::A).unwrap(),
        Some(2),
        "the sentinel is on disk in bank_a, at the ratcheted gen"
    );
}

// =============================================================================
// Node update-transaction gate over the real wire — ONE banked campaign step
// ["vm1","vm2"]: flash both, ONE activation reboot, ONE commit-trials
// =============================================================================

/// vm1 + vm2 sharing ONE node update coordinator (the gate every deployment
/// binary wires) plus the node-level verdict routes. Mirrors `vm-sovd`'s
/// wiring: the same backends serve the SOVD component routes and, through
/// `ComponentAdapter`, the `Machine` the node verdict fans out over. Hands back
/// the NV store so a test can read the armed / live-trial facts the gate
/// decides on.
#[cfg(feature = "legacy-tree")]
fn make_node_router() -> (axum::Router, Arc<Mutex<NvStore<MemBlockDevice>>>, TestKeys) {
    make_node_router_with(Arc::new(NodeCoordinator::new()))
}

/// [`make_node_router`] over `coord`.
#[cfg(feature = "legacy-tree")]
fn make_node_router_with(
    coord: Arc<NodeCoordinator>,
) -> (axum::Router, Arc<Mutex<NvStore<MemBlockDevice>>>, TestKeys) {
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);

    let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
    let mut boot_state = NvBootState::default();
    nv.write_boot_state(&mut boot_state).unwrap();
    let nv = Arc::new(Mutex::new(nv));

    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    let mut machine = MachineRegistry::builder(EntityInfo {
        id: "vehicle".into(),
        name: "vehicle".into(),
        entity_type: "vehicle".into(),
        description: None,
        href: "/vehicle/v1".into(),
        status: None,
    });
    for (id, set) in [("vm1", slots::VM1), ("vm2", slots::VM2)] {
        let backend = Arc::new(
            ComponentBackend::new(
                set,
                nv.clone(),
                manifest_provider.clone(),
                ComponentConfig::default(),
            )
            .with_id(id.to_string())
            .with_node_coordinator(coord.clone()),
        );
        backends.insert(id.to_string(), backend.clone());
        machine = machine.with(ComponentAdapter::new(backend));
    }

    let state = sovd_api::AppState::new(backends);
    let router = sovd_api::create_router(state.clone()).merge(
        component_mgr::sovd::routes::node_verdict_router(Arc::new(machine.build().unwrap()), state),
    );
    (router, nv, keys)
}

/// The bank-set boot state in NV (active bank, committed, boot_count).
#[cfg(feature = "legacy-tree")]
fn bank_state(nv: &Arc<Mutex<NvStore<MemBlockDevice>>>, set: BankSet) -> BankBootState {
    nv.lock().unwrap().read_boot_state().unwrap().banks[set.as_index()].clone()
}

/// The coalesced activation reboot for one component, over the real §7.19
/// restart route — the orchestrator's reset step. Switches the running bank to
/// the armed bank.
#[cfg(feature = "legacy-tree")]
async fn activation_reset(router: &axum::Router, component: &str) {
    let (status, body) = put_json(
        router,
        &format!("/vehicle/v1/components/{component}/status/restart"),
        serde_json::json!({ "reset_type": "hard" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "restart {component}: {body}");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn an_armed_node_refuses_a_sibling_open_before_the_reboot() {
    // Arming is a node operation: an execute arms every prepared member, so a
    // node with an armed member is closed — before the activation reboot as
    // after it. A sibling of the campaign step prepares before the first
    // execute (`flash_both_to_awaiting_verdict`); one opened after it is
    // refused 409, naming the armed member.
    let (router, nv, keys) = make_node_router();

    flash_to_awaiting_verdict(
        &router,
        "vm1",
        make_test_suit_envelope(&keys, "vm1", 2, &vec![0xBB; 2048]),
    )
    .await;

    // Armed, and the activation reboot has NOT run.
    let vm1_bank = bank_state(&nv, slots::VM1);
    assert!(!vm1_bank.committed, "vm1 is armed: {vm1_bank:?}");
    assert_eq!(
        vm1_bank.boot_count, 0,
        "…and has NOT taken the activation reboot: {vm1_bank:?}"
    );

    let (status, body) = post_json(
        &router,
        "/vehicle/v1/components/vm2/updates",
        serde_json::json!({"id": next_update_id()}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "open_update: {body}");
    assert_eq!(body["error_code"], "precondition-not-fulfilled", "{body}");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("owes a verdict for in-trial") && msg.contains("vm1"),
        "the node-gate Trial refusal naming vm1: {body}"
    );
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn live_trial_still_refuses_a_new_flash() {
    // The gate's genuine case, unchanged: once the activation reboot HAS happened
    // (running == armed, still uncommitted) the node owes a verdict, and a new
    // flash is refused 409 with the owes-a-verdict message — the engine's
    // state-gated recovery keys off exactly this refusal. "Has happened" is the
    // node's observation (the boot vector's header on a host); here a probe
    // the test flips when it takes the reset.
    let rebooted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let coord = Arc::new(NodeCoordinator::new().with_rebooted_probe({
        let rebooted = rebooted.clone();
        Arc::new(move |_| Some(rebooted.load(std::sync::atomic::Ordering::SeqCst)))
    }));
    let (router, nv, keys) = make_node_router_with(coord);

    flash_to_awaiting_verdict(
        &router,
        "vm1",
        make_test_suit_envelope(&keys, "vm1", 2, &vec![0xBB; 2048]),
    )
    .await;
    activation_reset(&router, "vm1").await;
    rebooted.store(true, std::sync::atomic::Ordering::SeqCst);

    let vm1_bank = bank_state(&nv, slots::VM1);
    assert!(
        !vm1_bank.committed,
        "vm1 still owes a verdict: {vm1_bank:?}"
    );

    let (status, body) = post_json(
        &router,
        "/vehicle/v1/components/vm2/updates",
        serde_json::json!({"id": next_update_id()}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "open_update: {body}");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("owes a verdict for in-trial") && msg.contains("vm1"),
        "expected the node-gate Trial refusal naming vm1, got: {body}"
    );
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn commit_trials_resolves_both_components_after_one_coalesced_reboot() {
    // The whole banked step end to end: prepare BOTH components, execute both,
    // take ONE activation reboot, then ONE node commit-trials
    // resolves the pair — the multi-component node verdict the engine issues.
    let (router, nv, keys) = make_node_router();

    flash_both_to_awaiting_verdict(&router, &keys).await;

    for component in ["vm1", "vm2"] {
        activation_reset(&router, component).await;
    }

    let (status, body) = post_json(
        &router,
        "/vehicle/v1/operations/x-ota-commit-trials/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit-trials: {body}");
    let committed = body["result"]["committed"].as_array().unwrap();
    assert!(
        committed.contains(&serde_json::json!("vm1"))
            && committed.contains(&serde_json::json!("vm2")),
        "one node verdict must resolve the whole step: {body}"
    );

    for set in [slots::VM1, slots::VM2] {
        let bank = bank_state(&nv, set);
        assert!(bank.committed, "{set:?} committed in NV: {bank:?}");
    }
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn x_update_verdict_resolves_both_components_after_one_coalesced_reboot() {
    // The whole banked step end to end: prepare BOTH components, execute both,
    // take ONE activation reboot, then ONE node commit-trials
    // resolves the pair — the multi-component node verdict the engine issues.
    let (router, nv, keys) = make_node_router();

    flash_both_to_awaiting_verdict(&router, &keys).await;

    for component in ["vm1", "vm2"] {
        activation_reset(&router, component).await;
    }

    let (status, body) = post_json(
        &router,
        "/vehicle/v1/operations/x-update-verdict/executions",
        serde_json::json!({"verdict": "commit"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "x-update-verdict: {body}");
    let committed = body["result"]["committed"].as_array().unwrap();
    assert!(
        committed.contains(&serde_json::json!("vm1"))
            && committed.contains(&serde_json::json!("vm2")),
        "one node verdict must resolve the whole step: {body}"
    );

    for set in [slots::VM1, slots::VM2] {
        let bank = bank_state(&nv, set);
        assert!(bank.committed, "{set:?} committed in NV: {bank:?}");
    }
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn x_update_commit_resolves_both_components_after_one_coalesced_reboot() {
    // Same banked step as the alias test above, driven through the verb
    // operation with no request body.
    let (router, nv, keys) = make_node_router();

    flash_both_to_awaiting_verdict(&router, &keys).await;

    for component in ["vm1", "vm2"] {
        activation_reset(&router, component).await;
    }

    let (status, body) = post_json(
        &router,
        "/vehicle/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "x-update-commit: {body}");
    assert_eq!(body["operation_id"], "x-update-commit");
    let committed = body["result"]["committed"].as_array().unwrap();
    assert!(
        committed.contains(&serde_json::json!("vm1"))
            && committed.contains(&serde_json::json!("vm2")),
        "one node commit must resolve the whole step: {body}"
    );

    for set in [slots::VM1, slots::VM2] {
        let bank = bank_state(&nv, set);
        assert!(bank.committed, "{set:?} committed in NV: {bank:?}");
    }
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn node_verdict_ops_are_served_on_the_v1_tree_beside_sovdd() {
    // Merged over SOVDd's own two-tree router (the vm-sovd composition): the
    // `/v1` verbs resolve to the vendor ops and answer like the legacy twins.
    let (router, _nv, _keys) = make_node_router();

    for op in ["x-update-commit", "x-update-rollback"] {
        let suffix = format!("/operations/{op}/executions");
        let (v1_status, v1) =
            post_json(&router, &format!("/v1{suffix}"), serde_json::json!({})).await;
        let (legacy_status, legacy) = post_json(
            &router,
            &format!("/vehicle/v1{suffix}"),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(v1_status, StatusCode::OK, "{op}: {v1}");
        assert_eq!(v1_status, legacy_status, "{op}");
        assert_eq!(v1["operation_id"], op);
        assert_eq!(v1["status"], legacy["status"], "{op}");
        assert_eq!(v1["result"], legacy["result"], "{op}");
    }
}

// --- x-update-state `banks` member ---

/// Write `files` (name, bytes) into `images/<id>/<bank_x>` and sign an IVD
/// manifest over them with the test keystore's IVD key.
#[cfg(feature = "legacy-tree")]
fn seal_test_bank(
    crypto: &dyn hsm::HsmCryptoProvider,
    images: &Path,
    id: &str,
    bank: Bank,
    files: &[(&str, &[u8])],
    install_boot_id: Option<&str>,
) {
    let dir = images
        .join(id)
        .join(component_mgr::bank_provider::bank_dir_name(bank));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    hsm::ivd::sign_bank_crypto_at(
        crypto,
        &dir,
        1,
        hsm::ivd::IvdIdentity::default(),
        install_boot_id,
        None,
    )
    .unwrap();
}

/// Bank activator that needs a node reset to apply an activated bank.
struct NodeResetActivator;
impl machine_mgr::BankActivator for NodeResetActivator {
    fn activate(&self, _dir: &Path) -> Result<(), machine_mgr::BankActivatorError> {
        Ok(())
    }
    fn reset_kind(&self) -> machine_mgr::ResetKind {
        machine_mgr::ResetKind::RequiresEcuReset
    }
}

/// A node with vm1 + vm2 over on-disk `IvdBankProvider`s, served through
/// `update_state_router`, running in node boot "boot-a". vm1 (local reset):
/// bank A sealed with two files in "boot-a", bank B empty. vm2 (node reset):
/// bank A sealed in "boot-a", bank B sealed with no boot id. `selector` is
/// attached to both providers when given. Hands back the tempdir to keep it
/// alive.
#[cfg(feature = "legacy-tree")]
fn make_banks_router(selector: Option<SharedSystemBankState>) -> (axum::Router, tempfile::TempDir) {
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);

    let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
    let mut boot_state = NvBootState::default();
    nv.write_boot_state(&mut boot_state).unwrap();
    let nv = Arc::new(Mutex::new(nv));

    let tmp = tempfile::tempdir().unwrap();
    let ks = provisioned_keystore(tmp.path());
    let crypto = hsm_sim_backend::SimHsm::new(ks.clone());
    let images = tmp.path().join("images");
    seal_test_bank(
        &crypto,
        &images,
        "vm1",
        Bank::A,
        &[("kernel", b"kernel-a"), ("rootfs", b"rootfs-a-bytes")],
        Some("boot-a"),
    );
    seal_test_bank(
        &crypto,
        &images,
        "vm2",
        Bank::A,
        &[("kernel", b"vm2-a")],
        Some("boot-a"),
    );
    seal_test_bank(
        &crypto,
        &images,
        "vm2",
        Bank::B,
        &[("kernel", b"vm2-bb")],
        None,
    );

    let coord = Arc::new(NodeCoordinator::new());
    let mut machine = MachineRegistry::builder(EntityInfo {
        id: "vehicle".into(),
        name: "vehicle".into(),
        entity_type: "vehicle".into(),
        description: None,
        href: "/vehicle/v1".into(),
        status: None,
    });
    for (id, set) in [("vm1", slots::VM1), ("vm2", slots::VM2)] {
        let activator: Option<Arc<dyn machine_mgr::BankActivator>> =
            (id == "vm2").then(|| Arc::new(NodeResetActivator) as _);
        let provider = Arc::new(
            IvdBankProvider::new(
                nv.clone(),
                set,
                false,
                Some(images.clone()),
                id.into(),
                None,
                activator,
                selector.clone(),
            )
            .with_node_boot_id(Some("boot-a".to_string())),
        );
        let backend = Arc::new(
            ComponentBackend::new(
                set,
                nv.clone(),
                manifest_provider.clone(),
                ComponentConfig::default(),
            )
            .with_id(id.to_string())
            .with_bank_provider(provider),
        );
        machine = machine.with(ComponentAdapter::new(backend));
    }

    let router =
        component_mgr::sovd::routes::update_state_router(coord, Arc::new(machine.build().unwrap()));
    (router, tmp)
}

#[cfg(feature = "legacy-tree")]
fn is_sha256_hex(v: &serde_json::Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn update_state_reports_bank_contents_per_component() {
    let (router, _tmp) = make_banks_router(None);
    let (status, body) = get(&router, "/vehicle/v1/data/x-update-state").await;
    assert_eq!(status, StatusCode::OK);
    let banks = body["banks"].as_array().expect("banks array");
    assert_eq!(banks.len(), 2);

    let vm1 = &banks[0];
    assert_eq!(vm1["id"], "vm1");
    assert_eq!(vm1["active"]["bank"], "A");
    let images = vm1["active"]["images"].as_object().unwrap();
    assert_eq!(images.len(), 2);
    assert_eq!(images["kernel"]["size"], 8);
    assert_eq!(images["rootfs"]["size"], 14);
    assert!(is_sha256_hex(&images["kernel"]["sha256"]));
    assert!(is_sha256_hex(&images["rootfs"]["sha256"]));
    assert_eq!(vm1["inactive"], serde_json::Value::Null);
    assert_eq!(vm1["in_trial"], false);
    // Sealed in the running boot, but a local-reset component owes no node reset.
    assert_eq!(vm1["active"]["install_boot_id"], "boot-a");
    assert_eq!(vm1["pending_reset"], false);

    let vm2 = &banks[1];
    assert_eq!(vm2["id"], "vm2");
    assert_eq!(vm2["active"]["bank"], "A");
    assert_eq!(vm2["active"]["images"]["kernel"]["size"], 5);
    assert_eq!(vm2["inactive"]["bank"], "B");
    assert_eq!(vm2["inactive"]["images"]["kernel"]["size"], 6);
    assert!(is_sha256_hex(
        &vm2["inactive"]["images"]["kernel"]["sha256"]
    ));
    assert_eq!(vm2["in_trial"], false);
    // A node-reset component whose active bank was sealed in the running boot.
    assert_eq!(vm2["active"]["install_boot_id"], "boot-a");
    assert_eq!(vm2["inactive"]["install_boot_id"], serde_json::Value::Null);
    assert_eq!(vm2["pending_reset"], true);

    // The x-ota alias serves the identical body.
    let (_, ota) = get(&router, "/vehicle/v1/data/x-ota-update-state").await;
    assert_eq!(ota, body);
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn update_state_in_trial_follows_boot_vector() {
    // Boot vector in a file store: committed floor has vm1 + vm2 on A; the
    // booted selection moves vm1 to B (with images), vm2 unchanged.
    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tmp.path().join("selector");
    std::fs::create_dir_all(&store_dir).unwrap();
    {
        let mut m = SystemBankManager::load(Box::new(FileSelectorStore::new(
            &store_dir,
            Box::new(TestSigner),
        )))
        .unwrap();
        m.stage("vm1", Bank::A, Default::default());
        m.stage("vm2", Bank::A, Default::default());
        m.seal(None).unwrap();
        m.commit().unwrap();
        let images = [(
            "kernel".to_string(),
            ImageEntry {
                size: 8,
                sha256: [0x11; 32],
            },
        )]
        .into_iter()
        .collect();
        m.stage("vm1", Bank::B, images);
        m.seal(None).unwrap();
    }
    let selector: SharedSystemBankState = Arc::new(std::sync::RwLock::new(
        SystemBankManager::load(Box::new(FileSelectorStore::new(
            &store_dir,
            Box::new(TestSigner),
        )))
        .unwrap(),
    ));

    let (router, _banks_tmp) = make_banks_router(Some(selector));
    let (status, body) = get(&router, "/vehicle/v1/data/x-update-state").await;
    assert_eq!(status, StatusCode::OK);
    let banks = body["banks"].as_array().expect("banks array");

    let vm1 = &banks[0];
    assert_eq!(vm1["id"], "vm1");
    assert_eq!(vm1["active"]["bank"], "B");
    assert_eq!(vm1["inactive"]["bank"], "A");
    assert_eq!(vm1["in_trial"], true);

    let vm2 = &banks[1];
    assert_eq!(vm2["id"], "vm2");
    assert_eq!(vm2["in_trial"], false);
}

// --- boot-vector transaction header + trial boot count ---

/// vm1 + vm2 over on-disk `IvdBankProvider`s sharing one file-backed boot
/// vector (floor: both on A). vm1 is then activated onto B at node boot
/// "boot-a" and NV holds it in trial. With `vm2_nv_trial`, NV also holds vm2
/// in trial while the boot vector does not (a component the vector says is not
/// a member).
struct TrialNode {
    #[cfg(feature = "legacy-tree")]
    machine: Arc<MachineRegistry>,
    #[cfg(feature = "legacy-tree")]
    nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
    store_dir: PathBuf,
    _tmp: tempfile::TempDir,
}

impl TrialNode {
    fn new(vm2_nv_trial: bool) -> Self {
        let keys = generate_test_keys();
        let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
        suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
        let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);

        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("selector");
        let selector: SharedSystemBankState = Arc::new(std::sync::RwLock::new(
            SystemBankManager::load(Box::new(FileSelectorStore::new(
                &store_dir,
                Box::new(TestSigner),
            )))
            .unwrap(),
        ));
        {
            let mut g = selector.write().unwrap();
            g.stage("vm1", Bank::A, Default::default());
            g.stage("vm2", Bank::A, Default::default());
            g.seal(None).unwrap();
            g.commit().unwrap();
        }

        let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
        let mut boot_state = NvBootState::default();
        boot_state.banks[slots::VM1.as_index()] = BankBootState {
            active_bank: Bank::B,
            committed: false,
            boot_count: 1,
        };
        if vm2_nv_trial {
            boot_state.banks[slots::VM2.as_index()] = BankBootState {
                active_bank: Bank::B,
                committed: false,
                boot_count: 1,
            };
        }
        nv.write_boot_state(&mut boot_state).unwrap();
        for set in [slots::VM1, slots::VM2] {
            let mut meta = NvFwMeta {
                gen: 1,
                ..Default::default()
            };
            nv.write_fw_meta(set, Bank::A, &mut meta).unwrap();
        }
        let nv = Arc::new(Mutex::new(nv));

        let images = tmp.path().join("images");
        let mut machine = MachineRegistry::builder(EntityInfo {
            id: "vehicle".into(),
            name: "vehicle".into(),
            entity_type: "vehicle".into(),
            description: None,
            href: "/vehicle/v1".into(),
            status: None,
        })
        .with_shared_selector(selector.clone());
        for (id, set) in [("vm1", slots::VM1), ("vm2", slots::VM2)] {
            let provider = Arc::new(
                IvdBankProvider::new(
                    nv.clone(),
                    set,
                    false,
                    Some(images.clone()),
                    id.into(),
                    None,
                    None,
                    Some(selector.clone()),
                )
                .with_node_boot_id(Some("boot-a".to_string())),
            );
            if id == "vm1" {
                provider.activate(Bank::B).unwrap();
            }
            let backend = Arc::new(
                ComponentBackend::new(
                    set,
                    nv.clone(),
                    manifest_provider.clone(),
                    ComponentConfig::default(),
                )
                .with_id(id.to_string())
                .with_bank_provider(provider),
            );
            machine = machine.with(ComponentAdapter::new(backend));
        }

        Self {
            #[cfg(feature = "legacy-tree")]
            machine: Arc::new(machine.build().unwrap()),
            #[cfg(feature = "legacy-tree")]
            nv,
            store_dir,
            _tmp: tmp,
        }
    }

    /// The update-state (node-level data on `/v1`, `update_state_router` on
    /// the legacy tree) and node verdict routes over this node, reporting
    /// through `coord`.
    #[cfg(feature = "legacy-tree")]
    fn router(&self, coord: Arc<NodeCoordinator>) -> axum::Router {
        let state = sovd_api::AppState::new(HashMap::new()).with_node_data(Arc::new(
            component_mgr::sovd::routes::UpdateStateData::new(coord.clone(), self.machine.clone()),
        ));
        sovd_api::create_router(state.clone())
            .merge(component_mgr::sovd::routes::update_state_router(
                coord,
                self.machine.clone(),
            ))
            .merge(component_mgr::sovd::routes::node_verdict_router(
                self.machine.clone(),
                state,
            ))
    }

    fn store(&self) -> FileSelectorStore {
        FileSelectorStore::new(&self.store_dir, Box::new(TestSigner))
    }
}

#[cfg(feature = "legacy-tree")]
fn coord_at(boot_id: &str) -> Arc<NodeCoordinator> {
    Arc::new(NodeCoordinator::new().with_node_boot_id(boot_id))
}

#[tokio::test]
async fn activate_arms_the_primary_transaction_header() {
    let node = TrialNode::new(false);
    let primary = node.store().read_primary().unwrap().unwrap();
    let (gen, t) = node
        .store()
        .read_transaction()
        .unwrap()
        .expect("the header is recorded");
    assert_eq!(
        gen, primary.generation,
        "recorded for the primary generation"
    );
    assert_ne!(
        gen,
        node.store().read_secondary().unwrap().unwrap().generation
    );
    assert_eq!(t.armed_boot_id, boot_id_digest("boot-a"));
    assert_eq!(t.trial_boots, 0);
    assert_eq!(t.resolution, None);
}

/// A trial has no boot limit: every boot is counted and reported, and
/// however many there are, the node stays in trial until a verdict.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn trial_boots_are_counted_and_never_roll_the_node_back() {
    let node = TrialNode::new(false);
    for (i, id) in ["boot-b", "boot-c", "boot-d", "boot-e", "boot-f"]
        .iter()
        .enumerate()
    {
        let out = node.machine.observe_node_boot(&coord_at(id)).await;
        assert_eq!(out.trial_boots, Some(i as u8 + 1));
        // A process restart within the same boot counts nothing.
        let out = node.machine.observe_node_boot(&coord_at(id)).await;
        assert_eq!(out.trial_boots, Some(i as u8 + 1));
    }
    assert!(
        !bank_state(&node.nv, slots::VM1).committed,
        "still in trial"
    );
    assert_eq!(
        node.store().read_primary().unwrap().unwrap().entries["vm1"].bank,
        Bank::B
    );

    let router = node.router(coord_at("boot-f"));
    let (status, read) = get(&router, "/v1/data/x-update-state").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["id"], "x-update-state", "{read}");
    let body = &read["data"];
    assert_eq!(body["banks"][0]["in_trial"], true);
    assert_eq!(body["trial_boots"], 5);
    assert_eq!(body["resolution"], serde_json::Value::Null);
    assert!(body.get("trial_boot_limit").is_none(), "{body}");
    // The frozen legacy tree keeps the member, always null.
    let (status, legacy) = get(&router, "/vehicle/v1/data/x-update-state").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy["trial_boot_limit"], serde_json::Value::Null);
    // ... and lacks `reboot_reason`, which only `/v1` carries.
    assert_eq!(body["reboot_reason"], serde_json::Value::Null);
    assert!(legacy.get("reboot_reason").is_none(), "{legacy}");
    assert_eq!(
        legacy.as_object().unwrap().len(),
        body.as_object().unwrap().len()
    );
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn verdict_skips_a_component_the_boot_vector_says_is_not_in_trial() {
    // NV holds vm2 in trial, the boot vector does not: vm2 is not a member.
    let node = TrialNode::new(true);
    let router = node.router(coord_at("boot-b"));
    let (status, body) = post_json(
        &router,
        "/vehicle/v1/operations/x-update-verdict/executions",
        serde_json::json!({"verdict": "rollback"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["rolled_back"], serde_json::json!(["vm1"]));
    assert_eq!(body["result"]["skipped"], serde_json::json!(["vm2"]));
    assert!(bank_state(&node.nv, slots::VM1).committed);
    assert!(
        !bank_state(&node.nv, slots::VM2).committed,
        "vm2 left alone"
    );
}

// --- verdict scope: every component settles by the node operation (/v1) ---

/// vm1 (local reset) + vm2 (node reset, `NodeResetActivator`) served through
/// the SOVDd router on both trees.
#[cfg(feature = "legacy-tree")]
fn make_verdict_scope_router() -> (axum::Router, TestKeys) {
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);

    let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
    let mut boot_state = NvBootState::default();
    nv.write_boot_state(&mut boot_state).unwrap();
    let nv = Arc::new(Mutex::new(nv));

    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    for (id, set) in [("vm1", slots::VM1), ("vm2", slots::VM2)] {
        let mut backend = ComponentBackend::new(
            set,
            nv.clone(),
            manifest_provider.clone(),
            ComponentConfig::default(),
        )
        .with_id(id.to_string());
        if id == "vm2" {
            backend = backend.with_bank_activator(Arc::new(NodeResetActivator));
        }
        backends.insert(id.to_string(), Arc::new(backend));
    }
    let router = sovd_api::create_router(sovd_api::AppState::new(backends));
    (router, keys)
}

/// `PUT uri` with no body; the status and the raw body text.
#[cfg(feature = "legacy-tree")]
async fn put_empty_text(router: &axum::Router, uri: &str) -> (StatusCode, String) {
    let resp = router
        .clone()
        .oneshot(Request::put(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Register an update on `component` (no payload); its id.
#[cfg(feature = "legacy-tree")]
async fn register_update(router: &axum::Router, component: &str) -> String {
    let (status, body) = post_json(
        router,
        &format!("/vehicle/v1/components/{component}/updates"),
        serde_json::json!({"id": next_update_id()}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register_update: {body}");
    body["update_id"].as_str().unwrap().to_string()
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_refuses_per_update_verdict_on_node_reset_member() {
    let (router, keys) = make_verdict_scope_router();
    let update_id = flash_to_awaiting_verdict(
        &router,
        "vm2",
        make_test_suit_envelope(&keys, "vm2", 2, &vec![0xBB; 1024]),
    )
    .await;

    for verb in ["x-update-commit", "x-update-rollback"] {
        let (status, body) = put_empty_text(
            &router,
            &format!("/v1/components/vm2/updates/{update_id}/{verb}"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{verb}: {body}");
        assert!(
            body.contains("operations/x-update-commit/executions"),
            "{verb}: {body}"
        );
        assert!(!body.contains("trial mode"), "{verb}: {body}");
    }

    // Refused, not settled: the update still awaits its (node) verdict.
    let (_, status) = get(
        &router,
        &format!("/vehicle/v1/components/vm2/updates/{update_id}/status"),
    )
    .await;
    assert_eq!(status["x-ota-substate"], "awaiting-verdict", "{status}");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn vehicle_v1_per_update_verdict_on_node_reset_member_is_unchanged() {
    let (router, keys) = make_verdict_scope_router();
    let update_id = flash_to_awaiting_verdict(
        &router,
        "vm2",
        make_test_suit_envelope(&keys, "vm2", 2, &vec![0xBB; 1024]),
    )
    .await;
    // No activation_reset: vm2 (node reset, no vm-service) cannot restart itself
    // (501), so the legacy commit is not scope-refused but meets the
    // pre-reboot activation precondition instead.
    let (status, body) = put_empty_text(
        &router,
        &format!("/vehicle/v1/components/vm2/updates/{update_id}/x-update-commit"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("AwaitingReboot"), "{body}");
    assert!(
        !body.contains("operations/x-update-commit/executions"),
        "{body}"
    );
}

/// A vm-service stand-in on an ephemeral loopback port: `GET` (the health
/// probe) reports a stopped guest, anything else (the start/restart notify)
/// gets an empty `200 OK`.
#[cfg(feature = "legacy-tree")]
async fn stub_vm_service() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 512];
                let size = stream.read(&mut buf).await.unwrap_or(0);
                let body = if buf[..size].starts_with(b"GET ") {
                    r#"{"status":"stopped","guest_state":null,"hb_seq":null,"boot_id":null}"#
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn host_restart_is_not_supported_while_a_vm_service_guest_restarts() {
    // Both node-reset banked components; only the guest has a vm-service to
    // relaunch it. The host cannot restart itself: 501, not a fake activation.
    let keys = generate_test_keys();
    let manifests: Arc<dyn ManifestProvider> =
        Arc::new(SuitProvider::new(keys.trust_anchor.clone()));
    let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
    nv.write_boot_state(&mut NvBootState::default()).unwrap();
    let nv = Arc::new(Mutex::new(nv));
    let vm_service = stub_vm_service().await;
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    for (id, set, addr) in [
        ("host", slots::OS, None),
        ("vm1", slots::VM1, Some(vm_service)),
    ] {
        let backend = ComponentBackend::with_options(
            set,
            nv.clone(),
            manifests.clone(),
            ComponentConfig::default(),
            addr,
            None,
            None,
        )
        .with_id(id.to_string())
        .with_bank_activator(Arc::new(NodeResetActivator));
        backends.insert(id.to_string(), Arc::new(backend));
    }
    let router = sovd_api::create_router(sovd_api::AppState::new(backends));

    let (status, body) = put_json(
        &router,
        "/vehicle/v1/components/host/status/restart",
        serde_json::json!({ "reset_type": "hard" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    activation_reset(&router, "vm1").await;
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_update_status_reports_verdict_scope() {
    let (router, _keys) = make_verdict_scope_router();
    for component in ["vm1", "vm2"] {
        let update_id = register_update(&router, component).await;
        let (status, body) = get(
            &router,
            &format!("/v1/components/{component}/updates/{update_id}/status"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["x-update"]["verdict_scope"], "node", "{body}");

        // The legacy tree keeps its body as it was.
        let (_, legacy) = get(
            &router,
            &format!("/vehicle/v1/components/{component}/updates/{update_id}/status"),
        )
        .await;
        assert!(
            legacy["x-update"].get("verdict_scope").is_none(),
            "{legacy}"
        );
    }
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_component_capabilities_report_verdict_scope() {
    let (router, _keys) = make_verdict_scope_router();
    for component in ["vm1", "vm2"] {
        let (status, body) = get(&router, &format!("/v1/components/{component}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["capabilities"]["x-update"]["verdict_scope"], "node",
            "{body}"
        );
        // Every /v1 execute is orchestrated: no control mode to advertise.
        assert!(
            body["capabilities"]["x-update"].get("control").is_none(),
            "{body}"
        );

        // The legacy tree keeps its body as it was.
        let (_, legacy) = get(&router, &format!("/vehicle/v1/components/{component}")).await;
        assert!(
            legacy["capabilities"]["x-update"].get("control").is_none(),
            "{legacy}"
        );
    }
}

/// Every component takes pushed parts only (pull is not implemented): `/v1`
/// says so per component and per update target; the legacy tree says nothing.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_reports_push_only_transfer() {
    let (router, _keys) = make_verdict_scope_router();
    for component in ["vm1", "vm2"] {
        let (status, body) = get(&router, &format!("/v1/components/{component}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["capabilities"]["x-update"]["transfer"],
            serde_json::json!(["push"]),
            "{body}"
        );

        let (_, legacy) = get(&router, &format!("/vehicle/v1/components/{component}")).await;
        assert!(!legacy.to_string().contains("transfer"), "{legacy}");
    }

    let (status, root) = get(&router, "/v1").await;
    assert_eq!(status, StatusCode::OK, "{root}");
    assert_eq!(
        root["x-update"]["update-targets"],
        serde_json::json!(["vm1", "vm2"]),
        "{root}"
    );
    assert_eq!(
        root["x-update"]["transfer"],
        serde_json::json!({ "vm1": ["push"], "vm2": ["push"] }),
        "{root}"
    );

    let (status, legacy) = get(&router, "/vehicle/v1/").await;
    assert_eq!(status, StatusCode::OK, "{legacy}");
    assert!(!legacy.to_string().contains("transfer"), "{legacy}");
}

// --- verdict scope: members of the shared boot vector settle by the node operation ---

/// An empty, unsigned in-memory boot vector.
fn empty_selector() -> SharedSystemBankState {
    Arc::new(std::sync::RwLock::new(
        SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap(),
    ))
}

/// A vm1 backend over an `IvdBankProvider` with the given activator and boot
/// vector (the inline provider's other inputs: no images dir, no HSM).
fn vm1_backend_on(
    nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
    manifest_provider: Arc<dyn ManifestProvider>,
    activator: Option<Arc<dyn machine_mgr::BankActivator>>,
    selector: Option<SharedSystemBankState>,
) -> ComponentBackend<MemBlockDevice> {
    let provider = IvdBankProvider::new(
        nv.clone(),
        slots::VM1,
        false,
        None,
        "vm1".into(),
        None,
        activator,
        selector,
    )
    .with_component_id("vm1");
    ComponentBackend::new(
        slots::VM1,
        nv,
        manifest_provider,
        ComponentConfig::default(),
    )
    .with_id("vm1".to_string())
    .with_bank_provider(Arc::new(provider))
}

fn fresh_nv() -> Arc<Mutex<NvStore<MemBlockDevice>>> {
    let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
    nv.write_boot_state(&mut NvBootState::default()).unwrap();
    Arc::new(Mutex::new(nv))
}

/// The scope is a property of the update model, not of the bank: node for
/// every reset kind, on the shared boot vector or not.
#[test]
fn verdict_scope_is_node_for_every_component() {
    let keys = generate_test_keys();
    let manifests: Arc<dyn ManifestProvider> =
        Arc::new(SuitProvider::new(keys.trust_anchor.clone()));
    let node_reset = || Some(Arc::new(NodeResetActivator) as Arc<dyn machine_mgr::BankActivator>);
    for (activator, selector) in [
        (None, Some(empty_selector())),
        (None, None),
        (node_reset(), Some(empty_selector())),
        (node_reset(), None),
    ] {
        let local = activator.is_none();
        let on_vector = selector.is_some();
        let backend = vm1_backend_on(fresh_nv(), manifests.clone(), activator, selector);
        assert_eq!(
            backend.verdict_scope(),
            sovd_core::VerdictScope::Node,
            "local reset: {local}, on the vector: {on_vector}"
        );
    }
}

/// A component with a local reset and no boot selector reports `node`.
#[test]
fn verdict_scope_is_node_for_a_local_reset_component_off_the_vector() {
    let keys = generate_test_keys();
    let manifests: Arc<dyn ManifestProvider> =
        Arc::new(SuitProvider::new(keys.trust_anchor.clone()));
    let backend = vm1_backend_on(fresh_nv(), manifests, None, None);
    assert_eq!(
        backend.reset_kind(),
        machine_mgr::ResetKind::Local,
        "precondition: local reset"
    );
    assert_eq!(backend.verdict_scope(), sovd_core::VerdictScope::Node);
}

/// vm1 (local reset) attached to the shared boot vector, served through the
/// SOVDd router on both trees.
#[cfg(feature = "legacy-tree")]
fn make_vector_scope_router() -> (axum::Router, TestKeys) {
    let keys = generate_test_keys();
    let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
    suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
    let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);
    let backend = vm1_backend_on(fresh_nv(), manifest_provider, None, Some(empty_selector()));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".to_string(), Arc::new(backend));
    (
        sovd_api::create_router(sovd_api::AppState::new(backends)),
        keys,
    )
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_refuses_per_update_verdict_on_a_local_reset_vector_member() {
    let (router, keys) = make_vector_scope_router();
    let (_, body) = get(&router, "/v1/components/vm1").await;
    assert_eq!(
        body["capabilities"]["x-update"]["verdict_scope"], "node",
        "{body}"
    );

    let update_id = flash_to_awaiting_verdict(
        &router,
        "vm1",
        make_test_suit_envelope(&keys, "vm1", 2, &vec![0xBB; 1024]),
    )
    .await;
    activation_reset(&router, "vm1").await;

    for verb in ["x-update-commit", "x-update-rollback"] {
        let (status, body) = put_empty_text(
            &router,
            &format!("/v1/components/vm1/updates/{update_id}/{verb}"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{verb}: {body}");
        assert!(
            body.contains("operations/x-update-commit/executions"),
            "{verb}: {body}"
        );
    }
    let (_, status) = get(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/status"),
    )
    .await;
    assert_eq!(status["x-ota-substate"], "awaiting-verdict", "{status}");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn vehicle_v1_per_update_verdict_on_a_local_reset_vector_member_is_unchanged() {
    let (router, keys) = make_vector_scope_router();
    let update_id = flash_to_awaiting_verdict(
        &router,
        "vm1",
        make_test_suit_envelope(&keys, "vm1", 2, &vec![0xBB; 1024]),
    )
    .await;
    activation_reset(&router, "vm1").await;

    let (status, body) = put_empty_text(
        &router,
        &format!("/vehicle/v1/components/vm1/updates/{update_id}/x-update-commit"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let settled = poll_status_until_terminal(&router, "vm1", &update_id).await;
    assert_eq!(settled["status"], "completed", "{settled}");
    let (_, legacy) = get(&router, "/vehicle/v1/components/vm1").await;
    assert!(
        legacy["capabilities"]["x-update"]
            .get("verdict_scope")
            .is_none(),
        "{legacy}"
    );
}

// --- node verdict: settled through the members' waiting updates ---

/// A member as the node verdict sees it, counting the verdicts it is handed
/// directly (`commit_install` / `rollback_install`) — the path for a member
/// none of whose updates waits. A verdict settled through a waiting update
/// runs in that update's execute task instead and is not counted here.
#[cfg(feature = "legacy-tree")]
struct CountingMember {
    inner: Arc<dyn machine_mgr::Component>,
    direct_commits: AtomicUsize,
    direct_rollbacks: AtomicUsize,
}

#[cfg(feature = "legacy-tree")]
#[async_trait::async_trait]
impl machine_mgr::Component for CountingMember {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> &machine_mgr::Capabilities {
        self.inner.capabilities()
    }
    fn bank_set(&self) -> Option<BankSet> {
        self.inner.bank_set()
    }
    fn banks(&self) -> Option<machine_mgr::ComponentBanks> {
        self.inner.banks()
    }
    async fn activation_state(
        &self,
    ) -> machine_mgr::MachineResult<Option<machine_mgr::ActivationState>> {
        self.inner.activation_state().await
    }
    async fn preflight_commit(&self) -> machine_mgr::MachineResult<()> {
        self.inner.preflight_commit().await
    }
    async fn commit_install(&self, id: &machine_mgr::FlashId) -> machine_mgr::MachineResult<()> {
        self.direct_commits.fetch_add(1, Ordering::SeqCst);
        self.inner.commit_install(id).await
    }
    async fn rollback_install(&self, id: &machine_mgr::FlashId) -> machine_mgr::MachineResult<()> {
        self.direct_rollbacks.fetch_add(1, Ordering::SeqCst);
        self.inner.rollback_install(id).await
    }
}

/// Local-reset members on one shared boot vector (so each is a node
/// transaction member: verdict scope node on `/v1`), served by the SOVDd
/// router plus `node_verdict_router` over the same `AppState`, with the
/// node's update state as `/v1` node data.
#[cfg(feature = "legacy-tree")]
struct VerdictNode {
    router: axum::Router,
    state: sovd_api::AppState,
    machine: Arc<dyn machine_mgr::Machine>,
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    members: HashMap<String, Arc<CountingMember>>,
    nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
    store: InMemorySelectorStore,
    selector: SharedSystemBankState,
    keys: TestKeys,
}

#[cfg(feature = "legacy-tree")]
impl VerdictNode {
    /// `members`: `(id, bank set, supports_rollback)`, in registry order.
    fn new(members: &[(&str, BankSet, bool)]) -> Self {
        let keys = generate_test_keys();
        let suit_provider = SuitProvider::new(keys.trust_anchor.clone());
        suit_provider.update_keys(keys.trust_anchor.clone(), None, None);
        let manifest_provider: Arc<dyn ManifestProvider> = Arc::new(suit_provider);
        let nv = fresh_nv();
        // A committed generation to roll back to: every member on bank A.
        let store = InMemorySelectorStore::new();
        let selector: SharedSystemBankState = Arc::new(std::sync::RwLock::new(
            SystemBankManager::load(Box::new(store.clone())).unwrap(),
        ));
        {
            let mut g = selector.write().unwrap();
            for &(id, _, _) in members {
                g.stage(id, Bank::A, Default::default());
            }
            g.seal(None).unwrap();
            g.commit().unwrap();
        }
        let coord = Arc::new(NodeCoordinator::new().with_boot_vector(selector.clone()));

        let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
        let mut counted = HashMap::new();
        let mut machine = MachineRegistry::builder(EntityInfo {
            id: "vehicle".into(),
            name: "vehicle".into(),
            entity_type: "vehicle".into(),
            description: None,
            href: "/vehicle/v1".into(),
            status: None,
        })
        .with_shared_selector(selector.clone());
        for &(id, set, supports_rollback) in members {
            let provider = IvdBankProvider::new(
                nv.clone(),
                set,
                false,
                None,
                id.into(),
                None,
                None,
                Some(selector.clone()),
            )
            .with_component_id(id);
            let backend = Arc::new(
                ComponentBackend::new(
                    set,
                    nv.clone(),
                    manifest_provider.clone(),
                    ComponentConfig {
                        supports_rollback,
                        ..ComponentConfig::default()
                    },
                )
                .with_id(id.to_string())
                .with_bank_provider(Arc::new(provider))
                .with_node_coordinator(coord.clone()),
            );
            backends.insert(id.to_string(), backend.clone());
            let member = Arc::new(CountingMember {
                inner: Arc::new(ComponentAdapter::new(backend)),
                direct_commits: AtomicUsize::new(0),
                direct_rollbacks: AtomicUsize::new(0),
            });
            counted.insert(id.to_string(), member.clone());
            machine = machine.with_arc(member);
        }
        let machine: Arc<dyn machine_mgr::Machine> = Arc::new(machine.build().unwrap());
        let state = sovd_api::AppState::new(backends.clone()).with_node_data(Arc::new(
            component_mgr::sovd::routes::UpdateStateData::new(coord, machine.clone()),
        ));
        let router = sovd_api::create_router(state.clone()).merge(
            component_mgr::sovd::routes::node_verdict_router(machine.clone(), state.clone()),
        );
        Self {
            router,
            state,
            machine,
            backends,
            members: counted,
            nv,
            store,
            selector,
            keys,
        }
    }

    /// The same node after a process restart: a fresh `AppState` over the same
    /// backends holds no update, so none waits.
    fn restarted_router(&self) -> axum::Router {
        let state = sovd_api::AppState::new(self.backends.clone());
        sovd_api::create_router(state.clone()).merge(
            component_mgr::sovd::routes::node_verdict_router(self.machine.clone(), state),
        )
    }

    /// Register, upload, prepare and execute an update of `component` under
    /// `/v1` (every `/v1` execute is orchestrated), until it awaits a verdict:
    /// staged and armed, not restarted.
    async fn stage(&self, component: &str, seq: u64) -> String {
        self.stage_all(&[component], seq).await.remove(0)
    }

    /// [`stage`](Self::stage) for every one of `components`, as one campaign
    /// step: all prepared first, then each executed — an armed node takes no
    /// new session.
    async fn stage_all(&self, components: &[&str], seq: u64) -> Vec<String> {
        let mut ids = Vec::new();
        for component in components {
            ids.push(self.prepare(component, seq).await);
        }
        for (component, update_id) in components.iter().zip(&ids) {
            self.execute(component, update_id).await;
        }
        ids
    }

    /// Register, upload and prepare an update of `component` under `/v1`.
    async fn prepare(&self, component: &str, seq: u64) -> String {
        let update_id = self.upload(component, seq).await;
        let update = format!("/v1/components/{component}/updates/{update_id}");
        let (status, _) = put_empty(&self.router, &format!("{update}/prepare")).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let prepared = poll_status_until_terminal(&self.router, component, &update_id).await;
        assert_eq!(prepared["status"], "completed", "prepare: {prepared}");
        update_id
    }

    /// Register an update of `component` under `/v1` and upload its manifest,
    /// not prepared.
    async fn upload(&self, component: &str, seq: u64) -> String {
        let update_id = self.register(component).await;
        let update = format!("/v1/components/{component}/updates/{update_id}");
        let envelope = make_test_suit_envelope(&self.keys, component, seq, &vec![0xBB; 1024]);
        let (status, _) = put_bytes(
            &self.router,
            &format!("{update}/bulk-data/manifest"),
            envelope,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        update_id
    }

    /// Register an update of `component` under `/v1`: its session is open,
    /// nothing uploaded.
    async fn register(&self, component: &str) -> String {
        let (status, body) = post_json(
            &self.router,
            &format!("/v1/components/{component}/updates"),
            serde_json::json!({"id": next_update_id()}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "register: {body}");
        body["update_id"].as_str().unwrap().to_string()
    }

    /// Execute a prepared update of `component` under `/v1` until it awaits
    /// a verdict.
    async fn execute(&self, component: &str, update_id: &str) {
        let update = format!("/v1/components/{component}/updates/{update_id}");
        let (status, _) = put_empty(&self.router, &format!("{update}/execute")).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let waiting = poll_status_until_awaiting_verdict(&self.router, component, update_id).await;
        assert_eq!(waiting["x-ota-substate"], "awaiting-verdict", "{waiting}");
    }

    async fn v1_status(&self, component: &str, update_id: &str) -> serde_json::Value {
        let (status, body) = get(
            &self.router,
            &format!("/v1/components/{component}/updates/{update_id}/status"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// The update reads `x_state` on `/v1`, is deleted, and the component takes
    /// a new registration.
    async fn assert_settled(&self, component: &str, update_id: &str, x_state: &str) {
        let body = self.v1_status(component, update_id).await;
        assert_eq!(body["x-update"]["state"], x_state, "{component}: {body}");
        let (status, body) = delete(
            &self.router,
            &format!("/v1/components/{component}/updates/{update_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "delete {component}: {body}");
        let (status, body) = post_json(
            &self.router,
            &format!("/v1/components/{component}/updates"),
            serde_json::json!({"id": next_update_id()}),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "re-register {component}: {body}"
        );
    }

    fn direct(&self, component: &str) -> (usize, usize) {
        let m = &self.members[component];
        (
            m.direct_commits.load(Ordering::SeqCst),
            m.direct_rollbacks.load(Ordering::SeqCst),
        )
    }
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_commit_settles_the_members_waiting_update() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    let update_id = node.stage("vm1", 2).await;
    activation_reset(&node.router, "vm1").await;

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["committed"], serde_json::json!(["vm1"]));
    // Settled by the update's task (its COMMITTED below), never directly too.
    assert_eq!(node.direct("vm1"), (0, 0));
    assert!(bank_state(&node.nv, slots::VM1).committed);
    node.assert_settled("vm1", &update_id, "COMMITTED").await;
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_rollback_settles_the_members_waiting_update() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    let update_id = node.stage("vm1", 2).await;
    activation_reset(&node.router, "vm1").await;

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-rollback/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["rolled_back"], serde_json::json!(["vm1"]));
    assert_eq!(node.direct("vm1"), (0, 0));
    assert!(bank_state(&node.nv, slots::VM1).committed);
    node.assert_settled("vm1", &update_id, "ROLLED_BACK").await;
}

/// Armed, its execute not yet waiting for the verdict: that ends by itself, so
/// the rollback is refused as busy, and is taken when given again.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_rollback_of_a_member_still_executing_is_refused_as_busy() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    let update_id = node.stage("vm1", 2).await;
    let set_substate = |substate| {
        let mut updates = node.state.updates.0.lock();
        updates.values_mut().next().unwrap().substate = substate;
    };
    let roll_back = || {
        post_json(
            &node.router,
            "/v1/operations/x-update-rollback/executions",
            serde_json::json!({}),
        )
    };

    set_substate(None);
    let (status, body) = roll_back().await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["result"],
        serde_json::json!({
            "rolled_back": [],
            "skipped": [],
            "refused": [{ "id": "vm1", "reason": "busy" }],
        })
    );

    set_substate(Some("awaiting-verdict"));
    let (status, body) = roll_back().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    node.assert_settled("vm1", &update_id, "ROLLED_BACK").await;
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_rollback_covers_members_staged_but_not_restarted() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let [vm1, vm2] = <[String; 2]>::try_from(node.stage_all(&["vm1", "vm2"], 2).await).unwrap();

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-rollback/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"]["rolled_back"],
        serde_json::json!(["vm1", "vm2"])
    );
    assert_eq!(body["result"]["skipped"], serde_json::json!([]));
    for set in [slots::VM1, slots::VM2] {
        assert!(bank_state(&node.nv, set).committed, "{set:?}");
    }
    assert!(!node.selector.read().unwrap().is_trial());

    let (status, read) = get(&node.router, "/v1/data/x-update-state").await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["data"]["phase"], "Idle", "{read}");
    assert_eq!(read["data"]["components"], serde_json::json!([]), "{read}");
    assert_eq!(read["data"]["reboot_owed"], serde_json::json!([]), "{read}");

    node.assert_settled("vm1", &vm1, "ROLLED_BACK").await;
    node.assert_settled("vm2", &vm2, "ROLLED_BACK").await;
    assert_eq!(node.direct("vm1"), (0, 0));
    assert_eq!(node.direct("vm2"), (0, 0));
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_rollback_settles_a_trial_and_a_staged_member_on_the_vector() {
    // Either member in trial, so the registry visits the trial one first in
    // one run and the staged one first in the other.
    for restarted in ["vm1", "vm2"] {
        let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
        let [vm1, vm2] = <[String; 2]>::try_from(node.stage_all(&["vm1", "vm2"], 2).await).unwrap();
        activation_reset(&node.router, restarted).await;

        let (status, body) = post_json(
            &node.router,
            "/v1/operations/x-update-rollback/executions",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{restarted}: {body}");
        assert_eq!(
            body["result"]["rolled_back"],
            serde_json::json!(["vm1", "vm2"]),
            "{restarted}"
        );
        for set in [slots::VM1, slots::VM2] {
            assert!(
                bank_state(&node.nv, set).committed,
                "{restarted}: {set:?} left in trial"
            );
        }
        {
            let sb = node.selector.read().unwrap();
            assert!(!sb.is_trial(), "{restarted}: vector reverted");
            assert_eq!(sb.generation(), sb.committed_generation(), "{restarted}");
        }
        node.assert_settled("vm1", &vm1, "ROLLED_BACK").await;
        node.assert_settled("vm2", &vm2, "ROLLED_BACK").await;
    }
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_rollback_skips_a_staged_member_without_rollback() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, false)]);
    let update_id = node.stage("vm1", 2).await;

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-rollback/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["rolled_back"], serde_json::json!([]));
    assert_eq!(body["result"]["skipped"], serde_json::json!(["vm1"]));
    assert_eq!(node.direct("vm1"), (0, 0));
    let status = node.v1_status("vm1", &update_id).await;
    assert_eq!(status["x-ota-substate"], "awaiting-verdict", "{status}");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_commit_refuses_a_staged_member() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    let update_id = node.stage("vm1", 2).await;
    let writes = node.store.write_count();

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("vm1: commit refused: armed, its restart has not been observed"),
        "{body}"
    );
    assert_eq!(body["result"]["committed"], serde_json::json!([]));
    assert_eq!(
        body["result"]["refused"],
        serde_json::json!([{ "id": "vm1", "reason": "restart_required" }])
    );
    assert_eq!(node.direct("vm1"), (0, 0));
    assert!(!bank_state(&node.nv, slots::VM1).committed);
    assert_eq!(node.store.write_count(), writes);
    assert!(node.selector.read().unwrap().is_trial());
    let status = node.v1_status("vm1", &update_id).await;
    assert_eq!(status["x-ota-substate"], "awaiting-verdict", "{status}");
}

/// The store writes of one boot-vector commit, measured on a vector of its
/// own.
#[cfg(feature = "legacy-tree")]
fn one_commit_cost() -> usize {
    let store = InMemorySelectorStore::new();
    let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
    m.stage("vm1", Bank::A, Default::default());
    m.seal(None).unwrap();
    let before = store.write_count();
    m.commit().unwrap();
    store.write_count() - before
}

/// The store writes of one boot-vector seal, measured on a vector of its own.
#[cfg(feature = "legacy-tree")]
fn one_seal_cost() -> usize {
    let store = InMemorySelectorStore::new();
    let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
    m.stage("vm1", Bank::A, Default::default());
    m.seal(None).unwrap();
    store.write_count()
}

/// Arming is a node operation: the execute on vm1 arms vm2 too, under one
/// seal, and SOVDd starts vm2's prepared update with it (the backend names
/// vm2 as a member), so vm2 awaits its verdict without an execute of its own;
/// vm2's execute is then accepted and changes nothing. One commit settles
/// both.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_one_execute_arms_every_prepared_member_with_one_seal() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let vm1 = node.prepare("vm1", 2).await;
    let vm2 = node.prepare("vm2", 2).await;
    let writes = node.store.write_count();

    node.execute("vm1", &vm1).await;
    let waiting = poll_status_until_awaiting_verdict(&node.router, "vm2", &vm2).await;
    assert_eq!(waiting["x-ota-substate"], "awaiting-verdict", "{waiting}");
    assert_eq!(node.store.write_count(), writes + one_seal_cost());
    for set in [slots::VM1, slots::VM2] {
        assert!(!bank_state(&node.nv, set).committed, "{set:?} armed");
    }
    node.execute("vm2", &vm2).await;
    assert_eq!(
        node.store.write_count(),
        writes + one_seal_cost(),
        "one seal in total"
    );

    activation_reset(&node.router, "vm1").await;
    activation_reset(&node.router, "vm2").await;
    let writes = node.store.write_count();
    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(node.store.write_count(), writes + one_commit_cost());
    node.assert_settled("vm1", &vm1, "COMMITTED").await;
    node.assert_settled("vm2", &vm2, "COMMITTED").await;
}

/// An execute on vm1 while vm2 is still uploading is refused before any
/// state change, naming vm2: vm1 stays prepared and nothing is written.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_execute_with_a_member_not_prepared_is_refused_and_changes_nothing() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let vm1 = node.prepare("vm1", 2).await;
    node.register("vm2").await;
    let writes = node.store.write_count();

    let (status, body) = put_json(
        &node.router,
        &format!("/v1/components/vm1/updates/{vm1}/execute"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error_code"], "precondition-not-fulfilled", "{body}");
    assert!(body["message"].as_str().unwrap().contains("vm2"), "{body}");
    let st = node.v1_status("vm1", &vm1).await;
    assert_eq!(
        (&st["phase"], &st["status"]),
        (&"prepare".into(), &"completed".into()),
        "{st}"
    );
    assert_eq!(node.store.write_count(), writes, "no store write");
}

/// An execute on vm1 while vm2's manifest is uploaded but not prepared is
/// refused, naming vm2, and arms nothing: no seal, the vector and both NV rows
/// unchanged, both updates where they were. Once vm2 is prepared the same
/// execute arms both under one seal — the refusal left nothing behind.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_execute_with_a_member_uploaded_but_not_prepared_is_refused_and_arms_nothing() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let vm1 = node.prepare("vm1", 2).await;
    let vm2 = node.upload("vm2", 2).await;
    let writes = node.store.write_count();
    let primary = node.store.read_primary().unwrap().unwrap().entries;
    let banks = [slots::VM1, slots::VM2].map(|set| bank_state(&node.nv, set));

    let (status, body) = put_json(
        &node.router,
        &format!("/v1/components/vm1/updates/{vm1}/execute"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error_code"], "precondition-not-fulfilled", "{body}");
    assert!(body["message"].as_str().unwrap().contains("vm2"), "{body}");

    assert_eq!(node.store.write_count(), writes, "no seal");
    assert_eq!(
        node.store.read_primary().unwrap().unwrap().entries,
        primary,
        "vector unchanged"
    );
    assert!(!node.selector.read().unwrap().is_trial());
    for (set, before) in [slots::VM1, slots::VM2].into_iter().zip(&banks) {
        let now = bank_state(&node.nv, set);
        assert!(now.committed, "{set:?}");
        assert_eq!(now.active_bank, before.active_bank, "{set:?}");
    }
    for (component, update_id, phase_status) in [
        ("vm1", &vm1, ("prepare", "completed")),
        ("vm2", &vm2, ("prepare", "pending")),
    ] {
        let st = node.v1_status(component, update_id).await;
        assert_eq!(
            (&st["phase"], &st["status"]),
            (&phase_status.0.into(), &phase_status.1.into()),
            "{component}: {st}"
        );
    }

    let update = format!("/v1/components/vm2/updates/{vm2}");
    let (status, _) = put_empty(&node.router, &format!("{update}/prepare")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let prepared = poll_status_until_terminal(&node.router, "vm2", &vm2).await;
    assert_eq!(prepared["status"], "completed", "prepare: {prepared}");
    let writes = node.store.write_count();

    node.execute("vm1", &vm1).await;
    let waiting = poll_status_until_awaiting_verdict(&node.router, "vm2", &vm2).await;
    assert_eq!(waiting["x-ota-substate"], "awaiting-verdict", "{waiting}");
    assert_eq!(node.store.write_count(), writes + one_seal_cost());
}

/// POST the node execute on `router` with `nonce`.
#[cfg(feature = "legacy-tree")]
async fn node_execute(router: &axum::Router, nonce: &str) -> (StatusCode, serde_json::Value) {
    post_json(
        router,
        "/v1/operations/x-update-execute/executions",
        serde_json::json!({ "nonce": nonce }),
    )
    .await
}

/// The node execute starts every prepared update of the node in one request,
/// under one seal; a repeat is accepted and changes nothing. After the
/// restart one node commit settles both.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_execute_arms_every_prepared_member() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let vm1 = node.prepare("vm1", 2).await;
    let vm2 = node.prepare("vm2", 2).await;
    let writes = node.store.write_count();

    let (status, body) = node_execute(&node.router, "n-1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["operation_id"], "x-update-execute", "{body}");
    assert_eq!(body["status"], "completed", "{body}");
    assert_eq!(body["nonce"], "n-1", "{body}");
    assert_eq!(body["result"]["armed"], serde_json::json!(["vm1", "vm2"]));
    assert_eq!(body["result"]["skipped"], serde_json::json!([]));
    for (component, update_id) in [("vm1", &vm1), ("vm2", &vm2)] {
        let waiting = poll_status_until_awaiting_verdict(&node.router, component, update_id).await;
        assert_eq!(waiting["x-ota-substate"], "awaiting-verdict", "{waiting}");
    }
    assert_eq!(node.store.write_count(), writes + one_seal_cost());

    let (status, body) = node_execute(&node.router, "n-2").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["nonce"], "n-2", "{body}");
    assert_eq!(body["result"]["armed"], serde_json::json!(["vm1", "vm2"]));
    assert_eq!(
        node.store.write_count(),
        writes + one_seal_cost(),
        "no further seal"
    );

    activation_reset(&node.router, "vm1").await;
    activation_reset(&node.router, "vm2").await;
    let writes = node.store.write_count();
    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"]["committed"],
        serde_json::json!(["vm1", "vm2"])
    );
    assert_eq!(node.store.write_count(), writes + one_commit_cost());
    node.assert_settled("vm1", &vm1, "COMMITTED").await;
    node.assert_settled("vm2", &vm2, "COMMITTED").await;
}

/// A member not prepared refuses the node execute, naming it; nothing starts.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_execute_with_a_member_not_prepared_starts_nothing() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let vm1 = node.prepare("vm1", 2).await;
    node.upload("vm2", 2).await;
    let writes = node.store.write_count();

    let (status, body) = node_execute(&node.router, "n").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "vm2: not prepared", "{body}");
    assert_eq!(body["result"]["armed"], serde_json::json!([]));
    let st = node.v1_status("vm1", &vm1).await;
    assert_eq!(
        (&st["phase"], &st["status"]),
        (&"prepare".into(), &"completed".into()),
        "{st}"
    );
    assert_eq!(node.store.write_count(), writes);
}

/// With nothing prepared the node execute arms nothing and succeeds.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_execute_with_nothing_prepared_arms_nothing() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let (status, body) = node_execute(&node.router, "n").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["armed"], serde_json::json!([]));
    assert_eq!(body["result"]["skipped"], serde_json::json!(["vm1", "vm2"]));
}

/// With a client present its scope must cover every member armed.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_execute_checks_the_client_scope_over_every_member() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let vm1 = node.prepare("vm1", 2).await;
    let vm2 = node.prepare("vm2", 2).await;
    let as_client = |scope: &str| {
        node.router
            .clone()
            .layer(axum::Extension(sovd_api::ClientContext {
                subject: "tester".into(),
                scopes: vec![scope.into()],
            }))
    };

    let (status, body) = node_execute(&as_client("component:vm1"), "n").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error_code"], "insufficient-access-rights", "{body}");
    assert!(body["message"].as_str().unwrap().contains("vm2"), "{body}");
    for (component, update_id) in [("vm1", &vm1), ("vm2", &vm2)] {
        let st = node.v1_status(component, update_id).await;
        assert_eq!(
            (&st["phase"], &st["status"]),
            (&"prepare".into(), &"completed".into()),
            "{st}"
        );
    }

    let (status, body) = node_execute(&as_client("component:*"), "n").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["armed"], serde_json::json!(["vm1", "vm2"]));
}

/// The node execute is served on `/v1` only: the legacy tree answers it as
/// an unknown operation.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn legacy_node_execute_is_an_unknown_operation() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    let (unknown, _) = post_json(
        &node.router,
        "/vehicle/v1/operations/x-no-such-op/executions",
        serde_json::json!({}),
    )
    .await;
    let (status, body) = post_json(
        &node.router,
        "/vehicle/v1/operations/x-update-execute/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, unknown, "{body}");
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_commit_commits_the_shared_vector_once() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let [vm1, vm2] = <[String; 2]>::try_from(node.stage_all(&["vm1", "vm2"], 2).await).unwrap();
    activation_reset(&node.router, "vm1").await;
    activation_reset(&node.router, "vm2").await;
    let writes = node.store.write_count();

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"]["committed"],
        serde_json::json!(["vm1", "vm2"])
    );
    assert_eq!(node.store.write_count(), writes + one_commit_cost());
    for set in [slots::VM1, slots::VM2] {
        assert!(bank_state(&node.nv, set).committed, "{set:?}");
    }
    assert!(!node.selector.read().unwrap().is_trial());
    node.assert_settled("vm1", &vm1, "COMMITTED").await;
    node.assert_settled("vm2", &vm2, "COMMITTED").await;
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_commit_with_an_armed_member_is_refused_and_the_rollback_reverts_both() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let [vm1, vm2] = <[String; 2]>::try_from(node.stage_all(&["vm1", "vm2"], 2).await).unwrap();
    activation_reset(&node.router, "vm2").await;
    let writes = node.store.write_count();

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("vm1: commit refused: armed"), "{body}");
    assert!(!error.contains("vm2"), "{body}");
    assert_eq!(node.store.write_count(), writes, "nothing written");
    assert!(!bank_state(&node.nv, slots::VM2).committed);
    assert!(node.selector.read().unwrap().is_trial());
    assert_eq!(node.direct("vm1"), (0, 0));
    assert_eq!(node.direct("vm2"), (0, 0));

    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-rollback/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"]["rolled_back"],
        serde_json::json!(["vm1", "vm2"])
    );
    for set in [slots::VM1, slots::VM2] {
        assert!(bank_state(&node.nv, set).committed, "{set:?}");
    }
    assert!(!node.selector.read().unwrap().is_trial());
    node.assert_settled("vm1", &vm1, "ROLLED_BACK").await;
    node.assert_settled("vm2", &vm2, "ROLLED_BACK").await;
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn v1_node_commit_whose_vector_commit_fails_is_completed_by_a_retry() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    node.stage_all(&["vm1", "vm2"], 2).await;
    activation_reset(&node.router, "vm1").await;
    activation_reset(&node.router, "vm2").await;
    let writes = node.store.write_count();

    node.store.set_fail_writes(true);
    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("boot vector: commit failed"),
        "{body}"
    );
    for set in [slots::VM1, slots::VM2] {
        assert!(bank_state(&node.nv, set).committed, "{set:?}");
    }
    assert!(node.selector.read().unwrap().is_trial(), "vector in trial");
    assert_eq!(node.store.write_count(), writes);

    node.store.set_fail_writes(false);
    let (status, body) = post_json(
        &node.router,
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["result"]["committed"],
        serde_json::json!(["vm1", "vm2"])
    );
    assert_eq!(node.store.write_count(), writes + one_commit_cost());
    assert!(!node.selector.read().unwrap().is_trial());
}

/// Outside a node verdict nothing holds the vector's commit: a member's own
/// commit writes it.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn a_direct_commit_outside_a_node_verdict_commits_the_vector() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    node.stage("vm1", 2).await;
    activation_reset(&node.router, "vm1").await;
    let writes = node.store.write_count();

    machine_mgr::Component::commit_install(&*node.members["vm1"], &machine_mgr::FlashId::new(""))
        .await
        .unwrap();
    assert_eq!(node.store.write_count(), writes + one_commit_cost());
    assert!(bank_state(&node.nv, slots::VM1).committed);
    assert!(!node.selector.read().unwrap().is_trial());
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn legacy_node_rollback_keeps_its_members_and_settles_the_acted_on() {
    let node = VerdictNode::new(&[("vm1", slots::VM1, true), ("vm2", slots::VM2, true)]);
    let [vm1, vm2] = <[String; 2]>::try_from(node.stage_all(&["vm1", "vm2"], 2).await).unwrap();
    activation_reset(&node.router, "vm1").await;

    let (status, body) = post_json(
        &node.router,
        "/vehicle/v1/operations/x-update-rollback/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The staged vm2 is not a member on the legacy tree, as before.
    assert_eq!(body["result"]["rolled_back"], serde_json::json!(["vm1"]));
    assert_eq!(body["result"]["skipped"], serde_json::json!(["vm2"]));
    assert_eq!(node.direct("vm1"), (0, 0));
    assert_eq!(node.direct("vm2"), (0, 0));
    node.assert_settled("vm1", &vm1, "ROLLED_BACK").await;
    let status = node.v1_status("vm2", &vm2).await;
    assert_eq!(status["x-ota-substate"], "awaiting-verdict", "{status}");
}

#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn node_verdict_without_a_waiting_update_acts_directly() {
    // Commit: an activated trial whose update the restarted process no longer
    // holds.
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    node.stage("vm1", 2).await;
    activation_reset(&node.router, "vm1").await;
    let (status, body) = post_json(
        &node.restarted_router(),
        "/v1/operations/x-update-commit/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["committed"], serde_json::json!(["vm1"]));
    assert_eq!(node.direct("vm1"), (1, 0));
    assert!(bank_state(&node.nv, slots::VM1).committed);

    // Rollback on `/v1`: a staged member, likewise.
    let node = VerdictNode::new(&[("vm1", slots::VM1, true)]);
    node.stage("vm1", 2).await;
    let (status, body) = post_json(
        &node.restarted_router(),
        "/v1/operations/x-update-rollback/executions",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["rolled_back"], serde_json::json!(["vm1"]));
    assert_eq!(node.direct("vm1"), (0, 1));
    assert!(bank_state(&node.nv, slots::VM1).committed);
    assert!(!node.selector.read().unwrap().is_trial());
}
