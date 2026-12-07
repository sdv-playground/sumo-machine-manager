//! The vendor contributions are tree-relative, so they are served on every
//! tree a build has: the node-level `operations` and `data` listings and the
//! `/v1` capability description carry them with and without `legacy-tree`.
//! Without `legacy-tree` the gateway serves no legacy tree: a request under
//! the legacy base answers as an unknown path does.
#![cfg(feature = "sovd-docs-hook")]

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use machine_mgr::{EntityInfo, Machine, MachineRegistry};
use tower::ServiceExt;

use component_mgr::sovd::authz::TieredAuthorizer;
use component_mgr::sovd::gateway::{gateway_router, gateway_router_with_state};
use component_mgr::sovd::routes::UpdateStateData;

fn machine() -> Arc<dyn Machine> {
    Arc::new(
        MachineRegistry::builder(EntityInfo {
            id: "vehicle".into(),
            name: "vehicle".into(),
            entity_type: "vehicle".into(),
            description: None,
            href: String::new(),
            status: None,
        })
        .build()
        .unwrap(),
    )
}

fn authorizer() -> Arc<dyn sovd_api::Authorizer> {
    Arc::new(TieredAuthorizer::new(Vec::new()))
}

/// The gateway over no backends, as a node `hpc` with the node's update state.
fn node_gateway() -> axum::Router {
    let machine = machine();
    let coord = Arc::new(machine_mgr::node_update::NodeCoordinator::new());
    let state = sovd_api::AppState::new(HashMap::new())
        .with_capability_extensions(component_mgr::sovd::openapi::capability_extensions())
        .with_node(sovd_api::NodeTopology::new("hpc", "hpc"))
        .unwrap()
        .with_node_data(Arc::new(UpdateStateData::new(coord, machine.clone())));
    let router = gateway_router_with_state(machine, state.clone(), authorizer(), b"a".to_vec());
    sovd_api::with_node_topology(router, &state)
}

async fn send(router: &axum::Router, method: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// The ids of a collection's `items`.
fn ids(body: &serde_json::Value) -> Vec<&str> {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn the_node_operations_list_the_contributed_operations() {
    let (status, body) = send(&node_gateway(), "GET", "/v1/components/hpc/operations").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        ids(&body),
        [
            "x-ota-commit-trials",
            "x-ota-pull-update",
            "x-ota-rollback-trials",
            "x-update-commit",
            "x-update-execute",
            "x-update-rollback",
            "x-update-verdict",
        ]
    );
    assert_eq!(
        body["items"][3]["href"],
        "/v1/components/hpc/operations/x-update-commit"
    );
}

#[tokio::test]
async fn the_node_data_lists_the_update_state() {
    let (status, body) = send(&node_gateway(), "GET", "/v1/components/hpc/data").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ids(&body), ["x-ota-update-state", "x-update-state"]);
    assert_eq!(
        body["items"][0]["href"],
        "/v1/components/hpc/data/x-ota-update-state"
    );
}

#[tokio::test]
async fn the_v1_docs_carry_the_contributed_paths() {
    let router = gateway_router(machine(), HashMap::new(), authorizer(), b"a".to_vec());
    let (status, doc) = send(&router, "GET", "/v1/docs").await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let paths = &doc["paths"];
    for path in [
        "/v1/operations/x-ota-pull-update/executions",
        "/v1/components/hsm/x-ecu-id",
        "/v1/components/{component_id}/updates/{update_id}/x-update-commit",
        "/v1/data/x-update-state",
    ] {
        assert!(paths.get(path).is_some(), "{path} missing: {paths}");
    }
    assert_eq!(
        paths["/v1/operations/x-update-commit/executions"]["post"]["operationId"],
        "x_update_commit"
    );
    assert!(
        doc["components"]["schemas"]
            .get("UpdateStateResponse")
            .is_some(),
        "{doc}"
    );
    assert_eq!(
        paths["/v1/operations/x-update-execute/executions"]["post"]["operationId"],
        "x_update_execute"
    );
}

/// The node execute is served on `/v1` only, so only `/v1` describes it.
#[cfg(feature = "legacy-tree")]
#[tokio::test]
async fn the_legacy_docs_do_not_carry_the_node_execute() {
    let router = gateway_router(machine(), HashMap::new(), authorizer(), b"a".to_vec());
    let (status, doc) = send(&router, "GET", "/vehicle/v1/docs").await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let paths = &doc["paths"];
    assert!(
        paths
            .get("/vehicle/v1/operations/x-update-commit/executions")
            .is_some(),
        "{paths}"
    );
    assert!(
        paths
            .get("/vehicle/v1/operations/x-update-execute/executions")
            .is_none(),
        "{paths}"
    );
}

/// Without the legacy tree, a request under its base is an unknown path: the
/// same 404 as under a base no tree has.
#[cfg(not(feature = "legacy-tree"))]
#[tokio::test]
async fn without_the_legacy_tree_its_base_is_an_unknown_path() {
    let router = gateway_router(machine(), HashMap::new(), authorizer(), b"a".to_vec());
    assert_eq!(
        send(&router, "GET", "/v1/components").await.0,
        StatusCode::OK
    );
    for (method, rest) in [
        ("GET", "/components"),
        ("GET", "/components/hsm/x-ecu-id"),
        ("GET", "/components/hsm/data/keys"),
        ("POST", "/operations/x-update-commit/executions"),
        ("POST", "/operations/x-ota-pull-update/executions"),
    ] {
        let (status, body) = send(&router, method, &format!("/vehicle/v1{rest}")).await;
        let unknown = send(&router, method, &format!("/no-such-base{rest}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {rest}: {body}");
        assert_eq!(
            (
                status,
                body.to_string().replace("/vehicle/v1", "/no-such-base")
            ),
            (unknown.0, unknown.1.to_string()),
            "{method} {rest}"
        );
    }
}
