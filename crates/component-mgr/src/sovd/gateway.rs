//! In-guest federating SOVD gateway composition.
//!
//! The gateway is the guest's single SOVD front door: it serves the onboard
//! pull-update operation + the guest's own component resources, and proxies
//! host-owned components to the host SOVD. This module owns the **pure router
//! assembly**. Constructing the host proxy backends is async + needs the live
//! host SOVD (`SovdProxyBackend::new` fetches entity info at construction), so
//! that is a startup concern: the deploying binary builds the
//! `sovd_proxy::SovdProxyBackend` entries and passes them in via `backends`.
//! Each proxy impls `DiagnosticBackend`, so a proxied host component is simply
//! another entry in the SOVD entity map — federation falls out of the map.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use machine_mgr::Machine;
use sovd_api::{create_router, AppState, Authorizer};
use sovd_core::DiagnosticBackend;

use crate::sovd::routes::{hsm_router, node_verdict_router, pull_update_router};

/// Build the in-guest federating gateway router.
///
/// `backends` is the SOVD entity map — the guest's own component backends PLUS
/// any host-owned components registered as proxy backends (proxying to the host
/// SOVD). Both local and proxied entries are served uniformly by
/// [`create_router`]; that is the federation.
///
/// Authorization is **route-scoped**: only the onboard pull-update route
/// enforces a token (inline, via `authorizer`), so we deliberately do NOT flip
/// on the global `create_router` authorizer — the
/// rest of the surface keeps its current behaviour (the separate,
/// already-tracked global-enforcement migration owns that). `trust_anchor` is
/// the device's pinned manifest-signing key (verifies every fetched campaign
/// dependency) — resolved once at gateway construction, since a guest gateway
/// only starts on a provisioned device.
pub fn gateway_router(
    machine: Arc<dyn Machine>,
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    authorizer: Arc<dyn Authorizer>,
    trust_anchor: Vec<u8>,
) -> Router {
    let state = AppState::new(backends);
    // Advertise the vendor extension ops in the merged §7.5 capability description
    // (feature off until the sovd-api hook is on the pinned git dep).
    #[cfg(feature = "sovd-docs-hook")]
    let state = state.with_capability_extensions(crate::sovd::openapi::capability_extensions());
    gateway_router_with_state(machine, state, authorizer, trust_anchor)
}

/// [`gateway_router`] over a caller-built `state` (its `backends` the entity
/// map, as there), taken as is — no capability extensions are added. For an
/// embedder that must hand the SAME state to something else as well, e.g.
/// `sovd_api::with_node_topology` around its final router when the state
/// carries a node (`AppState::with_node`).
pub fn gateway_router_with_state(
    machine: Arc<dyn Machine>,
    state: AppState,
    authorizer: Arc<dyn Authorizer>,
    trust_anchor: Vec<u8>,
) -> Router {
    let anchor: crate::sovd::pull_update::TrustAnchorSource =
        Arc::new(move || Some(trust_anchor.clone()));
    create_router(state.clone())
        .merge(hsm_router(machine.clone()))
        .merge(node_verdict_router(machine.clone(), state))
        .merge(pull_update_router(machine, authorizer, anchor))
}

#[cfg(test)]
#[cfg(feature = "legacy-tree")]
mod tests {
    use super::*;

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use machine_mgr::{Capabilities, Component, EntityInfo, MachineRegistry};
    use tower::ServiceExt;

    use crate::sovd::authz::TieredAuthorizer;

    /// A no-op component so the Machine has an entity to resolve.
    struct BareStub {
        caps: Capabilities,
    }

    #[async_trait]
    impl Component for BareStub {
        fn id(&self) -> &str {
            "vm1"
        }
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
    }

    fn test_machine() -> Arc<dyn Machine> {
        Arc::new(
            MachineRegistry::builder(EntityInfo {
                id: "vehicle".into(),
                name: "vehicle".into(),
                entity_type: "vehicle".into(),
                description: None,
                href: "/vehicle/v1".into(),
                status: None,
            })
            .with_arc(Arc::new(BareStub {
                caps: Capabilities::default(),
            }) as Arc<dyn Component>)
            .build()
            .unwrap(),
        )
    }

    /// The gateway wires the onboard pull-update route AND its route-scoped
    /// authz: a tokenless request is rejected (401) before any install — proving
    /// the route is reachable through the composed gateway and the inline
    /// authorizer runs.
    #[tokio::test]
    async fn gateway_enforces_authz_on_pull_update() {
        let authorizer: Arc<dyn Authorizer> = Arc::new(TieredAuthorizer::new(Vec::new()));
        let router = gateway_router(
            test_machine(),
            HashMap::new(),
            authorizer,
            b"anchor".to_vec(),
        );

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/vehicle/v1/operations/x-ota-pull-update/executions")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"component":"vm1","l1_base64":"","cas_base_url":"http://localhost"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// The vendor verdict ops are merged on the `/v1` tree too: the commit the
    /// SOVDd `/v1` refusal names is served, answering like its legacy twin.
    #[tokio::test]
    async fn gateway_serves_x_update_commit_on_the_v1_tree() {
        let authorizer: Arc<dyn Authorizer> = Arc::new(TieredAuthorizer::new(Vec::new()));
        let router = gateway_router(
            test_machine(),
            HashMap::new(),
            authorizer,
            b"anchor".to_vec(),
        );

        let mut statuses = Vec::new();
        for base in ["/v1", "/vehicle/v1"] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("{base}/operations/x-update-commit/executions"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(resp.status());
        }

        assert_ne!(statuses[0], StatusCode::NOT_FOUND);
        assert_eq!(statuses[0], statuses[1]);
    }
}
