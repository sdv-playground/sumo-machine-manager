//! Code-first OpenAPI 3.1 document for the VENDOR EXTENSION surface
//! (`x-*`) of the machine-manager SOVD servers.
//!
//! Generated with `utoipa` from the actual handlers/types in [`super::routes`]
//! and [`super::pull_update`] (plus the three SOVDd-resident `x-ota-*` update
//! verbs, declared here as path carriers because their handlers live in
//! SOVDd). The ISO 17978-3 base surface is deliberately NOT annotated — the
//! document delegates it by reference (see the `info.description`).
//!
//! Two consumers:
//!   * `docs/openapi-extensions.json` — the committed, reviewable subset, kept
//!     current by `tests/openapi_current.rs` (`UPDATE_OPENAPI=1` rewrites it).
//!   * the live `GET {base}/docs` capability description of each served tree —
//!     the vendor paths (tree-relative: what follows the base) + schemas are
//!     contributed to SOVDd's §7.5 document via its neutral
//!     `CapabilityExtensions` hook (see [`capability_extensions`]).
//!
//! SOVDd merges one schema set into the documents of both trees, so the
//! schemas are the frozen legacy tree's: `UpdateStateResponse` still lists
//! the optional `trial_boot_limit`, which only `/vehicle/v1` serves (always
//! null) and `/v1` omits; and the optional `reboot_reason`, which only `/v1`
//! serves.

/// The bearer security scheme (`x-ota-pull-update` is the only op that
/// requires it; the dev/sim binary defaults to open auth).
struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

#[derive(utoipa::OpenApi)]
#[openapi(
    info(
        title = "sumo-machine-manager SOVD — vendor extensions (x-*)",
        description = "OpenAPI 3.1 description of the VENDOR EXTENSION surface (the `x-*` \
operations) exposed by the sumo-machine-manager SOVD servers. Every operation here is a vendor \
extension per the ISO 17978-1 extension rules — none is part of the ISO 17978-3 base surface, \
which this document deliberately does NOT annotate. For the ISO 17978-3 surface see the standard's \
own OpenAPI artifact (ISO 17978-3 ed.1 `openapi-specification-1.1.0-rc1.zip`, \
https://standards.iso.org/iso/17978/-3/ed-1/en/) and the sumo conformance file \
`docs/sovd_iso17978_spec.yaml` in the sumo-workspace (the 42/57 baseline). Auth: only \
`x-ota-pull-update` (POST) requires a bearer token (an Operational `update:execute` JWT bound to \
the device); the dev/sim `vm-sovd` binary defaults to open auth, so the requirement is advisory \
there."
    ),
    tags(
        (name = "x-extensions", description = "vendor extensions to ISO 17978-3 (the x-* operations).")
    ),
    paths(
        doc::update_state,
        doc::x_update_state,
        doc::hsm_keys_list,
        super::routes::hsm_csr_execute,
        super::routes::device_id,
        super::routes::commit_trials,
        super::routes::rollback_trials,
        super::routes::x_update_commit,
        super::routes::x_update_rollback,
        super::routes::x_update_verdict,
        super::routes::x_update_execute,
        super::pull_update::handle_post,
        super::pull_update::get_pull_update_status,
        doc::x_ota_commit,
        doc::x_ota_rollback,
        doc::x_ota_force_rollback,
        doc::x_update_commit,
        doc::x_update_rollback,
    ),
    components(schemas(
        super::routes::UpdateStateResponse,
        super::routes::ComponentBanksResponse,
        super::routes::BankContentsResponse,
        super::routes::BankImageResponse,
        super::routes::SelectorRowResponse,
        super::routes::RunningBankResponse,
        super::routes::ResolutionResponse,
        super::routes::HsmKeyEntry,
        super::routes::HsmKeysResponse,
        super::routes::CsrRequest,
        super::routes::CsrResult,
        super::routes::VerdictRequest,
        super::routes::VerdictWord,
        super::routes::NodeVerdictRequest,
        super::pull_update::PullUpdateRequest,
        sovd_core::OperationStatus,
        sovd_core::OperationExecution,
        super::routes::VerdictExecution,
        super::routes::RefusedMember,
        super::routes::RefusalReason,
    )),
    modifiers(&SecurityAddon)
)]
struct XExtensionsApi;

/// The in-process vendor-extension OpenAPI document; `info.version` is pinned to
/// the crate version.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = <XExtensionsApi as utoipa::OpenApi>::openapi();
    doc.info.version = env!("CARGO_PKG_VERSION").to_string();
    // The crate declares no license; drop the empty `license.name` utoipa
    // synthesizes from Cargo metadata rather than ship it in the artifact.
    doc.info.license = None;
    doc
}

/// The committed-artifact rendering: pretty JSON with a trailing newline. Key
/// order is stable across runs (utoipa emits sorted schema maps), so a
/// byte-equality regen test is meaningful.
pub fn openapi_json_pretty() -> String {
    let mut s = serde_json::to_string_pretty(&openapi()).expect("OpenApi serializes to JSON");
    s.push('\n');
    s
}

/// The vendor paths + schemas as a SOVDd capability-description extension,
/// registered on `sovd_api::AppState` so the merged `GET {base}/docs`
/// advertises them. The document's paths are tree-relative, so SOVDd renders
/// them under every tree the build serves.
// The gate is NOT a workaround for a missing upstream hook — that landed, and
// `sovd-docs-hook` is on by default today. It stays because advertising the
// vendor surface is a *capability*, not a given: a headless node that compiles
// only some vendor route groups must not publish a document promising all of
// them, or `GET {base}/docs` advertises routes that answer 404. Keep this
// gate and tie it to the route groups it describes — see
// docs/componentization.md work item 7. Do not delete it.
#[cfg(feature = "sovd-docs-hook")]
pub fn capability_extensions() -> sovd_api::CapabilityExtensions {
    let doc = serde_json::to_value(openapi()).expect("OpenApi serializes to JSON");
    let mut extensions = sovd_api::CapabilityExtensions::from_tree_openapi(&doc);
    // The node execute is served on `/v1` only (`node_verdict_router`).
    let mut v1_paths = serde_json::Map::new();
    for rest in V1_ONLY {
        if let Some(item) = extensions.tree_paths.remove(*rest) {
            v1_paths.insert(format!("{}{rest}", sovd_api::Tree::V1.base()), item);
        }
    }
    extensions.with_v1_paths(v1_paths)
}

/// The document's tree-relative paths the routes serve on `/v1` only.
#[cfg(feature = "sovd-docs-hook")]
const V1_ONLY: &[&str] = &["/operations/x-update-execute/executions"];

pub(crate) mod doc {
    //! Path carriers for the SOVDd-resident vendor routes: their handlers live
    //! in SOVDd's `sovd-api`, so these zero-body fns exist only to attach the
    //! path items to the generated document — they are never called. Likewise
    //! for the items whose sumo handlers serve the legacy tree only
    //! (`legacy-tree`) while SOVDd serves them on `/v1` in every build: the
    //! update state and its alias (node-level data) and the hsm `keys`; their
    //! text is the one the documents have always carried.
    #![allow(dead_code)]

    use crate::sovd::routes::{HsmKeysResponse, UpdateStateResponse};

    /// `GET /vehicle/v1/data/x-ota-update-state` — the handler behind
    /// [`update_state_router`].
    #[utoipa::path(
        get,
        path = "/data/x-ota-update-state",
        tag = "x-extensions",
        responses(
            (status = 200, description = "The node's update-transaction phase, the components it covers, the components owing the node reboot (`reboot_owed`), and whether the node has rebooted since arming (`rebooted_since_arming`, null = unknown).", body = UpdateStateResponse),
        ),
    )]
    pub(crate) fn update_state() {}

    /// `GET /vehicle/v1/data/x-update-state` — alias of
    /// [`update_state`] with the identical body.
    #[utoipa::path(
        get,
        path = "/data/x-update-state",
        tag = "x-extensions",
        responses(
            (status = 200, description = "Alias of `x-ota-update-state`: the node's update-transaction phase, the components it covers, `reboot_owed`, `rebooted_since_arming` (null = unknown) and the node's current `node_boot_id` (null = unknown).", body = UpdateStateResponse),
        ),
    )]
    pub(crate) fn x_update_state() {}

    /// `GET /vehicle/v1/components/hsm/data/keys` — the key-slot inventory
    /// (public metadata only), served bare on the legacy tree.
    #[utoipa::path(
        get,
        path = "/components/hsm/data/keys",
        tag = "x-extensions",
        responses(
            (status = 200, description = "The HSM key-slot inventory (public metadata only; never key material).", body = HsmKeysResponse),
            (status = 503, description = "No HSM component, or the HSM keys are unavailable.", body = String),
        ),
    )]
    pub(crate) fn hsm_keys_list() {}

    /// Path carrier — handler lives in SOVDd (`sovd-api` updates.rs).
    #[utoipa::path(
        put,
        path = "/components/{component_id}/updates/{update_id}/x-ota-commit",
        tag = "x-extensions",
        params(
            ("component_id" = String, Path, description = "Target component."),
            ("update_id" = String, Path, description = "The /updates entry; must be paused at execute/awaiting-verdict."),
        ),
        responses(
            (status = 202, description = "Commit verdict posted; poll .../status.", headers(("Location" = String, description = "URL of the update status resource."))),
            (status = 409, description = "The update is not paused at awaiting-verdict."),
        ),
    )]
    pub(crate) fn x_ota_commit() {}

    /// Path carrier — handler lives in SOVDd (`sovd-api` updates.rs).
    #[utoipa::path(
        put,
        path = "/components/{component_id}/updates/{update_id}/x-ota-rollback",
        tag = "x-extensions",
        params(
            ("component_id" = String, Path, description = "Target component."),
            ("update_id" = String, Path, description = "The /updates entry; must be paused at execute/awaiting-verdict."),
        ),
        responses(
            (status = 202, description = "Rollback verdict posted; poll .../status.", headers(("Location" = String, description = "URL of the update status resource."))),
            (status = 409, description = "The update is not paused at awaiting-verdict."),
        ),
    )]
    pub(crate) fn x_ota_rollback() {}

    /// Path carrier — handler lives in SOVDd (`sovd-api` updates.rs).
    #[utoipa::path(
        put,
        path = "/components/{component_id}/x-ota-force-rollback",
        tag = "x-extensions",
        params(
            ("component_id" = String, Path, description = "Target component."),
        ),
        responses(
            (status = 204, description = "Backend trial state cleared unconditionally (idempotent)."),
        ),
    )]
    pub(crate) fn x_ota_force_rollback() {}

    /// Path carrier — handler lives in SOVDd (`sovd-api` updates.rs); see
    /// SOVDd `docs/x-update.md`.
    #[utoipa::path(
        put,
        path = "/components/{component_id}/updates/{update_id}/x-update-commit",
        tag = "x-extensions",
        params(
            ("component_id" = String, Path, description = "Target component."),
            ("update_id" = String, Path, description = "The /updates entry; must be paused at execute/awaiting-verdict."),
        ),
        responses(
            (status = 202, description = "Commit verdict posted; poll .../status.", headers(("Location" = String, description = "URL of the update status resource."))),
            (status = 404, description = "Unknown update."),
            (status = 409, description = "The update is not awaiting a verdict, or the new software is not running (state TRIAL)."),
        ),
    )]
    pub(crate) fn x_update_commit() {}

    /// Path carrier — handler lives in SOVDd (`sovd-api` updates.rs); see
    /// SOVDd `docs/x-update.md`.
    #[utoipa::path(
        put,
        path = "/components/{component_id}/updates/{update_id}/x-update-rollback",
        tag = "x-extensions",
        params(
            ("component_id" = String, Path, description = "Target component."),
            ("update_id" = String, Path, description = "The /updates entry; must be paused at execute/awaiting-verdict."),
        ),
        responses(
            (status = 202, description = "Rollback verdict posted; poll .../status.", headers(("Location" = String, description = "URL of the update status resource."))),
            (status = 404, description = "Unknown update."),
            (status = 409, description = "The update is not awaiting a verdict."),
        ),
    )]
    pub(crate) fn x_update_rollback() {}
}
