//! Reusable SOVD route fragments served by any sumo-stack deployment
//! that exposes a `Machine`.
//!
//! These vendor extensions live in sumo-mm (not SOVDd) per the
//! three-layer rule in `tasks/iso-17978-compliance.md` §1 — SOVDd stays
//! ISO 17978-3 spec-pure and replaceable.  Binaries (the `vm-sovd` bin
//! shipped here, plus closed-source production variants) merge these
//! routes into their own router
//! to expose the same wire.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, MethodRouter};
use axum::{Extension, Json, Router};
use machine_mgr::node_update::NodeCoordinator;
use machine_mgr::system_bank_state::{
    Outcome, Reason, Resolution, SelectorError, SharedSystemBankState,
};
use machine_mgr::{
    BankContents, Component, FlashId, FlashState, HeldBank, HeldContentError, HeldManifestState,
    ImageEntry, Machine, MachineError, SelectorRow,
};
use nv_store::types::Bank;
use sovd_api::state::WaitingVerdict;
use sovd_api::{AppState, Tree};
use sovd_core::{OperationExecution, OperationStatus};

/// Mount each `(suffix, method_router)` under every SOVDd tree
/// (`sovd_api::Tree::ALL`: `/v1` and the legacy `/vehicle/v1`), so the vendor
/// routes sit on the same two trees as the SOVDd routes they are merged with.
/// Each request is tagged with its `sovd_api::Tree` as an `axum::Extension`,
/// as SOVDd tags its own, for a handler whose body differs per tree.
fn both_trees<const N: usize>(routes: [(&str, MethodRouter); N]) -> Router {
    let mut router = Router::new();
    for (suffix, method_router) in routes {
        for tree in sovd_api::Tree::ALL {
            router = router.route(
                &format!("{}{suffix}", tree.base()),
                method_router.clone().layer(Extension(tree)),
            );
        }
    }
    router
}

/// `GET /vehicle/v1/data/x-ota-update-state` — the node's update-transaction
/// state (phase + the components involved), for the orchestrator to poll before
/// each campaign step and refuse to proceed while a prior transaction is
/// unresolved. Derived from the components' bank reports (`in_trial`,
/// `pending_reset`) and the node's reboot observation, which the coordinator
/// reads, plus its in-memory staging. An
/// `x-ota` vendor route (sumo-mm, not SOVDd); see `docs/design/node-update-state.md`.
///
/// Also serves `GET /vehicle/v1/data/x-update-state`, an alias with the same
/// body (both carry `node_boot_id`). The frozen legacy tree keeps the
/// `trial_boot_limit` member, always null.
///
/// The legacy tree only: on `/v1` both are node-level data items SOVDd serves
/// from an [`UpdateStateData`] (`sovd_api::AppState::with_node_data`).
///
/// `machine` supplies the per-component `banks` member (what each bank holds,
/// from the installed manifests) and the boot vector's header. The router
/// takes no NV store: nothing it reports is read from NV. A deliberate
/// signature change; hosts that merge this router drop the argument when they
/// bump the pin.
#[cfg(feature = "legacy-tree")]
pub fn update_state_router(coord: Arc<NodeCoordinator>, machine: Arc<dyn Machine>) -> Router {
    let alias_coord = coord.clone();
    let alias_machine = machine.clone();
    let base = Tree::Legacy.base();
    Router::new()
        .route(
            &format!("{base}/data/x-ota-update-state"),
            get(move || {
                let coord = coord.clone();
                let machine = machine.clone();
                async move { update_state(coord, machine).await }
            }),
        )
        .route(
            &format!("{base}/data/x-update-state"),
            get(move || {
                let coord = alias_coord.clone();
                let machine = alias_machine.clone();
                async move { x_update_state(coord, machine).await }
            }),
        )
}

/// The node-level data items `x-ota-update-state` and its alias
/// `x-update-state` on the `/v1` tree, for `sovd_api::AppState::with_node_data`:
/// SOVDd lists both under `GET /v1/data` and reads each as an ISO 17978-3
/// Table 85 `ReadValue` whose `data` is the body [`update_state_router`]
/// serves on the frozen tree, without `trial_boot_limit`.
///
/// With an [`UpdateTarget`] ([`UpdateStateData::with_update_target`]) it also
/// serves `x-ota-update-target`.
pub struct UpdateStateData {
    coord: Arc<NodeCoordinator>,
    machine: Arc<dyn Machine>,
    update_target: Option<UpdateTarget>,
}

impl UpdateStateData {
    /// The items over the node's coordinator and machine, as
    /// [`update_state_router`] takes them.
    pub fn new(coord: Arc<NodeCoordinator>, machine: Arc<dyn Machine>) -> Self {
        Self {
            coord,
            machine,
            update_target: None,
        }
    }

    /// Also serve `target` as the `identData` item `x-ota-update-target`;
    /// `None` serves no such item, as [`UpdateStateData::new`] does.
    pub fn with_update_target(mut self, target: Option<UpdateTarget>) -> Self {
        self.update_target = target;
        self
    }
}

/// The update target a node states in `x-ota-update-target`: the names the
/// offboard side keys this unit's releases by, served verbatim from the
/// node's configuration — never interpreted, never derived.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UpdateTarget {
    pub device: String,
    pub architecture: String,
}

/// The ids [`UpdateStateData`] serves, with their names.
const UPDATE_STATE_ITEMS: [(&str, &str); 2] = [
    ("x-ota-update-state", "Node update-transaction state"),
    (
        "x-update-state",
        "Node update-transaction state (alias of x-ota-update-state)",
    ),
];

/// The id and name of the item [`UpdateStateData`] serves for its
/// [`UpdateTarget`]. No OpenAPI path carries it: SOVDd lists every carried
/// path on every node, and a node without a configured target has no such
/// item.
const UPDATE_TARGET_ITEM: (&str, &str) = ("x-ota-update-target", "Update target");

/// A node-level `object` item of [`UpdateStateData`], read only.
fn node_item(id: &str, name: &str, category: sovd_core::DataCategory) -> sovd_core::ParameterInfo {
    sovd_core::ParameterInfo {
        id: id.to_string(),
        name: name.to_string(),
        description: None,
        unit: None,
        data_type: Some("object".to_string()),
        read_only: true,
        // SOVDd renders a node-level item's href itself.
        href: String::new(),
        did: None,
        category: Some(category),
    }
}

#[async_trait::async_trait]
impl sovd_core::NodeData for UpdateStateData {
    async fn list_data(&self) -> sovd_core::BackendResult<Vec<sovd_core::ParameterInfo>> {
        let (target_id, target_name) = UPDATE_TARGET_ITEM;
        Ok(UPDATE_STATE_ITEMS
            .iter()
            .map(|(id, name)| node_item(id, name, sovd_core::DataCategory::CurrentData))
            .chain(
                self.update_target
                    .is_some()
                    .then(|| node_item(target_id, target_name, sovd_core::DataCategory::IdentData)),
            )
            .collect())
    }

    async fn read_data(&self, id: &str) -> sovd_core::BackendResult<sovd_core::DataValue> {
        let (target_id, target_name) = UPDATE_TARGET_ITEM;
        if let Some(target) = self.update_target.as_ref().filter(|_| id == target_id) {
            let value =
                serde_json::to_value(target).expect("UpdateTarget is infallibly serializable");
            return Ok(sovd_core::DataValue::new(target_id, target_name, value));
        }
        let Some(&(item, name)) = UPDATE_STATE_ITEMS.iter().find(|(item, _)| *item == id) else {
            return Err(sovd_core::BackendError::ParameterNotFound(format!(
                "Node data item not found: {id}"
            )));
        };
        let body = update_state_body(Tree::V1, &self.coord, self.machine.as_ref()).0;
        let value =
            serde_json::to_value(body).expect("UpdateStateResponse is infallibly serializable");
        Ok(sovd_core::DataValue::new(item, name, value))
    }
}

/// The `x-ota-update-state` resource body — the node's update-transaction
/// phase plus the component ids the transaction covers. `reboot_owed`:
/// components pending a node reset (their install needs a node reset that has
/// not happened yet); `rebooted_since_arming`: whether the node has rebooted
/// since the open trial was armed, from the boot vector's transaction header
/// (null = unknown); `node_boot_id`: the node's current boot
/// id (null = unknown); `banks`: what each component's banks hold, per the
/// installed manifests (not a verification); `trial_boots`: node boots counted
/// while armed without a verdict (null = no boot-vector trial open or
/// resolved); `trial_boot_limit`: the count at which the node rolls itself
/// back (null = disabled); `resolution`: how the last node transaction ended,
/// per the boot vector (null = none recorded, or a trial is open).
// The text above is the frozen legacy tree's schema description, served as is
// in its `/docs`. A trial has no boot limit: `trial_boot_limit` is always null
// on the legacy tree and absent on `/v1`.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct UpdateStateResponse {
    pub phase: String,
    pub components: Vec<String>,
    pub reboot_owed: Vec<String>,
    /// Why the node restart is owed: `activation` (an install needs it to
    /// run) or `rollback` (a verdict rolled back a trial the node still
    /// runs); null when no restart is pending. Only `/v1` carries it.
    // `Some(_)` on `/v1`, `None` (absent) on the legacy tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub reboot_reason: Option<Option<&'static str>>,
    pub rebooted_since_arming: Option<bool>,
    pub(crate) node_boot_id: Option<String>,
    pub banks: Vec<ComponentBanksResponse>,
    pub trial_boots: Option<u8>,
    // `Some(None)` (null) on the legacy tree, `None` (absent) on `/v1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u8>)]
    pub trial_boot_limit: Option<Option<u8>>,
    pub resolution: Option<ResolutionResponse>,
}

/// How a node transaction ended: `outcome` is `committed` or `rolled_back`,
/// `reason` is `verdict`, `trial_boot_limit` or `boot_stage` (the boot stage
/// restored the committed copy; recorded by the node at its next start).
// The text above is the frozen legacy tree's schema description. Nothing
// writes `trial_boot_limit` any more; a record an older build wrote carries it.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct ResolutionResponse {
    pub outcome: String,
    pub reason: String,
}

impl From<Resolution> for ResolutionResponse {
    fn from(r: Resolution) -> Self {
        Self {
            outcome: match r.outcome {
                Outcome::Committed => "committed",
                Outcome::RolledBack => "rolled_back",
            }
            .to_string(),
            reason: match r.reason {
                Reason::Verdict => "verdict",
                Reason::TrialBootLimit => "trial_boot_limit",
                Reason::BootStage => "boot_stage",
            }
            .to_string(),
        }
    }
}

/// One component's entry in the `banks` member: the active bank
/// and, for a two-bank component whose other bank holds an installed manifest
/// or the verified parts of an update still being staged, the inactive one; `in_trial` = the component runs a not-yet-committed
/// install.
///
/// "Active" is the bank selected for the next boot, with that bank's own
/// content: not necessarily the bank the node is running from. The two differ
/// while a restart is owed, for example after a rollback that has not been
/// followed by its restart: `active` is then already the restored bank. An orchestrator compares `inactive` with its intent and downloads
/// only the images that differ.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct ComponentBanksResponse {
    pub id: String,
    pub active: BankContentsResponse,
    pub inactive: Option<BankContentsResponse>,
    pub in_trial: bool,
    /// The newly installed content needs a node reset that has not happened
    /// yet: the component needs a node reset to apply an install, and its
    /// active bank was sealed in the node boot that is still running. `false`
    /// when either boot id is unknown.
    pub pending_reset: bool,
    /// Present for a component that holds its content itself: `component` =
    /// `active` and `inactive` list what the component says it holds (its own
    /// two banks), `unavailable` = it could not be asked and no images are
    /// listed. Only `/v1` carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub content: Option<&'static str>,
    /// Present while an update is staged: the names of its parts still to be
    /// sent, neither staged nor held by the component; empty when everything
    /// is there. `["manifest"]`, for a component that switches between its
    /// banks itself: the manifest must be sent again, the node restarted
    /// since a complete upload that was not executed. No part of a component
    /// that holds its content itself can have that name: such a manifest is
    /// refused. Only `/v1` carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs: Option<Vec<String>>,
    /// Present for a component with two banks that holds its content itself
    /// and is switched by the node: its row of the boot vector, `null` before
    /// its first update. Only `/v1` carries it.
    // `Some(None)` is the `null`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<SelectorRowResponse>)]
    pub selector: Option<Option<SelectorRowResponse>>,
    /// Present with `selector`: the bank the component itself says it runs,
    /// `{"bank": "A"}`, or `{"unavailable": <why>}` when it does not say.
    /// Only `/v1` carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running: Option<RunningBankResponse>,
}

/// A component's row of the boot vector: the bank the next node restart
/// starts it on.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct SelectorRowResponse {
    #[schema(value_type = String)]
    pub bank: Bank,
    /// `trial` = it awaits the node verdict; `committed` = it does not.
    #[schema(value_type = String)]
    pub state: &'static str,
}

impl From<SelectorRow> for SelectorRowResponse {
    fn from(row: SelectorRow) -> Self {
        Self {
            bank: row.bank,
            state: if row.trial { "trial" } else { "committed" },
        }
    }
}

/// The bank a component says it runs, or why it does not say: one of the two.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct RunningBankResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub bank: Option<Bank>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

impl From<Result<Bank, HeldContentError>> for RunningBankResponse {
    fn from(running: Result<Bank, HeldContentError>) -> Self {
        Self {
            bank: running.as_ref().ok().copied(),
            unavailable: running.err().map(|e| e.to_string()),
        }
    }
}

/// What one bank holds, by part name: as its installed manifest records it,
/// or — `sealed: false` — the verified parts of an update still being staged.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct BankContentsResponse {
    /// The bank's letter, `"A"` or `"B"`: a storage location on the unit. It
    /// says nothing about which release the bank holds; `images` and
    /// `update_id` do.
    #[schema(value_type = String)]
    pub bank: Bank,
    pub images: BTreeMap<String, BankImageResponse>,
    /// The node boot id the bank was sealed in; `null` when unknown.
    pub install_boot_id: Option<String>,
    /// The client's update the bank holds, when the executor was told it;
    /// absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    /// Whether `images` is a sealed (signed) manifest's inventory; `false`
    /// for the parts of an update still being staged.
    pub sealed: bool,
    /// Present for a component that holds its content itself and could be
    /// asked: what the manifest stored with this bank's content is worth.
    /// `signed` = its signature verifies, it is for this component and the bank
    /// holds every part it names, which are the `images`; `unsigned` = a
    /// factory one; `none` = none is stored; `invalid` = it does not verify, is
    /// for another component, names no part, or the bank does not hold what it
    /// names: no images are listed. Only `/v1` carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub manifest: Option<HeldManifestState>,
    /// The version label of that manifest (`signed` or `unsigned`), when it
    /// names one. Only `/v1` carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl BankContentsResponse {
    /// What the component reports of this bank, in place of what the node
    /// recorded.
    fn take_held(&mut self, held: HeldBank) {
        self.images = image_responses(held.images);
        self.manifest = Some(held.manifest);
        self.version = held.version;
    }
}

fn image_responses(images: BTreeMap<String, ImageEntry>) -> BTreeMap<String, BankImageResponse> {
    images
        .into_iter()
        .map(|(name, img)| (name, img.into()))
        .collect()
}

/// One installed image: its size in bytes and SHA-256 (lowercase hex).
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct BankImageResponse {
    pub size: u64,
    pub sha256: String,
}

impl From<ImageEntry> for BankImageResponse {
    fn from(img: ImageEntry) -> Self {
        Self {
            size: img.size,
            sha256: hex::encode(img.sha256),
        }
    }
}

impl From<BankContents> for BankContentsResponse {
    fn from(c: BankContents) -> Self {
        Self {
            bank: c.bank,
            images: image_responses(c.images),
            install_boot_id: c.install_boot_id,
            update_id: c.update_id,
            sealed: c.sealed,
            manifest: None,
            version: None,
        }
    }
}

/// `GET /vehicle/v1/data/x-ota-update-state` — the handler behind
/// [`update_state_router`]. Documented by the path carrier
/// `openapi::doc::update_state`, in every build.
#[cfg(feature = "legacy-tree")]
pub(crate) async fn update_state(
    coord: Arc<NodeCoordinator>,
    machine: Arc<dyn Machine>,
) -> Json<UpdateStateResponse> {
    update_state_body(Tree::Legacy, &coord, machine.as_ref())
}

/// `GET /vehicle/v1/data/x-update-state` — alias of
/// [`update_state`] with the identical body. Documented by the path carrier
/// `openapi::doc::x_update_state`, in every build.
#[cfg(feature = "legacy-tree")]
pub(crate) async fn x_update_state(
    coord: Arc<NodeCoordinator>,
    machine: Arc<dyn Machine>,
) -> Json<UpdateStateResponse> {
    update_state_body(Tree::Legacy, &coord, machine.as_ref())
}

/// The shared body of [`update_state`], [`x_update_state`] (`tree` the legacy
/// one) and [`UpdateStateData`] (`tree` `/v1`).
fn update_state_body(
    tree: Tree,
    coord: &NodeCoordinator,
    machine: &dyn Machine,
) -> Json<UpdateStateResponse> {
    let st = coord.node_update_state();
    // The boot vector's header is meaningful only while in trial or when it
    // records a resolution; a committed node's leftover header reports nothing.
    let (trial_boots, resolution) = machine.system_bank().map_or((None, None), |sb| {
        let sb = sb.read().expect("selector poisoned");
        match sb
            .transaction()
            .filter(|t| sb.is_trial() || t.resolution.is_some())
        {
            Some(t) => (Some(t.trial_boots), t.resolution.map(Into::into)),
            None => (None, None),
        }
    });
    Json(UpdateStateResponse {
        phase: st.phase.as_str().to_string(),
        components: st.components,
        reboot_owed: st.reboot_owed,
        reboot_reason: match tree {
            Tree::V1 => Some(st.reboot_reason.map(|r| r.as_str())),
            #[cfg(feature = "legacy-tree")]
            Tree::Legacy => None,
        },
        rebooted_since_arming: st.rebooted_since_arming,
        node_boot_id: coord.node_boot_id().map(str::to_string),
        banks: component_banks(tree, machine),
        trial_boots,
        trial_boot_limit: match tree {
            Tree::V1 => None,
            #[cfg(feature = "legacy-tree")]
            Tree::Legacy => Some(None),
        },
        resolution,
    })
}

/// The `banks` member: one entry per component that reports bank contents,
/// in `machine.components()` order. On `/v1`, a component that holds its
/// content itself lists the parts it reports and knows, and says so.
fn component_banks(tree: Tree, machine: &dyn Machine) -> Vec<ComponentBanksResponse> {
    machine
        .components()
        .iter()
        .filter_map(|c| {
            // One answer of the component for all of its entry.
            let report = c.banks_report()?;
            let b = report.banks;
            let mut entry = ComponentBanksResponse {
                id: c.id().to_string(),
                active: b.active.into(),
                inactive: b.inactive.map(Into::into),
                in_trial: b.in_trial,
                pending_reset: b.pending_reset,
                content: None,
                needs: None,
                selector: None,
                running: None,
            };
            if tree == Tree::V1 {
                entry.needs = c.staged_needs();
                if let Some(selection) = report.selection {
                    entry.selector = Some(selection.selector.map(Into::into));
                    entry.running = Some(selection.running.into());
                }
                entry.content = report.held.map(|held| match held {
                    Ok(held) => {
                        entry.active.take_held(held.active);
                        if let (Some(bank), Some(held)) = (&mut entry.inactive, held.inactive) {
                            bank.take_held(held);
                        }
                        "component"
                    }
                    Err(_) => "unavailable",
                });
            }
            Some(entry)
        })
        .collect()
}

/// Build the HSM component's SOVD vendor surface — the key-slot data resource
/// and the CSR operation.
///
/// Wire:
///
///   `GET  /vehicle/v1/components/hsm/data/keys` (the legacy tree only)
///        → 200 JSON `{ "provisioned": bool, "items": [ { id, kind,
///          has_certificate, allowed_ops, public_key_der_base64 } ] }`. On
///          `/v1` the same inventory is the hsm component's data item `keys`,
///          read through SOVDd as an ISO 17978-3 Table 85 `ReadValue`
///          (`ComponentBackend::serve_keys_of`). ALWAYS
///          served (device-generated keys exist from first boot); `provisioned`
///          is the device's own state, so callers read it instead of inferring
///          from a status code. Every slot is listed — key slots (`kind` =
///          `EC-P256`/`AES-256`/…) AND the monotonic counter (`kind` =
///          `monotonic`). Public-only; `public_key_der_base64` is the SPKI for
///          asymmetric key slots, `null` for symmetric keys and the counter.
///   `POST /vehicle/v1/components/hsm/operations/x-csr/executions`
///        body `{ "key_id": "<slot>" }` → 200 ISO 17978-3 §7.14 operation
///        execution; `result.csr_der_base64` is the PKCS#10 CSR.
///
/// `data/keys` is a SOVD **data** resource and returns only non-compromising
/// metadata — never key material (the keystore manifest holds no private bytes).
/// Generating a CSR **signs** (proof-of-possession), so it's an **operation**,
/// not a data read — a `POST …/operations/x-csr/executions` keyed on the
/// slot, addressing any device-generated key (`tls-identity`, `device-decrypt`,
/// …). Both are `x-` vendor extensions (neither is SOVD-native) and live in
/// sumo-mm, not SOVDd, per the three-layer rule. The signed cert comes back via
/// the SUIT keystore update (one channel — `feedback_hsm_one_channel_key_material.md`).
///
/// NOTE: this is machine-level SOVD surface served from the `component-mgr`
/// crate — it spans all components, not just VMs (hence the rename from the
/// old `vm-mgr` name).
pub fn hsm_router(machine: Arc<dyn Machine>) -> Router {
    let csr = machine.clone();
    let router = both_trees([(
        "/components/hsm/operations/x-csr/executions",
        post(move |Json(req): Json<CsrRequest>| {
            let machine = csr.clone();
            async move { hsm_csr_execute(machine, req).await }
        }),
    )]);
    #[cfg(feature = "legacy-tree")]
    let router = router.route(
        &format!("{}/components/hsm/data/keys", Tree::Legacy.base()),
        get(move || {
            let machine = machine.clone();
            async move { hsm_keys_list(machine).await }
        }),
    );
    router
}

/// One HSM key-slot entry in the [`HsmKeysResponse`] inventory — public
/// metadata only, never key material.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct HsmKeyEntry {
    pub id: String,
    pub kind: String,
    pub has_certificate: bool,
    pub allowed_ops: Option<Vec<String>>,
    pub public_key_der_base64: Option<String>,
}

/// The `hsm/data/keys` inventory: the device's provisioning state plus every
/// key slot.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct HsmKeysResponse {
    pub provisioned: bool,
    pub items: Vec<HsmKeyEntry>,
}

impl From<machine_mgr::KeyInventory> for HsmKeysResponse {
    fn from(inv: machine_mgr::KeyInventory) -> Self {
        use base64::Engine;
        Self {
            provisioned: inv.provisioned,
            items: inv
                .keys
                .into_iter()
                .map(|k| HsmKeyEntry {
                    id: k.key_id,
                    kind: k.kind.label().to_string(),
                    has_certificate: k.has_certificate,
                    allowed_ops: k.allowed_ops,
                    public_key_der_base64: k
                        .public_key
                        .map(|der| base64::engine::general_purpose::STANDARD.encode(der)),
                })
                .collect(),
        }
    }
}

/// `component`'s key-slot inventory as the JSON of [`HsmKeysResponse`]: `None`
/// when it lists no keys (`list_keys` not supported), an error when the
/// inventory cannot be read. The value of the `/v1` data item `keys`, both
/// from the hsm backend (`ComponentBackend::serve_keys_of`) and from
/// [`hsm_keys_v1_router`].
pub(crate) async fn keys_value(
    component: &dyn Component,
) -> sovd_core::BackendResult<Option<serde_json::Value>> {
    match component.list_keys().await {
        Ok(inventory) => Ok(Some(
            serde_json::to_value(HsmKeysResponse::from(inventory))
                .expect("HsmKeysResponse is infallibly serializable"),
        )),
        Err(MachineError::NotSupported(_)) => Ok(None),
        Err(e) => Err(sovd_core::BackendError::Internal(format!(
            "list keys error: {e}"
        ))),
    }
}

/// `GET /v1/components/hsm/data/keys` — the data item `keys` (ISO 17978-3
/// Table 85 `ReadValue`) of `machine`'s hsm component, for a host that
/// registers no hsm backend with the server, so the server has no `keys` item
/// to serve. Errors are the server's: 404 when there is no hsm component or it
/// lists no keys, 500 when its inventory cannot be read.
///
/// A host whose hsm backend is registered must not merge this router: the
/// backend's item is the one to serve, and this literal route would shadow it.
pub fn hsm_keys_v1_router(machine: Arc<dyn Machine>) -> Router {
    Router::new().route(
        &format!("{}/components/hsm/data/keys", Tree::V1.base()),
        get(move || {
            let machine = machine.clone();
            async move {
                let not_found = || {
                    sovd_api::ApiError::from(sovd_core::BackendError::ParameterNotFound(
                        crate::backend::KEYS_PARAM_ID.to_string(),
                    ))
                };
                let component = machine.component("hsm").ok_or_else(not_found)?;
                let data = keys_value(component.as_ref())
                    .await?
                    .ok_or_else(not_found)?;
                Ok::<_, sovd_api::ApiError>(Json(sovd_api::handlers::data::ReadValue {
                    id: crate::backend::KEYS_PARAM_ID.to_string(),
                    data,
                }))
            }
        }),
    )
}

/// `GET /vehicle/v1/components/hsm/data/keys` — the key-slot inventory
/// (public metadata only), served bare on the legacy tree. Documented by the
/// path carrier `openapi::doc::hsm_keys_list`, in every build.
#[cfg(feature = "legacy-tree")]
pub(crate) async fn hsm_keys_list(machine: Arc<dyn Machine>) -> axum::response::Response {
    let Some(comp) = machine.component("hsm") else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "no hsm component".to_string(),
        )
            .into_response();
    };
    match comp.list_keys().await {
        Ok(inv) => Json(HsmKeysResponse::from(inv)).into_response(),
        Err(MachineError::NotSupported(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "HSM keys unavailable".to_string(),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "list keys failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("list keys error: {e}"),
            )
                .into_response()
        }
    }
}

/// Body of the `x-csr` operation: which key slot to generate a CSR for.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub(crate) struct CsrRequest {
    key_id: String,
}

/// The `result` of a successful `x-csr` execution: the requested slot and
/// its PKCS#10 CSR (DER, base64).
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct CsrResult {
    pub key_id: String,
    pub csr_der_base64: String,
}

/// `POST …/hsm/operations/x-csr/executions` — sign a PKCS#10 CSR for the
/// requested slot and return it (DER, base64) in an operation execution.
#[utoipa::path(
    post,
    path = "/components/hsm/operations/x-csr/executions",
    tag = "x-extensions",
    request_body = CsrRequest,
    responses(
        (status = 200, description = "CSR generated; returned in an ISO 17978-3 §7.14 operation execution whose `result` is a CsrResult.", body = sovd_core::OperationExecution),
        (status = 403, description = "Policy rejected CSR generation for this slot (failed execution).", body = sovd_core::OperationExecution),
        (status = 503, description = "No HSM component, or CSR not configured.", body = String),
    ),
)]
pub(crate) async fn hsm_csr_execute(
    machine: Arc<dyn Machine>,
    req: CsrRequest,
) -> axum::response::Response {
    const OP_ID: &str = "x-csr";
    let Some(comp) = machine.component("hsm") else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "no hsm component".to_string(),
        )
            .into_response();
    };
    let now = chrono::Utc::now();
    match comp.get_csr(&req.key_id).await {
        Ok(csr) => {
            use base64::Engine;
            let der_b64 = base64::engine::general_purpose::STANDARD.encode(csr.as_bytes());
            tracing::info!(key = %req.key_id, "CSR generated ({} bytes)", csr.as_bytes().len());
            let body = OperationExecution {
                execution_id: OP_ID.to_string(),
                operation_id: OP_ID.to_string(),
                status: OperationStatus::Completed,
                result: Some(
                    serde_json::to_value(CsrResult {
                        key_id: req.key_id,
                        csr_der_base64: der_b64,
                    })
                    .expect("CsrResult is infallibly serializable"),
                ),
                error: None,
                started_at: now,
                completed_at: Some(now),
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => {
            let (code, msg) = match &e {
                MachineError::PolicyRejected(s) => (StatusCode::FORBIDDEN, s.clone()),
                MachineError::NotSupported(_) => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "CSR not configured".to_string(),
                ),
                other => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("CSR error: {other}"),
                ),
            };
            tracing::warn!(key = %req.key_id, error = %e, "CSR operation failed");
            let body = OperationExecution {
                execution_id: OP_ID.to_string(),
                operation_id: OP_ID.to_string(),
                status: OperationStatus::Failed,
                result: None,
                error: Some(msg),
                started_at: now,
                completed_at: Some(now),
            };
            (code, Json(body)).into_response()
        }
    }
}

/// Build the `x-ecu-id` route.
///
/// `GET /vehicle/v1/components/hsm/x-ecu-id` → 200, body = the ECU id
/// (lowercase hex) — the token `aud`: the id the host supplies, or by default
/// the thumbprint of the device-decrypt key. A unit whose id cannot be
/// determined serves none (503). Unlike the CSR this is read-only identity.
/// Vendor extension per ISO 17978-3 §5.3.6.
pub fn device_id_router(machine: Arc<dyn Machine>) -> Router {
    both_trees([(
        "/components/hsm/x-ecu-id",
        get(move || {
            let machine = machine.clone();
            async move { device_id(machine).await }
        }),
    )])
}

/// `GET /vehicle/v1/components/hsm/x-ecu-id` — the ECU's id; see
/// [`device_id_router`].
#[utoipa::path(
    get,
    path = "/components/hsm/x-ecu-id",
    tag = "x-extensions",
    responses(
        (status = 200, description = "The ECU id (lowercase hex), the token `aud`: the id the host supplies, or by default the thumbprint of the device-decrypt key. A unit whose id cannot be determined serves none (503).", content_type = "text/plain", body = String),
        (status = 503, description = "No HSM component, or the device id is unavailable.", body = String),
        (status = 500, description = "Device id read failed.", body = String),
    ),
)]
pub(crate) async fn device_id(machine: Arc<dyn Machine>) -> axum::response::Response {
    let Some(comp) = machine.component("hsm") else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "no hsm component".to_string(),
        )
            .into_response();
    };
    match comp.get_device_id().await {
        Ok(Some(id)) => ([(header::CONTENT_TYPE, "text/plain")], id).into_response(),
        Ok(None) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "device id unavailable".to_string(),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "device id read failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("device id error: {e}"),
            )
                .into_response()
        }
    }
}

/// Which way a node-level verdict resolves the node's in-trial components.
#[derive(Clone, Copy)]
pub(crate) enum Verdict {
    Commit,
    Rollback,
}

impl Verdict {
    /// Vendor operation id (also the synthetic execution id — the op is
    /// synchronous, so there is no execution resource to GET).
    fn op_id(self) -> &'static str {
        match self {
            Verdict::Commit => "x-ota-commit-trials",
            Verdict::Rollback => "x-ota-rollback-trials",
        }
    }

    /// Result key under which the acted-on component ids are reported.
    fn acted_key(self) -> &'static str {
        match self {
            Verdict::Commit => "committed",
            Verdict::Rollback => "rolled_back",
        }
    }
}

/// Optional POST body for the node-verdict operations. The client MAY supply a
/// `nonce` for replay-proofing — it is echoed verbatim in the execution record,
/// so a caller can tell its own fresh POST from a transport-level replay of an
/// earlier one. An absent body / non-JSON content type deserialises to `None`
/// (old clients, unchanged wire).
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub(crate) struct VerdictRequest {
    #[serde(default)]
    nonce: Option<String>,
}

/// The verdict word of the `x-update-verdict` body.
#[derive(Debug, Clone, Copy, serde::Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum VerdictWord {
    Commit,
    Rollback,
}

/// Required POST body of the node `x-update-verdict` operation: the verdict,
/// plus the optional replay `nonce` echoed as in [`VerdictRequest`].
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub(crate) struct NodeVerdictRequest {
    verdict: VerdictWord,
    #[serde(default)]
    nonce: Option<String>,
}

/// A verdict operation execution with the optional client `nonce` echoed back.
/// `#[serde(flatten)]` keeps the bare [`OperationExecution`] shape for old
/// clients (no nonce ⇒ the field is skipped); a supplied nonce is appended
/// verbatim as a top-level field.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct VerdictExecution {
    #[serde(flatten)]
    execution: OperationExecution,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
}

/// Outcome of fanning a verdict out across a node's components.
pub(crate) struct VerdictOutcome {
    /// Components the verdict acted on (committed / rolled back).
    pub(crate) acted: Vec<String>,
    /// Components skipped — no activation concept, singleshot, or already
    /// committed. Reported for visibility, not an error.
    pub(crate) skipped: Vec<String>,
    /// Per-component failures, `"{id}: {err}"`.
    pub(crate) errors: Vec<String>,
    /// Every failure was a refusal, busy or precondition: a 409.
    pub(crate) all_errors_busy: bool,
    /// The members that refused the verdict, and why.
    pub(crate) refused: Vec<RefusedMember>,
}

impl VerdictOutcome {
    /// Component `id` did not take the verdict; `context` precedes the error's
    /// text.
    fn failed(&mut self, id: &str, context: &str, e: MachineError) {
        self.errors.push(format!("{id}: {context}{e}"));
        let (reason, detail) = match e {
            MachineError::Busy(_) => (RefusalReason::Busy, None),
            MachineError::RestartRequired(_) => (RefusalReason::RestartRequired, None),
            MachineError::Refused(why) => (RefusalReason::Other, Some(why)),
            _ => {
                self.all_errors_busy = false;
                return;
            }
        };
        self.refused.push(RefusedMember {
            id: id.to_string(),
            reason,
            detail,
        });
    }
}

/// One entry of `result.refused` in a refused (409) node verdict.
#[derive(Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct RefusedMember {
    pub(crate) id: String,
    pub(crate) reason: RefusalReason,
    /// Why, a text for people; with `other` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

/// Why a member refuses the node verdict: `busy`, it cannot be judged right now
/// and may be shortly, so the same verdict can be given again;
/// `restart_required`, nothing changes until it restarts; `other`, it answered
/// and neither time nor a restart is known to change the answer. More can be
/// added: a client takes one it does not know as `other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RefusalReason {
    Busy,
    RestartRequired,
    Other,
}

/// Fan a commit/rollback verdict out across a node's components.
///
/// A component is a commit candidate when its capabilities describe a banked
/// or trial lifecycle and its activation state is `Activated`. Rollback uses
/// the same set but skips candidates without rollback capability. The state is
/// derived from durable bank facts after reboot, so a verdict needs no lost
/// per-component `/updates` session. Singleshot and already-committed components
/// are skipped.
///
/// On `/v1` the rollback also takes a member of the node transaction (its
/// backend's verdict scope is the node) that is staged but not restarted:
/// `AwaitingReboot` with its banks in trial. Staging armed it, and the first
/// rollback on the shared boot vector reverts the whole vector, so leaving it
/// out would leave it in trial on a reverted vector. The legacy tree keeps its
/// set. A commit on `/v1` is refused (busy, nothing changed) while such a
/// member exists: its restart has not been observed, so its content has not
/// run, and the vector's commit would make it the floor all the same.
///
/// Each candidate is settled through the update that waits for its verdict
/// (see [`settle_waiting`]), else directly, one after the other in the
/// registry's order — for a commit, components with an update staged in
/// place after every other one.
///
/// With the node's boot vector (`system_bank`) a commit holds the vector's
/// store commit while the banked candidates settle and releases it after
/// them: one commit for the whole vector, whatever the number of members.
/// The in-place candidates run after the release — their pins need the trial
/// ended. A release that fails stops there, with the members' NV committed;
/// a retry of the commit completes it. A component that switches itself
/// (`owns_switch`) is settled by its own means: with no other banked candidate
/// the vector is neither checked, held nor written.
pub(crate) async fn run_verdict(
    components: &[Arc<dyn Component>],
    verdict: Verdict,
    tree: Tree,
    state: &AppState,
    system_bank: Option<&SharedSystemBankState>,
) -> VerdictOutcome {
    let mut out = VerdictOutcome {
        acted: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
        all_errors_busy: true,
        refused: Vec::new(),
    };
    let mut candidates = Vec::new();
    let mut refused = false;
    for comp in components {
        let st = match comp.activation_state().await {
            Ok(Some(st)) => st,
            Ok(None) => {
                out.skipped.push(comp.id().to_string());
                continue;
            }
            Err(e) => {
                out.failed(comp.id(), "activation_state: ", e);
                continue;
            }
        };
        let Some(flash) = comp.capabilities().flash.as_ref() else {
            out.skipped.push(comp.id().to_string());
            continue;
        };
        let banked_trial = flash.dual_bank || flash.supports_trial_boot;
        // A member of the node transaction staged and armed, its restart not
        // observed.
        let armed = tree == Tree::V1
            && st.state == FlashState::AwaitingReboot
            && comp.banks().is_some_and(|b| b.in_trial)
            && state
                .get_backend(comp.id())
                .is_ok_and(|b| b.verdict_scope() == sovd_core::VerdictScope::Node);
        if armed && matches!(verdict, Verdict::Commit) {
            refused = true;
            out.errors.push(format!(
                "{}: commit refused: armed, its restart has not been observed — restart it, or roll the node back",
                comp.id()
            ));
            out.refused.push(RefusedMember {
                id: comp.id().to_string(),
                reason: RefusalReason::RestartRequired,
                detail: None,
            });
            continue;
        }
        let staged = matches!(verdict, Verdict::Rollback) && armed;
        // A component whose banks report it out of trial is not a member: the
        // structural trial set when a boot vector is attached, NV-derived
        // otherwise (both through `in_trial`).
        if !banked_trial
            || !(st.state == FlashState::Activated || staged)
            || (matches!(verdict, Verdict::Rollback) && !flash.supports_rollback)
            || comp.banks().is_some_and(|b| !b.in_trial)
        {
            out.skipped.push(comp.id().to_string());
            continue;
        }
        candidates.push(comp);
    }

    // What a member's preflight kept for its commit ends with this verdict.
    let _preflights = Preflights(components);
    if let Verdict::Commit = verdict {
        if refused {
            return out;
        }
        // Updates staged in place commit last: a component's in-place commit
        // may pin its boot-vector row, which it refuses while another
        // component's trial stands on the vector — the banked commits before
        // it end that trial. Stable: otherwise the registry's order.
        candidates.sort_by_key(|comp| comp.staged_in_place());
        for comp in &candidates {
            if let Err(e) = comp.preflight_commit().await {
                out.failed(comp.id(), "", e);
            }
        }
        if !out.errors.is_empty() {
            return out;
        }
    }

    // The vector's commit, held while the banked candidates settle: proven
    // possible first, as each member's own commit proves it before its NV
    // commit, which cannot be undone.
    let mut held = None;
    if let (Verdict::Commit, Some(sb)) = (verdict, system_bank) {
        if candidates
            .iter()
            .any(|comp| !comp.staged_in_place() && !comp.owns_switch())
        {
            let mut g = sb.write().expect("selector poisoned");
            if let Err(e) = g.check_commit() {
                out.all_errors_busy = false;
                out.errors.push(format!(
                    "boot vector: commit cannot run — nothing committed: {e}"
                ));
                return out;
            }
            g.hold_commit();
            held = Some(HeldVectorCommit(Some(sb)));
        }
    }

    for comp in candidates {
        if let Some(h) = held.take_if(|_| comp.staged_in_place()) {
            if !release_vector_commit(h, &mut out) {
                return out;
            }
        }
        // commit/rollback act on the active bank from NV; the per-component
        // session id is gone after the reboot, so the FlashId is advisory.
        let id = FlashId::new("");
        let res = match settle_waiting(state, comp.id(), verdict).await {
            Some(res) => res,
            None => match verdict {
                Verdict::Commit => comp.commit_install(&id).await,
                Verdict::Rollback => comp.rollback_install(&id).await,
            },
        };
        match res {
            Ok(()) => out.acted.push(comp.id().to_string()),
            Err(e) => out.failed(comp.id(), "", e),
        }
    }
    if let Some(h) = held {
        release_vector_commit(h, &mut out);
    }
    out
}

/// The preflights of one [`run_verdict`]: ended ([`Component::end_preflight`])
/// when it is, on every path, its future dropped at an await included.
struct Preflights<'a>(&'a [Arc<dyn Component>]);

impl Drop for Preflights<'_> {
    fn drop(&mut self) {
        for comp in self.0 {
            comp.end_preflight();
        }
    }
}

/// The vector's commit [`run_verdict`] holds while its banked members settle
/// (`SystemBankManager::hold_commit`). Released explicitly on every path the
/// verdict runs to its end; dropped still held — the verdict's future dropped
/// at an await (the client gone, a timeout, shutdown) — it releases the window
/// itself: members settled before the drop have their NV committed, so the
/// owed vector commit must still run, and the window must never outlive the
/// verdict, or every later `commit` would write nothing.
struct HeldVectorCommit<'a>(Option<&'a SharedSystemBankState>);

impl HeldVectorCommit<'_> {
    /// End the window: the one store commit, if a member asked for it.
    fn release(mut self) -> Result<bool, SelectorError> {
        match self.0.take() {
            Some(sb) => sb.write().expect("selector poisoned").release_commit(),
            None => Ok(false),
        }
    }
}

impl Drop for HeldVectorCommit<'_> {
    fn drop(&mut self) {
        let Some(sb) = self.0.take() else {
            return;
        };
        tracing::warn!(
            "node commit ended before its members settled — the boot vector's held commit was released"
        );
        // Never panic in a drop: a poisoned lock still gets its window closed.
        let mut g = sb
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(e) = g.release_commit() {
            tracing::error!(
                error = %e,
                "boot vector: held commit failed at release — the members' NV is committed, the boot \
                 vector is still in trial; retry the commit to complete it"
            );
        }
    }
}

/// Release the vector's commit [`run_verdict`] held: the one store commit for
/// the banked members settled in the window, if any asked for it. A failure
/// is pushed to `out` (not busy); `false` then.
fn release_vector_commit(held: HeldVectorCommit<'_>, out: &mut VerdictOutcome) -> bool {
    match held.release() {
        Ok(_) => true,
        Err(e) => {
            out.all_errors_busy = false;
            out.errors.push(format!(
                "boot vector: commit failed — the members' NV is committed, the boot vector is \
                 still in trial; retry the commit to complete it: {e}"
            ));
            false
        }
    }
}

/// Hand `verdict` to the updates of `component_id` that wait for one
/// (`AppState::deliver_verdict`): their execute tasks run the backend's
/// commit / rollback and record the outcome, so each reads COMMITTED or
/// ROLLED_BACK afterwards and can be deleted. `None` when nothing waits (none
/// registered, already settled, the process restarted, or no such backend):
/// the caller acts on the component directly.
///
/// A settled update says itself whether its commit / rollback succeeded; one
/// that did not is an internal failure carrying the entry's message. A refused
/// delivery (`Conflict`: an update of the component is still executing, or a
/// commit before activation) is a busy refusal.
async fn settle_waiting(
    state: &AppState,
    component_id: &str,
    verdict: Verdict,
) -> Option<Result<(), MachineError>> {
    state.get_backend(component_id).ok()?;
    let delivered = match verdict {
        Verdict::Commit => sovd_api::state::Verdict::Commit,
        Verdict::Rollback => sovd_api::state::Verdict::Rollback,
    };
    let settled = match state.deliver_verdict(component_id, delivered).await {
        Ok(WaitingVerdict::NoneWaiting) => return None,
        Ok(WaitingVerdict::Settled(settled)) => settled,
        Err(sovd_api::ApiError::Conflict(m)) => return Some(Err(MachineError::Busy(m))),
        Err(e) => return Some(Err(MachineError::Internal(format!("{e:?}")))),
    };
    let failures: Vec<String> = settled
        .iter()
        .filter(|u| !u.succeeded)
        .map(|u| {
            let why = u.error.as_ref().map_or_else(
                || format!("ended {}", u.state.as_str()),
                |e| e.message.clone(),
            );
            format!("update {}: {why}", u.update_id)
        })
        .collect();
    Some(if failures.is_empty() {
        Ok(())
    } else {
        Err(MachineError::Internal(failures.join(", ")))
    })
}

/// Render a [`VerdictOutcome`] as an ISO 17978-3 §7.14 operation execution.
/// `execution_id` is freshly minted per POST (never the op id) and `nonce` is
/// the client's echoed replay token. `operation_id` names the route the verdict
/// came in on; the result key always follows `verdict`. `refused` is in a 409
/// only: there it names every failure.
fn verdict_response(
    verdict: Verdict,
    operation_id: &'static str,
    execution_id: String,
    nonce: Option<String>,
    out: VerdictOutcome,
) -> axum::response::Response {
    let failed = !out.errors.is_empty();
    let code = if failed && out.all_errors_busy {
        StatusCode::CONFLICT
    } else if failed {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    let mut result = serde_json::json!({
        verdict.acted_key(): out.acted,
        "skipped": out.skipped,
    });
    if code == StatusCode::CONFLICT {
        result["refused"] = serde_json::json!(out.refused);
    }
    execution_response(
        code,
        operation_id,
        execution_id,
        nonce,
        result,
        failed.then(|| out.errors.join("; ")),
    )
}

/// A node operation's execution, answered with `code`; `error` (if any) makes
/// it a failed one.
fn execution_response(
    code: StatusCode,
    operation_id: &'static str,
    execution_id: String,
    nonce: Option<String>,
    result: serde_json::Value,
    error: Option<String>,
) -> axum::response::Response {
    let now = chrono::Utc::now();
    let execution = OperationExecution {
        execution_id,
        operation_id: operation_id.to_string(),
        status: if error.is_some() {
            OperationStatus::Failed
        } else {
            OperationStatus::Completed
        },
        result: Some(result),
        error,
        started_at: now,
        completed_at: Some(now),
    };
    (code, Json(VerdictExecution { execution, nonce })).into_response()
}

async fn handle_verdict(
    machine: Arc<dyn Machine>,
    state: AppState,
    tree: Tree,
    verdict: Verdict,
    req: Option<VerdictRequest>,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
    operation_id: &'static str,
) -> axum::response::Response {
    // Serializes this router's node commit/rollback preflight+mutation window.
    // Component-level SOVDd verdict routes do not share this lock, so they can
    // still race this extension until the upstream API exposes a common guard.
    let _guard = verdict_lock.lock().await;
    let nonce = req.and_then(|r| r.nonce);
    let execution_id = uuid::Uuid::new_v4().to_string();

    // The node-level gate is the armed-member refusal; each component's own
    // `preflight_commit` (process-local facts) then runs for every candidate
    // before any mutates, and the boot vector is committed once
    // (`run_verdict`).
    let out = run_verdict(
        machine.components(),
        verdict,
        tree,
        &state,
        machine.system_bank(),
    )
    .await;
    let acted = out.acted.len();
    let skipped = out.skipped.len();
    let errors = out.errors.len();
    tracing::info!(
        op = operation_id,
        acted,
        skipped,
        errors,
        "node-level verdict fanned out across the registry"
    );
    verdict_response(verdict, operation_id, execution_id, nonce, out)
}

/// Build the node-level commit/rollback verdict routes.
///
/// Wire (ISO 17978-3 §7.14 operation executions, at the **entity root**):
///
///   `POST /vehicle/v1/operations/x-ota-commit-trials/executions`
///   `POST /vehicle/v1/operations/x-ota-rollback-trials/executions`
///   `POST /vehicle/v1/operations/x-update-commit/executions`
///   `POST /vehicle/v1/operations/x-update-rollback/executions`
///   `POST /vehicle/v1/operations/x-update-verdict/executions` — the same two
///        verdicts with `{"verdict": "commit"|"rollback"}` in a required body
///        (alias, retired together with the x-ota names)
///
/// All five share one lock.
///
/// The orchestrator issues ONE verdict per node per campaign step — the update
/// *session* is the commit unit, never a single component. Entity-root
/// addressing (no `{id}` segment) keeps these clear of the dynamic
/// `/components/{id}/operations/{op_id}/...` routes (mirrors the entity-root
/// `factory-reset` op) and means there is no per-component `/updates` session
/// to re-attach after the node reboot — membership is the NV-derived in-trial
/// set, identical before and after the reboot. Vendor extensions live here in
/// sumo-mm, not SOVDd (the three-layer rule, like `csr_router`).
/// `POST /vehicle/v1/operations/x-ota-commit-trials/executions` — the node
/// commit verdict; see [`node_verdict_router`] for the wire contract.
#[utoipa::path(
    post,
    path = "/operations/x-ota-commit-trials/executions",
    tag = "x-extensions",
    request_body(content = VerdictRequest, description = "Optional replay nonce; an absent or non-JSON body means no nonce (old-client shape)."),
    responses(
        (status = 200, description = "Verdict applied across the node's in-trial components (`result.committed` / `skipped`).", body = VerdictExecution),
        (status = 409, description = "Refused: a component's commit preflight reported Busy (awaiting reboot, selector/bank mismatch, provider pending reboot). `result.refused`: one `RefusedMember` per member that refused.", body = VerdictExecution),
        (status = 500, description = "One or more components failed to commit (failed execution).", body = VerdictExecution),
    ),
)]
pub(crate) async fn commit_trials(
    machine: Arc<dyn Machine>,
    state: AppState,
    tree: Tree,
    req: Option<VerdictRequest>,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
) -> axum::response::Response {
    handle_verdict(
        machine,
        state,
        tree,
        Verdict::Commit,
        req,
        verdict_lock,
        Verdict::Commit.op_id(),
    )
    .await
}

/// `POST /vehicle/v1/operations/x-ota-rollback-trials/executions` — the node
/// rollback verdict; see [`node_verdict_router`] for the wire contract.
#[utoipa::path(
    post,
    path = "/operations/x-ota-rollback-trials/executions",
    tag = "x-extensions",
    request_body(content = VerdictRequest, description = "Optional replay nonce; an absent or non-JSON body means no nonce (old-client shape)."),
    responses(
        (status = 200, description = "Verdict applied across the node's in-trial components (`result.rolled_back` / `skipped`).", body = VerdictExecution),
        (status = 409, description = "Rollback was transiently refused by one or more components. `result.refused`: one `RefusedMember` per member that refused.", body = VerdictExecution),
        (status = 500, description = "One or more components failed to roll back (failed execution).", body = VerdictExecution),
    ),
)]
pub(crate) async fn rollback_trials(
    machine: Arc<dyn Machine>,
    state: AppState,
    tree: Tree,
    req: Option<VerdictRequest>,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
) -> axum::response::Response {
    handle_verdict(
        machine,
        state,
        tree,
        Verdict::Rollback,
        req,
        verdict_lock,
        Verdict::Rollback.op_id(),
    )
    .await
}

/// `POST /vehicle/v1/operations/x-update-verdict/executions` — the node verdict
/// with the verdict in the body; exactly `x-ota-commit-trials` /
/// `x-ota-rollback-trials` under one operation id. Alias of `x-update-commit` /
/// `x-update-rollback`, retired together with the x-ota names. See
/// [`node_verdict_router`].
#[utoipa::path(
    post,
    path = "/operations/x-update-verdict/executions",
    tag = "x-extensions",
    request_body(content = NodeVerdictRequest, description = "Required JSON body: `verdict` (`commit` | `rollback`) plus an optional replay `nonce`. A missing or unknown `verdict` word is rejected with 422 (400 for malformed JSON, 415 without `Content-Type: application/json`)."),
    responses(
        (status = 200, description = "Verdict applied across the node's in-trial components (`result.committed` or `result.rolled_back`, following the verdict, plus `skipped`).", body = VerdictExecution),
        (status = 409, description = "Refused: every failure was a refusal, not an error (e.g. a component's commit preflight). `result.refused`: one `RefusedMember` per member that refused.", body = VerdictExecution),
        (status = 500, description = "One or more components failed to commit / roll back (failed execution).", body = VerdictExecution),
    ),
)]
pub(crate) async fn x_update_verdict(
    machine: Arc<dyn Machine>,
    state: AppState,
    tree: Tree,
    req: NodeVerdictRequest,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
) -> axum::response::Response {
    let verdict = match req.verdict {
        VerdictWord::Commit => Verdict::Commit,
        VerdictWord::Rollback => Verdict::Rollback,
    };
    handle_verdict(
        machine,
        state,
        tree,
        verdict,
        Some(VerdictRequest { nonce: req.nonce }),
        verdict_lock,
        "x-update-verdict",
    )
    .await
}

/// `POST /vehicle/v1/operations/x-update-commit/executions` — the node commit
/// verdict; see [`node_verdict_router`] for the wire contract.
#[utoipa::path(
    post,
    path = "/operations/x-update-commit/executions",
    tag = "x-extensions",
    request_body(content = VerdictRequest, description = "Optional JSON body: a replay `nonce` echoed in the execution."),
    responses(
        (status = 200, description = "Verdict applied across the node's in-trial components (`result.committed` / `skipped`).", body = VerdictExecution),
        (status = 409, description = "Refused: every failure was a refusal, not an error (e.g. a component's commit preflight). `result.refused`: one `RefusedMember` per member that refused.", body = VerdictExecution),
        (status = 500, description = "One or more components failed to commit (failed execution).", body = VerdictExecution),
    ),
)]
pub(crate) async fn x_update_commit(
    machine: Arc<dyn Machine>,
    state: AppState,
    tree: Tree,
    req: Option<VerdictRequest>,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
) -> axum::response::Response {
    handle_verdict(
        machine,
        state,
        tree,
        Verdict::Commit,
        req,
        verdict_lock,
        "x-update-commit",
    )
    .await
}

/// `POST /vehicle/v1/operations/x-update-rollback/executions` — the node
/// rollback verdict; see [`node_verdict_router`] for the wire contract.
#[utoipa::path(
    post,
    path = "/operations/x-update-rollback/executions",
    tag = "x-extensions",
    request_body(content = VerdictRequest, description = "Optional JSON body: a replay `nonce` echoed in the execution."),
    responses(
        (status = 200, description = "Verdict applied across the node's in-trial components (`result.rolled_back` / `skipped`).", body = VerdictExecution),
        (status = 409, description = "Refused: every failure was a refusal, not an error. `result.refused`: one `RefusedMember` per member that refused.", body = VerdictExecution),
        (status = 500, description = "One or more components failed to roll back (failed execution).", body = VerdictExecution),
    ),
)]
pub(crate) async fn x_update_rollback(
    machine: Arc<dyn Machine>,
    state: AppState,
    tree: Tree,
    req: Option<VerdictRequest>,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
) -> axum::response::Response {
    handle_verdict(
        machine,
        state,
        tree,
        Verdict::Rollback,
        req,
        verdict_lock,
        "x-update-rollback",
    )
    .await
}

/// Where a node member's update stands for the node execute, read from the
/// SOVDd update store.
enum ExecuteCandidate {
    /// Exactly one update to execute: prepared, failed in execute, or already
    /// executing (a repeat) — SOVDd's `sole_executable` rule, which
    /// `AppState::execute_prepared` applies.
    Executable,
    /// An update still before its execute and not prepared (registered,
    /// uploading, preparing, failed to prepare), or several to execute.
    NotReady(&'static str),
    /// No update in either state: none registered, or only settled ones.
    None,
}

fn execute_candidate(state: &AppState, component_id: &str) -> ExecuteCandidate {
    use sovd_api::state::{Phase, Status};
    let store = state.updates.0.lock();
    let mut executable = 0;
    let mut open = false;
    for (key, entry) in store.iter() {
        if key.component_id() != component_id {
            continue;
        }
        match (entry.phase, entry.status) {
            (Phase::Prepare, Status::Completed)
            | (Phase::Execute, Status::Failed)
            | (Phase::Execute, Status::InProgress) => executable += 1,
            (Phase::Prepare, _) => open = true,
            (Phase::Execute, _) => {}
        }
    }
    match executable {
        0 if open => ExecuteCandidate::NotReady("not prepared"),
        0 => ExecuteCandidate::None,
        1 => ExecuteCandidate::Executable,
        _ => ExecuteCandidate::NotReady("several updates to execute"),
    }
}

/// `POST /v1/operations/x-update-execute/executions` — arm every update of
/// the node transaction in one step, all or none (SOVDd `docs/x-update.md`,
/// "Per node (operations)"). `/v1` only: the legacy tree arms per update.
#[utoipa::path(
    post,
    path = "/operations/x-update-execute/executions",
    tag = "x-extensions",
    request_body(content = VerdictRequest, description = "Optional JSON body: a replay `nonce` echoed in the execution."),
    responses(
        (status = 200, description = "Every prepared update of the node started its execute (`result.armed`; `skipped`: members with nothing to execute and single-shot ones, which take no part). A repeat changes nothing.", body = VerdictExecution),
        (status = 403, description = "The client's scope does not cover every member (`insufficient-access-rights`); nothing started."),
        (status = 409, description = "A member is not prepared, or a member refused its execute as a conflict; the error names it.", body = VerdictExecution),
        (status = 500, description = "A member's execute failed to start; `result.armed` lists those started before it.", body = VerdictExecution),
    ),
)]
pub(crate) async fn x_update_execute(
    machine: Arc<dyn Machine>,
    state: AppState,
    client: Option<sovd_api::ClientContext>,
    req: Option<VerdictRequest>,
    verdict_lock: Arc<tokio::sync::Mutex<()>>,
) -> axum::response::Response {
    const OP: &str = "x-update-execute";
    // The node operations' lock: no verdict runs while the node arms.
    let _guard = verdict_lock.lock().await;
    let nonce = req.and_then(|r| r.nonce);
    let execution_id = uuid::Uuid::new_v4().to_string();

    // The node transaction's members are the components whose verdict is
    // settled by the node. A single-shot update commits on its own and takes
    // no part: it neither blocks the arming nor is started.
    let mut start = Vec::new();
    let mut skipped = Vec::new();
    let mut not_ready = Vec::new();
    for comp in machine.components() {
        let id = comp.id();
        let Ok(backend) = state.get_backend(id) else {
            continue;
        };
        if backend.verdict_scope() != sovd_core::VerdictScope::Node {
            continue;
        }
        if backend.update_shape() == "singleshot" {
            skipped.push(id.to_string());
            continue;
        }
        match execute_candidate(&state, id) {
            ExecuteCandidate::Executable => start.push(id.to_string()),
            ExecuteCandidate::NotReady(why) => not_ready.push(format!("{id}: {why}")),
            ExecuteCandidate::None => skipped.push(id.to_string()),
        }
    }
    if !not_ready.is_empty() {
        return execution_response(
            StatusCode::CONFLICT,
            OP,
            execution_id,
            nonce,
            serde_json::json!({ "armed": [], "skipped": [] }),
            Some(not_ready.join("; ")),
        );
    }
    // The client's scope covers every member armed, as a per-update execute
    // that arms them checks it.
    if let Some(uncovered) = client
        .as_ref()
        .and_then(|c| start.iter().find(|id| !c.can_access_component(id)))
    {
        return sovd_api::ApiError::Forbidden(format!(
            "node execute refused: no access to component {uncovered}"
        ))
        .into_response();
    }

    // The first banked member's execute arms the rest of the node with it;
    // the later ones are accepted as repeats or find themselves armed.
    let mut armed = Vec::new();
    for id in &start {
        if let Err(e) = state.execute_prepared(id).await {
            let code = if matches!(e, sovd_api::ApiError::Conflict(_)) {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return execution_response(
                code,
                OP,
                execution_id,
                nonce,
                serde_json::json!({ "armed": armed, "skipped": skipped }),
                Some(format!("{id}: {e:?}")),
            );
        }
        armed.push(id.clone());
    }
    tracing::info!(armed = ?armed, skipped = ?skipped, "node execute: every prepared member started");
    execution_response(
        StatusCode::OK,
        OP,
        execution_id,
        nonce,
        serde_json::json!({ "armed": armed, "skipped": skipped }),
        None,
    )
}

/// The node verdict routes over `machine`'s components. `state` is the
/// `AppState` the server's SOVDd router is built over (a clone of it): the
/// verdict settles each member through the update that waits for it there
/// (`AppState::deliver_verdict`), and reads there which components belong to
/// the node transaction (their backend's verdict scope). On `/v1` it also
/// serves the node execute ([`x_update_execute`]), under the same lock,
/// which starts the members' prepared updates there
/// (`AppState::execute_prepared`). Its client scope check applies when the
/// host wraps the router in SOVDd's `require_auth`, as for the verdicts.
pub fn node_verdict_router(machine: Arc<dyn Machine>, state: AppState) -> Router {
    let verdict_lock = Arc::new(tokio::sync::Mutex::new(()));
    // Each route's handler clones what it needs from one shared context.
    let ctx = (machine, state, verdict_lock);
    let commit_ctx = ctx.clone();
    let rollback_ctx = ctx.clone();
    let alias_ctx = ctx.clone();
    let update_commit_ctx = ctx.clone();
    let update_rollback_ctx = ctx.clone();
    let execute_ctx = ctx;
    both_trees([
        (
            "/operations/x-ota-commit-trials/executions",
            post(
                move |Extension(tree): Extension<Tree>, req: Option<Json<VerdictRequest>>| {
                    let (machine, state, verdict_lock) = commit_ctx.clone();
                    async move {
                        commit_trials(machine, state, tree, req.map(|Json(r)| r), verdict_lock)
                            .await
                    }
                },
            ),
        ),
        (
            "/operations/x-ota-rollback-trials/executions",
            post(
                move |Extension(tree): Extension<Tree>, req: Option<Json<VerdictRequest>>| {
                    let (machine, state, verdict_lock) = rollback_ctx.clone();
                    async move {
                        rollback_trials(machine, state, tree, req.map(|Json(r)| r), verdict_lock)
                            .await
                    }
                },
            ),
        ),
        (
            "/operations/x-update-verdict/executions",
            post(
                move |Extension(tree): Extension<Tree>, Json(req): Json<NodeVerdictRequest>| {
                    let (machine, state, verdict_lock) = alias_ctx.clone();
                    async move { x_update_verdict(machine, state, tree, req, verdict_lock).await }
                },
            ),
        ),
        (
            "/operations/x-update-commit/executions",
            post(
                move |Extension(tree): Extension<Tree>, req: Option<Json<VerdictRequest>>| {
                    let (machine, state, verdict_lock) = update_commit_ctx.clone();
                    async move {
                        x_update_commit(machine, state, tree, req.map(|Json(r)| r), verdict_lock)
                            .await
                    }
                },
            ),
        ),
        (
            "/operations/x-update-rollback/executions",
            post(
                move |Extension(tree): Extension<Tree>, req: Option<Json<VerdictRequest>>| {
                    let (machine, state, verdict_lock) = update_rollback_ctx.clone();
                    async move {
                        x_update_rollback(machine, state, tree, req.map(|Json(r)| r), verdict_lock)
                            .await
                    }
                },
            ),
        ),
    ])
    // `/v1` only: on the legacy tree the path is not mounted and answers as an
    // unknown operation does.
    .route(
        &format!("{}/operations/x-update-execute/executions", Tree::V1.base()),
        post(
            move |client: Option<Extension<sovd_api::ClientContext>>,
                  req: Option<Json<VerdictRequest>>| {
                let (machine, state, verdict_lock) = execute_ctx.clone();
                async move {
                    x_update_execute(
                        machine,
                        state,
                        client.map(|Extension(c)| c),
                        req.map(|Json(r)| r),
                        verdict_lock,
                    )
                    .await
                }
            },
        ),
    )
}

// The onboard pull-update entry lives in its own module (async, multi-
// component) — re-exported here so deployers keep one import home for the
// vendor route fragments.
pub use super::pull_update::{pull_update_router, PullUpdateRequest};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::Request;
    use machine_mgr::{
        ActivationState, Capabilities, EntityInfo, FlashCaps, LifecycleCaps, MachineRegistry,
        MachineResult, ResetKind,
    };
    use tower::ServiceExt;

    #[cfg(feature = "legacy-tree")]
    const COMMIT_URI: &str = "/vehicle/v1/operations/x-ota-commit-trials/executions";
    #[cfg(feature = "legacy-tree")]
    const ROLLBACK_URI: &str = "/vehicle/v1/operations/x-ota-rollback-trials/executions";

    /// Minimal `Component` whose `activation_state` is fixed at construction
    /// and which counts commit/rollback calls. Only `id` + `capabilities` are
    /// required by the trait; everything else takes the `NotSupported` default.
    struct VerdictStub {
        id: &'static str,
        state: Option<ActivationState>,
        preflights: AtomicUsize,
        refuse_preflight: bool,
        fail_preflight_internal: bool,
        /// What a commit or rollback answers, its preflight passed.
        refusal: Option<MachineError>,
        commits: AtomicUsize,
        rollbacks: AtomicUsize,
        refuse_rollback: bool,
        verdict_delay_ms: u64,
        verdicts_in_flight: AtomicUsize,
        max_verdicts_in_flight: AtomicUsize,
        capabilities: Capabilities,
    }

    impl VerdictStub {
        fn new(id: &'static str, supports_rollback: bool, state: Option<FlashState>) -> Self {
            Self {
                id,
                state: state.map(|s| ActivationState {
                    supports_rollback,
                    state: s,
                    active_version: None,
                    previous_version: None,
                    reset_kind: machine_mgr::reset_kind_to_sovd(ResetKind::Local),
                }),
                preflights: AtomicUsize::new(0),
                refuse_preflight: false,
                fail_preflight_internal: false,
                refusal: None,
                commits: AtomicUsize::new(0),
                rollbacks: AtomicUsize::new(0),
                refuse_rollback: false,
                verdict_delay_ms: 0,
                verdicts_in_flight: AtomicUsize::new(0),
                max_verdicts_in_flight: AtomicUsize::new(0),
                capabilities: Capabilities {
                    did_store: false,
                    flash: Some(FlashCaps {
                        dual_bank: supports_rollback,
                        supports_rollback,
                        supports_trial_boot: supports_rollback,
                        abortable_after_finalize: false,
                        reset_kind: ResetKind::Local,
                    }),
                    lifecycle: Some(LifecycleCaps {
                        restartable: false,
                        has_runtime_state: false,
                    }),
                    hsm: None,
                    dtcs: false,
                    clear_dtcs: false,
                },
            }
        }

        #[cfg(feature = "legacy-tree")]
        fn refusing_commit(id: &'static str) -> Self {
            let mut stub = Self::new(id, true, Some(FlashState::Activated));
            stub.refuse_preflight = true;
            stub
        }

        #[cfg(feature = "legacy-tree")]
        fn failing_commit_preflight(id: &'static str) -> Self {
            let mut stub = Self::new(id, true, Some(FlashState::Activated));
            stub.fail_preflight_internal = true;
            stub
        }

        #[cfg(feature = "legacy-tree")]
        fn refusing_rollback(id: &'static str) -> Self {
            let mut stub = Self::new(id, true, Some(FlashState::Activated));
            stub.refuse_rollback = true;
            stub
        }

        fn trial_without_rollback(id: &'static str) -> Self {
            let mut stub = Self::new(id, false, Some(FlashState::Activated));
            let flash = stub.capabilities.flash.as_mut().unwrap();
            flash.dual_bank = true;
            flash.supports_trial_boot = true;
            stub
        }

        #[cfg(feature = "legacy-tree")]
        fn slow(id: &'static str) -> Self {
            let mut stub = Self::new(id, true, Some(FlashState::Activated));
            stub.verdict_delay_ms = 25;
            stub
        }

        async fn record_verdict(&self) {
            let active = self.verdicts_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_verdicts_in_flight
                .fetch_max(active, Ordering::SeqCst);
            if self.verdict_delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(self.verdict_delay_ms)).await;
            }
            self.verdicts_in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl Component for VerdictStub {
        fn id(&self) -> &str {
            self.id
        }
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }
        async fn activation_state(&self) -> MachineResult<Option<ActivationState>> {
            Ok(self.state.clone())
        }
        async fn preflight_commit(&self) -> MachineResult<()> {
            self.preflights.fetch_add(1, Ordering::SeqCst);
            if self.refuse_preflight {
                Err(MachineError::Busy("boot witness missing".into()))
            } else if self.fail_preflight_internal {
                Err(MachineError::Internal("witness read failed".into()))
            } else {
                Ok(())
            }
        }
        async fn commit_install(&self, _id: &FlashId) -> MachineResult<()> {
            self.record_verdict().await;
            if let Some(e) = &self.refusal {
                return Err(e.clone());
            }
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn rollback_install(&self, _id: &FlashId) -> MachineResult<()> {
            self.record_verdict().await;
            if let Some(e) = &self.refusal {
                return Err(e.clone());
            }
            if self.refuse_rollback {
                return Err(MachineError::Busy("rollback temporarily blocked".into()));
            }
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn components(stubs: &[Arc<VerdictStub>]) -> Vec<Arc<dyn Component>> {
        stubs
            .iter()
            .map(|s| s.clone() as Arc<dyn Component>)
            .collect()
    }

    /// An `AppState` with no backends: no update waits, no component is a node
    /// transaction member, so the verdict acts on the stubs directly.
    fn no_state() -> AppState {
        AppState::new(std::collections::HashMap::new())
    }

    /// A `Machine` over the given stubs, for the router-level verdict tests.
    fn machine_with(stubs: &[Arc<VerdictStub>]) -> Arc<dyn Machine> {
        let mut builder = MachineRegistry::builder(EntityInfo {
            id: "vehicle".into(),
            name: "vehicle".into(),
            entity_type: "vehicle".into(),
            description: None,
            href: "/vehicle/v1".into(),
            status: None,
        });
        for s in stubs {
            builder = builder.with_arc(s.clone() as Arc<dyn Component>);
        }
        Arc::new(builder.build().unwrap())
    }

    /// A coordinator booted as `boot_id` with vm1's bank report fixed at
    /// `(in_trial, pending_reset)` (`None` registers no bank probe) and the
    /// node's "rebooted since arming" fixed at `rebooted` (`None` installs no
    /// source).
    fn coord_with(
        vm1: Option<(bool, bool)>,
        rebooted: Option<bool>,
        boot_id: Option<&str>,
    ) -> Arc<NodeCoordinator> {
        let mut coord = NodeCoordinator::new();
        if let Some(id) = boot_id {
            coord = coord.with_node_boot_id(id);
        }
        if let Some(answer) = rebooted {
            coord = coord.with_rebooted_probe(Arc::new(move |_| Some(answer)));
        }
        if let Some((in_trial, pending_reset)) = vm1 {
            coord.register_banks_probe(
                "vm1",
                Arc::new(move || {
                    Some(machine_mgr::ComponentBanks {
                        active: BankContents {
                            bank: Bank::B,
                            images: BTreeMap::new(),
                            install_boot_id: None,
                            update_id: None,
                            sealed: false,
                        },
                        inactive: None,
                        in_trial,
                        pending_reset,
                    })
                }),
            );
        }
        Arc::new(coord)
    }

    /// A `POST` to `uri`, with a JSON `{"nonce": …}` body when `nonce` is set
    /// and no body at all otherwise (the old-client shape).
    #[cfg(feature = "legacy-tree")]
    fn post(uri: &str, nonce: Option<&str>) -> Request<Body> {
        let builder = Request::builder().method("POST").uri(uri);
        match nonce {
            Some(n) => builder
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"nonce":"{n}"}}"#)))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        }
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// The `execution_id` from one commit POST against an idle node.
    #[cfg(feature = "legacy-tree")]
    async fn commit_execution_id() -> String {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Committed)));
        let router = node_verdict_router(machine_with(&[stub]), no_state());
        let resp = router.oneshot(post(COMMIT_URI, None)).await.unwrap();
        body_json(resp).await["execution_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn commits_only_in_trial_banked_components() {
        // A banked component in trial, a banked component already committed, a
        // singleshot (no rollback), and one with no activation concept.
        let in_trial = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let already = Arc::new(VerdictStub::new("vm2", true, Some(FlashState::Committed)));
        let singleshot = Arc::new(VerdictStub::new("hsm", false, Some(FlashState::Complete)));
        let no_activation = Arc::new(VerdictStub::new("misc", false, None));
        let comps = components(&[
            in_trial.clone(),
            already.clone(),
            singleshot.clone(),
            no_activation.clone(),
        ]);

        let out = run_verdict(&comps, Verdict::Commit, Tree::V1, &no_state(), None).await;

        assert_eq!(out.acted, vec!["vm1".to_string()]);
        assert!(out.errors.is_empty());
        assert_eq!(in_trial.commits.load(Ordering::SeqCst), 1);
        assert_eq!(already.commits.load(Ordering::SeqCst), 0);
        assert_eq!(singleshot.commits.load(Ordering::SeqCst), 0);
        assert_eq!(no_activation.commits.load(Ordering::SeqCst), 0);
        assert!(out.skipped.contains(&"vm2".to_string()));
        assert!(out.skipped.contains(&"hsm".to_string()));
        assert!(out.skipped.contains(&"misc".to_string()));
    }

    /// A member on the boot vector `selector` whose commit asks the vector to
    /// commit — or, `pending`, never completes.
    struct VectorMember {
        stub: VerdictStub,
        selector: SharedSystemBankState,
        pending: bool,
    }

    #[async_trait]
    impl Component for VectorMember {
        fn id(&self) -> &str {
            self.stub.id
        }
        fn capabilities(&self) -> &Capabilities {
            &self.stub.capabilities
        }
        async fn activation_state(&self) -> MachineResult<Option<ActivationState>> {
            Ok(self.stub.state.clone())
        }
        async fn preflight_commit(&self) -> MachineResult<()> {
            Ok(())
        }
        async fn commit_install(&self, _id: &FlashId) -> MachineResult<()> {
            if self.pending {
                std::future::pending::<()>().await;
            }
            self.selector
                .write()
                .unwrap()
                .commit()
                .map_err(|e| MachineError::Internal(e.to_string()))
        }
    }

    /// A vector in trial over its store, and two members on it; `pending`
    /// names the member whose commit never completes.
    fn vector_members(
        pending: &str,
    ) -> (
        machine_mgr::InMemorySelectorStore,
        SharedSystemBankState,
        Vec<Arc<dyn Component>>,
    ) {
        use machine_mgr::system_bank_state::SystemBankManager;
        let store = machine_mgr::InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.stage("vm2", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.stage("vm2", Bank::B, BTreeMap::new());
        m.seal(None).unwrap();
        let selector: SharedSystemBankState = Arc::new(std::sync::RwLock::new(m));
        let comps = ["vm1", "vm2"]
            .into_iter()
            .map(|id| {
                Arc::new(VectorMember {
                    stub: VerdictStub::new(id, true, Some(FlashState::Activated)),
                    selector: selector.clone(),
                    pending: id == pending,
                }) as Arc<dyn Component>
            })
            .collect();
        (store, selector, comps)
    }

    /// Drop a node commit while it waits on `pending`'s commit; the store
    /// writes the drop caused.
    async fn drop_node_commit_at(
        pending: &str,
    ) -> (
        machine_mgr::InMemorySelectorStore,
        SharedSystemBankState,
        usize,
    ) {
        let (store, selector, comps) = vector_members(pending);
        let before = store.write_count();
        let state = no_state();
        let mut verdict = Box::pin(run_verdict(
            &comps,
            Verdict::Commit,
            Tree::V1,
            &state,
            Some(&selector),
        ));
        assert!(futures::poll!(verdict.as_mut()).is_pending());
        assert_eq!(store.write_count(), before, "held while it waits");
        drop(verdict);
        let written = store.write_count() - before;
        (store, selector, written)
    }

    #[tokio::test]
    async fn a_dropped_node_commit_releases_the_vector_commit_a_member_asked_for() {
        let (store, selector, written) = drop_node_commit_at("vm2").await;
        assert_eq!(written, 1, "vm1 asked for the commit: it runs at the drop");
        assert!(!selector.read().unwrap().is_trial());
        let before = store.write_count();
        selector.write().unwrap().commit().unwrap();
        assert_eq!(store.write_count(), before + 1, "the window is closed");
    }

    #[tokio::test]
    async fn a_dropped_node_commit_before_any_member_asked_writes_nothing_and_closes_the_window() {
        let (store, selector, written) = drop_node_commit_at("vm1").await;
        assert_eq!(written, 0, "no member asked for the commit");
        assert!(selector.read().unwrap().is_trial());
        let before = store.write_count();
        selector.write().unwrap().commit().unwrap();
        assert_eq!(store.write_count(), before + 1, "the window is closed");
        assert!(!selector.read().unwrap().is_trial());
    }

    #[tokio::test]
    async fn empty_in_trial_set_is_a_noop_success() {
        // Nothing in trial (idempotent re-issue after a successful commit).
        let already = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Committed)));
        let comps = components(&[already]);
        let out = run_verdict(&comps, Verdict::Commit, Tree::V1, &no_state(), None).await;
        assert!(out.acted.is_empty());
        assert!(out.errors.is_empty());
    }

    #[tokio::test]
    async fn rollback_acts_on_the_in_trial_set() {
        let in_trial = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let comps = components(std::slice::from_ref(&in_trial));
        let out = run_verdict(&comps, Verdict::Rollback, Tree::V1, &no_state(), None).await;
        assert_eq!(out.acted, vec!["vm1".to_string()]);
        assert_eq!(in_trial.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(in_trial.commits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn commit_uses_trial_capability_and_rollback_skips_unsupported_candidate() {
        let component = Arc::new(VerdictStub::trial_without_rollback("forward-only"));
        let comps = components(std::slice::from_ref(&component));

        let committed = run_verdict(&comps, Verdict::Commit, Tree::V1, &no_state(), None).await;
        assert_eq!(committed.acted, vec!["forward-only"]);
        assert_eq!(component.commits.load(Ordering::SeqCst), 1);

        let rolled_back = run_verdict(&comps, Verdict::Rollback, Tree::V1, &no_state(), None).await;
        assert!(rolled_back.acted.is_empty());
        assert_eq!(rolled_back.skipped, vec!["forward-only"]);
        assert_eq!(component.rollbacks.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn commit_proceeds_in_valid_trial() {
        // An in-trial component is committed (there is no node-level gate;
        // components preflight themselves).
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state());

        let resp = router.oneshot(post(COMMIT_URI, None)).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(stub.commits.load(Ordering::SeqCst), 1);
        assert_eq!(body_json(resp).await["result"]["committed"][0], "vm1");
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn commit_preflights_all_candidates_before_mutating_any() {
        let first = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let refusing = Arc::new(VerdictStub::refusing_commit("vm2"));
        let router =
            node_verdict_router(machine_with(&[first.clone(), refusing.clone()]), no_state());

        let resp = router.oneshot(post(COMMIT_URI, None)).await.unwrap();

        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(first.preflights.load(Ordering::SeqCst), 1);
        assert_eq!(refusing.preflights.load(Ordering::SeqCst), 1);
        assert_eq!(first.commits.load(Ordering::SeqCst), 0);
        assert_eq!(refusing.commits.load(Ordering::SeqCst), 0);
        assert!(body_json(resp).await["error"]
            .as_str()
            .unwrap()
            .contains("boot witness missing"));
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn mixed_preflight_failures_return_500_not_409() {
        let busy = Arc::new(VerdictStub::refusing_commit("vm1"));
        let internal = Arc::new(VerdictStub::failing_commit_preflight("vm2"));
        let router =
            node_verdict_router(machine_with(&[busy.clone(), internal.clone()]), no_state());

        let resp = router.oneshot(post(COMMIT_URI, None)).await.unwrap();

        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(busy.commits.load(Ordering::SeqCst), 0);
        assert_eq!(internal.commits.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn rollback_busy_failure_returns_documented_409() {
        let refusing = Arc::new(VerdictStub::refusing_rollback("vm1"));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&refusing)), no_state());

        let resp = router.oneshot(post(ROLLBACK_URI, None)).await.unwrap();

        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(refusing.rollbacks.load(Ordering::SeqCst), 0);
        assert!(body_json(resp).await["error"]
            .as_str()
            .unwrap()
            .contains("rollback temporarily blocked"));
    }

    /// Both verdicts, in the execution record that answers the request: the
    /// members that took it, and why each of the others did not. An answer that
    /// is no refusal has no `refused`.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn a_refused_verdict_names_each_member_that_refused_and_why() {
        for (uri, acted) in [
            ("/v1/operations/x-update-commit/executions", "committed"),
            ("/v1/operations/x-update-rollback/executions", "rolled_back"),
        ] {
            let answer = |refusals: Vec<(&'static str, Option<MachineError>)>| {
                let stubs: Vec<_> = refusals
                    .into_iter()
                    .map(|(id, refusal)| {
                        let mut stub = VerdictStub::new(id, true, Some(FlashState::Activated));
                        stub.refusal = refusal;
                        Arc::new(stub)
                    })
                    .collect();
                let router = node_verdict_router(machine_with(&stubs), no_state());
                async move {
                    let resp = router.oneshot(post(uri, Some("n-1"))).await.unwrap();
                    (resp.status(), body_json(resp).await)
                }
            };
            let busy = || MachineError::Busy("no answer".into());
            let restart = || MachineError::RestartRequired("other bank".into());

            let (status, body) = answer(vec![
                ("vm1", None),
                ("vm2", Some(busy())),
                ("vm3", Some(restart())),
                ("vm4", Some(MachineError::Refused("does not say".into()))),
            ])
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["nonce"], "n-1");
            assert_eq!(
                body["result"],
                serde_json::json!({
                    acted: ["vm1"],
                    "skipped": [],
                    "refused": [
                        { "id": "vm2", "reason": "busy" },
                        { "id": "vm3", "reason": "restart_required" },
                        { "id": "vm4", "reason": "other", "detail": "does not say" },
                    ],
                })
            );
            assert_eq!(
                body["error"],
                "vm2: busy: no answer; vm3: busy: other bank; vm4: busy: does not say"
            );

            let (status, body) = answer(vec![("vm1", None)]).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(body["result"].get("refused").is_none(), "{body}");

            let failed = MachineError::Internal("nv".into());
            let (status, body) = answer(vec![("vm1", Some(busy())), ("vm2", Some(failed))]).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert!(body["result"].get("refused").is_none(), "{body}");
        }
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn node_verdict_router_serializes_commit_and_rollback() {
        let component = Arc::new(VerdictStub::slow("vm1"));
        let router =
            node_verdict_router(machine_with(std::slice::from_ref(&component)), no_state());

        let (commit, rollback) = tokio::join!(
            router.clone().oneshot(post(COMMIT_URI, None)),
            router.oneshot(post(ROLLBACK_URI, None))
        );

        assert!(commit.unwrap().status().is_success());
        assert!(rollback.unwrap().status().is_success());
        assert_eq!(component.max_verdicts_in_flight.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn commit_proceeds_when_idle() {
        // An idle node (nothing in trial) commits as a no-op success — there is
        // no node-level gate; components preflight themselves.
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Committed)));
        let router = node_verdict_router(machine_with(&[stub]), no_state());
        let resp = router.oneshot(post(COMMIT_URI, None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn echoes_client_nonce_and_omits_when_absent() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Committed)));

        // A supplied nonce is echoed verbatim in the execution record.
        let router = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state());
        let resp = router
            .oneshot(post(COMMIT_URI, Some("abc-123")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["nonce"], "abc-123");

        // No body ⇒ old-client shape: no `nonce` field.
        let router = node_verdict_router(machine_with(&[stub]), no_state());
        let resp = router.oneshot(post(COMMIT_URI, None)).await.unwrap();
        assert!(body_json(resp).await.get("nonce").is_none());
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn mints_unique_execution_ids_per_post() {
        let id1 = commit_execution_id().await;
        let id2 = commit_execution_id().await;
        // Fresh per POST, and never the (replayable) constant op id.
        assert_ne!(id1, id2);
        assert_ne!(id1, Verdict::Commit.op_id());
    }

    #[cfg(feature = "legacy-tree")]
    const VERDICT_URI: &str = "/vehicle/v1/operations/x-update-verdict/executions";

    /// A JSON `POST` to `uri` with an arbitrary body.
    #[cfg(feature = "legacy-tree")]
    fn post_json(uri: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_commit_matches_commit_trials() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state());

        let resp = router
            .oneshot(post_json(
                VERDICT_URI,
                serde_json::json!({"verdict": "commit"}),
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(stub.commits.load(Ordering::SeqCst), 1);
        let body = body_json(resp).await;
        assert_eq!(body["operation_id"], "x-update-verdict");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["result"]["committed"], serde_json::json!(["vm1"]));
        assert_eq!(body["result"]["skipped"], serde_json::json!([]));
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_rollback_reports_rolled_back_key() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state());

        let resp = router
            .oneshot(post_json(
                VERDICT_URI,
                serde_json::json!({"verdict": "rollback"}),
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(stub.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(stub.commits.load(Ordering::SeqCst), 0);
        let body = body_json(resp).await;
        assert_eq!(body["result"]["rolled_back"], serde_json::json!(["vm1"]));
        assert!(body["result"].get("committed").is_none());
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_rejects_missing_or_unknown_word() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state());

        for body in [
            serde_json::json!({}),
            serde_json::json!({"verdict": "maybe"}),
        ] {
            let resp = router
                .clone()
                .oneshot(post_json(VERDICT_URI, body.clone()))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        }
        assert_eq!(stub.commits.load(Ordering::SeqCst), 0);
        assert_eq!(stub.rollbacks.load(Ordering::SeqCst), 0);
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_busy_failure_returns_409() {
        let refusing = Arc::new(VerdictStub::refusing_rollback("vm1"));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&refusing)), no_state());

        let resp = router
            .oneshot(post_json(
                VERDICT_URI,
                serde_json::json!({"verdict": "rollback"}),
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(refusing.rollbacks.load(Ordering::SeqCst), 0);
        assert!(body_json(resp).await["error"]
            .as_str()
            .unwrap()
            .contains("rollback temporarily blocked"));
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_echoes_nonce_and_mints_unique_execution_ids() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Committed)));
        let router = node_verdict_router(machine_with(&[stub]), no_state());

        let with_nonce = body_json(
            router
                .clone()
                .oneshot(post_json(
                    VERDICT_URI,
                    serde_json::json!({"verdict": "commit", "nonce": "n-1"}),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(with_nonce["nonce"], "n-1");

        let without = body_json(
            router
                .oneshot(post_json(
                    VERDICT_URI,
                    serde_json::json!({"verdict": "commit"}),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert!(without.get("nonce").is_none());
        assert_ne!(with_nonce["execution_id"], without["execution_id"]);
        assert_ne!(without["execution_id"], "x-update-verdict");
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_shares_the_lock_with_x_ota_trials() {
        let component = Arc::new(VerdictStub::slow("vm1"));
        let router =
            node_verdict_router(machine_with(std::slice::from_ref(&component)), no_state());

        let (alias, ota) = tokio::join!(
            router.clone().oneshot(post_json(
                VERDICT_URI,
                serde_json::json!({"verdict": "commit"})
            )),
            router.oneshot(post(ROLLBACK_URI, None))
        );

        assert!(alias.unwrap().status().is_success());
        assert!(ota.unwrap().status().is_success());
        assert_eq!(component.max_verdicts_in_flight.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "legacy-tree")]
    const X_UPDATE_COMMIT_URI: &str = "/vehicle/v1/operations/x-update-commit/executions";
    #[cfg(feature = "legacy-tree")]
    const X_UPDATE_ROLLBACK_URI: &str = "/vehicle/v1/operations/x-update-rollback/executions";

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_commit_matches_commit_trials() {
        let ota_stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let ota = body_json(
            node_verdict_router(machine_with(std::slice::from_ref(&ota_stub)), no_state())
                .oneshot(post(COMMIT_URI, None))
                .await
                .unwrap(),
        )
        .await;

        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let resp = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state())
            .oneshot(post(X_UPDATE_COMMIT_URI, None))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(stub.commits.load(Ordering::SeqCst), 1);
        assert_eq!(stub.rollbacks.load(Ordering::SeqCst), 0);
        let body = body_json(resp).await;
        assert_eq!(body["operation_id"], "x-update-commit");
        assert_eq!(body["status"], "completed");
        assert_eq!(body["result"], ota["result"]);
        assert_eq!(body["result"]["committed"], serde_json::json!(["vm1"]));
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_rollback_reports_rolled_back_key() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state());

        let resp = router
            .oneshot(post(X_UPDATE_ROLLBACK_URI, None))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(stub.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(stub.commits.load(Ordering::SeqCst), 0);
        let body = body_json(resp).await;
        assert_eq!(body["operation_id"], "x-update-rollback");
        assert_eq!(body["result"]["rolled_back"], serde_json::json!(["vm1"]));
        assert!(body["result"].get("committed").is_none());
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_commit_and_rollback_accept_no_body_and_echo_a_nonce() {
        for (uri, op) in [
            (X_UPDATE_COMMIT_URI, "x-update-commit"),
            (X_UPDATE_ROLLBACK_URI, "x-update-rollback"),
        ] {
            let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Committed)));
            let router = node_verdict_router(machine_with(&[stub]), no_state());

            let resp = router.clone().oneshot(post(uri, None)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{op}");
            let without = body_json(resp).await;
            assert!(without.get("nonce").is_none(), "{op}");

            let resp = router
                .oneshot(post_json(uri, serde_json::json!({"nonce": "n1"})))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{op}");
            let with_nonce = body_json(resp).await;
            assert_eq!(with_nonce["nonce"], "n1", "{op}");

            assert_ne!(with_nonce["execution_id"], without["execution_id"], "{op}");
            assert_ne!(with_nonce["execution_id"], op);
            assert_ne!(without["execution_id"], op);
        }
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_commit_busy_failure_returns_409() {
        let refusing = Arc::new(VerdictStub::refusing_commit("vm1"));
        let router = node_verdict_router(machine_with(std::slice::from_ref(&refusing)), no_state());

        let resp = router
            .oneshot(post(X_UPDATE_COMMIT_URI, None))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(refusing.commits.load(Ordering::SeqCst), 0);
        assert!(body_json(resp).await["error"]
            .as_str()
            .unwrap()
            .contains("boot witness missing"));
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verb_operations_share_the_lock_with_the_alias_and_x_ota_trials() {
        let component = Arc::new(VerdictStub::slow("vm1"));
        let router =
            node_verdict_router(machine_with(std::slice::from_ref(&component)), no_state());

        let (verb, alias, ota) = tokio::join!(
            router.clone().oneshot(post(X_UPDATE_COMMIT_URI, None)),
            router.clone().oneshot(post_json(
                VERDICT_URI,
                serde_json::json!({"verdict": "rollback"})
            )),
            router.oneshot(post(ROLLBACK_URI, None))
        );

        assert!(verb.unwrap().status().is_success());
        assert!(alias.unwrap().status().is_success());
        assert!(ota.unwrap().status().is_success());
        assert_eq!(component.max_verdicts_in_flight.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_verdict_alias_still_served() {
        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = node_verdict_router(machine_with(&[stub]), no_state());

        let resp = router
            .oneshot(post_json(
                VERDICT_URI,
                serde_json::json!({"verdict": "commit"}),
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["operation_id"], "x-update-verdict");
    }

    #[cfg(feature = "legacy-tree")]
    async fn get_json(router: &Router, uri: &str) -> serde_json::Value {
        let resp = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        body_json(resp).await
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_state_alias_matches_x_ota_update_state() {
        // vm1 booted into its trial: rebooted since arming.
        let router = update_state_router(
            coord_with(Some((true, false)), Some(true), Some("boot-b")),
            machine_with(&[]),
        );

        let ota = get_json(&router, "/vehicle/v1/data/x-ota-update-state").await;
        let alias = get_json(&router, "/vehicle/v1/data/x-update-state").await;
        assert_eq!(ota, alias);
        assert_eq!(alias["node_boot_id"], "boot-b");
        assert_eq!(alias["rebooted_since_arming"], true);

        // No boot id configured: `node_boot_id` is an explicit null.
        let router = update_state_router(coord_with(None, None, None), machine_with(&[]));
        let alias = get_json(&router, "/vehicle/v1/data/x-update-state").await;
        assert_eq!(alias["node_boot_id"], serde_json::Value::Null);
        assert_eq!(
            alias,
            get_json(&router, "/vehicle/v1/data/x-ota-update-state").await
        );
    }

    // The update state: node-level data SOVDd serves on `/v1` from
    // `UpdateStateData`; the frozen legacy tree keeps `update_state_router`'s
    // body, `trial_boot_limit` included.

    /// The legacy update-state body for the fixture below, byte for byte as
    /// v0.1.32 served it (its `trial_boot_limit` then null = disabled).
    #[cfg(feature = "legacy-tree")]
    const LEGACY_UPDATE_STATE: &str = r#"{"phase":"Trial","components":["vm1"],"reboot_owed":[],"rebooted_since_arming":true,"node_boot_id":"boot-b","banks":[],"trial_boots":null,"trial_boot_limit":null,"resolution":null}"#;

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn on_v1_the_update_state_is_node_level_data_and_the_legacy_tree_keeps_its_body() {
        let coord = coord_with(Some((true, false)), Some(true), Some("boot-b"));
        let machine = machine_with(&[]);
        // The `/v1` value is the legacy body without `trial_boot_limit`, with
        // `reboot_reason`.
        let mut v1_data: serde_json::Value =
            serde_json::from_str(&LEGACY_UPDATE_STATE.replace(r#""trial_boot_limit":null,"#, ""))
                .unwrap();
        v1_data["reboot_reason"] = serde_json::Value::Null;
        assert!(!LEGACY_UPDATE_STATE.contains("reboot_reason"));
        for node in [false, true] {
            let data: Arc<dyn sovd_core::NodeData> =
                Arc::new(UpdateStateData::new(coord.clone(), machine.clone()));
            let server = served_by_sovdd(
                update_state_router(coord.clone(), machine.clone()),
                node,
                std::collections::HashMap::new(),
                Some(data),
            );
            let base = if node {
                "/v1/components/hpc/data"
            } else {
                "/v1/data"
            };
            for id in ["x-update-state", "x-ota-update-state"] {
                let legacy = get_raw(&server, &format!("/vehicle/v1/data/{id}")).await;
                assert_eq!(legacy.0, StatusCode::OK, "{id} node={node}");
                assert_eq!(legacy.1, LEGACY_UPDATE_STATE, "{id} node={node}");

                let uri = format!("{base}/{id}");
                let (status, body) = get_raw(&server, &uri).await;
                assert_eq!(status, StatusCode::OK, "{uri}");
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    serde_json::json!({ "id": id, "data": v1_data }),
                    "{uri}"
                );
            }
            assert_eq!(
                get_json(&server, base).await,
                serde_json::json!({ "items": [
                    {
                        "id": "x-ota-update-state",
                        "name": "Node update-transaction state",
                        "category": "currentData",
                        "href": format!("{base}/x-ota-update-state"),
                    },
                    {
                        "id": "x-update-state",
                        "name": "Node update-transaction state (alias of x-ota-update-state)",
                        "category": "currentData",
                        "href": format!("{base}/x-update-state"),
                    },
                ]}),
                "{base}"
            );
        }
    }

    /// `update_state_router` serves the legacy tree only: without the node-level
    /// data the `/v1` read is not served.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn without_the_node_level_data_v1_serves_no_update_state() {
        let coord = coord_with(Some((true, false)), Some(true), Some("boot-b"));
        let server = served_by_sovdd(
            update_state_router(coord, machine_with(&[])),
            false,
            std::collections::HashMap::new(),
            None,
        );
        for id in ["x-update-state", "x-ota-update-state"] {
            let (status, _) = get_raw(&server, &format!("/v1/data/{id}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{id}");
            let legacy = get_raw(&server, &format!("/vehicle/v1/data/{id}")).await;
            assert_eq!(legacy, (StatusCode::OK, LEGACY_UPDATE_STATE.into()), "{id}");
        }
    }

    // The update target: an `identData` item on `/v1` beside the update state,
    // only when the node states one; never on the legacy tree.

    #[cfg(feature = "legacy-tree")]
    fn rig_target() -> UpdateTarget {
        UpdateTarget {
            device: "rig".into(),
            architecture: "arm64".into(),
        }
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn with_an_update_target_v1_serves_it_as_ident_data() {
        let coord = coord_with(Some((true, false)), Some(true), Some("boot-b"));
        let machine = machine_with(&[]);
        for node in [false, true] {
            let serve = |target: Option<UpdateTarget>| {
                let data: Arc<dyn sovd_core::NodeData> = Arc::new(
                    UpdateStateData::new(coord.clone(), machine.clone()).with_update_target(target),
                );
                served_by_sovdd(
                    update_state_router(coord.clone(), machine.clone()),
                    node,
                    std::collections::HashMap::new(),
                    Some(data),
                )
            };
            let server = serve(Some(rig_target()));
            let without = serve(None);
            let base = if node {
                "/v1/components/hpc/data"
            } else {
                "/v1/data"
            };

            let (status, body) = get_raw(&server, &format!("{base}/x-ota-update-target")).await;
            assert_eq!(status, StatusCode::OK, "{base}");
            // SOVDd serves the value as a `serde_json::Value`, whose members
            // are sorted by name.
            assert_eq!(
                body,
                r#"{"id":"x-ota-update-target","data":{"architecture":"arm64","device":"rig"}}"#,
                "{base}"
            );
            let (status, _) = get_raw(&without, &format!("{base}/x-ota-update-target")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{base}");
            assert_eq!(
                get_json(&server, base).await,
                serde_json::json!({ "items": [
                    {
                        "id": "x-ota-update-state",
                        "name": "Node update-transaction state",
                        "category": "currentData",
                        "href": format!("{base}/x-ota-update-state"),
                    },
                    {
                        "id": "x-ota-update-target",
                        "name": "Update target",
                        "category": "identData",
                        "href": format!("{base}/x-ota-update-target"),
                    },
                    {
                        "id": "x-update-state",
                        "name": "Node update-transaction state (alias of x-ota-update-state)",
                        "category": "currentData",
                        "href": format!("{base}/x-update-state"),
                    },
                ]}),
                "{base}"
            );
            // The update-state items read as without a target.
            for id in ["x-update-state", "x-ota-update-state"] {
                let uri = format!("{base}/{id}");
                assert_eq!(
                    get_raw(&server, &uri).await,
                    get_raw(&without, &uri).await,
                    "{uri}"
                );
            }

            // The legacy tree does not have it and is as without a target.
            let (status, _) = get_raw(&server, "/vehicle/v1/data/x-ota-update-target").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "node={node}");
            for uri in [
                "/vehicle/v1/data",
                "/vehicle/v1/data/x-ota-update-state",
                "/vehicle/v1/data/x-update-state",
            ] {
                assert_eq!(
                    get_raw(&server, uri).await,
                    get_raw(&without, uri).await,
                    "{uri} node={node}"
                );
            }
        }
    }

    /// The target is served verbatim: no trimming, no case change, empty
    /// strings as configured.
    #[tokio::test]
    async fn the_update_target_is_served_verbatim() {
        let target = UpdateTarget {
            device: " Rig ".into(),
            architecture: String::new(),
        };
        let data = UpdateStateData::new(coord_with(None, None, None), machine_with(&[]))
            .with_update_target(Some(target));
        let value = sovd_core::NodeData::read_data(&data, "x-ota-update-target")
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_string(&value.value).unwrap(),
            r#"{"architecture":"","device":" Rig "}"#
        );
    }

    #[tokio::test]
    async fn without_an_update_target_there_is_no_such_item() {
        let data = UpdateStateData::new(coord_with(None, None, None), machine_with(&[]));
        let list = sovd_core::NodeData::list_data(&data).await.unwrap();
        assert!(list.iter().all(|item| item.id != "x-ota-update-target"));
        let err = sovd_core::NodeData::read_data(&data, "x-ota-update-target")
            .await
            .unwrap_err();
        assert!(
            matches!(err, sovd_core::BackendError::ParameterNotFound(_)),
            "{err}"
        );
        // `None` is the default.
        let data = data.with_update_target(None);
        let err = sovd_core::NodeData::read_data(&data, "x-ota-update-target")
            .await
            .unwrap_err();
        assert!(
            matches!(err, sovd_core::BackendError::ParameterNotFound(_)),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_unknown_update_state_item_is_parameter_not_found() {
        let data = UpdateStateData::new(coord_with(None, None, None), machine_with(&[]));
        let err = sovd_core::NodeData::read_data(&data, "x-nope")
            .await
            .unwrap_err();
        assert!(
            matches!(err, sovd_core::BackendError::ParameterNotFound(_)),
            "{err}"
        );
    }

    /// The legacy capability description keeps the update-state schemas as
    /// v0.1.32 served them, plus the optional `reboot_reason` only `/v1`
    /// carries; `/v1` lists the same schema set (SOVDd merges the contributed
    /// schemas into both trees' documents).
    #[cfg(feature = "legacy-tree")]
    #[cfg(feature = "sovd-docs-hook")]
    #[tokio::test]
    async fn legacy_docs_keep_the_update_state_schemas() {
        const UPDATE_STATE_SCHEMA: &str = r##"{"description":"The `x-ota-update-state` resource body — the node's update-transaction\nphase plus the component ids the transaction covers. `reboot_owed`:\ncomponents pending a node reset (their install needs a node reset that has\nnot happened yet); `rebooted_since_arming`: whether the node has rebooted\nsince the open trial was armed, from the boot vector's transaction header\n(null = unknown); `node_boot_id`: the node's current boot\nid (null = unknown); `banks`: what each component's banks hold, per the\ninstalled manifests (not a verification); `trial_boots`: node boots counted\nwhile armed without a verdict (null = no boot-vector trial open or\nresolved); `trial_boot_limit`: the count at which the node rolls itself\nback (null = disabled); `resolution`: how the last node transaction ended,\nper the boot vector (null = none recorded, or a trial is open).","properties":{"banks":{"items":{"$ref":"#/components/schemas/ComponentBanksResponse"},"type":"array"},"components":{"items":{"type":"string"},"type":"array"},"node_boot_id":{"type":["string","null"]},"phase":{"type":"string"},"reboot_owed":{"items":{"type":"string"},"type":"array"},"reboot_reason":{"description":"Why the node restart is owed: `activation` (an install needs it to\nrun) or `rollback` (a verdict rolled back a trial the node still\nruns); null when no restart is pending. Only `/v1` carries it.","type":["string","null"]},"rebooted_since_arming":{"type":["boolean","null"]},"resolution":{"oneOf":[{"type":"null"},{"$ref":"#/components/schemas/ResolutionResponse"}]},"trial_boot_limit":{"format":"int32","minimum":0,"type":["integer","null"]},"trial_boots":{"format":"int32","minimum":0,"type":["integer","null"]}},"required":["phase","components","reboot_owed","banks"],"type":"object"}"##;
        const RESOLUTION_SCHEMA: &str = r##"{"description":"How a node transaction ended: `outcome` is `committed` or `rolled_back`,\n`reason` is `verdict`, `trial_boot_limit` or `boot_stage` (the boot stage\nrestored the committed copy; recorded by the node at its next start).","properties":{"outcome":{"type":"string"},"reason":{"type":"string"}},"required":["outcome","reason"],"type":"object"}"##;
        let state = sovd_api::AppState::new(std::collections::HashMap::new())
            .with_capability_extensions(crate::sovd::openapi::capability_extensions());
        let router = sovd_api::create_router(state);
        for uri in ["/vehicle/v1/docs", "/vehicle/v1/components/vm1/docs"] {
            let docs = get_json(&router, uri).await;
            let schemas = &docs["components"]["schemas"];
            for (name, pinned) in [
                ("UpdateStateResponse", UPDATE_STATE_SCHEMA),
                ("ResolutionResponse", RESOLUTION_SCHEMA),
            ] {
                let pinned: serde_json::Value = serde_json::from_str(pinned).unwrap();
                assert_eq!(schemas[name], pinned, "{uri} {name}");
            }
        }
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn x_update_commit_and_rollback_are_served_on_the_v1_tree() {
        for (suffix, op, acted) in [
            (
                "/operations/x-update-commit/executions",
                "x-update-commit",
                "committed",
            ),
            (
                "/operations/x-update-rollback/executions",
                "x-update-rollback",
                "rolled_back",
            ),
        ] {
            let mut bodies = Vec::new();
            for base in ["/v1", "/vehicle/v1"] {
                let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
                let resp =
                    node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state())
                        .oneshot(post(&format!("{base}{suffix}"), None))
                        .await
                        .unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{base}{suffix}");
                assert_eq!(
                    stub.commits.load(Ordering::SeqCst) + stub.rollbacks.load(Ordering::SeqCst),
                    1,
                    "{base}{suffix}"
                );
                bodies.push(body_json(resp).await);
            }
            let (v1, legacy) = (&bodies[0], &bodies[1]);
            assert_eq!(v1["operation_id"], op);
            assert_eq!(v1["operation_id"], legacy["operation_id"]);
            assert_eq!(v1["status"], legacy["status"]);
            assert_eq!(v1["result"], legacy["result"]);
            assert_eq!(v1["result"][acted], serde_json::json!(["vm1"]));
        }
    }

    /// Status + raw body of a `GET uri`.
    async fn get_raw(router: &Router, uri: &str) -> (StatusCode, axum::body::Bytes) {
        let resp = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, bytes)
    }

    /// An `hsm` component whose keystore is installed, with one key slot.
    struct ProvisionedHsm {
        capabilities: Capabilities,
    }

    #[async_trait]
    impl Component for ProvisionedHsm {
        fn id(&self) -> &str {
            "hsm"
        }
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }
        async fn list_keys(&self) -> MachineResult<machine_mgr::KeyInventory> {
            Ok(machine_mgr::KeyInventory {
                provisioned: true,
                keys: vec![machine_mgr::KeyDescriptor {
                    key_id: "tls-identity".to_string(),
                    kind: machine_mgr::SlotKind::Key("EC-P256".to_string()),
                    has_certificate: true,
                    allowed_ops: None,
                    public_key: None,
                }],
            })
        }
    }

    /// An `hsm` component whose key inventory cannot be read.
    struct BrokenHsm {
        capabilities: Capabilities,
    }

    const BROKEN_KEYSTORE: &str = "keystore unreadable";

    #[async_trait]
    impl Component for BrokenHsm {
        fn id(&self) -> &str {
            "hsm"
        }
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }
        async fn list_keys(&self) -> MachineResult<machine_mgr::KeyInventory> {
            Err(MachineError::Internal(BROKEN_KEYSTORE.to_string()))
        }
    }

    /// An `hsm` component that lists no keys (`list_keys` not supported).
    #[cfg(feature = "legacy-tree")]
    struct KeylessHsm {
        capabilities: Capabilities,
    }

    #[cfg(feature = "legacy-tree")]
    #[async_trait]
    impl Component for KeylessHsm {
        fn id(&self) -> &str {
            "hsm"
        }
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }
    }

    fn machine_with_hsm(hsm: Arc<dyn Component>) -> Arc<dyn Machine> {
        let builder = MachineRegistry::builder(EntityInfo {
            id: "vehicle".into(),
            name: "vehicle".into(),
            entity_type: "vehicle".into(),
            description: None,
            href: "/vehicle/v1".into(),
            status: None,
        })
        .with_arc(hsm);
        Arc::new(builder.build().unwrap())
    }

    fn provisioned_hsm() -> Arc<dyn Component> {
        Arc::new(ProvisionedHsm {
            capabilities: Capabilities::default(),
        })
    }

    /// The `hsm` component's backend, serving the key inventory of `keys_of`
    /// (`None`: no `serve_keys_of`), as `/v1` and the legacy tree serve it
    /// with [`hsm_router`] over `hsm`'s machine, behind a node `hpc` with
    /// `node`.
    fn hsm_server(
        hsm: &Arc<dyn Component>,
        keys_of: Option<&Arc<dyn Component>>,
        node: bool,
    ) -> Router {
        served_by_sovdd(
            hsm_router(machine_with_hsm(hsm.clone())),
            node,
            std::collections::HashMap::from([("hsm".to_string(), hsm_backend(keys_of))]),
            None,
        )
    }

    /// The `hsm` component's backend, serving the key inventory of `keys_of`
    /// (`None`: no `serve_keys_of`).
    fn hsm_backend(keys_of: Option<&Arc<dyn Component>>) -> Arc<dyn sovd_core::DiagnosticBackend> {
        let backend = crate::backend::ComponentBackend::new(
            nv_store::types::BankSet(0),
            Arc::new(std::sync::Mutex::new(nv_store::store::NvStore::new(
                nv_store::block::MemBlockDevice::new(nv_store::store::MIN_NV_DEVICE_SIZE as usize),
            ))),
            Arc::new(crate::suit_provider::SuitProvider::with_factory_authority()),
            crate::backend::ComponentConfig::default(),
        )
        .with_id("hsm".to_string());
        if let Some(component) = keys_of {
            backend.serve_keys_of(component);
        }
        Arc::new(backend)
    }

    /// The legacy keys body of [`ProvisionedHsm`], byte for byte as v0.1.35
    /// served it.
    #[cfg(feature = "legacy-tree")]
    const LEGACY_KEYS: &str = r#"{"provisioned":true,"items":[{"id":"tls-identity","kind":"EC-P256","has_certificate":true,"allowed_ops":null,"public_key_der_base64":null}]}"#;

    /// The standard error body SOVDd answers `err` with.
    async fn error_answer(err: sovd_api::ApiError) -> (StatusCode, serde_json::Value) {
        let resp = err.into_response();
        let status = resp.status();
        (status, body_json(resp).await)
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn on_v1_the_keys_view_is_a_data_item_and_the_legacy_tree_keeps_the_bare_inventory() {
        let hsm = provisioned_hsm();
        let inventory = serde_json::json!({
            "provisioned": true,
            "items": [{
                "id": "tls-identity",
                "kind": "EC-P256",
                "has_certificate": true,
                "allowed_ops": null,
                "public_key_der_base64": null,
            }],
        });
        for node in [false, true] {
            let server = hsm_server(&hsm, Some(&hsm), node);
            let base = if node {
                "/v1/components/hpc/subcomponents/hsm"
            } else {
                "/v1/components/hsm"
            };

            let (status, v1) = get_raw(&server, &format!("{base}/data/keys")).await;
            assert_eq!(status, StatusCode::OK, "{base}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&v1).unwrap(),
                serde_json::json!({ "id": "keys", "data": inventory }),
                "{base}"
            );

            let listing = get_json(&server, &format!("{base}/data")).await;
            let keys: Vec<_> = listing["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["id"] == "keys")
                .collect();
            assert_eq!(
                keys,
                [&serde_json::json!({
                    "id": "keys",
                    "did": "",
                    "name": "HSM key slots",
                    "data_type": "object",
                    "category": "identData",
                    "writable": false,
                    "href": format!("{base}/data/keys"),
                })],
                "{base}"
            );

            let legacy = get_raw(&server, "/vehicle/v1/components/hsm/data/keys").await;
            assert_eq!(legacy, (StatusCode::OK, LEGACY_KEYS.into()), "node={node}");
        }
    }

    /// The legacy tree answers as it did before the item: the hsm data
    /// listing equals the one of a backend without it, and the keys read is
    /// `hsm_router`'s.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn the_legacy_tree_is_unchanged_by_the_keys_item() {
        let hsm = provisioned_hsm();
        for node in [false, true] {
            let with = hsm_server(&hsm, Some(&hsm), node);
            let without = hsm_server(&hsm, None, node);
            for uri in [
                "/vehicle/v1/components/hsm/data",
                "/vehicle/v1/components/hsm/data-categories",
                "/vehicle/v1/components/hsm/data/keys",
            ] {
                let answer = get_raw(&with, uri).await;
                assert_eq!(answer.0, StatusCode::OK, "{uri}");
                assert_eq!(answer, get_raw(&without, uri).await, "{uri} node={node}");
            }
            // `/v1` lists it only on the backend that serves it.
            let base = if node {
                "/v1/components/hpc/subcomponents/hsm"
            } else {
                "/v1/components/hsm"
            };
            let listed = |listing: serde_json::Value| {
                listing["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item["id"] == "keys")
            };
            assert!(listed(get_json(&with, &format!("{base}/data")).await));
            assert!(!listed(get_json(&without, &format!("{base}/data")).await));
        }
    }

    /// Without [`hsm_router`], the legacy tree reaches the backend through
    /// SOVDd's generic routes and answers as without the item: `keys` is the
    /// backend's unknown parameter.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn without_the_hsm_router_the_legacy_tree_is_unchanged_by_the_keys_item() {
        let hsm = provisioned_hsm();
        let server = |keys_of| {
            served_by_sovdd(
                Router::new(),
                false,
                std::collections::HashMap::from([("hsm".to_string(), hsm_backend(keys_of))]),
                None,
            )
        };
        let (with, without) = (server(Some(&hsm)), server(None));
        for uri in [
            "/vehicle/v1/components/hsm/data/keys",
            "/vehicle/v1/components/hsm/data",
            "/vehicle/v1/components/hsm/data-categories",
        ] {
            assert_eq!(
                get_raw(&with, uri).await,
                get_raw(&without, uri).await,
                "{uri}"
            );
        }
        let (status, _) = get_raw(&with, "/vehicle/v1/components/hsm/data/keys").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // `/v1` reads the item through the server.
        let (status, _) = get_raw(&with, "/v1/components/hsm/data/keys").await;
        assert_eq!(status, StatusCode::OK);
    }

    /// A host without an hsm backend: SOVDd over no backends, with
    /// [`hsm_router`] and [`hsm_keys_v1_router`] over `hsm`'s machine (none:
    /// no hsm component), behind a node `hpc` with `node`.
    fn backendless_server(hsm: Option<Arc<dyn Component>>, node: bool) -> Router {
        let machine = match hsm {
            Some(hsm) => machine_with_hsm(hsm),
            None => machine_with(&[]),
        };
        served_by_sovdd(
            hsm_router(machine.clone()).merge(hsm_keys_v1_router(machine)),
            node,
            std::collections::HashMap::new(),
            None,
        )
    }

    /// The route answers what the backend's item answers for the same
    /// inventory, in the flat form and, through a node, in the node form.
    #[tokio::test]
    async fn the_v1_keys_route_answers_as_the_backend_item() {
        let hsm = provisioned_hsm();
        let (status, item) = get_raw(
            &hsm_server(&hsm, Some(&hsm), false),
            "/v1/components/hsm/data/keys",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let item: serde_json::Value = serde_json::from_slice(&item).unwrap();
        assert_eq!(item["id"], "keys", "{item}");
        for (node, uri) in [
            (false, "/v1/components/hsm/data/keys"),
            (true, "/v1/components/hpc/subcomponents/hsm/data/keys"),
        ] {
            let (status, body) = get_raw(&backendless_server(Some(hsm.clone()), node), uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                item,
                "{uri}"
            );
        }
    }

    /// Without an hsm component, and for one whose inventory cannot be read,
    /// the route answers with the server's standard error body.
    #[tokio::test]
    async fn the_v1_keys_route_answers_the_server_errors() {
        let (status, body) = get_raw(
            &backendless_server(None, false),
            "/v1/components/hsm/data/keys",
        )
        .await;
        let expected = error_answer(sovd_api::ApiError::from(
            sovd_core::BackendError::ParameterNotFound("keys".to_string()),
        ))
        .await;
        assert_eq!(expected.0, StatusCode::NOT_FOUND);
        assert_eq!((status, serde_json::from_slice(&body).unwrap()), expected);

        let broken: Arc<dyn Component> = Arc::new(BrokenHsm {
            capabilities: Capabilities::default(),
        });
        let (status, body) = get_raw(
            &backendless_server(Some(broken), false),
            "/v1/components/hsm/data/keys",
        )
        .await;
        let expected = error_answer(sovd_api::ApiError::Internal(format!(
            "list keys error: {}",
            MachineError::Internal(BROKEN_KEYSTORE.to_string())
        )))
        .await;
        assert_eq!(expected.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!((status, serde_json::from_slice(&body).unwrap()), expected);
    }

    /// The route adds no component: the component listing is the one without it.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn the_v1_keys_route_adds_no_component() {
        let machine = machine_with_hsm(provisioned_hsm());
        let without = served_by_sovdd(
            hsm_router(machine.clone()),
            false,
            std::collections::HashMap::new(),
            None,
        );
        let with = backendless_server(Some(provisioned_hsm()), false);
        for uri in ["/v1/components", "/vehicle/v1/components"] {
            let answer = get_raw(&with, uri).await;
            assert_eq!(answer.0, StatusCode::OK, "{uri}");
            assert_eq!(answer, get_raw(&without, uri).await, "{uri}");
        }
    }

    /// An inventory that cannot be read is an error on `/v1` (SOVDd's standard
    /// error body), never an empty inventory; the item stays listed. The
    /// legacy tree keeps its plain-text 500.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn an_unreadable_keys_inventory_is_an_error() {
        let hsm: Arc<dyn Component> = Arc::new(BrokenHsm {
            capabilities: Capabilities::default(),
        });
        let server = hsm_server(&hsm, Some(&hsm), false);
        let message = format!(
            "list keys error: {}",
            MachineError::Internal(BROKEN_KEYSTORE.to_string())
        );

        let (status, body) = get_raw(&server, "/v1/components/hsm/data/keys").await;
        let expected = error_answer(sovd_api::ApiError::Internal(message.clone())).await;
        assert_eq!(expected.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()
            ),
            expected
        );
        let listing = get_json(&server, "/v1/components/hsm/data").await;
        assert!(listing["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == "keys"));

        let legacy = get_raw(&server, "/vehicle/v1/components/hsm/data/keys").await;
        assert_eq!(
            legacy,
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                message.into_bytes().into()
            )
        );
    }

    /// A component that lists no keys has no `keys` item on `/v1`: neither
    /// listed nor read. The legacy tree keeps its plain-text 503.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn keys_a_component_does_not_list_are_not_an_item() {
        let hsm: Arc<dyn Component> = Arc::new(KeylessHsm {
            capabilities: Capabilities::default(),
        });
        let server = hsm_server(&hsm, Some(&hsm), false);
        let listing = get_json(&server, "/v1/components/hsm/data").await;
        assert!(!listing["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == "keys"));
        let (status, _) = get_raw(&server, "/v1/components/hsm/data/keys").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let legacy = get_raw(&server, "/vehicle/v1/components/hsm/data/keys").await;
        assert_eq!(
            legacy,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "HSM keys unavailable".into()
            )
        );
    }

    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn hsm_and_device_id_routes_are_served_on_the_v1_tree() {
        // No hsm component: the handlers answer 503, never the router's 404.
        let router = device_id_router(machine_with(&[]));
        let suffix = "/components/hsm/x-ecu-id";
        let v1 = get_raw(&router, &format!("/v1{suffix}")).await;
        let legacy = get_raw(&router, &format!("/vehicle/v1{suffix}")).await;
        assert_ne!(v1.0, StatusCode::NOT_FOUND, "{suffix}");
        assert_eq!(v1, legacy, "{suffix}");

        let router = hsm_router(machine_with(&[]));
        for base in ["/v1", "/vehicle/v1"] {
            let resp = router
                .clone()
                .oneshot(
                    Request::post(format!("{base}/components/hsm/operations/x-csr/executions"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"key_id":"tls-identity"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{base}");
        }
        // The keys view: the legacy tree only (on `/v1` SOVDd serves it).
        let legacy = get_raw(&router, "/vehicle/v1/components/hsm/data/keys").await;
        assert_eq!(
            legacy,
            (StatusCode::SERVICE_UNAVAILABLE, "no hsm component".into())
        );
        let (status, _) = get_raw(&router, "/v1/components/hsm/data/keys").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// `router` behind SOVDd's node topology, as an embedder serves it: with
    /// `node`, configured as node `hpc`; without, node-less.
    #[cfg(feature = "legacy-tree")]
    fn served(router: Router, node: bool) -> Router {
        let state = sovd_api::AppState::new(std::collections::HashMap::new());
        let state = if node {
            state
                .with_node(sovd_api::NodeTopology::new("hpc", "HPC"))
                .unwrap()
        } else {
            state
        };
        sovd_api::with_node_topology(router, &state)
    }

    /// `router` merged into SOVDd's router over `backends` and the node-level
    /// data `node_data`, behind the node topology as in [`served`].
    fn served_by_sovdd(
        router: Router,
        node: bool,
        backends: std::collections::HashMap<String, Arc<dyn sovd_core::DiagnosticBackend>>,
        node_data: Option<Arc<dyn sovd_core::NodeData>>,
    ) -> Router {
        let state = sovd_api::AppState::new(backends);
        let state = match node_data {
            Some(data) => state.with_node_data(data),
            None => state,
        };
        let state = if node {
            state
                .with_node(sovd_api::NodeTopology::new("hpc", "HPC"))
                .unwrap()
        } else {
            state
        };
        sovd_api::with_node_topology(sovd_api::create_router(state.clone()).merge(router), &state)
    }

    // Node topology: the vendor bodies carry no URL, so the node form on a
    // node server serves the body a node-less server serves at the root/flat
    // form, and the legacy tree is untouched on both. On a node server the
    // root/flat form answers 404, naming the node form.
    #[cfg(feature = "legacy-tree")]
    #[tokio::test]
    async fn vendor_routes_serve_the_node_form_with_the_same_body() {
        let mut bodies = Vec::new();
        for (uri, node) in [
            (
                "/v1/components/hpc/operations/x-update-commit/executions",
                true,
            ),
            ("/v1/operations/x-update-commit/executions", false),
            ("/vehicle/v1/operations/x-update-commit/executions", true),
            ("/vehicle/v1/operations/x-update-commit/executions", false),
        ] {
            let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
            let router = served(
                node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state()),
                node,
            );
            let resp = router.oneshot(post(uri, None)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri} node={node}");
            assert_eq!(stub.commits.load(Ordering::SeqCst), 1, "{uri} node={node}");
            bodies.push(body_json(resp).await);
        }

        let stub = Arc::new(VerdictStub::new("vm1", true, Some(FlashState::Activated)));
        let router = served(
            node_verdict_router(machine_with(std::slice::from_ref(&stub)), no_state()),
            true,
        );
        let resp = router
            .oneshot(post("/v1/operations/x-update-commit/executions", None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(stub.commits.load(Ordering::SeqCst), 0);
        let body = body_json(resp).await;
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("/v1/components/hpc/operations/x-update-commit/executions"),
            "{body}"
        );
        // Everything but the per-execution id and times.
        let stable = |b: &serde_json::Value| {
            (
                b["operation_id"].clone(),
                b["status"].clone(),
                b["result"].clone(),
                b.as_object().unwrap().keys().cloned().collect::<Vec<_>>(),
            )
        };
        for body in &bodies[1..] {
            assert_eq!(stable(&bodies[0]), stable(body));
        }

        let with = served(device_id_router(machine_with(&[])), true);
        let without = served(device_id_router(machine_with(&[])), false);
        let member = get_raw(&with, "/v1/components/hpc/subcomponents/hsm/x-ecu-id").await;
        assert_ne!(member.0, StatusCode::NOT_FOUND);
        assert_eq!(
            member,
            get_raw(&without, "/v1/components/hsm/x-ecu-id").await
        );
        for router in [&with, &without] {
            assert_eq!(
                member,
                get_raw(router, "/vehicle/v1/components/hsm/x-ecu-id").await
            );
        }
        let (status, body) = get_raw(&with, "/v1/components/hsm/x-ecu-id").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            String::from_utf8_lossy(&body)
                .contains("/v1/components/hpc/subcomponents/hsm/x-ecu-id"),
            "{body:?}"
        );
    }

    // Shape-identity guards: the named response structs must serialize to the
    // exact JSON the handlers emitted as ad-hoc `serde_json::json!` before the
    // utoipa refactor (the regen test only covers the doc, not the wire).
    /// The `/v1` `x-ota-update-state` value with vm1 reporting `vm1`, the node
    /// reporting `rebooted` (see [`coord_with`]) and currently booted as
    /// `boot_id`.
    async fn update_state_json(
        vm1: Option<(bool, bool)>,
        rebooted: Option<bool>,
        boot_id: &str,
    ) -> serde_json::Value {
        let data =
            UpdateStateData::new(coord_with(vm1, rebooted, Some(boot_id)), machine_with(&[]));
        sovd_core::NodeData::read_data(&data, "x-ota-update-state")
            .await
            .unwrap()
            .value
    }

    #[tokio::test]
    async fn update_state_response_shape_is_stable() {
        // Idle: empty lists; no reboot source, so unknown.
        assert_eq!(
            update_state_json(None, None, "boot-a").await,
            serde_json::json!({
                "phase": "Idle",
                "components": [],
                "reboot_owed": [],
                "reboot_reason": null,
                "rebooted_since_arming": null,
                "node_boot_id": "boot-a",
                "banks": [],
                "trial_boots": null,
                "resolution": null,
            })
        );
        // Armed, its node reset not yet taken; the node reports no reboot since
        // arming -> RebootPending.
        assert_eq!(
            update_state_json(Some((true, true)), Some(false), "boot-a").await,
            serde_json::json!({
                "phase": "RebootPending",
                "components": ["vm1"],
                "reboot_owed": ["vm1"],
                "reboot_reason": "activation",
                "rebooted_since_arming": false,
                "node_boot_id": "boot-a",
                "banks": [],
                "trial_boots": null,
                "resolution": null,
            })
        );
        // In trial, nothing pending, armed and not yet rebooted (a Local-reset
        // component) -> Trial; `rebooted_since_arming` is the node's `false`.
        assert_eq!(
            update_state_json(Some((true, false)), Some(false), "boot-a").await,
            serde_json::json!({
                "phase": "Trial",
                "components": ["vm1"],
                "reboot_owed": [],
                "reboot_reason": null,
                "rebooted_since_arming": false,
                "node_boot_id": "boot-a",
                "banks": [],
                "trial_boots": null,
                "resolution": null,
            })
        );
        // Booted into the trial: the node reports a reboot since arming ->
        // Trial, nothing owed, `rebooted_since_arming` true.
        assert_eq!(
            update_state_json(Some((true, false)), Some(true), "boot-b").await,
            serde_json::json!({
                "phase": "Trial",
                "components": ["vm1"],
                "reboot_owed": [],
                "reboot_reason": null,
                "rebooted_since_arming": true,
                "node_boot_id": "boot-b",
                "banks": [],
                "trial_boots": null,
                "resolution": null,
            })
        );
        // Pending a reset, the node's answer unknown -> RebootPending with a
        // null `rebooted_since_arming`.
        assert_eq!(
            update_state_json(Some((false, true)), None, "boot-a").await,
            serde_json::json!({
                "phase": "RebootPending",
                "components": ["vm1"],
                "reboot_owed": ["vm1"],
                "reboot_reason": "activation",
                "rebooted_since_arming": null,
                "node_boot_id": "boot-a",
                "banks": [],
                "trial_boots": null,
                "resolution": null,
            })
        );
        // A component's `banks` entry: as it was for one with neither; `needs`
        // while an update is staged; `content` for one that holds its content
        // itself, a part it does not know listed bare.
        let entry = |held, needs| {
            let stub = Arc::new(BanksStub {
                inner: VerdictStub::new("ext", false, None),
                held,
                needs,
            });
            let machine = MachineRegistry::builder(EntityInfo {
                id: "vehicle".into(),
                name: "vehicle".into(),
                entity_type: "vehicle".into(),
                description: None,
                href: "/v1".into(),
                status: None,
            })
            .with_arc(stub as Arc<dyn Component>)
            .build()
            .unwrap();
            #[cfg(feature = "legacy-tree")]
            {
                let legacy = serde_json::to_value(component_banks(Tree::Legacy, &machine)).unwrap();
                assert!(legacy[0].get("content").is_none() && legacy[0].get("needs").is_none());
            }
            serde_json::to_value(component_banks(Tree::V1, &machine)).unwrap()[0].clone()
        };
        let plain = serde_json::json!({
            "id": "ext",
            "active": { "bank": "A", "images": {}, "install_boot_id": null, "sealed": true },
            "inactive": null,
            "in_trial": false,
            "pending_reset": false,
        });
        assert_eq!(entry(None, None), plain);
        let mut staged = plain.clone();
        staged["needs"] = serde_json::json!(["modem"]);
        assert_eq!(entry(None, Some(vec!["modem".into()])), staged);
        let report = machine_mgr::HeldReport {
            active: BTreeMap::from([
                (
                    "modem".into(),
                    Some(ImageEntry {
                        size: 3,
                        sha256: [0xab; 32],
                    }),
                ),
                ("rootfs".into(), None),
            ]),
            inactive: None,
            ..Default::default()
        };
        let mut held = plain.clone();
        held["content"] = "component".into();
        held["active"]["images"] = serde_json::json!({
            "modem": { "size": 3, "sha256": "ab".repeat(32) },
        });
        held["active"]["manifest"] = "none".into();
        assert_eq!(entry(Some(Ok(report.clone())), None), held);
        // A factory manifest: unsigned, with its version label.
        let factory = machine_mgr::HeldReport {
            active_manifest: machine_mgr::HeldManifest::Unsigned {
                version: Some("1.0".into()),
            },
            ..report.clone()
        };
        let mut unsigned = held.clone();
        unsigned["active"]["manifest"] = "unsigned".into();
        unsigned["active"]["version"] = "1.0".into();
        assert_eq!(entry(Some(Ok(factory)), None), unsigned);
        // A signed one nobody verified is no statement.
        let signed = machine_mgr::HeldReport {
            active_manifest: machine_mgr::HeldManifest::Signed(vec![1]),
            ..report
        };
        let mut invalid = held.clone();
        invalid["active"]["manifest"] = "invalid".into();
        invalid["active"]["images"] = serde_json::json!({});
        assert_eq!(entry(Some(Ok(signed)), None), invalid);
        let down = machine_mgr::HeldContentError::Unavailable("link down".into());
        let mut unavailable = plain;
        unavailable["content"] = "unavailable".into();
        assert_eq!(entry(Some(Err(down)), None), unavailable);
    }

    /// A component reporting an empty sealed bank, with fixed answers for what
    /// it holds itself and what its staged update still needs.
    struct BanksStub {
        inner: VerdictStub,
        held: Option<Result<machine_mgr::HeldReport, machine_mgr::HeldContentError>>,
        needs: Option<Vec<String>>,
    }

    impl Component for BanksStub {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn capabilities(&self) -> &Capabilities {
            self.inner.capabilities()
        }
        fn banks(&self) -> Option<machine_mgr::ComponentBanks> {
            Some(machine_mgr::ComponentBanks {
                active: BankContents {
                    bank: Bank::A,
                    images: BTreeMap::new(),
                    install_boot_id: None,
                    update_id: None,
                    sealed: true,
                },
                inactive: None,
                in_trial: false,
                pending_reset: false,
            })
        }
        fn held_report(
            &self,
        ) -> Option<Result<machine_mgr::HeldReport, machine_mgr::HeldContentError>> {
            self.held.clone()
        }
        fn staged_needs(&self) -> Option<Vec<String>> {
            self.needs.clone()
        }
    }

    /// A verdict rollback of a trial the node still runs: `/v1` says the
    /// restart is the rollback's; the legacy body carries no such field.
    #[tokio::test]
    async fn a_restart_owed_by_a_rollback_reads_rollback_on_v1_only() {
        use machine_mgr::system_bank_state::{InMemorySelectorStore, SystemBankManager};
        let mut m = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        m.stage("vm1", Bank::A, BTreeMap::new());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, BTreeMap::new());
        m.seal(Some("boot-a")).unwrap();
        m.observe_node_boot("boot-b").unwrap();
        m.rollback(Reason::Verdict).unwrap();
        let sb: machine_mgr::SharedSystemBankState = Arc::new(std::sync::RwLock::new(m));
        let coord = coord_with(Some((false, true)), None, Some("boot-b"));
        let coord = Arc::new(
            Arc::try_unwrap(coord)
                .ok()
                .expect("sole owner")
                .with_system_bank(sb),
        );
        let data = UpdateStateData::new(coord.clone(), machine_with(&[]));
        let v1 = sovd_core::NodeData::read_data(&data, "x-ota-update-state")
            .await
            .unwrap()
            .value;
        assert_eq!(v1["phase"], "RebootPending");
        assert_eq!(v1["reboot_owed"], serde_json::json!(["vm1"]));
        assert_eq!(v1["reboot_reason"], "rollback");

        #[cfg(feature = "legacy-tree")]
        {
            let legacy = update_state_body(Tree::Legacy, &coord, machine_with(&[]).as_ref()).0;
            let legacy = serde_json::to_value(legacy).unwrap();
            assert_eq!(legacy["phase"], "RebootPending");
            assert!(legacy.get("reboot_reason").is_none(), "{legacy}");
        }
    }

    #[test]
    fn hsm_keys_response_shape_is_stable() {
        let resp = HsmKeysResponse {
            provisioned: true,
            items: vec![
                HsmKeyEntry {
                    id: "tls-identity".to_string(),
                    kind: "EC-P256".to_string(),
                    has_certificate: true,
                    allowed_ops: Some(vec!["sign".to_string(), "verify".to_string()]),
                    public_key_der_base64: Some("QUJD".to_string()),
                },
                HsmKeyEntry {
                    id: "time-floor".to_string(),
                    kind: "monotonic".to_string(),
                    has_certificate: false,
                    allowed_ops: None,
                    public_key_der_base64: None,
                },
            ],
        };
        assert_eq!(
            serde_json::to_value(&resp).unwrap(),
            serde_json::json!({
                "provisioned": true,
                "items": [
                    {
                        "id": "tls-identity",
                        "kind": "EC-P256",
                        "has_certificate": true,
                        "allowed_ops": ["sign", "verify"],
                        "public_key_der_base64": "QUJD",
                    },
                    {
                        "id": "time-floor",
                        "kind": "monotonic",
                        "has_certificate": false,
                        "allowed_ops": null,
                        "public_key_der_base64": null,
                    },
                ],
            })
        );
    }

    #[test]
    fn csr_result_shape_is_stable() {
        let resp = CsrResult {
            key_id: "tls-identity".to_string(),
            csr_der_base64: "QUJD".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&resp).unwrap(),
            serde_json::json!({
                "key_id": "tls-identity",
                "csr_der_base64": "QUJD",
            })
        );
    }
}
