//! The conformance reference node: a SOVD node with updatable members that
//! runs on a plain Linux host, without hardware, for suites that drive whole
//! update campaigns and cut the power in between.
//!
//! It is built from the product crates — the component factory, the node
//! coordinator, the boot vector, the node shell — wired the way a node
//! manager wires them. What a device would supply is simulated: the HSM is the
//! repo's software HSM, in process; a bank activation needs nothing but the
//! boot vector; a node restart re-executes this binary with the same
//! arguments. Everything the node keeps lives in the `--state` directory.

mod state;

use std::collections::HashMap;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use clap::Parser;
use component_factory::{build_component, ComponentSpec, FactoryDeps};
use component_mgr::suit_provider::SuitProvider;
use hsm::{HsmCryptoProvider, HsmProvider, KeyRole};
use machine_mgr::node_update::NodeCoordinator;
use machine_mgr::{
    BankActivator, BankActivatorError, EntityInfo, FileSelectorStore, Machine, MachineRegistry,
    ResetKind, SharedSystemBankState, SystemBankManager,
};
use nv_store::block::FileBlockDevice;
use nv_store::store::NvStore;
use nv_store::types::BankSet;
use sovd_core::DiagnosticBackend;

use state::{Kind, Layout, MEMBERS, NODE_ID};

/// How long the restart waits before re-executing, so its 202 leaves first.
const RESTART_DELAY: Duration = Duration::from_millis(200);

#[derive(Parser)]
#[command(
    name = "reference-node",
    about = "Conformance reference node: a SOVD node (/v1, plain HTTP) with updatable \
             members, for update-campaign suites. Not a product, not for vehicles.",
    long_about = "Conformance reference node: a SOVD node (/v1, plain HTTP) with updatable \
                  members, for update-campaign suites. Not a product, not for vehicles.\n\n\
                  The first start creates an unprovisioned node in --state; later starts \
                  reuse it. PUT /v1/components/node/status/restart restarts the node (this \
                  process re-executes itself); killing the process is a power loss."
)]
struct Cli {
    /// The directory holding everything the node keeps; created on first start.
    #[arg(long)]
    state: PathBuf,
    /// Address the SOVD server listens on.
    #[arg(long, default_value = "127.0.0.1:4000")]
    bind: String,
    /// The identification the node states, verbatim; without it,
    /// `reference-<first 16 hex of the ECU id>`.
    #[arg(long)]
    identification: Option<String>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("reference-node: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let layout = Layout::new(&cli.state);
    if state::ensure_factory_state(&layout)? {
        tracing::info!(
            "factory step done: unprovisioned node created in {}",
            cli.state.display()
        );
    }

    // The HSM, as the link-B backend brings it up: its device keys exist
    // from first start, its key store only once provisioning installed one.
    let keystore = layout.keystore();
    let sim = hsm_sim_backend::SimHsm::new(keystore.clone());
    sim.ensure_device_keys()
        .map_err(|e| format!("HSM device keys: {e}"))?;
    let crypto: Arc<dyn HsmCryptoProvider> =
        Arc::new(hsm_sim_backend::SimHsm::new(keystore.clone()));

    // Manifests are trusted as on a real node: the provisioning authority is
    // the built-in factory key; the software authority, the key authority and
    // the content-key unwrap come from the provisioned key store, read at
    // start — a key store install takes effect at the next node restart.
    let manifest_provider = Arc::new(SuitProvider::with_factory_authority());
    let provisioned = sim.is_provisioned().unwrap_or(false);
    if provisioned {
        match sim.get_public_key(KeyRole::SoftwareAuthority) {
            Ok(sw_key) => {
                let key_authority = sim.get_public_key(KeyRole::KeyAuthority).ok();
                let unwrap: Arc<dyn sumo_onboard::decryptor::KeyUnwrap + Send + Sync> =
                    Arc::new(hsm::HsmKeyUnwrap::from_crypto(
                        crypto.clone(),
                        KeyRole::DeviceDecryption.handle(),
                    ));
                manifest_provider.update_keys(sw_key, Some(unwrap), key_authority);
            }
            // As on a node: it keeps serving (a new key store can still be
            // installed), and software updates are refused until one loads.
            Err(e) => {
                tracing::warn!(error = %e, "HSM provisioned but the software authority did not load")
            }
        }
    }
    let hsm_provider: Arc<Mutex<dyn HsmProvider>> = Arc::new(Mutex::new(sim));

    let nv = Arc::new(Mutex::new(NvStore::new(
        FileBlockDevice::open(&layout.nv_store()).map_err(|e| format!("open NV store: {e}"))?,
    )));

    // The boot vector, signed with the device's `ivd-signing` key. It is the
    // boot selection: which bank each member runs at start-up.
    let selector: SharedSystemBankState = Arc::new(RwLock::new(
        SystemBankManager::load(Box::new(FileSelectorStore::new(
            layout.boot_vector(),
            component_mgr::boot_selector_signer::make_selector_signer(&Some(crypto.clone())),
        )))
        .map_err(|e| format!("boot vector unreadable: {e}"))?,
    ));

    // One process lifetime is one node boot.
    let boot_id = uuid::Uuid::new_v4().to_string();
    let coordinator = Arc::new(
        NodeCoordinator::new()
            .with_node_boot_id(boot_id.clone())
            .with_system_bank(selector.clone()),
    );

    let node_restart: Arc<dyn BankActivator> = Arc::new(NodeRestartActivator);
    let deps = |hsm_crypto: Option<Arc<dyn HsmCryptoProvider>>| FactoryDeps {
        nv: nv.clone(),
        manifest_provider: manifest_provider.clone(),
        vm_service_addr: None,
        hsm_provider: Some(hsm_provider.clone()),
        hsm_crypto,
        hsm_keystore: Some(keystore.clone()),
        hsm_port: 0,
        bank_activators: MEMBERS
            .iter()
            .filter_map(|m| {
                let activator = match m.kind {
                    Kind::BankedRenameInPlace | Kind::Banked => node_restart.clone(),
                    Kind::Hsm => component_factory::builtin_activator("hsm-keystore")?,
                    Kind::Singleshot => return None,
                };
                Some((m.id.to_string(), activator))
            })
            .collect(),
        partition_parts: HashMap::new(),
        health_probes: HashMap::new(),
        node_boot_id: Some(boot_id.clone()),
        deactivators: HashMap::new(),
        boot_selector: Some(selector.clone()),
        node_coordinator: Some(coordinator.clone()),
        post_provision_reload: None,
        wall_clock_floor: None,
    };

    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    let mut builder = MachineRegistry::builder(EntityInfo {
        id: NODE_ID.into(),
        name: NODE_ID.into(),
        entity_type: "node".into(),
        description: None,
        href: String::new(),
        status: None,
    })
    .with_shared_selector(selector.clone());
    for member in MEMBERS {
        // A rename runs in place only where the bank provider holds the HSM's
        // crypto handle; without it the provider seals through the HSM
        // provider instead and every update installs into the other bank.
        let hsm_crypto = (member.kind != Kind::Banked).then(|| crypto.clone());
        let built = build_component(&component_spec(member, &layout), &deps(hsm_crypto))
            .map_err(|e| format!("member '{}': {e}", member.id))?;
        builder = builder.with_arc(built.component);
        if let Some(diag) = built.diag_backend {
            backends.insert(member.id.to_string(), diag);
        }
    }
    let mut machine = builder
        .build()
        .map_err(|e| format!("boot vector store unreadable: {e}"))?;

    // The start-up steps of a node manager: give every member a row in the
    // boot vector (idempotent), then count this boot against a standing trial.
    let boot_state = nv
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .read_boot_state()
        .ok_or("NV store holds no boot state")?;
    machine
        .seed_selector(
            MEMBERS
                .iter()
                .map(|m| (m.id, &boot_state.banks[BankSet(m.slot).as_index()])),
        )
        .map_err(|e| format!("boot vector seed: {e}"))?;
    let boot = machine.observe_node_boot(&coordinator).await;
    let machine: Arc<dyn Machine> = Arc::new(machine);

    let cfg = node_shell::ShellConfig {
        bind: cli.bind.clone(),
        sovd_tls: false,
        sovd_mdns: false,
        identification: cli.identification.clone(),
        identification_prefix: Some("reference".into()),
        node: Some(node_shell::NodeConfig {
            id: NODE_ID.into(),
            name: None,
        }),
        update_target: None,
    };
    let ecu_id = node_shell::read_ecu_id(&cfg, machine.as_ref()).await;
    let identification = node_shell::configured_identification(&cfg, ecu_id.as_deref());
    let node = node_shell::node_topology(&cfg, identification.as_deref());
    let state = node_shell::sovd_state(backends, node)?.with_node_data(Arc::new(
        component_mgr::sovd::routes::UpdateStateData::new(coordinator.clone(), machine.clone())
            .with_update_target(Some(component_mgr::sovd::routes::UpdateTarget {
                device: "reference".into(),
                architecture: "any".into(),
            })),
    ));
    // What provisioning reads and runs (the ECU id, the CSR) and the node
    // verdict; the key store itself is installed as an update of `hsm`.
    let vendor = component_mgr::sovd::routes::hsm_router(machine.clone())
        .merge(component_mgr::sovd::routes::device_id_router(
            machine.clone(),
        ))
        .merge(component_mgr::sovd::routes::node_verdict_router(
            machine.clone(),
            state.clone(),
        ));
    // Plain HTTP: the restart takes no token, as on a node serving HTTP.
    let restart_authz =
        node_shell::restart_authorizer(Arc::new(sovd_api::AuthContext::default()), true);
    let reset: Arc<dyn Fn() -> &'static str + Send + Sync> = {
        let nv = nv.clone();
        let selector = selector.clone();
        Arc::new(move || {
            let (nv, selector) = (nv.clone(), selector.clone());
            tokio::spawn(async move {
                tokio::time::sleep(RESTART_DELAY).await;
                reexec(&nv, &selector)
            });
            "node restart initiated"
        })
    };
    let no_factory_reset: Option<fn(&str) -> axum::routing::MethodRouter> = None;
    let router = node_shell::sovd_router(&state, vendor, &boot_id, no_factory_reset, |tree| {
        node_shell::restart_route(tree, restart_authz.clone(), reset.clone())
    });

    let listener = node_shell::SovdListener::bind(&cfg, &crypto, identification.as_deref()).await?;
    tracing::info!(
        bind = %cli.bind,
        identification = identification.as_deref().unwrap_or("<none>"),
        state = %cli.state.display(),
        boot_id = %boot_id,
        provisioned,
        trial_boots = ?boot.trial_boots,
        members = %MEMBERS.iter().map(|m| m.id).collect::<Vec<_>>().join(","),
        "reference node up"
    );
    let shutdown = Arc::new(tokio::sync::Notify::new());
    node_shell::shutdown_on_signals(shutdown.clone());
    listener.serve(router, shutdown).await
}

/// The component spec of `member`: a `bank` (or the `hsm`) on its slot, its
/// banks under the state directory.
fn component_spec(member: &state::Member, layout: &Layout) -> ComponentSpec {
    let (component_type, single_bank, activator) = match member.kind {
        Kind::BankedRenameInPlace | Kind::Banked => ("bank", false, Some("node-restart")),
        Kind::Singleshot => ("bank", true, None),
        Kind::Hsm => ("hsm", true, Some("hsm-keystore")),
    };
    ComponentSpec {
        id: member.id.into(),
        component_type: component_type.into(),
        rollback: !single_bank,
        single_bank,
        storage_path: Some(layout.images()),
        base_path: None,
        bank_set: None,
        slot: Some(member.slot),
        storage_subdir: None,
        parts: Vec::new(),
        activator: activator.map(str::to_string),
        display_name: None,
        entity_type: None,
        log_agent_url: None,
        host_log_globs: None,
        host_dump_dir: None,
        host_slog2: false,
        host_slog2_segments_dir: None,
        host_slog2_live_dir: component_factory::default_slog2_live_dir(),
        test_agent_url: None,
        diag_agent_url: None,
        host_diagnostics: false,
        attest_time: false,
        vm_principal: false,
    }
}

/// The activator of a banked member: nothing to write, the boot vector the
/// provider seals is what selects the bank at the next start, and that start
/// is a node restart.
struct NodeRestartActivator;

impl BankActivator for NodeRestartActivator {
    fn activate(&self, _bank_dir: &std::path::Path) -> Result<(), BankActivatorError> {
        Ok(())
    }

    fn reset_kind(&self) -> ResetKind {
        ResetKind::RequiresEcuReset
    }
}

/// The node restart: re-execute this binary with the same arguments, so the
/// same address answers again with a new boot id over the same state. The NV
/// store and the boot vector are held while it happens, so no write of theirs
/// is cut half-way — a restart, unlike a power loss, is a clean point.
fn reexec(nv: &Mutex<NvStore<FileBlockDevice>>, selector: &SharedSystemBankState) -> ! {
    let _nv = nv.lock().unwrap_or_else(PoisonError::into_inner);
    let _selector = selector.write().unwrap_or_else(PoisonError::into_inner);
    tracing::warn!("node restart: re-executing");
    let error = match std::env::current_exe() {
        Ok(exe) => std::process::Command::new(exe)
            .args(std::env::args_os().skip(1))
            .exec()
            .to_string(),
        Err(e) => format!("own executable unknown: {e}"),
    };
    eprintln!("reference-node: restart failed: {error}");
    std::process::exit(1)
}
