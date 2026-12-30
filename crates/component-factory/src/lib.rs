use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use machine_mgr::Component;
use nv_store::block::BlockDevice;
use nv_store::store::NvStore;
use nv_store::types::BankSet;

use component_mgr::backend::{ComponentBackend, ComponentConfig};
use component_mgr::component_adapter::ComponentAdapter;
use component_mgr::manifest_provider::ManifestProvider;

mod activators;
pub use activators::{builtin_activator, HsmKeystoreActivator};

/// One raw A/B partition pair behind a bank part. `name` is the payload name as it
/// arrives on the wire (the SUIT component-id's last segment); `a`/`b` are the
/// device paths of the two banks. What a part MEANS is the platform's business;
/// the library only needs the list to be well-formed ([`validate_parts`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PartSpec {
    pub name: String,
    pub a: String,
    pub b: String,
}

/// Declarative component specification — parsed from YAML config.
#[derive(Debug, Clone, Deserialize)]
pub struct ComponentSpec {
    pub id: String,

    #[serde(rename = "type")]
    pub component_type: String,

    #[serde(default = "default_true")]
    pub rollback: bool,

    #[serde(default)]
    pub single_bank: bool,

    /// Storage path for this component's firmware images / bank directories.
    #[serde(default)]
    pub storage_path: Option<PathBuf>,

    /// Base path for app-type components (A/B bank root; bank_a/bank_b live under it).
    #[serde(default)]
    pub base_path: Option<PathBuf>,

    /// RETIRED slot-name key. Kept as a field so a stale config fails loudly
    /// rather than being silently ignored: any value makes
    /// [`resolve_bank_set`] refuse the component. Set `slot:` instead.
    #[serde(default)]
    pub bank_set: Option<String>,

    /// The NV slot index this component plugs into — the ONLY source of a
    /// component's bank set, written by the platform profile. Optional in
    /// serde so a config that omits it gets a spoken error instead of a parse
    /// failure; [`resolve_bank_set`] refuses such a spec. Must be a slot the
    /// open NV store can address (its size decides how many it has);
    /// [`build_component`] refuses the component otherwise.
    #[serde(default)]
    pub slot: Option<u8>,

    /// On-disk subdirectory under `images_dir`. Defaults to the component id.
    /// Override when a component's bank dirs don't live under its own id.
    #[serde(default)]
    pub storage_subdir: Option<String>,

    /// The raw A/B partition pairs this component's bank is made of — one entry
    /// per payload a manifest may name for it. Declaring them is what makes the
    /// bank fail closed: a manifest naming anything else is refused before a
    /// payload byte is uploaded, and the signed IVD attests exactly the parts an
    /// install delivered. Empty (the default) ⇒ NOT a raw-partition bank: the
    /// component stages payloads as files in its bank dir.
    #[serde(default)]
    pub parts: Vec<PartSpec>,

    /// Bank-activator marker. When set, the caller constructs the
    /// appropriate activator and inserts it into `FactoryDeps::bank_activators`
    /// ([`builtin_activator`] answers the markers sumo implements itself).
    /// Also suppresses vm-service notifications for this component.
    #[serde(default)]
    pub activator: Option<String>,

    /// Human-readable display name for SOVD reads. Optional override; `None`
    /// defaults to the component id. The binary typically reads this from
    /// the active bank's `vm-config.yaml` and sets it here — keeping that file
    /// I/O in the caller rather than the factory.
    #[serde(default)]
    pub display_name: Option<String>,

    /// SOVD `entity_type` override. When `None`, defaults to `component_type` (the
    /// routing key). Set this to keep the reported type distinct from the factory's
    /// routing taxonomy — e.g. id "vm1" routes as "bank" but reports as "vm".
    #[serde(default)]
    pub entity_type: Option<String>,

    /// §7.21 log reads — a guest VM's in-guest log-agent URL (e.g.
    /// `http://10.0.101.2:9300`; the guest-hal layer runs the agent).
    /// Setting it flips `capabilities.logs` on for this component.
    /// Additive with `host_log_globs` / `host_dump_dir` — all configured
    /// sources are queried and merged by `get_logs`.
    #[serde(default)]
    pub log_agent_url: Option<String>,

    /// §7.21 log reads — host-local file globs (`dir/prefix*suffix`)
    /// for components whose logs live on THIS node (e.g. the node manager
    /// component: `["/var/log/*.log"]`). STANDARD (line) logs.
    #[serde(default)]
    pub host_log_globs: Option<Vec<String>>,

    /// §7.21 CUSTOM logs — a host-local dump DIRECTORY. Each file in it is a
    /// retrievable dump artifact (crash dump, trace). Additive with the above.
    #[serde(default)]
    pub host_dump_dir: Option<String>,

    /// §7.21 log reads — the QNX `slogger2` ring (the host system log), read via
    /// `platform_log::read_slog2`. `true` for the host component on QNX: it serves
    /// the node manager's own records (emitted through score-log-slog2) AND the OS
    /// driver/eMMC telemetry, decoupled from the producer via the kernel-owned
    /// ring — replacing the `host_log_globs` tail of the node manager's log
    /// file. Additive with the above; a no-op read off QNX. STANDARD (line) logs.
    #[serde(default)]
    pub host_slog2: bool,

    /// §7.21 log reads — the directory of SEALED slog2 disk segments written by
    /// the `slog2-drainer` (Tier-2 host daemon). `Some(dir)` adds a
    /// `LogSource::Slog2Segments` — the durable, reboot-safe, cursor-pageable
    /// slog2 timeline (SOVD source `slog2`, the resumable primary), distinct from
    /// the raw volatile ring (`host_slog2` → SOVD source `slog2-ring`).
    /// TIER-2 ONLY: set only in the full `config.yaml`; the Tier-1 provisioning
    /// config never sets it (its absence keeps Tier-1 on the ring alone). The
    /// stem is fixed `"slog2"` (matches the drainer's default).
    #[serde(default)]
    pub host_slog2_segments_dir: Option<String>,

    /// Directory of the drainer's still-growing LIVE file (`slog2.log`), when it
    /// is NOT colocated with the sealed segments. The drainer keeps its live file
    /// in RAM (`/dev/shmem`) while sealing to flash (`host_slog2_segments_dir`), so
    /// the reader needs both dirs — without this the resumable `slog2` source reads
    /// EMPTY until the first seal (the live tail lives in a dir the reader doesn't
    /// scan). Defaults to the drainer's default live dir `/dev/shmem`; only override
    /// if `SLOG2_DRAINER_LIVE_DIR` was changed. Ignored unless
    /// `host_slog2_segments_dir` is set.
    #[serde(default = "default_slog2_live_dir")]
    pub host_slog2_live_dir: String,

    /// §7.15 scripts (developer-registered TESTS): the in-guest test-agent base
    /// URL, e.g. `http://10.0.101.2:9310` (the guest-hal layer runs the agent).
    /// `Some` → `capabilities` expose a `scripts` collection proxied from its
    /// `/tests`. Guest-VM only today. See tasks/sovd-tests-as-operations-design.md.
    #[serde(default)]
    pub test_agent_url: Option<String>,
    /// §7.9 diagnostics: the in-guest diag-agent base URL, e.g.
    /// `http://10.0.101.2:9320`. `Some` → `capabilities` expose a `diagnostics`
    /// collection (read-only system probes) proxied from its `/probes`. Guest-VM
    /// only, mirror of `test_agent_url`. See tasks/diag-agent-design.md.
    #[serde(default)]
    pub diag_agent_url: Option<String>,
    /// §7.9 diagnostics gathered IN-PROCESS (no guest agent) — set `true` for
    /// the HOST itself (the node manager) / on-box components, so its disk/RAM
    /// (`/mnt/common-rw`, `/proc/meminfo`) are visible over SOVD. Default false.
    #[serde(default)]
    pub host_diagnostics: bool,

    /// This component fronts the node-level time attestation operation
    /// (`x-attest-time`); exactly one component per device should set it — the
    /// platform profile decides which.
    #[serde(default)]
    pub attest_time: bool,

    /// This component is a vHSM principal: after a bank commit the host arms
    /// enrollment so the guest can enroll on its next boot. The platform fills
    /// it — the node manager derives it from its `hsm.allow` list.
    #[serde(default)]
    pub vm_principal: bool,

    /// This component's boot-vector row is the digest of its bank's manifest —
    /// one image, `ivd-manifest.cbor` — instead of the manifest's per-file
    /// list; the row follows the manifest through install, disable and a
    /// commit in place (`IvdBankProvider::with_manifest_row`). File banks
    /// only: a raw-partition bank (`parts:`) ignores it. Default false.
    #[serde(default)]
    pub manifest_row: bool,

    /// Whether this node may update the component's software (default `true`).
    /// `false` makes its bank read-only here: listed, its installed manifest
    /// served from its bank as for any component, its capabilities stating no
    /// software update, and every update request refused `NotSupported` (SOVD
    /// 501 `not-supported`) before anything is touched. Diagnostics — data
    /// writes, fault clears, restart — are independent of it and behave as for
    /// any component. Its bank is built without the start-up recovery and NV repair
    /// — another profile owns it and may be mid-update — with no activator,
    /// deactivator, manifest row or raw-partition writer (an entry for it in
    /// `FactoryDeps::bank_activators` / `partition_parts` / `deactivators` is
    /// never used). A factory reset does not make its dir a component wipe
    /// target nor list it as provisioned; the node-level wipes (NV file,
    /// `images_dir`, boot-selector dir, host partitions) still apply, so its
    /// bank survives only when stored outside them. `bank`,
    /// `hpc` and `hsm` components only; single-bank or A/B.
    #[serde(default = "default_true")]
    pub updates: bool,
}

impl ComponentSpec {
    /// The backend [`LogSource`]s this spec asks for. Additive — a component may
    /// have a guest agent AND/OR host line-files AND/OR a host dump directory;
    /// `get_logs` queries + merges all of them.
    fn log_sources(&self) -> Vec<component_mgr::backend::LogSource> {
        use component_mgr::backend::LogSource;
        let mut sources = Vec::new();
        if let Some(url) = &self.log_agent_url {
            sources.push(LogSource::GuestAgent { url: url.clone() });
        }
        if let Some(globs) = &self.host_log_globs {
            sources.push(LogSource::HostFiles {
                globs: globs.clone(),
            });
        }
        if let Some(dir) = &self.host_dump_dir {
            sources.push(LogSource::HostDumps { dir: dir.clone() });
        }
        if self.host_slog2 {
            sources.push(LogSource::Slog2);
        }
        if let Some(dir) = &self.host_slog2_segments_dir {
            sources.push(LogSource::Slog2Segments {
                dir: dir.clone(),
                stem: "slog2".to_string(),
                live_dir: Some(self.host_slog2_live_dir.clone()),
            });
        }
        sources
    }
}

/// Result of building a component — includes the Component trait object,
/// optionally a SOVD diagnostic backend for wire-level access, an
/// optional probe that returns whether a flash session is currently
/// in flight (used by destructive ops such as factory_reset), and an
/// optional callback to drop any in-flight flash session state
/// (used by factory_reset before wiping banks).
pub struct BuiltComponent {
    pub component: Arc<dyn Component>,
    pub diag_backend: Option<Arc<dyn sovd_core::DiagnosticBackend>>,
    pub flash_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub flash_clear: Option<Arc<dyn Fn() + Send + Sync>>,
    /// `Some` only for administratively disableable components (a `Deactivator` is
    /// equipped): answers "is this component administratively disabled right now",
    /// derived from the serving bank's signed IVD sentinel record, cached in the backend.
    /// The node binary late-binds vm-mgr's admin gate, the autostart skip and the
    /// witness/M7 skips to it, because those are wired before `build_component` runs.
    /// Never call it with the NV mutex held: a cache miss takes it.
    pub admin_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// Shared dependencies passed to the factory for all components.
pub struct FactoryDeps<D: BlockDevice> {
    pub nv: Arc<Mutex<NvStore<D>>>,
    pub manifest_provider: Arc<dyn ManifestProvider>,
    pub vm_service_addr: Option<String>,
    pub hsm_provider: Option<Arc<Mutex<dyn hsm::HsmProvider>>>,
    /// Optional crypto-only HSM handle (e.g. the host's shared link-B
    /// `LinkBClient`). When `Some`, the built `ComponentBackend` (HSM-keys
    /// provision → `HsmKeyUnwrap`), the selector-aware `IvdBankProvider`
    /// (IVD `seal`), and the HSM component's CSR adapter prefer this
    /// `HsmCryptoProvider` over the lifecycle-bearing `hsm_provider`; `None`
    /// keeps today's `dyn HsmProvider` path. Additive — defaults preserve
    /// behaviour.
    pub hsm_crypto: Option<Arc<dyn hsm::HsmCryptoProvider>>,
    pub hsm_keystore: Option<PathBuf>,
    pub hsm_port: u16,
    /// This ECU's id: what the HSM component serves as `x-ecu-id`, and the `aud`
    /// tokens are checked against. Stated here once; take the authorizer's deps
    /// from [`Self::hsm_authorizer_deps`], which carries the same value.
    /// `EcuId::Thumbprint` keeps the device-key thumbprint; see
    /// [`component_mgr::sovd::identity::EcuId`] for an injected id's contract.
    pub ecu_id: component_mgr::sovd::identity::EcuId,
    /// Per-component bank activators, keyed by component id.
    /// Only components with an entry here get post-install activation.
    pub bank_activators: HashMap<String, Arc<dyn machine_mgr::BankActivator>>,
    /// Per-component RAW-PARTITION bank maps, keyed by component id. A component
    /// with an entry here is a raw-partition A/B bank: it gets a
    /// [`PartitionBankProvider`] that streams the payload STRAIGHT to the eMMC
    /// partition (no staging file, no whole-image RAM read) and computes its IVD
    /// by hashing the partition back. Mutually exclusive with `bank_activators`
    /// for the same id — the partition provider owns the write, so no
    /// separate byte-copy activator is used. The host OS bank uses this today;
    /// RT/bootloader are the future consumers. Empty ⇒ the file-staging
    /// `IvdBankProvider` path (VMs, app, or an activator-backed bank).
    pub partition_parts:
        HashMap<String, Vec<component_mgr::partition_bank_provider::PartitionPart>>,
    /// Per-component synthetic health probes, keyed by component id.
    /// Used by activator-backed components that have no vm-service backing
    /// (e.g. RT/M7 surfaces `guest_state` via `m7loader -q`). VMs leave
    /// this empty and use vm-service over loopback HTTP instead.
    pub health_probes: HashMap<String, Arc<dyn component_mgr::backend::HealthProbe>>,
    /// The node's per-boot nonce (`/vehicle/v1/status/x-boot-id`). When
    /// `Some`, every built component surfaces it in `x-runtime.node_boot_id`
    /// so the offboard flash gate has an unmissable reboot witness (see
    /// `ComponentBackend::with_node_boot_id`). `None` in tests / vm-sovd.
    pub node_boot_id: Option<String>,
    /// Per-component administrative-disable enactors, keyed by component id —
    /// for activator-backed components whose deactivation is deployment-
    /// specific (RT: the m7loader erase). VMs leave this empty: any bank-type
    /// component with a vm-service behind it gets the generic
    /// vm-service-stop deactivator built by the factory itself. A component
    /// is disableable iff it ends up with a deactivator — `hsm` and `app`
    /// types never do (see `build_component`).
    pub deactivators: HashMap<String, Arc<dyn machine_mgr::Deactivator>>,
    /// The node's shared, signed boot selector — the **write** handle
    /// (`SharedSystemBankState`), created once by the binary and shared with the
    /// registry. When `Some`, each built component gets a selector-aware
    /// `IvdBankProvider` for which the boot selector is the PRIMARY source for
    /// `active_bank()` / `target_bank()` (NV/symlink fallback) AND the
    /// destination the OTA path writes (`activate`/`commit`/`rollback`). `None`
    /// keeps the NV/symlink-only providers (the in-backend default) —
    /// behaviour-preserving, since the selector tracks `NvBootState` (dual-write).
    pub boot_selector: Option<machine_mgr::SharedSystemBankState>,
    /// The node update-transaction coordinator (the "one transaction at a time"
    /// gate). When `Some`, each built component gets it via `with_node_coordinator`
    /// so its `start_flash` consults the node-wide gate; `None` leaves it inert.
    pub node_coordinator: Option<Arc<machine_mgr::node_update::NodeCoordinator>>,
    /// Optional post-provision reload hook, passed to each built component's
    /// `ComponentBackend` via `with_post_provision_reload`. When `Some`, the HSM
    /// keystore-provision path calls it INSTEAD of the provider's `stop_service()`
    /// then `start_service()` — for a link-B backend whose daemon lifecycle is
    /// owned externally. `None` (the default) keeps today's in-process provider
    /// restart.
    pub post_provision_reload: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Sink that steps the host wall clock forward to the safe-time floor after
    /// an install ratchets it. When `Some`, each built `ComponentBackend` gets it
    /// via `with_wall_clock_floor`; `None` leaves the log-only no-op default.
    /// The real host injects a clock-setting impl; tests/CI leave it `None`.
    pub wall_clock_floor: Option<Arc<dyn component_mgr::sovd::time_floor::WallClockFloor>>,
}

impl<D: BlockDevice> FactoryDeps<D> {
    /// The HSM authorizer's deps on this factory's HSM: its keystore
    /// (`hsm_keystore`), its crypto handle (`hsm_crypto`) and its ECU id
    /// (`ecu_id`), so the `aud` the authorizer accepts is the id the HSM
    /// component serves. `None` when either `hsm_keystore` or `hsm_crypto` is
    /// unset. Call it once per surface (`destructive` / `general`).
    pub fn hsm_authorizer_deps(
        &self,
        time_floor_secs: Arc<std::sync::atomic::AtomicU64>,
        floor_sink: Arc<dyn component_mgr::sovd::authz::FloorSink>,
        extra_anchor: Option<component_mgr::sovd::hsm_authorizer::ExtraAnchor>,
    ) -> Option<component_mgr::sovd::hsm_authorizer::HsmAuthorizerDeps> {
        Some(component_mgr::sovd::hsm_authorizer::HsmAuthorizerDeps {
            keystore: self.hsm_keystore.clone()?,
            crypto: self.hsm_crypto.clone()?,
            time_floor_secs,
            floor_sink,
            extra_anchor,
            ecu_id: self.ecu_id.clone(),
        })
    }
}

/// Resolve the bank-set for a `ComponentSpec`: the explicit `slot:`, and
/// nothing else. Slot NAMES were retired in v0.1.2 — the platform profile
/// writes the number, so there is no id table and no name parser left to fall
/// back to. A spec with no `slot:`, or one still carrying the retired
/// `bank_set:` key, is an operator error and says so.
pub fn resolve_bank_set(spec: &ComponentSpec) -> Result<BankSet, String> {
    if let Some(ref name) = spec.bank_set {
        return Err(format!(
            "component '{}' sets bank_set '{name}' — slot names were retired in \
             v0.1.2, set slot: N",
            spec.id,
        ));
    }
    match spec.slot {
        Some(slot) => Ok(BankSet(slot)),
        None => Err(format!(
            "component '{}' has no slot — set slot: N (slot names were retired \
             in v0.1.2)",
            spec.id,
        )),
    }
}

/// The parts a `PartitionBankProvider` streams into, in profile order, for
/// [`FactoryDeps::partition_parts`].
pub fn partition_parts(
    spec: &ComponentSpec,
) -> Vec<component_mgr::partition_bank_provider::PartitionPart> {
    spec.parts
        .iter()
        .map(|p| component_mgr::partition_bank_provider::PartitionPart {
            file: p.name.clone(),
            partition_a: p.a.clone(),
            partition_b: p.b.clone(),
        })
        .collect()
}

/// Check a spec's raw-partition [`parts`](ComponentSpec::parts) list is
/// well-formed: every `name` is non-empty and path-free (it is a payload's last
/// id segment, not a path) and unique; every device path is non-empty; `a` and
/// `b` differ; and no device is claimed by two parts. The factory has no opinion
/// on what a part means — only that a malformed list can never reach the
/// provider, where a duplicate name silently shadows and a shared device has one
/// part overwriting another.
///
/// A single-bank component declares no parts: a raw-partition bank is A/B by
/// construction (each part has an `a` and a `b` device), and a single-bank
/// component has no idle bank to stream into.
///
/// Called first thing in [`build_component`], so a platform that never calls it
/// still fails closed.
pub fn validate_parts(spec: &ComponentSpec) -> Result<(), String> {
    if spec.single_bank && !spec.parts.is_empty() {
        return Err(format!(
            "component '{}' is single-bank and declares raw-partition parts — a partition bank \
             is A/B; a single-bank component is file-backed",
            spec.id,
        ));
    }
    let mut names: Vec<&str> = Vec::with_capacity(spec.parts.len());
    let mut devices: Vec<&str> = Vec::with_capacity(spec.parts.len() * 2);
    for part in &spec.parts {
        if part.name.is_empty() {
            return Err(format!(
                "component '{}' declares a part with an empty name",
                spec.id,
            ));
        }
        if part.name.contains('/') {
            return Err(format!(
                "component '{}' part '{}' has a '/' in its name — a part name is the payload's \
                 last id segment, not a path",
                spec.id, part.name,
            ));
        }
        if names.contains(&part.name.as_str()) {
            return Err(format!(
                "component '{}' declares part '{}' twice",
                spec.id, part.name,
            ));
        }
        names.push(&part.name);
        if part.a.is_empty() || part.b.is_empty() {
            return Err(format!(
                "component '{}' part '{}' has an empty device path",
                spec.id, part.name,
            ));
        }
        if part.a == part.b {
            return Err(format!(
                "component '{}' part '{}' points both banks at '{}' — A and B must differ",
                spec.id, part.name, part.a,
            ));
        }
        for device in [&part.a, &part.b] {
            if devices.contains(&device.as_str()) {
                return Err(format!(
                    "component '{}' part '{}' reuses device '{device}' — each partition backs \
                     exactly one part",
                    spec.id, part.name,
                ));
            }
            devices.push(device);
        }
    }
    Ok(())
}

/// Check a WHOLE component set: everything [`build_component`] can reject, checked
/// at config-load time, plus the two cross-component rules `build_component`
/// structurally cannot see.
///
/// A platform wants this verdict from its config parser, before anything is wired.
/// [`build_component`] is per-component and runs at startup with the NV store
/// already open: by the time it returns an `Err` the caller is mid-boot, and the
/// only honest thing left to do is log and carry on without that component — which
/// on a multi-bank host is a partition nothing writes and nothing mentions again.
///
/// `slots` is a PARAMETER, not read from an [`NvStore`], because this runs before
/// any store is opened — which is the whole point. [`check_slot_in_range`] re-checks
/// the same bound against the real device size once the store exists; a store
/// smaller than the profile expects is a separate fault this cannot see.
///
/// The cross-component halves are why this takes a slice, and why no per-component
/// check could ever have covered them: one slot is one A/B selection and one
/// `BankBootState`, and one partition is one device. Sharing either makes two
/// components flip, roll back or stream together, with nothing at runtime saying so.
pub fn validate_specs(specs: &[ComponentSpec], slots: usize) -> Result<(), String> {
    // (id, slot) and (id, device) in profile order — small n, so a scan beats a map
    // and keeps the FIRST declarer as the one the message names.
    let mut slot_owners: Vec<(&str, usize)> = Vec::with_capacity(specs.len());
    let mut device_owners: Vec<(&str, &str)> = Vec::new();

    for spec in specs {
        // Per-component well-formedness: unique part names, distinct devices, no
        // device claimed twice inside one component. One rule, one place.
        validate_parts(spec)?;
        validate_updates(spec)?;

        // The four types the factory builds. `build_component` matches exactly
        // these and rejects everything else, so this set is the library's own and
        // the library is the only honest place to check it.
        if !matches!(spec.component_type.as_str(), "app" | "bank" | "hpc" | "hsm") {
            return Err(unknown_component_type(spec));
        }

        // The single source of the "no `slot:`" and "retired `bank_set:`"
        // rejections — and it YIELDS the slot the two checks below need, so
        // nothing here decides a spec's slot a second time.
        let slot = resolve_bank_set(spec)?.as_index();

        if slot >= slots {
            return Err(format!(
                "component '{}' declares slot {slot}, but only {slots} slots exist \
                 (0..{slots}) — it would be DROPPED silently at startup; raise the \
                 slot count or fix the slot",
                spec.id,
            ));
        }

        if let Some((prev, _)) = slot_owners.iter().find(|(_, s)| *s == slot) {
            return Err(format!(
                "components '{prev}' and '{}' both declare slot {slot} — one slot is \
                 one A/B selection, so they would flip and roll back together",
                spec.id,
            ));
        }
        slot_owners.push((&spec.id, slot));

        // `validate_parts` rejects a device listed twice WITHIN a component; two
        // components naming one partition is the case it cannot see. It means two
        // independent update transactions streaming to one device — and, where a
        // platform derives its factory-reset device list from `parts:` too, a
        // partition that is at once a wipe target and a protected bank.
        for part in &spec.parts {
            for device in [part.a.as_str(), part.b.as_str()] {
                if let Some((owner, _)) = device_owners.iter().find(|(_, d)| *d == device) {
                    return Err(format!(
                        "components '{owner}' and '{}' both declare device {device} — \
                         two banks cannot share a partition",
                        spec.id,
                    ));
                }
                device_owners.push((&spec.id, device));
            }
        }
    }
    Ok(())
}

/// Refuse a read-only (`updates: false`) `app` component: its install runs
/// through app-mgr's own A/B lifecycle, which has no read-only mode. Called
/// by [`validate_specs`] and first thing in [`build_component`].
pub fn validate_updates(spec: &ComponentSpec) -> Result<(), String> {
    if !spec.updates && spec.component_type == "app" {
        return Err(format!(
            "component '{}' is an app with updates: false — only bank, hpc and hsm \
             components can be read-only",
            spec.id,
        ));
    }
    Ok(())
}

/// The one message for a `type:` the factory does not build, so
/// [`validate_specs`] (config load) and [`build_component`] (startup) cannot
/// disagree about what they reject or what they call it.
fn unknown_component_type(spec: &ComponentSpec) -> String {
    format!(
        "unknown component type '{}' for id '{}'",
        spec.component_type, spec.id,
    )
}

/// Resolve both the bank-set slot AND its spec (on-disk dir name)
/// from a `ComponentSpec`. The slot comes from [`resolve_bank_set`];
/// the dir name is the explicit `storage_subdir` when present, else
/// the component id.
pub fn resolve_bank_set_spec(
    spec: &ComponentSpec,
) -> Result<(BankSet, component_mgr::bank_spec::BankSetSpec), String> {
    let bank_set = resolve_bank_set(spec)?;
    let bspec = component_mgr::bank_spec::BankSetSpec {
        dir_name: spec
            .storage_subdir
            .clone()
            .unwrap_or_else(|| spec.id.clone()),
    };
    Ok((bank_set, bspec))
}

/// Build a selector-aware `IvdBankProvider` mirroring the args
/// `ComponentBackend` would feed its in-backend provider, plus a **write** clone
/// of the shared boot selector from `deps` (an `Arc` clone — the provider's OTA
/// path mutates it), keyed in the boot vector by `component_id`. Returns `None` when no selector is configured (the backend
/// then keeps its own NV/symlink-only provider — behaviour-preserving).
///
/// Injected via [`component_mgr::backend::ComponentBackend::with_bank_provider`] LAST
/// in the builder chain (after `with_bank_spec` / `with_bank_activator`, which
/// otherwise rebuild the default provider), so it replaces the default wholesale
/// and the override flag suppresses any later rebuild.
///
/// `manifest_row` (the spec's opt-in) makes a file bank's row the digest of
/// its manifest and settles that row here, before anything launches; a
/// raw-partition bank ignores it.
///
/// `updates: false` (a read-only component) gets a
/// [`read_only`](component_mgr::bank_provider::IvdBankProvider::read_only)
/// file provider that only reads the selector: no partition writer, no
/// activator, no manifest row, nothing settled at start.
#[allow(clippy::too_many_arguments)]
fn selector_aware_provider<D: BlockDevice + Send + Sync + 'static>(
    deps: &FactoryDeps<D>,
    component_id: &str,
    bank_set: BankSet,
    single_bank: bool,
    images_dir: Option<PathBuf>,
    dir_name: String,
    activator: Option<Arc<dyn machine_mgr::BankActivator>>,
    manifest_row: bool,
    updates: bool,
) -> Option<Arc<dyn machine_mgr::BankProvider>> {
    let selector = deps.boot_selector.clone()?;

    if !updates {
        let provider = component_mgr::bank_provider::IvdBankProvider::read_only(
            deps.nv.clone(),
            bank_set,
            single_bank,
            images_dir,
            dir_name,
            deps.hsm_provider.clone(),
            Some(selector),
        )
        .with_component_id(component_id)
        .with_node_boot_id(deps.node_boot_id.clone());
        return Some(Arc::new(provider));
    }

    // RAW-PARTITION bank (host OS bank; RT/bootloader later): stream straight to
    // the eMMC partition via PartitionBankProvider. The inner IvdBankProvider is
    // built with activator = None — the partition provider owns the write, so
    // activate() is the boot-selector flip only (no byte-copy). Mutually exclusive
    // with a byte-copy activator for the same id.
    if let Some(parts) = deps.partition_parts.get(component_id) {
        let inner = component_mgr::bank_provider::IvdBankProvider::new(
            deps.nv.clone(),
            bank_set,
            single_bank,
            images_dir,
            dir_name,
            deps.hsm_provider.clone(),
            None, // partition provider owns the write; no byte-copy activator
            Some(selector),
        )
        .with_component_id(component_id)
        .with_node_boot_id(deps.node_boot_id.clone());
        let inner = match deps.hsm_crypto.clone() {
            Some(crypto) => inner.with_hsm_crypto(crypto),
            None => inner,
        };
        let provider = component_mgr::partition_bank_provider::PartitionBankProvider::new(
            inner,
            parts.clone(),
            deps.hsm_provider.clone(),
            deps.hsm_crypto.clone(),
        );
        return Some(Arc::new(provider));
    }

    let provider = component_mgr::bank_provider::IvdBankProvider::new(
        deps.nv.clone(),
        bank_set,
        single_bank,
        images_dir,
        dir_name,
        deps.hsm_provider.clone(),
        activator,
        Some(selector),
    )
    .with_component_id(component_id)
    .with_manifest_provider(deps.manifest_provider.clone())
    .with_node_boot_id(deps.node_boot_id.clone());
    // When a crypto-only HSM handle is configured (the host's link-B client),
    // the IVD `seal` runs its lone `sign` over `HsmCryptoProvider` instead of the
    // lifecycle-bearing `dyn HsmProvider`. `None` keeps the `hsm_provider` path.
    let provider = match deps.hsm_crypto.clone() {
        Some(crypto) => provider.with_hsm_crypto(crypto),
        None => provider,
    };
    // Opted in: the row names the manifest, and the start-up step settles it
    // before anything launches from this bank.
    let provider = provider.with_manifest_row(manifest_row);
    if let Err(e) = provider.settle_manifest_row() {
        tracing::warn!(component = %component_id, error = %e, "manifest row not settled at start");
    }
    Some(Arc::new(provider))
}

/// Refuse a component whose NV slot the open store cannot address. The store's
/// slot count comes from its device size, so a config can legitimately name a
/// slot a smaller NV file has no room for — catch it here, where the configured
/// slot first meets the store, rather than at the first bank read further down.
fn check_slot_in_range<D: BlockDevice>(
    id: &str,
    bank_set: BankSet,
    nv: &NvStore<D>,
) -> Result<(), String> {
    if nv.slot_in_range(bank_set) {
        return Ok(());
    }
    Err(format!(
        "component '{id}' uses NV slot {} but this store has {} slots ({} bytes) \
         — recreate the store larger or fix the slot",
        bank_set.as_index(),
        nv.slot_count(),
        nv.device().size(),
    ))
}

/// Start-up repair of the component's NV row when its trial ended outside the
/// bank provider ([`component_mgr::ota::settle_ended_trial`]), and release of
/// a restart a verdict rollback owed once the node has booted again
/// ([`component_mgr::ota::settle_rollback_restart`]). Runs before the
/// backend and the provider are constructed: both seed their running-bank view
/// from NV. Only with a boot selector, and never for a single-bank component;
/// a failure is logged and the build goes on. For a component the manager
/// switches (`manager_switched`) also the NV trial it has no row for
/// ([`component_mgr::ota::settle_trial_without_row`]).
fn settle_ended_trial<D: BlockDevice>(
    deps: &FactoryDeps<D>,
    component_id: &str,
    bank_set: BankSet,
    single_bank: bool,
    manager_switched: bool,
) {
    let Some(selector) = deps.boot_selector.as_ref() else {
        return;
    };
    if single_bank {
        return;
    }
    // NV first, then the selector — the order the provider's commit takes them in.
    let mut nv = deps.nv.lock().unwrap();
    let selector = selector.read().expect("selector poisoned");
    let settled =
        match component_mgr::ota::settle_ended_trial(&mut nv, bank_set, &selector, component_id) {
            Ok(None) if manager_switched => component_mgr::ota::settle_trial_without_row(
                &mut nv,
                bank_set,
                &selector,
                component_id,
            ),
            settled => settled,
        };
    match settled {
        Ok(Some(bank)) => tracing::warn!(
            component = %component_id,
            bank = ?bank,
            "NV row of a trial that ended outside this provider set back to the committed bank"
        ),
        Ok(None) => {}
        Err(e) => tracing::error!(
            component = %component_id,
            error = %e,
            "NV row of a trial that ended outside this provider could not be set back"
        ),
    }
    // A restart a verdict rollback left owed ends with the boot that owed it.
    match component_mgr::ota::settle_rollback_restart(
        &mut nv,
        bank_set,
        &selector,
        deps.node_boot_id.as_deref(),
    ) {
        Ok(true) => tracing::info!(
            component = %component_id,
            "node restarted since a rollback owed it — restart no longer owed"
        ),
        Ok(false) => {}
        Err(e) => tracing::error!(
            component = %component_id,
            error = %e,
            "restart owed by a rollback could not be released"
        ),
    }
}

/// Build a single component from its spec and shared dependencies.
///
/// Every rejection is returned, never swallowed: a component that cannot be built
/// does not appear in the registry, so it cannot be flashed, activated or
/// diagnosed, and the caller is the only one that knows whether that is fatal for
/// its deployment. Refusing in silence — which this did while it returned `Option`
/// — turned a profile typo into a partition nothing writes. A platform that wants
/// the same verdicts *before* startup calls [`validate_specs`] from its config
/// parser; everything here except [`check_slot_in_range`] is also checked there.
pub fn build_component<D: BlockDevice + Send + Sync + 'static>(
    spec: &ComponentSpec,
    deps: &FactoryDeps<D>,
) -> Result<BuiltComponent, String> {
    validate_parts(spec)?;
    validate_updates(spec)?;

    let (bank_set, bank_spec) = resolve_bank_set_spec(spec)?;

    check_slot_in_range(&spec.id, bank_set, &deps.nv.lock().unwrap())?;

    match spec.component_type.as_str() {
        "app" => {
            settle_ended_trial(deps, &spec.id, bank_set, false, false);
            let base_path = spec
                .base_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("/data/supernova"));
            let config = app_mgr::AppConfig {
                id: spec.id.clone(),
                base_path: base_path.clone(),
                slot: bank_set,
            };
            let comp = app_mgr::AppComponent::new(config, deps.nv.clone());
            let bank = comp.boot_check();
            tracing::info!(bank = ?bank, path = %base_path.display(), "app: boot check complete");

            let comp_config = ComponentConfig {
                entity_type: "app".into(),
                supports_rollback: spec.rollback,
                single_bank: false,
                log_sources: spec.log_sources(),
                test_agent_url: spec.test_agent_url.clone(),
                diag_agent_url: spec.diag_agent_url.clone(),
                host_diagnostics: spec.host_diagnostics,
                updates: spec.updates,
            };
            let app_images_dir = spec.storage_path.clone().or_else(|| spec.base_path.clone());
            let mut backend = ComponentBackend::with_options(
                bank_set,
                deps.nv.clone(),
                deps.manifest_provider.clone(),
                comp_config,
                deps.vm_service_addr.clone(),
                app_images_dir.clone(),
                deps.hsm_provider.clone(),
            )
            .with_id(spec.id.clone())
            .with_bank_spec(bank_spec.clone())
            // Node-level meanings that used to ride on slot numbers, now
            // declared per component by the platform profile.
            .with_attest_time(spec.attest_time)
            .with_vm_principal(spec.vm_principal);
            // Inject a selector-aware provider LAST so the boot selector drives
            // active/target bank (NV/symlink fallback). App has no activator.
            if let Some(provider) = selector_aware_provider(
                deps,
                &spec.id,
                bank_set,
                false,
                app_images_dir,
                bank_spec.dir_name.clone(),
                None,
                spec.manifest_row,
                spec.updates,
            ) {
                backend = backend.with_bank_provider(provider);
                // A raw-partition provider accepts only its mapped parts. Tell
                // the engine the same list so a manifest naming another one is
                // refused at manifest time, not after the upload.
                if let Some(parts) = deps.partition_parts.get(&spec.id) {
                    backend = backend.with_declared_parts(parts.iter().map(|p| p.file.clone()));
                }
            }
            backend = backend
                .with_display_name(spec.display_name.clone().unwrap_or_else(|| spec.id.clone()));
            if let Some(coord) = &deps.node_coordinator {
                backend = backend.with_node_coordinator(coord.clone());
            }
            if let Some(nb) = &deps.node_boot_id {
                backend = backend.with_node_boot_id(nb.clone());
            }
            if let Some(reload) = &deps.post_provision_reload {
                backend = backend.with_post_provision_reload(reload.clone());
            }
            if let Some(sink) = &deps.wall_clock_floor {
                backend = backend.with_wall_clock_floor(sink.clone());
            }
            if let Some(crypto) = &deps.hsm_crypto {
                backend = backend.with_hsm_crypto(crypto.clone());
            }
            let backend_arc: Arc<ComponentBackend<_>> = Arc::new(backend);
            let component: Arc<dyn Component> = Arc::new(comp);

            let flash_probe: Arc<dyn Fn() -> bool + Send + Sync> = {
                let b = backend_arc.clone();
                Arc::new(move || b.flash_in_progress())
            };
            let flash_clear: Arc<dyn Fn() + Send + Sync> = {
                let b = backend_arc.clone();
                Arc::new(move || b.clear_flash_session())
            };
            // Structural, as in the `bank` arm: `None` today, because this arm
            // never equips a Deactivator.
            let admin_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>> =
                if backend_arc.is_disableable() {
                    let b = backend_arc.clone();
                    Some(Arc::new(move || b.admin_disabled()))
                } else {
                    None
                };

            // The `app` component has its OWN install/flash lifecycle
            // (`AppComponent`: app-mgr A/B symlink flip) that is NOT the VM
            // bank flow `ComponentBackend` implements — so it's the
            // install-router case: route install/flash through the `Component`
            // and delegate data/faults/modes to the engine (`backend_arc`).
            let engine: Arc<dyn sovd_core::DiagnosticBackend> = backend_arc;
            let diag = component_mgr::install_router_diag::InstallRouterDiag::new(
                component.clone(),
                engine,
            );

            Ok(BuiltComponent {
                component,
                diag_backend: Some(Arc::new(diag)),
                flash_probe: Some(flash_probe),
                flash_clear: Some(flash_clear),
                admin_probe,
            })
        }
        // `bank` is the canonical name for "bank-managed Component, launch
        // is the deployment's problem" — VMs (vm-service notifies via
        // `notify_vm_service` based on `vm_service_addr`, not the type
        // string), RT side, future containers, anything generic. `hpc`
        // (host OS) and `hsm` get the same ComponentAdapter shape but
        // with extra hooks attached below (IFS activator / HSM
        // provisioning).
        "bank" | "hpc" | "hsm" => {
            // A component that switches between its banks itself is an A/B
            // component with rollback, or misconfigured. One with two banks
            // that holds its content and does not is switched by its row of
            // the boot vector.
            let holder = deps
                .bank_activators
                .get(&spec.id)
                .filter(|_| spec.updates && !deps.partition_parts.contains_key(&spec.id));
            let switches = holder
                .and_then(|a| a.held_content())
                .map(|content| content.switch().is_some());
            let owns_switch = switches == Some(true);
            let manager_switched = switches == Some(false) && !spec.single_bank;
            if manager_switched && (!spec.rollback || deps.boot_selector.is_none()) {
                return Err(format!(
                    "component '{}' holds its content itself and is switched by the manager (its \
                     activator's held content has no switch) — with two banks it needs a boot \
                     selector and rollback (rollback: true)",
                    spec.id
                ));
            }
            if manager_switched
                && holder
                    .is_some_and(|a| a.reset_kind() != machine_mgr::ResetKind::RequiresEcuReset)
            {
                return Err(format!(
                    "component '{}' holds its content itself and is switched by the manager (its \
                     activator's held content has no switch) — the node restart is its switch, so \
                     its activator's reset kind must be RequiresEcuReset",
                    spec.id
                ));
            }
            if owns_switch && (spec.single_bank || !spec.rollback) {
                return Err(format!(
                    "component '{}' switches between its banks itself (its activator's held \
                     content has a switch) — configure it with two banks and rollback \
                     (single_bank: false, rollback: true)",
                    spec.id
                ));
            }
            // A read-only component's NV row is not this node's to repair;
            // one that switches itself is settled by its provider, against the
            // bank it runs: the boot vector knows nothing of it.
            if spec.updates && !owns_switch {
                settle_ended_trial(deps, &spec.id, bank_set, spec.single_bank, manager_switched);
            }
            let comp_config = ComponentConfig {
                entity_type: spec
                    .entity_type
                    .clone()
                    .unwrap_or_else(|| spec.component_type.clone()),
                supports_rollback: spec.rollback,
                single_bank: spec.single_bank,
                log_sources: spec.log_sources(),
                test_agent_url: spec.test_agent_url.clone(),
                diag_agent_url: spec.diag_agent_url.clone(),
                host_diagnostics: spec.host_diagnostics,
                updates: spec.updates,
            };

            let images_dir = spec.storage_path.clone();

            // Components with a bank activator (RT, co-processor) OR a raw-partition
            // map (the host OS bank — PartitionBankProvider) are NOT VMs: they don't
            // have a vm-service backing, so they must not be given vm_service_addr.
            // Otherwise read_entity_status queries vm-service for a VM of this id
            // (which doesn't exist) → notReady, and the flash health gate fails even
            // on a healthy node. (Regression when host moved from HostBankActivator
            // in bank_activators to partition_parts — it lost its "not a VM" marker.)
            // An `hsm` component is never a VM either, and has neither marker, so
            // its type excludes it.
            let vm_service = if spec.component_type == "hsm"
                || deps.bank_activators.contains_key(&spec.id)
                || deps.partition_parts.contains_key(&spec.id)
            {
                None
            } else {
                deps.vm_service_addr.clone()
            };

            let mut backend = ComponentBackend::with_options(
                bank_set,
                deps.nv.clone(),
                deps.manifest_provider.clone(),
                comp_config,
                vm_service.clone(),
                images_dir.clone(),
                deps.hsm_provider.clone(),
            )
            .with_id(spec.id.clone())
            .with_bank_spec(bank_spec.clone())
            // Node-level meanings that used to ride on slot numbers, now
            // declared per component by the platform profile.
            .with_attest_time(spec.attest_time)
            .with_vm_principal(spec.vm_principal);

            // A read-only component activates nothing: no activator.
            let activator = deps
                .bank_activators
                .get(&spec.id)
                .filter(|_| spec.updates)
                .cloned();
            if let Some(ref a) = activator {
                backend = backend.with_bank_activator(a.clone());
            }
            if let Some(probe) = deps.health_probes.get(&spec.id) {
                backend = backend.with_health_probe(probe.clone());
            }

            // Structural disableability: a component is administratively
            // disableable iff it leaves the factory with a Deactivator — no
            // name list anywhere; the op handler's 400 falls out of the
            // absence. Only the generic `bank` type qualifies: an injected
            // deployment deactivator wins (activator-backed rt — its
            // vm_service is None, so it never gets the VM one), otherwise a
            // VM (has a vm-service to stop it) gets the generic
            // vm-service-stop deactivator built here. `hsm` (the security
            // anchor) and `hpc` (the host itself — the manager can't stop
            // its own node) are never equipped, and neither is `app` in the
            // arm above, nor a read-only component (a disable writes its bank).
            let deactivator: Option<Arc<dyn machine_mgr::Deactivator>> =
                if spec.component_type == "bank" && spec.updates {
                    match deps.deactivators.get(&spec.id) {
                        Some(d) => Some(d.clone()),
                        None => vm_service.as_ref().map(|addr| {
                            Arc::new(component_mgr::vm_deactivator::VmDeactivator::new(
                                addr.clone(),
                                spec.id.clone(),
                            )) as Arc<dyn machine_mgr::Deactivator>
                        }),
                    }
                } else {
                    None
                };
            if let Some(d) = deactivator {
                backend = backend.with_deactivator(d);
            }
            // Inject a selector-aware provider LAST (after with_bank_spec /
            // with_bank_activator, which would otherwise rebuild the default):
            // the boot selector drives active/target bank, NV/symlink fallback.
            // Mirrors the same activator the backend would use.
            if let Some(provider) = selector_aware_provider(
                deps,
                &spec.id,
                bank_set,
                spec.single_bank,
                images_dir,
                bank_spec.dir_name.clone(),
                activator,
                spec.manifest_row,
                spec.updates,
            ) {
                backend = backend.with_bank_provider(provider);
                // A raw-partition provider accepts only its mapped parts. Tell
                // the engine the same list so a manifest naming another one is
                // refused at manifest time, not after the upload.
                if let Some(parts) = deps.partition_parts.get(&spec.id).filter(|_| spec.updates) {
                    backend = backend.with_declared_parts(parts.iter().map(|p| p.file.clone()));
                }
            }

            backend = backend
                .with_display_name(spec.display_name.clone().unwrap_or_else(|| spec.id.clone()));
            if let Some(coord) = &deps.node_coordinator {
                backend = backend.with_node_coordinator(coord.clone());
            }
            if let Some(nb) = &deps.node_boot_id {
                backend = backend.with_node_boot_id(nb.clone());
            }
            if let Some(reload) = &deps.post_provision_reload {
                backend = backend.with_post_provision_reload(reload.clone());
            }
            if let Some(sink) = &deps.wall_clock_floor {
                backend = backend.with_wall_clock_floor(sink.clone());
            }
            if let Some(crypto) = &deps.hsm_crypto {
                backend = backend.with_hsm_crypto(crypto.clone());
            }
            let backend_arc: Arc<ComponentBackend<_>> = Arc::new(backend);
            let mut component_inner = ComponentAdapter::new(backend_arc.clone());

            if spec.component_type == "hsm" {
                if let Some(ref keystore) = deps.hsm_keystore {
                    component_inner = component_inner.with_csr_keystore(keystore.clone());
                }
                // Prefer the crypto-only link-B handle for CSR / list-keys /
                // device-id when configured; `with_csr_crypto` wins over the
                // keystore fallback inside the adapter. `None` keeps the
                // keystore-only path (dev / no link-B).
                if let Some(ref crypto) = deps.hsm_crypto {
                    component_inner = component_inner.with_csr_crypto(crypto.clone());
                }
                component_inner = component_inner.with_ecu_id(deps.ecu_id.clone());
            }

            let component: Arc<dyn Component> = Arc::new(component_inner);
            // The hsm's key inventory is its SOVD data item `keys` on `/v1`
            // (listed when the component lists keys).
            if spec.component_type == "hsm" {
                backend_arc.serve_keys_of(&component);
            }

            let flash_probe: Arc<dyn Fn() -> bool + Send + Sync> = {
                let b = backend_arc.clone();
                Arc::new(move || b.flash_in_progress())
            };
            let flash_clear: Arc<dyn Fn() + Send + Sync> = {
                let b = backend_arc.clone();
                Arc::new(move || b.clear_flash_session())
            };
            // Only a component the Deactivator above made disableable has an
            // admin state to probe.
            let admin_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>> =
                if backend_arc.is_disableable() {
                    let b = backend_arc.clone();
                    Some(Arc::new(move || b.admin_disabled()))
                } else {
                    None
                };

            // `bank`/`hpc`/`hsm` install/flash lives natively on
            // `ComponentBackend` (the `ComponentAdapter` above delegates its
            // install methods 1:1 back to this same backend), so wire the
            // engine directly as the SOVD `DiagnosticBackend`. The
            // `ComponentAdapter` still goes into the registry as the
            // `Component` view (orthogonal to SOVD).
            let diag_backend: Arc<dyn sovd_core::DiagnosticBackend> = backend_arc;

            Ok(BuiltComponent {
                component,
                diag_backend: Some(diag_backend),
                flash_probe: Some(flash_probe),
                flash_clear: Some(flash_clear),
                admin_probe,
            })
        }
        _ => Err(unknown_component_type(spec)),
    }
}

fn default_true() -> bool {
    true
}

/// The slog2-drainer's default live-file directory (`SLOG2_DRAINER_LIVE_DIR`
/// default). The reader looks here for the still-growing `slog2.log` when it isn't
/// colocated with the sealed segments.
pub fn default_slog2_live_dir() -> String {
    "/dev/shmem".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use machine_mgr::HeldCallContext;
    use nv_store::block::MemBlockDevice;
    use nv_store::store::nv_device_size;
    use nv_store::types::Bank;

    fn spec_on_slot(id: &str, slot: u8) -> ComponentSpec {
        ComponentSpec {
            id: id.to_string(),
            component_type: "bank".to_string(),
            rollback: true,
            single_bank: false,
            storage_path: None,
            base_path: None,
            bank_set: None,
            slot: Some(slot),
            storage_subdir: None,
            parts: Vec::new(),
            activator: None,
            display_name: None,
            entity_type: None,
            log_agent_url: None,
            host_log_globs: None,
            host_dump_dir: None,
            host_slog2: false,
            host_slog2_segments_dir: None,
            host_slog2_live_dir: default_slog2_live_dir(),
            test_agent_url: None,
            diag_agent_url: None,
            host_diagnostics: false,
            attest_time: false,
            vm_principal: false,
            manifest_row: false,
            updates: true,
        }
    }

    fn ten_slot_deps() -> FactoryDeps<MemBlockDevice> {
        FactoryDeps {
            nv: Arc::new(Mutex::new(NvStore::new(MemBlockDevice::new(
                nv_device_size(10) as usize,
            )))),
            manifest_provider: Arc::new(
                component_mgr::suit_provider::SuitProvider::with_factory_authority(),
            ),
            vm_service_addr: None,
            hsm_provider: None,
            hsm_crypto: None,
            hsm_keystore: None,
            hsm_port: 5100,
            ecu_id: component_mgr::sovd::identity::EcuId::Thumbprint,
            bank_activators: HashMap::new(),
            partition_parts: HashMap::new(),
            health_probes: HashMap::new(),
            node_boot_id: None,
            deactivators: HashMap::new(),
            boot_selector: None,
            node_coordinator: None,
            post_provision_reload: None,
            wall_clock_floor: None,
        }
    }

    /// A configured slot the store has no room for is an operator error, not a
    /// runtime surprise: refuse the component at build time and say exactly what
    /// to do about it.
    #[test]
    fn slot_beyond_the_store_is_refused_with_an_actionable_message() {
        let deps = ten_slot_deps();
        let nv = deps.nv.lock().unwrap();

        assert_eq!(
            check_slot_in_range("co-processor", BankSet(12), &nv).unwrap_err(),
            "component 'co-processor' uses NV slot 12 but this store has 10 slots \
             (1048576 bytes) — recreate the store larger or fix the slot"
        );
        // The last slot this store owns is fine; one past it is not.
        assert!(check_slot_in_range("rt", BankSet(9), &nv).is_ok());
    }

    #[test]
    fn build_component_refuses_a_component_on_an_unaddressable_slot() {
        let deps = ten_slot_deps();
        assert!(build_component(&spec_on_slot("co-processor", 12), &deps).is_err());
        // Same spec on an addressable slot still builds.
        assert!(build_component(&spec_on_slot("co-processor", 9), &deps).is_ok());
    }

    /// The slot comes from the platform profile and nowhere else: a spec that
    /// omits it is refused by name, not quietly landed on whatever slot its id
    /// used to imply.
    #[test]
    fn a_spec_without_a_slot_is_refused_by_name() {
        let mut spec = spec_on_slot("vm1", 4);
        spec.slot = None;

        assert_eq!(
            resolve_bank_set(&spec).unwrap_err(),
            "component 'vm1' has no slot — set slot: N (slot names were retired in v0.1.2)"
        );
        assert!(build_component(&spec, &ten_slot_deps()).is_err());
    }

    /// A config still carrying the retired `bank_set:` name must fail loudly —
    /// the factory no longer reads it, and silently ignoring it would put the
    /// component on a slot the operator never asked for.
    #[test]
    fn a_spec_still_naming_a_bank_set_is_refused_by_name() {
        let mut spec = spec_on_slot("host", 2);
        spec.bank_set = Some("os".to_string());

        assert_eq!(
            resolve_bank_set(&spec).unwrap_err(),
            "component 'host' sets bank_set 'os' — slot names were retired in v0.1.2, set slot: N"
        );
        assert!(build_component(&spec, &ten_slot_deps()).is_err());
    }

    #[test]
    fn the_bank_dir_defaults_to_the_component_id() {
        let mut spec = spec_on_slot("co-processor", 9);
        assert_eq!(
            resolve_bank_set_spec(&spec).unwrap().1.dir_name,
            "co-processor"
        );

        spec.storage_subdir = Some("rt".to_string());
        assert_eq!(resolve_bank_set_spec(&spec).unwrap().1.dir_name, "rt");
    }

    /// `deps` whose NV holds slot 4 in trial on B and whose boot selector holds
    /// `vm1` committed on A, no trial: a trial that ended outside the provider.
    /// Each bank's runtime record carries DID 0x0100 = its own bank letter, so a
    /// read through the built component names the bank its backend runs on.
    fn ended_trial_deps() -> FactoryDeps<MemBlockDevice> {
        use machine_mgr::system_bank_state::{InMemorySelectorStore, SystemBankManager};
        let mut deps = ten_slot_deps();
        {
            let mut nv = deps.nv.lock().unwrap();
            let mut state = nv_store::types::NvBootState::default();
            state.banks[4].active_bank = Bank::B;
            state.banks[4].committed = false;
            nv.write_boot_state(&mut state).unwrap();
            for (bank, tag) in [(Bank::A, b'A'), (Bank::B, b'B')] {
                let mut runtime = nv_store::types::NvRuntime {
                    did_count: 1,
                    ..Default::default()
                };
                runtime.dids[0].did = 0x0100;
                runtime.dids[0].len = 1;
                runtime.dids[0].data[0] = tag;
                nv.write_runtime(BankSet(4), bank, &mut runtime).unwrap();
            }
        }
        let mut m = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        m.stage("vm1", Bank::A, Default::default());
        assert_eq!(m.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        m.commit().unwrap();
        deps.boot_selector = Some(Arc::new(std::sync::RwLock::new(m)));
        deps
    }

    /// `(active_bank, committed)` of slot 4.
    fn slot_4_row(deps: &FactoryDeps<MemBlockDevice>) -> (Bank, bool) {
        let state = deps.nv.lock().unwrap().read_boot_state().unwrap();
        (state.banks[4].active_bank, state.banks[4].committed)
    }

    /// DID 0x0100 read through the built component: the backend reads it from
    /// the runtime record of the bank it runs on. The read awaits nothing, so
    /// one poll completes it.
    fn running_bank_tag(built: &BuiltComponent) -> u8 {
        let mut fut = built
            .component
            .read_did(0x0100, machine_mgr::DidKind::Runtime);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(bytes) => bytes.unwrap()[0],
            std::task::Poll::Pending => panic!("read_did awaited"),
        }
    }

    #[test]
    fn the_factory_settles_an_nv_trial_that_ended_outside_the_provider_before_building() {
        let deps = ended_trial_deps();

        let built = build_component(&spec_on_slot("vm1", 4), &deps).unwrap();

        assert_eq!(slot_4_row(&deps), (Bank::A, true));
        assert_eq!(running_bank_tag(&built), b'A', "the backend runs on A");
        let banks = built.component.banks().unwrap();
        assert_eq!(banks.active.bank, Bank::A);
        assert!(!banks.in_trial);
    }

    /// A component that holds its content and switches itself; it runs the
    /// bank given.
    struct OwnSwitched(Bank);

    impl machine_mgr::BankActivator for OwnSwitched {
        fn activate(&self, _: &std::path::Path) -> Result<(), machine_mgr::BankActivatorError> {
            Ok(())
        }
        fn held_content(&self) -> Option<&dyn machine_mgr::HeldContent> {
            Some(self)
        }
    }

    impl machine_mgr::HeldContent for OwnSwitched {
        fn holds(
            &self,
            _: &machine_mgr::HeldPart,
            _: HeldCallContext,
        ) -> Result<bool, machine_mgr::HeldContentError> {
            Ok(false)
        }
        fn report(
            &self,
            _: HeldCallContext,
        ) -> Result<machine_mgr::HeldReport, machine_mgr::HeldContentError> {
            Ok(Default::default())
        }
        fn switch(&self) -> Option<&dyn machine_mgr::OwnSwitch> {
            Some(self)
        }
    }

    impl machine_mgr::OwnSwitch for OwnSwitched {
        fn running(&self, _: HeldCallContext) -> Result<Bank, machine_mgr::HeldContentError> {
            Ok(self.0)
        }
        fn switch(&self, _: Bank, _: HeldCallContext) -> Result<(), machine_mgr::HeldContentError> {
            Ok(())
        }
        fn commit(&self, _: HeldCallContext) -> Result<(), machine_mgr::HeldContentError> {
            Ok(())
        }
        fn rollback(
            &self,
            _: Bank,
            _: HeldCallContext,
        ) -> Result<(), machine_mgr::HeldContentError> {
            Ok(())
        }
    }

    #[test]
    fn a_component_that_switches_itself_needs_two_banks_and_rollback() {
        let mut deps = ten_slot_deps();
        deps.bank_activators
            .insert("nad".into(), Arc::new(OwnSwitched(Bank::A)));
        assert!(build_component(&spec_on_slot("nad", 4), &deps).is_ok());
        for (single_bank, rollback) in [(true, false), (true, true), (false, false)] {
            let mut spec = spec_on_slot("nad", 4);
            (spec.single_bank, spec.rollback) = (single_bank, rollback);
            let Err(e) = build_component(&spec, &deps) else {
                panic!("built with single_bank {single_bank}, rollback {rollback}");
            };
            assert!(e.contains("'nad'") && e.contains("two banks"), "{e}");
        }
    }

    /// A component that holds its content and is switched by the manager; it
    /// runs the bank given.
    struct ManagerSwitched(Bank, machine_mgr::ResetKind);

    impl machine_mgr::BankActivator for ManagerSwitched {
        fn activate(&self, _: &std::path::Path) -> Result<(), machine_mgr::BankActivatorError> {
            Ok(())
        }
        fn reset_kind(&self) -> machine_mgr::ResetKind {
            self.1
        }
        fn held_content(&self) -> Option<&dyn machine_mgr::HeldContent> {
            Some(self)
        }
    }

    impl machine_mgr::HeldContent for ManagerSwitched {
        fn holds(
            &self,
            _: &machine_mgr::HeldPart,
            _: HeldCallContext,
        ) -> Result<bool, machine_mgr::HeldContentError> {
            Ok(false)
        }
        fn report(
            &self,
            _: HeldCallContext,
        ) -> Result<machine_mgr::HeldReport, machine_mgr::HeldContentError> {
            Ok(Default::default())
        }
        fn running(
            &self,
            _: HeldCallContext,
        ) -> Result<Option<Bank>, machine_mgr::HeldContentError> {
            Ok(Some(self.0))
        }
    }

    /// NV in trial on B with no boot-vector row, as an update of a version that
    /// wrote none could leave it: the start ends the trial, for this component
    /// and no other.
    #[test]
    fn the_factory_ends_an_nv_trial_without_a_row_of_a_component_the_manager_switches() {
        use machine_mgr::ResetKind::RequiresEcuReset;
        let mut deps = ended_trial_deps();
        build_component(&spec_on_slot("other", 4), &deps).unwrap();
        assert_eq!(slot_4_row(&deps), (Bank::B, false), "an ordinary one");

        deps.bank_activators.insert(
            "nad".into(),
            Arc::new(ManagerSwitched(Bank::A, RequiresEcuReset)),
        );
        let built = build_component(&spec_on_slot("nad", 4), &deps).unwrap();
        assert_eq!(slot_4_row(&deps), (Bank::A, true));
        assert_eq!(running_bank_tag(&built), b'A');
    }

    /// The node restart is its switch.
    #[test]
    fn a_component_the_manager_switches_needs_the_node_restart_as_its_reset_kind() {
        let mut deps = ended_trial_deps();
        deps.bank_activators.insert(
            "nad".into(),
            Arc::new(ManagerSwitched(Bank::A, machine_mgr::ResetKind::Local)),
        );
        let Err(e) = build_component(&spec_on_slot("nad", 5), &deps) else {
            panic!("built");
        };
        assert!(e.contains("'nad'") && e.contains("RequiresEcuReset"), "{e}");
        // With one bank it is not switched at all.
        let mut spec = spec_on_slot("nad", 5);
        spec.single_bank = true;
        assert!(build_component(&spec, &deps).is_ok());
    }

    #[test]
    fn a_component_the_manager_switches_needs_a_boot_selector_and_rollback() {
        let mut deps = ended_trial_deps();
        deps.bank_activators.insert(
            "nad".into(),
            Arc::new(ManagerSwitched(
                Bank::B,
                machine_mgr::ResetKind::RequiresEcuReset,
            )),
        );
        let built = build_component(&spec_on_slot("nad", 5), &deps).unwrap();
        assert!(built.component.manager_switched() && !built.component.owns_switch());
        assert_eq!(built.component.banks().unwrap().active.bank, Bank::B);

        let mut spec = spec_on_slot("nad", 5);
        spec.rollback = false;
        let no_rollback = build_component(&spec, &deps);
        deps.boot_selector = None;
        for built in [no_rollback, build_component(&spec_on_slot("nad", 5), &deps)] {
            let Err(e) = built else {
                panic!("built");
            };
            assert!(e.contains("'nad'") && e.contains("boot selector"), "{e}");
        }
        // With one bank it is activated, not switched.
        let mut spec = spec_on_slot("nad", 5);
        spec.single_bank = true;
        assert!(build_component(&spec, &deps).is_ok());
    }

    /// The boot vector says the trial ended; the component runs its trial
    /// bank: only the component is asked.
    #[test]
    fn the_factory_leaves_the_trial_of_a_component_that_switches_itself_to_the_component() {
        for (runs, row, tag) in [
            (Bank::B, (Bank::B, false), b'B'),
            (Bank::A, (Bank::A, true), b'A'),
        ] {
            let mut deps = ended_trial_deps();
            deps.bank_activators
                .insert("vm1".into(), Arc::new(OwnSwitched(runs)));
            let built = build_component(&spec_on_slot("vm1", 4), &deps).unwrap();
            assert_eq!(slot_4_row(&deps), row);
            assert_eq!(running_bank_tag(&built), tag);
            assert!(built.component.owns_switch());
            assert_eq!(built.component.banks().unwrap().in_trial, !row.1);
        }
    }

    /// `deps` with a first install of `vm1` armed in boot `boot-a`: NV slot 4
    /// in trial on B, the update session owing slot 4's restart armed in that
    /// boot (as finalize leaves it), and a boot selector over the returned
    /// store holding `os` committed and `vm1` sealed on B in that boot — the
    /// committed copy has no `vm1` entry. The selector is not yet in `deps`.
    fn first_install_armed_deps() -> (
        FactoryDeps<MemBlockDevice>,
        machine_mgr::system_bank_state::InMemorySelectorStore,
    ) {
        use machine_mgr::system_bank_state::{InMemorySelectorStore, SystemBankManager};
        let deps = ended_trial_deps();
        {
            let mut nv = deps.nv.lock().unwrap();
            let mut s = nv_store::types::NvUpdateSession::default();
            s.set_owed(BankSet(4), true);
            s.record_armed_boot_id(Some("boot-a"));
            nv.write_update_session(&mut s).unwrap();
        }
        let store = InMemorySelectorStore::new();
        let mut m = SystemBankManager::load(Box::new(store.clone())).unwrap();
        m.stage("os", Bank::A, Default::default());
        assert_eq!(m.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        m.commit().unwrap();
        m.stage("vm1", Bank::B, Default::default());
        assert_eq!(
            m.seal(Some("boot-a")).unwrap(),
            machine_mgr::SealOutcome::Written
        );
        (deps, store)
    }

    /// The node starts over `store`: the selector is loaded and handed to the
    /// factory, as the host does at start.
    fn start_over(
        deps: &mut FactoryDeps<MemBlockDevice>,
        store: &machine_mgr::system_bank_state::InMemorySelectorStore,
        boot_id: &str,
    ) -> machine_mgr::SharedSystemBankState {
        let m = machine_mgr::system_bank_state::SystemBankManager::load(Box::new(store.clone()))
            .unwrap();
        let selector = Arc::new(std::sync::RwLock::new(m));
        deps.boot_selector = Some(Arc::clone(&selector));
        deps.node_boot_id = Some(boot_id.to_string());
        selector
    }

    fn slot_4_owed(deps: &FactoryDeps<MemBlockDevice>) -> bool {
        deps.nv
            .lock()
            .unwrap()
            .read_update_session()
            .is_some_and(|s| s.owes(BankSet(4)))
    }

    /// The boot stage restored the committed copy — which has no `vm1` entry —
    /// before the manager ever ran in the trial.
    #[test]
    fn the_factory_settles_a_first_install_the_boot_stage_rolled_back_before_building() {
        let (mut deps, store) = first_install_armed_deps();
        store.boot_stage_rollback();
        let selector = start_over(&mut deps, &store, "boot-c");
        assert_eq!(selector.read().unwrap().active_bank("vm1"), None);

        let built = build_component(&spec_on_slot("vm1", 4), &deps).unwrap();

        assert_eq!(slot_4_row(&deps), (Bank::A, true));
        assert!(!slot_4_owed(&deps));
        assert_eq!(running_bank_tag(&built), b'A', "the backend runs on A");
        let banks = built.component.banks().unwrap();
        assert_eq!(banks.active.bank, Bank::A);
        assert!(!banks.in_trial);
    }

    /// The ordinary case: the node restarts into the trial and the manager
    /// starts in it — the boot is counted and the component built with the
    /// start-up steps the factory runs — before the boot stage ends the trial
    /// on a later boot. Nothing in that start releases the restart owed for
    /// the trial, so the repair at the next start still finds it.
    #[test]
    fn the_factory_settles_a_first_install_rolled_back_after_a_trial_boot() {
        let (mut deps, store) = first_install_armed_deps();

        // Trial boot `boot-b`: the manager starts in it.
        let selector = start_over(&mut deps, &store, "boot-b");
        assert!(matches!(
            selector
                .write()
                .unwrap()
                .observe_node_boot("boot-b")
                .unwrap(),
            machine_mgr::system_bank_state::BootObservation::Counted { trial_boots: 1 }
        ));
        let built = build_component(&spec_on_slot("vm1", 4), &deps).unwrap();
        assert_eq!(slot_4_row(&deps), (Bank::B, false), "a standing trial");
        assert!(
            slot_4_owed(&deps),
            "the trial boot's start releases nothing"
        );
        assert!(built.component.banks().unwrap().in_trial);
        drop(built);

        // The boot stage ends the trial; the manager starts in `boot-c`.
        store.boot_stage_rollback();
        let selector = start_over(&mut deps, &store, "boot-c");
        assert_eq!(selector.read().unwrap().active_bank("vm1"), None);

        let built = build_component(&spec_on_slot("vm1", 4), &deps).unwrap();

        assert_eq!(slot_4_row(&deps), (Bank::A, true));
        assert!(!slot_4_owed(&deps));
        assert_eq!(running_bank_tag(&built), b'A', "the backend runs on A");
        let banks = built.component.banks().unwrap();
        assert_eq!(banks.active.bank, Bank::A);
        assert!(!banks.in_trial);
    }

    #[test]
    fn the_factory_leaves_a_single_bank_component_row_alone() {
        let deps = ended_trial_deps();
        let before = deps.nv.lock().unwrap().read_boot_state();
        let mut spec = spec_on_slot("vm1", 4);
        spec.single_bank = true;

        build_component(&spec, &deps).unwrap();

        assert_eq!(deps.nv.lock().unwrap().read_boot_state(), before);
    }

    #[test]
    fn the_display_name_defaults_to_the_component_id() {
        let deps = ten_slot_deps();
        let mut spec = spec_on_slot("vm1", 4);

        let built = build_component(&spec, &deps).unwrap();
        assert_eq!(built.diag_backend.unwrap().entity_info().name, "vm1");

        spec.display_name = Some("Infotainment".to_string());
        let built = build_component(&spec, &deps).unwrap();
        assert_eq!(
            built.diag_backend.unwrap().entity_info().name,
            "Infotainment"
        );
    }

    #[test]
    fn attest_time_and_vm_principal_default_off_and_parse_on() {
        let bare: ComponentSpec = serde_yaml::from_str("id: vm1\ntype: bank\nslot: 4\n").unwrap();
        assert!(!bare.attest_time);
        assert!(!bare.vm_principal);

        let set: ComponentSpec = serde_yaml::from_str(
            "id: vm1\ntype: bank\nslot: 4\nattest_time: true\nvm_principal: true\n",
        )
        .unwrap();
        assert!(set.attest_time);
        assert!(set.vm_principal);
    }

    /// A config written before `manifest_row` existed parses unchanged and
    /// leaves it off.
    #[test]
    fn manifest_row_defaults_off_and_parses_on() {
        let bare: ComponentSpec = serde_yaml::from_str("id: vm1\ntype: bank\nslot: 4\n").unwrap();
        assert!(!bare.manifest_row);

        let set: ComponentSpec =
            serde_yaml::from_str("id: vm1\ntype: bank\nslot: 4\nmanifest_row: true\n").unwrap();
        assert!(set.manifest_row);
    }

    /// A config written before `updates` existed parses as updatable; `false`
    /// parses.
    #[test]
    fn updates_defaults_on_and_parses_off() {
        let bare: ComponentSpec = serde_yaml::from_str("id: vm1\ntype: bank\nslot: 4\n").unwrap();
        assert!(bare.updates);

        let set: ComponentSpec =
            serde_yaml::from_str("id: emmc-layout\ntype: bank\nslot: 4\nupdates: false\n").unwrap();
        assert!(!set.updates);
    }

    /// An `app` has no read-only mode: refused at config load and at build.
    #[test]
    fn a_read_only_app_is_refused() {
        let mut spec = spec_on_slot("app1", 6);
        spec.component_type = "app".into();
        spec.updates = false;
        let err = validate_specs(std::slice::from_ref(&spec), 10).unwrap_err();
        assert!(err.contains("updates: false"), "{err}");
        assert!(build_component(&spec, &ten_slot_deps()).is_err());

        spec.component_type = "bank".into();
        assert!(validate_specs(&[spec], 10).is_ok());
    }

    /// A read-only A/B component built over an NV trial the updatable build
    /// would repair: neither NV nor the boot vector is written, the supplied
    /// activator and deactivator are not wired, and it states no software
    /// update — on its SOVD backend and on its `Component` view.
    #[test]
    fn a_read_only_component_is_built_without_writing_nv_or_the_boot_vector() {
        struct Counting(std::sync::atomic::AtomicUsize);
        impl machine_mgr::BankActivator for Counting {
            fn activate(&self, _: &std::path::Path) -> Result<(), machine_mgr::BankActivatorError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }
        struct OkDeactivator;
        impl machine_mgr::Deactivator for OkDeactivator {
            fn deactivate(
                &self,
            ) -> Result<machine_mgr::DeactivateOutcome, machine_mgr::DeactivateError> {
                Ok(machine_mgr::DeactivateOutcome {
                    reboot_required: false,
                })
            }
        }
        let mut deps = ended_trial_deps();
        let activator = Arc::new(Counting(Default::default()));
        deps.bank_activators.insert(
            "vm1".into(),
            activator.clone() as Arc<dyn machine_mgr::BankActivator>,
        );
        deps.deactivators
            .insert("vm1".into(), Arc::new(OkDeactivator));
        let raw =
            |deps: &FactoryDeps<MemBlockDevice>| deps.nv.lock().unwrap().device().raw().to_vec();
        let vector = |deps: &FactoryDeps<MemBlockDevice>| {
            let g = deps.boot_selector.as_ref().unwrap().read().unwrap();
            (
                g.generation(),
                g.committed_generation(),
                g.is_trial(),
                format!("{:?}", g.entry("vm1")),
            )
        };
        let (nv_before, vector_before) = (raw(&deps), vector(&deps));
        let mut spec = spec_on_slot("vm1", 4);
        spec.updates = false;
        spec.manifest_row = true;

        let built = build_component(&spec, &deps).unwrap();

        assert_eq!(raw(&deps), nv_before, "no NV write");
        assert_eq!(vector(&deps), vector_before, "no boot-vector write");
        assert_eq!(
            slot_4_row(&deps),
            (Bank::B, false),
            "the NV trial is not repaired"
        );
        assert!(built.admin_probe.is_none(), "no deactivator");
        let diag = built.diag_backend.unwrap();
        assert!(!diag.capabilities().software_update);
        assert!(built.component.capabilities().flash.is_none());
        let refused = {
            let mut fut = diag.start_flash();
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => r,
                std::task::Poll::Pending => panic!("start_flash awaited"),
            }
        };
        assert!(matches!(
            refused,
            Err(sovd_core::error::BackendError::NotSupported(_))
        ));
        assert_eq!(raw(&deps), nv_before);
        assert_eq!(activator.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A raw-partition bank is declared in the platform profile's YAML, so the
    /// wire format is the contract: the three keys land as written, and nothing
    /// is a raw-partition bank unless it says so.
    #[test]
    fn parts_round_trip_through_yaml_and_default_to_empty() {
        let bare: ComponentSpec = serde_yaml::from_str("id: host\ntype: hpc\nslot: 2\n").unwrap();
        assert!(bare.parts.is_empty(), "no parts: ⇒ not a partition bank");

        let spec: ComponentSpec = serde_yaml::from_str(
            "id: host\ntype: hpc\nslot: 2\nparts:\n  - name: application.img\n    \
             a: /dev/blk0p3\n    b: /dev/blk0p4\n  - name: boot.ifs\n    a: /dev/blk0p5\n    \
             b: /dev/blk0p6\n",
        )
        .unwrap();
        assert_eq!(
            spec.parts,
            vec![
                PartSpec {
                    name: "application.img".into(),
                    a: "/dev/blk0p3".into(),
                    b: "/dev/blk0p4".into(),
                },
                PartSpec {
                    name: "boot.ifs".into(),
                    a: "/dev/blk0p5".into(),
                    b: "/dev/blk0p6".into(),
                },
            ]
        );
        // Serialize → parse gives the same list back.
        let yaml = serde_yaml::to_string(&spec.parts).unwrap();
        assert_eq!(
            serde_yaml::from_str::<Vec<PartSpec>>(&yaml).unwrap(),
            spec.parts
        );
    }

    fn spec(parts: &str) -> ComponentSpec {
        serde_yaml::from_str(&format!(
            "id: host\ntype: hpc\nslot: 2\nactivator: host-bank\n{parts}"
        ))
        .unwrap()
    }

    const HOST_PARTS: &str = "\
parts:
  - { name: application.img, a: /dev/emmc4.lnxdata.host-appl, b: /dev/emmc5.lnxdata.host-appl }
  - { name: ifs, a: /dev/emmc4.lnxdata.host-ifs, b: /dev/emmc5.lnxdata.host-ifs }
  - { name: rootfs, a: /dev/emmc4.lnxdata.host-core, b: /dev/emmc5.lnxdata.host-core }
";

    #[test]
    fn partition_parts_maps_name_a_b_in_order() {
        let parts = partition_parts(&spec(HOST_PARTS));
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].file, "application.img");
        assert_eq!(parts[0].partition_a, "/dev/emmc4.lnxdata.host-appl");
        assert_eq!(parts[0].partition_b, "/dev/emmc5.lnxdata.host-appl");
        assert_eq!(parts[1].file, "ifs");
        assert_eq!(parts[1].partition_a, "/dev/emmc4.lnxdata.host-ifs");
        assert_eq!(parts[1].partition_b, "/dev/emmc5.lnxdata.host-ifs");
        assert_eq!(parts[2].file, "rootfs");
        assert_eq!(parts[2].partition_a, "/dev/emmc4.lnxdata.host-core");
        assert_eq!(parts[2].partition_b, "/dev/emmc5.lnxdata.host-core");
    }

    /// A key this struct does not know must fail the parse, not be dropped: a
    /// part is a device map, and silently ignoring `partition_a:` would point
    /// the bank at whatever `a:` happened to say (or nothing at all).
    #[test]
    fn an_unknown_part_key_is_refused_at_parse_time() {
        let parse = |parts: &str| {
            serde_yaml::from_str::<ComponentSpec>(&format!(
                "id: host\ntype: hpc\nslot: 2\nparts:\n{parts}"
            ))
        };
        // The realistic operator error: the old key name in place of `a:`.
        let err =
            parse("  - name: application.img\n    partition_a: /dev/blk0p3\n    b: /dev/blk0p4\n")
                .unwrap_err();
        assert!(
            err.to_string().contains("partition_a"),
            "the parse error names the unknown key: {err}"
        );
        // And a key ALONGSIDE a complete part — which would otherwise parse
        // cleanly and quietly drop whatever the operator meant by it.
        let err = parse(
            "  - name: application.img\n    a: /dev/blk0p3\n    b: /dev/blk0p4\n    \
             partition_a: /dev/blk0p9\n",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("partition_a"),
            "the parse error names the unknown key: {err}"
        );
    }

    #[test]
    fn validate_parts_refuses_a_malformed_list() {
        let with_parts = |parts: Vec<PartSpec>| {
            let mut spec = spec_on_slot("host", 2);
            spec.parts = parts;
            spec
        };
        let part = |name: &str, a: &str, b: &str| PartSpec {
            name: name.into(),
            a: a.into(),
            b: b.into(),
        };

        // Well-formed (and an empty list — a file-backed bank) is accepted.
        assert!(validate_parts(&spec_on_slot("vm1", 4)).is_ok());
        let mut single = spec_on_slot("vm1", 4);
        single.single_bank = true;
        assert!(validate_parts(&single).is_ok(), "single-bank, file-backed");
        single.parts = vec![part("application.img", "/dev/blk0p3", "/dev/blk0p4")];
        assert_eq!(
            validate_parts(&single).unwrap_err(),
            "component 'vm1' is single-bank and declares raw-partition parts — a partition bank \
             is A/B; a single-bank component is file-backed"
        );
        assert!(validate_parts(&with_parts(vec![
            part("application.img", "/dev/blk0p3", "/dev/blk0p4"),
            part("boot.ifs", "/dev/blk0p5", "/dev/blk0p6"),
        ]))
        .is_ok());

        assert_eq!(
            validate_parts(&with_parts(vec![part("", "/dev/blk0p3", "/dev/blk0p4")])).unwrap_err(),
            "component 'host' declares a part with an empty name"
        );
        assert_eq!(
            validate_parts(&with_parts(vec![part(
                "boot/application.img",
                "/dev/blk0p3",
                "/dev/blk0p4"
            )]))
            .unwrap_err(),
            "component 'host' part 'boot/application.img' has a '/' in its name — a part name \
             is the payload's last id segment, not a path"
        );
        assert_eq!(
            validate_parts(&with_parts(vec![
                part("application.img", "/dev/blk0p3", "/dev/blk0p4"),
                part("application.img", "/dev/blk0p5", "/dev/blk0p6"),
            ]))
            .unwrap_err(),
            "component 'host' declares part 'application.img' twice"
        );
        assert_eq!(
            validate_parts(&with_parts(vec![part(
                "application.img",
                "",
                "/dev/blk0p4"
            )]))
            .unwrap_err(),
            "component 'host' part 'application.img' has an empty device path"
        );
        assert_eq!(
            validate_parts(&with_parts(vec![part(
                "application.img",
                "/dev/blk0p3",
                "/dev/blk0p3"
            )]))
            .unwrap_err(),
            "component 'host' part 'application.img' points both banks at '/dev/blk0p3' — A and \
             B must differ"
        );
        assert_eq!(
            validate_parts(&with_parts(vec![
                part("application.img", "/dev/blk0p3", "/dev/blk0p4"),
                part("boot.ifs", "/dev/blk0p4", "/dev/blk0p6"),
            ]))
            .unwrap_err(),
            "component 'host' part 'boot.ifs' reuses device '/dev/blk0p4' — each partition \
             backs exactly one part"
        );
    }

    /// The validation is not advisory: a platform that never calls it still gets
    /// a refused component rather than a bank whose parts collide.
    #[test]
    fn build_component_refuses_a_spec_with_duplicate_part_names() {
        let mut spec = spec_on_slot("host", 2);
        spec.parts = vec![
            PartSpec {
                name: "application.img".into(),
                a: "/dev/blk0p3".into(),
                b: "/dev/blk0p4".into(),
            },
            PartSpec {
                name: "application.img".into(),
                a: "/dev/blk0p5".into(),
                b: "/dev/blk0p6".into(),
            },
        ];
        assert!(build_component(&spec, &ten_slot_deps()).is_err());

        // The same spec with the duplicate renamed builds.
        spec.parts[1].name = "boot.ifs".into();
        assert!(build_component(&spec, &ten_slot_deps()).is_ok());
    }

    /// The HSM CSR/keystore wiring follows the DECLARED component type, not the
    /// slot number it happens to sit on — `with_csr_keystore` is what flips the
    /// adapter's `hsm` capability, so the capability is the observable.
    #[test]
    fn the_hsm_csr_wiring_follows_the_component_type() {
        let mut deps = ten_slot_deps();
        deps.hsm_keystore = Some(PathBuf::from("/tmp/vhsm-keys"));

        let mut spec = spec_on_slot("keystore", 0);
        spec.component_type = "hsm".to_string();
        spec.single_bank = true;
        let built = build_component(&spec, &deps).unwrap();
        assert!(built.component.capabilities().hsm.is_some());

        // Same id, same slot, plain `bank` type: no CSR wiring.
        spec.component_type = "bank".to_string();
        let built = build_component(&spec, &deps).unwrap();
        assert!(built.component.capabilities().hsm.is_none());
    }

    /// An `hsm` component is never a vm-service guest: on a node with a
    /// vm-service it gets no address, so its status does not wait on a guest
    /// that never exists. A plain `bank` in the same factory is a guest and
    /// still asks vm-service (unreachable here → `notReady`).
    #[tokio::test]
    async fn an_hsm_component_is_ready_on_a_node_with_a_vm_service() {
        use sovd_core::EntityStatus;
        let mut deps = ten_slot_deps();
        deps.vm_service_addr = Some("127.0.0.1:1".to_string());

        let mut spec = spec_on_slot("keystore", 0);
        spec.component_type = "hsm".to_string();
        spec.single_bank = true;
        let hsm = build_component(&spec, &deps).unwrap().diag_backend.unwrap();
        assert_eq!(
            hsm.read_entity_status().await.unwrap().status,
            EntityStatus::Ready
        );
        assert!(hsm.supports_restart(), "the hsm keeps its restart");

        let guest = build_component(&spec_on_slot("vm1", 4), &deps)
            .unwrap()
            .diag_backend
            .unwrap();
        assert_eq!(
            guest.read_entity_status().await.unwrap().status,
            EntityStatus::NotReady,
            "a bank guest still asks vm-service"
        );
    }

    /// A crypto handle that answers nothing: `hsm_authorizer_deps` only carries it.
    struct NoCrypto;
    impl hsm::HsmCryptoProvider for NoCrypto {
        fn sign(&self, _: hsm::KeyHandle, _: &[u8]) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn verify(&self, _: hsm::KeyHandle, _: &[u8], _: &[u8]) -> Result<bool, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn encrypt(&self, _: hsm::KeyHandle, _: &[u8]) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn decrypt(&self, _: hsm::KeyHandle, _: &[u8]) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn mac_generate(&self, _: hsm::KeyHandle, _: &[u8]) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn mac_verify(&self, _: hsm::KeyHandle, _: &[u8], _: &[u8]) -> Result<bool, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn derive(&self, _: hsm::KeyHandle, _: &[u8], _: usize) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn random(&self, _: usize) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn get_certificate_der(&self, _: hsm::KeyHandle) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn get_public_key_der(&self, _: hsm::KeyHandle) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn get_trust_anchor_der(&self, _: &str) -> Result<Vec<u8>, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
        fn get_slot_info(&self, _: hsm::KeyHandle) -> Result<hsm::SlotInfo, hsm::HsmError> {
            Err(hsm::HsmError::NotSupported("test".into()))
        }
    }

    /// The id is stated once, in `FactoryDeps::ecu_id`: the HSM component
    /// serves it and the authorizer deps carry it, with this factory's keystore
    /// and crypto handle.
    #[test]
    fn the_hsm_component_and_the_authorizer_share_one_ecu_id() {
        use component_mgr::sovd::authz::NoopFloorSink;
        use component_mgr::sovd::identity::EcuId;
        use std::future::Future;

        let ecu_id = EcuId::injected("4b334ebada044b608d8d8d8d8d8d8d8d").unwrap();
        let crypto: Arc<dyn hsm::HsmCryptoProvider> = Arc::new(NoCrypto);
        let mut deps = ten_slot_deps();
        deps.hsm_keystore = Some(PathBuf::from("/tmp/vhsm-keys"));
        deps.hsm_crypto = Some(crypto.clone());
        deps.ecu_id = ecu_id.clone();

        let mut spec = spec_on_slot("hsm", 0);
        spec.component_type = "hsm".to_string();
        spec.single_bank = true;
        let built = build_component(&spec, &deps).unwrap();
        // The injected id is served without an await on anything.
        let served = std::pin::pin!(built.component.get_device_id())
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        let std::task::Poll::Ready(Ok(served)) = served else {
            panic!("get_device_id did not answer at once: {served:?}");
        };
        assert_eq!(served.as_deref(), Some("4b334ebada044b608d8d8d8d8d8d8d8d"));

        let authz = deps
            .hsm_authorizer_deps(
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
                Arc::new(NoopFloorSink),
                None,
            )
            .expect("keystore and crypto are set");
        assert_eq!(authz.ecu_id, ecu_id);
        assert_eq!(authz.keystore, PathBuf::from("/tmp/vhsm-keys"));
        assert!(Arc::ptr_eq(&authz.crypto, &crypto));

        deps.hsm_crypto = None;
        assert!(deps
            .hsm_authorizer_deps(
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
                Arc::new(NoopFloorSink),
                None,
            )
            .is_none());
    }

    /// The node binary late-binds its admin gates (vm-mgr's start gate, the
    /// autostart skip, the witness and M7 sync skips) to this probe, so it exists
    /// exactly where a Deactivator does: on a `bank` given one, not on a plain
    /// `bank`, and never on `hsm` or `app` — not even under an id the deployment
    /// injected a deactivator for.
    #[test]
    fn admin_probe_present_only_for_disableable_components() {
        struct OkDeactivator;
        impl machine_mgr::Deactivator for OkDeactivator {
            fn deactivate(
                &self,
            ) -> Result<machine_mgr::DeactivateOutcome, machine_mgr::DeactivateError> {
                Ok(machine_mgr::DeactivateOutcome {
                    reboot_required: false,
                })
            }
        }
        let mut deps = ten_slot_deps();
        deps.deactivators
            .insert("rt".to_string(), Arc::new(OkDeactivator));

        let probe = build_component(&spec_on_slot("rt", 9), &deps)
            .unwrap()
            .admin_probe
            .expect("a bank with a deactivator is disableable");
        // A fresh backend has no sentinel record: enabled.
        assert!(!probe());

        // No deactivator for this id, and no vm-service to build one from.
        assert!(build_component(&spec_on_slot("vm1", 4), &deps)
            .unwrap()
            .admin_probe
            .is_none());

        // Same id, same injected deactivator: the type decides.
        for component_type in ["hsm", "app"] {
            let mut spec = spec_on_slot("rt", 9);
            spec.component_type = component_type.to_string();
            assert!(
                build_component(&spec, &deps).unwrap().admin_probe.is_none(),
                "{component_type} is never disableable"
            );
        }
    }

    /// A four-bank host in miniature: one component per host image, each on its own
    /// slot with its own raw A/B pair — the shape [`validate_specs`] exists for. Four
    /// banks on four slots is the *legal* case; every guard below falsifies it by
    /// breaking exactly one thing, which is what stops a guard from passing because
    /// the fixture was invalid for some unrelated reason.
    fn four_host_banks() -> Vec<ComponentSpec> {
        [
            ("host-appl", 2u8, "platform.img", "appl"),
            ("host-ifs", 6, "ifs.img", "ifs"),
            ("host-core", 7, "qnx-os.img", "core"),
            ("host-etc", 8, "etc.img", "etc"),
        ]
        .into_iter()
        .map(|(id, slot, file, dev)| {
            let mut spec = spec_on_slot(id, slot);
            spec.component_type = "hpc".into();
            spec.activator = Some("host-bank".into());
            spec.parts = vec![PartSpec {
                name: file.into(),
                a: format!("/dev/hostA-{dev}"),
                b: format!("/dev/hostB-{dev}"),
            }];
            spec
        })
        .collect()
    }

    #[test]
    fn the_four_bank_host_shape_is_legal() {
        validate_specs(&four_host_banks(), 10).expect("four banks on four slots is the point");
        // And the empty set is legal — a profile that declares nothing is a
        // deployment decision, not a config error.
        assert!(validate_specs(&[], 10).is_ok());
    }

    /// The per-component half is not re-implemented here: `validate_specs` calls
    /// [`validate_parts`], so there is one message for a malformed part list
    /// wherever it is caught.
    #[test]
    fn validate_specs_delegates_the_per_component_part_checks() {
        let mut specs = four_host_banks();
        specs[1].parts.push(PartSpec {
            name: "ifs.img".into(),
            a: "/dev/hostA-spare".into(),
            b: "/dev/hostB-spare".into(),
        });
        assert_eq!(
            validate_specs(&specs, 10).unwrap_err(),
            "component 'host-ifs' declares part 'ifs.img' twice"
        );
    }

    /// `build_component` warned about an unbuildable `type:` and dropped the
    /// component; the config parser now refuses it, with the SAME text, before
    /// anything is wired.
    #[test]
    fn validate_specs_refuses_a_type_the_factory_cannot_build() {
        let mut specs = four_host_banks();
        specs[3].component_type = "boot_image".into();
        assert_eq!(
            validate_specs(&specs, 10).unwrap_err(),
            "unknown component type 'boot_image' for id 'host-etc'"
        );
        // The two must agree word for word — they are the same rule at two times.
        // (`err()`, not `unwrap_err()`: `BuiltComponent` holds trait objects and so
        // is not `Debug`.)
        assert_eq!(
            build_component(&specs[3], &ten_slot_deps()).err(),
            Some("unknown component type 'boot_image' for id 'host-etc'".to_string())
        );
    }

    /// Both `resolve_bank_set` refusals reach the config parser unchanged — a spec
    /// with no `slot:` and one still carrying the retired `bank_set:` name. This is
    /// why `validate_specs` resolves through it rather than reading `spec.slot`: one
    /// place decides a spec's slot.
    #[test]
    fn validate_specs_refuses_a_spec_whose_slot_cannot_be_resolved() {
        let mut specs = four_host_banks();
        specs[2].slot = None;
        assert_eq!(
            validate_specs(&specs, 10).unwrap_err(),
            "component 'host-core' has no slot — set slot: N (slot names were retired in v0.1.2)"
        );

        let mut specs = four_host_banks();
        specs[2].bank_set = Some("os".into());
        assert_eq!(
            validate_specs(&specs, 10).unwrap_err(),
            "component 'host-core' sets bank_set 'os' — slot names were retired in v0.1.2, \
             set slot: N"
        );
    }

    /// The bound that used to be checked only once the NV store was open, where
    /// [`check_slot_in_range`] made `build_component` drop the component: the
    /// registry came up without it and a declared bank simply was not there.
    #[test]
    fn validate_specs_refuses_a_slot_the_profile_cannot_address() {
        let specs = four_host_banks();
        assert_eq!(
            validate_specs(&specs, 8).unwrap_err(),
            "component 'host-etc' declares slot 8, but only 8 slots exist (0..8) — it \
             would be DROPPED silently at startup; raise the slot count or fix the slot"
        );
        // The last slot the profile owns is fine; one past it is not.
        assert!(validate_specs(&specs, 9).is_ok());
    }

    /// One slot is one A/B selection and one `BankBootState`. Two components on it
    /// flip together and roll back together, with nothing at runtime to say so —
    /// unaddressable while every component had its own slot by construction, and the
    /// obvious copy-paste once a profile hand-assigns four host slots in a row.
    #[test]
    fn two_components_may_not_share_a_slot() {
        let mut specs = four_host_banks();
        specs[2].slot = Some(6);
        assert_eq!(
            validate_specs(&specs, 10).unwrap_err(),
            "components 'host-ifs' and 'host-core' both declare slot 6 — one slot is \
             one A/B selection, so they would flip and roll back together"
        );
    }

    /// The cross-component half of the device check `validate_parts` cannot see:
    /// two independent update transactions streaming to one partition — and, where a
    /// platform derives its factory-reset device list from `parts:`, a partition that
    /// is at once a wipe target and a protected bank.
    #[test]
    fn two_components_may_not_share_a_partition_device() {
        let mut specs = four_host_banks();
        specs[3].parts[0].a = "/dev/hostB-core".into();
        assert_eq!(
            validate_specs(&specs, 10).unwrap_err(),
            "components 'host-core' and 'host-etc' both declare device /dev/hostB-core \
             — two banks cannot share a partition"
        );
    }
}
