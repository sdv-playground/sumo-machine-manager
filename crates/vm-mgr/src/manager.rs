//! VM lifecycle manager — owns runners + per-VM device handles.
//!
//! `VmManager` opens `HeartbeatDevice` + `PowerCommandDevice` channels
//! when a VM starts and drops them when it stops. The lifetime is tied
//! to the VM process because the qvm-shmem transport's libhyp handles
//! belong to a specific qvm process — when qvm restarts (e.g. after an
//! ECU reset), the host must release its old handle and attach to the
//! fresh region the new qvm registers. For transports whose backing
//! state is independent of the VM process (HTTP, ivshmem files, mem),
//! `DeviceTransport::release_vm` is a no-op so this lifecycle is
//! cheap.
//!
//! Runners are thin wrappers around the VM process (qvm / qemu / dummy)
//! — they no longer construct their own shmem regions or sensor sims.
//! All host-side device I/O flows through `DeviceChannel`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vm_devices::clock::{system::SystemClock, Clock};
use vm_devices::heartbeat::{GuestState, HeartbeatDevice, HEARTBEAT_WIRE_SIZE};
use vm_devices::power::{PowerCommand, PowerCommandDevice, POWER_WIRE_SIZE};
use vm_devices::regs::time as vtime_regs;
use vm_devices::time::{TimeDevice, TIME_DEFAULT_INTERVAL};
use vm_devices::transport::DeviceTransport;

use crate::config::{BackendType, Bank, VmBankConfig, VmDefinition, VmServiceConfig};
use crate::health_status::{ExpectedBy, ExpectedState, HealthDetail, HealthStatus, Lifecycle};
use crate::runner::dummy::DummyRunner;
#[cfg(target_os = "linux")]
use crate::runner::qemu::QemuRunner;
use crate::runner::qnx::QnxRunner;
use crate::runner::{RunnerError, VmHandle, VmRunner};

/// How long a stale heartbeat is tolerated before declaring `Unhealthy`.
const HEARTBEAT_STALE_AFTER: Duration = Duration::from_secs(5);

/// Information about a single VM for API responses.
pub struct VmInfo {
    pub name: String,
    pub status: HealthStatus,
    pub pid: Option<u32>,
    pub backend: BackendType,
    /// What this VM is *supposed* to be doing. `status` alone can't say
    /// whether `stopped` is a fault; the pair can.
    pub expected: ExpectedState,
}

/// Per-VM liveness tracker: detects the heartbeat seq counter standing still.
struct HeartbeatLiveness {
    last_seq: Option<u32>,
    last_seq_change: Option<Instant>,
}

impl HeartbeatLiveness {
    fn new() -> Self {
        Self {
            last_seq: None,
            last_seq_change: None,
        }
    }

    /// Update tracker with a freshly read seq. Returns `true` if the
    /// heartbeat is stale (seq hasn't changed within the configured window).
    fn observe(&mut self, seq: u32, now: Instant) -> bool {
        match self.last_seq {
            Some(prev) if prev == seq => self
                .last_seq_change
                .map(|when| now.duration_since(when) > HEARTBEAT_STALE_AFTER)
                .unwrap_or(false),
            _ => {
                self.last_seq = Some(seq);
                self.last_seq_change = Some(now);
                false
            }
        }
    }
}

struct ManagedVm {
    def: VmDefinition,
    runner: Box<dyn VmRunner>,
    handle: Option<VmHandle>,
    /// Guest → host heartbeat reader. `None` when no transport is
    /// configured or VM has no `health` device.
    heartbeat: Option<HeartbeatDevice>,
    /// Host → guest power command sender (shutdown / reboot / suspend).
    /// Same condition as `heartbeat`.
    power: Option<PowerCommandDevice>,
    /// Host → guest time-register publisher. Holds a background writer
    /// thread; dropped when the VM stops. `None` when no transport is
    /// configured or VM has no `time` device.
    time: Option<TimeDevice>,
    /// Liveness state for the heartbeat seq counter.
    liveness: HeartbeatLiveness,
    /// Bank and manager-local generation bound to the currently running
    /// process. Set only after runner.start succeeds and cleared on every stop.
    runtime_identity: Option<VmRuntimeIdentity>,
    /// Observed lifecycle: which status this VM holds, since when, and why.
    /// In-RAM only — see [`Lifecycle`].
    lifecycle: Lifecycle,
}

pub struct VmManager {
    vms: BTreeMap<String, ManagedVm>,
    /// Used by `start_vm` to (re-)open device channels and by
    /// `finalize_stop` to release per-VM state — the qvm-shmem path
    /// in particular needs the cached Region dropped before the next
    /// qvm spawn, otherwise the host reads stale memory from the
    /// previous qvm process.
    device_transport: Option<Arc<dyn DeviceTransport>>,
    /// Time source published into per-VM TimeDevice channels. Defaults to
    /// `SystemClock` (host CLOCK_MONOTONIC + CLOCK_REALTIME). Override
    /// via `with_clock` — the host selects gPTP / simulation per its
    /// startup config.
    clock_source: Arc<dyn Clock>,
    /// Optional live safe-time floor (UNIX seconds), published into each VM's
    /// vtime `min_wall_ns` so guests discipline their clock to the host's proven
    /// lower bound on real time (docs/design/safe-time-floor.md). `None` publishes
    /// 0 (no floor). Shared cell — the host ratchets it as it accepts signed material.
    time_floor: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// Optional pre-launch verification hook. Called from `start_vm`
    /// with `(vm_name, bank_dir)` AFTER per-bank config is loaded but
    /// BEFORE the runner spawns devb-loopback / qvm. Returning `Err`
    /// fails the start; the resolved bank dir is the selector-chosen
    /// `base/bank_{a,b}` (the same dir `start_vm` is about to launch),
    /// so the gate verifies the exact content about to boot — and verify
    /// + launch agree on the bank by construction.
    ///
    /// Owned by the host because the verify itself needs NV +
    /// HsmProvider, which vm-service doesn't depend on. Default is
    /// `None` (no gate; same behavior as before this was added).
    pre_launch_verify: Option<PreLaunchVerify>,
    /// Optional administrative-state gate. Called from `start_vm` with the VM
    /// name BEFORE any side effect (and before the pre-launch verify);
    /// returning `Err(reason)` refuses the launch with
    /// [`ManagerError::AdminDisabled`]. THE start choke point for
    /// per-component administrative disable: autostart, `ensure_vm_running`,
    /// and post-reset relaunch all converge here. Owned by the host because
    /// the admin state is derived from the serving bank's signed IVD sentinel
    /// record, and checking that signature needs the HSM vm-service doesn't
    /// depend on. Default `None` (no gate).
    admin_gate: Option<AdminGate>,
    /// Optional notification emitted after a process has started successfully.
    post_launch: Option<PostLaunchHook>,
    next_launch_generation: u64,
}

/// Why the pre-launch verify refused. The two arms are different HTTP answers and
/// different intents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreLaunchRefusal {
    /// The bank's signed record is the administrative-disable sentinel: operator
    /// intent, 409, `expect(Stopped, AdminDisable)` — recorded exactly as the
    /// admin gate records it ([`ManagerError::AdminDisabled`]).
    AdminDisabled(String),
    /// Integrity failure (signature, pins, re-hash): 403,
    /// [`ManagerError::VerifyRefused`].
    Verify(String),
}

/// Closure type for [`VmManager::with_pre_launch_verify`].
///
/// Args: `(vm_name, bank_dir)`. Returns `Ok(())` to allow the launch,
/// `Err(refusal)` to refuse it — [`PreLaunchRefusal`] says which refusal. The
/// closure is expected to log its own outcome (timing, sig status, gen) —
/// `start_vm` only adds a thin failure breadcrumb on its end.
pub type PreLaunchVerify =
    Arc<dyn Fn(&str, &std::path::Path) -> Result<(), PreLaunchRefusal> + Send + Sync>;

/// Closure type for [`VmManager::with_admin_gate`].
///
/// Arg: the VM name. Returns `Ok(())` to allow the start, `Err(reason)` to
/// refuse it as administratively disabled (mapped to
/// [`ManagerError::AdminDisabled`] → HTTP 409). Consulted synchronously and
/// often (every start attempt) — implementations should be cheap: the state is
/// derived from the serving bank's signed IVD sentinel record, one signature
/// check and no re-hash of the bank.
pub type AdminGate = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Identity of one successfully launched VM process lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmRuntimeIdentity {
    pub bank: Bank,
    pub generation: u64,
}

/// Closure called after a VM process starts and its runtime identity is stored.
pub type PostLaunchHook = Arc<dyn Fn(&str, VmRuntimeIdentity) + Send + Sync>;

/// Returned by `initiate_stop` — carries enough info to wait for exit
/// without holding the manager lock.
pub struct StopHandle {
    #[allow(dead_code)]
    pub name: String,
    pub pid: Option<u32>,
    pub timeout_secs: u64,
    exit_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl StopHandle {
    /// Wait for this VM to exit without holding the manager lock.
    pub fn wait_for_exit(&self) -> bool {
        self.pid.is_none_or(|pid| {
            wait_for_exit_with_probe(pid, self.timeout_secs, self.exit_probe.as_ref())
        })
    }

    fn has_exited(&self) -> bool {
        self.pid
            .is_none_or(|pid| has_exited(pid, self.exit_probe.as_ref()))
    }
}

/// Wait for a process to exit, polling with a timeout. No locks held.
/// Returns `true` if the process exited within the timeout, `false`
/// on timeout (caller is expected to force-kill in that case).
pub fn wait_for_exit(pid: u32, timeout_secs: u64) -> bool {
    wait_for_exit_with_probe(pid, timeout_secs, None)
}

fn wait_for_exit_with_probe(
    pid: u32,
    timeout_secs: u64,
    probe: Option<&Arc<dyn Fn() -> bool + Send + Sync>>,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if has_exited(pid, probe) {
            return true; // process gone
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    tracing::warn!("pid {pid} did not exit within {timeout_secs}s — will force-kill");
    false
}

fn has_exited(pid: u32, probe: Option<&Arc<dyn Fn() -> bool + Send + Sync>>) -> bool {
    probe.map_or_else(
        || unsafe { libc::kill(pid as i32, 0) != 0 },
        |probe| probe(),
    )
}

#[derive(Debug)]
pub enum ManagerError {
    NotFound(String),
    AlreadyRunning(String),
    NotRunning(String),
    Runner(RunnerError),
    /// Pre-launch IVD verify refused the bank (fail-closed): the HSM
    /// signature, install-gen, committed floor, or a file re-hash didn't
    /// match the signed manifest. Carries the verify hook's message.
    VerifyRefused(String),
    /// The admin gate or the pre-launch verify refused the start: the VM is
    /// administratively disabled (operator intent derived from the serving
    /// bank's signed IVD sentinel record, not a content problem). Carries the
    /// refusing hook's reason. Mapped to HTTP 409 — transient by design:
    /// re-enable by flashing the component and retry.
    AdminDisabled(String),
}

impl std::fmt::Display for ManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManagerError::NotFound(name) => write!(f, "VM not found: {name}"),
            ManagerError::AlreadyRunning(name) => write!(f, "VM already running: {name}"),
            ManagerError::NotRunning(name) => write!(f, "VM not running: {name}"),
            ManagerError::Runner(e) => write!(f, "runner error: {e}"),
            ManagerError::AdminDisabled(msg) => {
                write!(f, "VM is administratively disabled: {msg}")
            }
            ManagerError::VerifyRefused(msg) => {
                write!(f, "pre-launch verify refused launch: {msg}")
            }
        }
    }
}

impl From<RunnerError> for ManagerError {
    fn from(e: RunnerError) -> Self {
        ManagerError::Runner(e)
    }
}

// `with_clock` and `with_pre_launch_verify` are called by the host machine manager
// at startup; vm-service's own binary doesn't invoke them, so its
// dead-code pass flags them. Suppress here rather than on each method.
#[allow(dead_code)]
impl VmManager {
    /// Construct a manager from config alone. Builds the configured
    /// `DeviceTransport` internally (via `transport_setup::build_device_transport`)
    /// so callers — vm-service's main, the host's embedding — don't have
    /// to plumb transport details through their own argument lists.
    /// Async because the HTTP transport variant binds + spawns its server
    /// during construction.
    pub async fn new(config: VmServiceConfig) -> Self {
        let device_transport_cfg = config.device_transport.clone();
        let device_transport =
            crate::transport_setup::build_device_transport(device_transport_cfg).await;
        Self::with_device_transport(config, device_transport)
    }

    /// Construct with an explicit `DeviceTransport`. Tests use this to
    /// inject a `MemTransport`; production code should prefer `new` so
    /// the configured transport is built consistently across callers.
    pub fn with_device_transport(
        config: VmServiceConfig,
        device_transport: Option<Arc<dyn DeviceTransport>>,
    ) -> Self {
        let mut vms = BTreeMap::new();

        for (name, def) in config.vms {
            let runner: Box<dyn VmRunner> = match def.backend {
                #[cfg(target_os = "linux")]
                BackendType::Qemu => {
                    let mut r = QemuRunner::new();
                    if let Some(ref sim_dir) = def.sim_dir {
                        r = r.ivshmem_bin(if sim_dir.join("ivshmem-server").exists() {
                            sim_dir.join("ivshmem-server")
                        } else {
                            "ivshmem-server".into()
                        });
                    }
                    Box::new(r)
                }
                #[cfg(not(target_os = "linux"))]
                BackendType::Qemu => {
                    tracing::warn!("QEMU backend not available on this platform, using dummy");
                    Box::new(DummyRunner::new())
                }
                BackendType::Qnx => Box::new(QnxRunner::new()),
                #[cfg(feature = "process")]
                BackendType::Process => Box::new(crate::runner::process::ProcessRunner::new()),
                BackendType::Dummy => Box::new(DummyRunner::new()),
            };

            // Channels are opened lazily in `start_vm` so their lifetime
            // matches the VM process — see module docs.
            vms.insert(
                name,
                ManagedVm {
                    def,
                    runner,
                    handle: None,
                    heartbeat: None,
                    power: None,
                    time: None,
                    liveness: HeartbeatLiveness::new(),
                    runtime_identity: None,
                    lifecycle: Lifecycle::default(),
                },
            );
        }

        Self {
            vms,
            device_transport,
            clock_source: Arc::new(SystemClock::new()),
            time_floor: None,
            pre_launch_verify: None,
            admin_gate: None,
            post_launch: None,
            next_launch_generation: 0,
        }
    }

    /// Override the clock source used when publishing vtime registers.
    /// Default is `SystemClock`. The host calls this with `GptpClock`
    /// or `SimulationClock` based on its startup `time:` config.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock_source = clock;
        self
    }

    /// Share the live safe-time floor cell — published into each VM's vtime
    /// `min_wall_ns` so guests inherit the host's proven lower bound on real time.
    pub fn with_time_floor(mut self, floor: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.time_floor = Some(floor);
        self
    }

    /// Install a closure called from `start_vm` after the per-bank
    /// config is loaded but before the runner spawns anything. Lets
    /// the host plug in IVD verify (NV + HSM live in the host, not
    /// here) without vm-service taking a crypto dependency.
    pub fn with_pre_launch_verify(mut self, hook: PreLaunchVerify) -> Self {
        self.pre_launch_verify = Some(hook);
        self
    }

    /// Install the administrative-state gate, consulted at the very top of
    /// `start_vm` (before any side effect, and before the pre-launch verify).
    /// Lets the host plug in the admin state — derived from the serving bank's
    /// signed IVD sentinel record — without vm-service taking an HSM
    /// dependency; the same injection shape as [`Self::with_pre_launch_verify`].
    pub fn with_admin_gate(mut self, hook: AdminGate) -> Self {
        self.admin_gate = Some(hook);
        self
    }

    /// Install a notification for every successful VM process launch.
    pub fn with_post_launch(mut self, hook: PostLaunchHook) -> Self {
        self.post_launch = Some(hook);
        self
    }

    /// Consult the admin gate for `name` without starting anything. Used by
    /// the HTTP layer as a synchronous pre-check so the caller of
    /// `POST /vms/{name}/start` gets the 409 on the request instead of a
    /// background-task log line ([`start_vm`] re-checks — this is the
    /// caller-visible surface, not the enforcement point).
    pub fn check_admin_gate(&self, name: &str) -> Result<(), ManagerError> {
        match &self.admin_gate {
            Some(gate) => gate(name).map_err(ManagerError::AdminDisabled),
            None => Ok(()),
        }
    }

    /// Set which A/B bank a VM launches from. The host calls this with the
    /// boot selector's `active_bank` for the VM's set right before `start_vm`,
    /// so the launch resolves `base/bank_{a,b}` by enum instead of following
    /// the `current` symlink. `Some(bank)` selects; `None` marks the VM as
    /// having no active bank (`start_vm` then skips the launch). Unknown VM
    /// names are a no-op `NotFound` — the host logs and moves on.
    pub fn set_vm_bank(&mut self, name: &str, bank: Option<Bank>) -> Result<(), ManagerError> {
        let vm = self
            .vms
            .get_mut(name)
            .ok_or_else(|| ManagerError::NotFound(name.to_string()))?;
        vm.def.bank = bank;
        Ok(())
    }

    /// Read the bank and generation bound to the currently running process.
    pub fn runtime_identity(&self, name: &str) -> Option<VmRuntimeIdentity> {
        self.vms.get(name).and_then(|vm| vm.runtime_identity)
    }

    #[cfg(test)]
    pub fn vm_bank(&self, name: &str) -> Option<Bank> {
        self.vms.get(name).and_then(|vm| vm.def.bank)
    }

    pub fn start_vm(&mut self, name: &str) -> Result<(), ManagerError> {
        self.start_vm_with_source(name, ExpectedBy::Unspecified)
    }

    /// Record that `name` is expected to be running, without starting it.
    ///
    /// For callers that stop-then-start out of band (`ensure_vm_running`'s
    /// restart path): the stop is synchronous while the start happens later in
    /// a spawned task, so without stamping the intent up front a poller
    /// observes `stopped` + intent `stopped` and reads a *settled* stop in the
    /// middle of a relaunch. Unknown names are ignored — this only annotates.
    pub fn note_expected_running(&mut self, name: &str, by: ExpectedBy) {
        if let Some(vm) = self.vms.get_mut(name) {
            vm.lifecycle.expect(ExpectedState::Running, by);
        }
    }

    /// `start_vm` plus the provenance of the decision, recorded on the intent
    /// axis. `start_vm` delegates here with [`ExpectedBy::Unspecified`].
    pub fn start_vm_with_source(&mut self, name: &str, by: ExpectedBy) -> Result<(), ManagerError> {
        // Admin gate — THE start choke point for per-component administrative
        // disable. Checked before ANY side effect (channel teardown, bank
        // resolution) and before the pre-launch verify: a disabled VM is
        // never launched, whoever the caller is (HTTP start/restart, host
        // autostart loop, post-reset relaunch). Distinct from VerifyRefused:
        // this is persisted operator intent (409, re-enable and retry), not a
        // content integrity failure (403).
        if let Some(ref gate) = self.admin_gate {
            if let Err(reason) = gate(name) {
                tracing::info!(
                    vm = name,
                    %reason,
                    "admin gate refused start — VM is administratively disabled"
                );
                // The refusal arm does its OWN lookup rather than hoisting the
                // one below: the gate must stay ahead of it, or an
                // unknown-and-disabled name would answer `NotFound` (404)
                // where it answers `AdminDisabled` (409) today.
                if let Some(vm) = self.vms.get_mut(name) {
                    vm.lifecycle
                        .expect(ExpectedState::Stopped, ExpectedBy::AdminDisable);
                }
                return Err(ManagerError::AdminDisabled(reason));
            }
        }

        let vm = self
            .vms
            .get_mut(name)
            .ok_or_else(|| ManagerError::NotFound(name.to_string()))?;

        // Someone asked for this VM to run. Every exit below this line keeps
        // that expectation — a refused launch is a divergence, not a new
        // intent. Recorded here rather than derived from config at read time:
        // `auto_start` is a trigger acted on outside this crate, so a
        // config-derived intent would claim a decision nobody made.
        vm.lifecycle.expect(ExpectedState::Running, by);

        if vm.handle.is_some() {
            // Check if still actually running
            if let Some(ref handle) = vm.handle {
                if vm.runner.is_running(handle) {
                    return Err(ManagerError::AlreadyRunning(name.to_string()));
                }
            }
            // Was running but exited — clean up
            vm.runner.cleanup();
            vm.handle = None;
            vm.runtime_identity = None;
        }

        // Defense in depth: drop any device channels left from a previous
        // qvm process. finalize_stop is the canonical release path, but
        // covering this here protects against asymmetric stop paths
        // (process crashed, started without going through stop_vm).
        vm.heartbeat = None;
        vm.power = None;
        vm.time = None; // Drop signals the writer thread to exit on next tick.
        if let Some(ref tx) = self.device_transport {
            tx.release_vm(name);
        }

        // Reset liveness so a stale-from-prior-boot reading doesn't carry over.
        vm.liveness = HeartbeatLiveness::new();

        // Resolve the bank to launch from the explicit `bank` enum the host
        // set from the boot selector — NOT by following the `current` symlink.
        // `None` means this VM has no active bank (unprovisioned / nothing
        // selected); skip the launch loudly rather than crashing or guessing.
        let Some(bank) = vm.def.bank else {
            tracing::warn!(
                vm = name,
                base_dir = %vm.def.bank_base_dir().display(),
                "no active bank selected for VM — skipping launch (boot selector \
                 has no selection for this set)"
            );
            // Not a failure: there is no code to run, so nothing failed. An
            // observer needs the reason to tell this apart from a crash — the
            // remedy is a flash, not a retry.
            //
            // The expectation stays `Running` on purpose. "Someone asked me to
            // run this and there is no code to run" is a provisioning gap, not
            // an intended state; recording `Stopped` here would launder it into
            // "as intended" and hide the one case the intent axis exists to
            // expose. This is the primary `diverged` producer.
            vm.lifecycle.note("no active bank selected", false);
            return Ok(());
        };
        let bank_dir = vm.def.resolved_bank_dir(bank);
        tracing::info!(
            vm = name,
            ?bank,
            bank_dir = %bank_dir.display(),
            "launching bank from boot selector"
        );

        // Read per-bank config if available. `image_dir` is rewritten to the
        // selector-resolved bank dir so the per-bank `vm-config.yaml`, kernel,
        // rootfs, and partitions all resolve against the bank we actually boot.
        let mut base_def = vm.def.clone();
        base_def.image_dir = bank_dir.clone();
        let effective_def = match VmBankConfig::from_dir(&bank_dir) {
            Some(bank_config) => {
                tracing::info!(
                    "loaded per-bank config for {name} from {}/vm-config.yaml",
                    bank_dir.display()
                );
                base_def.with_bank_overrides(&bank_config)
            }
            None => base_def,
        };

        // Release any resources from a previous lifetime that would
        // block the pre-launch verify (devb-loopback holding rootfs.img
        // open → EBUSY on read). No-op for runners without per-VM
        // host-side state; QnxRunner slays orphan qvm + loopback here.
        vm.runner.prepare_for_launch(name, &effective_def);

        // Don't start if boot images are missing (e.g. first boot before
        // provisioning). Checked BEFORE the verify gate: a selected-but-unflashed
        // bank defers gracefully here rather than tripping the fail-closed verify
        // below with a "refused" — a missing kernel boots no code, so there is
        // nothing to attest.
        if let Some(kernel) = effective_def.kernel_path() {
            if !kernel.exists() {
                tracing::warn!(
                    "VM {name}: kernel not found: {} — deferring start",
                    kernel.display()
                );
                vm.lifecycle
                    .note(format!("kernel not found: {}", kernel.display()), true);
                return Err(ManagerError::Runner(crate::runner::RunnerError::Config(
                    format!("kernel not found: {}", kernel.display()),
                )));
            }
        }

        // Pre-launch verify gate — the host installs this to run IVD verify
        // against the selector-chosen bank dir (now in `effective_def.image_dir`).
        // The hook owns its own per-call logging (timing, gen, sig status).
        //
        // FAIL-CLOSED: a bank that doesn't verify does NOT launch. This is the
        // guest secure-boot gate — it's what protects the signed verity-cmdline
        // root-hash, kernel, and qvm.conf (dm-verity can't; that root hash is its
        // input). Log-only used to be forced by a mutable autosd guest whose
        // rootfs.img was remounted r/w at boot and drifted from the manifest on the
        // 2nd boot; the immutable dm-verity guest (guest-autosd-rootfs) keeps the
        // root read-only at the block layer, so the re-hash stays stable and the
        // gate can refuse. No opt-out — an unverified bank is never launched
        // (tasks/launch-time-verify-mutable-rootfs.md).
        if let Some(ref verify) = self.pre_launch_verify {
            let started = Instant::now();
            match verify(name, &effective_def.image_dir) {
                Ok(()) => {
                    tracing::info!(
                        vm = name,
                        bank_dir = %effective_def.image_dir.display(),
                        verify_ms = started.elapsed().as_millis() as u64,
                        "pre-launch verify OK",
                    );
                }
                Err(PreLaunchRefusal::AdminDisabled(reason)) => {
                    tracing::info!(
                        vm = name,
                        bank_dir = %effective_def.image_dir.display(),
                        verify_ms = started.elapsed().as_millis() as u64,
                        %reason,
                        "pre-launch verify refused start — VM is administratively disabled",
                    );
                    // Operator intent, not an integrity failure: recorded exactly
                    // as the admin gate records it, overriding the `Running`
                    // expectation stamped above.
                    vm.lifecycle
                        .expect(ExpectedState::Stopped, ExpectedBy::AdminDisable);
                    return Err(ManagerError::AdminDisabled(reason));
                }
                Err(PreLaunchRefusal::Verify(e)) => {
                    tracing::error!(
                        vm = name,
                        bank_dir = %effective_def.image_dir.display(),
                        verify_ms = started.elapsed().as_millis() as u64,
                        error = %e,
                        "pre-launch verify FAILED — refusing to launch (fail-closed)",
                    );
                    // The single most important reason to publish: the guest is
                    // down because its bank does not verify. Nothing about
                    // waiting longer will fix it, and an orchestrator that
                    // could only see `stopped` had no way to know that.
                    vm.lifecycle
                        .note(format!("pre-launch verify failed: {e}"), true);
                    return Err(ManagerError::VerifyRefused(e));
                }
            }
        }

        // Open device channels for the new VM lifetime. This must happen
        // BEFORE runner.start spawns qvm — qvm-shmem regions are
        // host-registered (via libhyp factory) and qvm attaches to the
        // existing region by name. For ivshmem-file transports the file
        // must exist before QEMU mmaps it. Both are satisfied by opening
        // here.
        let has_health = effective_def
            .devices
            .iter()
            .any(|d| matches!(d, crate::config::DeviceConfig::Health { .. }));
        if has_health {
            if let Some(ref tx) = self.device_transport {
                match (
                    tx.open_channel(name, "heartbeat", "data", HEARTBEAT_WIRE_SIZE),
                    tx.open_channel(name, "power", "cmd", POWER_WIRE_SIZE),
                ) {
                    (Ok(hb_ch), Ok(pw_ch)) => {
                        vm.heartbeat = Some(HeartbeatDevice::new(hb_ch));
                        vm.power = Some(PowerCommandDevice::new(pw_ch));
                    }
                    (hb_res, pw_res) => {
                        if let Err(e) = hb_res {
                            tracing::warn!("VM {name}: heartbeat channel open failed: {e}");
                        }
                        if let Err(e) = pw_res {
                            tracing::warn!("VM {name}: power channel open failed: {e}");
                        }
                    }
                }
            } else {
                tracing::warn!(
                    "VM {name}: health device declared but no device_transport configured \
                     — heartbeat unavailable"
                );
            }
        }

        // Time device — host periodically writes vtime registers into a
        // shared region; guest's vtime driver reads them and disciplines
        // local CLOCK_REALTIME. Two channels:
        //   * regs   — host→guest. host writes VtimeRegs, guest reads.
        //   * adjust — bidirectional. guest writes TIME_ADJUST cmds
        //              (status=PENDING); host reads cmd, applies it,
        //              writes back the same buffer with status updated;
        //              guest polls until status changes.
        // For qvm-shmem the same transport returns the same channel
        // object for both triples (peer-slot routing handles direction
        // via offsets), and TimeDevice's writer detects the Arc::ptr_eq
        // case and emits a single combined write. For HTTP the two
        // triples resolve to two distinct endpoints under
        // /vm/{vm}/dev/time/{ch}.
        let has_time = effective_def
            .devices
            .iter()
            .any(|d| matches!(d, crate::config::DeviceConfig::Time { .. }));
        if has_time {
            if let Some(ref tx) = self.device_transport {
                let regs_ch = tx.open_channel(name, "time", "regs", vtime_regs::REGION_SIZE);
                let adjust_ch = tx.open_channel(name, "time", "adjust", vtime_regs::REGION_SIZE);
                match (regs_ch, adjust_ch) {
                    (Ok(regs), Ok(adjust)) => {
                        vm.time = Some(TimeDevice::with_split_channels_and_floor(
                            regs,
                            adjust,
                            self.clock_source.clone(),
                            TIME_DEFAULT_INTERVAL,
                            self.time_floor.clone(),
                        ));
                        tracing::info!("VM {name}: vtime publisher started");
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        tracing::warn!("VM {name}: time channel open failed: {e}");
                    }
                }
            } else {
                tracing::warn!(
                    "VM {name}: time device declared but no device_transport configured \
                     — vtime unavailable"
                );
            }
        }

        let handle = match vm.runner.start(name, &effective_def) {
            Ok(h) => h,
            Err(e) => {
                vm.lifecycle.note(format!("launch failed: {e}"), true);
                return Err(e.into());
            }
        };
        tracing::info!("started VM {name} (pid: {:?})", handle.pid);
        vm.lifecycle.note_started();
        vm.handle = Some(handle);
        self.next_launch_generation = self.next_launch_generation.wrapping_add(1);
        let identity = VmRuntimeIdentity {
            bank,
            generation: self.next_launch_generation,
        };
        vm.runtime_identity = Some(identity);
        if let Some(ref post_launch) = self.post_launch {
            post_launch(name, identity);
        }
        Ok(())
    }

    /// Signal a VM to stop. Returns the PID and timeout for the caller to
    /// wait on *without* holding the manager lock. Call `finalize_stop` after.
    pub fn initiate_stop(&mut self, name: &str) -> Result<StopHandle, ManagerError> {
        self.initiate_stop_with_source(name, ExpectedBy::StopApi)
    }

    /// `initiate_stop` plus the provenance of the decision, recorded on the
    /// intent axis. `initiate_stop` delegates here with [`ExpectedBy::StopApi`].
    pub fn initiate_stop_with_source(
        &mut self,
        name: &str,
        by: ExpectedBy,
    ) -> Result<StopHandle, ManagerError> {
        let vm = self
            .vms
            .get_mut(name)
            .ok_or_else(|| ManagerError::NotFound(name.to_string()))?;

        // NOTE the stop request only when there is something to stop. A VM that
        // is already down keeps whatever reason put it there — and, since
        // `note_stop_requested` is also what records the `Stopped` intent,
        // whatever expectation put it there. `stop_all_for_reboot` calls this
        // for EVERY VM, and a guest that was refused a launch (bank failed to
        // verify) must not have either erased by the reboot sweep.
        let handle = vm
            .handle
            .as_ref()
            .ok_or_else(|| ManagerError::NotRunning(name.to_string()))?;

        if !vm.runner.is_running(handle) {
            // Already gone. The operator asked for a stop and the VM is
            // stopped — the outcome is intended even if the exit wasn't.
            vm.lifecycle.note_stop_requested(by);
            vm.runner.cleanup();
            vm.handle = None;
            vm.runtime_identity = None;
            return Ok(StopHandle {
                name: name.to_string(),
                pid: None,
                timeout_secs: 0,
                exit_probe: None,
            });
        }

        // A graceful stop releases the manager lock while waiting for process
        // exit. Invalidate the launch identity before that window so no
        // post-launch observer can witness a process whose shutdown has begun.
        vm.runtime_identity = None;
        // Same window, same reason: an observer polling health during the
        // graceful wait must read `shutting_down` → `stopped`, never `failed`.
        vm.lifecycle.note_stop_requested(by);

        // Send PowerCommand::Shutdown via the host→guest power channel.
        // If no power device exists (no transport configured / no health
        // device / qvm-shmem slot leak exhausted the libhyp pool), skip
        // the graceful wait and force-kill immediately.
        let timeout_secs = match vm.power.as_ref().map(|p| p.send(PowerCommand::Shutdown)) {
            Some(Ok(_seq)) => vm.def.shutdown_timeout_secs(),
            Some(Err(e)) => {
                tracing::warn!("VM {name}: failed to send shutdown command: {e} — force-kill");
                0
            }
            None => {
                // Used to silently default to 0 — operators looking at
                // a `timeout: 0s` line had no signal as to why. Make it
                // loud: this only happens when the power channel was
                // never opened (transport-less config) or got torn down
                // (qvm-shmem slot leak — see reference_qvm_shmem_slot_leak).
                tracing::warn!(
                    "VM {name}: no power channel — can't send Shutdown, will force-kill. \
                     If this is unexpected, check qvm-shmem slot leaks (reboot the host)."
                );
                0
            }
        };

        let pid = handle.pid;
        let exit_probe = vm.runner.exit_probe();
        tracing::info!("signalled shutdown for VM {name} (pid: {pid:?}, timeout: {timeout_secs}s)");

        Ok(StopHandle {
            name: name.to_string(),
            pid,
            timeout_secs,
            exit_probe,
        })
    }

    /// Finalize stop: force-kill if still running, clean up resources.
    /// Call after waiting for the process to exit (outside the lock).
    pub fn finalize_stop(&mut self, name: &str) {
        if let Some(vm) = self.vms.get_mut(name) {
            if let Some(ref handle) = vm.handle {
                if vm.runner.is_running(handle) {
                    let _ = vm.runner.stop(handle);
                }
            }
            vm.runner.cleanup();
            vm.handle = None;
            vm.runtime_identity = None;

            // Drop the device channels — the VM process is gone, so any
            // libhyp Region handles bound to it are stale. Order matters:
            // ManagedVm holds Arcs, so its references must drop before
            // the transport's `release_vm` for the underlying Region to
            // fully release. All three clears are needed.
            vm.heartbeat = None;
            vm.power = None;
            vm.time = None; // Drop signals the writer thread to exit on next tick.
            if let Some(ref tx) = self.device_transport {
                tx.release_vm(name);
            }

            tracing::info!("stopped VM {name}");
        }
    }

    /// Blocking stop (for daemon shutdown and restart). Holds the lock
    /// for the full duration — only use when lock contention doesn't matter.
    pub fn stop_vm(&mut self, name: &str) -> Result<(), ManagerError> {
        let sh = self.initiate_stop(name)?;
        if sh.pid.is_some() {
            // finalize_stop force-kills on a timeout; the bool result is
            // informational (logged inside wait_for_exit on timeout).
            let _ = sh.wait_for_exit();
        }
        self.finalize_stop(name);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn restart_vm(&mut self, name: &str) -> Result<(), ManagerError> {
        // Stop if running (ignore NotRunning)
        match self.stop_vm(name) {
            Ok(()) | Err(ManagerError::NotRunning(_)) => {}
            Err(e) => return Err(e),
        }
        self.start_vm(name)
    }

    #[allow(dead_code)]
    pub fn health(&mut self, name: &str) -> Result<HealthStatus, ManagerError> {
        Ok(self.health_detail(name)?.status)
    }

    /// Compute current health from process state + most-recent heartbeat.
    pub fn health_detail(&mut self, name: &str) -> Result<HealthDetail, ManagerError> {
        let vm = self
            .vms
            .get_mut(name)
            .ok_or_else(|| ManagerError::NotFound(name.to_string()))?;

        Ok(read_health(vm))
    }

    /// All VMs, in name order — always the same order, so a caller that
    /// starts VMs one after the other from this list starts them in the
    /// same order every time.
    pub fn list(&mut self) -> Vec<VmInfo> {
        self.vms
            .iter_mut()
            .map(|(name, vm)| {
                let detail = read_health(vm);
                let pid = vm.handle.as_ref().and_then(|h| h.pid);
                VmInfo {
                    name: name.clone(),
                    status: detail.status,
                    // No pid for a down VM — `Failed` included. Reporting the
                    // pid of a process that already exited makes a UI show a
                    // live-looking tile for a guest that is gone.
                    pid: if detail.status.is_down() { None } else { pid },
                    backend: vm.def.backend,
                    expected: detail.expected,
                }
            })
            .collect()
    }

    /// Stop all running VMs (for graceful daemon shutdown).
    pub fn stop_all(&mut self) {
        let names: Vec<String> = self.vms.keys().cloned().collect();
        for name in names {
            if let Err(e) = self.stop_vm(&name) {
                tracing::warn!("failed to stop VM {name}: {e}");
            }
        }
    }

    /// Stop all running VMs for a REBOOT: signal graceful shutdown to every VM
    /// at once, then wait a SINGLE short overall deadline (`grace_secs`), then
    /// force-kill + clean up whatever's left. Unlike `stop_all` (which waits each
    /// VM's own `shutdown_timeout_secs`, up to ~60s EACH, sequentially — far too
    /// long for a reboot), this bounds the whole graceful phase so the reboot
    /// proceeds fast. The point is to unmount the guests' bank-image loopbacks (via
    /// each runner's cleanup) BEFORE the kernel reboot, so shutdown isn't left to
    /// tear down ~17 devb-loopback mounts (which it can't do in time → the reboot
    /// silently fails to fire). Best-effort: never blocks longer than `grace_secs`.
    pub fn stop_all_for_reboot(&mut self, grace_secs: u64) {
        let names: Vec<String> = self.vms.keys().cloned().collect();
        // 1. Signal graceful shutdown to ALL at once (parallel, not sequential).
        let mut stopping: Vec<StopHandle> = Vec::new();
        let mut force_now: Vec<String> = Vec::new();
        for name in &names {
            match self.initiate_stop_with_source(name, ExpectedBy::RebootSweep) {
                Ok(sh) => {
                    if sh.pid.is_some() {
                        if sh.timeout_secs == 0 {
                            force_now.push(name.clone());
                        } else {
                            stopping.push(sh);
                        }
                    }
                }
                Err(e) => tracing::warn!("VM {name}: initiate_stop for reboot failed: {e}"),
            }
        }
        // No shutdown command was sent for these VMs; waiting cannot help.
        for name in &force_now {
            self.finalize_stop(name);
        }
        // 2. One short overall deadline for ALL guests to exit gracefully.
        let deadline = Instant::now() + Duration::from_secs(grace_secs);
        while Instant::now() < deadline {
            stopping.retain(|sh| !sh.has_exited());
            if stopping.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if !stopping.is_empty() {
            let left: Vec<&str> = stopping.iter().map(|sh| sh.name.as_str()).collect();
            tracing::warn!(
                "reboot: VMs {left:?} didn't exit within {grace_secs}s — force-killing + reboot proceeds"
            );
        }
        // 3. Force-kill any survivors + clean up (unmounts bank loopbacks).
        for name in &names {
            if !force_now.contains(name) {
                self.finalize_stop(name);
            }
        }
    }
}

/// Compute current `HealthDetail`. Pulled out so `health_detail` and `list`
/// share one mapping and the same liveness-tracker mutation rules.
///
/// Two-part: [`observe_status`] derives the status from process state +
/// heartbeat (stateless), then the VM's [`Lifecycle`] stamps *since when* and
/// *why* onto it. Splitting them keeps the derivation testable and guarantees
/// every reported status carries its evidence.
fn read_health(vm: &mut ManagedVm) -> HealthDetail {
    let now = Instant::now();
    let (status, guest_state, hb_seq, boot_id) = observe_status(vm, now);
    let (for_ms, since_unix_secs) = vm.lifecycle.observe(status, now);
    HealthDetail {
        status,
        guest_state,
        hb_seq,
        boot_id,
        for_ms,
        since_unix_secs,
        // Only meaningful while it explains the current status. A `Running` VM
        // reporting "kernel not found" from two lifetimes ago would be worse
        // than no reason at all.
        reason: match status {
            HealthStatus::Stopped | HealthStatus::Failed => vm.lifecycle.reason(),
            _ => None,
        },
        // The second axis, published raw. This layer computes no verdict: the
        // pair (+ the two dwell clocks) is what an observer needs, and
        // `expected_for_ms` is the one `for_ms` cannot replace — `for_ms`
        // restarts on every OBSERVED transition, so a guest flapping
        // starting → failed → starting resets it and nobody can accumulate
        // "wrong for N ms". `min(for_ms, expected_for_ms)` is exactly the
        // divergence dwell.
        expected: vm.lifecycle.expected(),
        expected_by: vm.lifecycle.expected_by(),
        expected_for_ms: vm.lifecycle.expected_for_ms(now),
    }
}

/// Derive the coarse status plus the heartbeat observation that justifies it.
/// Mutates only the liveness tracker (its whole job is remembering the last
/// seq) — the lifecycle record is stamped by the caller.
fn observe_status(
    vm: &mut ManagedVm,
    now: Instant,
) -> (HealthStatus, Option<u32>, Option<u32>, Option<u32>) {
    // Process state takes precedence — a down VM has no live heartbeat.
    // `Failed` vs `Stopped` is not derivable from the process (there is no
    // process); it comes from whether anyone asked for this.
    let down = |vm: &ManagedVm| {
        let status = if vm.lifecycle.is_failed() {
            HealthStatus::Failed
        } else {
            HealthStatus::Stopped
        };
        (status, None, None, None)
    };

    let handle = match &vm.handle {
        Some(h) => h,
        None => return down(vm),
    };
    if !vm.runner.is_running(handle) {
        // The process is gone but the handle is still here: it exited on its
        // own. If nobody requested a stop, that is a fault — record it once so
        // it survives the handle being cleared by the next start/stop path.
        if !vm.lifecycle.stop_requested() && !vm.lifecycle.is_failed() {
            vm.lifecycle
                .note("process exited without a stop request", true);
        }
        return down(vm);
    }

    // No heartbeat device wired up — the process is up and that is ALL we
    // know. Reported `Running` before, which was a guess: process liveness
    // says nothing about whether the guest reached userspace.
    let Some(ref hb_dev) = vm.heartbeat else {
        return (HealthStatus::Unknown, None, None, None);
    };

    // Read heartbeat. None = guest hasn't written yet, or wire is bad.
    let Some(hb) = hb_dev.read() else {
        return (HealthStatus::Starting, None, None, None);
    };

    let stale = vm.liveness.observe(hb.seq, now);
    let status = if stale {
        HealthStatus::Unhealthy
    } else {
        match hb.state {
            GuestState::Booting => HealthStatus::Starting,
            GuestState::Running => HealthStatus::Running,
            GuestState::Degraded => HealthStatus::Unhealthy,
            GuestState::ShuttingDown => HealthStatus::ShuttingDown,
        }
    };

    (
        status,
        Some(hb.state as u32),
        Some(hb.seq),
        Some(hb.boot_id),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// Build a single-VM dummy config from YAML. No kernel / devices, so
    /// `start_vm` runs the full path (verify hook + dummy runner) without
    /// needing real images on disk.
    fn dummy_config(image_dir: &str) -> VmServiceConfig {
        let yaml = format!(
            r#"
vms:
  vm1:
    backend: dummy
    image_dir: {image_dir}
"#
        );
        serde_yaml::from_str(&yaml).unwrap()
    }

    #[test]
    fn start_vm_resolves_selector_bank_dir_not_current_symlink() {
        // Selector picks Bank::B ⇒ launch resolves base/bank_b. The verify
        // hook observes the exact bank dir start_vm is about to launch, so
        // asserting on it proves the resolution AND that verify+launch agree.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);

        let seen: Arc<StdMutex<Option<std::path::PathBuf>>> = Arc::new(StdMutex::new(None));
        let seen_for_hook = seen.clone();
        mgr = mgr.with_pre_launch_verify(Arc::new(move |_name, bank_dir| {
            *seen_for_hook.lock().unwrap() = Some(bank_dir.to_path_buf());
            Ok(())
        }));

        mgr.set_vm_bank("vm1", Some(Bank::B)).unwrap();
        mgr.start_vm("vm1").expect("dummy start_vm succeeds");

        let observed = seen.lock().unwrap().clone().expect("verify hook fired");
        assert_eq!(
            observed,
            std::path::PathBuf::from("/var/lib/vms/vm1/bank_b")
        );

        // And switching the selector to A resolves bank_a — proves it follows
        // the enum, not a fixed/symlinked dir.
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.stop_vm("vm1").ok();
        mgr.start_vm("vm1").expect("dummy start_vm succeeds");
        let observed = seen.lock().unwrap().clone().expect("verify hook fired");
        assert_eq!(
            observed,
            std::path::PathBuf::from("/var/lib/vms/vm1/bank_a")
        );
    }

    #[test]
    fn successful_launch_records_identity_notifies_and_stop_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(StdMutex::new(Vec::new()));
        let events_for_hook = Arc::clone(&events);
        let mut mgr =
            VmManager::with_device_transport(dummy_config(dir.path().to_str().unwrap()), None)
                .with_post_launch(Arc::new(move |name, identity| {
                    events_for_hook
                        .lock()
                        .unwrap()
                        .push((name.to_string(), identity));
                }));

        mgr.set_vm_bank("vm1", Some(Bank::B)).unwrap();
        mgr.start_vm("vm1").unwrap();
        let identity = mgr.runtime_identity("vm1").unwrap();
        assert_eq!(identity.bank, Bank::B);
        assert_eq!(
            events.lock().unwrap().as_slice(),
            &[("vm1".to_string(), identity)]
        );

        let _ = mgr.initiate_stop("vm1").unwrap();
        assert_eq!(mgr.runtime_identity("vm1"), None);
        mgr.finalize_stop("vm1");

        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.start_vm("vm1").unwrap();
        let next = mgr.runtime_identity("vm1").unwrap();
        assert_eq!(next.bank, Bank::A);
        assert_ne!(next.generation, identity.generation);
    }

    #[test]
    fn start_vm_skips_launch_when_no_bank_selected() {
        // `None` (no active bank) ⇒ skip the launch: Ok, no panic, runner
        // never starts, and the verify hook never fires.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);

        let fired = Arc::new(StdMutex::new(false));
        let fired_for_hook = fired.clone();
        mgr = mgr.with_pre_launch_verify(Arc::new(move |_name, _bank_dir| {
            *fired_for_hook.lock().unwrap() = true;
            Ok(())
        }));

        // bank defaults to None (serde-skipped, never set) — skip launch.
        mgr.start_vm("vm1")
            .expect("skipped launch is Ok, not an error");
        assert!(
            !*fired.lock().unwrap(),
            "verify hook must not fire on a skipped launch"
        );

        // No VM is running (the dummy runner was never started).
        let running = mgr
            .list()
            .iter()
            .any(|v| !matches!(v.status, HealthStatus::Stopped));
        assert!(!running, "no VM should be running after a skipped launch");
    }

    #[test]
    fn start_vm_refuses_launch_when_verify_fails() {
        // Fail-closed: a verify hook that returns Err refuses the launch —
        // start_vm returns VerifyRefused and the dummy runner never starts.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);

        mgr = mgr.with_pre_launch_verify(Arc::new(|_name, _bank_dir| {
            Err(PreLaunchRefusal::Verify("bad signature".to_string()))
        }));

        mgr.set_vm_bank("vm1", Some(Bank::B)).unwrap();
        let err = mgr
            .start_vm("vm1")
            .expect_err("verify failure must refuse the launch");
        assert!(
            matches!(err, ManagerError::VerifyRefused(ref m) if m == "bad signature"),
            "expected VerifyRefused(\"bad signature\"), got {err:?}",
        );

        // Refused before the runner started ⇒ nothing running, and the refusal
        // is OBSERVABLE: `Failed` (not `Stopped` — nobody asked for this) with
        // the verify message as the reason. This is the case an orchestrator
        // previously had to wait out a full timeout to distinguish from a
        // deliberately-stopped guest.
        let running = mgr.list().iter().any(|v| !v.status.is_down());
        assert!(!running, "no VM should be running after a refused launch");

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Failed);
        assert_eq!(
            detail.reason.as_deref(),
            Some("pre-launch verify failed: bad signature")
        );
        assert!(
            detail.since_unix_secs.is_some(),
            "the transition is stamped"
        );
    }

    #[test]
    fn a_skipped_launch_is_stopped_with_a_reason_not_failed() {
        // No bank selected: nothing to run, so nothing FAILED. The distinction
        // matters — `Failed` tells an orchestrator to stop waiting and report a
        // fault, while this is an unprovisioned set awaiting a flash.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr.set_vm_bank("vm1", None).unwrap();
        mgr.start_vm("vm1")
            .expect("a skipped launch is not an error");

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Stopped);
        assert_eq!(detail.reason.as_deref(), Some("no active bank selected"));
    }

    #[test]
    fn no_active_bank_keeps_the_expectation_running() {
        // THE case this axis exists for. A start was requested and there is no
        // code to run: observed `stopped` (nothing failed), intent `running`
        // (the request happened). The pair is a divergence — a provisioning
        // gap — and recording `stopped` here instead would launder it into
        // "as intended", which is exactly the false all-clear step 1 could not
        // rule out.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr.set_vm_bank("vm1", None).unwrap();
        mgr.start_vm_with_source("vm1", ExpectedBy::Autostart)
            .expect("a skipped launch is not an error");

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Stopped);
        assert_eq!(detail.expected, ExpectedState::Running);
        assert_eq!(detail.expected_by, ExpectedBy::Autostart);
        // ...and `list` carries the same axis, so a UI needs no second call.
        assert_eq!(
            mgr.list()
                .iter()
                .find(|v| v.name == "vm1")
                .map(|v| v.expected),
            Some(ExpectedState::Running)
        );
    }

    #[test]
    fn verify_refusal_keeps_the_expectation_running() {
        // Same rule for every other launch refusal: the request was made, so
        // the expectation stands and the gap is reportable. (Here the observed
        // side is `failed`, which already said something was wrong — the intent
        // axis adds *what was wanted instead*.)
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None)
            .with_pre_launch_verify(Arc::new(|_n, _d| {
                Err(PreLaunchRefusal::Verify("bad signature".to_string()))
            }));
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        let _ = mgr.start_vm("vm1");

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Failed);
        assert_eq!(detail.expected, ExpectedState::Running);
    }

    #[test]
    fn admin_refusal_records_a_stopped_intent_without_reordering_the_errors() {
        // A refused start IS a recorded decision: down on purpose, provenance
        // `admin_disable` — no second `admin_state` channel needed to tell it
        // apart from a crash.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None)
            .with_admin_gate(Arc::new(|name| Err(format!("{name} is disabled"))));
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        assert!(matches!(
            mgr.start_vm("vm1"),
            Err(ManagerError::AdminDisabled(_))
        ));

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.expected, ExpectedState::Stopped);
        assert_eq!(detail.expected_by, ExpectedBy::AdminDisable);

        // The refusal arm does its own lookup precisely so the gate can stay
        // ahead of it. Pinned here: an UNKNOWN name under a refusing gate must
        // still answer AdminDisabled (409), not NotFound (404) — recording
        // intent must not become a wire change.
        assert!(
            matches!(mgr.start_vm("nope"), Err(ManagerError::AdminDisabled(_))),
            "the admin gate must still precede the VM lookup"
        );
    }

    #[test]
    fn stop_all_for_reboot_does_not_rewrite_the_intent_of_an_already_down_vm() {
        // The sweep calls initiate_stop for EVERY VM. A guest that never
        // launched has no process to stop, and turning its `running` intent
        // into `stopped` would erase the divergence a reboot is supposed to
        // preserve for the operator — the same rule that protects its `reason`.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr.set_vm_bank("vm1", None).unwrap();
        mgr.start_vm_with_source("vm1", ExpectedBy::Autostart)
            .unwrap();

        mgr.stop_all_for_reboot(0);

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(
            detail.expected,
            ExpectedState::Running,
            "the sweep must not claim the operator wanted this VM down"
        );
        assert_eq!(detail.expected_by, ExpectedBy::Autostart);
    }

    #[test]
    fn a_reboot_sweep_of_a_running_vm_records_its_own_provenance() {
        // ...but where there IS something to stop, the sweep says so: `stopped`
        // by `reboot_sweep` reads very differently from `stop_api` on one VM.
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            VmManager::with_device_transport(dummy_config(dir.path().to_str().unwrap()), None);
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.start_vm("vm1").unwrap();

        mgr.stop_all_for_reboot(0);

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.expected, ExpectedState::Stopped);
        assert_eq!(detail.expected_by, ExpectedBy::RebootSweep);
    }

    #[test]
    fn note_expected_running_undoes_the_stop_half_of_a_restart() {
        // The two halves of what `ensure_vm_running` does under a single lock.
        // Pinned here because the second call is easy to mistake for
        // redundant — the background `start_vm` will stamp `Running` anyway,
        // just up to a whole `shutdown_timeout_secs` (~60 s) later. In between,
        // intent `stopped` + observed `stopped` reads as a *settled* stop in
        // the middle of a relaunch.
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            VmManager::with_device_transport(dummy_config(dir.path().to_str().unwrap()), None);
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.start_vm("vm1").unwrap();

        // The stop half on its own really does declare a settled stop...
        let _ = mgr.initiate_stop("vm1");
        assert_eq!(
            mgr.health_detail("vm1").unwrap().expected,
            ExpectedState::Stopped
        );

        // ...and the re-assert is what keeps the restart honest.
        mgr.note_expected_running("vm1", ExpectedBy::Api);
        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.expected, ExpectedState::Running);
        assert_eq!(detail.expected_by, ExpectedBy::Api);

        // Annotating an unknown VM is a no-op, not a panic or a phantom record.
        mgr.note_expected_running("nope", ExpectedBy::Api);
        assert!(mgr.health_detail("nope").is_err());
    }

    #[test]
    fn expected_for_ms_and_for_ms_bound_the_divergence() {
        // A divergence begins at max(intent_since, status_since), so
        // min(for_ms, expected_for_ms) is exactly its duration. Here the VM has
        // been observed `stopped` since the manager was built and expected
        // `running` only since the start request, so the intent clock is the
        // binding one — an observer applying a deadline needs it, and `for_ms`
        // alone would have over-reported the divergence by the whole idle
        // period before anyone asked.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr.set_vm_bank("vm1", None).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        mgr.start_vm("vm1").unwrap();

        let first = mgr.health_detail("vm1").unwrap();
        assert!(
            first.for_ms >= 30,
            "the VM has been observed down since before the request"
        );
        assert!(
            first.expected_for_ms < first.for_ms,
            "the intent is younger than the status, so it bounds the divergence"
        );

        // Both clocks are monotonic across polls in a steady state.
        std::thread::sleep(Duration::from_millis(30));
        let later = mgr.health_detail("vm1").unwrap();
        assert!(later.expected_for_ms >= first.expected_for_ms + 20);
        assert_eq!(
            later.expected_for_ms.min(later.for_ms),
            later.expected_for_ms
        );
    }

    #[test]
    fn a_stop_request_makes_the_down_state_stopped_not_failed() {
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.start_vm("vm1").unwrap();
        mgr.stop_vm("vm1").unwrap();

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Stopped);
        assert_eq!(detail.reason.as_deref(), Some("stop requested"));
    }

    #[test]
    fn a_reboot_sweep_does_not_erase_an_earlier_launch_failure() {
        // stop_all_for_reboot calls initiate_stop for EVERY VM. A guest that
        // was refused a launch has no process to stop, and its failure reason
        // is exactly what an operator needs after the reboot — the sweep must
        // not overwrite it with "stop requested".
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr = mgr.with_pre_launch_verify(Arc::new(|_n, _d| {
            Err(PreLaunchRefusal::Verify("bad signature".to_string()))
        }));
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        let _ = mgr.start_vm("vm1");

        mgr.stop_all_for_reboot(0);

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Failed);
        assert_eq!(
            detail.reason.as_deref(),
            Some("pre-launch verify failed: bad signature"),
        );
    }

    #[test]
    fn a_launched_process_that_is_already_gone_reads_failed() {
        // The DummyRunner's `is_running` is always false — i.e. it models a
        // process that vanished immediately after a successful spawn. That is
        // precisely the qvm-died-on-launch case, and it must read as `Failed`
        // (nobody asked for it) rather than `Stopped`, with the reason saying
        // the process left on its own.
        //
        // It also pins that a start clears the PREVIOUS lifetime's reason: the
        // stale "no active bank selected" must not follow the VM forward.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);
        mgr.set_vm_bank("vm1", None).unwrap();
        mgr.start_vm("vm1").unwrap(); // skipped: no bank ⇒ reason recorded
        assert_eq!(
            mgr.health_detail("vm1").unwrap().reason.as_deref(),
            Some("no active bank selected")
        );

        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.start_vm("vm1").unwrap();

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Failed);
        assert_eq!(
            detail.reason.as_deref(),
            Some("process exited without a stop request"),
            "the reason must describe THIS lifetime, not the previous one"
        );
    }

    #[test]
    fn start_vm_refuses_when_admin_gate_disables() {
        // The admin gate is THE start choke point: a refusing gate yields
        // AdminDisabled before any side effect — in particular BEFORE the
        // pre-launch verify, whose hook must never fire.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None);

        let verify_fired = Arc::new(StdMutex::new(false));
        let fired_for_hook = verify_fired.clone();
        mgr = mgr
            .with_pre_launch_verify(Arc::new(move |_name, _bank_dir| {
                *fired_for_hook.lock().unwrap() = true;
                Ok(())
            }))
            .with_admin_gate(Arc::new(|name| {
                Err(format!("component {name} is administratively disabled"))
            }));

        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        let err = mgr
            .start_vm("vm1")
            .expect_err("a disabling admin gate must refuse the start");
        assert!(
            matches!(err, ManagerError::AdminDisabled(ref m)
                if m.contains("administratively disabled")),
            "expected AdminDisabled, got {err:?}",
        );
        assert!(
            !*verify_fired.lock().unwrap(),
            "the admin gate must refuse BEFORE the pre-launch verify"
        );

        // Nothing launched.
        let running = mgr
            .list()
            .iter()
            .any(|v| !matches!(v.status, HealthStatus::Stopped));
        assert!(!running, "no VM may run after an admin-gate refusal");

        // The synchronous pre-check helper surfaces the same refusal.
        assert!(matches!(
            mgr.check_admin_gate("vm1"),
            Err(ManagerError::AdminDisabled(_))
        ));
    }

    #[test]
    fn start_vm_passes_admin_gate_when_enabled() {
        // An allowing gate is transparent — the launch proceeds (and the
        // no-gate default stays untouched by construction).
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None)
            .with_admin_gate(Arc::new(|_| Ok(())));
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        mgr.start_vm("vm1")
            .expect("an allowing admin gate must not block the start");
        assert!(mgr.check_admin_gate("vm1").is_ok());
    }

    #[test]
    fn verify_admin_disabled_records_stopped_intent() {
        // A bank whose signed record is the disable sentinel is refused by the
        // verify, not the gate. It is still operator intent, so it is recorded
        // exactly as a gate refusal is: AdminDisabled (409), intent `stopped` by
        // `admin_disable`, overriding the `running` the request stamped — and
        // down on purpose reads `stopped`, not `failed`.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None)
            .with_pre_launch_verify(Arc::new(|_n, _d| {
                Err(PreLaunchRefusal::AdminDisabled(
                    "bank is the disable sentinel".to_string(),
                ))
            }));
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        let err = mgr
            .start_vm_with_source("vm1", ExpectedBy::Autostart)
            .expect_err("a disabled bank must refuse the launch");
        assert!(
            matches!(err, ManagerError::AdminDisabled(ref m)
                if m == "bank is the disable sentinel"),
            "expected AdminDisabled, got {err:?}",
        );
        assert_eq!(mgr.runtime_identity("vm1"), None, "nothing launched");

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Stopped);
        assert_eq!(detail.expected, ExpectedState::Stopped);
        assert_eq!(detail.expected_by, ExpectedBy::AdminDisable);
    }

    #[test]
    fn verify_integrity_failure_still_maps_to_verify_refused() {
        // The other arm keeps its contract: an integrity failure is a fault
        // (VerifyRefused, 403, `failed`), and the request's `running` intent
        // stands — the gap between it and reality is what needs reporting.
        let mut mgr = VmManager::with_device_transport(dummy_config("/var/lib/vms/vm1"), None)
            .with_pre_launch_verify(Arc::new(|_n, _d| {
                Err(PreLaunchRefusal::Verify("bad signature".to_string()))
            }));
        mgr.set_vm_bank("vm1", Some(Bank::A)).unwrap();
        let err = mgr
            .start_vm_with_source("vm1", ExpectedBy::Autostart)
            .expect_err("an integrity failure must refuse the launch");
        assert!(
            matches!(err, ManagerError::VerifyRefused(ref m) if m == "bad signature"),
            "expected VerifyRefused(\"bad signature\"), got {err:?}",
        );

        let detail = mgr.health_detail("vm1").unwrap();
        assert_eq!(detail.status, HealthStatus::Failed);
        assert_eq!(
            detail.reason.as_deref(),
            Some("pre-launch verify failed: bad signature")
        );
        assert_eq!(detail.expected, ExpectedState::Running);
        assert_eq!(detail.expected_by, ExpectedBy::Autostart);
    }

    #[test]
    fn liveness_marks_stale_after_window() {
        let mut l = HeartbeatLiveness::new();
        let t0 = Instant::now();
        // First observation — establishes baseline, never stale.
        assert!(!l.observe(5, t0));
        // Same seq within window — not stale.
        assert!(!l.observe(5, t0 + Duration::from_secs(2)));
        // Same seq past window — stale.
        assert!(l.observe(5, t0 + HEARTBEAT_STALE_AFTER + Duration::from_secs(1)));
        // New seq resets the timer — not stale.
        let t1 = t0 + HEARTBEAT_STALE_AFTER + Duration::from_secs(2);
        assert!(!l.observe(6, t1));
    }

    /// `list()` is in name order whatever order the config names the VMs in.
    /// Five names, so a hash map would pass by chance only once in 120 runs.
    #[test]
    fn list_is_in_name_order() {
        let mut yaml = String::from("vms:\n");
        for name in ["vm2", "zeta", "vm1", "alpha", "mid"] {
            yaml.push_str(&format!(
                "  {name}:\n    backend: dummy\n    image_dir: /var/lib/vms/{name}\n"
            ));
        }
        let config: VmServiceConfig = serde_yaml::from_str(&yaml).unwrap();
        let mut mgr = VmManager::with_device_transport(config, None);

        let names: Vec<String> = mgr.list().into_iter().map(|vm| vm.name).collect();
        assert_eq!(names, ["alpha", "mid", "vm1", "vm2", "zeta"]);
    }
}
