//! Spawn, own, respawn and reap the two HSM daemons.
//!
//! The daemon lifecycle belongs to the node's machine manager, not to a
//! provider trait: `standup` spawns the link-B backend, connects to it (the
//! connect is what proves it bound), then spawns the vhsm-ssd proxy in
//! connect-only mode against the same socket. The returned [`HsmDaemons`] is
//! held for the process lifetime and torn down explicitly — `std::process::exit`
//! skips `Drop`, so a `Drop` impl would be a lie on the path that matters.
//!
//! A backend that exits is respawned by a watchdog thread, with the same
//! command, after a delay that grows while it keeps dying young. The node's
//! link-B client and vhsm-ssd's both reconnect on their next call. The node
//! arms the watchdog itself, with [`HsmDaemons::watch_backend`], once its
//! start-up is done: what it read from the HSM before then and keeps is not
//! read again after a respawn. [`HsmDaemons::backend_health`] says whether the
//! backend is up and whether it is crash-looping, for the host to surface.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hsm::HsmProvider;

use crate::config::{
    resolve_backend_cmd, resolve_backend_socket, resolve_daemon_bin, HsmSupervisorConfig,
};

/// The two HSM daemons the node spawns and owns. Held for the process lifetime
/// and killed explicitly at shutdown. The vhsm-ssd child is behind a `Mutex` so
/// the post-provision reload can kill + respawn it WITHOUT disturbing the
/// backend (which keeps serving the keystore).
pub struct HsmDaemons {
    /// The link-B crypto backend. Owned for lifetime; serves the keystore.
    /// Behind a `Mutex` because the watchdog swaps in a respawned process.
    pub backend_child: Arc<Mutex<Child>>,
    /// The node's own shared link-B crypto client — the SAME connection the
    /// `LinkBProvider` wraps. Hand it to in-process readers (authorizer pubkeys)
    /// as an `Arc<dyn HsmCryptoProvider>`, so PROD code holds no in-process
    /// `SimHsm` crypto.
    pub crypto_client: Arc<hsm::link_b::LinkBClient>,
    /// The vhsm-ssd A→B proxy (connect-only). Re-spawnable on provision.
    pub vhsm_child: Arc<Mutex<Child>>,
    /// Captured vhsm-ssd spawn spec, shared with the reload hook so a respawn is
    /// byte-for-byte the same argv.
    pub vhsm_spec: Arc<VhsmSpawnSpec>,
    /// The thread that respawns the backend when it exits: started by
    /// [`Self::watch_backend`], stopped by [`Self::shutdown`].
    backend_watch: Option<BackendWatch>,
    /// What the watchdog runs to respawn the backend: the command `standup` ran.
    backend_respawn: Respawn,
    /// What the watchdog saw, for [`Self::backend_health`].
    backend_seen: Arc<Mutex<Seen>>,
}

/// The backend respawn the watchdog runs.
type Respawn = Arc<dyn Fn() -> std::io::Result<Child> + Send + Sync>;

/// Exits in a row, each within a minute of its start, from which the backend
/// counts as crash-looping.
pub const CRASH_LOOP_EXITS: u32 = 3;

/// The link-B backend's state, as [`HsmDaemons::backend_health`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendHealth {
    /// Whether the watchdog runs: [`HsmDaemons::watch_backend`] was called, and
    /// [`HsmDaemons::shutdown`] was not.
    pub watching: bool,
    /// Whether the backend process is running now.
    pub running: bool,
    /// Respawns so far.
    pub respawns: u64,
    /// Exits in a row, each within a minute of its start. A backend that ran
    /// longer resets it.
    pub quick_exits: u32,
    /// The last exit status, as text; `None` if the backend has not exited.
    pub last_exit: Option<String>,
}

impl BackendHealth {
    /// The backend keeps dying young: at least [`CRASH_LOOP_EXITS`] quick exits
    /// in a row. The node has no HSM while this holds, whatever the respawns.
    pub fn crash_looping(&self) -> bool {
        self.quick_exits >= CRASH_LOOP_EXITS
    }
}

/// The watchdog's record of the backend's exits and respawns.
#[derive(Debug, Default)]
struct Seen {
    respawns: u64,
    quick_exits: u32,
    last_exit: Option<String>,
}

impl HsmDaemons {
    /// Start respawning the backend when it exits. Call it once the node's
    /// start-up is done, after the HSM reads it keeps for the whole run (is the
    /// device provisioned, its keys). Until then a backend that dies stays down:
    /// the next HSM call fails, and the start-up fails with it and starts over
    /// clean, instead of running on with answers the dead backend never gave. A
    /// second call does nothing.
    pub fn watch_backend(&mut self) {
        if self.backend_watch.is_none() {
            let respawn = self.backend_respawn.clone();
            self.backend_watch = Some(BackendWatch::start(
                self.backend_child.clone(),
                self.backend_seen.clone(),
                WATCH_TIMES,
                move || respawn(),
            ));
        }
    }

    /// The backend's state now: whether it runs, whether the watchdog does, and
    /// its exits and respawns. [`BackendHealth::crash_looping`] is the state a
    /// host surfaces (a fault, its HSM component's health): log lines alone do
    /// not tell a tester the node has no HSM.
    pub fn backend_health(&self) -> BackendHealth {
        let running = {
            let mut child = self.backend_child.lock().unwrap_or_else(|p| p.into_inner());
            matches!(child.try_wait(), Ok(None))
        };
        let seen = self.backend_seen.lock().unwrap_or_else(|p| p.into_inner());
        BackendHealth {
            watching: self.backend_watch.is_some(),
            running,
            respawns: seen.respawns,
            quick_exits: seen.quick_exits,
            last_exit: seen.last_exit.clone(),
        }
    }

    /// Tear both daemons down in order — proxy first, then the backend it talks
    /// to — SIGTERM with a ~2s grace each, then SIGKILL, reaping both. The
    /// backend watchdog stops first, so nothing respawns what this terminates.
    ///
    /// A method rather than two open-coded `terminate_child` calls because this
    /// sequence was duplicated at every call site, and the copies disagreed
    /// about lock poisoning: one recovered a poisoned vhsm lock, the other
    /// `unwrap`ed it. The poison-recovering version is the correct one — a panic
    /// elsewhere must not turn shutdown into a second panic that leaves both
    /// daemons orphaned with the port and socket still bound.
    pub fn shutdown(&mut self) {
        if let Some(watch) = self.backend_watch.take() {
            watch.stop();
        }
        {
            let mut vhsm = self.vhsm_child.lock().unwrap_or_else(|p| p.into_inner());
            terminate_child(&mut vhsm, "vhsm-ssd");
        }
        let mut backend = self.backend_child.lock().unwrap_or_else(|p| p.into_inner());
        terminate_child(&mut backend, "hsm-backend");
    }

    /// The `post_provision_reload` hook: kill + respawn the proxy so it re-reads
    /// its startup-cached `ecu_signing_pub` after a keystore provision. Captures
    /// only the two `Arc`s, so it does not borrow the daemons.
    pub fn respawn_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let child = self.vhsm_child.clone();
        let spec = self.vhsm_spec.clone();
        move || respawn_vhsm(&child, &spec)
    }
}

/// A captured vhsm-ssd spawn spec so the initial standup and the post-provision
/// reload spawn it identically. Owning the argv (not just a closure) keeps the
/// respawn provably the same command.
pub struct VhsmSpawnSpec {
    pub daemon_bin: PathBuf,
    pub args: Vec<OsString>,
    /// `bind:port` listen address — probed for a stale orphan before each spawn.
    pub listen: String,
}

impl VhsmSpawnSpec {
    /// Reclaim the listen port from any stale orphan (a prior manager lifetime
    /// killed by SIGKILL reparents vhsm-ssd to init with the port still bound),
    /// then spawn vhsm-ssd.
    pub fn spawn(&self) -> std::io::Result<Child> {
        kill_stale_daemon_if_port_busy(&self.listen, &self.daemon_bin);
        Command::new(&self.daemon_bin).args(&self.args).spawn()
    }
}

/// Build the vhsm-ssd connect-only spawn spec from `cfg`: the link-A args
/// (`--keystore`, `--listen <bind:port>`, `--policy-dir`, `--bootstrap-state`,
/// one `--ip-map <ip>=<vm>` per entry, optional `--audit-log`, optional
/// `--cross-node-listen`), PLUS `--backend-connect-only --backend-socket <S>` —
/// because the node, not vhsm-ssd, owns the link-B backend.
pub fn vhsm_spawn_spec(
    cfg: &HsmSupervisorConfig,
    backend_socket: &Path,
    bootstrap_state: &Path,
) -> VhsmSpawnSpec {
    let listen = cfg.listen();
    let daemon_bin = resolve_daemon_bin(cfg);

    // Mandatory link-A args; optional flags and the connect-only backend flags
    // are pushed below.
    let mut args: Vec<OsString> = vec![
        "--keystore".into(),
        cfg.keystore.clone().into_os_string(),
        "--listen".into(),
        OsString::from(listen.clone()),
        "--policy-dir".into(),
        cfg.policy_dir.clone().into_os_string(),
        "--bootstrap-state".into(),
        bootstrap_state.as_os_str().to_os_string(),
    ];
    // One --ip-map per entry — the (ip, vm_id) pairs the daemon's ENROLL_ASSISTED
    // resolver keys guest identity on.
    for (ip, vm) in &cfg.ip_map {
        args.push("--ip-map".into());
        args.push(OsString::from(format!("{ip}={vm}")));
    }
    if let Some(ref audit) = cfg.audit_log {
        args.push("--audit-log".into());
        args.push(audit.clone().into_os_string());
    }
    if let Some(addr) = cfg.cross_node_listen {
        args.push("--cross-node-listen".into());
        args.push(OsString::from(addr.to_string()));
    }
    // Backend ownership: connect to the pre-spawned backend the node owns,
    // instead of vhsm-ssd spawning + reaping its own.
    args.push("--backend-connect-only".into());
    args.push("--backend-socket".into());
    args.push(backend_socket.as_os_str().to_os_string());

    VhsmSpawnSpec {
        daemon_bin,
        args,
        listen,
    }
}

/// Stand up the node's owned HSM daemons: spawn the link-B backend + connect a
/// `LinkBProvider` to it, ensure the bootstrap-state file exists, then spawn
/// vhsm-ssd in connect-only mode against the backend socket. Returns the
/// provider (the node's HSM handle, for factory deps and the startup checks, all
/// over link-B) and the owned daemon handles (for the reload hook + shutdown).
///
/// The single `spawn_and_connect` client is the node's HSM handle; vhsm-ssd opens
/// its OWN connection to the same backend socket (the backend accepts multiple
/// link-B connections). If vhsm-ssd can't be spawned, the just-spawned backend is
/// reaped rather than orphaned.
pub fn standup(
    cfg: &HsmSupervisorConfig,
) -> std::io::Result<(Arc<Mutex<dyn HsmProvider>>, HsmDaemons)> {
    let backend_cmd = resolve_backend_cmd(cfg);
    let backend_socket = resolve_backend_socket(cfg);

    // Reclaim the backend socket from any stale orphan first — a SIGKILL'd prior
    // lifetime leaves the backend reparented to init with its socket still bound
    // (the Unix-socket analog of the vhsm-ssd port reclaim below).
    kill_stale_backend_if_socket_live(&backend_socket, &backend_cmd);

    // 1. Spawn the link-B backend and connect (the connect proves it bound).
    let (client, backend_child) = hsm::link_b::spawn_and_connect(
        &backend_cmd,
        Some(cfg.keystore.as_path()),
        &backend_socket,
    )?;
    tracing::info!(
        backend_cmd = %backend_cmd.display(),
        socket = %backend_socket.display(),
        "link-B HSM backend spawned + connected"
    );

    // 2. Ensure the bootstrap-state file exists. vhsm-ssd tolerates a missing
    //    file, but pre-create an empty one (no ENROLL tokens yet) to match the
    //    behaviour the in-process orchestration had.
    let bootstrap_state = cfg.keystore.join("bootstrap.yaml");
    if !bootstrap_state.exists() {
        if let Err(e) = std::fs::write(&bootstrap_state, "tokens: {}\n") {
            tracing::warn!(
                path = %bootstrap_state.display(),
                error = %e,
                "failed to write empty bootstrap state"
            );
        }
    }

    // 3. Spawn the vhsm-ssd proxy in connect-only mode against the backend socket.
    let spec = Arc::new(vhsm_spawn_spec(cfg, &backend_socket, &bootstrap_state));
    let vhsm = match spec.spawn() {
        Ok(c) => c,
        Err(e) => {
            // Don't orphan the backend we just brought up.
            let mut bc = backend_child;
            let _ = bc.kill();
            let _ = bc.wait();
            return Err(std::io::Error::new(
                e.kind(),
                format!("spawn vhsm-ssd ({}): {e}", spec.daemon_bin.display()),
            ));
        }
    };
    tracing::info!(pid = vhsm.id(), listen = %spec.listen, "vhsm-ssd proxy spawned (connect-only)");

    // 4. The LinkBProvider IS the node's HsmProvider now; its lifecycle methods
    //    are no-ops (the daemon lifecycle is owned here, not over the wire). The
    //    single link-B client is shared: the provider wraps a clone, and a clone
    //    rides in HsmDaemons so in-process readers reach the SAME connection.
    let client = Arc::new(client);
    let provider: Arc<Mutex<dyn HsmProvider>> =
        Arc::new(Mutex::new(hsm::LinkBProvider::new(client.clone())));

    // 5. The respawn the watchdog runs, the same command. It is armed by the
    //    node with `watch_backend` once its start-up is done; both link-B
    //    clients (this one and vhsm-ssd's) reconnect on their next call.
    let backend_child = Arc::new(Mutex::new(backend_child));
    let keystore = cfg.keystore.clone();
    let backend_respawn: Respawn = Arc::new(move || {
        hsm::link_b::spawn_backend(&backend_cmd, Some(keystore.as_path()), &backend_socket)
    });

    Ok((
        provider,
        HsmDaemons {
            backend_child,
            crypto_client: client,
            vhsm_child: Arc::new(Mutex::new(vhsm)),
            vhsm_spec: spec,
            backend_watch: None,
            backend_respawn,
            backend_seen: Arc::new(Mutex::new(Seen::default())),
        },
    ))
}

/// How often the watchdog looks at the backend.
const WATCH_INTERVAL: Duration = Duration::from_millis(500);
/// The wait before the first respawn. It doubles after each respawn whose
/// backend died young, up to [`RESPAWN_DELAY_MAX`], so a crash loop backs off.
const RESPAWN_DELAY_MIN: Duration = Duration::from_secs(1);
const RESPAWN_DELAY_MAX: Duration = Duration::from_secs(30);
/// A backend that ran this long died of something else than a crash loop: the
/// next respawn waits [`RESPAWN_DELAY_MIN`] again.
const STABLE_AFTER: Duration = Duration::from_secs(60);

/// The watchdog's delays: the constants above, shorter in tests.
#[derive(Debug, Clone, Copy)]
struct WatchTimes {
    delay_min: Duration,
    delay_max: Duration,
    stable_after: Duration,
}

const WATCH_TIMES: WatchTimes = WatchTimes {
    delay_min: RESPAWN_DELAY_MIN,
    delay_max: RESPAWN_DELAY_MAX,
    stable_after: STABLE_AFTER,
};

/// The thread that respawns the link-B backend each time it exits.
struct BackendWatch {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl BackendWatch {
    /// Start watching `child`, replacing it with `respawn()` each time it exits,
    /// and recording each exit and respawn in `seen`.
    fn start(
        child: Arc<Mutex<Child>>,
        seen: Arc<Mutex<Seen>>,
        times: WatchTimes,
        respawn: impl Fn() -> std::io::Result<Child> + Send + 'static,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let watching = stop.clone();
        let thread = std::thread::Builder::new()
            .name("hsm-backend-watch".to_string())
            .spawn(move || watch_backend(&child, &seen, times, &respawn, &watching))
            .map_err(|e| {
                tracing::error!(
                    error = %e,
                    "could not start the HSM backend watchdog: a backend that exits stays down"
                )
            })
            .ok();
        Self { stop, thread }
    }

    /// Stop watching. Returns once the watchdog has, so no respawn races the
    /// caller's teardown.
    fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Respawn the backend each time it exits, until `stop` is set: wait the
/// current delay, then put `respawn()`'s child in `child`'s place. A failed
/// respawn leaves the exited child there, and the next look tries again
/// without counting that exit a second time. A backend that has run
/// `times.stable_after` clears the quick exits before it.
fn watch_backend(
    child: &Mutex<Child>,
    seen: &Mutex<Seen>,
    times: WatchTimes,
    respawn: &dyn Fn() -> std::io::Result<Child>,
    stop: &AtomicBool,
) {
    let mut delay = times.delay_min;
    let mut spawned_at = Instant::now();
    // The exited child is counted, and a respawn is owed for it.
    let mut respawn_owed = false;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(WATCH_INTERVAL);
        let status = {
            let mut guard = child.lock().unwrap_or_else(|p| p.into_inner());
            match guard.try_wait() {
                Ok(Some(status)) => status,
                Ok(None) => {
                    if spawned_at.elapsed() >= times.stable_after {
                        let mut seen = seen.lock().unwrap_or_else(|p| p.into_inner());
                        if seen.quick_exits != 0 {
                            seen.quick_exits = 0;
                            delay = times.delay_min;
                        }
                    }
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "HSM backend watchdog could not check the backend");
                    continue;
                }
            }
        };
        if !respawn_owed {
            respawn_owed = true;
            let quick_exits = {
                let mut seen = seen.lock().unwrap_or_else(|p| p.into_inner());
                seen.last_exit = Some(status.to_string());
                if spawned_at.elapsed() >= times.stable_after {
                    seen.quick_exits = 0;
                } else {
                    seen.quick_exits += 1;
                }
                seen.quick_exits
            };
            if quick_exits == 0 {
                delay = times.delay_min;
            }
            if quick_exits == CRASH_LOOP_EXITS {
                tracing::error!(
                    quick_exits,
                    "link-B HSM backend is crash-looping: the node has no HSM while it lasts"
                );
            }
            tracing::error!(
                %status,
                delay_ms = delay.as_millis() as u64,
                "link-B HSM backend exited; respawning it"
            );
        }
        if !sleep_unless_stopped(delay, stop) {
            return;
        }
        let mut guard = child.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match respawn() {
            Ok(respawned) => {
                tracing::info!(pid = respawned.id(), "link-B HSM backend respawned");
                *guard = respawned;
                seen.lock().unwrap_or_else(|p| p.into_inner()).respawns += 1;
                respawn_owed = false;
            }
            Err(e) => tracing::error!(error = %e, "link-B HSM backend respawn failed"),
        }
        spawned_at = Instant::now();
        delay = (delay * 2).min(times.delay_max);
    }
}

/// Sleep `total`, in [`WATCH_INTERVAL`] steps. Returns false as soon as `stop`
/// is set.
fn sleep_unless_stopped(total: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        std::thread::sleep(WATCH_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    !stop.load(Ordering::SeqCst)
}

/// Probe-bind `listen`; if busy, assume a stale vhsm-ssd orphan from a prior
/// manager lifetime (a SIGKILL reparents children to init, port still bound) and
/// pkill/slay it by basename, polling for the port to free.
pub fn kill_stale_daemon_if_port_busy(listen: &str, daemon_bin: &Path) {
    match std::net::TcpListener::bind(listen) {
        Ok(l) => {
            drop(l);
            return;
        }
        Err(e) => tracing::warn!(
            addr = listen, error = %e,
            "vhsm-ssd listen port busy — assuming stale orphan"
        ),
    }

    let bin_name = basename_or(daemon_bin, "vhsm-ssd");
    reclaim_by_name(bin_name, "stale vhsm-ssd killed; port free", || {
        std::net::TcpListener::bind(listen).is_ok()
    });

    if std::net::TcpListener::bind(listen).is_err() {
        tracing::warn!(
            addr = listen,
            "could not reclaim vhsm-ssd listen port — spawn will likely fail"
        );
    }
}

/// The Unix-socket analog of [`kill_stale_daemon_if_port_busy`] for the link-B
/// backend: if something still accepts on `socket`, assume a stale orphan from a
/// SIGKILL'd prior lifetime and pkill/slay it by basename, polling for the
/// socket to go dead. `spawn_and_connect` then removes the now-dead socket file
/// and binds a fresh one.
pub fn kill_stale_backend_if_socket_live(socket: &Path, backend_cmd: &Path) {
    use std::os::unix::net::UnixStream;

    // Nothing accepting (no socket file, or a dead leftover file) → no orphan.
    if UnixStream::connect(socket).is_err() {
        return;
    }
    tracing::warn!(
        socket = %socket.display(),
        "link-B backend socket still live — assuming stale orphan"
    );

    let bin_name = basename_or(backend_cmd, "hsm-sim-service");
    reclaim_by_name(
        bin_name,
        "stale hsm-sim-service killed; socket free",
        || UnixStream::connect(socket).is_err(),
    );

    if UnixStream::connect(socket).is_ok() {
        tracing::warn!(
            socket = %socket.display(),
            "could not reclaim link-B backend socket — spawn will likely fail"
        );
    }
}

/// `path`'s file name as a `&str`, or `fallback` when it has none or isn't UTF-8.
fn basename_or<'a>(path: &'a Path, fallback: &'a str) -> &'a str {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
}

/// Escalate SIGTERM → SIGKILL against every process named `bin_name`, via
/// whichever of `pkill` / `slay` the host has (QNX ships `slay`, Linux `pkill`),
/// polling `freed` for up to ~500ms after each attempt.
///
/// Shared by the two reclaim paths above, which differ only in what "freed"
/// means — a bindable TCP port vs. a dead Unix socket. Both escalate through the
/// same four attempts, and both previously open-coded this loop.
fn reclaim_by_name(bin_name: &str, success_msg: &str, mut freed: impl FnMut() -> bool) {
    use std::process::Stdio;

    let attempts: &[(&str, &[&str])] = &[
        ("pkill", &["-TERM", "-x", bin_name]),
        ("slay", &["-T1", bin_name]),
        // Final fallback if the running process ignored SIGTERM.
        ("pkill", &["-KILL", "-x", bin_name]),
        ("slay", &["-9", bin_name]),
    ];
    for (cmd, args) in attempts {
        let _ = Command::new(cmd)
            .args(*args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(100));
            if freed() {
                tracing::info!(via = %cmd, "{}", success_msg);
                return;
            }
        }
    }
}

/// SIGTERM a manager-owned daemon child, wait up to ~2s, then SIGKILL. Used for
/// both HSM daemons at shutdown and for the vhsm-ssd respawn. SIGTERM lets the
/// vhsm-ssd connect-only signal path exit cleanly (and the backend terminate on
/// its default disposition); `Child::wait` reaps the process so it never orphans.
pub fn terminate_child(child: &mut Child, name: &str) {
    let pid = child.id();
    // Already exited and reaped: its pid may belong to another process now.
    if let Ok(Some(_)) = child.try_wait() {
        tracing::info!(pid, name, "HSM daemon already stopped");
        return;
    }
    #[cfg(unix)]
    // SAFETY: `pid` is this process's direct child, not yet reaped (checked
    // above), so it cannot be another process's; SIGTERM is a valid signal.
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                tracing::info!(pid, name, "HSM daemon stopped");
                return;
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => break,
        }
    }

    tracing::warn!(
        pid,
        name,
        "HSM daemon did not exit on SIGTERM, sending SIGKILL"
    );
    let _ = child.kill();
    let _ = child.wait();
}

/// Kill + respawn the vhsm-ssd proxy so it re-reads its startup-cached
/// `ecu_signing_pub` (the iam-signing pubkey) after a keystore provision. The
/// link-B backend keeps running — it serves the freshly-written keystore from
/// disk — so ONLY the proxy's cache is stale. Wired as
/// `FactoryDeps.post_provision_reload`: component-mgr calls it INSTEAD of the
/// provider's (no-op) stop/start after an HSM keystore install.
pub fn respawn_vhsm(child: &Arc<Mutex<Child>>, spec: &VhsmSpawnSpec) {
    // Recover a poisoned lock — we overwrite the child below regardless.
    let mut guard = child.lock().unwrap_or_else(|p| p.into_inner());
    terminate_child(&mut guard, "vhsm-ssd");
    match spec.spawn() {
        Ok(c) => {
            tracing::info!(
                pid = c.id(),
                "vhsm-ssd respawned post-provision (re-reading iam-signing pubkey)"
            );
            *guard = c;
        }
        Err(e) => tracing::error!(
            error = %e,
            "failed to respawn vhsm-ssd post-provision — guest AUTH may reject until restart"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// A fully-specified config for arg-construction tests (no defaults leaking
    /// in), with the knobs the spec maps from.
    fn cfg_with(
        keystore: &str,
        bind: &str,
        port: u16,
        policy_dir: &str,
        ip_map: Vec<(&str, &str)>,
        audit_log: Option<&str>,
        cross_node_listen: Option<&str>,
    ) -> HsmSupervisorConfig {
        HsmSupervisorConfig {
            keystore: PathBuf::from(keystore),
            bind: bind.parse().unwrap(),
            port,
            policy_dir: PathBuf::from(policy_dir),
            ip_map: ip_map
                .into_iter()
                .map(|(ip, vm)| (ip.parse::<IpAddr>().unwrap(), vm.to_string()))
                .collect(),
            audit_log: audit_log.map(PathBuf::from),
            cross_node_listen: cross_node_listen.map(|a| a.parse().unwrap()),
            ..HsmSupervisorConfig::default()
        }
    }

    fn args_of(spec: &VhsmSpawnSpec) -> Vec<String> {
        spec.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// The vhsm-ssd argv maps every configured field
    /// (keystore/listen/policy-dir/bootstrap-state, one --ip-map per entry,
    /// optional --audit-log + --cross-node-listen), PLUS the connect-only backend
    /// flags appended.
    #[test]
    fn vhsm_spawn_spec_maps_every_field_plus_connect_only() {
        let cfg = cfg_with(
            "/ks",
            "0.0.0.0",
            6000,
            "/pol",
            vec![("10.0.0.2", "vm1"), ("10.0.0.3", "vm2")],
            Some("/var/audit.log"),
            Some("0.0.0.0:7000"),
        );
        let spec = vhsm_spawn_spec(
            &cfg,
            Path::new("/run/hsm.sock"),
            Path::new("/ks/bootstrap.yaml"),
        );

        assert_eq!(spec.listen, "0.0.0.0:6000");
        assert_eq!(spec.daemon_bin, PathBuf::from("vhsm-ssd")); // cfg.daemon == None
        assert_eq!(
            args_of(&spec),
            vec![
                "--keystore",
                "/ks",
                "--listen",
                "0.0.0.0:6000",
                "--policy-dir",
                "/pol",
                "--bootstrap-state",
                "/ks/bootstrap.yaml",
                "--ip-map",
                "10.0.0.2=vm1",
                "--ip-map",
                "10.0.0.3=vm2",
                "--audit-log",
                "/var/audit.log",
                "--cross-node-listen",
                "0.0.0.0:7000",
                "--backend-connect-only",
                "--backend-socket",
                "/run/hsm.sock",
            ],
        );
    }

    /// Minimal config: no ip-map, no audit, no cross-node — only the required
    /// link-A args + the connect-only backend flags.
    #[test]
    fn vhsm_spawn_spec_minimal_has_no_optional_flags() {
        let cfg = cfg_with("/k", "127.0.0.1", 5100, "/p", Vec::new(), None, None);
        let spec = vhsm_spawn_spec(&cfg, Path::new("/s"), Path::new("/b"));
        let args = args_of(&spec);
        assert_eq!(
            args,
            vec![
                "--keystore",
                "/k",
                "--listen",
                "127.0.0.1:5100",
                "--policy-dir",
                "/p",
                "--bootstrap-state",
                "/b",
                "--backend-connect-only",
                "--backend-socket",
                "/s",
            ],
        );
        assert!(!args
            .iter()
            .any(|a| a == "--ip-map" || a == "--audit-log" || a == "--cross-node-listen"));
    }

    /// `basename_or` backs both reclaim paths' pkill/slay target. A configured
    /// absolute path must reduce to the bare process name — `pkill -x` matches on
    /// the name, so passing a path would silently match nothing and the reclaim
    /// would appear to run while killing no orphan.
    #[test]
    fn basename_or_reduces_a_path_to_the_process_name() {
        assert_eq!(
            basename_or(Path::new("/opt/bin/vhsm-ssd"), "fb"),
            "vhsm-ssd"
        );
        assert_eq!(basename_or(Path::new("vhsm-ssd"), "fb"), "vhsm-ssd");
        // No file name at all → the caller's fallback.
        assert_eq!(basename_or(Path::new("/"), "vhsm-ssd"), "vhsm-ssd");
    }

    fn sigkill(pid: u32) {
        // SAFETY: `pid` is a child this test spawned; SIGKILL is a valid signal.
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }

    /// The watchdog replaces an exited backend under the same handle. Once
    /// stopped, it respawns nothing.
    #[test]
    fn the_watchdog_respawns_an_exited_backend_until_stopped() {
        let spawn = || Command::new("sleep").arg("60").spawn();
        let child = Arc::new(Mutex::new(spawn().expect("spawn sleep")));
        let first = child.lock().unwrap().id();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let watch = BackendWatch::start(child.clone(), seen.clone(), WATCH_TIMES, spawn);

        sigkill(first);
        let deadline = Instant::now() + Duration::from_secs(10);
        let respawned = loop {
            {
                let mut c = child.lock().unwrap();
                if c.id() != first && c.try_wait().unwrap().is_none() {
                    break Some(c.id());
                }
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let second = respawned.expect("the watchdog respawned the backend");
        {
            let seen = seen.lock().unwrap();
            assert_eq!((seen.respawns, seen.quick_exits), (1, 1));
            assert!(seen.last_exit.as_deref().unwrap().contains("9"), "{seen:?}");
        }

        watch.stop();
        sigkill(second);
        std::thread::sleep(RESPAWN_DELAY_MIN + 2 * WATCH_INTERVAL);
        let mut c = child.lock().unwrap();
        assert_eq!(c.id(), second, "a stopped watchdog respawns nothing");
        let _ = c.wait();
    }

    /// Exits that keep coming within STABLE_AFTER of their start count up to a
    /// crash loop; health says so once there are CRASH_LOOP_EXITS of them.
    #[test]
    fn quick_exits_in_a_row_are_a_crash_loop() {
        let child = Arc::new(Mutex::new(
            Command::new("true").spawn().expect("spawn true"),
        ));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let watch = BackendWatch::start(child.clone(), seen.clone(), WATCH_TIMES, || {
            Command::new("true").spawn()
        });
        // Delays 1 s, 2 s, 4 s: the third quick exit is seen within ~8 s.
        let deadline = Instant::now() + Duration::from_secs(20);
        while seen.lock().unwrap().quick_exits < CRASH_LOOP_EXITS && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        watch.stop();
        let seen = seen.lock().unwrap();
        let health = BackendHealth {
            watching: false,
            running: false,
            respawns: seen.respawns,
            quick_exits: seen.quick_exits,
            last_exit: seen.last_exit.clone(),
        };
        assert!(health.crash_looping(), "{health:?}");
        assert!(
            health.respawns >= u64::from(CRASH_LOOP_EXITS) - 1,
            "{health:?}"
        );
        let _ = child.lock().unwrap().wait();
    }

    /// Short delays, so a test sees a crash loop clear without waiting a minute.
    const TEST_TIMES: WatchTimes = WatchTimes {
        delay_min: Duration::from_millis(10),
        delay_max: Duration::from_millis(40),
        stable_after: Duration::from_secs(2),
    };

    /// Poll `cond` every 50 ms until it holds or `secs` pass; returns whether it
    /// held.
    fn wait_for(secs: u64, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        cond()
    }

    /// A crash loop clears once the respawned backend has stayed up for the
    /// stable time, without any further exit.
    #[test]
    fn a_backend_that_stays_up_clears_the_crash_loop() {
        use std::sync::atomic::AtomicU32;
        let child = Arc::new(Mutex::new(
            Command::new("true").spawn().expect("spawn true"),
        ));
        let seen = Arc::new(Mutex::new(Seen::default()));
        // Two more quick exits, then a backend that stays up.
        let spawns = AtomicU32::new(0);
        let watch = BackendWatch::start(child.clone(), seen.clone(), TEST_TIMES, move || {
            if spawns.fetch_add(1, Ordering::SeqCst) < 2 {
                Command::new("true").spawn()
            } else {
                Command::new("sleep").arg("60").spawn()
            }
        });

        assert!(
            wait_for(20, || seen.lock().unwrap().quick_exits >= CRASH_LOOP_EXITS),
            "{:?}",
            seen.lock().unwrap()
        );
        assert!(
            wait_for(20, || seen.lock().unwrap().quick_exits == 0),
            "the crash loop clears while the backend stays up: {:?}",
            seen.lock().unwrap()
        );
        assert!(child.lock().unwrap().try_wait().unwrap().is_none());
        watch.stop();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.respawns, 3, "{seen:?}");
        assert!(seen.last_exit.is_some(), "the exit history stays: {seen:?}");
        let mut c = child.lock().unwrap();
        let _ = c.kill();
        let _ = c.wait();
    }

    /// A respawn that fails is retried without counting the one exit again.
    #[test]
    fn a_failed_respawn_does_not_count_the_exit_again() {
        use std::sync::atomic::AtomicU32;
        let child = Arc::new(Mutex::new(
            Command::new("true").spawn().expect("spawn true"),
        ));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let attempts = Arc::new(AtomicU32::new(0));
        let tries = attempts.clone();
        let watch = BackendWatch::start(child.clone(), seen.clone(), TEST_TIMES, move || {
            if tries.fetch_add(1, Ordering::SeqCst) < 2 {
                Err(std::io::Error::other("no backend this time"))
            } else {
                Command::new("sleep").arg("60").spawn()
            }
        });

        assert!(
            wait_for(20, || seen.lock().unwrap().respawns == 1),
            "{:?}",
            seen.lock().unwrap()
        );
        watch.stop();
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        let seen = seen.lock().unwrap();
        assert_eq!((seen.respawns, seen.quick_exits), (1, 1), "{seen:?}");
        assert_eq!(
            seen.last_exit.as_deref(),
            Some("exit status: 0"),
            "{seen:?}"
        );
        let mut c = child.lock().unwrap();
        let _ = c.kill();
        let _ = c.wait();
    }

    /// A child that has already exited and been reaped is not signalled: its
    /// pid may be another process's by now. terminate_child returns at once.
    #[test]
    fn terminate_child_leaves_a_reaped_child_alone() {
        let mut child = Command::new("true").spawn().expect("spawn true");
        child.wait().expect("reap true");
        let started = Instant::now();
        terminate_child(&mut child, "test");
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(child.try_wait().unwrap().is_some());
    }
}
