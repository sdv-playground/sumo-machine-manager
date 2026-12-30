//! Node-level update-transaction state — the coordinator logic the
//! [`MachineRegistry`](crate::machine::MachineRegistry) owns. **One update
//! transaction at a time per ECU:** while any component is pending a node
//! reset or in trial (armed, whether or not the node has rebooted since), a
//! new flash session is refused; otherwise a sibling component joins the open
//! `Staging` transaction. Arming is a node operation: the first execute arms
//! every prepared member under one boot-vector seal ([`ArmingMember`]) — so
//! one campaign step stages every component, takes one reboot, then one
//! verdict.
//!
//! Phases: `Idle` → `Staging` (in-memory) → `RebootPending` (a component's
//! install needs a node reset that has not happened yet) → `Trial` (rebooted
//! into the staged banks, or a Local-reset component in trial) → verdict →
//! `Idle`.
//!
//! Every phase is derived from facts, not stored intent: each component
//! registers a [`BanksProbe`] (its [`ComponentBanks`] report: `in_trial`,
//! `pending_reset`), and the node answers "rebooted since arming" through a
//! [`RebootedProbe`] (the boot vector's transaction header, or a host
//! fallback). The coordinator reads them on demand. The derivation itself
//! ([`derive`], [`admit`]) is pure. [`NodeCoordinator`] holds the probes and the
//! in-memory [`Staging`].

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use futures::future::BoxFuture;

use crate::system_bank_state::SharedSystemBankState;
use crate::ComponentBanks;

/// A component's bank report, read on demand (`None` = the component does not
/// report bank contents).
pub type BanksProbe = Arc<dyn Fn() -> Option<ComponentBanks> + Send + Sync>;

/// Whether the node has rebooted since the open trial was armed, given the
/// node's current boot id (`None` = unknown).
pub type RebootedProbe = Arc<dyn Fn(Option<&str>) -> Option<bool> + Send + Sync>;

/// Whether a verdict rollback owes the node a restart, given the node's
/// current boot id (`None` = unknown).
pub type RollbackOwedProbe = Arc<dyn Fn(Option<&str>) -> bool + Send + Sync>;

/// Where a component stands for the node arming (see [`ArmingMember`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberState {
    /// No update session.
    None,
    /// A banked dual-bank update is open but not yet prepared (uploading,
    /// preparing).
    Open,
    /// A banked dual-bank update is content-complete, awaiting activation:
    /// the node arming arms it.
    Prepared,
    /// Armed: awaiting the node reboot and the verdict.
    Armed,
    /// Not part of the arming: an update staged in place, a disable
    /// manifest, a single-bank component.
    Other,
}

/// One component's part in the node arming, registered beside its banks
/// probe. The closures hold the component weakly; a dropped component reads
/// [`MemberState::None`].
#[derive(Clone)]
pub struct ArmingMember {
    /// Where the component stands.
    pub state: Arc<dyn Fn() -> MemberState + Send + Sync>,
    /// What must hold before any member is armed, while the vector can still
    /// be sealed and committed on its own: a component the manager switches
    /// gets its committed row here. `Err` refuses the arming, nothing armed.
    pub ready: Arc<dyn Fn() -> Result<(), String> + Send + Sync>,
    /// Run the component's own execute work: install, activate (its row is
    /// staged on the held vector), armed state. `Err` names the failure.
    pub arm: Arc<dyn Fn() -> BoxFuture<'static, Result<(), String>> + Send + Sync>,
    /// Reverse what `arm` did, back to prepared.
    pub undo: Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>,
    /// After the one seal: settle what the seal makes final (the staging
    /// record).
    pub settle: Arc<dyn Fn() + Send + Sync>,
}

/// The node's update-transaction phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePhase {
    /// No transaction in flight; new sessions allowed.
    Idle,
    /// A component has an open flash session (a transaction is being assembled).
    Staging,
    /// A component's install needs a node reset that has not happened yet (its
    /// installed manifest records the node boot id still running), or a
    /// verdict rolled back a trial the node still runs ([`RebootReason`]). A
    /// plain observation: nothing on the device vetoes a verdict on it; the
    /// orchestrator decides to reset.
    RebootPending,
    /// Rebooted into the staged banks (or a Local-reset component in trial);
    /// components await a verdict.
    Trial,
}

impl NodePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            NodePhase::Idle => "Idle",
            NodePhase::Staging => "Staging",
            NodePhase::RebootPending => "RebootPending",
            NodePhase::Trial => "Trial",
        }
    }
}

/// Why the node owes a restart in `RebootPending`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RebootReason {
    /// An install needs the node reset to run.
    #[default]
    Activation,
    /// A verdict rolled back a trial the node still runs: the reset brings up
    /// the restored banks.
    Rollback,
}

impl RebootReason {
    pub fn as_str(self) -> &'static str {
        match self {
            RebootReason::Activation => "activation",
            RebootReason::Rollback => "rollback",
        }
    }
}

/// A snapshot of the node update-transaction state — what the gate decides on and
/// the `x-ota-update-state` SOVD resource reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeUpdateState {
    pub phase: NodePhase,
    pub components: Vec<String>,
    /// Components pending a node reset: their install needs a node reset that
    /// has not happened yet (`ComponentBanks::pending_reset`).
    pub reboot_owed: Vec<String>,
    /// Why the restart is owed; `Some` only in `RebootPending`.
    pub reboot_reason: Option<RebootReason>,
    /// Whether the node has rebooted since arming (`None` = unknown).
    pub rebooted_since_arming: Option<bool>,
}

impl NodeUpdateState {
    pub fn idle() -> Self {
        Self {
            phase: NodePhase::Idle,
            components: Vec::new(),
            reboot_owed: Vec::new(),
            reboot_reason: None,
            rebooted_since_arming: None,
        }
    }
}

/// The in-memory `Staging` session — ephemeral. A crash before activation
/// abandons it (nothing is activated, so it's safe).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Staging {
    pub components: Vec<String>,
}

/// The node-level facts: the components' bank reports and the node's reboot
/// observation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Durable {
    /// Components pending a node reset (`ComponentBanks::pending_reset`).
    pub reboot_owed: Vec<String>,
    /// Why `reboot_owed` owes the restart; meaningful only while it is not
    /// empty.
    pub reboot_reason: RebootReason,
    /// Whether the node has rebooted since the open trial was armed (the
    /// [`RebootedProbe`]); `None` = unknown.
    pub rebooted_since_arming: Option<bool>,
}

/// A new flash session was admitted.
#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    /// Opened a fresh transaction (`Idle` → `Staging`).
    OpenedNew,
    /// Joined the open transaction (a sibling component).
    Joined,
}

/// A new flash session was refused — maps to SOVD `Busy` / HTTP 409.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// These components are pending a node reset.
    RebootPending(Vec<String>),
    /// These components are in trial (armed, or booted into) or being armed;
    /// the node awaits a verdict.
    Trial(Vec<String>),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::RebootPending(c) => write!(
                f,
                "an unresolved update owes a node reboot for {c:?} — reboot the node if not yet done, then commit or roll back before starting a new flash"
            ),
            Refused::Trial(c) => write!(
                f,
                "node owes a verdict for in-trial {c:?} — commit or roll back before starting a new flash"
            ),
        }
    }
}

/// Derive the node phase + snapshot from the durable facts, the in-trial
/// components and the in-memory `staging`. Precedence: RebootPending (a
/// component pending a node reset) > Trial (a component in trial) > Staging >
/// Idle — a transaction advances through those, and the most-advanced one wins.
/// `rebooted_since_arming` is reported only while a component is in trial or
/// pending a reset; otherwise `None`.
pub fn derive(
    durable: &Durable,
    in_trial: &[String],
    staging: Option<&Staging>,
) -> NodeUpdateState {
    if !durable.reboot_owed.is_empty() {
        return NodeUpdateState {
            phase: NodePhase::RebootPending,
            components: durable.reboot_owed.clone(),
            reboot_owed: durable.reboot_owed.clone(),
            reboot_reason: Some(durable.reboot_reason),
            rebooted_since_arming: durable.rebooted_since_arming,
        };
    }
    if !in_trial.is_empty() {
        return NodeUpdateState {
            phase: NodePhase::Trial,
            components: in_trial.to_vec(),
            reboot_owed: vec![],
            reboot_reason: None,
            rebooted_since_arming: durable.rebooted_since_arming,
        };
    }
    // Nothing in trial or pending: the reboot answer describes no open trial
    // (a leftover header), so it is unknown.
    if let Some(s) = staging {
        return NodeUpdateState {
            phase: NodePhase::Staging,
            components: s.components.clone(),
            reboot_owed: vec![],
            reboot_reason: None,
            rebooted_since_arming: None,
        };
    }
    NodeUpdateState::idle()
}

/// Decide whether to admit a new flash session for `comp`, mutating the
/// in-memory `staging` on success. Refuses while any component is pending a
/// node reset (`RebootPending`), then while any component is in trial
/// (`Trial`): an armed node is closed — the arming armed every prepared
/// member, so a newcomer would join a transaction already executed —
/// whether or not the node has rebooted since; otherwise opens a fresh
/// session or joins the open one.
pub fn admit(
    comp: &str,
    durable: &Durable,
    in_trial: &[String],
    staging: &mut Option<Staging>,
) -> Result<Admit, Refused> {
    if !durable.reboot_owed.is_empty() {
        return Err(Refused::RebootPending(durable.reboot_owed.clone()));
    }
    if !in_trial.is_empty() {
        return Err(Refused::Trial(in_trial.to_vec()));
    }
    match staging {
        None => {
            *staging = Some(Staging {
                components: vec![comp.to_string()],
            });
            Ok(Admit::OpenedNew)
        }
        Some(s) => {
            if !s.components.iter().any(|x| x == comp) {
                s.components.push(comp.to_string());
            }
            Ok(Admit::Joined)
        }
    }
}

/// One component's facts for the node derivation.
type Report = (String, ComponentBanks);

/// The ids of the reports matching `keep`, in registration order.
fn labels(reports: &[Report], keep: impl Fn(&ComponentBanks) -> bool) -> Vec<String> {
    reports
        .iter()
        .filter(|(_, b)| keep(b))
        .map(|(id, _)| id.clone())
        .collect()
}

/// The node's update-transaction coordinator — the single home for the
/// node-level ("uber-component") update state. Owns the in-memory [`Staging`],
/// the components' [`BanksProbe`]s, the node's [`RebootedProbe`] and the gate; built once and shared (`Arc`)
/// into each component (for the `start_flash` gate) and the SOVD layer
/// (reboot / verdict / the `x-ota-update-state` report).
#[derive(Default)]
pub struct NodeCoordinator {
    staging: RwLock<Option<Staging>>,
    /// Component id -> its bank report, in registration order.
    probes: RwLock<Vec<(String, BanksProbe)>>,
    /// Whether the node has rebooted since arming. `None` = no source (the
    /// answer is unknown).
    rebooted: RwLock<Option<RebootedProbe>>,
    /// Whether a verdict rollback owes the node a restart. `None` = no source
    /// (a restart owed is then an activation's).
    rollback_owed: Option<RollbackOwedProbe>,
    /// The node's current boot id (the components record it into the installs
    /// they seal, which is how `pending_reset` is observed). `None` = unknown.
    node_boot_id: Option<String>,
    /// The shared boot vector the node arming holds its seal on. `None` = no
    /// vector wired: each component arms alone, as before.
    boot_vector: Option<SharedSystemBankState>,
    /// Component id -> its part in the node arming, in registration order.
    members: RwLock<Vec<(String, ArmingMember)>>,
    /// Held by every execute (`finalize_flash`) on this node for its whole
    /// run, so nothing else stages on or writes the vector during an
    /// arming. An async lock: the execute awaits while holding it.
    arming_lock: futures::lock::Mutex<()>,
    /// An arming is in progress: a new session is refused.
    arming: AtomicBool,
}

impl NodeCoordinator {
    /// Build a coordinator with no probes registered.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the node's current boot id.
    pub fn with_node_boot_id(mut self, id: impl Into<String>) -> Self {
        self.node_boot_id = Some(id.into());
        self
    }

    /// The node's current boot id, if known.
    pub fn node_boot_id(&self) -> Option<&str> {
        self.node_boot_id.as_deref()
    }

    /// Answer "rebooted since arming" from the boot vector's transaction
    /// header (the boot id recorded at seal, whatever the reset kind), and
    /// whether a verdict rollback owes the restart from the same header.
    /// The node arming holds its seal on the same vector
    /// ([`with_boot_vector`](Self::with_boot_vector)).
    pub fn with_system_bank(mut self, system_bank: SharedSystemBankState) -> Self {
        self = self.with_boot_vector(system_bank.clone());
        let sb = system_bank.clone();
        self.rollback_owed = Some(Arc::new(move |boot_id| {
            sb.read()
                .expect("selector poisoned")
                .rollback_restart_owed(boot_id)
        }));
        self.with_rebooted_probe(Arc::new(move |boot_id| {
            system_bank
                .read()
                .expect("selector poisoned")
                .rebooted_since_arming(boot_id)
        }))
    }

    /// The shared boot vector the node arming holds its one seal on. Without
    /// it each component arms alone, sealing its own row, as before.
    pub fn with_boot_vector(mut self, system_bank: SharedSystemBankState) -> Self {
        self.boot_vector = Some(system_bank);
        self
    }

    /// Answer "rebooted since arming" with `probe`, replacing any earlier one.
    pub fn with_rebooted_probe(mut self, probe: RebootedProbe) -> Self {
        *self.rebooted.get_mut().expect("rebooted lock poisoned") = Some(probe);
        self
    }

    /// Install `probe` only when no source is set yet — the fallback a
    /// component registers when the host wired no boot vector.
    pub fn register_rebooted_fallback(&self, probe: RebootedProbe) {
        self.rebooted
            .write()
            .expect("rebooted lock poisoned")
            .get_or_insert(probe);
    }

    /// Register `component_id`'s bank report, replacing any earlier probe for
    /// the same id.
    pub fn register_banks_probe(&self, component_id: &str, probe: BanksProbe) {
        let mut probes = self.probes.write().expect("probes lock poisoned");
        match probes.iter_mut().find(|(id, _)| id == component_id) {
            Some(entry) => entry.1 = probe,
            None => probes.push((component_id.to_string(), probe)),
        }
    }

    /// Register `component_id`'s part in the node arming, replacing any
    /// earlier one for the same id.
    pub fn register_member(&self, component_id: &str, member: ArmingMember) {
        let mut members = self.members.write().expect("members lock poisoned");
        match members.iter_mut().find(|(id, _)| id == component_id) {
            Some(entry) => entry.1 = member,
            None => members.push((component_id.to_string(), member)),
        }
    }

    /// The registered arming members, in registration order.
    pub fn members(&self) -> Vec<(String, ArmingMember)> {
        self.members.read().expect("members lock poisoned").clone()
    }

    /// The shared boot vector the node arming holds its seal on, if wired.
    pub fn boot_vector(&self) -> Option<&SharedSystemBankState> {
        self.boot_vector.as_ref()
    }

    /// Take the node's execute lock (see `arming_lock`).
    pub async fn lock_arming(&self) -> futures::lock::MutexGuard<'_, ()> {
        self.arming_lock.lock().await
    }

    /// Mark an arming in progress (or over); while it is, a new session is
    /// refused.
    pub fn set_arming(&self, on: bool) {
        self.arming.store(on, Ordering::SeqCst);
    }

    /// Whether an arming is in progress.
    pub fn is_arming(&self) -> bool {
        self.arming.load(Ordering::SeqCst)
    }

    /// Read every registered probe that reports.
    fn reports(&self) -> Vec<Report> {
        self.probes
            .read()
            .expect("probes lock poisoned")
            .iter()
            .filter_map(|(id, probe)| probe().map(|b| (id.clone(), b)))
            .collect()
    }

    /// Components pending a node reset.
    pub fn pending_reset_labels(&self) -> Vec<String> {
        labels(&self.reports(), |b| b.pending_reset)
    }

    /// Components in trial (armed or booted into).
    pub fn in_trial_labels(&self) -> Vec<String> {
        labels(&self.reports(), |b| b.in_trial)
    }

    /// Whether the node has rebooted since the open trial was armed (`None` =
    /// unknown or no source).
    pub fn rebooted_since_arming(&self) -> Option<bool> {
        let probe = self
            .rebooted
            .read()
            .expect("rebooted lock poisoned")
            .clone();
        probe.and_then(|p| p(self.node_boot_id()))
    }

    /// The node-level facts.
    pub fn durable(&self) -> Durable {
        self.durable_of(&self.reports())
    }

    fn durable_of(&self, reports: &[Report]) -> Durable {
        let rollback = self
            .rollback_owed
            .as_ref()
            .is_some_and(|p| p(self.node_boot_id()));
        Durable {
            reboot_owed: labels(reports, |b| b.pending_reset),
            reboot_reason: if rollback {
                RebootReason::Rollback
            } else {
                RebootReason::Activation
            },
            rebooted_since_arming: self.rebooted_since_arming(),
        }
    }

    /// Remove `comp` from the open staging session (its flash resolved); clears
    /// the session when the last component leaves — so the report returns to
    /// `Idle` instead of showing a stale `Staging`.
    pub fn remove_from_staging(&self, comp: &str) {
        let mut staging = self.staging.write().expect("staging lock poisoned");
        if let Some(s) = staging.as_mut() {
            s.components.retain(|c| c != comp);
            if s.components.is_empty() {
                *staging = None;
            }
        }
    }

    /// Admit (or refuse -> SOVD 409) a new flash session for `comp`, from the
    /// registered probes (see [`admit`]). Mutates the in-memory staging on admit.
    /// Refused as `Trial` of the staged components while an arming is in
    /// progress: they are being armed.
    pub fn gate_new_session(&self, comp: &str) -> Result<Admit, Refused> {
        let reports = self.reports();
        let durable = self.durable_of(&reports);
        let in_trial = labels(&reports, |b| b.in_trial);
        let mut staging = self.staging.write().expect("staging lock poisoned");
        if self.is_arming() {
            return Err(Refused::Trial(
                staging
                    .as_ref()
                    .map(|s| s.components.clone())
                    .unwrap_or_default(),
            ));
        }
        admit(comp, &durable, &in_trial, &mut staging)
    }

    /// The node's current update-transaction state (for the `x-ota-update-state`
    /// resource), combining the probes' facts with the in-memory staging.
    pub fn node_update_state(&self) -> NodeUpdateState {
        let reports = self.reports();
        let durable = self.durable_of(&reports);
        let in_trial = labels(&reports, |b| b.in_trial);
        let staging = self.staging.read().expect("staging lock poisoned");
        derive(&durable, &in_trial, staging.as_ref())
    }

    /// Take and clear the in-memory staging — called when the node reboot is
    /// issued, so the transaction leaves `Staging`; the components' bank reports
    /// carry it from there. Returns what was staged.
    pub fn take_staging(&self) -> Option<Staging> {
        self.staging.write().expect("staging lock poisoned").take()
    }

    /// Drop the in-memory staging (an abandoned `Staging` window).
    pub fn clear_staging(&self) {
        *self.staging.write().expect("staging lock poisoned") = None;
    }
}

/// Read-or-create the durable per-boot nonce (§7.1) at `path` — the value a node
/// binary hands to [`NodeCoordinator::with_node_boot_id`] and its components.
///
/// The offboard flash engine treats a CHANGED `node_boot_id` as proof the node
/// rebooted, so on hardware the witness must NOT rotate when the respawn wrapper
/// re-execs the node binary after a SIGTERM — only a real kernel reboot (which
/// clears `path`: the caller puts it on a RAM-backed fs such as `/tmp`) may rotate
/// it. So: reuse a well-formed existing nonce; mint and persist one when the file
/// is absent or malformed; on any IO error fall back to a fresh per-process uuid
/// (the pre-fix behavior) so an unwritable `path` degrades safely instead of
/// aborting startup.
pub fn read_or_create_boot_id(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(existing) => {
            let trimmed = existing.trim();
            if uuid::Uuid::parse_str(trimmed).is_ok() {
                return trimmed.to_string();
            }
            tracing::warn!(path = %path.display(), "node-boot-id malformed — regenerating");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "node-boot-id unreadable — per-process nonce");
            return uuid::Uuid::new_v4().to_string();
        }
    }
    // Absent or malformed: mint and persist atomically (write tmp + rename). A
    // failed persist degrades to a per-process nonce — returned, but not durable.
    let id = uuid::Uuid::new_v4().to_string();
    let tmp = path.with_extension("tmp");
    let persisted =
        std::fs::write(&tmp, format!("{id}\n")).and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = persisted {
        tracing::warn!(path = %path.display(), error = %e, "node-boot-id not persisted — per-process nonce");
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BankContents;
    use nv_store::types::Bank;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn banks(in_trial: bool, pending_reset: bool) -> ComponentBanks {
        ComponentBanks {
            active: BankContents {
                bank: Bank::A,
                images: Default::default(),
                install_boot_id: None,
                update_id: None,
                sealed: false,
            },
            inactive: None,
            in_trial,
            pending_reset,
        }
    }

    fn probe(in_trial: bool, pending_reset: bool) -> BanksProbe {
        Arc::new(move || Some(banks(in_trial, pending_reset)))
    }

    #[test]
    fn idle_opens_a_new_session() {
        let mut staging = None;
        let r = admit("vm1", &Durable::default(), &[], &mut staging);
        assert_eq!(r.unwrap(), Admit::OpenedNew);
        assert_eq!(staging.unwrap().components, ids(&["vm1"]));
    }

    #[test]
    fn a_sibling_joins_the_transaction() {
        let mut staging = Some(Staging {
            components: ids(&["vm1"]),
        });
        let r = admit("vm2", &Durable::default(), &[], &mut staging);
        assert_eq!(r.unwrap(), Admit::Joined);
        assert_eq!(staging.unwrap().components, ids(&["vm1", "vm2"]));
    }

    fn rebooted(answer: Option<bool>) -> RebootedProbe {
        Arc::new(move |_| answer)
    }

    #[test]
    fn reboot_pending_refuses_any_new_session() {
        // rt is pending a node reset; vm1 must be refused so it does not join
        // rt's owed reboot.
        let durable = Durable {
            reboot_owed: ids(&["rt"]),
            rebooted_since_arming: Some(false),
            ..Default::default()
        };
        let mut staging = None;
        let r = admit("vm1", &durable, &ids(&["rt"]), &mut staging);
        assert_eq!(r.unwrap_err(), Refused::RebootPending(ids(&["rt"])));
        assert!(staging.is_none());
        // Still refused once the reboot has been observed — rt is no longer
        // pending, but its trial now awaits the verdict.
        let durable = Durable {
            reboot_owed: vec![],
            rebooted_since_arming: Some(true),
            ..Default::default()
        };
        let r = admit("vm1", &durable, &ids(&["rt"]), &mut staging);
        assert_eq!(r.unwrap_err(), Refused::Trial(ids(&["rt"])));
        assert!(staging.is_none());
    }

    #[test]
    fn trial_refuses_a_new_session_before_and_after_the_reboot() {
        // An armed node is closed: the arming armed every prepared member.
        for answer in [Some(false), None, Some(true)] {
            let mut staging = None;
            let durable = Durable {
                rebooted_since_arming: answer,
                ..Default::default()
            };
            let r = admit("vm1", &durable, &ids(&["vm2"]), &mut staging);
            assert_eq!(r.unwrap_err(), Refused::Trial(ids(&["vm2"])), "{answer:?}");
            assert!(staging.is_none());
        }
    }

    #[test]
    fn derive_walks_idle_staging_trial_rebootpending() {
        // Idle
        assert_eq!(
            derive(&Durable::default(), &[], None).phase,
            NodePhase::Idle
        );
        // Staging
        let st = Staging {
            components: ids(&["vm1"]),
        };
        let s = derive(&Durable::default(), &[], Some(&st));
        assert_eq!(s.phase, NodePhase::Staging);
        assert_eq!(s.reboot_owed, Vec::<String>::new());
        assert_eq!(s.rebooted_since_arming, None);
        // Trial from in-trial (nothing pending), reboot reported as observed
        let durable = Durable {
            rebooted_since_arming: Some(true),
            ..Default::default()
        };
        let s = derive(&durable, &ids(&["vm1"]), Some(&st));
        assert_eq!(s.phase, NodePhase::Trial);
        assert_eq!(s.components, ids(&["vm1"]));
        assert_eq!(s.reboot_owed, Vec::<String>::new());
        assert_eq!(s.rebooted_since_arming, Some(true));
        // Pending a reset -> RebootPending dominates, whatever the node reports
        for answer in [Some(false), None] {
            let durable = Durable {
                reboot_owed: ids(&["rt"]),
                rebooted_since_arming: answer,
                ..Default::default()
            };
            let s = derive(&durable, &ids(&["rt", "vm1"]), Some(&st));
            assert_eq!(s.phase, NodePhase::RebootPending);
            assert_eq!(s.components, ids(&["rt"]));
            assert_eq!(s.reboot_owed, ids(&["rt"]));
            assert_eq!(s.reboot_reason, Some(RebootReason::Activation));
            assert_eq!(s.rebooted_since_arming, answer);
        }
    }

    #[test]
    fn idle_node_with_a_stale_probe_answer_reports_none() {
        let c = NodeCoordinator::new().with_rebooted_probe(rebooted(Some(true)));
        c.register_banks_probe("vm1", probe(false, false));
        let st = c.node_update_state();
        assert_eq!(st.phase, NodePhase::Idle);
        assert_eq!(st.rebooted_since_arming, None);
        c.gate_new_session("vm1").unwrap();
        let st = c.node_update_state();
        assert_eq!(st.phase, NodePhase::Staging);
        assert_eq!(st.rebooted_since_arming, None);
    }

    #[test]
    fn gate_refuses_while_a_probe_reports_pending_reset() {
        let c = NodeCoordinator::new();
        c.register_banks_probe("rt", probe(true, true));
        assert_eq!(
            c.gate_new_session("vm1").unwrap_err(),
            Refused::RebootPending(ids(&["rt"]))
        );
        assert_eq!(c.node_update_state().phase, NodePhase::RebootPending);
    }

    #[test]
    fn gate_refuses_an_in_trial_sibling_before_the_node_reboots() {
        for answer in [Some(false), None] {
            let c = NodeCoordinator::new().with_rebooted_probe(rebooted(answer));
            c.register_banks_probe("vm2", probe(true, false));
            assert_eq!(
                c.gate_new_session("vm1").unwrap_err(),
                Refused::Trial(ids(&["vm2"])),
                "{answer:?}"
            );
            assert_eq!(c.node_update_state().phase, NodePhase::Trial);
        }
    }

    #[test]
    fn gate_refuses_while_an_arming_runs() {
        let c = NodeCoordinator::new();
        c.register_banks_probe("vm1", probe(false, false));
        c.gate_new_session("vm1").unwrap();
        c.set_arming(true);
        assert_eq!(
            c.gate_new_session("vm2").unwrap_err(),
            Refused::Trial(ids(&["vm1"]))
        );
        assert_eq!(c.node_update_state().components, ids(&["vm1"]));
        c.set_arming(false);
        assert_eq!(c.gate_new_session("vm2").unwrap(), Admit::Joined);
    }

    fn member(state: MemberState) -> ArmingMember {
        ArmingMember {
            state: Arc::new(move || state),
            ready: Arc::new(|| Ok(())),
            arm: Arc::new(|| Box::pin(async { Ok(()) })),
            undo: Arc::new(|| Box::pin(async {})),
            settle: Arc::new(|| {}),
        }
    }

    #[test]
    fn register_member_replaces_the_same_id_in_registration_order() {
        let c = NodeCoordinator::new();
        c.register_member("vm1", member(MemberState::Open));
        c.register_member("vm2", member(MemberState::Prepared));
        c.register_member("vm1", member(MemberState::Armed));
        let members: Vec<(String, MemberState)> = c
            .members()
            .into_iter()
            .map(|(id, m)| (id, (m.state)()))
            .collect();
        assert_eq!(
            members,
            vec![
                ("vm1".to_string(), MemberState::Armed),
                ("vm2".to_string(), MemberState::Prepared)
            ]
        );
    }

    #[test]
    fn gate_refuses_an_in_trial_node_once_it_rebooted() {
        let c = NodeCoordinator::new().with_rebooted_probe(rebooted(Some(true)));
        c.register_banks_probe("vm2", probe(true, false));
        assert_eq!(
            c.gate_new_session("vm1").unwrap_err(),
            Refused::Trial(ids(&["vm2"]))
        );
        assert_eq!(c.node_update_state().phase, NodePhase::Trial);
    }

    #[test]
    fn gate_admits_when_no_probe_reports_trial_or_pending_reset() {
        let c = NodeCoordinator::new().with_rebooted_probe(rebooted(Some(true)));
        c.register_banks_probe("vm1", probe(false, false));
        c.register_banks_probe("vm2", Arc::new(|| None));
        assert_eq!(c.gate_new_session("vm1").unwrap(), Admit::OpenedNew);
        assert_eq!(c.gate_new_session("vm2").unwrap(), Admit::Joined);
        let st = c.node_update_state();
        assert_eq!(st.phase, NodePhase::Staging);
        assert_eq!(st.components, ids(&["vm1", "vm2"]));
    }

    #[test]
    fn register_banks_probe_replaces_the_same_id() {
        let c = NodeCoordinator::new();
        c.register_banks_probe("vm1", probe(true, true));
        c.register_banks_probe("vm1", probe(false, false));
        assert!(c.pending_reset_labels().is_empty());
        assert!(c.in_trial_labels().is_empty());
    }

    #[test]
    fn labels_follow_the_bank_reports() {
        let c = NodeCoordinator::new();
        c.register_banks_probe("rt", probe(true, true));
        c.register_banks_probe("vm1", probe(true, false));
        c.register_banks_probe("vm2", probe(false, false));
        assert_eq!(c.pending_reset_labels(), ids(&["rt"]));
        assert_eq!(c.in_trial_labels(), ids(&["rt", "vm1"]));
        assert_eq!(c.durable().reboot_owed, ids(&["rt"]));
    }

    #[test]
    fn rebooted_since_arming_comes_from_the_rebooted_probe() {
        // No source: unknown, whatever the components report.
        let c = NodeCoordinator::new();
        c.register_banks_probe("vm1", probe(true, true));
        assert_eq!(c.rebooted_since_arming(), None);
        // The probe is asked with the node's boot id.
        let c = NodeCoordinator::new()
            .with_node_boot_id("boot-b")
            .with_rebooted_probe(Arc::new(|id| Some(id == Some("boot-b"))));
        assert_eq!(c.rebooted_since_arming(), Some(true));
        // A fallback does not replace the host's source…
        c.register_rebooted_fallback(rebooted(Some(false)));
        assert_eq!(c.rebooted_since_arming(), Some(true));
        // …but fills in when there is none.
        let c = NodeCoordinator::new();
        c.register_rebooted_fallback(rebooted(Some(false)));
        assert_eq!(c.rebooted_since_arming(), Some(false));
    }

    #[test]
    fn with_system_bank_reads_the_transaction_header() {
        use crate::system_bank_state::{InMemorySelectorStore, SystemBankManager};
        let mut m = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        m.stage("vm1", Bank::A, Default::default());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("vm1", Bank::B, Default::default());
        m.seal(Some("boot-a")).unwrap();
        let sb: SharedSystemBankState = Arc::new(RwLock::new(m));
        let at = |id: &str| {
            NodeCoordinator::new()
                .with_node_boot_id(id)
                .with_system_bank(sb.clone())
                .rebooted_since_arming()
        };
        assert_eq!(at("boot-a"), Some(false));
        assert_eq!(at("boot-b"), Some(true));
    }

    #[test]
    fn a_restart_owed_by_a_verdict_rollback_reads_as_rollback() {
        use crate::system_bank_state::{InMemorySelectorStore, Reason, SystemBankManager};
        let mut m = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        m.stage("host", Bank::A, Default::default());
        m.seal(None).unwrap();
        m.commit().unwrap();
        m.stage("host", Bank::B, Default::default());
        m.seal(Some("boot-a")).unwrap();
        m.observe_node_boot("boot-b").unwrap();
        m.rollback(Reason::Verdict).unwrap();
        let sb: SharedSystemBankState = Arc::new(RwLock::new(m));
        let at = |id: &str| {
            let c = NodeCoordinator::new()
                .with_node_boot_id(id)
                .with_system_bank(sb.clone());
            c.register_banks_probe("host", probe(false, true));
            c.node_update_state()
        };
        let st = at("boot-b");
        assert_eq!(st.phase, NodePhase::RebootPending);
        assert_eq!(st.reboot_reason, Some(RebootReason::Rollback));
        // Another boot: a restart owed there is an activation's.
        assert_eq!(at("boot-c").reboot_reason, Some(RebootReason::Activation));
        // Nothing owed: no reason.
        let c = NodeCoordinator::new()
            .with_node_boot_id("boot-b")
            .with_system_bank(sb.clone());
        c.register_banks_probe("host", probe(false, false));
        assert_eq!(c.node_update_state().phase, NodePhase::Idle);
        assert_eq!(c.node_update_state().reboot_reason, None);
    }

    #[test]
    fn node_boot_id_defaults_to_none_and_is_settable() {
        assert_eq!(NodeCoordinator::new().node_boot_id(), None);
        assert_eq!(
            NodeCoordinator::new()
                .with_node_boot_id("abc")
                .node_boot_id(),
            Some("abc")
        );
    }
}

#[cfg(test)]
mod boot_id_tests {
    use super::read_or_create_boot_id;

    fn is_uuid(s: &str) -> bool {
        uuid::Uuid::parse_str(s).is_ok()
    }

    #[test]
    fn creates_when_absent_and_reuses_after() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node-boot-id");

        let first = read_or_create_boot_id(&path);
        assert!(is_uuid(&first), "minted a well-formed uuid");
        assert!(path.exists(), "persisted the nonce file");

        // A re-exec (second read) reuses the persisted nonce — the reboot witness
        // must NOT rotate.
        let second = read_or_create_boot_id(&path);
        assert_eq!(first, second, "reused the persisted nonce across calls");
    }

    #[test]
    fn reuses_existing_well_formed_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node-boot-id");
        let existing = uuid::Uuid::new_v4().to_string();
        std::fs::write(&path, format!("{existing}\n")).unwrap();

        let got = read_or_create_boot_id(&path);
        assert_eq!(got, existing, "returned the existing nonce (trimmed)");
    }

    #[test]
    fn rejects_malformed_and_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node-boot-id");
        std::fs::write(&path, "not-a-uuid\n").unwrap();

        let minted = read_or_create_boot_id(&path);
        assert!(
            is_uuid(&minted),
            "malformed content is replaced with a uuid"
        );
        // Overwritten on disk: the next read reuses the minted value, not the garbage.
        assert_eq!(
            read_or_create_boot_id(&path),
            minted,
            "overwrote the malformed file"
        );
    }

    #[test]
    fn io_error_falls_back_to_fresh_per_process() {
        // Parent dir does not exist → both the read and the atomic write fail (uid-
        // robust, unlike chmod which root bypasses). The nonce can't be persisted, so
        // each call mints a fresh per-process uuid (the pre-fix behavior).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-subdir").join("node-boot-id");

        let a = read_or_create_boot_id(&path);
        let b = read_or_create_boot_id(&path);
        assert!(
            is_uuid(&a) && is_uuid(&b),
            "still returns well-formed uuids"
        );
        assert_ne!(a, b, "un-persistable nonce is fresh per process");
        assert!(!path.exists(), "nothing was written");
    }
}
