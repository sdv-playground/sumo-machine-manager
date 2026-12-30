//! Bank activation trait — abstracts the platform-specific step of making
//! a staged bank directory "active" (e.g. IFS copy to boot partition,
//! RT-launcher reload, container image import).
//!
//! Lives in `machine-contract` so that both `host-os-mgr` (the original IFS
//! activator) and `component-mgr` (RT launcher, future backends) can implement
//! the same trait without circular dependencies.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use nv_store::selector::ImageEntry;
use nv_store::types::Bank;

use crate::ResetKind;

/// Errors returned by [`BankActivator::activate`].
#[derive(Debug)]
pub enum BankActivatorError {
    /// An I/O error occurred during activation.
    Io(std::io::Error),
    /// Activation failed for a domain-specific reason.
    Failed(String),
}

impl std::fmt::Display for BankActivatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BankActivatorError::Io(e) => write!(f, "bank activation I/O error: {e}"),
            BankActivatorError::Failed(msg) => write!(f, "bank activation failed: {msg}"),
        }
    }
}

impl std::error::Error for BankActivatorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BankActivatorError::Io(e) => Some(e),
            BankActivatorError::Failed(_) => None,
        }
    }
}

impl From<std::io::Error> for BankActivatorError {
    fn from(e: std::io::Error) -> Self {
        BankActivatorError::Io(e)
    }
}

/// Trait for activating a staged bank directory.
///
/// Implementors perform whatever platform-specific step is needed to
/// make the contents of `bank_dir` the "active" image for their
/// component. Examples:
///
/// - **IFS (host-os)**: copy/write the boot image to the boot partition
/// - **RT launcher**: exec rt-launcher with `--bank <dir> --clear-first`
/// - **Container import**: load an OCI tarball into the container runtime
///
/// `bank_dir` is where the update's payload files are — the bank dir itself
/// for an A/B component, the directory the update is staged in beside the
/// live bank for a single-bank one; read the payloads from it, never from a
/// path of your own. An activation can be cut (power loss) or fail and is
/// then run again on the same `bank_dir`: an activator must be safe to run
/// again after an interrupted or failed run.
pub trait BankActivator: Send + Sync {
    fn activate(&self, bank_dir: &Path) -> Result<(), BankActivatorError>;

    /// What kind of reset is needed to actually run the newly-activated bank.
    ///
    /// Default: [`ResetKind::Local`] — the activator's component can reset
    /// itself locally (qvm process cycle, container restart, daemon SIGHUP).
    ///
    /// Override to [`ResetKind::RequiresEcuReset`] when the activator writes
    /// to a partition whose contents only run after the host reboots
    /// (m7loader writing to the M7 boot partition; IFS activators writing
    /// the next-boot IFS). The orchestrator uses this to coalesce per-
    /// component restarts into a single `PUT {ecu-path}/status/restart`
    /// when the campaign mixes EcuReset-class and Local-class updates.
    fn reset_kind(&self) -> ResetKind {
        ResetKind::Local
    }

    /// `Some`: the content of this component is held outside the node's bank
    /// directory (its own flash, behind a link) and this answers for it. The
    /// engine then takes a part the client does not deliver as present when
    /// the component holds it, reports the component's own banks as what is
    /// installed, and keeps the payload files only while an update runs.
    /// `bank_dir` holds the delivered parts only: the activator must find the
    /// others on its device again, and fail when it cannot.
    ///
    /// Honoured for a single-bank component (the node switches it in one
    /// activation, however many banks the component itself has), and for a
    /// two-bank one of either kind: self-switching or manager-switched
    /// ([`HeldContent::switch`] tells which). An activator that wraps another
    /// forwards it. Default `None`: the bank directory is the component's
    /// content.
    fn held_content(&self) -> Option<&dyn HeldContent> {
        None
    }
}

/// How long the engine waits for a status question: [`HeldContent::running`],
/// and [`HeldContent::report`] together with the `running` asked right before
/// it, one after the other. `running` is given the first third of it
/// ([`HeldCallContext::for_running`]).
pub const HELD_STATUS_LIMIT: Duration = Duration::from_secs(10);

/// How long the engine waits for [`HeldContent::holds`], per part: the
/// component may read the part back from its device and hash it.
pub const HELD_HOLDS_LIMIT: Duration = Duration::from_secs(120);

/// How long the engine waits for [`HeldContent::store_manifest`]. As long as
/// for `holds`: the component may hash the whole bank the manifest is of. One
/// of about 190 MB has taken 39 s.
pub const HELD_STORE_MANIFEST_LIMIT: Duration = HELD_HOLDS_LIMIT;

/// How long the engine waits for [`OwnSwitch::switch`], [`OwnSwitch::commit`]
/// and [`OwnSwitch::rollback`]. An upper guard, not a performance target: each
/// may restart the component, and revert it from outside, which can take over
/// half an hour.
pub const HELD_OPERATION_LIMIT: Duration = Duration::from_secs(45 * 60);

/// What a caller tells the component with each call of [`HeldContent`] and
/// [`OwnSwitch`]: until when it waits for the answer; for `running`, until when
/// the call may take ([`Self::for_running`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldCallContext {
    deadline: Option<Instant>,
}

impl HeldCallContext {
    /// The caller waits until the call returns.
    pub const UNLIMITED: Self = Self { deadline: None };

    /// The caller waits until `deadline`.
    pub const fn until(deadline: Instant) -> Self {
        Self {
            deadline: Some(deadline),
        }
    }

    /// When the caller stops waiting; `None`: it has no limit.
    pub const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// How long the caller still waits, zero once its deadline has passed;
    /// `None`: it has no limit.
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// What `running` gets of a status question: the first third of the time
    /// left, whether or not a [`HeldContent::report`] comes after it. The rest
    /// is the report's, so a component slow to say which bank it runs leaves
    /// time for it, and one that is silent is found out early.
    pub fn for_running(self) -> Self {
        Self {
            deadline: self.remaining().map(|left| Instant::now() + left / 3),
        }
    }
}

/// Answers for the content of a component that holds it itself. See
/// [`BankActivator::held_content`].
///
/// One with two banks is of one of two kinds, and [`Self::switch`] says which:
/// - self-switching (`Some`): it switches, commits and rolls back itself, and
///   has no row in the node's boot vector ([`OwnSwitch`]);
/// - manager-switched (`None`): its bank is a row of the node's boot vector,
///   sealed, committed and rolled back in the node's transaction, and the
///   switch is the node restart. The component writes its idle bank, stores
///   the manifest, says what it holds and which bank it runs
///   ([`Self::running`]). Its activator's reset kind is `RequiresEcuReset`.
///
/// The engine makes every call of this trait and of [`OwnSwitch`] on a thread
/// of its own and waits a limited time, stated at each. The time the call
/// waited for its turn is part of it: the call gets the instant at which the
/// engine stops waiting ([`HeldCallContext`]), which can be much sooner than
/// the whole limit. A call not back by then has failed for the engine, and may
/// still be running: nothing stops it. A component that bounds its calls takes
/// its bound from that instant, not from a clock of its own, and stays below
/// it: it then ends a call itself, with
/// [`HeldContentError::NotInTime`]. Until a call has returned no other is
/// made, except that `store_manifest`, `switch`, `commit` and `rollback` may
/// come while a `running` or `report` is out. A late answer is dropped.
pub trait HeldContent: Send + Sync {
    /// Whether an activation that names `part` can succeed without its payload
    /// being delivered. Asked once per undelivered part when a manifest
    /// arrives. An error reads as "not held": the client must deliver. Limit:
    /// [`HELD_HOLDS_LIMIT`] per part; without an answer by then, or with
    /// [`HeldContentError::NotInTime`], the manifest is refused.
    ///
    /// Asked again for each such part at the execute, before anything is
    /// written: `false` or any error refuses the execute then.
    fn holds(&self, part: &HeldPart, ctx: HeldCallContext) -> Result<bool, HeldContentError>;

    /// What the component holds now, per bank. Read by status polls (the
    /// engine caches the answer for a few seconds): it answers from records,
    /// not by reading the device, and says `Unavailable` promptly when the
    /// component cannot be asked, during an activation included. Limit:
    /// [`HELD_STATUS_LIMIT`], which of a two-bank component also covers the
    /// [`Self::running`] asked right before it: this gets what is left of it,
    /// two thirds at least when `running` kept to its share.
    fn report(&self, ctx: HeldCallContext) -> Result<HeldReport, HeldContentError>;

    /// Store the signed manifest of the update just written (the envelope the
    /// client uploaded, byte for byte) with the content it describes: in the
    /// bank an activation writes. [`Self::report`] returns it with that bank
    /// from then on, until the bank is written again. Called after
    /// [`BankActivator::activate`] succeeded and before the switch; an error
    /// fails the activation. Repeatable, as the activation is. Limit:
    /// [`HELD_STORE_MANIFEST_LIMIT`].
    /// Default: not stored.
    fn store_manifest(
        &self,
        manifest: &[u8],
        ctx: HeldCallContext,
    ) -> Result<(), HeldContentError> {
        let _ = (manifest, ctx);
        Ok(())
    }

    /// `Some`: the component also switches between its banks itself. It is
    /// then an A/B component of the node like any other — an activation leaves
    /// it in trial, the node's verdict commits it or rolls it back — except
    /// that the component carries these out, and nothing of it is in the
    /// node's boot vector. It must be configured with two banks and rollback.
    /// Default `None`: the node switches it.
    fn switch(&self) -> Option<&dyn OwnSwitch> {
        None
    }

    /// The bank the component reports it runs; `None`: it does not say. Read
    /// by status polls (cached like [`Self::report`]), before an update is
    /// staged, executed or committed, and at start. Limit:
    /// [`HELD_STATUS_LIMIT`], of which `ctx` gives the first third.
    ///
    /// A manager-switched component with two banks answers it: an update is
    /// refused while it gives no answer, and a trial is committed only when it
    /// reports the trial bank. Not asked of a single-bank component. Default:
    /// the answer of [`Self::switch`], which a self-switching component
    /// leaves as it is; `None` without one.
    fn running(&self, ctx: HeldCallContext) -> Result<Option<Bank>, HeldContentError> {
        self.switch().map(|s| s.running(ctx)).transpose()
    }
}

/// The switch of a self-switching component, one that changes between its banks
/// itself. Every call is repeatable: it may have been cut, or have succeeded
/// without the node recording it. See [`HeldContent::switch`]. A
/// manager-switched component has none.
///
/// `switch`, `commit` and `rollback` have [`HELD_OPERATION_LIMIT`] each, an
/// upper guard, not how long they should take: keep a tighter limit of your
/// own and return an error. One that overran may still take effect after the
/// engine has recorded it as failed.
pub trait OwnSwitch: Send + Sync {
    /// The bank the component runs now. Read by status polls (cached like
    /// [`HeldContent::report`]), before an update is staged or committed, and
    /// at start; when it cannot be asked at start, the first answer after it
    /// settles the trial. Limit: as for [`HeldContent::running`].
    fn running(&self, ctx: HeldCallContext) -> Result<Bank, HeldContentError>;

    /// Make the component run `to`. `Ok`: it runs `to` now. `Err`: it does
    /// not, and the component has put the previous bank back as far as it
    /// could.
    fn switch(&self, to: Bank, ctx: HeldCallContext) -> Result<(), HeldContentError>;

    /// Keep the running bank: the trial is over.
    fn commit(&self, ctx: HeldCallContext) -> Result<(), HeldContentError>;

    /// Make the component run `to` again, the bank it ran before the trial.
    fn rollback(&self, to: Bank, ctx: HeldCallContext) -> Result<(), HeldContentError>;
}

/// One part of a manifest, as [`HeldContent::holds`] is asked about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPart {
    /// The part's on-medium name, as its payload file would be called.
    pub name: String,
    pub sha256: [u8; 32],
    pub size: u64,
}

/// The parts one bank of a component holds, by part name; `None` = the part is
/// there, but its content is not known without reading the device.
pub type HeldParts = BTreeMap<String, Option<ImageEntry>>;

/// What a component holds, per bank of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeldReport {
    /// The bank the component runs.
    pub active: HeldParts,
    /// The manifest stored with the content of that bank.
    pub active_manifest: HeldManifest,
    /// Its other bank; `None` when it has none.
    pub inactive: Option<HeldParts>,
    /// The manifest stored with the content of the other bank.
    pub inactive_manifest: HeldManifest,
}

impl HeldReport {
    /// The report with each bank judged by `judge`.
    pub fn map_banks(self, judge: impl Fn(HeldParts, HeldManifest) -> HeldBank) -> HeldBanks {
        HeldBanks {
            active: judge(self.active, self.active_manifest),
            inactive: self
                .inactive
                .map(|parts| judge(parts, self.inactive_manifest)),
        }
    }
}

/// The manifest a component stores with the content of a bank.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum HeldManifest {
    /// None is stored.
    #[default]
    None,
    /// The envelope given to [`HeldContent::store_manifest`], byte for byte.
    Signed(Vec<u8>),
    /// A factory one, which nobody signed; `version` is its version label.
    Unsigned { version: Option<String> },
}

/// What the engine makes of a [`HeldReport`]: what is reported as installed.
/// It decides nothing about an update; [`HeldContent::holds`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBanks {
    /// The bank the component runs.
    pub active: HeldBank,
    /// Its other bank; `None` when it has none.
    pub inactive: Option<HeldBank>,
}

/// One bank of [`HeldBanks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBank {
    /// The parts whose content is known: of a signed manifest that holds, the
    /// ones it names; none when it does not hold; else as the component
    /// reports them.
    pub images: BTreeMap<String, ImageEntry>,
    pub manifest: HeldManifestState,
    /// The version label of the manifest, when it names one and holds.
    pub version: Option<String>,
    /// The stored envelope, byte for byte, of a signed manifest that holds.
    pub envelope: Option<Vec<u8>>,
}

impl HeldBank {
    /// A bank as the component reports it, no signature checked: one whose
    /// signed manifest nobody verified is [`HeldManifestState::Invalid`].
    pub fn unverified(parts: HeldParts, manifest: HeldManifest) -> Self {
        let (manifest, version) = match manifest {
            HeldManifest::Signed(_) => {
                return Self {
                    images: BTreeMap::new(),
                    manifest: HeldManifestState::Invalid,
                    version: None,
                    envelope: None,
                }
            }
            HeldManifest::Unsigned { version } => (HeldManifestState::Unsigned, version),
            HeldManifest::None => (HeldManifestState::None, None),
        };
        Self {
            images: parts
                .into_iter()
                .filter_map(|(name, img)| Some((name, img?)))
                .collect(),
            manifest,
            version,
            envelope: None,
        }
    }
}

/// What the manifest stored with a bank's content is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldManifestState {
    /// Its signature verifies, it is for this component, and the component
    /// reports every part it names. The node measures none of them.
    Signed,
    /// A factory one, not signed.
    Unsigned,
    /// None is stored.
    None,
    /// It does not verify, is for another component, names no part with a
    /// digest, or the bank does not hold what it names.
    Invalid,
}

/// Why a component could not answer for its content, or not switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldContentError {
    /// The component cannot be asked (it is down, or its link is).
    Unavailable(String),
    /// The component was not waited for any longer, or not called because it
    /// has not returned from an earlier call: what was asked is not known, or
    /// may still be done.
    NotInTime(String),
    /// The component answers, and did not do what was asked (a bank that does
    /// not come up).
    Failed(String),
}

impl std::fmt::Display for HeldContentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeldContentError::Unavailable(msg) => write!(f, "component unavailable: {msg}"),
            HeldContentError::NotInTime(msg) => {
                write!(f, "component unavailable: not in time: {msg}")
            }
            HeldContentError::Failed(msg) => write!(f, "component failed: {msg}"),
        }
    }
}

impl std::error::Error for HeldContentError {}
