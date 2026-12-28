//! Bank activation trait — abstracts the platform-specific step of making
//! a staged bank directory "active" (e.g. IFS copy to boot partition,
//! RT-launcher reload, container image import).
//!
//! Lives in `machine-contract` so that both `host-os-mgr` (the original IFS
//! activator) and `component-mgr` (RT launcher, future backends) can implement
//! the same trait without circular dependencies.

use std::collections::BTreeMap;
use std::path::Path;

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
    /// two-bank one that also switches itself ([`HeldContent::switch`]). An
    /// activator that wraps another forwards it. Default `None`: the bank
    /// directory is the component's content.
    fn held_content(&self) -> Option<&dyn HeldContent> {
        None
    }
}

/// Answers for the content of a component that holds it itself. See
/// [`BankActivator::held_content`].
pub trait HeldContent: Send + Sync {
    /// Whether an activation that names `part` can succeed without its payload
    /// being delivered. Asked once per undelivered part when a manifest
    /// arrives. An error reads as "not held": the client must deliver.
    fn holds(&self, part: &HeldPart) -> Result<bool, HeldContentError>;

    /// What the component holds now, per bank. Read by status polls (the
    /// engine caches the answer for a few seconds): it answers from records,
    /// not by reading the device, and says `Unavailable` promptly when the
    /// component cannot be asked, during an activation included.
    fn report(&self) -> Result<HeldReport, HeldContentError>;

    /// `Some`: the component also switches between its banks itself. It is
    /// then an A/B component of the node like any other — an activation leaves
    /// it in trial, the node's verdict commits it or rolls it back — except
    /// that the component carries these out, and nothing of it is in the
    /// node's boot vector. It must be configured with two banks and rollback.
    /// Default `None`: the node switches it.
    fn switch(&self) -> Option<&dyn OwnSwitch> {
        None
    }
}

/// The switch of a component that changes between its banks itself. Every call
/// is repeatable: it may have been cut, or have succeeded without the node
/// recording it. See [`HeldContent::switch`].
pub trait OwnSwitch: Send + Sync {
    /// The bank the component runs now. Read by status polls (cached like
    /// [`HeldContent::report`]), before an update is staged, and at start.
    fn running(&self) -> Result<Bank, HeldContentError>;

    /// Make the component run `to`. `Ok`: it runs `to` now. `Err`: it does
    /// not, and the component has put the previous bank back as far as it
    /// could.
    fn switch(&self, to: Bank) -> Result<(), HeldContentError>;

    /// Keep the running bank: the trial is over.
    fn commit(&self) -> Result<(), HeldContentError>;

    /// Make the component run `to` again, the bank it ran before the trial.
    fn rollback(&self, to: Bank) -> Result<(), HeldContentError>;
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
    /// Its other bank; `None` when it has none.
    pub inactive: Option<HeldParts>,
}

/// Why a component could not answer for its content, or not switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldContentError {
    /// The component cannot be asked (it is down, or its link is).
    Unavailable(String),
    /// The component answers, and did not do what was asked (a bank that does
    /// not come up).
    Failed(String),
}

impl std::fmt::Display for HeldContentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeldContentError::Unavailable(msg) => write!(f, "component unavailable: {msg}"),
            HeldContentError::Failed(msg) => write!(f, "component failed: {msg}"),
        }
    }
}

impl std::error::Error for HeldContentError {}
