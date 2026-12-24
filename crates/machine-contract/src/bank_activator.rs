//! Bank activation trait — abstracts the platform-specific step of making
//! a staged bank directory "active" (e.g. IFS copy to boot partition,
//! RT-launcher reload, container image import).
//!
//! Lives in `machine-contract` so that both `host-os-mgr` (the original IFS
//! activator) and `component-mgr` (RT launcher, future backends) can implement
//! the same trait without circular dependencies.

use std::path::Path;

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
}
