//! Executable contracts for [`BankProvider`] implementations — test builds
//! only (`test-seams`). A provider passes the contracts that apply to it; a
//! platform runs them against its own provider in its own tests.

use std::fmt::Debug;
use std::io::Write;

use nv_store::types::Bank;

use crate::bank_provider::{BankError, BankProvider, FirmwareIdentity, RequiredPart};

/// One single-bank update and the hooks
/// [`exercise_single_bank_activation`] drives it with.
pub struct SingleBankUpdate<'a, S> {
    /// The provider's bank — its only one.
    pub bank: Bank,
    /// The update's one part: its name, bytes and SHA-256.
    pub part: &'a str,
    pub bytes: &'a [u8],
    pub sha256: [u8; 32],
    /// The gen the update is sealed at: the gen NV holds for the bank, plus
    /// one — what the NV install record raises it to.
    pub gen: u64,
    /// Make the provider's activator fail (`true`) or succeed (`false`).
    pub fail_activator: &'a dyn Fn(bool),
    /// The NV install record the engine writes between `activate` and
    /// `promote` (gen, security floor, fw meta).
    pub record_install: &'a dyn Fn(),
    /// The NV state that moves only with the installed record, comparably.
    pub nv_state: &'a dyn Fn() -> S,
}

/// What `read_installed` answers for `bank`, comparably: gen, files and the
/// signed bytes, `None` for `NotInstalled`. Any other error panics.
type Installed = Option<(u64, Vec<(String, [u8; 32])>, Option<Vec<u8>>)>;

fn installed(provider: &dyn BankProvider, bank: Bank) -> Installed {
    match provider.read_installed(bank) {
        Ok(fw) => Some((
            fw.gen,
            fw.files.into_iter().map(|f| (f.name, f.sha256)).collect(),
            fw.raw,
        )),
        Err(BankError::NotInstalled) => None,
        Err(e) => panic!("read_installed({bank:?}): {e}"),
    }
}

/// The single-bank activation contract: a bank's installed record names
/// exactly the update whose activation last returned `Ok`, and the NV state
/// moves only with it.
///
/// Stages and seals `update` through the provider (`prune_target`,
/// `open_payload_writer`, `seal`), then activates it with the activator
/// failing — `activate` must return `Err`, the installed record and the NV
/// state must be as before, and `settle_recorded` must find nothing owed,
/// before and after — then again, with no new upload, with it
/// succeeding: the installed record stays the previous one through
/// `activate`, the NV install record (`record_install`) and up to `promote`,
/// after which it is the update (`gen`, and the part by name and digest).
/// Panics on the first violation.
pub fn exercise_single_bank_activation<S: PartialEq + Debug>(
    provider: &dyn BankProvider,
    update: SingleBankUpdate<'_, S>,
) {
    let bank = update.bank;
    let before = installed(provider, bank);
    let nv_before = (update.nv_state)();

    provider.prune_target(bank, &[]).expect("prune_target");
    let mut sink = provider
        .open_payload_writer(bank, update.part)
        .expect("open_payload_writer");
    sink.write_all(update.bytes).expect("write the part");
    sink.flush().expect("flush the part");
    drop(sink);
    let required = [RequiredPart {
        name: update.part.to_string(),
        size: update.bytes.len() as u64,
        sha256: update.sha256,
    }];
    let identity = FirmwareIdentity {
        version: Some("contract".into()),
        ..Default::default()
    };
    provider
        .seal(bank, identity, update.gen, &required)
        .expect("seal");
    assert_eq!(
        installed(provider, bank),
        before,
        "a staged, sealed update reads as installed before its activation"
    );

    assert!(
        !provider.settle_recorded(bank).expect("settle_recorded"),
        "settle_recorded installed an update nothing activated"
    );
    (update.fail_activator)(true);
    assert!(
        provider.activate(bank).is_err(),
        "activate returned Ok although the activator failed"
    );
    assert!(
        !provider
            .settle_recorded(bank)
            .expect("settle_recorded after a failed activation"),
        "settle_recorded installed an update whose activation failed"
    );
    assert_eq!(
        installed(provider, bank),
        before,
        "a failed activation changed the installed record"
    );
    assert_eq!(
        (update.nv_state)(),
        nv_before,
        "a failed activation moved the NV state"
    );

    (update.fail_activator)(false);
    provider
        .activate(bank)
        .expect("activate again, no new upload");
    assert_eq!(
        installed(provider, bank),
        before,
        "the update reads as installed before its NV record and promote"
    );
    (update.record_install)();
    assert_eq!(
        installed(provider, bank),
        before,
        "the update reads as installed before promote"
    );
    provider.promote(bank).expect("promote");
    let (gen, files, _) =
        installed(provider, bank).expect("the promoted update reads as not installed");
    assert_eq!(gen, update.gen, "the installed record's gen");
    assert!(
        files
            .iter()
            .any(|(name, sha)| name == update.part && *sha == update.sha256),
        "the installed record does not list {} at its digest: {files:?}",
        update.part
    );
}
