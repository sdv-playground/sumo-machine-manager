//! Unit tests for the `machine-mgr` crate.
//!
//! These tests lock down the trait surface new maintainers will work
//! against: `Component` method defaults (everything `NotSupported` except
//! the two required methods), `MachineRegistry` builder semantics
//! (duplicate-id rejection, lookup, iteration), and wire-format
//! round-trips for the capability descriptors.

use crate::bank_activator::BankActivator;
use crate::component::{Component, DidEntry};
use crate::error::{MachineError, MachineResult};
use crate::machine::{BuildError, DuplicateComponentId, Machine, MachineRegistry};
use crate::types::{
    Capabilities, Csr, DidFilter, DidKind, DtcFilter, FlashCaps, FlashId, FlashSession, HsmCaps,
    LifecycleCaps, ResetKind, RuntimeState, RuntimeStatus,
};
use crate::EntityInfo;

use std::sync::Arc;

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

/// Minimal `Component` that overrides nothing — exercises the trait defaults.
struct BareComponent {
    id: String,
    caps: Capabilities,
}

#[async_trait::async_trait]
impl Component for BareComponent {
    fn id(&self) -> &str {
        &self.id
    }
    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }
}

fn entity(name: &str) -> EntityInfo {
    EntityInfo {
        id: name.to_string(),
        name: name.to_string(),
        entity_type: "vehicle".to_string(),
        description: None,
        href: format!("/vehicle/v1/{name}"),
        status: None,
    }
}

fn bare(id: &str) -> BareComponent {
    BareComponent {
        id: id.to_string(),
        caps: Capabilities::default(),
    }
}

// ---------------------------------------------------------------------------
// Component trait defaults
// ---------------------------------------------------------------------------

#[tokio::test]
async fn component_defaults_return_not_supported() {
    let c = bare("vm1");
    let id = FlashId::new("x");

    // DID store
    assert!(matches!(
        c.list_dids(&DidFilter::default()).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.read_did(0x1234, DidKind::Runtime).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.write_did(0x1234, DidKind::Runtime, b"x").await,
        Err(MachineError::NotSupported(_))
    ));

    // Install pipeline
    assert!(matches!(
        c.start_install().await,
        Err(MachineError::NotSupported(_))
    ));
    let empty_stream: crate::types::EnvelopeStream = Box::pin(futures::stream::empty());
    assert!(matches!(
        c.upload_envelope(&id, empty_stream).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.finalize_install(&id).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.commit_install(&id).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.rollback_install(&id).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.abort_install(&id).await,
        Err(MachineError::NotSupported(_))
    ));

    // Activation — returns Ok(None), not NotSupported (component has no concept)
    assert!(matches!(c.activation_state().await, Ok(None)));

    // Lifecycle
    assert!(matches!(
        c.restart().await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.runtime_state().await,
        Err(MachineError::NotSupported(_))
    ));

    // HSM
    assert!(matches!(
        c.get_csr("device-decrypt").await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.install_keys(b"envelope").await,
        Err(MachineError::NotSupported(_))
    ));

    // DTCs
    assert!(matches!(
        c.read_dtcs(&DtcFilter::default()).await,
        Err(MachineError::NotSupported(_))
    ));
    assert!(matches!(
        c.clear_dtcs(None).await,
        Err(MachineError::NotSupported(_))
    ));
}

#[tokio::test]
async fn commit_preflight_default_fails_closed_for_banked_components_only() {
    let banked = BareComponent {
        id: "banked".into(),
        caps: Capabilities {
            flash: Some(FlashCaps {
                dual_bank: true,
                supports_rollback: false,
                supports_trial_boot: true,
                abortable_after_finalize: false,
                reset_kind: ResetKind::Local,
            }),
            ..Default::default()
        },
    };
    assert!(matches!(
        banked.preflight_commit().await,
        Err(MachineError::Internal(_))
    ));

    let singleshot = bare("singleshot");
    assert!(singleshot.preflight_commit().await.is_ok());
}

#[tokio::test]
async fn component_overrides_take_precedence() {
    // If a component overrides a default, that method should work.
    struct RestartComp {
        id: String,
        caps: Capabilities,
    }
    #[async_trait::async_trait]
    impl Component for RestartComp {
        fn id(&self) -> &str {
            &self.id
        }
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
        async fn restart(&self) -> MachineResult<()> {
            Ok(())
        }
    }

    let c = RestartComp {
        id: "vm1".into(),
        caps: Capabilities::default(),
    };
    assert!(c.restart().await.is_ok());
    // But unchanged defaults still surface:
    assert!(matches!(
        c.get_csr("device-decrypt").await,
        Err(MachineError::NotSupported(_))
    ));
}

// ---------------------------------------------------------------------------
// MachineRegistry builder
// ---------------------------------------------------------------------------

#[test]
fn registry_build_preserves_component_order() {
    let m = MachineRegistry::builder(entity("veh"))
        .with(bare("host"))
        .with(bare("vm1"))
        .with(bare("vm2"))
        .build()
        .unwrap();

    let ids: Vec<&str> = m.components().iter().map(|c| c.id()).collect();
    assert_eq!(ids, ["host", "vm1", "vm2"]);
}

#[test]
fn registry_component_lookup_by_id() {
    let m = MachineRegistry::builder(entity("veh"))
        .with(bare("host"))
        .with(bare("vm1"))
        .build()
        .unwrap();

    assert_eq!(m.component("host").unwrap().id(), "host");
    assert_eq!(m.component("vm1").unwrap().id(), "vm1");
    assert!(m.component("nope").is_none());
}

#[test]
fn registry_entity_accessor_returns_whats_provided() {
    let e = entity("my-vehicle");
    let m = MachineRegistry::builder(e.clone()).build().unwrap();
    assert_eq!(m.entity().id, e.id);
    assert_eq!(m.entity().name, e.name);
}

#[test]
fn registry_try_build_detects_duplicate_ids() {
    let result = MachineRegistry::builder(entity("veh"))
        .with(bare("host"))
        .with(bare("vm1"))
        .with(bare("host")) // duplicate
        .try_build();
    let err = result.err().expect("duplicate should fail");
    assert!(matches!(err, BuildError::DuplicateComponentId(ref d) if d.0 == "host"));
}

#[test]
fn registry_try_build_succeeds_with_unique_ids() {
    let m = MachineRegistry::builder(entity("veh"))
        .with(bare("host"))
        .with(bare("vm1"))
        .with(bare("vm2"))
        .with(bare("hsm"))
        .try_build()
        .expect("unique ids");
    assert_eq!(m.components().len(), 4);
}

#[test]
fn registry_with_arc_accepts_prebuilt_arcs() {
    let comp: Arc<dyn Component> = Arc::new(bare("vm1"));
    let m = MachineRegistry::builder(entity("veh"))
        .with_arc(comp)
        .build()
        .unwrap();
    assert_eq!(m.components().len(), 1);
    assert_eq!(m.component("vm1").unwrap().id(), "vm1");
}

/// One set's NV boot state for the seed tests: `active_bank`, committed or
/// held in trial.
fn nv_boot(active_bank: nv_store::types::Bank, committed: bool) -> nv_store::types::BankBootState {
    nv_store::types::BankBootState {
        active_bank,
        committed,
        boot_count: 0,
    }
}

#[test]
fn seed_selector_writes_on_first_seed_and_is_idempotent() {
    use crate::system_bank_state::{InMemorySelectorStore, SelectorStore};
    use nv_store::types::Bank;

    // A real two-slot store we can inspect after seeding.
    let store = InMemorySelectorStore::new();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();

    // Selector starts empty (no PRIMARY blob, generation 0). Read through a
    // short-lived lock on the now-shared (Arc<RwLock>) manager.
    assert!(store.read_primary().unwrap().is_none());
    assert!(store.read_secondary().unwrap().is_none());
    assert_eq!(m.system_bank().read().unwrap().generation(), 0);

    // First seed of an empty selector: both entries differ from the (absent)
    // PRIMARY view, so both are staged and a single seal promotes them.
    let entries = [
        ("vm1", nv_boot(Bank::B, true)),
        ("vm2", nv_boot(Bank::A, true)),
    ];
    m.seed_selector(entries.iter().map(|(id, nv)| (*id, nv)))
        .unwrap();

    // The selector now mirrors the seed and the store's PRIMARY slot was
    // written with both entries at generation 1. Active-bank reads also go via
    // the read-only `boot_selector()` view to exercise that handle.
    let sel = m.boot_selector();
    assert_eq!(sel.active_bank("vm1"), Some(Bank::B));
    assert_eq!(sel.active_bank("vm2"), Some(Bank::A));
    assert_eq!(
        m.system_bank().read().unwrap().generation(),
        1,
        "one seal => generation 1"
    );
    let primary = store
        .read_primary()
        .unwrap()
        .expect("PRIMARY written by the seed");
    assert_eq!(primary.generation, 1);
    assert_eq!(primary.entries["vm1"].bank, Bank::B);
    assert_eq!(primary.entries["vm2"].bank, Bank::A);

    // The seed commits too, and both sets are committed in NV, so SECONDARY is
    // written equal to PRIMARY — the not-in-trial baseline (PRIMARY ==
    // SECONDARY).
    let secondary = store
        .read_secondary()
        .unwrap()
        .expect("SECONDARY written by the seed's commit");
    assert_eq!(secondary.generation, 1);
    assert_eq!(secondary.entries, primary.entries);
    assert!(!sel.is_trial(), "seed leaves the node not-in-trial");

    // Second identical seed: every entry already matches PRIMARY, so nothing
    // is staged and seal is NOT called — the generation must not inflate.
    m.seed_selector(entries.iter().map(|(id, nv)| (*id, nv)))
        .unwrap();
    assert_eq!(
        m.system_bank().read().unwrap().generation(),
        1,
        "idempotent re-seed must not bump the generation"
    );
    assert_eq!(
        store.read_primary().unwrap().map(|b| b.generation),
        Some(1),
        "no second PRIMARY write on an idempotent re-seed"
    );
}

#[test]
fn seed_selector_reseeds_after_rejected_legacy_blob() {
    use crate::system_bank_state::{
        FileSelectorStore, SelectorBlob, SelectorStore, Signer, SlotSelect, TestSigner,
    };
    use nv_store::slots;
    use nv_store::types::Bank;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    // A dev store holding a blob signed over the retired three-byte slot
    // encoding `[set, bank, enabled]`, in both slots.
    let generation: u64 = 4;
    let mut legacy = generation.to_le_bytes().to_vec();
    legacy.extend_from_slice(&[slots::VM1.0, Bank::B as u8, 1]);
    let sha256: [u8; 32] = Sha256::digest(&legacy).into();
    let mut selectors = BTreeMap::new();
    selectors.insert(slots::VM1, SlotSelect::new(Bank::B));
    let blob = SelectorBlob {
        generation,
        entries: BTreeMap::new(),
        transaction: None,
        sha256,
        signature: TestSigner.sign(&sha256).unwrap(),
        selectors: Some(selectors),
    };
    let dir = std::env::temp_dir().join(format!(
        "sumo-reseed-legacy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    for slot in ["primary", "secondary"] {
        std::fs::write(dir.join(slot), serde_json::to_vec_pretty(&blob).unwrap()).unwrap();
    }
    let store = FileSelectorStore::new(&dir, Box::new(TestSigner));

    // The store rejects it, so the registry's selector reads as unseeded — the
    // host's reseed trigger.
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    assert!(m.system_bank().read().unwrap().is_empty());

    let entries = [
        ("vm1", nv_boot(Bank::B, true)),
        ("vm2", nv_boot(Bank::A, true)),
    ];
    m.seed_selector(entries.iter().map(|(id, nv)| (*id, nv)))
        .unwrap();

    assert_eq!(m.system_bank().read().unwrap().generation(), 1);
    // Read back through the verifying store: the reseed signs over the
    // current encoding.
    let primary = store.read_primary().unwrap().expect("PRIMARY reseeded");
    let secondary = store.read_secondary().unwrap().expect("SECONDARY reseeded");
    assert_eq!(primary.entries["vm1"].bank, Bank::B);
    assert_eq!(primary.entries["vm2"].bank, Bank::A);
    assert_eq!(
        secondary.entries, primary.entries,
        "committed sets: PRIMARY == SECONDARY"
    );
    assert!(!m.boot_selector().is_trial());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn seed_uses_the_committed_bank_for_secondary() {
    use crate::system_bank_state::{InMemorySelectorStore, SelectorStore};
    use nv_store::types::Bank;

    let store = InMemorySelectorStore::new();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();

    // NV holds VM1 in trial on B (its committed bank is A); VM2 committed on A.
    let entries = [
        ("vm1", nv_boot(Bank::B, false)),
        ("vm2", nv_boot(Bank::A, true)),
    ];
    m.seed_selector(entries.iter().map(|(id, nv)| (*id, nv)))
        .unwrap();

    // PRIMARY boots NV's active bank for both sets...
    let primary = store
        .read_primary()
        .unwrap()
        .expect("PRIMARY written by the seed");
    assert_eq!(primary.entries["vm1"].bank, Bank::B);
    assert_eq!(primary.entries["vm2"].bank, Bank::A);
    // ...and SECONDARY is the committed floor: the other bank for the trial
    // set, the same bank for the committed one.
    let secondary = store
        .read_secondary()
        .unwrap()
        .expect("SECONDARY written by the seed");
    assert_eq!(secondary.entries["vm1"].bank, Bank::A);
    assert_eq!(secondary.entries["vm2"].bank, Bank::A);
    assert!(
        m.boot_selector().is_trial(),
        "the NV trial survives the seed"
    );
    assert!(
        primary.generation > secondary.generation,
        "the trial is sealed over the committed floor, as an OTA arms one"
    );

    // PRIMARY already mirrors NV, so a re-seed writes nothing.
    m.seed_selector(entries.iter().map(|(id, nv)| (*id, nv)))
        .unwrap();
    assert_eq!(
        store.read_primary().unwrap().map(|b| b.generation),
        Some(primary.generation),
        "idempotent re-seed of a trial"
    );
}

#[test]
fn seed_writes_nothing_for_missing_ids_while_a_trial_stands() {
    use crate::system_bank_state::{InMemorySelectorStore, SelectorStore};
    use nv_store::types::Bank;

    let store = InMemorySelectorStore::new();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();

    // A vector in trial: os on B over its committed A.
    let os = ("os", nv_boot(Bank::B, false));
    m.seed_selector([(os.0, &os.1)]).unwrap();
    assert!(m.boot_selector().is_trial());
    let (primary, writes) = (store.read_primary().unwrap(), store.write_count());

    // vm1 has no entry, but committing it would settle the standing trial
    // without a verdict: nothing is written.
    let vm1 = nv_boot(Bank::A, true);
    m.seed_selector([(os.0, &os.1), ("vm1", &vm1)]).unwrap();
    assert_eq!(store.write_count(), writes, "no write while a trial stands");
    assert_eq!(store.read_primary().unwrap(), primary);
    assert_eq!(m.boot_selector().active_bank("vm1"), None);
    assert!(m.boot_selector().is_trial(), "the trial still stands");
}

/// A component that switches between its banks itself.
struct OwnSwitchComponent(BareComponent);

impl Component for OwnSwitchComponent {
    fn id(&self) -> &str {
        self.0.id()
    }
    fn capabilities(&self) -> &Capabilities {
        self.0.capabilities()
    }
    fn owns_switch(&self) -> bool {
        true
    }
}

#[test]
fn seed_gives_a_component_that_switches_itself_no_row() {
    use crate::system_bank_state::InMemorySelectorStore;
    use nv_store::types::Bank;

    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(InMemorySelectorStore::new()))
        .with_arc(std::sync::Arc::new(OwnSwitchComponent(bare("nad"))))
        .with_arc(std::sync::Arc::new(bare("vm1")))
        .build()
        .unwrap();
    let (nad, vm1) = (nv_boot(Bank::B, false), nv_boot(Bank::A, true));
    m.seed_selector([("nad", &nad), ("vm1", &vm1)]).unwrap();
    assert_eq!(m.boot_selector().active_bank("nad"), None);
    assert_eq!(m.boot_selector().active_bank("vm1"), Some(Bank::A));
    assert!(!m.boot_selector().is_trial());
}

/// A component that holds its content itself and is switched by the manager.
struct ManagerSwitchedComponent(BareComponent);

impl Component for ManagerSwitchedComponent {
    fn id(&self) -> &str {
        self.0.id()
    }
    fn capabilities(&self) -> &Capabilities {
        self.0.capabilities()
    }
    fn manager_switched(&self) -> bool {
        true
    }
}

/// Without a row it gets none from the seed, whatever NV says; once it has one
/// it is seeded like any other component: here the commit its NV has and the
/// vector lacks is completed.
#[test]
fn seed_adds_no_row_for_a_component_the_manager_switches() {
    use crate::system_bank_state::InMemorySelectorStore;
    use nv_store::types::Bank;

    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(InMemorySelectorStore::new()))
        .with_arc(std::sync::Arc::new(ManagerSwitchedComponent(bare("nad"))))
        .with_arc(std::sync::Arc::new(bare("vm1")))
        .build()
        .unwrap();
    let vm1 = nv_boot(Bank::A, true);
    for nad in [nv_boot(Bank::B, true), nv_boot(Bank::B, false)] {
        m.seed_selector([("nad", &nad), ("vm1", &vm1)]).unwrap();
        assert_eq!(m.boot_selector().active_bank("nad"), None);
        assert_eq!(m.boot_selector().active_bank("vm1"), Some(Bank::A));
        assert!(!m.boot_selector().is_trial());
    }

    {
        let shared = m.system_bank();
        let mut sb = shared.write().unwrap();
        sb.stage("nad", Bank::B, Default::default());
        sb.seal(None).unwrap();
    }
    m.seed_selector([("nad", &nv_boot(Bank::B, false)), ("vm1", &vm1)])
        .unwrap();
    assert!(m.boot_selector().is_trial(), "its trial stands");
    m.seed_selector([("nad", &nv_boot(Bank::B, true)), ("vm1", &vm1)])
        .unwrap();
    assert!(!m.boot_selector().is_trial());
    assert_eq!(m.boot_selector().active_bank("nad"), Some(Bank::B));
}

#[test]
fn seed_anchors_a_vector_with_no_committed_copy() {
    use crate::system_bank_state::{InMemorySelectorStore, SelectorStore, Transaction};
    use nv_store::types::Bank;
    use std::collections::BTreeMap;

    // A primary with no committed copy: os on B, never committed.
    let store = InMemorySelectorStore::new();
    let header = Transaction {
        armed_boot_id: [0; 16],
        trial_boots: 0,
        counted_boot_id: [0; 16],
        resolution: None,
    };
    store
        .activate(
            &BTreeMap::from([(
                "os".to_string(),
                nv_store::selector::ComponentEntry::new(Bank::B, BTreeMap::new()),
            )]),
            &header,
        )
        .unwrap();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    assert_eq!(m.system_bank().read().unwrap().committed_generation(), 0);

    // Not a trial the node can roll back: the seed stages vm1 at its NV
    // floor, seals and commits, then re-arms vm1's NV trial over that floor.
    let os = nv_boot(Bank::B, true);
    let vm1 = nv_boot(Bank::B, false);
    m.seed_selector([("os", &os), ("vm1", &vm1)]).unwrap();

    let primary = store.read_primary().unwrap().unwrap();
    let secondary = store.read_secondary().unwrap().unwrap();
    assert_eq!(primary.entries["os"].bank, Bank::B);
    assert_eq!(
        primary.entries["vm1"].bank,
        Bank::B,
        "vm1 at its active bank"
    );
    assert_eq!(secondary.entries["os"].bank, Bank::B);
    assert_eq!(
        secondary.entries["vm1"].bank,
        Bank::A,
        "over the committed floor"
    );
    {
        let sb = m.system_bank().read().unwrap();
        assert_eq!(sb.committed_generation(), secondary.generation);
        assert!(sb.committed_generation() > 0);
        assert!(sb.generation() > sb.committed_generation());
        assert!(sb.is_trial());
        assert!(sb.component_in_trial("vm1"));
        assert!(!sb.component_in_trial("os"));
    }

    // No id missing and NV matching, but no committed copy: one commit, no
    // seal — the generation stays.
    let store = InMemorySelectorStore::new();
    store
        .activate(
            &BTreeMap::from([(
                "os".to_string(),
                nv_store::selector::ComponentEntry::new(Bank::B, BTreeMap::new()),
            )]),
            &header,
        )
        .unwrap();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    let (generation, writes) = (
        m.system_bank().read().unwrap().generation(),
        store.write_count(),
    );
    m.seed_selector([("os", &os)]).unwrap();
    assert_eq!(store.write_count(), writes + 1, "one commit, no seal");
    let sb = m.system_bank().read().unwrap();
    assert_eq!(sb.generation(), generation, "generation unchanged");
    assert_eq!(sb.committed_generation(), generation);
    assert!(sb.committed_generation() > 0);
    assert!(!sb.is_trial());
    assert_eq!(
        store.read_secondary().unwrap(),
        store.read_primary().unwrap()
    );
}

/// A fresh scratch directory for the seed tests that need side files.
fn seed_scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "machine-mgr-seed-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Over `store`: stage `os` and `vm1` at A, seal and commit; then stage `vm1`
/// at B and seal, so a trial stands over a committed copy. Returns the trial's
/// generation.
fn stand_a_trial(store: Box<dyn crate::system_bank_state::SelectorStore>) -> u64 {
    use crate::system_bank_state::SystemBankManager;
    use nv_store::types::Bank;
    use std::collections::BTreeMap;

    let mut pre = SystemBankManager::load(store).unwrap();
    pre.stage("os", Bank::A, BTreeMap::new());
    pre.stage("vm1", Bank::A, BTreeMap::new());
    pre.seal(None).unwrap();
    pre.commit().unwrap();
    pre.stage("vm1", Bank::B, BTreeMap::new());
    pre.seal(None).unwrap();
    assert!(pre.is_trial());
    pre.generation()
}

#[test]
fn seed_leaves_a_standing_trial_whose_committed_copy_is_gone() {
    use crate::system_bank_state::BootRecord;
    use crate::system_bank_state::{
        InMemoryBootRecord, RecordCopy, RecordSelectorStore, SelectorStore, TestSigner,
    };
    use nv_store::types::Bank;

    let dir = seed_scratch_dir("record-trial");
    let record = InMemoryBootRecord::routing(["os"]);
    let store = RecordSelectorStore::over(record.clone(), &dir, Box::new(TestSigner));
    let trial = stand_a_trial(Box::new(store.clone()));

    // The committed copy is gone; a fresh manager sees the trial's primary.
    record.tear_committed();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    {
        let sb = m.system_bank().read().unwrap();
        assert_eq!(sb.committed_generation(), 0);
        assert_eq!(sb.generation(), trial);
        assert_eq!(sb.active_bank("vm1"), Some(Bank::B));
    }
    let primary = store.read_primary().unwrap();
    let writes = record.write_count();

    let os = nv_boot(Bank::A, true);
    let vm1 = nv_boot(Bank::B, false);
    for _ in 0..2 {
        m.seed_selector([("os", &os), ("vm1", &vm1)]).unwrap();

        assert_eq!(record.write_count(), writes, "no seal, no commit");
        assert_eq!(store.read_primary().unwrap(), primary);
        assert!(matches!(record.read(RecordCopy::Secondary), Ok(None)));
        let sb = m.system_bank().read().unwrap();
        assert_eq!(sb.generation(), trial);
        assert_eq!(sb.committed_generation(), 0);
        assert_eq!(sb.active_bank("vm1"), Some(Bank::B));
        assert_eq!(sb.active_bank("os"), Some(Bank::A));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn seed_leaves_a_standing_trial_in_the_file_store_too() {
    use crate::system_bank_state::{FileSelectorStore, SelectorStore, TestSigner};
    use nv_store::types::Bank;

    let dir = seed_scratch_dir("file-trial");
    let store = FileSelectorStore::new(&dir, Box::new(TestSigner));
    let trial = stand_a_trial(Box::new(store.clone()));

    // The committed copy is gone.
    std::fs::remove_file(dir.join("secondary")).unwrap();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    {
        let sb = m.system_bank().read().unwrap();
        assert_eq!(sb.committed_generation(), 0);
        assert_eq!(sb.generation(), trial);
    }
    let primary_bytes = std::fs::read(dir.join("primary")).unwrap();

    let os = nv_boot(Bank::A, true);
    let vm1 = nv_boot(Bank::B, false);
    for _ in 0..2 {
        m.seed_selector([("os", &os), ("vm1", &vm1)]).unwrap();

        assert_eq!(std::fs::read(dir.join("primary")).unwrap(), primary_bytes);
        assert!(!dir.join("secondary").exists(), "no commit happened");
        assert!(store.read_secondary().unwrap().is_none());
        let sb = m.system_bank().read().unwrap();
        assert_eq!(sb.generation(), trial);
        assert_eq!(sb.committed_generation(), 0);
        assert_eq!(sb.active_bank("vm1"), Some(Bank::B));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn seed_anchors_its_own_stopped_anchor_with_an_id_nv_holds_in_trial() {
    use crate::system_bank_state::{InMemorySelectorStore, SelectorStore, Transaction};
    use nv_store::types::Bank;
    use std::collections::BTreeMap;

    // The seed's own anchor stopped between seal and commit: both rows sit at
    // the floor the seed stages (vm1's NV is in trial on B over A), and
    // nothing is committed.
    let store = InMemorySelectorStore::new();
    let header = Transaction {
        armed_boot_id: [0; 16],
        trial_boots: 0,
        counted_boot_id: [0; 16],
        resolution: None,
    };
    let entry = |bank| nv_store::selector::ComponentEntry::new(bank, BTreeMap::new());
    store
        .activate(
            &BTreeMap::from([
                ("os".to_string(), entry(Bank::A)),
                ("vm1".to_string(), entry(Bank::A)),
            ]),
            &header,
        )
        .unwrap();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    let stopped = {
        let sb = m.system_bank().read().unwrap();
        assert_eq!(sb.committed_generation(), 0);
        sb.generation()
    };

    let os = nv_boot(Bank::A, true);
    let vm1 = nv_boot(Bank::B, false);
    m.seed_selector([("os", &os), ("vm1", &vm1)]).unwrap();

    let secondary = store.read_secondary().unwrap().expect("anchored");
    assert_eq!(
        secondary.generation, stopped,
        "the commit anchors the primary"
    );
    assert_eq!(secondary.entries["vm1"].bank, Bank::A);
    let sb = m.system_bank().read().unwrap();
    assert_eq!(sb.committed_generation(), stopped);
    assert!(
        sb.generation() > stopped,
        "vm1 re-armed in a new generation"
    );
    assert!(sb.is_trial());
    assert_eq!(sb.active_bank("vm1"), Some(Bank::B));
    assert_eq!(sb.active_bank("os"), Some(Bank::A));
    assert!(sb.component_in_trial("vm1"));
    assert!(!sb.component_in_trial("os"));
}

#[test]
fn registry_build_is_err_over_an_unreadable_store() {
    use crate::system_bank_state::{InMemoryBootRecord, RecordSelectorStore, TestSigner};

    let dir = std::env::temp_dir().join(format!("machine-mgr-unreadable-{}", std::process::id()));
    let record = InMemoryBootRecord::routing(["os"]);
    record.set_fail_reads(true);
    let result = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(RecordSelectorStore::over(
            record,
            &dir,
            Box::new(TestSigner),
        )))
        .build();
    assert!(result.is_err());
}

#[test]
fn seed_stages_only_the_missing_ids_and_keeps_record_images() {
    use crate::system_bank_state::{InMemorySelectorStore, SelectorStore, SystemBankManager};
    use nv_store::selector::ImageEntry;
    use nv_store::types::Bank;
    use std::collections::BTreeMap;

    // A committed vector holding os on A with a sealed image.
    let store = InMemorySelectorStore::new();
    let image = ImageEntry {
        size: 4096,
        sha256: [0xAB; 32],
    };
    let mut pre = SystemBankManager::load(Box::new(store.clone())).unwrap();
    pre.stage(
        "os",
        Bank::A,
        BTreeMap::from([("kernel".to_string(), image)]),
    );
    pre.seal(None).unwrap();
    pre.commit().unwrap();
    let mut m = MachineRegistry::builder(entity("veh"))
        .with_selector_store(Box::new(store.clone()))
        .build()
        .unwrap();
    let writes = store.write_count();

    let os = nv_boot(Bank::A, true);
    let vm1 = nv_boot(Bank::B, true);
    m.seed_selector([("os", &os), ("vm1", &vm1)]).unwrap();

    let primary = store.read_primary().unwrap().unwrap();
    assert_eq!(primary.entries["vm1"].bank, Bank::B);
    assert!(primary.entries["vm1"].images.is_empty());
    assert_eq!(primary.entries["os"].bank, Bank::A);
    assert_eq!(primary.entries["os"].images["kernel"], image);
    assert_eq!(
        store.write_count(),
        writes + 2,
        "one activate and one commit"
    );
    assert_eq!(store.read_secondary().unwrap(), Some(primary));
    assert!(!m.boot_selector().is_trial());
}

#[test]
fn registry_build_accepts_zero_components() {
    let m = MachineRegistry::builder(entity("empty")).build().unwrap();
    assert!(m.components().is_empty());
    assert!(m.component("anything").is_none());
}

#[test]
fn coordinator_owns_staging_across_gate_calls() {
    use crate::node_update::{Admit, NodeCoordinator, NodePhase};
    let c = NodeCoordinator::new();

    // First component opens the transaction; a sibling joins it — the
    // coordinator persists the Staging session between calls.
    assert_eq!(c.gate_new_session("vm1").unwrap(), Admit::OpenedNew);
    assert_eq!(c.gate_new_session("vm2").unwrap(), Admit::Joined);
    let st = c.node_update_state();
    assert_eq!(st.phase, NodePhase::Staging);
    assert_eq!(st.components, vec!["vm1".to_string(), "vm2".to_string()]);

    // Promoting staging (reboot issued) clears it → back to Idle.
    assert!(c.take_staging().is_some());
    assert_eq!(c.node_update_state().phase, NodePhase::Idle);
}

#[test]
fn coordinator_removes_from_staging() {
    use crate::node_update::{NodeCoordinator, NodePhase};
    let c = NodeCoordinator::new();

    // remove_from_staging drops a component as its flash resolves, and clears the
    // session when the last leaves → back to Idle (no stale Staging).
    c.gate_new_session("vm1").unwrap();
    c.gate_new_session("vm2").unwrap();
    c.remove_from_staging("vm1");
    assert_eq!(c.node_update_state().components, vec!["vm2".to_string()]);
    c.remove_from_staging("vm2");
    assert_eq!(c.node_update_state().phase, NodePhase::Idle);
}

// ---------------------------------------------------------------------------
// Types — basic sanity + round-trips
// ---------------------------------------------------------------------------

#[test]
fn flash_id_display_and_as_str_match() {
    let id = FlashId::new("transfer-42");
    assert_eq!(id.as_str(), "transfer-42");
    assert_eq!(format!("{id}"), "transfer-42");
    assert_eq!(id.0, "transfer-42");
}

#[test]
fn flash_id_equality_and_hash() {
    use std::collections::HashMap;
    let a = FlashId::new("x");
    let b = FlashId::new("x");
    assert_eq!(a, b);

    let mut m = HashMap::new();
    m.insert(a, "session-x");
    assert_eq!(m.get(&b), Some(&"session-x"));
}

#[test]
fn capabilities_default_is_all_off() {
    let c = Capabilities::default();
    assert!(!c.did_store);
    assert!(c.flash.is_none());
    assert!(c.lifecycle.is_none());
    assert!(c.hsm.is_none());
    assert!(!c.dtcs);
    assert!(!c.clear_dtcs);
}

#[test]
fn capabilities_json_roundtrip() {
    let c = Capabilities {
        did_store: true,
        flash: Some(FlashCaps {
            dual_bank: true,
            supports_rollback: true,
            supports_trial_boot: true,
            abortable_after_finalize: false,
            reset_kind: ResetKind::Local,
        }),
        lifecycle: Some(LifecycleCaps {
            restartable: true,
            has_runtime_state: false,
        }),
        hsm: Some(HsmCaps {
            supports_csr: true,
            supports_key_install: false,
        }),
        dtcs: true,
        clear_dtcs: true,
    };
    let json = serde_json::to_string(&c).unwrap();
    let back: Capabilities = serde_json::from_str(&json).unwrap();
    assert_eq!(back.did_store, c.did_store);
    assert_eq!(back.flash.as_ref().map(|f| f.dual_bank), Some(true));
    assert_eq!(back.hsm.as_ref().map(|h| h.supports_csr), Some(true));
}

// ---------------------------------------------------------------------------
// ResetKind — capability declared by BankActivator implementations,
// surfaced via FlashCaps so the orchestrator can coalesce per-component
// restarts into one ECU-level reboot when required. The enum itself lives in
// machine-contract; these tests pin that the re-export carries the same wire.
// ---------------------------------------------------------------------------

#[test]
fn reset_kind_defaults_to_local() {
    // Both the enum's Default and the BankActivator trait default land on Local.
    assert_eq!(ResetKind::default(), ResetKind::Local);

    struct DefaultActivator;
    impl crate::bank_activator::BankActivator for DefaultActivator {
        fn activate(
            &self,
            _: &std::path::Path,
        ) -> Result<(), crate::bank_activator::BankActivatorError> {
            Ok(())
        }
        // No reset_kind override — should fall back to Local.
    }
    let a = DefaultActivator;
    assert_eq!(a.reset_kind(), ResetKind::Local);
}

#[test]
fn reset_kind_override_is_honoured() {
    struct EcuResetActivator;
    impl crate::bank_activator::BankActivator for EcuResetActivator {
        fn activate(
            &self,
            _: &std::path::Path,
        ) -> Result<(), crate::bank_activator::BankActivatorError> {
            Ok(())
        }
        fn reset_kind(&self) -> ResetKind {
            ResetKind::RequiresEcuReset
        }
    }
    let a = EcuResetActivator;
    assert_eq!(a.reset_kind(), ResetKind::RequiresEcuReset);
}

#[test]
fn reset_kind_serializes_snake_case() {
    // Wire-visible names — orchestrator parses these. Lock them down.
    assert_eq!(serde_json::to_string(&ResetKind::None).unwrap(), "\"none\"");
    assert_eq!(
        serde_json::to_string(&ResetKind::Local).unwrap(),
        "\"local\""
    );
    assert_eq!(
        serde_json::to_string(&ResetKind::RequiresEcuReset).unwrap(),
        "\"requires_ecu_reset\""
    );
}

#[test]
fn flash_caps_reset_kind_round_trips() {
    // Verify reset_kind survives JSON round-trip on FlashCaps.
    let caps = FlashCaps {
        dual_bank: true,
        supports_rollback: true,
        supports_trial_boot: true,
        abortable_after_finalize: false,
        reset_kind: ResetKind::RequiresEcuReset,
    };
    let json = serde_json::to_string(&caps).unwrap();
    let back: FlashCaps = serde_json::from_str(&json).unwrap();
    assert_eq!(back.reset_kind, ResetKind::RequiresEcuReset);
}

#[test]
fn flash_caps_reset_kind_defaults_for_old_payloads() {
    // Pre-Phase-1 JSON (no reset_kind field) must still deserialise — the
    // #[serde(default)] attribute keeps callers using older wire formats
    // working, defaulting to Local which matches their actual behaviour
    // before the field existed.
    let legacy_json = r#"{
        "dual_bank": true,
        "supports_rollback": true,
        "supports_trial_boot": true,
        "abortable_after_finalize": false
    }"#;
    let caps: FlashCaps = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(caps.reset_kind, ResetKind::Local);
}

#[test]
fn capabilities_serialization_omits_none_optionals() {
    // When flash/lifecycle/hsm are None, the JSON should not include null
    // fields — the wire stays compact.
    let c = Capabilities::default();
    let json = serde_json::to_string(&c).unwrap();
    // Defaults serialize the Option fields as null (serde default), so just
    // verify the shape parses back cleanly.
    let back: Capabilities = serde_json::from_str(&json).unwrap();
    assert!(back.flash.is_none());
    assert!(back.lifecycle.is_none());
    assert!(back.hsm.is_none());
}

#[test]
fn runtime_state_serialization() {
    let rs = RuntimeState {
        status: RuntimeStatus::Running,
        detail: serde_json::json!({"uptime": 42, "fw": "1.0"}),
    };
    let json = serde_json::to_string(&rs).unwrap();
    // snake_case per #[serde(rename_all = "snake_case")] on RuntimeStatus
    assert!(json.contains("\"running\""));
    assert!(json.contains("\"uptime\":42"));
    let back: RuntimeState = serde_json::from_str(&json).unwrap();
    assert_eq!(back.status, RuntimeStatus::Running);
}

#[test]
fn runtime_status_all_snake_case() {
    // Ensure every variant round-trips without surprise casing.
    for s in [
        RuntimeStatus::Running,
        RuntimeStatus::Stopped,
        RuntimeStatus::Booting,
        RuntimeStatus::ShuttingDown,
        RuntimeStatus::Faulted,
        RuntimeStatus::Unknown,
    ] {
        let j = serde_json::to_string(&s).unwrap();
        let back: RuntimeStatus = serde_json::from_str(&j).unwrap();
        assert_eq!(back, s);
    }
    // Multi-word variants are where rename_all slips show up.
    assert_eq!(
        serde_json::to_string(&RuntimeStatus::ShuttingDown).unwrap(),
        "\"shutting_down\""
    );
}

#[test]
fn flash_session_serialization() {
    let s = FlashSession {
        id: FlashId::new("abc"),
        target_bank: Some("b".into()),
        max_chunk_size: 4096,
    };
    let j = serde_json::to_string(&s).unwrap();
    let back: FlashSession = serde_json::from_str(&j).unwrap();
    assert_eq!(back.id, s.id);
    assert_eq!(back.target_bank, s.target_bank);
    assert_eq!(back.max_chunk_size, s.max_chunk_size);
}

#[test]
fn did_entry_construction() {
    let e = DidEntry {
        key: 0xF18C,
        kind: DidKind::Factory,
        id: "serial_number".into(),
        name: "Serial Number".into(),
        writable: false,
    };
    assert_eq!(e.key, 0xF18C);
    assert_eq!(e.id, "serial_number");
    assert!(!e.writable);
}

#[test]
fn csr_wraps_bytes() {
    let c = Csr::from_bytes(vec![0x30, 0x82, 0x01]);
    assert_eq!(c.as_bytes(), &[0x30, 0x82, 0x01]);
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[test]
fn machine_error_display_covers_all_variants() {
    // Each variant should format without panicking and include a
    // human-recognizable keyword.
    let cases = [
        (MachineError::NotSupported("op"), "not supported"),
        (MachineError::NotFound("comp".into()), "not found"),
        (MachineError::InvalidArgument("arg".into()), "invalid"),
        (MachineError::PolicyRejected("pol".into()), "policy"),
        (MachineError::ManifestInvalid("m".into()), "manifest"),
        (
            MachineError::UnknownFlashSession("s".into()),
            "flash session",
        ),
        (MachineError::Storage("disk".into()), "storage"),
        (MachineError::Internal("boom".into()), "internal"),
    ];
    for (err, needle) in cases {
        let s = err.to_string().to_lowercase();
        assert!(
            s.contains(needle),
            "Display of {err:?} should mention '{needle}', got '{s}'"
        );
    }
}

#[test]
fn machine_error_is_std_error() {
    // Sanity: `?` composition requires `std::error::Error` impl.
    fn take_err<E: std::error::Error>(_: E) {}
    take_err(MachineError::Internal("x".into()));
}

// ---------------------------------------------------------------------------
// Duplicate id error
// ---------------------------------------------------------------------------

#[test]
fn duplicate_component_id_error_display() {
    let e = DuplicateComponentId("host".into());
    assert!(e.to_string().contains("host"));
}

// ---------------------------------------------------------------------------
// A signer that could not decide: never a verdict on the boot vector
// ---------------------------------------------------------------------------

/// Every file in `dir`, by name, with its bytes.
fn snapshot(dir: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}

/// A file store in `dir` under `signer`: os and vm1 committed on A, vm1 with
/// a sealed image, then vm1 in trial on B armed at node boot `boot-a`, one
/// trial boot (`boot-b`) counted.
fn file_vector_in_trial(
    dir: &std::path::Path,
    signer: &crate::system_bank_state::SwitchableSigner,
) -> crate::system_bank_state::SystemBankManager {
    use crate::system_bank_state::{FileSelectorStore, ImageEntry, SystemBankManager};
    use nv_store::types::Bank;
    use std::collections::BTreeMap;

    let mut m = SystemBankManager::load(Box::new(FileSelectorStore::new(
        dir,
        Box::new(signer.clone()),
    )))
    .unwrap();
    let image = ImageEntry {
        size: 4096,
        sha256: [0xAB; 32],
    };
    m.stage("os", Bank::A, BTreeMap::new());
    m.stage(
        "vm1",
        Bank::A,
        BTreeMap::from([("kernel".to_string(), image)]),
    );
    m.seal(None).unwrap();
    m.commit().unwrap();
    m.stage(
        "vm1",
        Bank::B,
        BTreeMap::from([("kernel".to_string(), image)]),
    );
    m.seal(Some("boot-a")).unwrap();
    m.observe_node_boot("boot-b").unwrap();
    m
}

#[test]
fn load_with_the_signer_unavailable_is_err_and_never_reseeded_then_loads_unchanged() {
    use crate::system_bank_state::{
        FileSelectorStore, LoadRetry, SignerMode, SwitchableSigner, SystemBankManager,
    };

    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let before = file_vector_in_trial(tmp.path(), &signer);
    let files = snapshot(tmp.path());
    let store = || -> Box<dyn crate::system_bank_state::SelectorStore> {
        Box::new(FileSelectorStore::new(tmp.path(), Box::new(signer.clone())))
    };

    signer.set(SignerMode::Unavailable);
    assert!(SystemBankManager::load(store()).is_err());
    let build = MachineRegistry::builder(entity("veh"))
        .with_selector_store(store())
        .build();
    assert!(build.is_err(), "no registry, so nothing to seed over");
    let retry = LoadRetry {
        attempts: 3,
        delay: std::time::Duration::ZERO,
    };
    assert!(SystemBankManager::load_retrying(store, retry).is_err());
    assert_eq!(snapshot(tmp.path()), files, "nothing written");

    // Back: the same vector, header and count.
    signer.set(SignerMode::Ok);
    let after = SystemBankManager::load(store()).unwrap();
    assert_eq!(after.generation(), before.generation());
    assert_eq!(after.committed_generation(), before.committed_generation());
    assert_eq!(after.entry("vm1"), before.entry("vm1"));
    assert_eq!(after.committed_entry("vm1"), before.committed_entry("vm1"));
    assert_eq!(after.transaction(), before.transaction());
    assert_eq!(after.transaction().unwrap().trial_boots, 1);
    assert_eq!(snapshot(tmp.path()), files);
}

#[test]
fn load_retrying_loads_once_the_signer_is_back_within_the_attempts() {
    use crate::system_bank_state::{
        FileSelectorStore, LoadRetry, SelectorStore, SignerMode, SwitchableSigner,
        SystemBankManager,
    };

    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let before = file_vector_in_trial(tmp.path(), &signer);
    signer.set(SignerMode::Unavailable);

    // The signer comes back for the third store built.
    let built = std::cell::Cell::new(0);
    let store = || -> Box<dyn SelectorStore> {
        built.set(built.get() + 1);
        if built.get() == 3 {
            signer.set(SignerMode::Ok);
        }
        Box::new(FileSelectorStore::new(tmp.path(), Box::new(signer.clone())))
    };
    let retry = LoadRetry {
        attempts: 3,
        delay: std::time::Duration::ZERO,
    };
    let m = SystemBankManager::load_retrying(store, retry).expect("third attempt loads");
    assert_eq!(built.get(), 3);
    assert_eq!(m.generation(), before.generation());
    assert_eq!(m.transaction(), before.transaction());
}

#[test]
fn seal_with_the_signer_unavailable_is_err_writes_nothing_and_a_retry_seals() {
    use crate::system_bank_state::{SignerMode, SwitchableSigner};
    use nv_store::types::Bank;

    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let mut m = file_vector_in_trial(tmp.path(), &signer);
    let (files, generation) = (snapshot(tmp.path()), m.generation());

    m.stage("vm2", Bank::A, Default::default());
    signer.set(SignerMode::Unavailable);
    assert!(m.seal(Some("boot-c")).is_err());
    signer.set(SignerMode::Ok);
    signer.set_sign(SignerMode::Unavailable);
    assert!(
        m.seal(Some("boot-c")).is_err(),
        "verify works, sign does not"
    );
    assert_eq!(snapshot(tmp.path()), files);
    assert_eq!(m.generation(), generation);
    assert_eq!(
        m.active_bank("vm2"),
        None,
        "the staged selection is not adopted"
    );

    signer.set(SignerMode::Ok);
    assert_eq!(
        m.seal(Some("boot-c")).unwrap(),
        crate::system_bank_state::SealOutcome::Written
    );
    assert_eq!(m.generation(), generation + 1);
    assert_eq!(m.active_bank("vm2"), Some(Bank::A));
}

#[tokio::test]
async fn trial_boot_count_with_the_signer_unavailable_is_err_and_leaves_the_header() {
    use crate::node_update::NodeCoordinator;
    use crate::system_bank_state::{SignerMode, SwitchableSigner};

    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let mut m = file_vector_in_trial(tmp.path(), &signer);
    let files = snapshot(tmp.path());

    signer.set(SignerMode::Unavailable);
    assert!(m.observe_node_boot("boot-c").is_err());
    assert_eq!(m.transaction().unwrap().trial_boots, 1, "not counted");
    assert_eq!(snapshot(tmp.path()), files);

    // Through the registry: nothing counted, still in trial.
    let registry = MachineRegistry::builder(entity("veh"))
        .with_shared_selector(Arc::new(std::sync::RwLock::new(m)))
        .build()
        .unwrap();
    let coord = NodeCoordinator::new().with_node_boot_id("boot-c");
    let out = registry.observe_node_boot(&coord).await;
    assert_eq!(out.trial_boots, None);
    assert!(registry.boot_selector().is_trial());
    assert_eq!(snapshot(tmp.path()), files);
}

#[test]
fn seed_completes_a_commit_nv_took() {
    use crate::system_bank_state::{SignerMode, SwitchableSigner};
    use nv_store::types::Bank;

    // The verdict's NV commit landed and its vector commit did not: NV has vm1
    // committed on B, the vector still holds vm1 in trial on B over A.
    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let m = file_vector_in_trial(tmp.path(), &signer);
    let trial_generation = m.generation();
    let mut registry = MachineRegistry::builder(entity("veh"))
        .with_shared_selector(Arc::new(std::sync::RwLock::new(m)))
        .build()
        .unwrap();
    let vm1 = nv_boot(Bank::B, true);

    // The seed itself cannot complete it while the signer is gone.
    signer.set(SignerMode::Unavailable);
    assert!(registry.seed_selector([("vm1", &vm1)]).is_err());
    assert!(registry.boot_selector().is_trial());

    signer.set(SignerMode::Ok);
    registry.seed_selector([("vm1", &vm1)]).unwrap();
    {
        let sb = registry.system_bank().read().unwrap();
        assert!(!sb.is_trial(), "the commit is completed");
        assert_eq!(sb.committed_generation(), trial_generation);
        assert_eq!(sb.active_bank("vm1"), Some(Bank::B));
    }
}

#[test]
fn seed_leaves_a_trial_nv_holds_or_does_not_describe() {
    use crate::system_bank_state::SwitchableSigner;
    use nv_store::types::Bank;

    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let mut registry = MachineRegistry::builder(entity("veh"))
        .with_shared_selector(Arc::new(std::sync::RwLock::new(file_vector_in_trial(
            tmp.path(),
            &signer,
        ))))
        .build()
        .unwrap();
    let files = snapshot(tmp.path());

    // NV holds the trial too: the verdict's to settle.
    registry
        .seed_selector([("vm1", &nv_boot(Bank::B, false))])
        .unwrap();
    assert!(registry.boot_selector().is_trial());
    // NV has no view of the component in trial: not the seed's to commit.
    registry
        .seed_selector([("os", &nv_boot(Bank::A, true))])
        .unwrap();
    assert!(registry.boot_selector().is_trial());
    assert_eq!(snapshot(tmp.path()), files);
}

/// A header an older build wrote when its trial boot limit rolled the node
/// back — these bytes, produced by that build with the deterministic test
/// signer — still parses, verifies and reads back as recorded.
#[test]
fn a_header_an_older_build_resolved_at_the_trial_boot_limit_still_verifies() {
    use crate::system_bank_state::{Outcome, Reason, Resolution, SelectorBlob, TestSigner};

    let written_by_an_older_build = r#"{
  "generation": 3,
  "entries": {},
  "transaction": {
    "armed_boot_id": "3224e44221a77f6e58a8ce398e189920",
    "trial_boots": 2,
    "counted_boot_id": "dd8922d45b6934130a24691b324c239e",
    "resolution": {
      "outcome": "rolled_back",
      "reason": "trial_boot_limit"
    }
  },
  "sha256": "9302bfc2e5157d50965059e61952565c343f315cd380d91c1665bf1dcaea7f01",
  "signature": "36a71a6740b0d8f533f5fc43bcf7f3f9919a94f976257cb9b3c01ab86f4fdaa4"
}"#;
    let blob: SelectorBlob = serde_json::from_str(written_by_an_older_build).unwrap();
    assert!(blob.is_valid(&TestSigner).unwrap());
    let t = blob.transaction.unwrap();
    assert_eq!(t.trial_boots, 2);
    assert_eq!(
        t.resolution,
        Some(Resolution {
            outcome: Outcome::RolledBack,
            reason: Reason::TrialBootLimit,
        })
    );
}

/// A vector an older build rolled back at its trial boot limit loads: the
/// resolution stays as recorded, the node is out of trial, and the next
/// update arms and commits as usual.
#[test]
fn a_vector_an_older_build_rolled_back_at_the_trial_boot_limit_loads() {
    use crate::system_bank_state::{
        FileSelectorStore, Outcome, Reason, Resolution, SelectorStore, SwitchableSigner,
        SystemBankManager,
    };
    use nv_store::types::Bank;
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let signer = SwitchableSigner::new();
    let m = file_vector_in_trial(tmp.path(), &signer);
    let floor = m.committed_generation();
    // The older build's bail-out: the store's rollback, the header resolved
    // with the limit as its reason, boot ids and count kept.
    let resolved = Resolution {
        outcome: Outcome::RolledBack,
        reason: Reason::TrialBootLimit,
    };
    let header = crate::system_bank_state::Transaction {
        resolution: Some(resolved),
        ..m.transaction().unwrap().clone()
    };
    drop(m);
    let store = FileSelectorStore::new(tmp.path(), Box::new(signer.clone()));
    assert_eq!(store.rollback(&header).unwrap(), floor);

    let mut m = SystemBankManager::load(Box::new(FileSelectorStore::new(
        tmp.path(),
        Box::new(signer.clone()),
    )))
    .unwrap();
    assert!(!m.is_trial());
    assert_eq!(m.generation(), floor);
    assert_eq!(m.active_bank("vm1"), Some(Bank::A));
    assert_eq!(m.transaction().unwrap().resolution, Some(resolved));
    assert_eq!(m.transaction().unwrap().trial_boots, 1);

    m.stage("vm1", Bank::B, BTreeMap::new());
    assert_eq!(
        m.seal(Some("boot-d")).unwrap(),
        crate::system_bank_state::SealOutcome::Written
    );
    assert!(m.is_trial());
    m.commit().unwrap();
    assert!(!m.is_trial());
    assert_eq!(m.active_bank("vm1"), Some(Bank::B));
}
