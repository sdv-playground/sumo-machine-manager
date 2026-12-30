# Architecture: sumo-machine-manager

> Refreshed 2026-06-10. Earlier revisions documented a pre-rename architecture
> (`hypervisor-mgr`, `VmBackend`, `ComponentDiagBackend`, a 5-slot `BankSet`) that
> no longer exists. The code + each crate's `CLAUDE.md` are the canonical source
> for exact signatures; this doc is the contributor map.
>
> **Scope:** this document describes sumo-machine-manager as a freestanding
> project — its crates, seams, and the contracts it exposes to platform
> integrators. It does not describe any particular device integration or
> deployment; those live with the integrating system.

## Overview

Platform-agnostic machine manager for automotive ECUs. Manages A/B-bank software
updates across **multiple component kinds** (host-OS, RT core, VMs, container apps,
the HSM keystore) behind one update abstraction, with SUIT-manifest validation,
encrypted firmware, a signed node-level **boot selector**, and SOVD-compatible
diagnostics (UDS DIDs/DTCs + an OTA `/updates` wire).

Developed/tested on Linux (file-backed NV + QEMU); the `machine-mgr` trait layer +
per-crate `BlockDevice` / `HsmProvider` / `BankActivator` / `BankProvider` seams let
the same business logic run on other platforms (e.g. a QNX qvm hypervisor host) by
supplying concrete impls.

**Two-process model on a node:** `vm-service` (QEMU/qvm process lifecycle) +
`vm-sovd` (diagnostics + OTA engine). A platform integrator may also embed both in
a single host-manager binary that itself rides a bank slot (i.e. the host
manager is one of the components it updates).

**Division of responsibility (important):** the **real bootloader is C, owned by
the platform** — it reads the HSM + the raw boot vectors and starts the RT side,
then the host OS. This codebase only (1) does the A/B software update of each bank,
(2) writes the boot vectors, and (3) HSM-signs that data. The Rust `vm-boot` crate
is the **reference reader** of the boot-stage contract (a dev/sim stand-in), not the
boot authority. The raw
on-medium boot-vector format + the C-side verify are pending the platform spec;
until then the selector is a human-inspectable JSON store, with a real HSM signature.

## The update abstraction (lead with this)

The conceptual base is **"a thing that can be updated"** — `machine_mgr::Component`
(`crates/machine-mgr/src/component.rs`, 23 async methods, mostly `NotSupported`
defaults). Two structural shapes, discriminated at runtime via `Capabilities`:

| Shape | Lifecycle | Implementors |
|---|---|---|
| **Banked** — A/B + trial + commit/rollback | `start_install → upload_envelope → finalize_install (flip, reboot) → trial → commit_install OR auto-rollback` | `ComponentAdapter` (component-mgr, over `ComponentBackend`), `AppComponent` (app-mgr), an RT-core component |
| **Singleshot** — write-through, no rollback | `start_install → upload_envelope → finalize_install (write live) → commit_install (raise floor)` | the HSM keystore (a single-bank `ComponentBackend`), `ContainerImageComponent` (app-mgr) |

```mermaid
stateDiagram-v2
    direction LR
    state "Banked (A/B + trial)" as banked {
        [*] --> Staging : start_install / upload_envelope
        Staging --> AwaitingReboot : finalize_install (flip pointer)
        AwaitingReboot --> Trial : reboot + pre-launch verify
        Trial --> Committed : commit_install (raise floor)
        Trial --> RolledBack : rollback / auto-rollback
    }
    state "Singleshot (write-through)" as single {
        [*] --> Live : finalize_install (write live)
        Live --> Permanent : commit_install (raise floor)
    }
```

**Nearly everything is Banked/rollbackable** — even container images (bank the
manifest, keep both images in the registry). **The HSM keystore is the one genuinely
irreversible component** (secrets overwrite the old material; hardware security
engines have no rollback). The safety invariant that follows is a **transaction
property, not a per-component one**: *never mix rollbackable + irreversible
components in one upgrade* — a rollback of a mixed upgrade leaves the node undefined
(a VM reverts while the HSM keys are stuck forward). That guard belongs in the
offboard campaign/orchestration layer, not here. (A compile-time `Banked`/`Singleshot`
trait split was considered and **dropped** — it would type one outlier and not
enforce the real invariant.)

`MachineRegistry` (`crates/machine-mgr/src/machine.rs`) holds the components as
`Vec<Arc<dyn Component>>` + an id index and routes by `component_id`. Each component is
built by `component-factory::build_component` from a `ComponentSpec`.

### Seams (traits a platform integrator implements or swaps)

```mermaid
classDiagram
    class Component {
        <<trait, machine-mgr>>
        +id() / capabilities()
        +list_dids / read_did / write_did
        +start_install / upload_envelope / finalize_install
        +commit_install / rollback_install / abort_install
        +restart / runtime_state / list_faults
    }
    class BankProvider {
        <<trait, machine-contract>>
        +active_bank / selected_bank
        +prepare_target / open_payload_writer
        +seal(InstalledFirmware)
        +read_installed (verify)
        +activate / commit / rollback
    }
    class BankActivator {
        <<trait, machine-contract>>
        +activate(bank_dir)
        +reset_kind() Local or RequiresEcuReset
    }
    class HsmProvider {
        <<trait, hsm>>
        +is_provisioned / provision / provisioning_state
        +list_slots / get_public_key
        +arm_enrollment / is_enrolled / clear_enrolled
    }
    class HsmCryptoProvider {
        <<trait, hsm>>
        +sign / verify
        +unwrap_cek_a128kw / unwrap_cek_ecdh_es
        +get_public_key
    }
    class ManifestProvider {
        <<trait, component-mgr>>
        +validate_envelope
        +extract_metadata
    }
    Component <|.. ComponentAdapter : component-mgr
    Component <|.. AppComponent : app-mgr
    Component <|.. ContainerImageComponent : app-mgr
    ComponentAdapter --> ComponentBackend : wraps
    ComponentBackend --> BankProvider
    ComponentBackend --> ManifestProvider
    ComponentBackend --> HsmProvider
    BankProvider <|.. IvdBankProvider : component-mgr (default)
    BankProvider --> BankActivator : optional, platform step
    BankActivator <|.. DevBankActivator : host-os-mgr
    BankActivator <|.. PartitionBankActivator : host-os-mgr
    HsmProvider <|.. LinkBProvider : host proxy over link-B
    HsmCryptoProvider <|.. LinkBClient : link-B -> backend service
    LinkBProvider ..> SimHsm : link-B -> hsm-sim-service (sim)
    LinkBClient ..> SimHsm : link-B -> hsm-sim-service (sim)
    LinkBClient ..> VendorHse : link-B -> vendor C HSE
    class SimHsm {
        <<link-B backend, dev>>
        +hsm-sim-service
    }
    class VendorHse {
        <<link-B backend, prod>>
        +implements hsm-link-b in C
    }
    ManifestProvider <|.. SuitProvider
```

Integrators can add further impls outside this repo (e.g. a hardware-HSE
`HsmProvider`, platform device transports) — the seams above are the supported
extension points. The raw-partition `BankProvider` ships in-tree
(`PartitionBankProvider`); a consumer only declares its parts in the platform
profile.

Since v0.1.3 the three **synchronous** seams — `BankProvider`, `BankActivator`,
`Deactivator` — plus `ResetKind` live in their own crate,
**`machine-contract`** (`nv-store` + `serde` and nothing else), so an
out-of-tree board manager can implement one without depending on SOVDd.
`machine-mgr` depends on that crate and re-exports every name from it, flat and
through the original module paths, so `machine_mgr::BankActivator` and friends
still resolve. `Component` stays in `machine-mgr` — it is async and speaks
`sovd-core` types throughout. The rule, the `ResetKind` decision and the
checklist for adding a contract trait are in
[`docs/reusable-component-convention.md`](docs/reusable-component-convention.md).

## Workspace crates

Three buckets (`docs/componentization.md` item 3d): **27 libraries** in `crates/`
(the consumable surface), **4 deployables** in `services/` (`vm-sovd`, `vhsm-ssd`,
`sumo-verify`, `slog2-drainer`), **8 host-side tools** in `tools/crates/`.
The core update/diagnostics path:

- **nv-store** (lib): sector-rotated NV regions (boot state, factory, FW meta, runtime
  DIDs) with CRC-32 + monotonic `write_seq`, over a pluggable `BlockDevice`. Also owns
  `selector` — the signed, generation-counted **boot-selector** primitives
  (`SelectorBlob`, `SelectorStore`, `Signer`) that a low crate like `vm-boot` can read
  without depending up.
- **vm-boot** (`crates/boot`, bin+lib): the reference reader of the boot-stage contract.
  Reports the **boot vector** (PRIMARY/SECONDARY) per component when present; else runs
  the NV boot-state path (per-slot trial counting + auto-rollback).
- **machine-contract** (lib): the out-of-tree implementer's surface — the three
  synchronous bank seams (`BankProvider`, `BankActivator`, `Deactivator`) +
  `ResetKind`, over `nv-store` + `serde` and nothing else (a
  `cargo tree` guard in `scripts/feature-matrix.sh` keeps it that way).
  Extracted in v0.1.3 ahead of the per-board split of the platform manager; see
  `docs/reusable-component-convention.md`.
- **machine-mgr** (lib): the `Component` + `Machine`/`MachineRegistry` trait layer;
  `Capabilities`/`FlashCaps`; re-exports the `machine-contract` seams
  (unchanged import paths); `system_bank_state`
  (`SystemBankManager` + `BootSelector` — the node boot-authority engine, re-exporting
  the nv-store selector primitives). Platform-independent.
- **component-mgr** (lib only; the `vm-diagctl` CLI over it is `tools/crates/vm-diagctl`,
  and the SOVD/OTA **server** `vm-sovd` is its own crate in `services/`): the OTA engine + SOVD wire. `ComponentBackend` (the
  per-component state machine — DIDs, faults, the full install/flash lifecycle, modes);
  `ComponentAdapter` (exposes it as a `Component`); `install_router_diag`
  (`InstallRouterDiag` — routes a VM's install methods to its container-vs-VM router,
  delegates everything else to the engine); `bank_provider` (the `BankProvider` seam:
  `IvdBankProvider`); `dispatcher` (checks a SUIT envelope's target component NAME against
  the route's component); `suit_provider`, `manifest_provider`, `streaming`, `did`, `ota`.
  **`ComponentBackend` is wired directly into SOVD** — the old `ComponentDiagBackend`
  round-trip adapter was deleted (converged to one backend).
- **host-os-mgr** (lib): **activators only** — `DevBankActivator` (mount+copy) and
  `PartitionBankActivator` (raw partition write) impl `machine_mgr::BankActivator`. It no
  longer carries a `Component` impl of its own; the host OS is a `ComponentAdapter` like
  every other banked component.
- **app-mgr** (lib): `AppComponent` (Banked) + `ContainerImageComponent` (Singleshot —
  imports detached `#container-image` payloads into Docker/Podman/containerd).
  `ContainerImageComponent` and the container-image install route are behind the
  opt-in `container` feature (default OFF) — see `docs/features.md`.
- **component-factory** (lib): `build_component(ComponentSpec, FactoryDeps)` — builds the
  right backend + adapter per component kind (incl. the install router for app-capable VMs).
  It returns `Result<BuiltComponent, String>`: a component that cannot be built is absent
  from the registry, so it can be neither flashed nor diagnosed, and only the caller knows
  whether that is fatal for its deployment. `validate_specs(&[ComponentSpec], slots)` is the
  same verdicts a profile can get from its config parser *before* startup — plus the two
  cross-component rules no per-component check can see (one slot is one A/B selection; one
  partition is one device).
- **vm-mgr** (lib, was `vm-service`; the `vm-service` PROCESS that drives it is
  `tools/crates/vm-service`):
  QEMU/`qvm` lifecycle, per-bank VM config, the pre-launch
  IVD verify hook, IPC to vm-sovd. `runner/{qemu,qnx,dummy}`. Launches the VM **from the
  selector-chosen bank dir** (cwd=bank_dir) so the per-bank qvm.conf's relative
  `load kernel` resolves there (no `current` symlink).
- **vm-devices** (lib): host-side virtual CAN / health / time simulators (ivshmem vs QNX shm).
- **hsm** (lib): the HSM **contract** — `HsmProvider` (keystore/provisioning, 8 methods) +
  `HsmCryptoProvider` (re-exported from `hsm-contract`); `LinkBClient` + `serve_crypto` (the
  link-B bridge to an **out-of-process** backend — the sim `hsm-sim-service` in
  `tools/crates/hsm-sim-backend`, or a vendor C HSE implementing `hsm-link-b`, with the C
  vendor skeleton at `crates/hsm-link-b/reference/` and the conformance suite at
  `tools/crates/hsm-conformance`); `ivd` (per-bank IVD manifest sign/verify with the
  `ivd-signing` key — the same key that signs the boot selector). 11 mandatory `KeyRole`s.
  Contract-only — no in-process HSM lives here; see `docs/hsm-backend-architecture.md`.
- **vhsm-server** (lib, `crates/`) + **vhsm-ssd** (the daemon, `services/` — it keeps the
  package name, which is what `cargo install`, the device process and the CWT `aud` claim
  all address): host daemon terminating the guest `/dev/vhsm` v3 handle
  protocol over TCP on a private host bridge; identity = CWT/IAM handshake (source-IP pre-gate).
- **secstore** (lib): encrypted key-metadata persistence (`SecstoreEncryptor` +
  `SecstoreBackend`).

Support crates: **policy-eval** /
**policy-partition** / **policy-build** (guest IAM policy), **ca-bundle-build**,
**vm-wire**, **host-metrics** (OpenTelemetry/Prometheus host sensors — the library
the node manager embeds; the Prometheus exporter process is
`tools/crates/host-metrics-exporter`),
**log-rotate**, **puller**.

Deployables in `services/`: **vm-sovd** (the SOVD/OTA server process),
**vhsm-ssd** (the vHSM daemon, above), **sumo-verify** (the launch gate — external
secure boot / the start script runs it per component, on the management path
SUIT/IVD verify), **slog2-drainer** (Tier-2 host: drains the QNX slog2 ring into
sealed disk segments).

### Crate composition (bottom-up)

```mermaid
graph BT
    nv[nv-store<br/>NV + selector primitives]
    boot[vm-boot] --> nv
    mc[machine-contract<br/>bank seams + ResetKind] --> nv
    mm[machine-mgr<br/>Component / Registry / selector engine] --> mc
    mm --> nv
    hsm[hsm<br/>HsmProvider + ivd] --> nv
    vhsm[vhsm-ssd] --> hsm
    sec[secstore] --> hsm
    vmgr[component-mgr<br/>OTA engine + SOVD wire] --> mm
    vmgr --> hsm
    vmgr --> nv
    host[host-os-mgr] --> mm
    app[app-mgr] --> mm
    cf[component-factory] --> vmgr
    cf --> host
    cf --> app
    vsvc[vm-service<br/>VM lifecycle] --> hsm
    vsvc --> nv
    vdev[vm-devices]
    vsvc --> vdev
    sovd["sovd-core / sovd-api<br/>(external: SOVD server framework)"]
    vmgr --> sovd
    suit["sumo-onboard / -crypto / -codec<br/>(external: SUIT library)"]
    vmgr --> suit
    hsm --> suit
```

External dependencies of note: the **SOVD server framework** (`sovd-core`'s
`DiagnosticBackend` trait + `sovd-api`'s router — `ComponentBackend` implements the
trait and is served by that router) and the **SUIT manifest library**
(`sumo-onboard`/`sumo-crypto`/`sumo-codec` for envelope validation, streaming
decrypt, decompression).

## Boot authority — the selector

**Who decides what.** An update must never leave the node unbootable, and the party that
decides whether an update stands must be the one able to judge its result. Three actors,
one responsibility each:

- **The orchestrator decides.** Every software update comes from sumo's orchestrator; it
  alone issues the commit or rollback verdict.
- **The node executes and observes.** It stages, seals, commits and rolls back on those
  verdicts, and records what it saw — how many trial boots it ran, how each transaction
  ended — in the boot vector's transaction header.
- **The boot stage restores the committed copy, and nothing else.** When the node fails to
  start, its one act is primary := secondary on the boot vector. It understands primary,
  secondary and generation, and nothing about the transaction.

Two counters, by design, with distinct roles. The boot stage's own boot counter is the
**safeguard** against bricking: it fires only when sumo never ran to settle the trial.
The header's `trial_boots` is **information**: how many trial boots the node actually
executed. It decides nothing: a trial has no boot limit and no time limit in sumo; it ends
by the tester's verdict, or by the boot stage's own rollback when the node cannot start.

The store never leaves a header recorded above the primary generation (write order,
below). So a header above the primary on a committed vector can mean only one thing — the
boot stage acted — and `SystemBankManager::load` records it as resolved
`rolled_back` / `boot_stage`, keeping the count.

The goal: sumo stays authoritative over every update; the boot stage stays ignorant of
update semantics; and the count plus the recorded resolution of each transaction survive
the boot stage's action, which is what a future onboard orchestrator needs to tell "the
part that must deliver the verdict booted N times and never reported".

**Two kinds of rows.** The boot stage's record holds only the rows of the components it
routes (**record rows**), and stays minimal: nothing goes into it that the boot stage does
not need to boot, since every field there would have to be implemented in each port's
record. The rest — the **manager rows** (components whose bank the machine manager selects
after boot) and the transaction header — lives in sumo's side files, tied to the record by
generation. The mechanism is sumo's, the same for every port: a host implements only
`BootRecord` (`routes`, `read(copy)`, `activate`, `commit`, `rollback`) and builds its store
with `RecordSelectorStore::over(record, dir, signer)`. The reference `FileSelectorStore` is
that same adapter over a `FileBootRecord` that routes every component. A host runs both
executable contracts (feature `test-seams`): `contract::exercise_record_with_ids(&record, ids)`
and `contract::exercise_with_ids(&store, ids)` with the ids it routes (`exercise_record` /
`exercise` run them over `os` and `vm1`); they compare generations and banks only.

The node has one authenticated boot record, the **selector**, that supersedes the original
per-component NV boot state as the authority for "which bank each set boots from":

- `BootVector { generation: u64, entries: BTreeMap<String, ComponentEntry> }`
  (`nv-store::selector`) — the **boot vector**. Entries are keyed by **component id**; each
  carries the component's `bank` and the images sealed into that bank by part name
  (`ImageEntry { size, sha256 }`, possibly empty). Two copies via `SelectorStore`:
  **PRIMARY** (booted) and **SECONDARY** (the committed copy: the rows at the floor,
  whichever copy of the record holds them; absent when no copy is at the floor — then there
  is nothing to roll back to, and the seed or a commit anchors the vector). A component is in trial iff its
  PRIMARY entry differs from its SECONDARY entry. One bank per component is structural: the
  map holds exactly one entry per id.

  **The store issues the generation and authenticates its contents; the manager adopts what
  the store returns.** `SystemBankManager` never computes a generation and never signs: it
  calls the store's verbs and keeps, in memory, exactly what they report. The contract is
  the same for every store — the reference file store, the in-memory test store, and a host
  store over its own boot-stage record (whose boot stage may issue generations from a
  hardware counter and bring its own rollback primitive) — and is executable:
  `nv_store::selector::contract::exercise(&store)` (feature `test-seams`) asserts it against
  any implementation.

  | Verb | Contract | Record adapter (`RecordSelectorStore`) | File record |
  |---|---|---|---|
  | `read_primary` / `read_secondary` | `Ok(Some)` the authenticated copy; `Ok(None)` absent (or a failed authenticity check); `Err` the copy could not be read — never treated as absent (`SystemBankManager::load` and `MachineRegistryBuilder::build` fail) | the record's `Err` propagates; otherwise the record's copy ∪ the manager rows at its generation (primary: `rows`, else `committed`; secondary: `committed`, else `rows` when the record is committed at that generation; else the newest, with a warning); the record wins a key collision | parse the file, `None` when `is_valid` under its `Signer` is `Ok(false)`, `Err(Unreadable)` when the signer could not decide; a missing file is `None`, one that cannot be read is `Err` |
  | `activate(entries, header)` | primary := entries at a generation the store issues, strictly above both copies; header recorded for it; returns the generation. A header write that fails after the primary landed is logged as header loss and still `Ok` | splits by `routes`; record first, then `rows` and `transaction` at the generation it returned | `max(primary, secondary) + 1`; writes `primary` |
  | `commit()` | secondary := primary (same generation); idempotent; no-op without a primary, `Err` over an unreadable one. `check_commit()` proves it can run now (reads succeed, writes can be signed) and writes nothing | `committed` signed first, then the record, then `committed` written | rewrites `secondary` from `primary` |
  | `rollback(header)` | primary := secondary; header recorded for the restored generation; returns it; `Err(NoTrial)` when there is nothing to restore | `NoTrial` checked first; `transaction`, then the record, then `rows` from `committed` | `primary` from `secondary` |
  | `read_transaction()` | the header and the generation it was recorded for; `Err` when it could not be read | the `transaction` file, else the record's legacy header | the header embedded in a v0.1.14 primary |
  | `write_transaction(gen, header)` | rewrite the header for `gen`, neither copy touched | rewrites `transaction`; rows untouched | — |

  Two durability classes: the copies are **what boots** and sit under anti-rollback (only
  `activate` / `commit` / `rollback` move them); the header is **what the node observed
  about the transaction**, rewritten on every trial boot without touching either copy.
  The header is tied to the primary generation: a header whose recorded generation differs
  from the primary's is stale and is read as absent (`SystemBankManager::load` drops it with
  a warning) — except a header above the primary on a committed vector, which is the boot
  stage's rollback and is recorded (see **Who decides what**). The write order keeps that
  reading unambiguous: no failed write verb leaves a header above the primary.

  The adapter's side files, in its `dir`, are signed
  `SelectorBlob { generation, entries, transaction, sha256, signature, selectors }`s written
  tmp + fsync + rename: `rows` (manager rows at the record's primary generation), `committed`
  (manager rows at its secondary generation) and `transaction` (**empty** entries at the
  primary generation it belongs to, carrying the header). The reference
  `FileSelectorStore::new(dir, signer)` keeps its record in the same directory under the same
  signer — `primary` and `secondary` (copies, no header) — so its `rows` and `committed`
  carry empty entries, and `primary` / `secondary` / `transaction` are byte-identical to the
  earlier three-file store. A primary written by v0.1.14 still carries the header embedded in
  its own blob; it is read as the header until the next header write replaces it with the
  `transaction` file.

  ```json
  {
    "generation": 3,
    "entries": {
      "vm1": {
        "bank": "B",
        "images": {
          "kernel": { "size": 4096, "sha256": "abab…ab" }
        }
      }
    },
    "sha256": "…",
    "signature": "…"
  }
  ```

  Canonical bytes under `sha256` (all integers little-endian): `u64 generation`, then per
  entry in ascending id order `u16 id.len()`, id bytes, `u8 bank` (A=0, B=1),
  `u16 images.len()`, then per image in ascending name order `u16 name.len()`, name bytes,
  `u64 size`, 32 bytes sha256; then, only when a transaction header is present (the
  `transaction` file, or a v0.1.14 primary), `u8 0x01`,
  16 bytes `armed_boot_id`, `u8 trial_boots`, 16 bytes `counted_boot_id`, `u8 resolution`
  (0 none, 1 committed, 2 rolled_back), `u8 reason` (0 verdict, 1 trial_boot_limit — written
  only by older builds, read as recorded — 2 boot_stage; 0 with no resolution). A blob without a header digests exactly as before.
  The signature is over `sha256`.

  The **transaction header** (`Transaction`) is kept apart from both copies, recorded for
  the primary generation: `armed_boot_id` (node boot id at `seal`,
  reduced to the first 16 bytes of its SHA-256; zero = unknown), `trial_boots` (distinct
  node boots counted while armed without a verdict), `counted_boot_id` (the last boot
  counted; zero = none) and `resolution` (`{outcome: committed|rolled_back, reason:
  verdict|boot_stage}`, or `trial_boot_limit` in a header an older build wrote). It is meaningful only while the node is in trial
  (PRIMARY entries differ from the backup's) or when it records a resolution; readers gate
  on that.
  `seal` activates with a fresh header; `commit` moves the backup only, so the header
  stays; `rollback` restores the backup and records the header with its resolution set;
  counting a trial boot rewrites the header only. A rollback on a node that is not in trial
  writes nothing and keeps the recorded resolution, so a later verdict rollback does not
  overwrite an earlier reason.

  The optional **legacy slot map** `selectors: { "<slot>": { "bank": "A" } }` is emitted
  only by a `FileSelectorStore` built `with_legacy_slot_map(component id → slot)`, for a
  boot stage that still reads the previous shape; it is outside the digest, never read
  back, and goes away when no deployed boot stage needs it.
- **Two counters.** The node counts trial boots in the header per distinct boot id (the
  arming boot and an already-counted boot count nothing), so a process restart within one
  boot counts nothing. The count is reported and decides nothing: the node never commits
  or rolls back by itself; the boot stage's counter stays the safeguard for when sumo never
  runs.

  Host contract: call `MachineRegistry::observe_node_boot(&coord)` once after the store is
  loaded and before serving, with the coordinator carrying the current node boot id. A
  failed count is logged and retried on the next boot.

  Seed: call `MachineRegistry::seed_selector` when `SystemBankManager::is_empty()` or
  `!missing_entries(ids).is_empty()`. A vector holding record rows but no manager rows (the
  first start over a record, or a double fault) would otherwise leave those components
  without an entry, and they would never launch. On a non-empty vector the seed adds only
  the missing ids, at their NV floor with no images, then commits and re-seals the NV trials
  among them; existing entries and their sealed images are untouched. While a trial stands
  it writes nothing — the commit would settle the trial without a verdict — and the missing
  ids are seeded after the verdict.
- **Verdict membership is the structural trial set.** The node verdict skips a component
  whose `banks()` reports it out of trial: with a boot vector, its PRIMARY entry equals the
  backup's; without one, the NV committed flag.
  On `/v1` the node rollback also takes a member of the node transaction that is staged but
  not restarted (`AwaitingReboot`, in trial): the vector's rollback reverts it anyway. The
  node commit on `/v1` is refused (409, nothing changed) while such a member exists: its
  content has not run, and the vector's commit would make it the floor all the same — restart
  it, or roll the node back. Each member acted on is settled through its waiting update when
  one waits (`AppState::deliver_verdict`), so the update reads `COMMITTED` / `ROLLED_BACK`.
- **The node commit writes the vector once.** The vector's commit is global, so the node
  commit proves it can run (`check_commit`), holds it (`SystemBankManager::hold_commit`:
  `commit` then only records that a commit is owed) while the banked members commit their NV,
  and releases it after them (`release_commit`): one store commit, whatever the number of
  members. Updates staged in place commit after the release, since their pin needs the trial
  ended. A release that fails answers 500 naming the boot vector, with the members' NV
  committed and the vector still in trial; a retry of the node commit completes it. Outside
  that window `commit` writes as before.
- **Signed by the HSM** with `ivd-signing` (a `Signer` impl the host-manager process,
  where the HSM is reachable, passes to `FileSelectorStore::new`; the store verifies every
  blob it reads). Previously a `StubSigner` (empty signature) — now real ECDSA-P256. The
  signer has three answers: valid, invalid (`Ok(false)`: the copy reads as absent and the
  host reseeds it from NV) and could not decide (`Err`: the read fails, nothing is reseeded
  or written; a write verb signs before its first write and fails with nothing written). The
  store is the file-backed JSON `FileSelectorStore` (pretty, one key per line) until a host
  plugs its record in with `RecordSelectorStore::over`; the record authenticates by its own
  means, the side files with the signer passed to `over`.
- `vm-boot` is the reference reader: it reports each PRIMARY entry's bank and trial state
  and writes nothing; it ignores the transaction header. It opens the file store with a
  `StubSigner` today (it has never verified); a verifying reader passes a real `Signer`. The boot vector carries no slot,
  so it cannot drive the per-slot NV trial counter; the NV path (no boot vector) keeps its
  trial counting + auto-rollback, and the boot-vector path counts in the header instead
  (`observe_node_boot`, above).
- **Sumo has no opinion on component names or slot numbers** — both come from the host
  profile.
- **The store can fail.** `SelectorStore` write verbs return `Result`, and an `Err` means
  the primary is unchanged; `SystemBankManager`'s `seal` / `commit` / `rollback` /
  `observe_node_boot` persist first and move their in-memory view only on success, so
  memory never runs ahead of storage. `activate` writes the vector before the header; if
  the header write then fails, the vector is the truth and the store logs the header loss:
  trial-boot counting degrades (the previous header sits below the primary, reads as
  absent, so that trial counts nothing), nothing else. `rollback` writes the header before
  the vector, so a failed vector write leaves the trial in place and a stale header below
  it. A header above the primary is therefore never a failed write: on a committed vector
  `load` records it as the boot stage's rollback (written first, adopted after; a failed
  record adopts no header), anywhere else it is dropped. A failed seal fails `activate`,
  which leaves NV unarmed. A failed commit or rollback verdict is reported to the orchestrator.
  A commit writes NV before the boot vector, so NV is then one step ahead; a retry completes
  it (NV folds an already-committed set into success). A rollback writes the boot vector
  first and NV after; an NV row its failed NV step leaves in trial is set back at the next
  start (`ota::settle_ended_trial`).

  The record adapter adds its own rules, record first throughout. `activate`: a failed
  `rows` write rolls the record back when it was not in trial before and returns `Err`; with
  a trial standing it returns `Err` and leaves the record alone (a rollback would discard
  the trial; the retry heals). `commit`: a failed `committed` write is `Err` after the
  record committed; the retry is idempotent, and until then the rows at the committed
  generation read as committed. `rollback`: `NoTrial` is checked before any write; the
  header goes first, the record next, `rows` last (a failed `rows` write is logged, and
  reads follow `committed`). Manager rows are never written empty as a fallback, except over
  a record that routes everything. Attribution: a header recorded for a generation other
  than the record's primary is read only when manager rows exist at its generation, so a
  header left by an older layout is dropped, never read as the boot stage's rollback.
- `BankSet` is a bare `pub struct BankSet(pub u8)` newtype — a slot *number*, nothing more.
  The library names no slot: a component's slot comes from its spec (`slot: N`, written by
  the platform profile), and what a slot holds is that profile's decision (a spec that still
  carries a `bank_set:` name is refused at load — "slot names were retired in v0.1.2 — set
  `slot: N`"). The slot *count* is runtime — `slot_count()`, derived from the NV device size
  (default 16, `MAX_SLOTS=64`). The old reference layout survives only as test fixtures
  (`nv_store::slots::{HSM, BOOTLOADER, OS, RT, VM1, VM2}`, behind `test-seams`).

```mermaid
flowchart LR
    subgraph write["update path (host manager, HSM present)"]
        CB[ComponentBackend<br/>activate / commit] --> SBM[SystemBankManager]
        SBM -- stage/seal/commit --> RSS[RecordSelectorStore]
        RSS -- record rows --> SEL[(boot record<br/>PRIMARY + SECONDARY)]
        RSS -- by generation --> SIDE[(side files<br/>rows / committed / transaction)]
        RSS -- digest --> SGN[Signer: ivd-signing<br/>ECDSA-P256 via HSM]
        SGN -- signature --> SIDE
        SGN -.->|file record| SEL
        CB -- dual-write floor --> NV[(NvBootState)]
    end
    subgraph boot["boot path (no signer available)"]
        BL["boot stage (platform)<br/>or vm-boot (reference reader)"] -- read PRIMARY + SECONDARY --> SEL
        BL -.->|"boot stage only: rollback (primary := secondary)"| SEL
        BL --> VS[vm-service<br/>pre-launch IVD verify]
    end
```

The `BankProvider` seam (`component_mgr::bank_provider`) routes *every* bank touch (stage /
activate / commit / rollback / selected-bank) through one trait per kind, so the boot
selector + NV stay consistent. `IvdBankProvider` is the default (signed CBOR manifest in
the bank dir + NV boot-state); `PartitionBankProvider` is the shipped raw-partition
provider — one raw A/B partition pair per part, the parts declared by the platform
profile (`parts:` on the component spec) — and plugs in at the same seam.

## OTA update flow (SOVD `/updates` wire)

Production OTA is SUIT envelopes driven over the SOVD **`/updates`** wire (the older
`/files` + `/flash/transfer` endpoints are retired). Per component, the driving client
runs upload envelope → finalize → activate → commit/rollback. Privileged writes are
authorized by the JWT bearer token at the sovd-api layer — the legacy UDS
session/security (seed/key) preamble is retired.

```mermaid
sequenceDiagram
    participant O as Driving client<br/>(campaign tool / tester)
    participant W as SOVD /updates wire
    participant CB as ComponentBackend (component-mgr)
    participant SP as SuitProvider + streaming
    participant BP as IvdBankProvider
    participant VS as vm-service
    participant H as HSM

    O->>W: POST /updates + upload SUIT envelope
    W->>CB: start_install / upload_envelope
    CB->>SP: validate COSE_Sign1 + security version ≥ floor
    SP->>H: unwrap CEK (ECDH-ES+A128KW)
    SP->>BP: decrypt (AES-128-GCM) + unzstd → inactive bank dir
    CB->>BP: copy-on-update DIDs/DTCs, seal (signed IVD manifest)
    O->>W: finalize / activate
    CB->>BP: activate → selector/NV flip (AwaitingReboot)
    O->>W: reset (reboot)
    VS->>H: pre-launch verify_bank (IVD signature + hashes + generation)
    VS->>VS: launch from selector-chosen bank (trial)
    O->>W: commit (raise anti-rollback floor) or rollback (revert bank)
```

The engine steps (`ComponentBackend` + `ota.rs`):

1. **Upload + validate**: `suit_provider` checks the COSE_Sign1 signature against the
   provisioning authority, the security version against the per-bank anti-rollback floor
   (`min_security_ver`), and `streaming` decrypts (AES-128-GCM + ECDH-ES+A128KW per-device)
   + decompresses (zstd) payloads into the target (inactive) bank: a file-backed bank
   takes one file per payload in the bank dir; a raw-partition bank streams each payload
   straight to that part's A/B device. Multi-payload = one payload per declared part:
   VMs carry `#kernel` + `#firmware` (rootfs) + `#config` + partitions; a raw-partition
   bank carries one per `parts:` entry; the HSM carries `["hsm","keys"]`. Fail-closed: a
   manifest naming an undeclared part is rejected (415) at manifest time, never staged.
2. **Copy-on-update**: runtime DIDs/DTCs are cloned active→target bank before write.
3. **Finalize**: dual-bank flips the boot pointer (via the selector / NV) and needs a
   reboot (`AwaitingReboot`); single-bank activates the update staged beside its live bank,
   then makes it the live bank, and is immediately `Activated` (see *Single-bank updates*).
4. **Reboot + verify**: `vm-service`'s pre-launch hook runs `hsm::ivd::verify_bank` (HSM
   signature on `ivd-manifest.cbor` + per-file hashes + generation floor) on the
   selector-chosen bank before launching.
5. **Commit / rollback**: commit raises the security floor + marks permanent; rollback
   reverts to the previous bank (Banked only — the HSM rejects rollback).

`FlashState` (sovd-core) is the 13-state dual-bank machine; single-bank collapses to
`… → Activated → Committed`. The committed bank's signed identity is exposed as the
vendor data param **`x-ota-installed-manifest`** (files+sha inventory + IVD identity +
signature for re-verification), and each component's update-mode as
**`x-ota-update-mode`** (`{update_mode: banked|singleshot, supports_rollback, dual_bank,
reset_kind, rename_in_place}`, readable even pre-flash; `rename_in_place` is true when an update
that changes only the identity of what the active bank holds is staged in place and owes no
restart, and an orchestrator sends such an update only to a component that states true).
Both are served from component-mgr's `read_data` hook over the SOVD server's generic
vendor-parameter wire — **all `x-*` vendor surface
is owned by this codebase**, keeping the SOVD server layer itself vendor-free.
The node-level `x-update-state` (alias `x-ota-update-state`) also reports, per component,
what each bank holds as `banks` (active / inactive bank with per-image size + SHA-256 from
the installed manifests, plus `in_trial`), so an orchestrator can compare the inactive bank
with its intent and download only what differs.
The installed manifest also records `install_boot_id`, the node boot id current when the
bank was sealed. It is covered by the manifest signature; `IVD_MANIFEST_VERSION` is
unchanged because the key is optional, and a manifest sealed before it existed reads as
unknown. `banks` reports it per bank and derives `pending_reset` from it: a component that
needs a node reset, whose active bank was sealed in the boot still running, still waits for
that reset.
An unsealed inactive bank reports the verified parts its staging record names, with
`sealed: false`; each bank's `update_id` names the client's update when the executor was told it.

Parts are addressed by name when the client names them (`receive_package_part`): the part id
resolves to a manifest component by its payload `uri` (`#kernel`), its on-medium name, or that
name behind a `#`. A part the bank already holds is accepted and nothing is written; an absent
one streams under its declared digest, so a mismatch is refused in the stream. A file bank
stages it and renames it into the bank as that part; a raw-partition bank streams it straight
to that part's device. Either way parts arrive in any order, and a restart keeps the parts the
record proves. A part id that resolves to nothing keeps the unnamed intake (content-addressed
on a file bank, manifest order on a partition bank), as does every client that never names one.

The updates a component holds (`held_updates`) are read from the same facts. The client's
update id comes from its registration (`note_update_id`) into the staging record; the seal
marks the record sealed and keeps it, and activating the bank removes it. A record with an id
is `Preparing` until sealed and `Prepared` after; once armed, the active bank's sealed id is
`Executing` while its node reset is pending and `Executed` while it runs in trial. After a
commit or rollback nothing is held, and a record without an id (an abort cleared it) is a part
cache.

**In-place updates.** An update whose manifest declares exactly the parts the active bank's
installed manifest lists — same names, same digests, nothing more or less — at the active bank's
security version changes only the identity of what the bank holds (a rename). The manifest
upload recognises it (`runs_in_place`, offered by a provider whose `supports_in_place` is true:
the IVD provider of a two-bank component on disk) and leaves the other bank as it stands: no
prune, no staging record. When it finalizes with no payload sent, the provider's
`stage_in_place` signs the new identity over the active bank's installed inventory, at its gen,
as a staged pair beside the live one in the same bank (`ivd-staged-manifest.cbor` +
`ivd-staged-signature.bin`). Nothing is copied or activated; NV, the boot selector, the
reboot-owed record and the other bank are not written. The transfer is `Activated`; the
component is `in_trial` while the staged pair exists (across process and node restarts, with
no timeout and no boot limit), owes no reset (`pending_reset` false, its activation state's
`reset_kind` is `none`), serves the staged manifest as its installed manifest, and holds the
update as `Executed`. A new flash is refused as during any trial. The node verdict commits it
(`commit_in_place`: the staged pair replaces the live one) or rolls it back
(`rollback_in_place`: the staged pair goes, the bank is not wiped); in a campaign with banked
installs the same node verdict settles both. A payload sent after all, or a provider that
answers `Unsupported`, settles the target bank at that point exactly as the manifest upload
would have, and the update installs into the other bank as any other. The staged pair's write
order and the launch gate's reading of every interrupted state are documented at
`hsm::ivd::IVD_STAGED_MANIFEST_FILE`.

**Single-bank updates.** A single-bank component has no idle bank, so the IVD provider stages
its update beside the live bank, in `<set>/pending/`: payloads, the seal (the signed IVD pair at
NV gen + 1) and the staging record all describe `pending/`, and the live `bank_a/` is not
touched by an upload, a prune or a seal. Its installed record (`read_installed`,
`x-ota-installed-manifest`) names exactly the update whose activation last returned `Ok`, and NV
gen, security floor and fw meta move only with it. The execute runs, in order:

0. an update NV already recorded whose `promote` failed in this process is installed
   (`BankProvider::settle_recorded`) and the execute ends there — no second activation, no
   second NV record;
1. every refusal the NV install record could answer is asked first (`ota::check_install` — the
   same checks `install` runs: boot state, not in trial, not below the security floor), so a
   package NV would refuse never reaches an activation it cannot undo;
2. a sealed gen other than NV's next (NV gen + 1; 1 on a first install) is stale and refused —
   a new manifest stages it again; every file in `pending/` and the dir itself are fsync'd, the
   staging record is marked
   `activating`, and the set dir fsync'd — a failed fsync refuses the activation;
3. the bank activator runs on `pending/`;
4. NV records the install (`install_precomputed`) — after the check above it can fail only on NV
   I/O;
5. `BankProvider::promote` renames `bank_a/` → `bank_a.old/`, `pending/` → `bank_a/` (fsync of
   the set dir after each), removes `bank_a.old/` and the record, and seals the boot-vector row.

The admission check (1) and the NV write (4) each take the NV lock on their own, around the
activator: a floor raise or a gen ratchet landing between them can still refuse the NV write
after an activation that cannot be undone. With a node coordinator every `finalize_flash` — a
disable's included — holds the node's execute lock for its whole run, so no other execute on the
node runs between them; the legacy `start_flash` install path (a CRL's floor raise included)
does not take that lock.

An activator that fails changes neither NV nor the live bank; the update stays staged with the
record still marked `activating`, the activation state reads `Failed`, and a new execute runs it
again with no upload — an activator must be safe to run again. (`Failed` is retryable here,
though sovd-core documents it as terminal; the wording, or a distinct state, is open.) An abort
forgets the update and the mark (the staged parts stay as a part cache, as an A/B target bank's
do).

A cut activation is settled by what the set dir holds — when the provider is built, and before a
new manifest prunes `pending/` or a record write clears the mark (an abort), so NV is never left
ahead of the live bank:

- `bank_a.old/` without a live bank: the promotion had started, which it does only after the NV
  record — it is finished;
- `bank_a.old/` beside the live bank: a finished promotion's leftover — removed; `pending/` is
  then judged as below, never promoted for the leftover's sake;
- `pending/` marked `activating` that NV records as installed — promoted (parts a new manifest
  keeps are copied back into the new `pending/`). NV records it when NV's gen of the bank equals
  the sealed gen AND the live bank's own record (installed manifest or disable sentinel) is not at
  that gen; no live record (a first install) is not at it. This is the one test every promotion
  passes (`nv_records_pending`). It relies on every other writer of the bank's NV gen putting the
  live bank's record at that gen first: a disable writes its sentinel at gen + 1, then ratchets NV
  (a cut between leaves NV below the sealed gen); a commit (`ota::commit`, app-mgr's) raises only
  the floor; an A/B install writes the idle bank. **Open point for the owner:** this binds NV to
  `pending/` by gen and by which bank holds it, not by content — NV's fw meta carries no digest
  of the staged update (`image_sha256` is zeros on the session path and an image hash on the
  legacy path, read by vm-boot). A true content binding needs an NV field: a format change;
- a sealed gen at or below NV's that NV does not record (a disable ratcheted NV past it): stale,
  never installed — it stays staged, reported as `Failed`, its execute refused, until a new
  manifest replaces it;
- any other gen, or NV recording no install for the bank (a first install): cut before its NV
  record — the update stays staged, reported as `Failed`; an execute runs it again, a new
  manifest may replace it, an abort clears the mark. NvStore cannot tell a fw meta never written
  from one that does not read back, so both read as "not recorded": a corrupt fw meta after the
  NV write makes the retry run the activation again, which an activator tolerates anyway;
- an unusable NV handle (poisoned lock): an error — nothing promoted or removed, a new manifest
  and clearing the mark are refused.

The boot-vector row is not re-sealed by this recovery. A `pending/` with no sealed manifest (an
unprovisioned HSM cannot seal) has no gen to compare, so one cut after its NV record is not
promoted. Between the two renames a reader sees no live bank for that instant (`NotInstalled`).

A staging record left by the layout that staged into the live bank (no `pending/`, not marked)
is discarded at start — the client sends the update again — and the live record is judged on
its own: removed if a file it lists is missing or changed, or if NV's gen is known and below the
record's (sealed, never activated); kept if intact and NV's gen is at or above it, or unknown (NV
recreated, or an unusable handle — a fielded unit's good record is not removed because NV cannot
vouch for it). A
factory reset's `wipe_staging` removes `pending/` and a leftover `bank_a.old/`. The factory
refuses a single-bank component that declares raw-partition `parts` (a partition bank is A/B).
`BankProvider::promote` and `settle_recorded` are required, so a wrapping provider cannot forget
to forward them. The
provider-generic contract is `machine_contract::contract::exercise_single_bank_activation`
(feature `test-seams`).

**Content held by the component itself.** A single-bank component whose content lives outside
the node (behind a link, in banks of its own) opts in through `BankActivator::held_content()`.
The engine then asks its `HeldContent` instead of assuming that the bank directory is the
content: `holds` for each part of a new manifest that is not staged (a held part needs no
payload and is noted as `held` in the staging record; an error means the payload is needed), and
`report` for `banks`. The seal attests the files delivered, so an update whose parts are all
held is sealed over an empty inventory, and `activate` is handed only the delivered files; the
activator must decide again what its device holds. After the promotion `bank_a/` keeps the
manifest and signature and loses the payload files the manifest names; the removal is repeated
at start. `verify_bank_crypto` therefore does not apply to that live bank. Only an install sealed
under held content loses files: the seal records its manifest's SHA-256 in `<set>/held-<bank>`,
beside the bank, and a bank whose manifest is not named there (installed before the component
opted in, or at the factory) is never touched. Nor is anything but a regular file inside the bank
dir, reached without a symlink, or the manifest pair itself, whatever the inventory names. A
staging record with `held` parts is not sealed for a component without `held_content()`.

The component is asked for its report by one caller at a time, with no lock held. Others are
meanwhile given its last answer when it is under 30 s old, else `unavailable`; an activation, commit
or rollback drops the last answer without waiting, and an answer under way across it is discarded.
`banks_report` gives `banks` and the report from one answer.

Every call of the engine into the component goes through `HeldQuery`, which makes it on a helper
thread and waits a limited time: `running` and `report` 10 s, one after the other in one question
(`with_held_query_limit`), `holds` 120 s per part, `store_manifest` 120 s, `switch`, `commit` and
`rollback` 45 min. The defaults are constants of the contract (`machine_contract::HELD_*_LIMIT`).
Each call gets the very instant the engine stops waiting (`HeldCallContext`), counted from when the
call was queued, so that a component whose turn came late knows how little time is left; `running`
gets the end of the first third of that time (`HeldCallContext::for_running`), so that it cannot
use up what the `report` after it needs. The component derives
its own bound from that and ends a call itself, before the engine gives it
up, with `HeldContentError::NotInTime`, which the engine treats as its own overrun. An overrun fails
what the engine was doing with an error that names the call and the limit; the call may still be
running, and its late answer is dropped. The wait itself is under `block_in_place`, so the other
tasks of a multi-thread tokio runtime go on. A component has one call at a time, whichever
provider makes it (they share the activator): the others wait their turn within their own limit,
and are refused once the call before them has had its whole limit in the component (counted from its
own turn, whether or not its caller still waits); a question is also refused at once behind
`store_manifest`, `switch`, `commit` or `rollback`. The one exception: those four do not wait for a
`running` or `report`, so a status poll that hangs holds up no update. `activate` is not limited.
A `holds` without an answer in time refuses the manifest and leaves what was staged before as it
is; any other error the component itself gives still means that the payload is needed.

`holds` is asked again at the execute, for each part the staging record counts as `held` and before
the NV install or the activator (`ensure_still_held`): the component's bank may have been written
since. A part no longer held (409), an error, or no answer in time (503) refuses the execute with an
error that names the part; nothing is activated, NV is unchanged and the update stays staged. The
client sends the update again, whose `needs` then names what the component lacks. Staged parts are
not asked about. It is a check, then a use: a write to the component's bank from outside between the
answer and the activator is not seen. It runs under the node's execute lock, up to 120 s for each
held part, and every other execute on the node waits meanwhile.

The signed manifest lives with the content. The uploaded envelope is kept, byte for byte, in
`<set>/staging-<bank>.suit` (written after the staging record, removed before it or its parts) and
handed to `store_manifest` once the activator has run, before the switch or the promotion; an error
fails the activation. A staging record without it is not activated. `report` returns what each bank
has stored. A signed manifest is verified as at an upload, without the security floor, must be for
this component and name a part, and each part it names is compared with the digest reported: only
then are its parts the bank's images, else the bank reads `invalid` without images. A factory image
may carry an unsigned one, reported as such. None of this decides which payloads an update needs:
`holds` does. `x-ota-installed-manifest` lists the active bank's images of the same answer as its
`files`; its `manifest_b64` / `signature_b64` stay the unit's statement of the delivered files.
Of a bank the unit never installed (written at the factory) it is the component's report alone,
without any of the statement's members; 503 when the component does not answer.

`"manifest": "signed"` says that the stored envelope verifies against the unit's trust anchors, with
no security floor (0), and that the digests and sizes the component itself reports equal the ones it
names. The unit measures nothing: a component that reports what the manifest says, whatever it
holds, reads `signed`.

**Two banks: who switches.** A component behind a link can also be configured with two banks and
rollback. Its `HeldContent` then decides which of two kinds it is. Both are supported, and a node
can have both:

| | Self-switching | Manager-switched |
|---|---|---|
| Selected by | `switch()` returns an `OwnSwitch` | `switch()` is `None` (the default), and the component answers `running()` |
| Its bank is | its own, not in the boot vector | a row of the node's boot vector, which must exist (`component-factory` refuses it without a boot selector) |
| The switch is | its `switch(target)`, in the execute | the node restart: whatever starts the component gives it the bank its row names |
| Commit, rollback | its `commit()`, `rollback()`, then NV | the node's transaction, with the other members |

**A component that switches itself.** When that `HeldContent` also has a `switch()`
(`OwnSwitch`), the component is configured with two banks and rollback, and is an A/B component
whose switch, commit and rollback are its own work. NV records its trial (`committed`) as for
any A/B component; the boot vector has no row for it, and its provider is given no selector.

| Step | What happens |
|---|---|
| Manifest upload | `running()` is asked; an error refuses the update. The target is the other bank: NV's committed bank is set to the running one first if they differ (`ota::follow_running_bank`) |
| Execute | NV install (in trial), activator on the bank dir, `store_manifest`, `switch(target)`; not part of the node arming. An error rolls NV's row back as for a failed activator; when NV cannot be written, the execute's error says both. Then the payload files go; the transfer is `Activated` |
| Commit | `commit()`, then NV. Refused when the component runs another bank than the trial's |
| Rollback | `rollback(previous)`, then NV, then the trial bank's dir is wiped |
| Start | In trial and `running()` is the trial bank: still in trial. The other bank: NV rolled back, logged. Error: nothing changes, and the first answer after it is treated so instead, once (again at the next one when NV cannot be written); a rollback verdict before that ends the trial itself; until then the stored state is shown and an update is refused. Committed and the other bank: logged only |
| Restart before the execute | The install is not in NV, so the execute is refused and `needs` is `["manifest"]`: the client sends the manifest again, and no part that is there |

`banks` reports `running()` as the active bank, cached with the report; when the component cannot
be asked, NV's active bank and `content: "unavailable"`. `run_verdict` holds the vector's commit
only when a member is on the vector, and `seed_selector` passes such a component over.

Known open: a bank nobody gave a verdict for can become the committed one. A component found on the
other bank than NV's while NV is committed is followed at the next update, and nothing tells a bank
put there on purpose from one whose trial NV has already ended (a `switch` that took effect after
the engine had recorded it as failed). The fix is parked on branch
`park/self-switch-unverdicted-bank`. A manager-switched component is not followed so.

**A component the manager switches.** Without a `switch()` a two-bank component that holds its
content itself is an ordinary A/B member of the node: the same row, the same arming, one verdict
for all. The component does four things: its activator writes the bank it does not run,
`store_manifest` stores the manifest there, `report` says what both banks hold, and `running()`
says which bank it runs. It is never told to switch, commit or roll back. The activator's reset
kind must be `RequiresEcuReset`, since the node restart is the switch: `component-factory` refuses
another one, as it refuses such a component without a boot selector or without rollback.

| Step | What happens |
|---|---|
| First contact | No row in the vector: the bank `running()` names is adopted as NV's committed bank, with the first answer (`ota::adopt_reported_bank`). Nothing is staged, sealed or committed in the vector, and `seed_selector` passes the component over until it has a row. Adopted only while neither copy of the vector has a row for it, NV is committed and no update is staged for that bank (the next upload forgets such an update, then adopts) |
| Manifest upload | `running()` is asked; no answer refuses the update (503), and so does an answer that names no bank (400: it cannot be updated). With a row, NV does not follow the component: when it runs another bank than its row says, the update is refused (400) with an error that names both; a node restart starts the one its row says |
| Execute, before the arming | Refused when the component runs the target. Without a committed row, one is written and committed at NV's committed bank (`BankProvider::ensure_committed_row`), the other rows unchanged, before the vector's seal is held and before any member is installed. When it cannot be (a trial stands, the vector cannot be written) the execute is refused, NV unchanged and nothing armed. A row sealed by an execute whose commit then failed is committed by the next execute. The row stays when the execute fails later |
| Execute | Part of the node arming. NV install (in trial), activator on the bank dir, `store_manifest`, the row staged; then the one seal for all members, and only then do the payload files go. An error of any member arms nothing, and every update stays prepared. The transfer is `AwaitingReboot` |
| Node restart | The component starts on the bank its row names. The engine does not check that here: the trial stands until a verdict |
| Commit | Before anything is committed, `running()` must be the trial bank. The other bank or no answer refuses the whole verdict (409) with an error that names the component, the trial bank and the bank reported (or "no answer"): no member is committed, the trial stays, nothing is rolled back by itself. Asked once for the verdict, so a component that goes silent after its answer does not split it |
| Rollback | Never refused for the component's answer. The vector and NV go back with the other members, after its first update too: that one's committed row names the bank it had. The node restart makes it run that bank |
| Restart before the execute | As for a self-switching component: `needs` is `["manifest"]` |

`banks` reports `running()` as the active bank, so between the execute and the restart `active` is
still the old bank, `inactive` the one with the update, and `in_trial` and `pending_reset` are
true. When the component does not say, or cannot be asked, `active` is the bank its row names. It is
not updated in place, and no file is copied between its bank dirs. When it says which bank it runs
and not what the banks hold, the armed bank is still `inactive`, with its update and no images.
On `/v1` the entry also names the row (`selector`) and the bank the component runs (`running`) side
by side, so that a client sees there whether they agree (`docs/sovd-vs-extensions.md`).

Every trial has a committed row to end on, the first one and that of a node's only member included.
What a cut leaves, by where it falls:

| Cut | Next start |
|---|---|
| Between the seal and the commit of the first row | The row names NV's committed bank; the seed completes the commit |
| After the NV install, before the arming's seal (content or manifest written or not) | The row is still the old bank's: `ota::settle_ended_trial` rolls NV back. The other bank's content is overwritten by the next update |
| After the seal, before the restart is recorded as owed | In trial. When the boot stage ends it, the row is the old bank's again and NV is rolled back |
| In a rollback, between the vector and NV | NV is rolled back |

NV in trial with no row at all is not left by any of these. A record from before rows were committed
first can hold it: the start rolls NV back (`ota::settle_trial_without_row`, only for a
manager-switched component; for another one a missing row says nothing about its trial). The same
step ends a trial whose booted copy of the vector failed its check and reads as absent: NV returns
to the bank of the committed row, the component's report is not adopted, and the seed puts the row
back.

Known limits:

- A verdict rollback leaves the restart owed once the node has booted into the trial, also when the
  component never switched to the trial bank. As for an ordinary component.
- A cut in a node arming after the restart was recorded as owed and before the seal leaves the
  reboot-owed bit set. As for an ordinary component.
- The first row's seal restates the transaction header of the update before it. A cut between that
  seal and its commit shows a trial under the old boot id until the seed completes the commit.
- When that commit fails, the vector reads as in trial and new sessions are refused. Executing the
  update that is still prepared completes it, else the next start does.
- A component that has a row and answers `running()` without a bank has the images it reports as
  active listed under the bank its row names, whichever it runs.

**Read-only components.** A component spec with `updates: false` (default `true`) is listed and
read as any other — its data, identity DIDs and `x-ota-installed-manifest` come from its bank
through the same report-only read (`read_installed`: decode, no HSM verify, no boot-id check) —
but this process never updates its software. Its use: one profile owns a record on shared
persistent storage and another profile of the same manager only reports it (e.g. a provisioning
image writes an `emmc-layout` record that the installed system serves).

`updates` governs software update only. Diagnostics are independent of it: data writes
(`write_data`, the adapter's `write_did`), fault clears (`clear_faults`, `clear_dtcs`) and the
component restart (`ecu_reset`, `restart`, `supports_restart` — a general restart: vm-service
restarts or starts the guest, a bank without one switches its running bank; it writes no NV)
behave and are advertised exactly as for an updatable component. A data write or fault clear
writes the slot's runtime DID / DTC records in NV; it never touches the update state.

Entry points:

| Entry point | Read-only component |
|---|---|
| `receive_package*` (uploads, incl. a disable manifest) | refused |
| `note_update_id`, `ensure_flash_can_start`, `start_flash`, `finalize_flash` | refused |
| `validate` / `invalidate` / `activate`, `preflight_commit`, `commit_flash`, `rollback_flash` | refused |
| `abort_flash` / `abort_session`, `delete_package` | refused |
| `Component` install pipeline (`start_install` … `abort_install`) | refused |
| node verdict (commit / rollback) | skipped (`flash: None`) |
| `write_data`, `write_did`, `clear_faults`, `clear_dtcs` | as any component (independent of `updates`) |
| `ecu_reset`, `restart` | as any component (independent of `updates`) |
| `start_operation` (`x-attest-time`) | as any component (not software update; independent of `updates`) |
| reads (`read_data`, installed manifest, `banks`, faults) | pure reads (below) |

`ComponentBackend::ensure_updatable` is the one guard, called first by every refused entry point;
each refuses `BackendError::NotSupported` (SOVD 501 `not-supported`) before touching the staging
record, staging dir, bank dir, NV update state (boot state, fw meta, security floor / gen, update
session) or the boot record. Advertised: `software_update` false; the `Component` view has
`flash: None`; `x-ota-update-mode` carries `"updatable": false` with no rollback, reset kind
`none` and no rename in place (`update_mode` / `dual_bank` still describe the bank; an updatable
component's value is unchanged, without the key, as clients and the conformance suite compare it
whole); the activation state is always `Complete`; it holds no update. The reset kind `none` is
the update's (no update owes a reset); whether the component restarts is the bank's own
(`restart_supported` asks the bank provider), so a read-only host bank still advertises no
restart, as an updatable one.

The factory builds it read-only: no start-up NV repair (`settle_ended_trial`), an
`IvdBankProvider::read_only` (no start-up recovery of `pending/` or an old-layout record — the
owning process may be mid-update; no activator), no partition writer, manifest row, deactivator
or node-coordinator membership. It still needs its `slot:`, to read its NV rows (boot state for
the A/B bank it reports when the boot selector has no row for it, fw meta for versions); building
it writes nothing there. `app` components cannot be read-only. `MachineRegistry::seed_selector` is the
host's call, outside this guard: which components' boot-vector rows it seeds (or completes a
commit over) is the host's responsibility — a read-only component's row belongs to its owner.

Its reads are pure — no rename, no file created or removed. An in-place commit the owner cut
between its two renames (the staged manifest renamed over the live one, the staged signature
not yet) is not finished by the reader: it serves the committed record those files already form
(the live manifest with the staged signature, as `read_manifest_unverified` pairs them — the
state the IVD staged-pair table calls committed), which is what the owner serves once it
finishes the commit. A reader may see `NotInstalled` for an instant, or while the owner is
mid-promotion: a single-bank promotion cut after it retired the live bank (`bank_a.old` present,
no `bank_a`) reads `NotInstalled` until the owner's next start settles it; a storage dir that
does not exist reads `NotInstalled` too, and nothing is created.

Its `banks()` report follows the shared boot vector: a row the owner put on trial shows
`in_trial` (and a reset the owner owes shows `pending_reset`), as the node is doing. That does
not reach this profile's update transaction: a read-only component is no node-coordinator
member and registers no bank probe, so it never makes this profile owe a reboot, never counts as
on trial for its session gate, and an updatable sibling still flashes.

Factory reset: only the per-component targets are filtered — a read-only component's dir is no
component wipe target (from its spec, the provisioned-banks manifest or the bank scan) and is
not listed in the provisioned-banks manifest this config writes. The node-level wipes are not
filtered: the NV file (its NV rows go with it), the `images_dir` contents, the boot-selector dir
and the host-supplied partitions are wiped as before. Its bank dir survives a reset only when its
`storage_path` lies outside all of those; a read-only component stored under `images_dir` is
wiped with it.

### Node update transaction

One update transaction at a time per ECU, coordinated by `NodeCoordinator`
(`machine-mgr::node_update`). Its readers derive from facts, not stored intent: each
component's adapter registers its bank report (`in_trial`, `pending_reset`) with the
coordinator, and the node answers `rebooted_since_arming` — a node fact, whatever the
reset kind — from the boot vector's transaction header (`with_system_bank`: the boot id
recorded at seal against the current one). Without a boot vector the coordinator falls
back to the armed boot id in the NV update session, which the adapters register; with
neither it is unknown. Two gates refuse a new flash (409):

- **Pending reset**: any component is `pending_reset` (its install needs a node reset that
  has not happened yet). That list is `reboot_owed` on the wire, and the phase is
  `RebootPending`.
- **Armed is closed**: any component is `in_trial`, whether or not the node has rebooted
  since arming, or an arming is running. Every member of a campaign step opens its session
  before the first execute.

Otherwise a new flash opens the in-memory `Staging` set or joins it.

**Arming is a node operation.** With the boot vector on the coordinator (`with_system_bank`,
or `with_boot_vector` alone), an execute (`finalize_flash`) of a banked dual-bank update arms
every prepared member of the node — session complete, transfer `AwaitingActivation`, not
staged in place, not a disable — in one step: this component first, then the others in
registration order, each running its own execute work (install into NV, the bank activator,
armed state, reboot-owed) while the vector holds its seal
(`SystemBankManager::hold_seal`: `seal` then only stages and reports `Held`); then the one
seal with every member's row (`release_seal`), and each member's staging record goes
(`BankProvider::settle_armed`). A later execute on a member armed so returns at once. While
another member is still open (uploading, preparing) the arming is refused (409, nothing
changed). The first failure — a member's or the seal's — undoes every member processed, in
reverse (NV rolled back only where its install moved it, reboot-owed cleared, transfer
`AwaitingActivation`, staging record still there), and drops the staged rows without a write
(`discard_pending`, which tells the store through `SelectorStore::discard_staged`): nothing is
armed, every member reads prepared. A bank activator's write to the inactive bank is not
reversed; nothing names that bank once the rows are dropped. An arming cut mid-way (its future
dropped) drops the staged rows and ends the arming, but cannot run the members' async undo;
the next start settles an NV trial the vector does not name (`ota::settle_ended_trial`). Every
execute on the node holds the coordinator's execute lock for its whole run, so no other
execute — a disable's row pin included — stages on or writes the vector during an arming. A
row re-pin inside the window is refused (`seal_keeping_header`). Without a boot vector on the
coordinator, or without a coordinator, each component arms alone, as before.

The backend names the members an execute arms to SOVDd (`execute_members`, the same rule as the
arming: the prepared siblings when this component is itself prepared, refused while one is open).
SOVDd so refuses a `/v1` execute before any state change while a member is open, checks the
client's scope over every member, and starts the members' prepared updates once the
initiator's `finalize_flash` has armed them, so all of them read EXECUTING; a repeated execute
on a member is accepted and changes nothing. The arming stays the authority: it checks again
under the execute lock. On `/v1`, `node_verdict_router` also serves the node execute
(`POST {base}/operations/x-update-execute/executions`, under the verdicts' lock): refused
(409, nothing started) while a member's update is not prepared, 403 when a present client's
scope misses a member, else it starts every member's prepared update
(`AppState::execute_prepared`; single-shot updates take no part). The legacy tree does not
serve it. There is no session id. The phase is `Trial` while a component is in trial and none is pending. The NV
reboot-owed record (`NvUpdateSession`) is still written at arming and cleared at the
verdict; only its armed boot id is read, by the fallback above. It goes away in a later
change.

## VM launch (vm-service)

`vm-service` resolves the bank from the selector-set `bank` enum (never a `current`
symlink — that's retired), exposes the bank's `rootfs.img` + partitions as devb-loopback
device nodes (`/dev/qvmdisk-vmN0`, …), runs the IVD verify gate, then launches `qvm @<bank
dir>/qvm.conf` **with cwd = the bank dir** so the conf's relative `load kernel` resolves to
that bank. The qvm.conf is **host-integration config** (NICs, disks, MMIO) and lives with
the deployment, not the guest build (which ships only a reference example).

## State management

Per-component NV (sector-rotated, CRC-protected, power-loss-safe): `NvBootState`
(`[BankBootState; MAX_SLOTS]` — active_bank/committed/boot_count per set, the first
`slot_count()` addressable), `NvFactory`
(serial/VIN/HW ids, write-once), `NvFwMeta` (per set+bank: fw identity, security version,
image hash, `min_security_ver` floor), `NvRuntime` (writable per-bank DIDs/DTCs). Boot
authority sits *above* this in the signed selector. Live SOVD/upload state is in-memory
under a per-component mutex.

DID resolution priority: Runtime (writable, per-bank) > FW-meta / signed IVD manifest
(software identity F187–F19E) > Factory (hardware identity) > Dynamic (computed from boot
state + health). Identity DIDs are served from the *signed* manifest overlay and gate on a
committed manifest (list↔read agree).

## Key design patterns

- **Generic over `BlockDevice`** — `NvStore<D>`/`BootManager<D>` parameterized over storage
  (MemBlockDevice tests, FileBlockDevice dev, raw block prod).
- **Sector rotation** — each NV region rotates 2–8 sectors; write to lowest `write_seq`,
  read highest valid CRC. Wear-leveling + atomic + corruption recovery. `NvRecord` =
  magic + write_seq + manual LE payload + CRC.
- **One backend, not two** — `ComponentBackend` is the single data/OTA authority wired
  directly into SOVD. App-capable VMs keep a *narrow* `InstallRouterDiag` (routes only
  install/flash to the container-vs-VM router, delegates the rest to the engine). The old
  `ComponentDiagBackend` round-trip adapter is gone.
- **BankProvider seam** — every bank touch goes through one trait per kind; the selector
  is the authority, NV is the floor.
- **Boot selector is HSM-signed** — `ivd-signing` signs the selector digest in the
  host-manager process (HSM present); the (future C) bootloader verifies at boot (HSM
  present on real silicon).
- **qvm.conf is host-integration** — lives with the deployment; relative `load kernel`
  + vm-service cwd=bank_dir; no `current` symlink.
- **Anti-rollback floor** — `min_security_ver` raised only on commit (not install), so
  trial can roll back; once raised, lower security versions are permanently rejected.
- **Copy-on-update** — runtime DIDs/DTCs cloned to the target bank before OTA write.
- **Encrypted key metadata (secstore)** — separates "where bytes live" from "how they're
  encrypted"; `vhsm-ssd` is the single atomic writer; production swaps in a hardware-backed
  encryptor.
- **Independent bank sets** — sets have independent A/B state, enabling staged rollouts.
  But an upgrade must not mix rollbackable + irreversible (HSM) — see the update
  abstraction above.

## Build & test

```bash
cargo build
cargo test              # 425+ tests
cargo run -p component-mgr --example build_hsm_keys   # generate SUIT artifacts
./example/run.sh --fresh    # start the SOVD server
```

Unit tests use `MemBlockDevice` (zero I/O). SOVD integration tests drive the real router
via `tower::ServiceExt::oneshot()` (no live server) covering session/security/upload/
prepare/execute/commit + the install-router + the vendor data params. HSM/vhsm-ssd tests
cover sign/verify/encrypt/derive + handle/policy + SUIT key provisioning.

## Recent architecture changes (2026-06)

- **Boot-selector authority flip** — the signed `SelectorBlob` (not per-component NV) is
  the boot authority; `vm-boot` reads it; global trial/rollback.
- **HSM-signed selector** — `StubSigner` → a real HSM-backed `Signer` (ivd-signing,
  ECDSA-P256).
- **Converged to one diagnostics backend** — deleted `ComponentDiagBackend`; wired
  `ComponentBackend` directly; app-capable VMs use the narrow `InstallRouterDiag`.
- **`BankSet` redo** — a bare slot number; the named slots were retired in v0.1.2 (a
  component's slot comes from its spec, written by the platform profile). The slot *count*
  is runtime since 2026-09-23 (device-derived, max 32; 64 since 2026-09-28).
- **`current` symlink retired** (per-VM) — bank-relative `load kernel` + vm-service
  cwd=bank_dir. (`mmgr/current`, the host manager's own self-update bank pointer, stays.)
- **qvm.conf moved to the deployment** as host-integration config (examples in the
  guest repos).
- **Vendor data params** `x-ota-installed-manifest` (signed IVD identity) +
  `x-ota-update-mode` (rollback-capability, for an offboard twin to sync).
- **Dropped** the `Banked`/`Singleshot` compile-time trait split (the real risk is
  upgrade composition, enforced offboard).
