# Changelog

Every tag on this repository is annotated with the notes below, and the matching GitHub release
carries the same text. A change that will be tagged adds its entry under **Unreleased** in the same
pull request; cutting the tag renames the heading. Tags are immutable: a mistake gets a new tag,
never a moved one. Consumers pin crates by `tag = "vX.Y.Z"`; the host-facing lines of each entry are
what a consumer has to touch when it moves its pin.

## Unreleased

- machine-contract / machine-mgr / component-mgr: a single-bank component can hold its content
  itself, outside the node's bank directory, and answer for it. A `BankActivator` opts in with
  `held_content()` (default `None`, no change for any existing component), which returns a
  `HeldContent`:
  - at the manifest upload the component is asked (`holds`) for each part that is not staged. A
    part it holds needs no payload; an update whose parts are all staged or held seals and can
    be executed. A component that cannot be asked holds nothing. A held part that is sent
    anyway is verified and staged as any other. The seal attests the delivered files only: the
    parts held are named in the staging record (`held`), not in the installed manifest;
  - at the execute it is asked again for each part it was to hold, before anything is written. When
    it no longer holds one (409), or does not say (503), the execute is refused, names the part and
    says to send the update again; NV is unchanged and the update still prepared;
  - `x-update-state` lists what the component reports (`report`), both of its banks, not what
    the kept manifest says; asked for again after an activation and at most every 5 s. On `/v1`
    the entry says `"content": "component"`, or `"unavailable"` when the component could not be
    asked, and then lists no images. A part whose content it does not know is not listed:
    every image has its `size` and `sha256`, as before. While one caller waits for the component,
    others get its last answer (under 30 s old) or `unavailable` at once;
  - once an activation is installed, the payload files its manifest names are removed from the
    live bank; manifest and signature stay. A cut before that is made up for at the next start.
    A bank installed before the component opted in, or at the factory, keeps its files: the seal
    marks an install made under held content in `<set>/held-<bank>`.
- machine-contract / machine-mgr / component-mgr / component-factory: such a component can also
  switch between its two banks itself (`HeldContent::switch()`, default `None`, returning an
  `OwnSwitch`: `running`, `switch`, `commit`, `rollback`). It is then configured with two banks and
  rollback and is an A/B component of the node like any other, except that nothing of it is in the
  boot vector:
  - an update targets the bank the component does not run. When it does not say which one it
    runs, the update is refused before anything is staged. NV's committed bank is set to the
    running one first when the two differ, the security floor kept;
  - an execute runs the activator, then `switch`; the component is in trial at once (`Activated`,
    reset kind `none`, never `AwaitingReboot`, no restart owed). A failed `switch` fails the
    execute as a failed activator does: NV back on the previous bank, the update still prepared;
  - the node verdict calls the component's `commit` or `rollback`, then writes NV; when the
    component fails, it stays in trial and the error is in the verdict. A verdict over such
    components alone does not check, hold or write the boot vector;
  - at start a trial stands while the component runs its trial bank, whatever the number of
    boots. A component that went back on its own is recorded as rolled back, never switched
    again; one that cannot be asked leaves NV as it is, and is settled the same way, once, the
    first time it answers. Until then the stored state is shown and a new session is refused:
    the component has not answered yet which bank it runs. The same when NV cannot record that
    the trial is over: refused with NV's error, and tried again at the next answer;
  - an update sealed before a restart and not executed has `needs: ["manifest"]` in
    `x-update-state`, and its execute is refused with the same advice: send the manifest again
    (no part that is there is sent again). A manifest with a part named `manifest` is refused for
    a component that holds its content itself.

  `component-factory` refuses a component with a switch that is configured with one bank or
  without rollback.
- machine-contract / machine-mgr / component-mgr / component-factory: a component that holds its
  content itself, has two banks and no switch of its own is switched by the manager. Its bank is a
  row of the node's boot vector, armed, committed and rolled back with the other members; the
  switch is the node restart. It says which bank it runs with the new `HeldContent::running()`
  (default: the answer of `switch()`, `None` without one):
  - an update is refused when it does not run the committed bank (the error names both), gives no
    answer (503), or answers without naming a bank (400). At the execute the signed manifest is stored before the row is sealed, and the payload
    files go after the seal;
  - a node commit is refused (409) for every member unless it reports the trial bank; the trial
    stays until a verdict. A rollback is not refused for it;
  - without a row in either copy of the vector, the bank it reports is NV's committed one and nothing is written to the vector:
    the start-up seed passes it over. The execute of its first update commits a row naming that
    bank before anything is installed, so a rollback, or a cut, ends there; it is refused when the
    row cannot be committed;
  - on `/v1`, its `x-update-state` entry carries `selector`, its row of the boot vector (`bank`,
    `state` `committed` or `trial`; `null` without a row), and `running`, the bank it reports it
    runs or why it does not say. A `BanksReport` literal has the new field `selection` (`None` for
    any other component);
  - `component-factory` refuses it without a boot selector, without rollback, or when its
    activator's reset kind is not `RequiresEcuReset`;
  - a host that builds its components itself calls `ota::settle_trial_without_row` for such a
    component after `ota::settle_ended_trial`. A `BankProvider` that wraps another forwards the new
    `ensure_committed_row` (default: nothing to do), a `Component` that wraps another the new
    `end_preflight` (default: nothing kept), and an `ArmingMember` built by hand has the new field
    `ready`.
- machine-contract / machine-mgr / component-mgr / component-factory: the signed manifest of an
  update of such a component is stored with its content, and is what the bank is reported by:
  - the uploaded envelope is kept beside the staging record (`<set>/staging-<bank>.suit`) and
    handed to the component, byte for byte, by `HeldContent::store_manifest` (default: not
    stored) after the activator and before the switch or the promotion. An error fails the
    execute. An update staged before this version has no kept envelope: its execute fails and
    says to send the manifest again;
  - `HeldReport` returns each bank's stored manifest (`HeldManifest`: `None`, `Signed`,
    `Unsigned` for a factory one). On `/v1`, each bank of the component's `x-update-state` entry
    carries `manifest`: `signed` (the signature verifies, it is for this component and the bank
    holds every part it names; `images` are those parts), `unsigned`, `none`, or `invalid` (no
    images; also a manifest that names no part), and `version`, the manifest's version label, when
    it has one. Which payloads an update needs is decided by `holds` alone, never by this;
  - `x-ota-installed-manifest` of such a component lists in `files` what its active bank holds, as
    `x-update-state` does, not the files the last update delivered. It also carries `content`,
    `manifest` and, when that is `signed`, `held_manifest_b64`, the stored envelope. Its
    `manifest_b64` / `signature_b64` are still the unit's statement of the delivered files and do
    not attest `files`. For a bank this unit never installed (written at the factory) it answers
    with the component's report alone, not 404: `files`, `content: "component"`, `manifest`,
    `version` when the stored manifest has a label and `held_manifest_b64` when it is `signed`,
    with none of the unit's members (no `signature_b64`, `manifest_b64` or `identity`). When the
    component does not answer: 503;
  - a factory reset removes the `held-<bank>` markers;
  - every call into the component is made on a thread of its own and waited for a limited time:
    `report` and `running` 10 s (`IvdBankProvider::with_held_query_limit`), `holds` 120 s per
    part, `store_manifest` 120 s, `switch`, `commit` and `rollback` 45 min
    (`machine_contract::HELD_STATUS_LIMIT`, `HELD_HOLDS_LIMIT`, `HELD_STORE_MANIFEST_LIMIT`,
    `HELD_OPERATION_LIMIT`). Then the operation
    fails, naming the call and the limit; the call may still be running. A manifest upload whose
    `holds` is not answered in time is refused, also when the component says so itself
    (`HeldContentError::NotInTime`). A component is called once at a time, except that
    `store_manifest`, `switch`, `commit` and `rollback` do not wait for a `report` or `running`;
  - **BREAKING (implementors of `HeldContent` / `OwnSwitch`):** every call takes a
    `HeldCallContext` as its last argument: the instant the engine stops waiting, the time the call
    waited for its turn included (`deadline()`, `remaining()`; `None`: no limit). `running` gets
    the first third of its question's time (`for_running()`); the rest is for the `report` after it.
    Migration: add `ctx: HeldCallContext` to `holds`, `report`, `store_manifest`, `running`,
    `switch(to)`, `commit` and `rollback`, and bound the call by `ctx.remaining()`, not by an own
    clock; a direct caller passes `HeldCallContext::UNLIMITED` or `HeldCallContext::until(instant)`;
  - one read of `x-update-state` is built from one answer of the component.
- component-mgr / machine-mgr / app-mgr: a refused (409) node commit or rollback says why per member:
  `result.refused`, a list of `{"id", "reason"}`, `reason` one of `busy` (give the verdict again),
  `restart_required` (nothing changes until the member restarts) and `other` (with a `detail`; do
  not repeat it). See docs/sovd-vs-extensions.md. `committed` / `rolled_back`, `skipped`, `error`
  and the status codes are as before. **Host-facing:** `MachineError` has two new variants for a
  `Component`'s commit and rollback, `RestartRequired` and `Refused`, both a 409 like `Busy`, whose
  text they share: an exhaustive `match` adds them. `Component::preflight_commit` now answers
  `RestartRequired` where it answered `Busy` for a member that owes a restart.
- component-mgr: on `/v1`, `x-update-state`'s `banks` entry of a component with a staged update
  carries `needs`: the names of the parts still to be sent (empty when everything is there).
- component-mgr: a manifest uploaded on its own (its payloads sent separately) that targets another
  component is refused at the upload, as an integrated package is: `manifest targets '<target>',
  but this is '<id>'` (400). Before, it was accepted. `streaming::validate_manifest` takes the
  receiving component's id as a new last argument, `expected_component`.
- component-mgr: a manifest uploaded in a flash session is validated before NV's committed bank is
  set to the one a component that switches itself runs, so a refused manifest leaves NV as it was.
  When the running bank's security floor is the higher one, the manifest is then validated against
  that too; refused there, NV stays on the running bank. Opening the session still sets the
  committed bank, before any manifest.
- component-mgr: when an activation fails and NV cannot be put back on the previous bank, the
  execute's error says so too, for any two-bank component (it was dropped before).

  Host-facing: `StagingRecord` has a new field `held` (`Vec::new()` in a literal; not written
  while empty, and a record without it reads as empty). A type wrapping a `BankActivator`, `BankProvider` or `Component`
  must forward the new defaulted methods (`held_content`; `held_content`, `held_report`,
  `banks_report`, `own_running_bank` and `keep_manifest`; `held_report`, `banks_report`,
  `staged_needs`, `owns_switch` and `manager_switched`), or the opt-in is lost; one wrapping a
  `HeldContent` forwards `switch` and `running`. `BankProvider::own_running_bank` answers for every
  two-bank component that holds its content itself. A `HeldReport` literal has two new
  fields, `active_manifest` and `inactive_manifest` (`..Default::default()`). A host that builds
  an `IvdBankProvider` for such a component itself gives it the trust anchors
  (`with_manifest_provider`), or its signed manifests read `invalid`. Removed, with no caller but
  tests: `ComponentBackend::receive_manifest`, `receive_payload_stream` and `start_flash_multi`, and
  `streaming::save_raw_payload`; a flash session (`start_flash`, `receive_package_stream`,
  `receive_package_part`, `finalize_flash`) takes a manifest and its payloads. The live bank of such
  a component has no files to verify: do not run a launch verify on it. A boot stage that counts
  trial boots in NV (no boot vector) must leave the row of a component that switches itself alone.

- component-factory / component-mgr / node-shell: a component spec may say `updates: false`
  (default `true`, no change for existing configs): the component is listed and its data and
  installed manifest are served from its bank, but this process never updates its software.
  Every software-update entry point answers `NotSupported` (SOVD 501 `not-supported`) before
  touching anything (`ComponentBackend::ensure_updatable`, the one guard). It advertises no
  `software_update`, `Capabilities.flash: None` (the node commit/rollback skips it); its
  `x-ota-update-mode` carries `"updatable": false`, no rollback and reset kind `none` (an
  updatable component's value is unchanged, without the key). Diagnostics are independent of
  `updates`: data writes, fault clears and restart behave and are advertised as for any
  component. Its reads are pure: an in-place commit the owner cut between its renames is served
  as the committed record on disk, not finished; mid-promotion or with no storage dir it reads
  `NotInstalled` and creates nothing. It is built without the start-up NV repair and with
  `IvdBankProvider::read_only` (no start-up recovery, no activator), no partition writer,
  manifest row, deactivator or node-coordinator membership (so an owner's trial in the shared
  boot vector, which its `banks()` reports, never gates this profile). A factory reset filters
  only the per-component targets: its dir is no component wipe target and is not listed in the
  provisioned-banks manifest; the node-level wipes (NV file, `images_dir` contents, boot-selector
  dir, host partitions) are unchanged, so its bank survives only when stored outside them.
  `bank` / `hpc` / `hsm` only — the factory refuses an `app` with `updates: false`
  (`validate_updates`).
  **Host-facing:** `ComponentSpec` and `ComponentConfig` gain the public field `updates`; a host
  that builds either with a struct literal adds `updates: true` (or uses
  `ComponentConfig::default()`).

- component-mgr / machine-contract: a single-bank component's update no longer touches its live
  bank before it is activated. The IVD provider stages payloads and the seal in `<set>/pending/`
  beside `bank_a/`. The execute first asks every refusal the NV install record could answer
  (`ota::check_install`: in trial, below the security floor, no boot state) — a package NV would
  refuse never reaches its activator — then makes `pending/` durable, marks the staging record
  `activating`, runs the bank activator on `pending/`, writes the NV install record (which can now
  fail only on NV I/O), and `BankProvider::promote` makes `pending/` the live bank. A failed or
  cut activation leaves the installed record, NV gen, security floor and fw meta as they were;
  the activation state reads `Failed` and a new execute runs it again without an upload. The
  provider's construction finishes a promotion cut after its NV record, and so does a new
  manifest or an abort before it replaces or forgets the staged update, and an execute of an
  update whose promote failed in-process (no second activation or NV record). A first install
  cut before its NV record reads `Failed` and can be executed again, replaced or aborted; only
  an unusable NV handle refuses replacing it. A staged update sealed at a gen other than NV's
  next is stale: never installed, its execute refused, a new manifest replaces it. A staging
  record left mid-upload by the older layout (payloads written into the live bank) is discarded
  at start; the live record is removed only if a file it lists is missing or changed, or NV's
  gen is known and below it. A factory
  reset also removes a promotion's leftover `bank_a.old/`. The factory refuses a single-bank
  component that declares raw-partition `parts`. `StagingRecord` gains `activating`
  (`#[serde(default)]`, record version unchanged).
  `machine_contract::contract::exercise_single_bank_activation` (feature `test-seams`) is the
  provider contract. A/B components are unchanged.
  **BREAKING (implementors of `BankProvider`):** `BankProvider::promote` and
  `BankProvider::settle_recorded` are new and required — no default, so a provider that wraps
  another and does not forward them fails to compile instead of leaving a single-bank update
  activated, recorded in NV and never installed (or recorded twice). A provider whose `activate`
  already installs what it activates implements them as `Ok(())` / `Ok(false)`; a wrapper
  forwards them.
  **Host-facing:** a `BankActivator` of a single-bank component is handed `<set>/pending/`, not
  `<set>/bank_a/`, and must be safe to run again after a failed or interrupted run. A
  `StagingRecord` built by struct literal adds `activating: false`.

- component-mgr: the node execute, and the members an execute arms named to SOVDd (SOVDd
  v0.1.25). The component backend implements `execute_members()`: on a node arming it names the
  prepared siblings of a prepared component, so a `/v1` `PUT …/execute` is refused (409
  `precondition-not-fulfilled`, naming the member) before any state change while a sibling is
  still uploading or preparing — before, vm1's update read execute/failed — checks the client's
  scope over every member (403), and starts the siblings' prepared updates with it: one execute
  leaves every member awaiting its verdict, and a later execute on a member is accepted (202) and
  changes nothing. New on `/v1` only: `POST {base}/operations/x-update-execute/executions`
  (optional `{"nonce"}`, served by `node_verdict_router` under the verdicts' lock) starts every
  prepared update of the node in one request; `result` is `{"armed", "skipped"}`. 409 with nothing
  started while a member's update is not prepared (or it has several to execute); 403
  `insufficient-access-rights` when a present `ClientContext` does not cover a member; 200 with
  `armed` empty when nothing is prepared; a repeat answers 200 and changes nothing. Single-shot
  updates take no part. The legacy tree does not serve it; `/v1` docs and the node's operations
  list carry it. **Host-facing:** pin SOVDd v0.1.25 (all `sovd-*` lines; v0.1.25 also refuses the execute
  while a member's update is uploaded but not prepared — v0.1.24 armed the vector without it). The node execute's
  scope check applies when the host mounts `node_verdict_router` behind SOVDd's `require_auth`,
  as for the verdicts; v0.1.24's `route_capability` asks `UpdateExecute` for it.

- component-mgr / machine-mgr: arming is a node operation. On a coordinator that holds the boot
  vector, an execute of a banked dual-bank update arms every prepared member of the node in one
  step: each member's own execute work runs while the vector holds its seal, then the vector is
  sealed once with every member's row — one seal per campaign, not one per member. A later execute
  on a member armed so returns at once, its work done. If a member or the seal fails, nothing is
  armed and every member reads prepared again; while another member is still uploading or
  preparing, the execute is refused (409) with nothing changed. Every execute on a node is
  serialised by the coordinator's execute lock. A new update session is refused (409
  `precondition-not-fulfilled`) once any component is in trial — before the node reboot as after
  it — and while an arming runs: every member of a step opens its session before the first execute.
  `SystemBankManager::{hold_seal, release_seal, discard_pending}` are new; `seal` returns
  `SealOutcome` (`Written` / `Held` / `Nothing`) instead of `bool`; `seal_keeping_header` is
  refused inside the window. `NodeCoordinator::{with_boot_vector, register_member, members,
  lock_arming, set_arming, is_arming}`, `ArmingMember` and `MemberState` are new;
  `with_system_bank` also sets the vector. `BankProvider::settle_armed` is new, defaulted.
  **Host-facing:** `SelectorStore::discard_staged` is new, defaulted to a no-op — a store that
  keeps staged state of its own beside the rows implements it to drop that state.
  `BootRecord::discard_staged` is new, defaulted to a no-op, and `RecordSelectorStore` forwards
  the store's hook to it — a host whose record keeps staged state of its own between a stage and
  `activate` implements it to drop that state. A caller that
  used `seal`'s `bool` matches on `SealOutcome`. A host that builds its `NodeCoordinator` without
  `with_system_bank` adds `with_boot_vector` to get the node arming; without it each component
  arms alone, as before. A `BankProvider` that wraps another forwards `settle_armed`.

- component-mgr: the node commit writes the shared boot vector once. It holds the vector's commit
  while the banked members commit their NV and releases it after them
  (`SystemBankManager::{hold_commit, release_commit}`), so N members on one vector cost one store
  commit, not N; updates staged in place commit after the release. A release that fails answers
  500 naming the boot vector, with the members' NV committed; a retry of the commit completes it.
  On `/v1` a node commit is refused (409, nothing changed) while a member of the node transaction
  is armed but its restart has not been observed (`AwaitingReboot`, in trial) — before, it was
  skipped, and another member's commit made its unrun content the vector's floor. Restart it, or
  roll the node back. `SystemBankManager::commit` outside a window writes as before.
  **Host-facing:** none (no trait, wire path or response shape changes).

- component-mgr: a bank's boot-vector row can be its manifest digest. With `manifest_row: true` on
  a file-bank component spec (`IvdBankProvider::with_manifest_row`), the row holds one image,
  `ivd-manifest.cbor`, with the size and SHA-256 of the bank's manifest bytes, instead of the
  manifest's per-file list. The row follows the manifest: `activate` seals it; a disable re-pins it
  to the sentinel when no trial stands (otherwise the disable goes on as before and the next start
  re-pins); a commit in place pins the staged manifest
  first — that vector write is its commit point — then renames, and is refused, with nothing
  changed, while another trial stands. `check_manifest_row` is the read-only check a launch runs:
  a disabled sentinel passes whatever the row says, a row naming no manifest is `Unpinned`, one
  naming the live or the staged manifest passes, anything else is a `Mismatch`.
  `IvdBankProvider::settle_manifest_row` (run by the factory when it builds the provider) finishes
  an in-place commit cut after its vector write and pins an old-shape row or a disabled bank after
  verifying the manifest's signature; it never re-pins a manifest that mismatches its row.
  `banks`, the installed manifest and every SOVD answer still report the per-file list.
  A pin is no update transaction: it seals with `SystemBankManager::seal_keeping_header`, which
  keeps the transaction header (boot ids, trial count, a recorded rollback and the restart it owes)
  as it was. A node verdict commits the components whose update is staged in place after every
  other one (`Component::staged_in_place`). `hsm::ivd::{manifest_digest, staged_manifest_digest}`
  and `BootSelector::entry` are new.
  **Host-facing:** none for a host that does not opt in (the field defaults to false; a config
  without it parses unchanged). A host that sets `manifest_row: true` calls `check_manifest_row`
  with the vector's entry before it launches the bank, and refuses the launch on `Err`. Code that
  builds `ComponentSpec` as a struct literal adds `manifest_row: false`.

- hsm: a `LinkBClient` made by `connect` survives its backend restarting. A call that meets a dead
  connection fails and drops it (the op is not retried: it may have run), and the next call
  connects to the same socket again. `link_b::spawn_backend` starts a backend without connecting,
  with the command `spawn_and_connect` runs. **Host-facing:** none.
- hsm-supervisor: a watchdog respawns the link-B backend when it exits, with the same command,
  after a delay that starts at 1 s and doubles while the backend keeps dying within a minute (at
  most 30 s). The node's link-B client and vhsm-ssd's reconnect on their next call: a respawn
  restores the HSM link, not what the node read from the HSM and keeps. The node arms the watchdog
  itself, with `HsmDaemons::watch_backend()`, once its start-up is done, so a backend that dies
  during start-up still fails it (and the node starts over) instead of the node running on with
  answers the dead backend never gave. `HsmDaemons::backend_health()` reports whether the backend
  runs, its respawns and its exits in a row within a minute of starting; `crash_looping()` is true
  from `CRASH_LOOP_EXITS` (3) of them. `HsmDaemons::shutdown` stops the watchdog first.
  **Host-facing:** `HsmDaemons::backend_child` is now `Arc<Mutex<Child>>`; code that touched it
  locks it first. Without a `watch_backend()` call nothing is respawned, as before. A host that
  wants the respawn calls it at the end of its start-up, and surfaces `backend_health()`'s
  `crash_looping()` (a fault, its HSM component's health). A host that keeps HSM state past its
  start-up reads it again, or restarts, after a respawn.

- **component-mgr: the host can state the ECU id.** The ECU id (every accepted token's `aud`, and
  what the HSM component serves as `x-ecu-id`) was always the `device-decrypt` key thumbprint, which
  changes with every re-mint, HSM reset or backend switch. `sovd::identity::EcuId` says where it
  comes from: `Thumbprint` (as before), `Injected` (the host's own, built by `EcuId::injected`) or
  `Unavailable` (the host's id did not read on this unit; nothing stands in for it). The host
  states it once, in `FactoryDeps::ecu_id`; the factory hands it to the HSM component
  (`ComponentAdapter::with_ecu_id`), and `FactoryDeps::hsm_authorizer_deps` builds the authorizer's
  deps with the same id, keystore and crypto handle, so `x-ecu-id` and the accepted `aud` cannot
  differ on that path. `Unavailable` is a unit with no id: the no-id rule below applies (with a
  recovery anchor, the factory reset with `aud: ""` and nothing else; without one, nothing).
  An injected id's contract, in `EcuId`'s docs:
  - lower-case hex, no separators, at least 16 digits; `EcuId::injected` refuses anything else
    (`InvalidEcuId`). Reset tooling keeps only the hex digits of the id a device serves, so any
    other character would yield a token the device refuses; a UUID qualifies without its dashes;
  - unique per unit, which the host guarantees: two units with one id accept each other's tokens;
  - it survives a factory reset (a thumbprint does not when the reset re-mints the device key).
    That is intended; tooling detects a finished reset by `x-boot-id`, not by the ECU id.

  Host-facing: `FactoryDeps` and `HsmAuthorizerDeps` each gain a required field, `ecu_id`
  (`EcuId::Thumbprint` keeps today's id); `build_authorizer_now` takes `&EcuId` as a new last
  argument. A host with a factory builds its authorizer deps with
  `FactoryDeps::hsm_authorizer_deps(time_floor_secs, floor_sink, extra_anchor)` (`None` without
  `hsm_keystore` or `hsm_crypto`) instead of a literal, so the id is stated once.

- component-mgr: `SuitProvider::with_first_provision_gate(gate)` asks the host before an HSM-keys
  envelope is checked against the factory authority, which happens only while no key authority
  is installed. While the gate answers `false` such an envelope is refused (`SignatureInvalid`),
  so an empty keystore cannot be first-provisioned with the factory key outside the host's
  provisioning window. An installed key authority is never gated; without a gate nothing
  changes. **Host-facing:** none; a host with a provisioning window (a lifecycle read, say)
  passes it as the gate.

- hsm-sim-backend: `SimHsm`'s PROVISION checks a re-provision against the installed key authority
  alone. One that is installed but cannot be read, or whose presence cannot be checked (an I/O
  or permission error), refuses the envelope; it used to fall back to the factory key. A keystore provisioned without a key authority keeps the factory key, as
  before. **Host-facing:** none.

- **A first install the boot stage rolled back is no longer stated as installed.** When the boot
  stage ended the trial of a component the committed boot vector had no entry for, the restored
  vector held none for it and `ota::settle_ended_trial` left its NV row in trial: the unit served
  the discarded content as installed and reported no trial. The row is now rolled back at start —
  leaving what a rollback of a first install leaves: the sibling bank, committed, nothing
  installed — and the component's reboot-owed bit is released (the boot stage's reset was the
  restart). Only when the trial is provably the component's: the vector's header records a
  rollback by the boot stage and the update session owes the component's restart, armed in the
  header's boot. A missing entry alone never repairs.

  Host-facing: nothing to change.
- **A raw-partition part is attested over its delivered length.** `PartitionBankProvider` hashes
  the first `size` bytes of a part's partition, `size` being the length the install delivered,
  where it hashed the whole device. A partition-exact image (the normal filesystem case) digests
  as before; a shorter image (e.g. a 2,814,464-byte image on a 20 MiB partition) now seals with
  its own `(size, sha256)` — the check the boot stage makes. Bytes beyond `size` are not attested.
  The seal verifies, it no longer discovers: a part whose first `size` bytes differ from the
  delivered digest, or whose device is shorter, fails the seal with nothing recorded or signed;
  the verify refuses the same. `IvdBankProvider::verify_payload` also refuses a file whose
  length is not the delivered size. Legacy tree and `/v1` bodies are unchanged. Host-facing (the
  trait is public — every out-of-tree `BankProvider` implementor and caller adapts at its next
  pin bump):
  - `BankProvider::seal(bank, identity, gen, required: &[RequiredPart])` — was `&[String]`; the
    new `machine_contract::RequiredPart { name, size, sha256: [u8; 32] }` (re-exported by
    `machine_mgr`) carries each declared part with its delivered size and digest.
  - `BankProvider::verify_payload(bank, name, size: u64, expected_sha256)` — gains the
    delivered `size`.

- **A node states its update target.** A node configured with `update_target: { device,
  architecture }` serves the `identData` item `x-ota-update-target` on `/v1`
  (`GET /v1/components/{node}/data/x-ota-update-target` →
  `{"id": "x-ota-update-target", "data": {"architecture": …, "device": …}}`): the names the
  offboard side keys the unit's releases by, verbatim from the configuration. A node without the
  section does not have the item; every existing item, list and body is unchanged, and
  `/vehicle/v1` does not carry it. `UpdateStateData` gains `with_update_target` over
  `component_mgr::sovd::routes::UpdateTarget`; `node_shell::ShellConfig` gains `update_target`
  (`UpdateTargetConfig`, converting into `UpdateTarget` with the `factory-reset` feature). The
  reference node states `reference` / `any`. Host-facing: a node manager that wants the item
  passes its configured target to the provider (`UpdateStateData::with_update_target`); a
  `ShellConfig` struct literal adds `update_target`.
- **A rollback of a trial the node runs owes the node restart.** When a verdict rolls back a banked
  content update after the node has booted into its trial, a component that resets the node keeps
  its reboot-owed bit: the node reports `RebootPending` with that component, refuses a new update
  session, refuses a flash target, and the activation state's `reset_kind` stays
  `requires_ecu_reset`, until the node boots again (the first start in a new boot releases it). It
  reported `Idle` at once and aimed the next update at the bank still running. A rollback before
  the node restarted into the trial, a rename rolled back in place and a component with a local
  reset owe nothing, as before. The `/v1` `x-ota-update-state` gains `reboot_reason`:
  `activation`, `rollback`, or null when no restart is pending; the `/vehicle/v1` body is
  unchanged. `NodeUpdateState` and `Durable` gain `reboot_reason` (`RebootReason`);
  `SystemBankManager` gains `rollback_restart_owed`, `component_mgr::ota` gains
  `settle_rollback_restart`.
- **SOVDd v0.1.22: the update status states what the staged update owes.** While an update staged
  in place waits for its verdict, `/updates/{id}/status` reports `x-ota-reset-kind: none` and
  `x-update.reset_kind: none`; it reported the value read when the update was registered. Every
  other update reports what it reported before. Host-facing: move the SOVDd pins to `v0.1.22`.
- **A rename runs in place.** An update whose manifest declares exactly the parts the active bank
  holds (same names and digests, same security version) under a new identity is staged beside the
  bank's installed manifest in the same bank, signed over the same inventory at the same gen:
  nothing is copied, the other bank, NV and the boot selector are not touched, and no restart is
  owed. The component is in trial until the node verdict commits the staged manifest (it becomes
  the live one) or rolls it back (it goes). While staged it is the installed manifest served, the
  activation state's `reset_kind` is `none`, and a new flash is refused. Every other update
  behaves as before; a payload sent after all installs it into the other bank as before.
  `BankProvider` gains `supports_in_place`, `stage_in_place`, `commit_in_place`,
  `rollback_in_place` and `staged_in_place`, defaulting to "not supported"; `hsm::ivd` gains the
  staged pair (`IVD_STAGED_MANIFEST_FILE`, `IVD_STAGED_SIGNATURE_FILE`, `sign_staged_crypto`,
  `commit_staged`, `discard_staged`, `finish_interrupted_commit`,
  `read_staged_manifest_unverified`, `is_ivd_record_file`). The launch gate reads a bank whose
  commit was cut between its two renames with the staged signature, so every interrupted state
  verifies with the same pins. `x-ota-update-mode` gains `rename_in_place` (after its four
  members, which are unchanged): true when such an update is staged in place and owes no restart;
  an orchestrator sends one only to a component that states true.

  Host-facing: nothing to change. An out-of-tree `BankProvider` keeps the defaults and never
  runs an update in place.

- **A partition-backed component runs a rename in place too.** `PartitionBankProvider` hands the
  five in-place methods to its inner provider: the staged pair sits beside the live one in the
  active bank's metadata dir, over the live inventory; no partition is read or written, and the
  other bank's metadata dir, NV and the boot selector are not touched. A payload sent after all
  streams onto the other bank's partitions as before.

  Host-facing: nothing to change.

- **An update that runs in place passes prepare.** Its manifest upload left the flash transfer
  unsettled, waiting for payloads a rename never sends, so the `/updates` prepare step timed out
  after 30 s and execute was never reached. The manifest upload now settles the transfer for such
  an update, as for any manifest that owes nothing. Should a payload follow after all, the transfer
  reports its parts owed from that payload on until the last one arrives, exactly as an ordinary
  update does. Every other update reports the states it reported before.

  Host-facing: nothing to change.

- **No token is accepted over plain HTTP while the node awaits HTTPS.** `node-shell` gains
  `SovdListener::awaits_https()` (plain HTTP although `sovd_tls` is on: the tls-identity leaf is
  not provisioned yet, or was just installed and HTTPS starts with the node's next start) and
  `plain_http_authorizer(general, awaits_https)`: while the node awaits HTTPS it refuses every
  request that carries an `Authorization` header (403 on `/v1`, 401 on `/vehicle/v1`) without
  looking at the token, since a bearer on plain HTTP is readable on the wire; a request without
  a token is decided by `general` as before, and the surface is open exactly when `general` is.
  Otherwise it returns `general` itself. The node restart stays reachable without a token through
  `restart_authorizer`. A node configured without TLS is not affected.

  Host-facing: a binary wraps its general authorizer with
  `plain_http_authorizer(general, listener.awaits_https())` to take this behaviour; nothing
  changes until it does.

- **An `hsm` component reports `ready` on a node with a vm-service.** The factory gave it the
  node's vm-service address, so its status asked vm-service for a guest of its name, found none,
  and stayed `notReady`. An `hsm` component is never a guest: it now gets no vm-service address,
  like a component with a bank activator or a raw-partition map, and reads `ready` as it already
  did on a node without a vm-service. Its `restart` is still advertised and accepted; it now
  completes in place instead of asking vm-service to relaunch a guest that does not exist.

- **Every component is settled by the node operation.** A verdict settles the node's whole open
  transaction, so commit and rollback are node operations, never per-update ones: `verdict_scope`
  is now `node` for every component. It was derived (`node` only for a component that needs an ECU
  reset or sits on the shared boot vector, else `update`), which made the scope depend on how a
  component's bank is selected rather than on the update model. `/v1` now refuses a per-update
  `x-update-commit` / `x-update-rollback` (and `x-ota-force-rollback`) on a local-reset component
  off the vector too, with the error naming the node operations, and reports
  `verdict_scope: "node"` in its capabilities and update status. `/vehicle/v1` is unchanged.

  Host-facing: `BankProvider::on_shared_boot_vector()` is removed (nothing reads it any more); a
  provider that overrides it drops the override. A `/v1` client that settled a local-reset
  component per update sends the node operation instead.

- **The restart's authorizer, open while the node serves plain HTTP.** `node-shell` gains
  `restart_authorizer(destructive, plain_http)`: on HTTPS it returns `destructive` itself; while
  the node serves plain HTTP it returns one that authorizes every restart request, token or none
  (client subject `plain-http`, no scopes), and logs that once. Plain HTTP means the node is not
  provisioned yet, or has just installed its keystore and switches to HTTPS only at its next
  start, which is this restart; no token can usefully travel over plain HTTP, and the agent that
  installed the keystore holds none the node accepts yet. A restart installs or changes nothing by
  itself. A node whose restart does device work that must stay behind authorization keeps that
  work out of its prepare step while it serves plain HTTP. `async-trait` is now an unconditional
  dependency of `node-shell`, so the function also exists without `factory-reset`.

  Host-facing: nothing changes for existing hosts. A host that carries its own copy of this rule
  passes `node_shell::restart_authorizer(authz, !listener.is_tls())` to `restart_route` /
  `restart_route_prepared` instead.

- **A node restart whose prepare step can refuse it.** `node-shell` gains
  `restart_route_prepared(tree, authz, prepare)` beside `restart_route`, for a node that must do
  device work before its reset that can fail (e.g. bringing its boot copies in line) and must then
  stay up. It authorizes as `restart_route` does (the same 403 on a denial, and `prepare` is not
  called); then the node's `prepare` (a `RestartPrepare`) runs and may await. `Ok(message)`
  answers the same 202 as `restart_route` with that message, `prepare` having scheduled the
  teardown and the reset; `Err(response)` is answered unchanged, its status and body the node's
  choice, nothing is reset and the node status stays `ready`. `restart_route` is now built on it
  and answers exactly as before.

  Host-facing: nothing changes for existing hosts. A host that wants the step passes
  `|tree| node_shell::restart_route_prepared(tree, authz.clone(), prepare.clone())` as
  `sovd_router`'s `restart` instead of `restart_route`.

- **Builds again with rustls 0.23.48.** That release deprecates rustls's ring provider ("no support
  for post-quantum algorithms"), which `-D warnings` turned into a build failure on a fresh
  dependency resolve. The five call sites keep ring and allow the deprecation, with the reason
  beside each: the alternative, aws-lc-rs, needs aws-lc-sys (C/asm), which does not build for every
  target this workspace serves. No behaviour change.

  Host-facing: nothing.

- **The node verdict settles the members' updates; the `/v1` node rollback covers staged
  members.** The node commit and rollback (`x-update-commit` / `x-update-rollback` and their
  aliases, both trees) hand the verdict to each acted-on member's update that waits for one
  (SOVDd's `AppState::deliver_verdict`); its execute task commits or rolls back, and the update
  reads `COMMITTED` / `ROLLED_BACK` and can be deleted, its component registered again. Before,
  such an update kept reading `EXECUTING` until the process restarted. A member no update waits
  for is committed or rolled back directly, as before. On `/v1` the node rollback also acts on
  the node-transaction members (verdict scope `node`) that are staged but not restarted
  (`AwaitingReboot`, banks in trial) and support rollback: staging armed them, and the shared
  boot vector's rollback reverted them anyway, leaving their NV set in trial. The node commit's
  members and the legacy tree's rollback members are unchanged; answer shape and status codes
  are unchanged (a settled update that failed is a 500 like a direct failure, a refused
  delivery a 409). While an update of a member is still in the middle of its execute the
  delivery is refused (409, nothing touched); the client sends the node verdict again once the
  update waits for one. Every SOVDd crate is pinned to v0.1.19.

  Host-facing: `node_verdict_router(machine)` becomes `node_verdict_router(machine, state)`,
  `state` the `sovd_api::AppState` the host's SOVDd router is built over (pass a clone of the
  same state). `gateway_router` / `gateway_router_with_state` are unchanged for their callers.
  Clients: nothing to change.
- **The legacy tree is a build feature; contributions are tree-relative (SOVDd v0.1.17).** Every
  SOVDd crate is pinned to v0.1.17. `component-mgr`, `component-factory`, `node-shell` and
  `vm-sovd` gain the Cargo feature `legacy-tree`, on by default, forwarded down to
  `sovd-api/legacy-tree`; each takes `sovd-api` and the sumo crates below it with
  `default-features = false`, so one top-level choice decides the build. Without the feature
  nothing is mounted under `/vehicle/v1` (such a request is an unknown path): not
  `update_state_router`, not the bare `hsm/data/keys` of `hsm_router`, not the restart-status
  stub; `/v1` answers as with it. The vendor paths are contributed tree-relative
  (`CapabilityExtensions::from_tree_openapi`), the update descriptor's
  `updated_components`/`affected_components` and the backends' entity, data, fault and operation
  `href`s are spelled `/components/{id}...`; SOVDd renders them under each served tree, so every
  response on both trees is unchanged. `docs/openapi-extensions.json` carries the tree-relative
  path keys. `scripts/feature-matrix.sh` lints and tests the build without `legacy-tree`.

  Host-facing: a host that depends on these crates with default features keeps both trees and
  changes nothing. A host that must not serve the legacy tree depends on them, and on
  `sovd-api`, with `default-features = false` (keeping the other defaults it wants); a single
  dependent with default features turns the legacy tree back on for the whole binary.
  `update_state_router` exists only with `legacy-tree`. A host whose own contributions or
  descriptors are spelled under `/vehicle/v1` moves them to the tree-relative form before it
  drops the feature.
- **Components state their update transfer mode on `/v1`.** With SOVDd v0.1.15 a component's
  `GET /v1/components/{id}` carries `capabilities.x-update.transfer` and the `/v1` root document
  carries `x-update.transfer`, one entry per update target. Every sumo component answers `["push"]`:
  the client uploads each part to the update's bulk-data collection; pull is not implemented.
  `InstallRouterDiag` forwards the answer from its engine. `/vehicle/v1` bodies are unchanged.

  Host-facing: nothing to change.
- **The IVD bank verify reads the next block while it hashes the current one.** `hsm::ivd` hashed
  each bank file read-then-hash in 4 MiB blocks, so the file read and the SHA-256 added up. A file
  larger than one block is now read on a second thread with two buffers, still in 4 MiB blocks,
  while the calling thread hashes the previous block; the time goes from the sum of read and hash
  towards the slower of the two. Verified on target hardware: roughly 30 % shorter verify of large
  bank images. The verify is still the complete, blocking check over the same bytes with the same
  digest; only its duration changes. `SUMO_IVD_HASH_PIPELINE=0` restores the one-thread loop,
  `SUMO_IVD_HASH_BLOCK` still overrides the block size. The once-per-process `sha256 self-test`
  line now carries `sha2_hw` (whether the binary was built with `-C target-feature=+sha2`, which on
  QNX alone decides whether the ARMv8 SHA instructions are used) and warns when a QNX aarch64 build
  lacks it.

  Consumers change nothing.
- **vm-mgr lists and sweeps its VMs in name order.** `VmManager::list()`, `stop_all` and
  `stop_all_for_reboot` go through the VMs in ascending name order. Before, the order was the hash
  map's and changed from process to process, so a host that starts its VMs one after the other from
  the list started them in a different order on different boots.

  Host-facing: nothing to change. A host that sorted the list itself can drop that.
- **An NV row left in trial after its trial ended elsewhere no longer blocks updates.** When a
  trial ended outside the bank provider — the boot stage restored the committed copy while the
  node was down, a rollback's boot-vector step landed and its NV step did not, or an activation
  failed after the install wrote NV and its compensating rollback did not land — the NV row stayed
  in trial on the bank that will not boot. Every later update of that component was refused with
  "a reboot is pending", and no reboot cleared it. A new start-up step, `ota::settle_ended_trial`,
  sets such a row back to the committed bank the boot vector holds — the same write a rollback
  makes. component-factory runs it, and logs it, for every banked component it builds with a boot
  vector, before it constructs the component's backend and bank provider: both take the bank they
  run on from NV at construction. A trial still standing on the vector is left to its verdict.
  Constructing a backend or provider alone writes nothing.

  Host-facing: a host that builds its components through component-factory changes nothing. A host
  that constructs `ComponentBackend` / `IvdBankProvider` itself calls `ota::settle_ended_trial`
  for the component first, keyed by its component id.
- **A banked component's identity items are readable from start.** After a restart, the identity
  data items of a banked component (`fw_version`, `system_name`, `programming_date`,
  `tester_serial`, … — DIDs F187–F19E) were listed but answered 404 until the next install or
  verdict: their values were read once at construction, through the default bank layout, before the
  component's own bank dir and provider were set. Setting the bank spec or the bank provider now
  re-reads them, so they answer from the bank's signed manifest from the start.

  Host-facing: nothing to change.
- **A banked component serves its release label as `swVersion`, on `/v1` only.**
  `GET /v1/components/<component>/data/swVersion` (and the node form
  `/v1/components/<node>/subcomponents/<component>/data/swVersion`) answers
  `{"id": "swVersion", "data": "<label>"}`: the release label of the software in the bank the
  component serves (during a trial, the bank in trial), as its manifest's SUIT text
  component-version named it, a string, verbatim. It is listed in `GET /v1/components/<component>/data`
  (category `identData`); a client that installed a release reads it to verify the installation. The
  label is recorded whole at install in the bank's signed identity (IVD identity key `10`), so a label
  longer than the 32-byte F189 `fw_version` is not cut, and no text of it is interpreted. Not listed,
  and answered as an unknown item, when nothing is installed in the bank or its manifest named no
  version (so a bank sealed before this release, until it is installed again); listed, and its read a
  server error (500), when the manifest cannot be read. It is a `/v1`-only item of the component's
  backend (`list_v1_parameters` / `read_v1_data`, beside `keys`): `/vehicle/v1` is unchanged, its
  data listing, `data-categories` and reads included (`…/data/swVersion` stays 404).
  `x-ota-installed-manifest` keeps its members; the signed manifest inside it (`manifest_b64`) carries
  key `10` for banks installed from now on. ISO 17978-3 defines no id for the item and uses
  `swVersion` as its example id; `ident_data`'s `sw-version` is a different item and is unchanged
  ("Version items: names not final" in `docs/sovd-vs-extensions.md`).

  Host-facing: new public fields `machine_contract::bank_provider::FirmwareIdentity::release_version`,
  `component_mgr::manifest_provider::ValidatedFirmware::release_version` and
  `hsm::ivd::IvdIdentity::release_version` (all `Option<String>`, `None` where no manifest named a
  version); a host that builds one with a struct literal adds it. New constant
  `component_mgr::backend::SW_VERSION_PARAM_ID` (`"swVersion"`). The IVD manifest version is
  unchanged: the identity key is optional, a manifest without it encodes byte-identically to before,
  and a decoder that predates it ignores it.
- **On `/v1`, sumo's data items are read through SOVDd.** The HSM key inventory and the node's update
  state were answered on `/v1` by routes of sumo's own; SOVDd now serves them as data items in the
  ISO 17978-3 `ReadValue` form (`{"id", "data"}`), listed in their data collections.
  `GET /v1/components/hsm/data/keys` is a `/v1`-only item of the hsm component's backend
  (`list_v1_parameters` / `read_v1_data`, category `identData`), which the legacy tree never asks
  for: listed in `GET /v1/components/hsm/data`, read as
  `{"id": "keys", "data": {"provisioned", "items"}}`; an inventory that cannot be read is an error
  in SOVDd's error body, and a component that lists no keys has no `keys` item. `GET /v1/data/x-update-state`
  and `GET /v1/data/x-ota-update-state` (the node form `/v1/components/<node>/data/…` with a node)
  are node-level data items, listed in `GET /v1/data`, read as `{"id": "x-update-state", "data": {…}}`,
  `data` being the body `/v1` served before (no `trial_boot_limit`). The members inside `data` come
  in name order. `/vehicle/v1` is unchanged: the same routes, bodies, status codes and listings. The
  `HsmKeysDataItem` schema is gone from the capability description. SOVDd v0.1.14.

  Host-facing: `hsm_router` serves `…/hsm/data/keys` on `/vehicle/v1` only (its `x-csr` operation
  stays on both trees), and `update_state_router` serves both update-state routes on `/vehicle/v1`
  only. The hsm backend `build_component` returns serves `keys` by itself; a host that builds its
  hsm `ComponentBackend` otherwise calls `ComponentBackend::serve_keys_of(&component)` with the hsm
  `Component`, and a host that registers no hsm backend with the server merges
  `hsm_keys_v1_router(machine)` next to `hsm_router` to keep its `/v1` keys read. For
  the update state, a host hands `component_mgr::sovd::routes::UpdateStateData::new(coord, machine)`
  (the arguments it gives `update_state_router`) to the server state:
  `state.with_node_data(Arc::new(…))` on the `AppState` `node_shell::sovd_state` returns (or that
  it passes to `gateway_router_with_state`), before building the router. A host that does not
  answers 404 on `/v1/data/x-update-state` and `/v1/data/x-ota-update-state`. Both routers keep
  their signatures; `vm-sovd` is wired.
- **A component on the shared boot vector is settled only by the node operation.** The boot
  vector's commit and rollback act on the whole vector, so a per-update verdict on one of its
  components settles every component in trial on it: with two in trial, "commit A, roll back B" left
  the vector booting B's new content as committed while NV said rolled back. `verdict_scope` was
  `node` only for a component that needs an ECU reset; a banked component with a local reset on the
  vector still took its own verdict on `/v1`. It is now `node` for every component whose bank
  provider is attached to the shared boot vector, so `/v1` refuses a per-update `x-update-commit` /
  `x-update-rollback` (and `x-ota-force-rollback`) on it with the error naming the node operations,
  and reports `verdict_scope: "node"` in its capabilities and update status. The node operations
  already include such a component. `/vehicle/v1` is unchanged.

  Host-facing: `BankProvider::on_shared_boot_vector()`, a default method returning `false` (a
  provider that writes no shared vector needs no change; `IvdBankProvider` answers whether a
  selector is attached, `PartitionBankProvider` follows its inner provider). A `/v1` client that
  settled a local-reset component on the vector per update sends the node operation instead.
- **SOVDd v0.1.13: no verdict watchdog.** An update that waits for its verdict (`awaiting-verdict`)
  waits without a time limit; SOVDd used to roll it back after 10 minutes. Only a posted commit or
  rollback, or deleting the update, ends the wait. Also from v0.1.13: `sovd-client` node discovery
  takes only 404/405 as "flat" and reports any other failure as an error.

  Host-facing: none. (`sovd_api::UpdatesConfig` and `AppState::with_updates_config` are gone; nothing
  here used them.)
- **On `/v1`, the HSM keys view is an ISO 17978-3 data item.** `GET /v1/components/hsm/data/keys`
  (and the node form `/v1/components/<node>/subcomponents/hsm/data/keys`) served the inventory bare,
  `{"provisioned", "items"}`, where a SOVD data resource answers a `ReadValue`, the value under
  `data`. A client that reads the standard form (drive-twin reads `data.provisioned`) found no flag,
  so it never saw the keystore installed. `/v1` now answers
  `{"id": "keys", "data": {"provisioned", "items"}}`; the inventory itself is unchanged.
  `/vehicle/v1` keeps the bare inventory for existing clients.

  Host-facing: none. A client of `/v1/…/hsm/data/keys` that read `provisioned` or `items` at the top
  level reads them under `data`.
- **Bank activation pre-flights the boot-vector seal.** `activate` ran the bank's activator (the
  physical switch: a raw-partition write, a firmware load, record routing) and then sealed the boot
  vector; a seal that failed — a signer that is unavailable — left the new content physically in
  place while NV and the boot vector said old. The boot vector now proves first that its seal can
  run: `IvdBankProvider::activate` checks before the activator, `PartitionBankProvider::activate`
  before routing its records, and a vector that cannot seal fails the activation with
  `boot-vector activate cannot run — nothing activated: …`, nothing physical done. The engine still
  rolls NV back after a failed activation, as before. Not covered: a signer that answers the
  pre-flight and fails at the seal, and record writes that fail for other reasons; the activation
  then fails after the physical step as before. With a healthy signer every file written and every
  decision are unchanged (one extra, discarded signature per activation).

  Host-facing: `SelectorStore::check_activate(entries, header)`, a default method returning `Ok`
  (a store with nothing to check ahead needs no change; `RecordSelectorStore` implements it), and
  `SystemBankManager::check_activate(component_id, bank, images, armed_boot_id)`.
- **Software HSM (`hsm-sim-backend`): a delivered leaf certificate must certify the device's key.**
  A leaf was installed as long as it named an EC-P256 slot of the envelope; its public key was never
  compared with the device's key, so a leaf for another key installed and every verifying TLS client
  then failed. `provision` now refuses the whole envelope with `PayloadInvalid`, before anything is
  written (first provision and re-provision), when a leaf does not parse as an X.509 certificate,
  names a slot with no key on the device, or certifies a key other than the slot's on-disk public
  key — as the hardware backends do. A leaf for the device's own key installs as before.

  Host-facing: none required. A tower that delivered a leaf for a key the device does not hold now
  gets an error instead of an unusable TLS identity.
- **A trial has no boot limit.** A trial ends only by the tester's verdict, or by the boot stage's own
  rollback when the node cannot start (still recorded at the next start as `rolled_back` /
  `boot_stage`). The host-set trial boot limit and the node rollback it triggered are removed. Trial
  boots are still counted per distinct boot id and reported (`trial_boots` in the update state);
  the count decides nothing. A header an older build resolved at its limit still verifies, loads and
  reports `reason: "trial_boot_limit"`; nothing writes that reason any more.

  Host-facing: `NodeCoordinator::with_trial_boot_limit` and `trial_boot_limit()` are gone, and
  `NodeBootOutcome` keeps only `trial_boots` (`limit`, `bailed_out` and `errors` are gone). An
  embedder deletes its `with_trial_boot_limit(..)` call, its own config key for the limit (a config
  file that still carries the key keeps loading as long as the config struct does not deny unknown
  fields), and any use of the removed `NodeBootOutcome` fields. The update-state body on `/v1`
  (`x-ota-update-state`, `x-update-state`) no longer carries `trial_boot_limit`; the frozen legacy
  `/vehicle/v1` tree keeps it, always `null`, and its `/docs` are unchanged.

- **vhsm-ssd guest enrolment: an HSM sign error no longer burns the enrolment token.** The
  enrolment signer returned an empty signature when the HSM could not sign; the CWT minted from it
  was handed to the guest and the one-shot bootstrap token (or the ENROLL_ASSISTED pending flag) was
  consumed and saved, so a guest that enrolled during an HSM outage held a certificate that never
  validates and had to be re-armed. Now the signer reports the error and ENROLL / ENROLL_ASSISTED
  fail before anything is consumed or saved; the guest gets status `Internal` with no
  `AuthFailReason` payload (a server fault, not a verdict) and retries the same enrolment once the
  HSM answers. No wire format change.
  Host-facing: `vhsm_server::cert::EcuSigner::sign` now returns `Result<Vec<u8>, SignError>` (new
  `vhsm_server::cert::SignError`; `MintError` gains `Sign`). An out-of-tree `EcuSigner` returns
  `Err(SignError(..))` where it cannot sign, never a placeholder signature. Hosts that run the
  `vhsm-ssd` binary change nothing.
- **component-mgr HSM authorizer: an HSM read error is no longer "no key", and a degraded authorizer
  is no longer cached.** `build_authorizer_now` read the issuer anchors and the delegation root with
  `.ok()` and the ECU id with `unwrap_or_default()`, and `CachedHsmAuthorizer` cached the result
  keyed only on the keystore manifest mtime. An HSM read error therefore fell through to the build's
  `extra_anchor` (the development recovery key) as if the keystore had no key, made the expected
  audience `""` (accepted from every trusted issuer and on the delegated path), and was cached: a
  build made during an outage kept restart and factory reset locked until a keystore push or a
  process restart. Now a keystore read is present, absent (`KeyNotFound` / `NotProvisioned`, and
  `NotSupported` for a provider without a trust-anchor store) or unreadable, and:
  - an unreadable anchor is not trusted; on a build with an `extra_anchor` that anchor still stands
    in for the ids it answers, now as a logged decision, so a development unit with an unreadable
    HSM stays factory-resettable;
  - a build that saw any read error serves that request only and is never cached: the next request
    rebuilds, so the unit heals by itself once the HSM answers. Degraded states are logged at error
    when they start or change and at info when they end, not per request;
  - no ECU id (device key absent or unreadable): no keystore issuer and no delegate is trusted. On a
    build with an `extra_anchor`, the issuer ids it answers (resolved keystore first, as everywhere)
    are trusted with audience `""` for the factory reset only (such a unit is badly provisioned and
    the factory reset clears it); any other request that carries a token, an ECU restart included,
    is refused. Before, every trusted issuer was accepted with `aud: ""` for every
    capability.

  A healthy unit accepts and rejects the same tokens as before and caches as before.
  Host-facing: no API change (`HsmAuthorizerDeps`, `ExtraAnchor`, `build_authorizer_now` keep their
  signatures). To reset a development unit whose ECU id cannot be read, mint the recovery token with
  `aud` = `""` (`x-ecu-id` cannot answer in that state).
- **Software HSM (`hsm-sim-backend`): a re-provision keeps the device's own keys and state.** A
  second keystore envelope on a provisioned unit (a keystore update, a certificate renewal) built the
  new keystore in an empty directory, so every device-generated key was created anew — a new
  `device-decrypt` key (new ECU id), a new `ivd-signing` key (existing bank IVD manifests and the boot
  selector stopped verifying), a new `tls-identity` (the leaf delivered in that envelope certified the
  old key), new `iam-signing` / `jwt-signing` keys and a new `storage-key` — and the monotonic
  counters (the time floor among them), `bootstrap.yaml` and every other file the envelope does not
  write were dropped. Now the new keystore starts as a copy of everything the envelope does not own,
  modes kept, and the envelope is applied on top: the manifest, identities, security version,
  trust-anchor and guest-identity public keys and pinned roots are rewritten (one the new envelope no
  longer carries is gone); device keys are never regenerated when they exist; a leaf for a kept key
  stays until a new one is delivered. The keystore swap is still two renames; a start now resolves
  whatever an interrupted swap left (`SimHsm::recover_interrupted_reprovision`, run first by
  `ensure_device_keys`), to the complete old or the complete new keystore, instead of generating a
  new identity into the gap.
  The monotonic counters, `provision_state`, the manifest, the identities file, every key and
  certificate file and `bootstrap.yaml` are written atomically (temp file, fsync, rename, directory
  fsync), so a crash can no longer leave a torn counter that reads as corrupt. A device key created
  in a keystore that is already provisioned or holds other device keys is logged at ERROR, naming the
  role and what stops verifying; a fresh keystore keeps its first-boot info line.

  No on-disk format change: an existing keystore reads as before, and a first provision on a fresh
  keystore writes the same files with the same modes. Host-facing: none required.
- **node-shell `reset`** (feature `factory-reset`, on by default): the factory-reset engine, moved from
  a node manager unchanged in behaviour — `WipeTargets`, `component_dirs`,
  `write_provisioned_banks`, `ensure_under_root`, `execute_wipe` (same order, log dir last),
  `ShutdownKind`, `FactoryResetState`, `handle` (precheck, authorize, clear flash sessions, resolve,
  before-wipe, stop guests, synchronous wipe, schedule shutdown; `{ok, wiped, errors}` with 200/500;
  403 `factory-reset denied: …`) and `route` for `sovd_router`'s slot. The node supplies `ResetHooks`
  (`resolve`, `precheck`, `before_wipe`, `stop_guests`, `schedule_shutdown`).

  Host-facing: delete your engine copy, implement the hooks, mount `route(..)`. The moved lines now log
  with the `node_shell::reset` target (texts unchanged).
- **component-mgr** feature `dev-recovery-anchor` (off by default):
  `sovd::hsm_authorizer::dev_recovery_anchor()`, the factory-key SPKI for a deployment's development
  `extra_anchor`. Host-facing: delete your copy; enable the feature only where that anchor is meant to
  be compiled in.

  Verified: the node manager's served API (540 probes) and a real wipe of a fixture tree are identical before
  and after the move.
- **Boot vector: a signer that could not decide is an error, never a verdict.** Before, an HSM error
  while signing wrote an empty signature and reported success, and an HSM error while verifying read the
  copy as absent: `commit` returned `Ok` without committing the boot vector (after NV had already
  committed and raised the security floor), `activate` overwrote the primary at generation 1, and a
  start with the HSM not answering reseeded a good boot vector from NV (generation, sealed images,
  transaction header and trial count lost). Now `Ok(false)` (invalid) and `Err` (could not decide)
  stay apart everywhere: an invalid copy still reads as absent and is reseeded, as before; one that
  could not be verified fails the read and every verb that reads it; every write verb signs before its
  first write and fails with nothing written; `IvdBankProvider::commit` checks the boot vector can
  commit (`SystemBankManager::check_commit`) before the NV commit, so an HSM that is down fails the
  verdict with NV untouched. If the HSM goes away between the NV commit and the boot-vector commit the
  error says NV is committed and the vector still in trial; a retry completes it, and so does
  `seed_selector` at the next start (it commits a vector whose every trial row NV has committed at that
  bank, with nothing in trial in NV), so a trial boot limit cannot roll a committed update back. A trial
  boot count or boot-stage rollback record that cannot be written is logged at error level and leaves
  the previous header. With a working signer every file written and every decision is unchanged.

  A copy that could not be verified is `SelectorError::Unreadable`; one that could not be signed is
  the new `SelectorError::Unsignable`. A node binary can tell both from a filesystem error.

  Host-facing: `Signer::sign` returns `Result<Vec<u8>, SignerError>` and `Signer::verify`
  `Result<bool, SignerError>` (`SignerError::new` / `with_source`, exported next to `Signer`): an
  implementor returns `Ok(false)` only for a signature that does not verify and `Err` whenever it could
  not decide or sign — never an empty signature or `false` for an error. `HsmSelectorSigner` does this
  (an empty or non-DER signature is `Ok(false)` without asking the HSM; every HSM error is `Err`); a
  node carrying its own copy of it must make the same change or switch to
  `component_mgr::boot_selector_signer`. `SelectorBlob::signed` / `is_valid` return `Result`.
  `SelectorStore::read_transaction` and `BootRecord::legacy_transaction` return
  `Result<Option<_>, SelectorError>`; `SelectorStore::check_commit` is new (default `Ok`). Test seams:
  `SwitchableSigner` / `SignerMode`. `SystemBankManager::load` (and `MachineRegistryBuilder::build`)
  now also fails while the signer cannot verify: a node binary must fail closed — retry with
  `SystemBankManager::load_retrying(make_store, LoadRetry { attempts, delay })` (default 5 x 1 s, blocks
  the thread) for every store, not only a record store, then exit non-zero; never seed or serve over a
  vector it could not load. The boot stage has already chosen the bank, so a manager that does not
  start changes nothing on disk.

  Verified: a scripted sequence (seed, activate, trial boots, commit, activate, rollback, reseed after
  deleting the primary) with the deterministic test signer writes byte-identical files and returns
  identical values before and after.
- **vhsm-ssd: a persistent dynamic handle names the same key after a restart.** The reload of
  `--persist-dir` numbered the saved handles afresh from 0x0100 in directory order while the key
  files kept their numbers, so a restored handle could serve another key's material, and a new
  generate could overwrite it. Now:
  - a restored handle keeps its saved number (`HandleTable::restore`), and new allocations start
    above every number a saved entry's name carries, whether or not that entry comes back
    (`HandleTable::reserve_through`);
  - dynamic numbers are bounded to `HANDLE_DYNAMIC_BASE..=HANDLE_DYNAMIC_LAST` (`0x7FFF_FFFF`): a
    saved number past it is refused, `allocate` refuses a number outside the range or already in
    the table and is refused at the top of the range, so the counter never wraps into the
    well-known slots;
  - a damaged store no longer empties the table: `Secstore::load_each` reads each entry on its own
    (an entry whose record names another handle than its file name is damaged), and the others come
    back. A store that cannot be listed at all stops vhsm-ssd at start, as an unopenable
    `--audit-log` does;
  - a saved entry whose key the backend reports absent (`KeyNotFound` / `NotProvisioned`) is
    skipped and its record kept; one whose key cannot be checked (any other error) comes back;
  - the software HSM's generate on a numbered handle first removes every file an earlier key under
    that number left, so a leftover file of another type no longer wins the type probe;
  - a KEY_GENERATE the backend refuses removes the handle it allocated, and one refused for want of
    a slot (`KeyNotFound`) answers `INVALID_PARAM`, as `NotSupported` already did, not `INTERNAL`;
  - `dispatch_request` persists exactly the handle a successful, persistent KEY_GENERATE answered.
    It persisted the table's last entry whenever the table grew, so a failed generate could be
    persisted and two concurrent generates could persist one entry twice and lose the other.

  Host-facing: `Secstore::load_each` and `StoredEntry` are new (`load_all` is unchanged), as are
  `HandleTable::restore`, `reserve_through` and `HANDLE_DYNAMIC_LAST`. A guest that matched
  `INTERNAL` for a refused KEY_GENERATE sees `INVALID_PARAM`. A `--persist-dir` vhsm-ssd cannot list
  now refuses to start. Entries of failed generates in a store an older vhsm-ssd wrote are skipped
  at each start and stay on disk.

- vm-mgr (QEMU runner): QNX aarch64 guests boot their IFS with `-kernel` (`images.kernel`, no BIOS,
  no kernel cmdline); the rootfs, `partitions:` and `disks:` attach as `virtio-blk-device`. The
  legacy QNX non-x86 path (bare `-drive` on AHCI, at most 6 disks) is gone; it could not boot an
  aarch64 QNX image.
- vm-mgr (config): optional virtio-mmio placement for aarch64 guests (Linux and QNX): `slot` (0–31)
  on `partitions:`, `disks:`, `network` and `bridge` devices, and `images.rootfs_slot`. Once one
  device of a VM names a slot, every block device and NIC must; a missing slot, a slot outside 0–31
  or a slot used twice fails the launch with a config error (partitions are checked before their
  image is flashed). The Linux RNG then goes after the placed devices. No slot anywhere keeps QEMU's
  own placement. Ignored on x86_64 and by the qvm backend.
- vm-mgr (config): optional per-VM `accel: auto | kvm | tcg`. `auto` (default) keeps today's choice
  (KVM when the host can run the guest arch); `kvm` fails the launch when KVM is unavailable; `tcg`
  always emulates. `cpus` is always honoured.
- vm-mgr (config): optional per-VM `virtio_net_features` replaces the built-in virtio-net property
  set for that VM's NICs (`""` = QEMU defaults). The built-in set stays QNX x86_64 only.

Host-facing: every new field is optional, and nothing guest-specific is built in: a guest image's
slot map, CPU model (`cpu_model`), NIC features and accelerator come from its config. x86_64 QNX,
Linux without slots and the qvm backend build the same command line as before. The `arch` default
(`aarch64`) is unchanged; what changes is that a `backend: qemu`, `os_type: qnx` VM without `arch:`
now takes the `-kernel` path instead of the AHCI one (which could not boot it either). Set
`arch: x86_64` for an x86 QNX guest.

## v0.1.29 — SOVDd v0.1.12: /v1 execute is orchestrated without x-ota-control

Tag on `b6d65fb` (2026-11-23), PR #68.

- deps: SOVDd v0.1.12 (every pin) — on `/v1`, `PUT …/updates/{id}/execute` without `x-ota-control` runs
  orchestrated (was 400 `incomplete-request`); `x-ota-control=orchestrated` stays accepted, any other
  value still answers 400 before anything runs; the component capabilities drop `x-update.control`,
  `/v1/docs` lists execute without parameters, `/.well-known/sovd-extensions` marks `x-ota-control`
  `implied_on: ["/v1"]`. `/vehicle/v1` unchanged. Host-facing: move SOVDd pins together; a `/v1` client
  may omit `x-ota-control`; a test pinning the 400 on a missing parameter, or reading
  `x-update.control`, must change.

## v0.1.28 — node-shell: mDNS goodbye on shutdown and before a reset

Tag on `bbccd45` (2026-11-23), PR #67.

- node-shell: `SovdListener::serve` caps the graceful drain at 5 s on both transports (HTTP warns
  `graceful shutdown timed out after 5 s; closing`) and sends the mDNS/DNS-SD goodbye before it returns
  — as vm-sovd does. Host-facing: `serve` now returns `Result<(), String>` (it no longer hands back the
  advertiser guard); drop the `_mdns` binding. `SovdListener::advertisement()` hands out an
  `Advertisement` whose `withdraw()` sends the goodbye now (idempotent, blocking ~1 s, shared with
  `serve`), for a reset path that ends the process without the shutdown notify.

## v0.1.27 — node-shell: the SOVD node application shell; SOVDd v0.1.11

Tag on `b532cb7` (2026-11-23), PR #66.

- deps: SOVDd v0.1.11 (every pin) — the whole status family of a node server is node-level (an embedder's
  `/v1/status/x-boot-id` is served at `/v1/components/{node}/status/x-boot-id`; its root form is 404),
  node-level data/operations collections, `CapabilityExtensions::with_v1_paths`. Host-facing: move SOVDd
  pins together; a test reading root-form status paths on a node server must use the node form.
- **node-shell** (new crate): the SOVD node application shell, moved from a node manager
  unchanged in behaviour — `ShellConfig` (the `bind`, `sovd_tls`, `sovd_mdns`, `identification`,
  `identification_prefix`, `node` keys, for `#[serde(flatten)]`), `read_ecu_id` /
  `configured_identification` / `node_topology` / `sovd_state`, `sovd_router` (SOVDd's router + vendor
  routes + `status/x-boot-id`, node status, `status/restart`, legacy restart stub, factory-reset route,
  node topology outermost), `restart_route` / `restart_response`, `SovdListener` (HTTPS from the HSM
  tls-identity leaf else HTTP, mDNS on both, graceful serve), `shutdown_on_signals`, and
  `capability_extensions` (`/v1`-only docs rows for the node status and boot id).

  Host-facing: a node binary flattens `ShellConfig` into its config (keys unchanged), deletes its
  copies, and supplies its backends, vendor routes, boot id, HSM, restart authorizer + reset action and
  factory-reset handler (verified: the node manager's served API identical before/after the move, 504
  probes on both trees).

## v0.1.26 — app leaf items from the node manager

Tag on `e1c84e3` (2026-11-23), PR #65.

- **app leaf items** moved from a node manager, unchanged in behaviour (sumo is the pattern: a
  device manager wires these, it does not carry its own copy):
  - component-factory: `HsmKeystoreActivator` (the `hsm-keystore` marker: no-op activate,
    `RequiresEcuReset`) and `builtin_activator(marker)` for the markers sumo implements;
    `partition_parts(&ComponentSpec)` (the `parts:` list as `PartitionPart`s).
  - component-mgr: `sovd::ident_data` (read-only `identData` entities over KEY=VALUE version records; the
    `IdentDataSpec` serde shape is the `ident_data:` config entry) and `boot_selector_signer`
    (`HsmSelectorSigner` / `make_selector_signer`).
  - machine-mgr: `node_update::read_or_create_boot_id(path)` (the file-backed per-boot nonce that
    survives a process re-exec); machine-mgr now depends on `uuid`.

  Host-facing: none required. A node binary deletes its copies and calls these; activator markers,
  config keys and wire responses are unchanged (verified on target hardware: the served API of the node manager
  built on this is identical to the build before the move, 408 requests on both trees).

## v0.1.25 — SOVDd v0.1.10: node topology, part read-back, orchestrated execute on /v1

Tag on `852a261` (2026-11-22), PR #61, #62, #63, #64.

- vm-sovd: SOVDd v0.1.7 — the SOVD server is advertised over mDNS / DNS-SD on both transports
  (`accessurl` scheme `http` before enrolment, `https` once the tls-identity leaf is live), using the
  sovd-mdns v0.1.6 identity rule: hostname from the TLS leaf, else `--identification`, else the OS
  hostname; TXT `identification` is `--identification` verbatim when set. New
  `--identification <id>` option; `--no-mdns` still opts out. SIGTERM / ctrl-c now shut the server
  down gracefully (5 s cap) on both transports, so the DNS-SD goodbye is sent before exit.
  Host-facing: none (all SOVDd pins move to v0.1.6; no API change consumed).
- deps: SOVDd v0.1.8 (every pin: machine-mgr, component-mgr, component-factory, vm-sovd) — opt-in
  node topology on /v1, `DiagnosticBackend::read_part` behind `GET /v1/…/updates/{id}/bulk-data/{part}`,
  sovd-mdns leaf instance only from a plain `<label>.local` SAN. Host-facing: none by the bump itself.
- deps: SOVDd v0.1.10 (every pin) — on /v1, `PUT …/updates/{id}/execute` requires
  `?x-ota-control=orchestrated` (400 `incomplete-request` without it; `automated` answers 409), and
  component capabilities carry `x-update.control`; node-level data is served under the node
  (`/v1/components/{node}/data/x-update-state`). Hierarchical-only on /v1 for a node server:
  `/v1/components` lists the node alone, and the flat member and root node-level forms answer 404
  naming the node form (no more Deprecation/Link headers); node-less servers and the legacy tree
  unchanged. vm-sovd: with `--node-id`, the node document carries the unit's identification
  (`--identification`, else the `--identification-prefix` result) as `x-identification`.
  Host-facing: /v1 clients send `x-ota-control=orchestrated` on execute, and address a node
  server's members and node-level resources by the node form only.
- component-mgr: `read_part` streams a part back exactly as received. The manifest is kept as
  received and reads back while its update lasts. A payload reads back only when the bank holds it as
  received (no decryption, no decompression ran, or a re-sent part whose bytes hash to the staged
  digest); one kept decoded answers 501 (NotSupported: the part exists, its received form is not
  kept). In practice fleet payloads are encrypted and compressed, so only the manifest reads back —
  the intended use: a client checks that its manifest upload landed before uploading the payloads.
  404 for an unknown file_id and once the part is no longer kept (update aborted / deleted, target
  bank wiped, next update started, bank file gone). New `BankProvider::open_payload_reader` (default
  Unsupported; file banks implement it); `InstallRouterDiag` forwards `read_part`. Host-facing: hosts
  that wrap the backend by hand forward `read_part`; a custom `BankProvider` may implement
  `open_payload_reader`.
- component-mgr: no vendor route renders a URL in a JSON body, so node-form requests get the root/flat
  form's body unchanged (pinned by a test); pull-update's root-form 202 `Location` is rewritten by
  SOVDd. New `gateway::gateway_router_with_state(machine, state, authorizer, trust_anchor)` — the
  gateway over a caller-built `AppState` (taken as is), so the same state can be handed to
  `sovd_api::with_node_topology`; `gateway_router` is unchanged for its callers.
- vm-sovd: `--node-id <id>` / `--node-name <name>` (default the id) serve /v1 as SOVDd node `<id>`
  in both modes (the final router wrapped in `with_node_topology`; a bad or colliding id fails
  startup). `--identification-prefix <prefix>`: identification `<prefix>-<first 16 hex of the ECU
  id>` (the hsm device id `x-ecu-id` serves), warning and falling through when there is none;
  `--identification` wins.

## v0.1.24 — SOVDd v0.1.5: restart outcome hooks; host ecu_reset refused as NotSupported

Tag on `108b6e1` (2026-11-21), PR #59, #60.

- component-mgr: a host component whose reset is the node's (`RequiresEcuReset`, no vm-service, not
  single-bank) refuses `ecu_reset` with NotSupported (501, message pointing to the node-level
  status/restart) instead of pretending; `restart_supported()` predicate (PR #59).
- deps: SOVDd v0.1.5 — /v1 `status/restart` answers 202 with no body and `Location: {entity}/status`
  (ISO 17978-3 §7.19.4); 405 precondition-not-fulfilled and no `restart` href when
  `supports_restart()` is false; 501 → `vendor-specific`/`not-supported` on both trees.
  component-mgr implements `supports_restart()` (= `restart_supported()`) and
  `ecu_reset_outcome()` (`Initiated` for vm-service guests, `Completed` otherwise);
  `InstallRouterDiag` delegates both. Host-facing: hosts that wrap the backend by hand must forward
  the two new methods.

## v0.1.23 — SOVDd v0.1.4: /v1 tree on the node, node-level verdict_scope; vendor routes on both trees

Tag on `d0f9740` (2026-11-17), PR #49, #50, #51, #52.

- vm-sovd: the plain (non-gateway) server mounts `node_verdict_router`, so `x-update-commit` /
  `x-update-rollback` (and the `x-ota-*-trials` aliases) are served there too, not only by `--gateway`.
- deps: SOVDd v0.1.4 — entity API under /v1 beside /vehicle/v1, node-level /updates, root
  capability document, x-update.verdict_scope. component-mgr authorizers return
  `sovd_api::AuthError`; a valid token without rights for the entity answers 403
  insufficient-access-rights on /v1 (401 on /vehicle/v1 as before).
- component-mgr: components whose bank provider requires an ECU reset report
  `VerdictScope::Node`; SOVDd refuses per-update verdicts on them under /v1 (409 naming the node
  operations) and serves verdict_scope "node"; /vehicle/v1 unchanged.
- component-mgr: every vendor route (`update_state_router`, `hsm_router`, `node_verdict_router`,
  `pull_update_router`, `device_id_router`) is served under /v1 as well as /vehicle/v1, so the
  node operations SOVDd's /v1 409 names (`POST /v1/operations/x-update-commit/executions`, …)
  resolve. A /v1 pull-update POST answers with a /v1 `Location`; /vehicle/v1 unchanged.
  `pull_update::PULL_OP_PATH` is replaced by `pull_update::pull_op_path(tree)`, and
  `execute_pull_update` takes the request's op path (used as the authz `path`).

## v0.1.22 — QNX: loopback only for wired hostdevs, console follows serial_log

Tag on `bb2ad95` (2026-11-04), PR #36, #37.

- vm-mgr: `QnxRunner::start()` spawns a `devb-loopback` for the rootfs, a `partitions:` entry or a
  `disks:` entry only when a non-comment `hostdev` line in the bank's `qvm.conf` names that `/dev`
  node (a leading `<`/`>` is ignored). An image the conf backs directly with `hostdev <file`
  (relative to the bank dir) gets no loopback and logs `… not wired as /dev/… in qvm.conf —
  file-backed, no loopback`, so it stays openable by the pre-launch verify and the bank seeder
  instead of `EBUSY`. A conf that wires `/dev` nodes, and an unreadable conf, keep the old behaviour
  (PR #36).
- vm-mgr (QNX runner): the per-VM qvm console file follows the VM's `serial_log` in
  vm-service.yaml when it is an absolute path; a relative one is ignored with a warning; without
  one it stays `/mnt/common-rw/log/<name>-console.log` (PR #37).

Host-facing: no config change needed on a host that has `/mnt/common-rw`. A host without it (e.g.
a secure-boot host) sets `serial_log: /var/log/mmgr/<vm>-console.log` per VM. A
bank whose `qvm.conf` uses `hostdev <file` for its rootfs and declares `partitions: []` needs a host
with this version; an older host still holds the file behind its loopback and qvm fails with
`EBUSY`.

## v0.1.21 — SOVDd v0.1.3, held updates served

Tag on `03aeb27` (2026-10-26), PR #34.

- deps: SOVDd v0.1.3 — the embedded server lists, describes and reports the updates this executor
  holds (`held_updates`) and marks parts `present`; no wire change for clients that do not use the
  listing.

Host-facing: pin bump only.

## v0.1.20 — the SOVDd hooks implemented; the staging record outlives the seal; wipe_staging

Tag on `524cfa3` (2026-10-26), PR #32.

- The three SOVDd hooks, implemented: `note_update_id` records the client's registration id (into
  the staging record when a session is open); `receive_package_part` takes a part named by its
  payload `uri`, on-medium name or `#name` as that part, in any order, under its declared digest
  (a present part is accepted with nothing written; an unresolved id keeps the unnamed intake);
  `held_updates` reports `PREPARING` / `PREPARED` from the staging record with an id and
  `EXECUTING` / `EXECUTED` from the armed bank's sealed id while its reset is pending / in trial.
  `InstallRouterDiag` forwards `note_update_id` and `held_updates` to its engine.
- `StagingRecord` gains `sealed` (serde default `false`, version unchanged): the seal marks the
  record sealed over the sealed parts and keeps it; `activate` removes it.

Host-facing:

- A host's factory reset calls `wipe_staging(set_dir)` (`component_mgr::bank_provider`) for every
  file-bank set, so the staging record and temporary payloads are forgotten with the banks.
- Partition-bank hosts' intake is addressed (order-free) when the client names its parts; a client
  that does not keeps manifest order.
- The staging record's `update_id` comes from the client's registration (`note_update_id`); the
  record now outlives the seal and is removed at activate.

## v0.1.19 — verdict operations, SOVDd v0.1.2, a half-staged update survives a restart

Tag on `35967a2` (2026-10-26), PRs #28, #29, #30.

- x-update: node verdict as `x-update-commit` / `x-update-rollback` operations (body: optional
  `nonce`); `x-update-verdict` stays as an alias until the x-ota names retire; OpenAPI and discovery
  list all three; the per-update path carriers follow SOVDd's `x-update-commit` /
  `x-update-rollback`.
- deps: SOVDd v0.1.2 (x-update contract: explicit verbs, client-owned ids; backend hooks
  `note_update_id`, `receive_package_part`, `held_updates`, implemented in v0.1.20).

A half-staged update survives a restart and a reboot as facts the node can prove: the inactive
bank's verified parts are kept and reported with their digests, a staging record beside the bank
names the update and the parts present, and the sealed bank carries the update id. The boot vector
still seals only from a complete manifest.

- Staging record: `machine-contract` gains `StagingRecord` (`version`, `update_id`,
  `node_boot_id`, `started_unix`, `parts`) and `StagedPart` (`name`, `size`, `sha256` hex), with
  `BankProvider::staging_record` / `write_staging_record` (defaulted: no record). Every part is
  noted in it before its upload is acknowledged; a seal removes it. An unreadable record reads as
  absent.
- Keep by digest, no wipe at start: `start_flash` no longer clears the target bank. At the manifest,
  each part the record names is kept when it is the on-medium part of a manifest component, its
  recorded digest is that component's `image_digest`, and the bytes still hash to it;
  `BankProvider::prune_target(bank, keep)` (defaulted to `prepare_target`) removes the rest and
  torn staging leftovers. The session tracks the components present; finalize reconciles exactly
  the absent ones. When the kept parts are every part, the bank seals at the manifest.
- An abort (DELETE) keeps the parts and the record and clears the record's `update_id`: a record
  without one is a part cache, not a held update.
- Content-addressed intake on file banks: a payload stages through
  `BankProvider::open_staging_writer`, its inner digest names the first absent component it is,
  and `commit_staged` renames it into the bank as that part, so parts arrive in any order. A
  payload matching no component is discarded and refused; one matching a present part is accepted
  and discarded. A provider that answers the new `BankError::Unsupported` keeps the sequential
  intake. Encrypted payloads still decrypt with the next absent component's context.
- IVD manifest key 7, `update_id` (optional, `IVD_MANIFEST_VERSION` unchanged; a manifest without
  it encodes byte-identically). `sign_bank_crypto_at` / `sign_bank_with_files_crypto_at` take
  `update_id: Option<&str>`; both sealers pass the staging record's id.
- `banks[]`: each bank carries `sealed` and, when known, `update_id` (`BankContents` gains both).
  An inactive bank with no manifest but a staging record reports the record's parts with
  `sealed: false` instead of `null`.

Host-facing:

- Verdict operations: hosts inherit the routes through `node_verdict_router`; no host change beyond the pin.
- SOVDd v0.1.2 refuses a registration without `id` (400): every client that registers an update sends
  one (the sumo-sovd engine already does).
- File-bank hosts gain `<set>/staging-<bank>.cbor` and `<set>/staging/<bank>/` beside the bank
  dirs; a payload is renamed from the latter into the bank, so both must sit on the bank's
  filesystem.
- Partition-bank hosts gain the record beside the metadata dir.
- Out-of-tree code that builds `BankContents` adds `update_id` and `sealed`; an exhaustive match on
  `BankError` adds `Unsupported`. Direct callers of the two `_at` signers add the `update_id`
  argument.

## v0.1.18 — the seed anchors only its own baseline; the vector rolls back before NV

Tag on `048820d` (2026-10-26), PR #26.

A vector with no committed copy is anchored only when it is the seed's own baseline, and a rollback
verdict rolls the boot vector back before NV, so neither path can settle or split a standing trial.

- `MachineRegistry::seed_selector` anchors a vector with no committed copy only when every row it has
  an NV view of stands at the floor the seed would itself stage (`active_bank` where NV is
  committed, `active_bank.other()` where NV is in trial): the seed's own stopped anchor, or a
  committed baseline whose committed copy was lost. Any row not at that floor it leaves alone: it
  writes nothing and logs one ERROR line naming each such id, its row's bank and the floor. A row at
  NV's `active_bank` while NV is in trial is a standing trial whose committed copy is gone;
  committing there would settle the trial before any verdict and raise the floor for good, and a
  later rollback verdict would find no trial in the vector. After the anchor, every id NV holds in
  trial whose row is at the floor is re-armed, not only the ids that were missing.
- `IvdBankProvider::rollback` checks the NV precondition first (`rollback_target`, refusing a
  committed set with the error `ota::rollback` gives), then rolls the boot vector back, then NV. The
  vector is the authority: a vector rollback that fails (`NoTrial`, e.g. a torn committed copy)
  leaves NV untouched and in trial, and the caller sees the error.

Host-facing:

- Call `seed_selector` at every start and keep no gate of your own: the seed is idempotent and
  decides which case holds. This supersedes the v0.1.16 line asking hosts to gate the seed on
  `is_empty() || !missing_entries(ids).is_empty()`; that gate hid the same hole whenever an id was
  missing.
- No wire or API change.

## v0.1.17 — reads carry an error channel; the committed copy is the copy at the floor

Tag on `969fba2` (2026-10-25), PR #24.

An unreadable boot record is no longer mistaken for an absent one, and the committed copy is defined
by the floor, not by which copy of the record holds it.

- Reads carry an error channel: `BootRecord::read(copy)` and `SelectorStore::read_primary` /
  `read_secondary` return `Result<Option<BootVector>, SelectorError>`. `Ok(None)` is absent (erased,
  never written, or a failed authenticity check); `Err` is a record that could not be read (I/O,
  allocation, a check that could not run). `SelectorError::Unreadable(String)` is new, for a backend
  that reports a check could not run.
- `RecordSelectorStore` propagates the record's `Err` from every verb that reads a copy, and an I/O
  error on its own side files (`rows`, `committed`, `transaction`) likewise; `commit` over an
  unreadable primary is `Err`, never `Ok`. A side file that is missing, does not parse or fails
  verification is still absent; `read_transaction` logs an unreadable header and reads none.
  `FileBootRecord::read`: a missing file is `Ok(None)`, one that exists and cannot be read is
  `Err(Io)`; a parse or verification failure is still absent.
- `SystemBankManager::load` and `MachineRegistryBuilder::build` return `Result`: an unreadable record
  no longer loads as an empty vector, is never seeded, never commits and is never read as a
  boot-stage rollback. `try_build` returns `BuildError` (duplicate id or unreadable store);
  `BootManager::process_boot` returns `BootError::Selector` instead of falling through to NV.
  `SystemBankManager::committed_generation()` is new.
- `RecordCopy::Secondary` is the committed copy: the rows at the floor, whichever copy of the record
  holds them; absent when no copy is at the floor. A vector with no committed copy is not a trial
  the node can resolve by rollback: `seed_selector` anchors it by committing what stands, adding any
  missing ids first through the ordinary seed sequence (an NV trial among them is re-armed over the
  new floor) — even when every id is present and matches NV. A committed vector in trial is still
  left alone.
- Executable contracts (feature `test-seams`): `contract::exercise_with_ids(&store, ids)` and
  `contract::exercise_record_with_ids(&record, ids)` write the ids the record already holds plus
  `ids`, compare generations and banks only (never images), and `exercise_record` reads the committed
  copy between activate and commit. `exercise` / `exercise_record` keep their signatures (over `os`,
  `vm1`). `InMemoryBootRecord` gains `set_fail_reads` and `tear_committed`.

Host-facing: three signature changes. `BootRecord::read` returns
`Result<Option<BootVector>, SelectorError>` (a record maps "could not determine" to `Err`, never to
`None`); `SelectorStore::read_primary` / `read_secondary` likewise; `SystemBankManager::load` and
`MachineRegistryBuilder::build` return `Result<_, SelectorError>` — retry or fail the boot-vector
subsystem on `Err`, never serve a fabricated empty vector. A host record runs
`exercise_record_with_ids` with the ids it routes. The file store's bytes and layout are unchanged.

## v0.1.16 — boot record seam: the record holds what boots, sumo holds the rest, tied by generation

Tag on `f694bf3` (2026-10-25), PR #22.

A boot stage's record carries only the rows it routes and must stay minimal. The manager rows
(components whose bank the machine manager selects after boot) and the transaction header live in
sumo's own side files, tied to the record by generation, through one mechanism for every port.

- `BootRecord` is the host seam, the only hardware-dependent surface a port implements:
  `routes(id)`, `read(copy)`, `activate(rows) -> generation` (the record issues it), `commit`,
  `rollback`, and a migration hook `legacy_transaction`.
- `RecordSelectorStore<R: BootRecord>` implements the unchanged `SelectorStore` over any record plus
  three signed side files: `rows` (manager rows at the primary generation), `committed` (at the
  floor), `transaction` (header only, byte-identical to v0.1.15). Record first throughout; manager
  rows are never written empty as a fallback; a header with no rows at its generation is never read
  as a boot-stage rollback. After a boot-stage rollback the manager rows follow the committed copy, so
  the whole node rolls back and `SystemBankManager::load` records `rolled_back / boot_stage` with the
  trial-boot count kept.
- `FileSelectorStore` is the same adapter over a `FileBootRecord` that routes every component: same
  API, same bytes in `primary` / `secondary` / `transaction`; `rows` and `committed` appear with
  empty entries.
- `MachineRegistry::seed_selector` adds only the ids a non-empty vector lacks, at their NV floor,
  and writes nothing while a trial stands. `SystemBankManager::missing_entries(ids)` gates it.
- Executable contracts (feature `test-seams`): `nv_store::selector::contract::exercise(&store)`,
  now also run over a record that routes part of the vector, and `contract::exercise_record(&record)`.

Host-facing: a file-store host changes nothing. A host with its own boot-stage record implements
`BootRecord`, builds `RecordSelectorStore::over(record, dir, signer)`, gates the seed on
`is_empty() || !missing_entries(ids).is_empty()` (superseded in v0.1.18: call the seed at every
start), and removes file-era `primary` / `secondary` from
the directory at the switch. Every seal, VM-only updates included, is one record activate (one step
of the record's generation counter). SOVDd pin stays v0.1.1.

## v0.1.15 — store contract v2: the store issues the generation, keeps the header apart, speaks in verbs

Tag on `53edca2` (2026-10-25), PR #21.

- `SelectorStore` is one contract for every store: `read_primary` / `read_secondary -> BootVector`,
  `activate(entries, header) -> generation`, `commit()`, `rollback(header) -> generation`,
  `read_transaction` / `write_transaction`. The store issues the generation and authenticates its
  contents; the manager adopts what the store returns and never computes a generation or signs.
- The transaction header is its own slot, tied to the primary generation (two durability classes:
  what boots, under anti-rollback, and what the node observed). Reference file store: `primary`,
  `secondary`, `transaction`.
- Who decides what: the orchestrator decides, the node executes and observes, the boot stage restores
  the committed copy and nothing else. Two counters by design: the boot stage's boot counter is the
  safeguard against bricking; the header's `trial_boots` is information, with the host limit an
  optional policy strictly below the boot stage's bound. No failed write verb leaves a header above
  the primary, so a header above the primary on a committed vector is the boot stage's rollback and
  is recorded at load as `rolled_back / boot_stage`, count kept.
- x-update-state `resolution.reason` gains `boot_stage`.

Host-facing: `FileSelectorStore::new(dir, signer)` (the signer that used to go to
`SystemBankManager::load`); `SystemBankManager::load(store)`;
`MachineRegistryBuilder::with_selector_store(store)`; `with_legacy_slot_map` unchanged. No device
migration: a v0.1.14 `primary` with the embedded header is read as the header until the next header
write creates `transaction`. SOVDd pin stays v0.1.1.

## v0.1.14 — boot vector carries the node transaction; the node reports facts, the orchestrator converges

Tag on `e0325c4` (2026-10-23), PRs #12–#20.

- Boot vector: fallible store with persist-then-mutate (#14); manifest-shaped entries keyed by
  host-owned component id with sealed images, opt-in legacy slot map (#15); transaction header in the
  primary copy (armed boot id, trial boot count, resolution) inside the signed digest (#17, #19).
- One bounded autonomous act: node trial-boot bail-out at a host-set limit, rollback-all through the
  vector, reason recorded; the node never commits by itself (#17).
- x-update-state: `banks[]` per component (active/inactive bank contents, `in_trial`,
  `pending_reset`, `install_boot_id`), `trial_boots`, `trial_boot_limit`, `resolution` (#16, #17, #18).
- Installed manifest records its install boot id (key 6, version unchanged) (#18).
- Readers derive from component facts; the session id is gone; two derived gates (#20). NV boot
  state and update session are still written (dual-run); they leave in a later tag.
- Per-VM QEMU options in the bank's `vm-config.yaml` (#12, #13).

Host-facing: `NodeCoordinator::new()` (no slot map) + `with_system_bank` + `with_trial_boot_limit`;
`update_state_router(coord, machine)`; `SystemBankManager::seal(armed_boot_id)` / `rollback(reason)`;
`MachineRegistry::observe_node_boot(&coord)` once after the store is loaded, before serving;
`FileSelectorStore::with_legacy_slot_map` for hosts whose boot stage reads the legacy slot map.
SOVDd pin stays v0.1.1.

## v0.1.13 — x-update aliases on the node routers

Tag on `063c2b5` (2026-10-23), PRs #10, #11.

- `POST /vehicle/v1/operations/x-update-verdict/executions` and
  `GET /vehicle/v1/data/x-update-state` (with `node_boot_id`) as aliases on the node routers.
- SOVDd pinned to v0.1.1.

## v0.1.12 — drop the on-device commit veto

Tag on `fc7ff7d` (2026-10-22).

- The node reports `reboot_owed` and `rebooted_since_arming`; the orchestrator decides commit or
  rollback. No boot witness is required to commit.

Host-facing (breaking): `node_verdict_router(machine)` and `gateway_router` drop the `NvStore` and
`NodeCoordinator` parameters; pass the node boot id via `NodeCoordinator::with_node_boot_id`.
`NvStore::confirm_running_bank` is legacy.
