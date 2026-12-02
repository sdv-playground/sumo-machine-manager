# SOVD server entrypoints

**SOVD** (ISO 17978-3 / ASAM Service-Oriented Vehicle Diagnostics) is the
diagnostics-and-OTA HTTP API the sumo stack exposes under `/vehicle/v1/...`
(components, data, operations, modes, faults, logs, and the `/updates` flash
wire). The wire is built from the **SOVDd library** (`sovd-core` traits +
`sovd-api` router); sumo-mm adds the `x-*` vendor routes on top (the
three-layer rule — SOVDd stays spec-pure, vendor extensions live here in
`component_mgr::sovd::routes`). Like SOVDd's own routes, every vendor route is
served on both trees: the spec base `/v1/...` and the legacy `/vehicle/v1/...`
(e.g. `POST /v1/operations/x-update-commit/executions`). The legacy tree is the
Cargo feature `legacy-tree` (on by default; see [features.md](features.md)): a
build without it serves `/v1` only. This doc inventories every place in the
workspace that **binds a port and serves** that API, so "which server is this?"
has one answer.

## How many SOVD servers are there?

More than two. The two the team usually names — *the machine manager* and *the
vehicle gateway* — are actually **one binary (`vm-sovd`) with two run modes**.
Across the whole workspace the deployed SOVD-API servers are:

| # | Server (crate / bin) | Repo | Runs on | Default bind | What it serves |
|---|---|---|---|---|---|
| 1 | `vm-sovd` (default mode) | sumo-mm | host (dev/sim) | `0.0.0.0:4000` | host-owned components (host-os, vm1, vm2, hsm) + OTA |
| 2 | `vm-sovd --gateway` | sumo-mm | in-VM **or** on-host | `0.0.0.0:9300` (example) | guest components + onboard pull-update + proxy of host components |
| 3 | the production host server | vendor-private sibling | host (production) | `0.0.0.0:4000` | production counterpart of #1 — same routes + onboard pull-update, real HSM, auth |
| 4 | `sovdd` | SOVDd | standalone | `0.0.0.0:18081` (mock) | reference SOVD server (UDS↔REST, gateway, proxy) |
| 5 | `example-app` | SOVDd | standalone | `0.0.0.0:4001` | reference app-entity (tier-1 supplier) server |

Plus one **SOVD-adjacent helper server** (HTTP, but not the `/vehicle/v1` API):
`sovd-token-helper` (JWT minter).

Servers 1–3 are the sumo-stack deployments and share the same route library;
4–5 are the upstream reference servers shipped with the SOVDd library itself.

> Note: `vm-diagctl` (its own crate, `tools/crates/vm-diagctl`, over the
> `component-mgr` library) is **not** an HTTP
> server — it is a local CLI for NV-store / bank / factory operations
> (`status`, `install`, `commit`, `rollback`, `read-did`, `factory-init`). It
> never binds a port. The host SOVD HTTP server is `vm-sovd`.

---

## 1. Host machine-manager server

The ECU's front-door SOVD/OTA server. Composes the host's updatable components
through the shared `component-factory` and serves them at the SOVD wire. There
are two binaries — a dev/sim one in this repo and a production one in a sibling
repo — that serve the **same** wire from the **same** route library.

### `vm-sovd` (dev / simulation) — this repo

- **Crate / bin:** `vm-sovd` (`services/vm-sovd/src/main.rs`).
- **Runs on:** the host, Linux dev with file-backed NV + QEMU.
- **Serves:** the host-owned components `host-os`, `vm1`, `vm2`, `hsm` (built via
  `component_factory::build_component`), the standard SOVD surface from
  `sovd_api::create_router`, plus the sumo vendor routes —
  `hsm_router` (HSM key inventory on `/vehicle/v1`, `x-csr`), `update_state_router`
  (`x-ota-update-state` on `/vehicle/v1`; on `/v1` the node-level data
  `UpdateStateData` on the server state) and `node_verdict_router` (node-level
  `x-update-commit` / `x-update-rollback` operations, same set as the gateway; built over
  the same `AppState`, whose waiting updates it settles).
  See `plain_router` in `services/vm-sovd/src/main.rs`.
- **Bind / port:** `0.0.0.0:4000` by default; override with `--bind <addr>` or a
  positional bind-addr (`services/vm-sovd/src/main.rs`).
- **Node topology (opt-in, both modes):** `--node-id <id>` (`--node-name <name>`,
  default the id) serves `/v1` as SOVDd node `<id>` only (SOVDd v0.1.12,
  hierarchical-only): the components are its subcomponents
  (`/v1/components/<id>/subcomponents/<component>/...`) and the node-level
  resources (`status`, `updates`, `operations` — the node verdict ops among
  them — and `data`, e.g. `x-update-state`) sit under `/v1/components/<id>/...`;
  the node document carries the identification below as `x-identification`.
  The flat member and root node-level forms answer 404 naming the node form
  (`/v1`, `/v1/components`, `/v1/docs` stay); without a node, and on
  `/vehicle/v1`, nothing changes. A node id that is also a component's id
  fails startup.
- **mDNS identification:** `--identification <id>` verbatim, or
  `--identification-prefix <prefix>` for `<prefix>-<first 16 hex of the ECU
  id>` (the hsm component's device id, what `x-ecu-id` serves; without an hsm
  component or ECU id it warns and falls through). `--identification` wins.
- **Launched by:** `example/run.sh` (alongside the `hsm-sim-service` link-B
  backend and `vhsm-ssd`). Connect-only to the
  pre-spawned link-B HSM backend via `--backend-socket`. Also run in host mode
  (bind `:4001`) by `examples/campaign/start-ecus.sh`, the `tests/` e2e harness,
  and the workspace-root `compose.yaml`.

### The production host server — a vendor-private sibling repo (not in this tree)

- **Crate / bin:** a vendor-private machine-manager (sibling repo; not in this tree).
- **Runs on:** the production host (real platform; HSE HSM backend, embedded
  `vm-service` lifecycle API + `host-metrics`).
- **Serves:** the production counterpart of `vm-sovd` — the same
  `sovd_api::create_router` + the same sumo vendor routes from this repo
  (`component_mgr::sovd::routes::{hsm_router, device_id_router,
  node_verdict_router, update_state_router}`), the **onboard pull-update**
  entry (`component_mgr::sovd::pull_update` — async `202` + status polling;
  the sw-authority anchor resolves per-POST, so an unprovisioned device
  answers 503 on that route and starts serving pulls right after
  provisioning), plus `x-boot-id` and `/factory_reset`. It is **host-only — no gateway
  mode** (the "proxy" in its code is the *vhsm-ssd* HSM proxy, not SOVD
  proxying). Secure-by-default authorizer is always wired (`src/main.rs`).
- **Bind / port:** `cfg.bind`, default `0.0.0.0:4000` (`src/config.rs`);
  `axum::serve` in `src/main.rs`.
- **Launched by:** a respawn loop with a TOML config — a QEMU Docker
  entrypoint for the emulated device, and the host runtime bundle's
  `start.sh` → `bank_a/start.sh` on target hardware.

---

## 2. Vehicle gateway — `vm-sovd --gateway`

The guest's single SOVD front door. **Not a separate binary** — it is the same
`vm-sovd` with `--gateway`, which swaps the default router for the federating
gateway router (`build_gateway_router` → `component_mgr::sovd::gateway::gateway_router`,
`services/vm-sovd/src/main.rs`).

It serves:

- the guest's **own** components (its local `Machine`),
- the **onboard pull-update** operation `POST /vehicle/v1/operations/x-ota-pull-update/executions`
  with **route-scoped** Operational `update:execute` authz, re-checked per
  targeted component (`pull_update_router` — async: `202` + `Location`, poll
  `GET .../executions/{id}`; multi-component campaigns dispatch each L2 to its
  own component),
- **host-owned components proxied** to the host SOVD: each `--proxy-component`
  becomes a `sovd_proxy::SovdProxyBackend` forwarding to `--host-sovd-url`, so a
  proxied host component is just another entry in the SOVD entity map — that is
  the federation.

Flags (`services/vm-sovd/src/main.rs`):

- `--gateway` — enable gateway mode.
- `--host-sovd-url <url>` — the host SOVD to proxy host components to.
- `--proxy-component <id>` — a host-owned component id to proxy (repeatable).
- `--device-id <id>` — the token `aud` (pins the onboard minter's issuer).
- `--guest-vhsm` — source HSM crypto from the **guest vHSM** (see modes below).
- `--bind <addr>` — listen address.

### Two run modes — where the crypto comes from

The gateway needs an `HsmCryptoProvider` for its authorizer's issuer anchors and
the pull-update trust anchor (the sw-authority key). The mode is chosen by
**where that crypto is sourced**, not by a separate codebase:

- **In-VM (`--guest-vhsm`)** — crypto comes from the guest vHSM via
  `vhsm_provider::VhsmProvider::connect_local()`, which forwards over the vHSM
  wire to the host `vhsm-ssd` (`services/vm-sovd/src/main.rs`). This is the
  deployed variant: it runs **inside a guest VM** (vm1) as the
  `vehicle-gateway` layer. Example launch
  (`examples/t2-seed-dev/channels/dev/layers/vehicle-gateway/autostart.sh`):

  ```sh
  exec ./vm-sovd "$NV" --gateway \
      --host-sovd-url http://10.0.101.1:4000 \
      --proxy-component host-os \
      --device-id "$DEVICE_ID" \
      --guest-vhsm \
      --bind 0.0.0.0:9300
  ```

- **On-host (no `--guest-vhsm`)** — crypto comes from the host link-B HSM backend
  client (`--backend-socket`); the same gateway router runs on the host
  (`services/vm-sovd/src/main.rs`). Supported by the same binary; used when
  the gateway is co-located with the host rather than inside a VM.

- **Runs on:** in-VM (guest) or on-host, per the mode above.
- **Bind / port:** deployment choice; `0.0.0.0:9300` in the t2-seed examples.
- **Launched by:** the guest's `vehicle-gateway` layer `autostart.sh` in
  `examples/t2-seed-dev` and `examples/t2-seed-cicd`.

> The `--gateway vehicle_gateway` argument seen in `examples/campaign/*.sh` is a
> **`sumo-campaign` client** flag (naming which ECU is the gateway), **not** a
> `vm-sovd` server launch — don't confuse the two.

---

## 3. Reference servers (the SOVDd library repo)

These ship with the SOVDd library as the spec-pure reference implementation and
its demo. They are not sumo-stack host deployments, but they are SOVD-API
servers present in the workspace.

### `sovdd` — `components/SOVDd/crates/sovdd`

- **Bin:** `sovdd`. The reference SOVD diagnostic server: translates the
  `/vehicle/v1` REST API to UDS over SocketCAN / DoIP / Mock, and can federate
  (`sovd-gateway`) and proxy to supplier containers (`sovd-proxy`).
- **Bind / port:** `0.0.0.0:<config port>`; default `18081` in mock mode
  (`crates/sovdd/src/main.rs`). Optional TLS via `[server.tls]`
  (`axum_server::bind_rustls`).
- **Launched by:** `sovdd [config.toml] [--did-definitions <path>]`. In-workspace
  it runs as the UDS-ECU aggregating gateway in `examples/campaign`, the `tests/`
  e2e harness, and the root `compose.yaml` (`sovdd .../gateway.toml`, bind `:4000`).

### `example-app` — `components/SOVDd/crates/example-app`

- **Bin:** `example-app`. The reference **app-entity** (tier-1 supplier) SOVD
  HTTP server; embeds `example-ecu` for a full app→ECU stack in one process.
- **Bind / port:** `0.0.0.0:<--port>`, default `4001`
  (`crates/example-app/src/main.rs`).

---

## 4. SOVD-adjacent helper server

An HTTP server in the SOVD ecosystem that does **not** serve the `/vehicle/v1`
diagnostic API — it backs the diagnostic flow. (The former second helper,
`sovd-security-helper` — client-side seed→key derivation — is retired: the
sumo servers are native SOVD with JWT bearer authorization, and UDS seed/key
unlock for real ECUs is transparent server-side in the UDS-device handler.)

### `sovd-token-helper` — `components/sovd-token-helper`

- Offboard workshop **JWT minter**: signs short-lived ES256 client→SOVD access
  tokens that the server validates. Routes `GET /health`, `GET /info`,
  `GET /jwks`, `POST /mint`.
- **Bind / port:** `127.0.0.1:9200` (`0.0.0.0` with `--bind-all`).

---

## 5. Not servers — the library, the CLIs, and the UIs

- **The SOVD library** — `sovd-core` (the `DiagnosticBackend` trait + models) and
  `sovd-api` (the `create_router` / `AppState` / `Authorizer` axum router), with
  `sovd-proxy` (`SovdProxyBackend`, used by the gateway), `sovd-gateway`,
  `sovd-uds`, `sovd-conv` (all from SOVDd). These are the **shared router/traits**
  every server above is built from; none is itself a deployed server.
- **SOVD Explorer** (`components/SOVD-explorer`) — a Tauri desktop **GUI client**;
  talks to a SOVD server, does not serve one.
- **sumo-sovd** (`components/sumo-sovd`) — the campaign **client/orchestrator**
  CLIs (`sumo-campaign`, `sumo-map`); drives SOVD servers over `sovd-client`,
  does not serve.
- **`vm-diagctl`** (over `component-mgr`) and **`sovd-cli`** (SOVDd) — **CLIs**, not
  servers.

### Other (non-SOVD) HTTP servers in the workspace

Listed to prevent confusion — these bind ports but are **not** SOVD:

- `vm-service` (this repo; also embedded in the production host server) — QEMU/qvm lifecycle
  control API (`/start`, `/restart`).
- `host-metrics` (this repo; also embedded in the production host server) — Prometheus
  `GET /metrics`.
- `vhsm-ssd` (this repo) — the vHSM v3 wire daemon (TCP `:5100` on the `vbr-vhsm`
  bridge).
- `identity-tower` / `software-tower` (`components/sumo-provision`) — the
  provisioning Tower front-door (register device, request reset token, publish
  software), not the in-vehicle `/vehicle/v1` API.
