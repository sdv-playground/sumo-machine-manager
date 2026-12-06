# reference-node — conformance tooling

A SOVD node with updatable members that runs on a plain Linux host, with no
hardware. A conformance suite runs whole update campaigns against it, restarts
it, and kills it to cut the power in between.

**What it is not:** not a product, not a node manager, not for vehicles. It
lives under `conformance/` for that reason; no product crate depends on it.

It is built from the product crates — the component factory, the node update
coordinator, the boot vector, the node shell — wired as a node manager wires
them. What a device would supply is simulated:

- the HSM is the repo's software HSM (`hsm-sim-backend`), in process, its key
  store in the state directory — it gives no key protection;
- a bank activation writes nothing: the boot vector the update seals decides
  which bank a member runs at the next start;
- a node restart re-executes the binary.

## Start it

```sh
cargo build -p reference-node
target/debug/reference-node --state /tmp/reference-node --bind 127.0.0.1:4000
```

- `--state <dir>` — the one directory holding everything the node keeps
  (NV store, HSM key store, banks, boot vector). Created on the first start,
  reused afterwards. Delete it to get a factory-fresh node.
- `--bind <addr:port>` — default `127.0.0.1:4000`.
- `--identification <id>` — the identification the node states, verbatim
  (`x-identification` on `GET /v1/components/node`). Without it the node
  states `reference-<first 16 hex of the ECU id>`; a factory-fresh node
  already has its ECU id, so it always states one.

It serves `/v1` in node form over plain HTTP; no token is required. Logs go to
stderr (`RUST_LOG` filters them); the start line names the address, the state
directory, the boot id and the members.

## The first start: an unprovisioned node

The first start leaves the node as a factory-fresh unit is left
(`vm-diagctl factory-init` with an images dir and an HSM key store): every
bank set committed on bank A, the HSM holding only its device-generated keys,
and each member's bank A holding small fixed parts (`image-1`, `image-2`)
under an IVD manifest signed by the device's `ivd-signing` key, labelled
`reference-0` (`identity.version`).

No trust anchor is installed. Until the node is provisioned it serves the tree
and the reads but accepts no software update. It is provisioned as a real node
is: read the ECU id (`GET /v1/components/node/subcomponents/hsm/x-ecu-id`),
get a CSR (`POST …/subcomponents/hsm/operations/x-csr/executions` with
`{"key_id": "<slot>"}`), then install a key store as an update of `hsm`. The
key store takes effect at the next node restart.

## Members

The node is `node` (`/v1/components/node`); its members are its subcomponents.

| Member  | Update mode | Rename in place | Activation needs | Notes |
|---------|-------------|-----------------|------------------|-------|
| `alpha` | banked      | yes             | node restart     | |
| `beta`  | banked      | yes             | node restart     | |
| `gamma` | banked      | no              | node restart     | built without the HSM crypto handle (it seals through the HSM provider); a bank provider offers a rename in place only with that handle |
| `delta` | singleshot  | no              | nothing (`local`) | one bank, written through |
| `hsm`   | singleshot  | no              | node restart     | the node's key store; provisioning installs it |

`x-ota-update-mode` on each member states the same.

The node states the fixed update target `device: reference`, `architecture: any`
(`GET /v1/components/node/data/x-ota-update-target`).

## Restart and power loss

- **Restart:** `PUT /v1/components/node/status/restart` answers 202, then the
  process re-executes itself with the same arguments: the same address answers
  again within a moment, with a new boot id
  (`GET /v1/components/node/status/x-boot-id`) over the same state. One process
  lifetime is one node boot. At start the boot vector selects each member's
  bank, so an activated update runs after the restart, and a standing trial
  counts the boot, as on a node.
- **Power loss:** kill the process (SIGKILL) and start it again with the same
  arguments. It comes up from whatever in the state directory was durable, in
  a new boot.
