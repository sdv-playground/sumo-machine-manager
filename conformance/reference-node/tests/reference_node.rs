//! The reference node as a suite meets it: the real binary on a fresh state
//! directory and a free port, talked to over HTTP only.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NODE: &str = "/v1/components/node";
/// The members whose installed content an update replaces.
const UPDATABLE: [&str; 4] = ["alpha", "beta", "gamma", "delta"];
/// Long enough for a debug build to start, short enough to fail a hung one.
const STARTUP: Duration = Duration::from_secs(20);

/// A running reference node; killed when dropped.
struct Node {
    child: Child,
    state: PathBuf,
    base: String,
    bind: String,
    /// The arguments after `--state` and `--bind`.
    args: Vec<String>,
    http: reqwest::blocking::Client,
}

impl Node {
    /// Start the node on `state` at a free port and wait until it answers.
    fn start(state: &Path) -> Self {
        Self::start_with(state, &[])
    }

    /// [`Self::start`] with `args` added to the command line.
    fn start_with(state: &Path, args: &[&str]) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let bind = format!("127.0.0.1:{port}");
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let mut node = Self {
            child: spawn(state, &bind, &args),
            state: state.to_path_buf(),
            base: format!("http://{bind}"),
            bind,
            args,
            http: reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        };
        node.await_boot(None);
        node
    }

    /// Wait until the node answers with a boot id other than `previous`;
    /// return it.
    fn await_boot(&mut self, previous: Option<&str>) -> String {
        let deadline = Instant::now() + STARTUP;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("the node exited: {status}");
            }
            if let Ok(resp) = self
                .http
                .get(format!("{}{NODE}/status/x-boot-id", self.base))
                .send()
            {
                if resp.status().is_success() {
                    let id = resp.text().unwrap();
                    if Some(id.as_str()) != previous {
                        return id;
                    }
                }
            }
            assert!(Instant::now() < deadline, "the node did not answer");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Power loss: SIGKILL, then the same command line again.
    fn power_cycle(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.child = spawn(&self.state, &self.bind, &self.args);
    }

    fn boot_id(&self) -> String {
        let resp = self
            .http
            .get(format!("{}{NODE}/status/x-boot-id", self.base))
            .send()
            .unwrap();
        assert!(resp.status().is_success(), "x-boot-id: {}", resp.status());
        resp.text().unwrap()
    }

    /// `GET path` (under the node): the JSON body of a 200.
    fn get(&self, path: &str) -> Value {
        let resp = self
            .http
            .get(format!("{}{NODE}{path}", self.base))
            .send()
            .unwrap();
        let status = resp.status();
        let body = resp.text().unwrap();
        assert!(status.is_success(), "GET {path}: {status} {body}");
        serde_json::from_str(&body).unwrap()
    }

    /// A data item's value.
    fn data(&self, member: &str, item: &str) -> Value {
        self.get(&format!("/subcomponents/{member}/data/{item}"))["data"].clone()
    }

    /// The node document's `x-identification`.
    fn identification(&self) -> Value {
        self.get("")["x-identification"].clone()
    }

    /// Restart over SOVD and wait for the new boot.
    fn restart(&mut self) {
        let before = self.boot_id();
        let resp = self
            .http
            .put(format!("{}{NODE}/status/restart", self.base))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 202);
        self.await_boot(Some(&before));
    }

    fn installed_manifests(&self) -> Vec<Value> {
        UPDATABLE
            .iter()
            .map(|m| self.data(m, "x-ota-installed-manifest"))
            .collect()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn(state: &Path, bind: &str, args: &[String]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_reference-node"))
        .arg("--state")
        .arg(state)
        .arg("--bind")
        .arg(bind)
        .args(args)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn fresh_state() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    (tmp, state)
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An empty state directory becomes a node with its members, each stating
/// how it takes an update and serving its factory content.
#[test]
fn a_fresh_node_serves_its_members_and_their_factory_content() {
    let (_tmp, state) = fresh_state();
    let node = Node::start(&state);

    let components = node.http.get(format!("{}/v1/components", node.base)).send();
    let components: Value = components.unwrap().json().unwrap();
    let ids: Vec<&str> = components["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["node"], "{components}");

    let members = node.get("/subcomponents");
    let mut ids: Vec<&str> = members["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    ids.sort();
    assert_eq!(ids, ["alpha", "beta", "delta", "gamma", "hsm"], "{members}");

    let mode = |update_mode: &str, dual_bank: bool, rename_in_place: bool, reset_kind: &str| {
        json!({
            "update_mode": update_mode,
            "dual_bank": dual_bank,
            "supports_rollback": dual_bank,
            "rename_in_place": rename_in_place,
            "reset_kind": reset_kind,
        })
    };
    for (member, expected) in [
        ("alpha", mode("banked", true, true, "requires_ecu_reset")),
        ("beta", mode("banked", true, true, "requires_ecu_reset")),
        ("gamma", mode("banked", true, false, "requires_ecu_reset")),
        ("delta", mode("singleshot", false, false, "local")),
    ] {
        assert_eq!(node.data(member, "x-ota-update-mode"), expected, "{member}");
    }

    for member in UPDATABLE {
        let manifest = node.data(member, "x-ota-installed-manifest");
        assert_eq!(manifest["identity"]["version"], "reference-0", "{manifest}");
        let files: Vec<(String, String)> = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["path"].as_str().unwrap().to_string(),
                    f["sha256"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let expected: Vec<(String, String)> = ["image-1", "image-2"]
            .iter()
            .map(|part| {
                let content = format!("{member} {part} reference-0\n");
                (part.to_string(), sha256_hex(content.as_bytes()))
            })
            .collect();
        assert_eq!(files, expected, "{member}");
    }
}

/// The node's update state is Idle and names the boot it is in.
#[test]
fn the_update_state_is_idle_in_the_current_boot() {
    let (_tmp, state) = fresh_state();
    let node = Node::start(&state);

    let update_state = node.get("/data/x-update-state")["data"].clone();
    assert_eq!(update_state["phase"], "Idle", "{update_state}");
    assert_eq!(
        update_state["node_boot_id"],
        Value::String(node.boot_id()),
        "{update_state}"
    );
}

/// The node states its fixed update target, as identification data.
#[test]
fn a_fresh_node_states_its_update_target() {
    let (_tmp, state) = fresh_state();
    let node = Node::start(&state);

    assert_eq!(
        node.get("/data/x-ota-update-target"),
        json!({
            "id": "x-ota-update-target",
            "data": {"device": "reference", "architecture": "any"},
        })
    );
    let items = node.get("/data");
    let item = items["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "x-ota-update-target")
        .unwrap_or_else(|| panic!("{items}"));
    assert_eq!(item["category"], "identData", "{items}");
}

/// A node restart brings the same address back in a new boot with the same
/// installed content.
#[test]
fn a_restart_is_a_new_boot_over_the_same_state() {
    let (_tmp, state) = fresh_state();
    let mut node = Node::start(&state);
    let before = node.boot_id();
    let manifests = node.installed_manifests();

    let resp = node
        .http
        .put(format!("{}{NODE}/status/restart", node.base))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 202);

    let after = node.await_boot(Some(&before));
    assert_ne!(after, before);
    assert_eq!(node.installed_manifests(), manifests);
}

/// A power loss — SIGKILL, then the same command line — is a new boot over
/// what was durable.
#[test]
fn a_power_loss_is_a_new_boot_over_the_same_state() {
    let (_tmp, state) = fresh_state();
    let mut node = Node::start(&state);
    let before = node.boot_id();
    let manifests = node.installed_manifests();

    node.power_cycle();

    let after = node.await_boot(Some(&before));
    assert_ne!(after, before);
    assert_eq!(node.installed_manifests(), manifests);
}

/// A fresh node is unprovisioned and answers what provisioning starts from:
/// its ECU id and a CSR for a device-generated key.
#[test]
fn a_fresh_node_answers_the_provisioning_reads() {
    let (_tmp, state) = fresh_state();
    let node = Node::start(&state);

    let resp = node
        .http
        .get(format!("{}{NODE}/subcomponents/hsm/x-ecu-id", node.base))
        .send()
        .unwrap();
    assert!(resp.status().is_success(), "x-ecu-id: {}", resp.status());
    let ecu_id = resp.text().unwrap();
    assert!(
        !ecu_id.is_empty() && ecu_id.chars().all(|c| c.is_ascii_hexdigit()),
        "{ecu_id}"
    );

    let resp = node
        .http
        .post(format!(
            "{}{NODE}/subcomponents/hsm/operations/x-csr/executions",
            node.base
        ))
        .json(&json!({ "key_id": "tls-identity" }))
        .send()
        .unwrap();
    let status = resp.status();
    let body: Value = resp.json().unwrap();
    assert!(status.is_success(), "x-csr: {status} {body}");
    assert!(
        !body["result"]["csr_der_base64"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "{body}"
    );
}

/// `--identification` is stated verbatim on the node document, and stays
/// across a restart and a power loss.
#[test]
fn the_node_states_the_identification_it_is_given() {
    let (_tmp, state) = fresh_state();
    let mut node = Node::start_with(&state, &["--identification", "unit-7"]);
    assert_eq!(node.identification(), "unit-7");

    node.restart();
    assert_eq!(node.identification(), "unit-7");

    let before = node.boot_id();
    node.power_cycle();
    node.await_boot(Some(&before));
    assert_eq!(node.identification(), "unit-7");
}

/// Without `--identification` a fresh node states `reference-<first 16 hex of
/// its ECU id>`, the same across a restart and a power loss.
#[test]
fn a_fresh_node_states_an_identification_from_its_ecu_id() {
    let (_tmp, state) = fresh_state();
    let mut node = Node::start(&state);
    let resp = node
        .http
        .get(format!("{}{NODE}/subcomponents/hsm/x-ecu-id", node.base))
        .send()
        .unwrap();
    assert!(resp.status().is_success(), "x-ecu-id: {}", resp.status());
    let ecu_id = resp.text().unwrap();
    let expected = format!("reference-{}", &ecu_id[..16]);
    assert_eq!(node.identification(), expected.as_str());

    node.restart();
    assert_eq!(node.identification(), expected.as_str());

    let before = node.boot_id();
    node.power_cycle();
    node.await_boot(Some(&before));
    assert_eq!(node.identification(), expected.as_str());
}
