//! The shell's config keys — top-level keys of the node binary's own config
//! file. A binary embeds [`ShellConfig`] with `#[serde(flatten)]`, so the keys
//! keep their names and place and a config parses as it did before the shell
//! existed; keys the shell does not know are left to the binary.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ShellConfig {
    #[serde(default = "default_bind")]
    pub bind: String,

    /// Serve the host SOVD surface over TLS using the HSM-held `tls-identity`
    /// leaf (server-only TLS — the client authenticates with an operator token,
    /// not a client cert; the link-B backend signs the handshake and the private
    /// key never leaves the HSM). Best-effort: until the leaf is provisioned over
    /// the SOVD path, the server logs a warning and serves plain HTTP; a restart
    /// after provisioning lights up HTTPS. **Defaults to true** — a provisioned
    /// device serves HTTPS automatically (the conformant posture); set
    /// `sovd_tls: false` to force plain HTTP.
    #[serde(default = "default_sovd_tls")]
    pub sovd_tls: bool,

    /// Advertise the host SOVD endpoint over mDNS / DNS-SD (ISO 17978-3 §5.11)
    /// so SOVD clients can discover it on the local link (conformance
    /// C-010 / C-011). Active on both transports — the `accessurl` scheme
    /// tells the client whether to dial `http` or `https`. On HTTPS the
    /// advertised `<id>.local` hostname is the `tls-identity` leaf SAN, so a
    /// client dialing it verifies the server cert by hostname. **Defaults to
    /// true**; set `sovd_mdns: false` to disable. On QNX the advertiser uses a
    /// hand-rolled pure-Rust DNS-SD responder; off-QNX it uses `mdns-sd`.
    #[serde(default = "default_sovd_mdns")]
    pub sovd_mdns: bool,

    /// SOVD server identification: the mDNS instance name before enrolment
    /// and the TXT `identification` value (verbatim). When absent the
    /// leaf-cert SAN (https) or the OS hostname is used.
    #[serde(default)]
    pub identification: Option<String>,

    /// Role prefix of the SOVD server identification; with it the server is
    /// identified as `<prefix>-<first 16 hex of the ECU id>` — the Tower roster
    /// id, e.g. `hpc-host-…` — from first boot, before a TLS leaf exists. An
    /// explicit `identification` wins.
    #[serde(default)]
    pub identification_prefix: Option<String>,

    /// The SOVD node this server is on `/v1` (SOVDd node topology): `/v1`
    /// then serves the node alone, its components and `ident_data` entities as
    /// the node's subcomponents (`/v1/components/<id>/subcomponents/<entity>`),
    /// and the node-level resources (restart, factory reset, updates, verdict)
    /// under `/v1/components/<id>`. `/vehicle/v1` is unaffected. Absent = the
    /// node derived from `identification_prefix` (see [`ShellConfig::effective_node`]).
    #[serde(default)]
    pub node: Option<NodeConfig>,

    /// The update target this node states on `/v1` (the node data item
    /// `x-ota-update-target`): the names the offboard side keys this unit's
    /// releases by, served verbatim — never interpreted, never derived.
    /// Absent = the node states none and the item does not exist.
    #[serde(default)]
    pub update_target: Option<UpdateTargetConfig>,
}

/// The `node:` key: the node's component id on `/v1` and its name (default
/// the id).
#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// The `update_target:` key, e.g. `{ device: rig, architecture: arm64 }`;
/// both members are required.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UpdateTargetConfig {
    pub device: String,
    pub architecture: String,
}

/// The provider's value (`component_mgr::sovd::routes::UpdateStateData::with_update_target`),
/// where the shell sees component-mgr.
#[cfg(feature = "factory-reset")]
impl From<UpdateTargetConfig> for component_mgr::sovd::routes::UpdateTarget {
    fn from(target: UpdateTargetConfig) -> Self {
        Self {
            device: target.device,
            architecture: target.architecture,
        }
    }
}

impl ShellConfig {
    /// The node this server is on `/v1`, as `(id, name)`: an explicit `node`
    /// (name defaulting to the id); else derived from `identification_prefix`,
    /// whose first `-`-separated label is the node (`hpc-host` → `hpc`, named
    /// `hpc`; a prefix without `-` is the node itself); else `None`, and `/v1`
    /// is served flat as before. A prefix with an empty first label (`""`,
    /// `-x`) derives no node.
    pub fn effective_node(&self) -> Option<(String, String)> {
        if let Some(node) = &self.node {
            let name = node.name.clone().unwrap_or_else(|| node.id.clone());
            return Some((node.id.clone(), name));
        }
        let prefix = self.identification_prefix.as_deref()?;
        let id = prefix.split('-').next().filter(|id| !id.is_empty())?;
        Some((id.to_string(), id.to_string()))
    }
}

fn default_bind() -> String {
    "0.0.0.0:4000".into()
}

fn default_sovd_tls() -> bool {
    // TLS on by default — a provisioned device serves HTTPS (the conformant
    // posture); the best-effort fallback still serves HTTP until provisioned.
    true
}

fn default_sovd_mdns() -> bool {
    // mDNS advertising on by default — a provisioned device makes its SOVD
    // endpoint discoverable (ISO 17978-3 §5.11), tracking the HTTPS path.
    true
}

#[cfg(test)]
mod node_tests {
    use super::ShellConfig;

    // The binary's other keys around the shell's, as in its config file.
    fn node(extra: &str) -> Option<(String, String)> {
        serde_yaml::from_str::<ShellConfig>(&format!("nv_store: /tmp/nv-store.bin\n{extra}"))
            .unwrap()
            .effective_node()
    }

    fn some(id: &str, name: &str) -> Option<(String, String)> {
        Some((id.into(), name.into()))
    }

    #[test]
    fn an_explicit_node_wins_over_the_prefix() {
        assert_eq!(
            node("node: { id: hpc, name: HPC }\nidentification_prefix: zone-host"),
            some("hpc", "HPC")
        );
        // The name defaults to the id.
        assert_eq!(
            node("node: { id: hpc }\nidentification_prefix: zone-host"),
            some("hpc", "hpc")
        );
    }

    #[test]
    fn the_prefix_first_label_is_the_node() {
        assert_eq!(node("identification_prefix: hpc-host"), some("hpc", "hpc"));
        assert_eq!(node("identification_prefix: hpc-vm1-x"), some("hpc", "hpc"));
        // No `-`: the prefix is the node itself.
        assert_eq!(node("identification_prefix: hpc"), some("hpc", "hpc"));
    }

    #[test]
    fn no_node_without_a_usable_prefix() {
        assert_eq!(node(""), None);
        assert_eq!(node("identification: hpc-host-f88a13a329a72db1"), None);
        // An empty first label derives nothing.
        assert_eq!(node("identification_prefix: \"-x\""), None);
        assert_eq!(node("identification_prefix: \"\""), None);
    }
}

#[cfg(test)]
mod update_target_tests {
    use super::{ShellConfig, UpdateTargetConfig};

    fn parse(extra: &str) -> Result<ShellConfig, serde_yaml::Error> {
        serde_yaml::from_str(&format!("nv_store: /tmp/nv-store.bin\n{extra}"))
    }

    #[test]
    fn the_section_parses_verbatim() {
        let cfg = parse("update_target:\n  device: rig\n  architecture: arm64\n").unwrap();
        assert_eq!(
            cfg.update_target,
            Some(UpdateTargetConfig {
                device: "rig".into(),
                architecture: "arm64".into(),
            })
        );
    }

    #[test]
    fn an_absent_section_is_none() {
        assert_eq!(parse("").unwrap().update_target, None);
    }

    #[test]
    fn a_section_missing_a_member_is_an_error() {
        assert!(parse("update_target: { device: rig }").is_err());
        assert!(parse("update_target: { architecture: arm64 }").is_err());
    }

    #[cfg(feature = "factory-reset")]
    #[test]
    fn the_section_converts_to_the_provider_value() {
        let target = parse("update_target: { device: rig, architecture: arm64 }")
            .unwrap()
            .update_target
            .unwrap();
        assert_eq!(
            component_mgr::sovd::routes::UpdateTarget::from(target),
            component_mgr::sovd::routes::UpdateTarget {
                device: "rig".into(),
                architecture: "arm64".into(),
            }
        );
    }
}
