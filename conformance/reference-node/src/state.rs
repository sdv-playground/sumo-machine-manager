//! The state directory: everything the node keeps between starts, and the
//! factory step that creates it on the first one.
//!
//! The factory step leaves the node as a factory-fresh unit is left by
//! `vm-diagctl factory-init --images-dir --hsm-keystore`: an NV store with
//! every bank set committed on bank A at generation 0, an unprovisioned HSM
//! holding only its device-generated keys, and each member's bank A holding
//! its parts under an IVD manifest the device's `ivd-signing` key signed.
//! No trust anchor is installed: the node is provisioned the way a real one
//! is, over its SOVD operations.

use std::path::{Path, PathBuf};

use nv_store::block::FileBlockDevice;
use nv_store::store::{nv_device_size, NvStore};
use nv_store::types::{Bank, BankSet, NvBootState, NvFwMeta, DEFAULT_SLOTS};

/// The label every member's factory content carries (`identity.version`).
pub const FACTORY_LABEL: &str = "reference-0";

/// The node's id on `/v1`.
pub const NODE_ID: &str = "node";

/// How a member takes an update.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Two banks; an update that only renames what the active bank holds is
    /// staged in place. Activation needs a node restart.
    BankedRenameInPlace,
    /// Two banks; every update installs into the other bank. Activation needs
    /// a node restart.
    Banked,
    /// One bank, written through.
    Singleshot,
    /// The node's HSM: its key store is installed through this member.
    Hsm,
}

pub struct Member {
    pub id: &'static str,
    pub slot: u8,
    pub kind: Kind,
    /// The parts the factory content holds.
    pub parts: &'static [&'static str],
}

pub const MEMBERS: &[Member] = &[
    Member {
        id: "hsm",
        slot: 0,
        kind: Kind::Hsm,
        parts: &[],
    },
    Member {
        id: "alpha",
        slot: 1,
        kind: Kind::BankedRenameInPlace,
        parts: &["image-1", "image-2"],
    },
    Member {
        id: "beta",
        slot: 2,
        kind: Kind::BankedRenameInPlace,
        parts: &["image-1", "image-2"],
    },
    Member {
        id: "gamma",
        slot: 3,
        kind: Kind::Banked,
        parts: &["image-1", "image-2"],
    },
    Member {
        id: "delta",
        slot: 4,
        kind: Kind::Singleshot,
        parts: &["image-1", "image-2"],
    },
];

/// The paths inside the state directory.
pub struct Layout {
    root: PathBuf,
}

impl Layout {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn nv_store(&self) -> PathBuf {
        self.root.join("nv-store.bin")
    }

    pub fn keystore(&self) -> PathBuf {
        self.root.join("hsm")
    }

    pub fn images(&self) -> PathBuf {
        self.root.join("images")
    }

    pub fn boot_vector(&self) -> PathBuf {
        self.root.join("boot-vector")
    }

    /// Written last by the factory step: its presence is what makes the state
    /// directory a node.
    fn factory_done(&self) -> PathBuf {
        self.root.join("factory-done")
    }
}

/// Run the factory step unless the state directory already holds a node. A
/// factory step cut short (the process killed before it finished) is started
/// over: nothing of it was a node yet.
pub fn ensure_factory_state(layout: &Layout) -> Result<bool, String> {
    if layout.factory_done().exists() {
        return Ok(false);
    }
    for dir in [layout.keystore(), layout.images(), layout.boot_vector()] {
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| format!("clear {}: {e}", dir.display()))?;
        }
    }
    std::fs::create_dir_all(layout.root())
        .map_err(|e| format!("create {}: {e}", layout.root().display()))?;

    let mut nv = NvStore::new(
        FileBlockDevice::create(&layout.nv_store(), nv_device_size(DEFAULT_SLOTS))
            .map_err(|e| format!("create NV store: {e}"))?,
    );
    nv.write_boot_state(&mut NvBootState::default())
        .map_err(|e| format!("write boot state: {e}"))?;

    // The device-generated keys, `ivd-signing` among them, exist before any
    // provisioning, as on a factory-fresh unit.
    let hsm = hsm_sim_backend::SimHsm::new(layout.keystore());
    hsm.ensure_device_keys()
        .map_err(|e| format!("HSM device keys: {e}"))?;

    for member in MEMBERS {
        let mut meta = NvFwMeta {
            gen: 0,
            ..Default::default()
        };
        nv.write_fw_meta(BankSet(member.slot), Bank::A, &mut meta)
            .map_err(|e| format!("{}: write FW meta: {e}", member.id))?;

        let bank_dir = layout.images().join(member.id).join("bank_a");
        std::fs::create_dir_all(&bank_dir)
            .map_err(|e| format!("create {}: {e}", bank_dir.display()))?;
        for part in member.parts {
            std::fs::write(bank_dir.join(part), part_content(member.id, part))
                .map_err(|e| format!("{}: write {part}: {e}", member.id))?;
        }
        let identity = hsm::ivd::IvdIdentity {
            name: member.id.to_string(),
            version: FACTORY_LABEL.to_string(),
            system_name: member.id.to_string(),
            ..Default::default()
        };
        hsm::ivd::sign_bank_crypto(&hsm, &bank_dir, 0, identity)
            .map_err(|e| format!("{}: sign bank A: {e}", member.id))?;
    }

    std::fs::write(layout.factory_done(), b"")
        .map_err(|e| format!("mark factory step done: {e}"))?;
    Ok(true)
}

/// The factory content of `part` of member `id`: small, and the same on every
/// node.
fn part_content(id: &str, part: &str) -> String {
    format!("{id} {part} {FACTORY_LABEL}\n")
}
