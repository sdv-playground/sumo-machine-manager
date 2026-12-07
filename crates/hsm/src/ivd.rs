//! Integrity Verification Data (IVD) — bank-self-signing for secure boot.
//!
//! After OTA staging completes (the bank dir contains the validated
//! payloads but the bank pointer hasn't flipped yet), the HSM signs
//! the bank contents with its device-local `ivd-signing` key. The
//! signature lives in the bank dir itself — `ivd-manifest.cbor` +
//! `ivd-signature.bin` — so rollback automatically discards the sig
//! along with the bank, and a trial flip just exposes the staged
//! bank with its existing signature intact.
//!
//! External secure boot (or the `sumo-verify` CLI for managed-host
//! deployments without one) reads the manifest + signature before
//! launching the component:
//!
//! 1. Read `ivd-manifest.cbor` and `ivd-signature.bin`.
//! 2. Verify the signature over the manifest bytes using the HSM's
//!    `ivd-signing` public half (fetched once via
//!    `get_public_key_der("ivd-signing")` and cached).
//! 3. Re-hash every file listed in the manifest and compare.
//! 4. Refuse to launch if any check fails.
//!
//! # Wire shape
//!
//! `ivd-manifest.cbor` is a single CBOR map:
//!
//! ```text
//! IvdManifest = {
//!   0: uint,           ; ivd_version (currently 3)
//!   2: uint,           ; signed_at_unix
//!   3: [* FileEntry],
//!   4: uint,           ; gen (install-time generation counter)
//!   5: Identity,       ; firmware SW identity (v3+) — see Identity below
//! }
//!
//! FileEntry = {
//!   0: tstr,           ; relative_path (POSIX, '/' separator)
//!   1: bstr,           ; sha256 of file contents (32 bytes)
//!   2: uint,           ; size in bytes
//! }
//!
//! Identity = {         ; the single source of firmware SW identity.
//!   0: tstr,           ; name             (UDS F197 system_name)
//!   1: tstr,           ; version          (UDS F189 fw_version)
//!   2: tstr,           ; ecu_sw_number    (UDS F188)
//!   3: tstr,           ; supplier_sw_number  (UDS F194)
//!   4: tstr,           ; supplier_sw_version (UDS F195)
//!   5: tstr,           ; spare_part_number   (UDS F187)
//!   6: tstr,           ; odx_file_id      (UDS F19E)
//!   7: tstr,           ; system_name      (UDS F197 — kept distinct from name)
//!   8: tstr,           ; programming_date (UDS F199)
//!   9: tstr,           ; tester_serial    (UDS F198)
//!   ? 10: tstr,        ; release_version: the manifest's SUIT text
//!                      ;   component-version, whole; absent when it named none
//! }
//! ```
//!
//! The identity is stored as readable CBOR text strings. `read_did` (in
//! component-mgr) converts each field to the fixed-width UDS DID byte form on
//! read (UTF-8, NUL-padded / truncated to the historical field width).
//! Because the identity lives inside the signed manifest bytes, the HSM
//! signature authenticates it for free — there is no second NV copy to
//! drift out of sync.
//!
//! `ivd-signature.bin` is the raw DER-encoded ECDSA-SHA256 signature
//! produced by the HSM's `HsmCryptoProvider::sign` over the CBOR
//! bytes of `ivd-manifest.cbor`. No COSE wrapping — the verifier
//! handles raw DER directly via the same `sign`/`verify` ops.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::HsmError;
// The IVD entry points take a `HsmCryptoProvider`; the shared inner helpers name
// `KeyHandle` in their `sign`/`verify` closure bounds, `KeyRole` to name the
// signing slot, and `BTreeMap` to index the claimed file inventory. All four are
// referenced only from the `#[cfg(feature = "crypto")]` functions, so the
// imports are gated too.
//
// `suit` ON with `crypto` OFF had never been built until `hsm-supervisor`
// (2026-09-25) took a default-features dep on this crate: the workspace-wide
// runs unify `crypto` on via component-mgr, and `--no-default-features` turns
// `suit` off as well, so this corner fell between the feature-matrix runs.
#[cfg(feature = "crypto")]
use crate::{HsmCryptoProvider, KeyHandle, KeyRole};
#[cfg(feature = "crypto")]
use std::collections::BTreeMap;

/// Slot key_id used by `hsm.sign(...)` / `hsm.verify(...)`. Mirrors
/// `KeyRole::IvdSigning.key_id()`.
pub const IVD_KEY_ID: &str = "ivd-signing";

/// Manifest version. Bumped if the CBOR shape changes.
///
/// - v1: bank_id + file inventory only.
/// - v2: adds `gen` (install-time generation counter) for run-time
///   anti-rollback. v1 manifests on existing banks will fail to
///   deserialize after this bump — devices must be re-flashed.
/// - v3: adds `identity` (firmware SW identity — the single source for
///   the UDS identification DIDs F187-F19E, retired from the FW Meta NV
///   blob). v2 manifests on existing banks fail to deserialize after
///   this bump — devices must be re-flashed (same contract as v1→v2).
pub const IVD_MANIFEST_VERSION: u64 = 3;

/// Filenames the IVD machinery owns inside a bank dir.
pub const IVD_MANIFEST_FILE: &str = "ivd-manifest.cbor";
pub const IVD_SIGNATURE_FILE: &str = "ivd-signature.bin";
/// The temp file each of the pair is written through, then renamed over it
/// (`write_file_durably`). The bank-dir walk skips them like the pair itself.
const IVD_MANIFEST_TMP: &str = "ivd-manifest.cbor.tmp";
const IVD_SIGNATURE_TMP: &str = "ivd-signature.bin.tmp";

/// The staged pair: a signed manifest waiting beside the live pair to replace
/// it. An update that changes only the identity of what a bank already holds
/// (a rename) is staged here, in the bank it renames, and the verdict commits
/// it ([`commit_staged`]) or removes it ([`discard_staged`]). It is signed over
/// the live manifest's file inventory at the live manifest's `gen`, so both
/// pairs satisfy the same [`VerifyPins`]: nothing in NV moves for a rename.
/// The bank-dir walk skips both names and their temp files like the live pair.
///
/// Every step writes or renames one file, and the files present decide the
/// state — the launch gate reads it the same way, with no recovery of its own:
///
/// | live pair | staged manifest | staged signature | state | the live manifest pairs with |
/// |---|---|---|---|---|
/// | old | — | — | not staged | the live signature |
/// | old | new | — | a stage or a rollback was cut: not staged | the live signature |
/// | old | new | new | staged | the live signature |
/// | manifest new, signature old | — | new | a commit was cut between its two renames: committed | the staged signature |
/// | new | — | — | committed | the live signature |
///
/// - stage: the staged manifest, then the staged signature, each written
///   durably (temp file, fsync, rename, dir fsync);
/// - commit: rename the staged manifest over the live one, fsync the dir,
///   rename the staged signature over the live one, fsync the dir;
/// - rollback: remove the staged signature, then the staged manifest.
///
/// The fourth row is the only state in which the live manifest is read with
/// another signature, and only one the device signed: a staged signature that
/// does not verify over the live manifest fails the gate as any bad signature
/// does. Whoever next touches the bank finishes that commit
/// ([`finish_interrupted_commit`]).
pub const IVD_STAGED_MANIFEST_FILE: &str = "ivd-staged-manifest.cbor";
pub const IVD_STAGED_SIGNATURE_FILE: &str = "ivd-staged-signature.bin";
const IVD_STAGED_MANIFEST_TMP: &str = "ivd-staged-manifest.cbor.tmp";
const IVD_STAGED_SIGNATURE_TMP: &str = "ivd-staged-signature.bin.tmp";

/// Whether `name` (a file name in a bank dir's root) is one of the IVD record
/// files — the live pair or the staged pair — rather than bank content.
pub fn is_ivd_record_file(name: &str) -> bool {
    matches!(
        name,
        IVD_MANIFEST_FILE
            | IVD_SIGNATURE_FILE
            | IVD_STAGED_MANIFEST_FILE
            | IVD_STAGED_SIGNATURE_FILE
    )
}

/// The signature the live manifest of `bank_dir` pairs with: the staged
/// signature while a commit cut between its two renames is unfinished (the
/// staged signature present without the staged manifest), else the live one.
/// See [`IVD_STAGED_MANIFEST_FILE`].
fn live_signature_path(bank_dir: &Path) -> PathBuf {
    if bank_dir.join(IVD_STAGED_SIGNATURE_FILE).exists()
        && !bank_dir.join(IVD_STAGED_MANIFEST_FILE).exists()
    {
        bank_dir.join(IVD_STAGED_SIGNATURE_FILE)
    } else {
        bank_dir.join(IVD_SIGNATURE_FILE)
    }
}

/// IVD manifest — what the HSM signs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IvdManifest {
    #[serde(rename = "0")]
    pub ivd_version: u64,

    /// Unix seconds at sign time. Informational — verifiers use
    /// `gen`, not timestamps, for rollback policy.
    #[serde(rename = "2")]
    pub signed_at_unix: u64,

    /// Bank file inventory, sorted by `relative_path` for determinism.
    #[serde(rename = "3")]
    pub files: Vec<IvdFile>,

    /// Install-time generation counter. Monotonic per-device per
    /// bank set, assigned at OTA install as
    /// `nv.committed_gen + 1` (where committed_gen is the
    /// currently-committed bank's stored gen).
    ///
    /// Two run-time invariants verifiers check:
    /// 1. `manifest.gen >= committed_gen` — refuses rollback below
    ///    whatever was last successfully committed.
    /// 2. `manifest.gen == NV.bank_install_gen[this_slot]` —
    ///    catches "files swapped between slots" mid-trial. The NV
    ///    record was written at install time and the attacker
    ///    can't manufacture a matching HSM signature.
    #[serde(rename = "4")]
    pub gen: u64,

    /// Firmware SW identity — the single authoritative source for the
    /// UDS identification DIDs (F187-F19E). Inside the signed bytes, so
    /// the HSM signature authenticates it; component-mgr's `read_did` derives
    /// the per-DID byte form from these strings on read. Retires the
    /// duplicate identity copy that used to live in the FW Meta NV blob.
    #[serde(rename = "5")]
    pub identity: IvdIdentity,

    /// Node boot id current when this bank was sealed: the opaque string the
    /// host reports for the running boot. The sealing provider writes it; it
    /// is inside the signed bytes, so the manifest signature covers it.
    /// Together with the node's current boot id it tells whether the bank's
    /// content still waits for a node reset. Absent (manifests sealed before
    /// the field existed, or a node without a boot id) means "unknown",
    /// treated as live. Optional key: `IVD_MANIFEST_VERSION` is unchanged and
    /// a manifest without it encodes byte-identically to before.
    #[serde(rename = "6", default, skip_serializing_if = "Option::is_none")]
    pub install_boot_id: Option<String>,

    /// The client's id for the update this bank was staged for, when the
    /// executor was told it: an opaque string, inside the signed bytes like
    /// `install_boot_id`. Absent (manifests sealed before the field existed,
    /// or an update whose id the executor never learned) means "unknown".
    /// Optional key: `IVD_MANIFEST_VERSION` is unchanged and a manifest
    /// without it encodes byte-identically to before.
    #[serde(rename = "7", default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
}

/// Firmware SW identity carried inside the signed IVD manifest.
///
/// Readable CBOR text strings; the consumer (`component_mgr::did`) pads /
/// truncates each to the historical UDS DID field width on read. Every
/// UDS field is `String` (CBOR `tstr`) — empty string means "not provided"
/// and reads back as an all-NUL DID value, matching the prior
/// zero-initialised NV behaviour. `release_version` is no UDS field: optional,
/// absent when not provided.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IvdIdentity {
    /// Human/product name (was sourced from SUIT model/vendor text).
    #[serde(rename = "0")]
    pub name: String,
    /// Firmware version string — UDS F189 (`fw_version`).
    #[serde(rename = "1")]
    pub version: String,
    /// ECU software number — UDS F188 (`ecu_sw_number`).
    #[serde(rename = "2")]
    pub ecu_sw_number: String,
    /// Supplier software number — UDS F194 (`supplier_sw_number`).
    #[serde(rename = "3")]
    pub supplier_sw_number: String,
    /// Supplier software version — UDS F195 (`supplier_sw_version`).
    #[serde(rename = "4")]
    pub supplier_sw_version: String,
    /// Spare part number — UDS F187 (`spare_part_number`).
    #[serde(rename = "5")]
    pub spare_part_number: String,
    /// ODX file id — UDS F19E (`odx_file_id`).
    #[serde(rename = "6")]
    pub odx_file_id: String,
    /// System name — UDS F197 (`system_name`).
    #[serde(rename = "7")]
    pub system_name: String,
    /// Programming date — UDS F199 (`programming_date`, e.g. "20260604").
    #[serde(rename = "8")]
    pub programming_date: String,
    /// Tester serial — UDS F198 (`tester_serial`).
    #[serde(rename = "9")]
    pub tester_serial: String,
    /// The release version the installed manifest names: its SUIT text
    /// component-version, recorded whole at install (no UDS field width, unlike
    /// [`Self::version`], which F189 cuts to 32 bytes and fills with a
    /// `seq-N` fallback when the manifest names none). `None` when the manifest
    /// named no version. What a client that installed a release compares
    /// against (`swVersion`). Optional key: `IVD_MANIFEST_VERSION` is unchanged,
    /// a manifest without it encodes byte-identically to before, and a decoder
    /// that predates it ignores it.
    #[serde(rename = "10", default, skip_serializing_if = "Option::is_none")]
    pub release_version: Option<String>,
}

/// One file in the bank inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IvdFile {
    /// POSIX-style relative path under the bank dir. Slash separator,
    /// no leading slash, no `..` components.
    #[serde(rename = "0")]
    pub relative_path: String,

    /// SHA-256 of the file contents.
    #[serde(rename = "1", with = "serde_bytes")]
    pub sha256: Vec<u8>,

    #[serde(rename = "2")]
    pub size: u64,
}

/// Relative path of the administrative-disable sentinel record — a name in the
/// signed inventory, never a file the record vouches for. The leading dot keeps
/// it clear of the usual part names, but a part name is taken verbatim from the
/// SUIT component-id, so the name is not the guard: the all-zero digest of
/// [`disabled_record`] is, since no real file hashes to it.
pub const IVD_DISABLED_RECORD_PATH: &str = ".admin-disabled";

/// The sentinel inventory entry: zero digest, size 0. SHA-256("") is e3b0c4…,
/// never all-zero, so this cannot collide with an empty real file.
pub fn disabled_record() -> IvdFile {
    IvdFile {
        relative_path: IVD_DISABLED_RECORD_PATH.into(),
        sha256: vec![0u8; 32],
        size: 0,
    }
}

/// Whether `f` is exactly [`disabled_record`]: the sentinel path, size 0 and a
/// full-length all-zero digest. A short or empty digest is not a sentinel.
pub fn is_disabled_record(f: &IvdFile) -> bool {
    f.relative_path == IVD_DISABLED_RECORD_PATH
        && f.size == 0
        && f.sha256.len() == 32
        && f.sha256.iter().all(|&b| b == 0)
}

/// Whether `m` is the disable sentinel: its whole inventory is the one
/// [`disabled_record`] entry.
pub fn is_disabled_manifest(m: &IvdManifest) -> bool {
    m.files.len() == 1 && is_disabled_record(&m.files[0])
}

/// Anything that can go wrong specifically inside the IVD machinery.
/// Mostly wraps `HsmError` and IO; verification failures get their
/// own variants for orchestrator-visible reasons.
#[derive(Debug)]
pub enum IvdError {
    Io(std::io::Error, PathBuf),
    Cbor(String),
    /// Manifest's claim about a file's hash doesn't match what's on disk.
    HashMismatch {
        path: String,
        claimed: Vec<u8>,
        actual: Vec<u8>,
    },
    /// Manifest's claim about a file's size doesn't match what's on disk.
    SizeMismatch {
        path: String,
        claimed: u64,
        actual: u64,
    },
    /// A file listed in the manifest isn't on disk.
    MissingFile(String),
    /// A file is on disk that the manifest doesn't claim.
    UnexpectedFile(String),
    /// Manifest's `gen` doesn't match the per-bank install_gen
    /// recorded in NV — typically a between-slot swap during trial.
    GenMismatch {
        expected: u64,
        claimed: u64,
    },
    /// Manifest's `gen` is below the committed_gen floor — rollback
    /// attempt below a successfully-committed bank.
    GenBelowFloor {
        manifest: u64,
        floor: u64,
    },
    /// The signed record is the disable sentinel ([`is_disabled_manifest`]) and
    /// it passed the signature and the pins: the bank is administratively
    /// disabled, not broken. Still an error — nothing launches the bank.
    AdminDisabled {
        gen: u64,
    },
    /// HSM rejected the verify or signature is bad.
    SignatureInvalid,
    /// Manifest carries a version this build doesn't understand.
    UnsupportedManifestVersion(u64),
    Hsm(HsmError),
}

impl std::fmt::Display for IvdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IvdError::Io(e, p) => write!(f, "ivd io {}: {e}", p.display()),
            IvdError::Cbor(s) => write!(f, "ivd cbor: {s}"),
            IvdError::HashMismatch { path, .. } => write!(f, "ivd hash mismatch: {path}"),
            IvdError::SizeMismatch {
                path,
                claimed,
                actual,
            } => {
                write!(
                    f,
                    "ivd size mismatch {path}: manifest says {claimed}, on disk {actual}"
                )
            }
            IvdError::MissingFile(p) => write!(f, "ivd missing file: {p}"),
            IvdError::UnexpectedFile(p) => write!(f, "ivd unexpected file (not in manifest): {p}"),
            IvdError::GenMismatch { expected, claimed } => {
                write!(
                    f,
                    "ivd gen mismatch: NV expected {expected}, manifest claims {claimed}"
                )
            }
            IvdError::GenBelowFloor { manifest, floor } => {
                write!(
                    f,
                    "ivd gen below floor: manifest {manifest} < committed_gen {floor}"
                )
            }
            IvdError::AdminDisabled { gen } => {
                write!(
                    f,
                    "ivd: bank is administratively disabled (sentinel record at gen {gen})"
                )
            }
            IvdError::SignatureInvalid => write!(f, "ivd signature invalid"),
            IvdError::UnsupportedManifestVersion(v) => {
                write!(f, "ivd manifest version {v} not supported")
            }
            IvdError::Hsm(e) => write!(f, "ivd hsm: {e}"),
        }
    }
}

impl std::error::Error for IvdError {}

impl From<HsmError> for IvdError {
    fn from(e: HsmError) -> Self {
        IvdError::Hsm(e)
    }
}

/// Walk `bank_dir` and produce a sorted file inventory. Skips the
/// IVD-owned files themselves (manifest + signature) so they don't
/// shadow themselves. Does not recurse into symlinks.
pub fn build_manifest(
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
) -> Result<IvdManifest, IvdError> {
    let mut files = Vec::new();
    collect_files(bank_dir, bank_dir, &mut files, true)?;
    Ok(build_manifest_from_files(files, gen, identity))
}

/// Construct a manifest from a pre-computed file inventory.
///
/// The OTA streaming pipeline already SHA-256s each payload as it
/// writes it (and verifies against the OEM-signed SUIT digest); the
/// resulting `(path, size, hash)` triples are exactly what the IVD
/// manifest needs. Skipping the re-walk + re-hash here saves the full
/// rootfs SHA pass — ~2.5 s for an 80 MB rootfs on the target ECU.
///
/// The function sorts the input by `relative_path` so the signed CBOR
/// is deterministic regardless of payload-arrival order.
pub fn build_manifest_from_files(
    mut files: Vec<IvdFile>,
    gen: u64,
    identity: IvdIdentity,
) -> IvdManifest {
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    let signed_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    IvdManifest {
        ivd_version: IVD_MANIFEST_VERSION,
        signed_at_unix,
        files,
        gen,
        identity,
        install_boot_id: None,
        update_id: None,
    }
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<IvdFile>,
    with_hashes: bool,
) -> Result<(), IvdError> {
    let entries = fs::read_dir(dir).map_err(|e| IvdError::Io(e, dir.to_path_buf()))?;
    for entry in entries {
        let entry = entry.map_err(|e| IvdError::Io(e, dir.to_path_buf()))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();

        // Skip the IVD-owned files when scanning the bank — the
        // manifest must not enumerate itself or the signature. Nor their
        // temp files: a power cut between creating one and renaming it leaves
        // it behind, and a leftover must neither fail a healthy bank as
        // `UnexpectedFile` nor be signed into the next manifest.
        if dir == root
            && (is_ivd_record_file(&file_name)
                || matches!(
                    &*file_name,
                    IVD_MANIFEST_TMP
                        | IVD_SIGNATURE_TMP
                        | IVD_STAGED_MANIFEST_TMP
                        | IVD_STAGED_SIGNATURE_TMP
                ))
        {
            continue;
        }

        let meta = entry
            .metadata()
            .map_err(|e| IvdError::Io(e, path.clone()))?;

        if meta.file_type().is_dir() {
            collect_files(root, &path, out, with_hashes)?;
            continue;
        }
        if !meta.file_type().is_file() {
            // Skip symlinks, sockets, etc. The OTA pipeline doesn't
            // produce them today; rejecting them outright keeps the
            // attack surface small.
            continue;
        }

        let relative = path
            .strip_prefix(root)
            .map_err(|e| IvdError::Cbor(format!("strip_prefix: {e}")))?;
        let relative_path = relative
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");

        // Verify's unexpected-file scan needs only the path inventory, so it
        // passes `with_hashes = false`. Skipping the hash here is what stops
        // the bank — notably the ~600 MB rootfs — from being hashed TWICE per
        // verify (once here, once in the compare loop below); `size` stays
        // correct from cheap metadata. Sign passes `true`: the manifest needs
        // the real digests.
        let (sha256, size) = if with_hashes {
            sha256_file(&path, hash_block_size()).map_err(|e| IvdError::Io(e, path.clone()))?
        } else {
            (Vec::new(), meta.len())
        };
        out.push(IvdFile {
            relative_path,
            sha256,
            size,
        });
    }
    Ok(())
}

/// CBOR-encode the manifest. The bytes returned here are exactly
/// what gets signed (and exactly what gets written to
/// `ivd-manifest.cbor`).
pub fn encode_manifest(manifest: &IvdManifest) -> Result<Vec<u8>, IvdError> {
    let mut buf = Vec::new();
    ciborium::into_writer(manifest, &mut buf)
        .map_err(|e| IvdError::Cbor(format!("encode: {e}")))?;
    Ok(buf)
}

/// CBOR-decode a manifest from bytes (e.g. read from
/// `ivd-manifest.cbor`). Rejects unsupported versions.
pub fn decode_manifest(bytes: &[u8]) -> Result<IvdManifest, IvdError> {
    let manifest: IvdManifest =
        ciborium::from_reader(bytes).map_err(|e| IvdError::Cbor(format!("decode: {e}")))?;
    if manifest.ivd_version != IVD_MANIFEST_VERSION {
        return Err(IvdError::UnsupportedManifestVersion(manifest.ivd_version));
    }
    Ok(manifest)
}

/// Build the manifest, sign it with the HSM's IVD signing key (over
/// [`HsmCryptoProvider`]), and write both artefacts into `bank_dir`. Idempotent
/// at the file level — if called twice the previous artefacts get overwritten.
///
/// `gen` is the install-time generation counter — the caller assigns it as
/// `nv.committed_gen + 1` and writes the same value into
/// `NV.bank_install_gen[target_slot]` so the verify-time cross-check can pin
/// "the manifest in this slot is the one we installed here".
///
/// This variant walks `bank_dir` and hashes every file from scratch. Use
/// [`sign_bank_with_files_crypto`] when the caller already has a verified file
/// inventory (e.g. from the OTA streaming pipeline, which hashes each payload as
/// it writes).
///
/// Returns the manifest that was signed (informational; the file on disk is the
/// source of truth for verifiers).
#[cfg(feature = "crypto")]
pub fn sign_bank_crypto(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
) -> Result<IvdManifest, IvdError> {
    sign_bank_crypto_at(hsm, bank_dir, gen, identity, None, None)
}

/// [`sign_bank_crypto`] that also records `install_boot_id` (the node boot id
/// current at seal time) and `update_id` (the client's update the bank was
/// staged for) in the signed manifest.
#[cfg(feature = "crypto")]
pub fn sign_bank_crypto_at(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
    install_boot_id: Option<&str>,
    update_id: Option<&str>,
) -> Result<IvdManifest, IvdError> {
    let (files, hash_ms) = collect_with_timing(bank_dir)?;
    sign_bank_with_files_crypto_at(
        hsm,
        bank_dir,
        gen,
        identity,
        files,
        Some(hash_ms),
        install_boot_id,
        update_id,
    )
}

/// Walk `bank_dir` hashing every file, returning the inventory plus the elapsed
/// walk+hash time in ms — the shared dir-walk step of [`sign_bank`] /
/// [`sign_bank_crypto`].
#[cfg(feature = "crypto")]
fn collect_with_timing(bank_dir: &Path) -> Result<(Vec<IvdFile>, u64), IvdError> {
    let hash_start = std::time::Instant::now();
    let mut files = Vec::new();
    collect_files(bank_dir, bank_dir, &mut files, true)?;
    let hash_ms = hash_start.elapsed().as_millis() as u64;
    Ok((files, hash_ms))
}

/// Sign a bank using a pre-computed file inventory.
///
/// The OTA streaming pipeline already SHA-256s each payload while
/// writing it to disk and verifies the digest against the OEM-signed
/// SUIT manifest. Those `(relative_path, size, sha256)` triples are
/// exactly what the IVD manifest needs — re-walking the bank dir and
/// re-hashing is duplicate work (~2.5 s for the 80 MB rootfs on the
/// target ECU).
///
/// Trust chain: SUIT envelope (OEM-signed) authenticates the
/// `image_digest` of each payload. The streaming pipeline computes
/// the hash and compares; on match, the bytes that landed on disk
/// match the OEM's claim. We then attest to those same bytes here
/// with the device's `ivd-signing` key — no re-read necessary. If
/// the disk later disagrees with what we signed, launch-time verify
/// catches it (same as any post-flash tamper).
///
/// `walk_hash_ms` is an optional timing breakdown for the caller's
/// dir-walk step (None when files came from the streaming path with
/// effectively zero walk cost). Logged as `hash_ms=0` either way; the
/// distinction only matters to `sign_bank_crypto`. Shares its body with
/// [`sign_bank_crypto`] via [`sign_bank_with_files_inner`]; this is the OTA
/// streaming path's entry point.
#[cfg(feature = "crypto")]
pub fn sign_bank_with_files_crypto(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
    files: Vec<IvdFile>,
    walk_hash_ms: Option<u64>,
) -> Result<IvdManifest, IvdError> {
    sign_bank_with_files_crypto_at(
        hsm,
        bank_dir,
        gen,
        identity,
        files,
        walk_hash_ms,
        None,
        None,
    )
}

/// [`sign_bank_with_files_crypto`] that also records `install_boot_id` (the
/// node boot id current at seal time) and `update_id` (the client's update
/// the bank was staged for) in the signed manifest.
#[cfg(feature = "crypto")]
#[allow(clippy::too_many_arguments)]
pub fn sign_bank_with_files_crypto_at(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
    files: Vec<IvdFile>,
    walk_hash_ms: Option<u64>,
    install_boot_id: Option<&str>,
    update_id: Option<&str>,
) -> Result<IvdManifest, IvdError> {
    sign_bank_with_files_inner(
        |handle, data| hsm.sign(handle, data),
        bank_dir,
        gen,
        identity,
        files,
        walk_hash_ms,
        install_boot_id,
        update_id,
    )
}

/// Shared body behind [`sign_bank_crypto`] / [`sign_bank_with_files_crypto`]:
/// build + encode the manifest, `sign` its bytes (the lone HSM op, supplied as a
/// closure over [`HsmCryptoProvider::sign`]), and write the two artefacts into
/// `bank_dir`, each through `write_file_durably`, manifest first. A temp file an
/// interrupted earlier write left behind is removed before anything else.
#[cfg(feature = "crypto")]
#[allow(clippy::too_many_arguments)]
fn sign_bank_with_files_inner(
    sign: impl FnOnce(KeyHandle, &[u8]) -> Result<Vec<u8>, HsmError>,
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
    files: Vec<IvdFile>,
    walk_hash_ms: Option<u64>,
    install_boot_id: Option<&str>,
    update_id: Option<&str>,
) -> Result<IvdManifest, IvdError> {
    let started = std::time::Instant::now();

    // Best-effort: the walks already skip a leftover temp, so this only keeps
    // the dir to what the manifest describes, even when this sign then fails.
    for tmp in [IVD_MANIFEST_TMP, IVD_SIGNATURE_TMP] {
        let path = bank_dir.join(tmp);
        if let Err(e) = fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %path.display(), error = %e, "stale ivd temp file not removed");
            }
        }
    }

    let mut manifest = build_manifest_from_files(files, gen, identity);
    manifest.install_boot_id = install_boot_id.map(str::to_owned);
    manifest.update_id = update_id.map(str::to_owned);
    let manifest_bytes = encode_manifest(&manifest)?;
    let hash_ms = walk_hash_ms.unwrap_or(0);

    let sig_start = std::time::Instant::now();
    let sig = sign(KeyRole::IvdSigning.handle(), &manifest_bytes)?;
    let sig_ms = sig_start.elapsed().as_millis() as u64;

    // A disable sentinel written here must survive a power cut after `Ok`, and
    // a torn file must never replace a whole one. The pair is two renames, not
    // one: a crash between them leaves the new manifest under the old
    // signature, which fails the signature check (fail-closed).
    write_file_durably(
        bank_dir,
        IVD_MANIFEST_FILE,
        IVD_MANIFEST_TMP,
        &manifest_bytes,
    )
    .map_err(|e| IvdError::Io(e, bank_dir.join(IVD_MANIFEST_FILE)))?;
    write_file_durably(bank_dir, IVD_SIGNATURE_FILE, IVD_SIGNATURE_TMP, &sig)
        .map_err(|e| IvdError::Io(e, bank_dir.join(IVD_SIGNATURE_FILE)))?;

    let total_bytes: u64 = manifest.files.iter().map(|f| f.size).sum();
    tracing::info!(
        bank_dir = %bank_dir.display(),
        gen = manifest.gen,
        files = manifest.files.len(),
        total_bytes,
        hash_ms,
        sig_ms,
        total_ms = started.elapsed().as_millis() as u64,
        "ivd sign OK",
    );

    Ok(manifest)
}

/// Replace `dir/name` with `bytes` durably: write `dir/tmp_name`, fsync it,
/// rename it over `dir/name`, then fsync `dir` so the rename survives a power
/// cut too. A crash leaves `name` whole, the old bytes or the new, never a
/// truncated file; it can leave `tmp_name` behind. The dir fsync is
/// best-effort: some platforms and filesystems refuse fsync on a directory.
#[cfg(feature = "crypto")]
fn write_file_durably(dir: &Path, name: &str, tmp_name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let path = dir.join(name);
    let tmp = dir.join(tmp_name);
    let replaced = fs::File::create(&tmp)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            // Flush the bytes BEFORE the rename: the rename orders the
            // replacement, it does not make the new bytes durable.
            file.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, &path));
    if let Err(e) = replaced {
        // `path` still holds the old bytes; leave nothing beside it.
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::File::open(dir).and_then(|d| d.sync_all()) {
        tracing::debug!(dir = %dir.display(), error = %e, "ivd dir fsync skipped");
    }
    Ok(())
}

/// Rewrite `bank_dir`'s IVD as the disable sentinel — the one
/// [`disabled_record`] entry as its whole inventory — at `gen`, signed with
/// `ivd-signing`. Creates `bank_dir` if absent; overwrites a previous manifest +
/// signature; touches nothing else in the dir.
#[cfg(feature = "crypto")]
pub fn sign_disabled_record_crypto(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    gen: u64,
    identity: IvdIdentity,
) -> Result<IvdManifest, IvdError> {
    fs::create_dir_all(bank_dir).map_err(|e| IvdError::Io(e, bank_dir.to_path_buf()))?;
    sign_bank_with_files_crypto(hsm, bank_dir, gen, identity, vec![disabled_record()], None)
}

/// Verification pins. Both checks are optional but should both be
/// passed by the launch-time gate; only the developer
/// "did my sig round-trip" use case omits them.
#[derive(Debug, Default, Clone, Copy)]
pub struct VerifyPins {
    /// `NV.bank_install_gen[slot]` — value the device assigned when
    /// this bank was installed. Verifier requires
    /// `manifest.gen == expected_install_gen`. Catches a swap of
    /// signed-but-different-gen content into this slot during trial.
    pub expected_install_gen: Option<u64>,
    /// `NV.committed_gen` — the per-bank-set ratchet. Verifier
    /// requires `manifest.gen >= min_committed_gen`. Catches
    /// rollback below a successfully-committed bank.
    pub min_committed_gen: Option<u64>,
}

/// Read manifest + signature from `bank_dir`, verify the sig using the HSM's IVD
/// public key (over [`HsmCryptoProvider`]), then enforce the supplied
/// [`VerifyPins`] and re-hash every file the manifest claims. This is the
/// launch-time secure-boot gate; shares its body via [`verify_bank_with`].
#[cfg(feature = "crypto")]
pub fn verify_bank_crypto(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    pins: VerifyPins,
) -> Result<IvdManifest, IvdError> {
    verify_bank_with(|h, d, s| hsm.verify(h, d, s), bank_dir, pins)
}

/// Phase 1 of [`verify_bank_crypto`] only: read both files, check the
/// signature, decode. No pins, no file scan. NotFound surfaces as
/// [`IvdError::Io`] exactly like [`read_manifest_unverified`].
#[cfg(feature = "crypto")]
pub fn read_manifest_verified(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
) -> Result<IvdManifest, IvdError> {
    read_signed_manifest(|h, d, s| hsm.verify(h, d, s), bank_dir).map(|(manifest, _)| manifest)
}

/// Shared body behind [`verify_bank_crypto`]: run the inner verify (signature
/// check + pins + re-hash) under the supplied `verify` closure, logging a single
/// operator-visible failure line on the error paths (the inner records its own
/// per-phase timings on success).
#[cfg(feature = "crypto")]
fn verify_bank_with(
    verify: impl FnOnce(KeyHandle, &[u8], &[u8]) -> Result<bool, HsmError>,
    bank_dir: &Path,
    pins: VerifyPins,
) -> Result<IvdManifest, IvdError> {
    let started = std::time::Instant::now();
    let result = verify_bank_inner(verify, bank_dir, pins, started);
    match &result {
        // An authenticated disable sentinel is a state, not a fault: still an
        // `Err` (nothing launches the bank), but no FAIL line for it.
        Err(IvdError::AdminDisabled { gen }) => {
            tracing::info!(
                bank_dir = %bank_dir.display(),
                gen,
                "ivd verify: bank administratively disabled",
            );
        }
        Err(e) => {
            // Inner records its own per-phase timings on success; on the
            // pre-signature error paths (file IO etc.) we still want a
            // single failure line for the operator log.
            tracing::error!(
                bank_dir = %bank_dir.display(),
                expected_install_gen = ?pins.expected_install_gen,
                min_committed_gen = ?pins.min_committed_gen,
                total_ms = started.elapsed().as_millis() as u64,
                error = %e,
                "ivd verify FAIL",
            );
        }
        Ok(_) => {}
    }
    result
}

/// Phase 1, shared by [`verify_bank_inner`] and [`read_manifest_verified`]:
/// read manifest + signature, check the signature over the manifest bytes,
/// decode. Also returns the signature-check time in ms for the verify's log.
#[cfg(feature = "crypto")]
fn read_signed_manifest(
    verify: impl FnOnce(KeyHandle, &[u8], &[u8]) -> Result<bool, HsmError>,
    bank_dir: &Path,
) -> Result<(IvdManifest, u64), IvdError> {
    let manifest_path = bank_dir.join(IVD_MANIFEST_FILE);
    let signature_path = live_signature_path(bank_dir);

    let manifest_bytes =
        fs::read(&manifest_path).map_err(|e| IvdError::Io(e, manifest_path.clone()))?;
    let sig = fs::read(&signature_path).map_err(|e| IvdError::Io(e, signature_path.clone()))?;

    // ---- Phase 1: signature verification ----
    let sig_start = std::time::Instant::now();
    let ok = verify(KeyRole::IvdSigning.handle(), &manifest_bytes, &sig).map_err(IvdError::Hsm)?;
    let sig_verify_ms = sig_start.elapsed().as_millis() as u64;
    if !ok {
        return Err(IvdError::SignatureInvalid);
    }

    Ok((decode_manifest(&manifest_bytes)?, sig_verify_ms))
}

#[cfg(feature = "crypto")]
fn verify_bank_inner(
    verify: impl FnOnce(KeyHandle, &[u8], &[u8]) -> Result<bool, HsmError>,
    bank_dir: &Path,
    pins: VerifyPins,
    started: std::time::Instant,
) -> Result<IvdManifest, IvdError> {
    let (manifest, sig_verify_ms) = read_signed_manifest(verify, bank_dir)?;

    // Per-slot install-gen cross-check. The NV record was written
    // at install time; the manifest carries the same value baked
    // into the signed payload. A mismatch means the bank dir's
    // contents are not the ones we installed in this slot.
    if let Some(expected_gen) = pins.expected_install_gen {
        if manifest.gen != expected_gen {
            return Err(IvdError::GenMismatch {
                expected: expected_gen,
                claimed: manifest.gen,
            });
        }
    }

    // Run-floor: refuse any bank whose gen has fallen below the
    // last successfully-committed gen. The active+committed bank
    // is at `committed_gen` exactly; the trial bank is at
    // `committed_gen + 1`. Anything below `committed_gen` is a
    // rollback we don't permit.
    if let Some(floor) = pins.min_committed_gen {
        if manifest.gen < floor {
            return Err(IvdError::GenBelowFloor {
                manifest: manifest.gen,
                floor,
            });
        }
    }

    // A signed disable sentinel attests no payload, so the file scan below has
    // nothing to check: whatever the dir still holds (the bank's previous
    // images) must read as "disabled", never as an unexpected file. After the
    // pins, so a sentinel moved from another slot or below the floor still
    // fails as the rollback it is.
    if is_disabled_manifest(&manifest) {
        return Err(IvdError::AdminDisabled { gen: manifest.gen });
    }

    // ---- Phase 2: re-hash every file the manifest claims ----
    // One-shot in-memory SHA throughput probe (logged once per process) so the
    // per-file numbers below can be read correctly — it tells whether the
    // hardware SHA path (`-C target-feature=+sha2`) actually engaged.
    SHA_SELF_TEST.call_once(sha256_self_test);
    let hash_start = std::time::Instant::now();

    let mut on_disk = std::collections::BTreeSet::new();
    let mut probe = Vec::new();
    collect_files(bank_dir, bank_dir, &mut probe, false)?;
    for f in &probe {
        on_disk.insert(f.relative_path.clone());
    }

    let claimed_set: std::collections::BTreeSet<&String> =
        manifest.files.iter().map(|f| &f.relative_path).collect();

    // Detect files on disk that the manifest doesn't claim.
    for f in &on_disk {
        if !claimed_set.contains(f) {
            return Err(IvdError::UnexpectedFile(f.clone()));
        }
    }

    // Detect manifest claims with no matching file, plus per-file
    // hash/size verification.
    let claimed_map: BTreeMap<&String, &IvdFile> = manifest
        .files
        .iter()
        .map(|f| (&f.relative_path, f))
        .collect();
    let mut total_bytes: u64 = 0;
    let block = hash_block_size();
    for claim in manifest.files.iter() {
        let path = bank_dir.join(&claim.relative_path);

        // Stream the file through SHA-256 in `block`-byte chunks — identical
        // digest to hashing the whole file at once, but constant memory + large
        // sequential reads, with the read of the next block overlapping the
        // hash of this one. This is the bank's ONE hash pass: `collect_files`
        // above no longer re-hashes for the on-disk path scan. Where read and
        // hash throughput are of the same order, overlapping them takes the
        // time from their sum towards the slower of the two, and 4 MiB blocks
        // hold up under competing storage I/O; see HASH_BLOCK_SIZE_DEFAULT.
        let file_start = std::time::Instant::now();
        let (actual, size) = match sha256_file(&path, block) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(IvdError::MissingFile(claim.relative_path.clone()));
            }
            Err(e) => return Err(IvdError::Io(e, path)),
        };
        // Per-file streaming time (single read — NOT the old A/B). `mb_per_s`
        // conflates disk read + SHA; read it next to the in-memory `sha256
        // self-test` line to separate a slow disk (e.g. a rewritten, fragmented
        // rootfs) from a slow hash.
        let file_ms = file_start.elapsed().as_millis().max(1) as u64;
        tracing::info!(
            file = %claim.relative_path,
            size,
            ms = file_ms,
            mb_per_s = size.saturating_mul(1000) / (file_ms * 1024 * 1024),
            "ivd file hashed",
        );

        if size != claim.size {
            return Err(IvdError::SizeMismatch {
                path: claim.relative_path.clone(),
                claimed: claim.size,
                actual: size,
            });
        }
        total_bytes += size;
        if actual != claim.sha256 {
            return Err(IvdError::HashMismatch {
                path: claim.relative_path.clone(),
                claimed: claim.sha256.clone(),
                actual,
            });
        }
        // Touch the map so the unused-import lint doesn't complain
        // when we go through claimed_map for another check later.
        let _ = claimed_map.get(&claim.relative_path);
    }

    let hash_verify_ms = hash_start.elapsed().as_millis() as u64;
    let total_ms = started.elapsed().as_millis() as u64;

    tracing::info!(
        bank_dir = %bank_dir.display(),
        gen = manifest.gen,
        files = manifest.files.len(),
        total_bytes,
        sig_verify_ms,
        hash_verify_ms,
        total_ms,
        "ivd verify OK",
    );

    Ok(manifest)
}

/// A bank's IVD manifest after a successful signature verification, with
/// the raw artefacts kept alongside so a downstream consumer can
/// re-verify independently (e.g. a SW-mapping tool that reads the manifest
/// over SOVD and wants to check the device signature itself).
#[derive(Debug, Clone)]
pub struct VerifiedManifest {
    /// The decoded manifest (`ivd_version`, `signed_at_unix`, `files`,
    /// `gen`, `identity`).
    pub manifest: IvdManifest,
    /// The exact `ivd-manifest.cbor` bytes the signature covers — the
    /// message a downstream re-verify must pass to `verify`.
    pub manifest_bytes: Vec<u8>,
    /// The `ivd-signature.bin` contents (raw DER ECDSA-SHA256).
    pub signature: Vec<u8>,
}

/// Read + CBOR-decode the bank's IVD manifest **without** any HSM
/// signature check, returning the manifest plus the raw bytes + signature
/// for the *caller/client* to verify independently.
///
/// This is the **report-only** read backing the diagnostic
/// `x-ota-installed-manifest` SOVD parameter. By design it answers "what
/// is this bank supposed to have installed?" — it surfaces the on-disk
/// signed inventory + identity and the device signature, but it is **never
/// a gate**: it deliberately does NOT call `hsm.verify`, so a diagnostic
/// read keeps working even when the live HSM verify is unavailable (e.g.
/// the IVD public key changed after a guest re-enroll while the manifest
/// bytes on disk are still intact). The returned `signature` +
/// `manifest_bytes` let a downstream consumer (a SW-mapping tool reading
/// over SOVD with `--pubkey`) check the device signature itself.
///
/// Needs no HSM and no `crypto` feature — decode is pure CBOR. The real
/// install/boot/launch signature gate is [`verify_bank_crypto`]; this
/// report-only read deliberately does not verify.
pub fn read_manifest_unverified(bank_dir: &Path) -> Result<VerifiedManifest, IvdError> {
    read_pair_unverified(
        &bank_dir.join(IVD_MANIFEST_FILE),
        &live_signature_path(bank_dir),
    )
}

/// The staged pair of `bank_dir` ([`IVD_STAGED_MANIFEST_FILE`]), read like
/// [`read_manifest_unverified`]: `Ok(Some)` only when both staged files are
/// present — a staged manifest alone is a cut stage or rollback, and a staged
/// signature alone belongs to the live manifest; both read `Ok(None)`.
pub fn read_staged_manifest_unverified(
    bank_dir: &Path,
) -> Result<Option<VerifiedManifest>, IvdError> {
    let manifest_path = bank_dir.join(IVD_STAGED_MANIFEST_FILE);
    let signature_path = bank_dir.join(IVD_STAGED_SIGNATURE_FILE);
    if !manifest_path.exists() || !signature_path.exists() {
        return Ok(None);
    }
    read_pair_unverified(&manifest_path, &signature_path).map(Some)
}

fn read_pair_unverified(
    manifest_path: &Path,
    signature_path: &Path,
) -> Result<VerifiedManifest, IvdError> {
    let manifest_bytes =
        fs::read(manifest_path).map_err(|e| IvdError::Io(e, manifest_path.to_path_buf()))?;
    let sig =
        fs::read(signature_path).map_err(|e| IvdError::Io(e, signature_path.to_path_buf()))?;

    // No `hsm.verify` here — report-only. Decode (re-checks the version)
    // and hand back the manifest together with the bytes + signature so the
    // caller/client can re-verify on its own.
    let manifest = decode_manifest(&manifest_bytes)?;
    Ok(VerifiedManifest {
        manifest,
        manifest_bytes,
        signature: sig,
    })
}

/// Stage a rename of `bank_dir`: sign a manifest carrying `identity` and
/// `update_id` over the live manifest's file inventory, at its `gen` and with
/// its `install_boot_id`, and write it as the staged pair — the staged
/// manifest, then the staged signature, each durably. The live manifest is
/// read through its signature first, so only claims the device already signed
/// are signed again; the bank's files are not re-hashed (the launch gate
/// does). Replaces a staged pair left before; finishes a cut commit first.
#[cfg(feature = "crypto")]
pub fn sign_staged_crypto(
    hsm: &dyn HsmCryptoProvider,
    bank_dir: &Path,
    identity: IvdIdentity,
    update_id: Option<&str>,
) -> Result<IvdManifest, IvdError> {
    finish_interrupted_commit(bank_dir)?;
    let live = read_manifest_verified(hsm, bank_dir)?;
    let mut manifest = build_manifest_from_files(live.files, live.gen, identity);
    manifest.install_boot_id = live.install_boot_id;
    manifest.update_id = update_id.map(str::to_owned);
    let manifest_bytes = encode_manifest(&manifest)?;
    let sig = hsm.sign(KeyRole::IvdSigning.handle(), &manifest_bytes)?;
    write_file_durably(
        bank_dir,
        IVD_STAGED_MANIFEST_FILE,
        IVD_STAGED_MANIFEST_TMP,
        &manifest_bytes,
    )
    .map_err(|e| IvdError::Io(e, bank_dir.join(IVD_STAGED_MANIFEST_FILE)))?;
    write_file_durably(
        bank_dir,
        IVD_STAGED_SIGNATURE_FILE,
        IVD_STAGED_SIGNATURE_TMP,
        &sig,
    )
    .map_err(|e| IvdError::Io(e, bank_dir.join(IVD_STAGED_SIGNATURE_FILE)))?;
    tracing::info!(
        bank_dir = %bank_dir.display(),
        gen = manifest.gen,
        files = manifest.files.len(),
        "ivd staged manifest signed",
    );
    Ok(manifest)
}

/// Replace `bank_dir`'s live pair by its staged pair: rename the staged
/// manifest over the live one, then the staged signature over the live one,
/// fsyncing the dir after each (see [`IVD_STAGED_MANIFEST_FILE`] for every
/// state in between). Finishes a commit cut between the two renames.
/// `Ok(false)` when there is no staged pair to commit.
pub fn commit_staged(bank_dir: &Path) -> Result<bool, IvdError> {
    let staged_manifest = bank_dir.join(IVD_STAGED_MANIFEST_FILE);
    let staged_signature = bank_dir.join(IVD_STAGED_SIGNATURE_FILE);
    if !staged_signature.exists() {
        return Ok(false);
    }
    if staged_manifest.exists() {
        rename_in(bank_dir, IVD_STAGED_MANIFEST_FILE, IVD_MANIFEST_FILE)?;
    }
    rename_in(bank_dir, IVD_STAGED_SIGNATURE_FILE, IVD_SIGNATURE_FILE)?;
    Ok(true)
}

/// Finish a commit cut between its two renames (the staged signature present
/// without the staged manifest): rename the staged signature over the live
/// one. `Ok(false)` in any other state, which it leaves as it is.
pub fn finish_interrupted_commit(bank_dir: &Path) -> Result<bool, IvdError> {
    if bank_dir.join(IVD_STAGED_SIGNATURE_FILE).exists()
        && !bank_dir.join(IVD_STAGED_MANIFEST_FILE).exists()
    {
        rename_in(bank_dir, IVD_STAGED_SIGNATURE_FILE, IVD_SIGNATURE_FILE)?;
        tracing::info!(bank_dir = %bank_dir.display(), "ivd: finished a commit cut between its renames");
        return Ok(true);
    }
    Ok(false)
}

/// Remove `bank_dir`'s staged pair — the staged signature first, then the
/// staged manifest, so no step leaves a staged signature alone (which would
/// read as a cut commit) — and any staged temp files. A cut commit is
/// finished instead: its verdict was taken. `Ok(true)` when a staged pair (or
/// a cut stage) was removed.
pub fn discard_staged(bank_dir: &Path) -> Result<bool, IvdError> {
    if finish_interrupted_commit(bank_dir)? {
        return Ok(false);
    }
    let mut removed = false;
    for name in [
        IVD_STAGED_SIGNATURE_FILE,
        IVD_STAGED_MANIFEST_FILE,
        IVD_STAGED_SIGNATURE_TMP,
        IVD_STAGED_MANIFEST_TMP,
    ] {
        let path = bank_dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {
                removed |= is_ivd_record_file(name);
                sync_dir(bank_dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(IvdError::Io(e, path)),
        }
    }
    Ok(removed)
}

/// Length and SHA-256 of the live manifest bytes of `bank_dir`
/// ([`IVD_MANIFEST_FILE`]) — what a boot-vector row that names the manifest
/// records. Plain file hashing: no signature check, no HSM.
#[cfg(feature = "crypto")]
pub fn manifest_digest(bank_dir: &Path) -> Result<(u64, [u8; 32]), IvdError> {
    file_digest(&bank_dir.join(IVD_MANIFEST_FILE))
}

/// [`manifest_digest`] of the manifest staged in place
/// ([`IVD_STAGED_MANIFEST_FILE`]): `Some` only when both staged files exist,
/// as [`read_staged_manifest_unverified`] reads a staged pair.
#[cfg(feature = "crypto")]
pub fn staged_manifest_digest(bank_dir: &Path) -> Result<Option<(u64, [u8; 32])>, IvdError> {
    let manifest_path = bank_dir.join(IVD_STAGED_MANIFEST_FILE);
    if !manifest_path.exists() || !bank_dir.join(IVD_STAGED_SIGNATURE_FILE).exists() {
        return Ok(None);
    }
    file_digest(&manifest_path).map(Some)
}

#[cfg(feature = "crypto")]
fn file_digest(path: &Path) -> Result<(u64, [u8; 32]), IvdError> {
    let (sha256, size) =
        sha256_file(path, hash_block_size()).map_err(|e| IvdError::Io(e, path.to_path_buf()))?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&sha256);
    Ok((size, digest))
}

/// Rename `dir/from` over `dir/to`, then fsync `dir` so the rename survives a
/// power cut.
fn rename_in(dir: &Path, from: &str, to: &str) -> Result<(), IvdError> {
    fs::rename(dir.join(from), dir.join(to)).map_err(|e| IvdError::Io(e, dir.join(from)))?;
    sync_dir(dir);
    Ok(())
}

/// fsync `dir`, best-effort: some platforms and filesystems refuse fsync on a
/// directory.
fn sync_dir(dir: &Path) {
    if let Err(e) = fs::File::open(dir).and_then(|d| d.sync_all()) {
        tracing::debug!(dir = %dir.display(), error = %e, "ivd dir fsync skipped");
    }
}

/// One-shot in-memory SHA-256 throughput probe — hashes a fixed 64 MiB buffer
/// with NO file I/O, isolating the SHA implementation's raw speed from storage.
/// Logged once per process via [`SHA_SELF_TEST`], together with `sha2_hw`: whether
/// this binary was compiled with the ARMv8 SHA-2 instructions enabled.
///
/// On aarch64 `sha2` picks its backend through `cpufeatures`, which has NO
/// runtime detection on QNX/NTO: the hardware path is taken only when the build
/// passes `-C target-feature=+sha2`, and a build without it silently runs the
/// portable code. The hardware path is several times faster than the portable
/// code; absolute figures depend on the core.
#[cfg(feature = "crypto")]
fn sha256_self_test() {
    use sha2::{Digest, Sha256};
    let buf = vec![0u8; 64 * 1024 * 1024];
    let t = std::time::Instant::now();
    let digest = Sha256::digest(&buf);
    let ms = t.elapsed().as_millis().max(1) as u64;
    tracing::info!(
        mib = 64,
        ms,
        mb_per_s = (buf.len() as u64 * 1000) / (ms * 1024 * 1024),
        sha2_hw = SHA2_HW_COMPILED,
        digest0 = digest[0], // touch the result so the hash isn't optimized away
        "sha256 self-test (in-memory)",
    );
    #[cfg(all(target_arch = "aarch64", target_os = "nto"))]
    if !SHA2_HW_COMPILED {
        tracing::warn!(
            "sha256: built WITHOUT -C target-feature=+sha2 — on QNX this is the \
             portable SHA-256, several times slower than the ARMv8 instructions",
        );
    }
}

/// Whether the ARMv8 SHA-2 instructions are compiled in. On aarch64 targets
/// without runtime detection (QNX) this is exactly whether `sha2` uses them;
/// elsewhere `cpufeatures` may still pick them at runtime.
#[cfg(feature = "crypto")]
const SHA2_HW_COMPILED: bool = cfg!(all(target_arch = "aarch64", target_feature = "sha2"));

/// Ensures [`sha256_self_test`] logs exactly once per process.
#[cfg(feature = "crypto")]
static SHA_SELF_TEST: std::sync::Once = std::sync::Once::new();

/// Default block size for streaming the file hash: 4 MiB. On quiet storage
/// small and large blocks hash at a similar rate, but with a competing reader
/// on the same storage (the case at boot, when the next bank is verified while
/// the previous guest boots) small blocks collapse while 4 MiB blocks hold up.
/// The whole file is never held in RAM.
/// Override via `SUMO_IVD_HASH_BLOCK` (bytes) for tuning.
const HASH_BLOCK_SIZE_DEFAULT: usize = 4 * 1024 * 1024;

/// Effective hash block size — `SUMO_IVD_HASH_BLOCK` (bytes, >= 4096) or the
/// 4 MiB default. The streaming hash produces the same digest at any block size;
/// this only trades I/O efficiency.
fn hash_block_size() -> usize {
    std::env::var("SUMO_IVD_HASH_BLOCK")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 4096)
        .unwrap_or(HASH_BLOCK_SIZE_DEFAULT)
}

/// Whether large files are hashed with read and hash overlapped (the default).
/// `SUMO_IVD_HASH_PIPELINE=0` selects the one-thread read-then-hash loop, for an
/// A/B comparison. Both produce the same digest over the same bytes; this only
/// changes how long the (blocking) verify takes.
#[cfg(feature = "crypto")]
fn hash_pipelined() -> bool {
    std::env::var("SUMO_IVD_HASH_PIPELINE").map_or(true, |v| v != "0")
}

/// SHA-256 a file by STREAMING it through the hasher in `block_size` chunks,
/// returning `(sha256, byte_count)`. Feeding the same hasher block-by-block
/// yields the IDENTICAL digest to hashing the whole file at once (SHA-256 is a
/// running hash over the byte sequence), with constant memory and large
/// sequential reads.
///
/// A file larger than one block is read on a second thread while the calling
/// thread hashes the previous block ([`sha256_file_pipelined`]), so the time is
/// that of the slower of the two instead of their sum.
#[cfg(feature = "crypto")]
fn sha256_file(path: &Path, block_size: usize) -> std::io::Result<(Vec<u8>, u64)> {
    let file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len > block_size as u64 && hash_pipelined() {
        sha256_file_pipelined(file, block_size)
    } else {
        sha256_file_serial(file, block_size)
    }
}

/// Read, then hash, block by block on the calling thread.
#[cfg(feature = "crypto")]
fn sha256_file_serial(mut file: fs::File, block_size: usize) -> std::io::Result<(Vec<u8>, u64)> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; block_size];
    let mut total: u64 = 0;
    loop {
        let n = read_block(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().to_vec(), total))
}

/// Buffers in flight in [`sha256_file_pipelined`]: one being hashed, one being
/// read. More doesn't help while the read is the slower side (as it is on
/// flash storage such as eMMC).
#[cfg(feature = "crypto")]
const HASH_PIPELINE_BUFFERS: usize = 2;

/// Double-buffered streaming hash: a scoped reader thread fills blocks in file
/// order and hands them over a channel; this thread hashes them in the order
/// received and hands each buffer back for reuse. The hasher sees exactly the
/// byte sequence `sha256_file_serial` sees, so the digest is the same. The
/// first read error is returned and ends both sides; nothing outlives the call.
#[cfg(feature = "crypto")]
fn sha256_file_pipelined(mut file: fs::File, block_size: usize) -> std::io::Result<(Vec<u8>, u64)> {
    use sha2::{Digest, Sha256};
    use std::sync::mpsc::sync_channel;

    std::thread::scope(|s| {
        let (full_tx, full_rx) =
            sync_channel::<std::io::Result<(Vec<u8>, usize)>>(HASH_PIPELINE_BUFFERS);
        let (free_tx, free_rx) = sync_channel::<Vec<u8>>(HASH_PIPELINE_BUFFERS);
        for _ in 0..HASH_PIPELINE_BUFFERS {
            free_tx
                .send(vec![0u8; block_size])
                .expect("free channel has room for every buffer");
        }

        std::thread::Builder::new()
            .name("ivd-hash-read".into())
            .spawn_scoped(s, move || {
                // Ends when the hasher hangs up (free_rx closed), at EOF or on
                // the first error. Dropping full_tx ends the hasher's loop.
                while let Ok(mut buf) = free_rx.recv() {
                    match read_block(&mut file, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if full_tx.send(Ok((buf, n))).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = full_tx.send(Err(e));
                            break;
                        }
                    }
                }
            })?;

        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        for block in full_rx.iter() {
            // On an error return, free_tx and full_rx drop here, which unblocks
            // the reader before the scope joins it.
            let (buf, n) = block?;
            hasher.update(&buf[..n]);
            total += n as u64;
            // Cannot block: at most HASH_PIPELINE_BUFFERS buffers exist. Err
            // only means the reader already finished.
            let _ = free_tx.send(buf);
        }
        Ok((hasher.finalize().to_vec(), total))
    })
}

/// Fill `buf` from `file`, returning the bytes read: `buf.len()` except at EOF
/// (fewer, 0 at EOF). Retries `Interrupted`; short reads are just continued.
#[cfg(feature = "crypto")]
fn read_block(file: &mut fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::io::Read;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(not(feature = "crypto"))]
fn sha256_file(_path: &Path, _block_size: usize) -> std::io::Result<(Vec<u8>, u64)> {
    panic!("hsm::ivd::sha256_file requires the `crypto` feature")
}

/// SHA-256 of `bytes` (whole-buffer). Test-only: production bank-file hashing
/// streams via `sha256_file`; this remains the reference digest the
/// streaming-equivalence test checks against.
#[cfg(all(test, feature = "crypto"))]
fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use super::*;

    fn write(p: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn temp_bank(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("hsm-ivd-test-{}", name));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// A non-trivial identity so round-trip tests prove every field
    /// survives encode → sign → decode unchanged.
    fn sample_identity() -> IvdIdentity {
        IvdIdentity {
            name: "Sumo VM1".into(),
            version: "1.2.0".into(),
            ecu_sw_number: "ECU-SW-001".into(),
            supplier_sw_number: "SUP-SW-VM1".into(),
            supplier_sw_version: "1.2.0".into(),
            spare_part_number: "VM1-SPARE-001".into(),
            odx_file_id: "ODX-VM1-V1".into(),
            system_name: "VM1-Linux".into(),
            programming_date: "20260604".into(),
            tester_serial: "SOVD-OTA".into(),
            release_version: Some("1.2.0-rc.1+build.7".into()),
        }
    }

    /// The streamed file hash must equal the whole-file digest at ANY block
    /// size — including a tiny block, a partial final block (length not a
    /// multiple of the block), a block equal to the file, a block larger than
    /// the file, and the empty file. This is the invariant the fast verify
    /// relies on.
    #[test]
    fn streamed_hash_matches_whole_file_at_any_block_size() {
        let dir = temp_bank("hash-stream");
        let path = dir.join("blob.bin");
        // 100_003 is prime-ish and a multiple of no test block size → the last
        // read is always a partial block.
        let data: Vec<u8> = (0..100_003u32).map(|i| (i % 251) as u8).collect();
        write(&path, &data);

        let reference = sha256(&data);
        for block in [1usize, 7, 4096, 65536, 100_003, 1_000_000] {
            let (digest, size) = sha256_file(&path, block).unwrap();
            assert_eq!(digest, reference, "digest differs at block_size={block}");
            assert_eq!(
                size,
                data.len() as u64,
                "size differs at block_size={block}"
            );
        }

        // Empty file → digest of zero bytes, size 0.
        let empty = dir.join("empty.bin");
        write(&empty, &[]);
        let (digest, size) = sha256_file(&empty, 4096).unwrap();
        assert_eq!(digest, sha256(&[]));
        assert_eq!(size, 0);
    }

    /// The double-buffered and the one-thread hash agree with the whole-file
    /// digest on the same file, at block sizes giving a partial last block, an
    /// exact fit, one block larger than the file, and on the empty file.
    /// `sha256_file` takes the pipelined path only above one block; this calls
    /// both directly.
    #[test]
    fn pipelined_and_serial_hash_agree() {
        let dir = temp_bank("hash-pipeline");
        let path = dir.join("blob.bin");
        // 3 MiB + 5: several blocks at 64 KiB / 1 MiB, a partial last one.
        let data: Vec<u8> = (0..(3 * 1024 * 1024 + 5u32))
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        write(&path, &data);
        let reference = sha256(&data);

        let open = || std::fs::File::open(&path).unwrap();
        for block in [4096usize, 65536, 1 << 20, data.len(), 8 << 20] {
            let (d, n) = sha256_file_pipelined(open(), block).unwrap();
            assert_eq!(d, reference, "pipelined digest at block_size={block}");
            assert_eq!(n, data.len() as u64);
            let (d, n) = sha256_file_serial(open(), block).unwrap();
            assert_eq!(d, reference, "serial digest at block_size={block}");
            assert_eq!(n, data.len() as u64);
        }

        let empty = dir.join("empty.bin");
        write(&empty, &[]);
        let f = std::fs::File::open(&empty).unwrap();
        assert_eq!(sha256_file_pipelined(f, 4096).unwrap(), (sha256(&[]), 0));
    }

    /// A read error comes back from the pipelined hash as an error, not as a
    /// digest over a truncated stream: read() on a directory fails.
    #[cfg(unix)]
    #[test]
    fn pipelined_hash_returns_read_error() {
        let dir = temp_bank("hash-pipeline-err");
        let f = std::fs::File::open(&dir).unwrap();
        assert!(sha256_file_pipelined(f, 4096).is_err());
    }

    /// Throughput of the one-thread vs the double-buffered file hash at several
    /// block sizes. Not pass/fail: on a dev box the page cache makes the read
    /// side nearly free. On the target, point it at a real bank image (larger
    /// than the block cache, so each pass reads the storage):
    /// `SUMO_IVD_BENCH_FILE=/path/to/bank/<image> <test-bin> --ignored --nocapture hash_throughput`.
    #[test]
    #[ignore]
    fn hash_throughput() {
        let path = match std::env::var_os("SUMO_IVD_BENCH_FILE") {
            Some(p) => PathBuf::from(p),
            None => {
                let p = temp_bank("hash-throughput").join("big.bin");
                write(&p, &vec![0x5Au8; 256 << 20]);
                p
            }
        };
        let buf = vec![0u8; 64 << 20];
        let mem = std::time::Instant::now();
        let _ = sha256(&buf);
        let mem_ms = mem.elapsed().as_millis().max(1);
        println!(
            "in-memory sha256: {} MB/s (sha2_hw={SHA2_HW_COMPILED})",
            (64u128 << 20) * 1000 / mem_ms / 1_000_000
        );
        type HashFn = fn(fs::File, usize) -> std::io::Result<(Vec<u8>, u64)>;
        let modes: [(&str, HashFn); 2] = [
            ("serial", sha256_file_serial),
            ("pipelined", sha256_file_pipelined),
        ];
        for block in [32 << 10, 64 << 10, 128 << 10, 256 << 10, 1 << 20, 4 << 20] {
            for (name, f) in modes {
                let t = std::time::Instant::now();
                let (_, n) = f(fs::File::open(&path).unwrap(), block).unwrap();
                let ms = t.elapsed().as_millis().max(1);
                println!(
                    "{name:>9} block={:>5}K: {n} B in {ms} ms = {} MB/s",
                    block >> 10,
                    n as u128 * 1000 / ms / 1_000_000
                );
            }
        }
    }

    #[test]
    fn build_manifest_lists_files_sorted_and_skips_ivd_files() {
        let bank = temp_bank("list");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), b"rootfs");
        write(&bank.join("nested/qvm.conf"), b"qvm-conf");
        // Existing IVD-owned files should be skipped.
        write(&bank.join(IVD_MANIFEST_FILE), b"stale manifest");
        write(&bank.join(IVD_SIGNATURE_FILE), b"stale sig");

        let m = build_manifest(&bank, 1, sample_identity()).unwrap();
        let paths: Vec<&str> = m.files.iter().map(|f| f.relative_path.as_str()).collect();
        assert_eq!(paths, vec!["kernel", "nested/qvm.conf", "rootfs.img"]);
        assert_eq!(m.files[0].size, b"kernel bytes".len() as u64);
        assert_eq!(m.gen, 1);

        let _ = std::fs::remove_dir_all(&bank);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let bank = temp_bank("roundtrip");
        write(&bank.join("a"), b"alpha");
        write(&bank.join("b"), b"beta");
        let m = build_manifest(&bank, 42, sample_identity()).unwrap();
        let bytes = encode_manifest(&m).unwrap();
        let back = decode_manifest(&bytes).unwrap();
        assert_eq!(back.files.len(), 2);
        assert_eq!(back.gen, 42);
        let _ = std::fs::remove_dir_all(&bank);
    }

    /// A minimal [`HsmCryptoProvider`](crate::HsmCryptoProvider) for the IVD
    /// sign/verify tests: one in-memory EC-P256 key, real DER ECDSA
    /// `sign`/`verify` (the only two ops `sign_bank_crypto` /
    /// `verify_bank_crypto` call), everything else `NotSupported`. Stands in for
    /// the dev/test `SimHsm` here so `hsm` keeps its IVD round-trip coverage
    /// without depending on the (relocated, non-production) `hsm-sim-backend` —
    /// which would be a dependency cycle.
    struct MockIvdHsm {
        signing: p256::ecdsa::SigningKey,
    }

    impl crate::HsmCryptoProvider for MockIvdHsm {
        fn sign(&self, _handle: crate::KeyHandle, data: &[u8]) -> Result<Vec<u8>, crate::HsmError> {
            use ecdsa::signature::Signer;
            let sig: ecdsa::der::Signature<p256::NistP256> = self.signing.sign(data);
            Ok(sig.to_bytes().to_vec())
        }
        fn verify(
            &self,
            _handle: crate::KeyHandle,
            data: &[u8],
            signature: &[u8],
        ) -> Result<bool, crate::HsmError> {
            use ecdsa::signature::Verifier;
            let sig = ecdsa::der::Signature::<p256::NistP256>::from_bytes(signature)
                .map_err(|e| crate::HsmError::CryptoError(format!("bad signature: {e}")))?;
            Ok(self.signing.verifying_key().verify(data, &sig).is_ok())
        }
        fn encrypt(&self, _h: crate::KeyHandle, _p: &[u8]) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported("MockIvdHsm::encrypt".into()))
        }
        fn decrypt(&self, _h: crate::KeyHandle, _c: &[u8]) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported("MockIvdHsm::decrypt".into()))
        }
        fn mac_generate(
            &self,
            _h: crate::KeyHandle,
            _d: &[u8],
        ) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported(
                "MockIvdHsm::mac_generate".into(),
            ))
        }
        fn mac_verify(
            &self,
            _h: crate::KeyHandle,
            _d: &[u8],
            _m: &[u8],
        ) -> Result<bool, crate::HsmError> {
            Err(crate::HsmError::NotSupported(
                "MockIvdHsm::mac_verify".into(),
            ))
        }
        fn derive(
            &self,
            _h: crate::KeyHandle,
            _c: &[u8],
            _l: usize,
        ) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported("MockIvdHsm::derive".into()))
        }
        fn random(&self, _l: usize) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported("MockIvdHsm::random".into()))
        }
        fn get_certificate_der(&self, _h: crate::KeyHandle) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported(
                "MockIvdHsm::get_certificate_der".into(),
            ))
        }
        fn get_public_key_der(&self, _h: crate::KeyHandle) -> Result<Vec<u8>, crate::HsmError> {
            Err(crate::HsmError::NotSupported(
                "MockIvdHsm::get_public_key_der".into(),
            ))
        }
        fn get_slot_info(&self, _h: crate::KeyHandle) -> Result<crate::SlotInfo, crate::HsmError> {
            Err(crate::HsmError::NotSupported(
                "MockIvdHsm::get_slot_info".into(),
            ))
        }
    }

    /// IVD sign/verify tests need only an `HsmCryptoProvider` with a working
    /// `sign`/`verify`. The returned `PathBuf` is a throwaway temp dir kept for
    /// call-site symmetry (the tests clean it up); the mock holds its key in
    /// memory, so nothing is written there.
    fn provisioned_sim(name: &str) -> (MockIvdHsm, PathBuf) {
        let keystore = std::env::temp_dir().join(format!("hsm-ivd-keystore-{}", name));
        let _ = std::fs::remove_dir_all(&keystore);
        std::fs::create_dir_all(&keystore).unwrap();
        let signing = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        (MockIvdHsm { signing }, keystore)
    }

    #[test]
    fn sign_then_verify_roundtrips() {
        let bank = temp_bank("sign-verify");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), &vec![0xAB; 4096]);
        write(&bank.join("nested/qvm.conf"), b"cmdline foo=bar");

        let (hsm, keystore) = provisioned_sim("sign-verify");
        let manifest = sign_bank_crypto(&hsm, &bank, 7, sample_identity()).unwrap();
        assert_eq!(manifest.files.len(), 3);
        assert_eq!(manifest.gen, 7);
        assert!(bank.join(IVD_MANIFEST_FILE).exists());
        assert!(bank.join(IVD_SIGNATURE_FILE).exists());

        let pins = VerifyPins {
            expected_install_gen: Some(7),
            min_committed_gen: Some(7),
        };
        let back = verify_bank_crypto(&hsm, &bank, pins).unwrap();
        assert_eq!(back.gen, 7);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// `sign_bank_crypto` / `verify_bank_crypto` take `&dyn HsmCryptoProvider`;
    /// a SimHsm (coerced to that trait object) signs then verifies through them,
    /// proving the sign→verify round-trip over the crypto entry points.
    #[test]
    fn sign_then_verify_roundtrips_crypto_variant() {
        let bank = temp_bank("sign-verify-crypto");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), &vec![0xCD; 4096]);

        let (hsm, keystore) = provisioned_sim("sign-verify-crypto");
        // &SimHsm coerces to &dyn HsmCryptoProvider here.
        let crypto: &dyn HsmCryptoProvider = &hsm;
        let manifest = sign_bank_crypto(crypto, &bank, 9, sample_identity()).unwrap();
        assert_eq!(manifest.gen, 9);
        assert!(bank.join(IVD_MANIFEST_FILE).exists());

        let pins = VerifyPins {
            expected_install_gen: Some(9),
            min_committed_gen: Some(9),
        };
        // Signed via the crypto variant → verifiable via the crypto variant.
        let back = verify_bank_crypto(crypto, &bank, pins).unwrap();
        assert_eq!(back.gen, 9);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn verify_rejects_tampered_file() {
        let bank = temp_bank("tamper");
        // 15-byte original; tamper to a different 15-byte content so
        // SizeMismatch doesn't fire first and we exercise the hash
        // comparison specifically.
        write(&bank.join("kernel"), b"original kernel");

        let (hsm, keystore) = provisioned_sim("tamper");
        sign_bank_crypto(&hsm, &bank, 1, sample_identity()).unwrap();

        std::fs::write(bank.join("kernel"), b"tampered kernel").unwrap();

        match verify_bank_crypto(&hsm, &bank, VerifyPins::default()) {
            Err(IvdError::HashMismatch { path, .. }) => assert_eq!(path, "kernel"),
            other => panic!("expected HashMismatch, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn verify_rejects_unexpected_extra_file() {
        let bank = temp_bank("extra");
        write(&bank.join("kernel"), b"k");

        let (hsm, keystore) = provisioned_sim("extra");
        sign_bank_crypto(&hsm, &bank, 1, sample_identity()).unwrap();

        // Drop an extra file AFTER signing — bank shouldn't have
        // anything the manifest didn't authorize.
        std::fs::write(bank.join("evil-file"), b"unauthorised").unwrap();

        match verify_bank_crypto(&hsm, &bank, VerifyPins::default()) {
            Err(IvdError::UnexpectedFile(p)) => assert_eq!(p, "evil-file"),
            other => panic!("expected UnexpectedFile, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn verify_rejects_gen_mismatch() {
        let bank = temp_bank("genmm");
        write(&bank.join("f"), b"x");

        let (hsm, keystore) = provisioned_sim("genmm");
        sign_bank_crypto(&hsm, &bank, 5, sample_identity()).unwrap();

        // NV says this slot should have gen=6 (e.g. someone swapped
        // a gen=5 manifest into a slot the device installed gen=6 to)
        let pins = VerifyPins {
            expected_install_gen: Some(6),
            ..Default::default()
        };
        match verify_bank_crypto(&hsm, &bank, pins) {
            Err(IvdError::GenMismatch { expected, claimed }) => {
                assert_eq!(expected, 6);
                assert_eq!(claimed, 5);
            }
            other => panic!("expected GenMismatch, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn verify_rejects_gen_below_floor() {
        let bank = temp_bank("genfloor");
        write(&bank.join("f"), b"x");

        let (hsm, keystore) = provisioned_sim("genfloor");
        // Sign at gen=3
        sign_bank_crypto(&hsm, &bank, 3, sample_identity()).unwrap();

        // Run-floor says we've committed gen=5 elsewhere — refuse.
        let pins = VerifyPins {
            min_committed_gen: Some(5),
            ..Default::default()
        };
        match verify_bank_crypto(&hsm, &bank, pins) {
            Err(IvdError::GenBelowFloor { manifest, floor }) => {
                assert_eq!(manifest, 3);
                assert_eq!(floor, 5);
            }
            other => panic!("expected GenBelowFloor, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn verify_accepts_trial_gen_above_floor() {
        // Models the trial-mode case: committed bank at gen=5, trial
        // bank at gen=6. Floor is 5; trial bank verifies fine.
        let bank = temp_bank("trial");
        write(&bank.join("f"), b"trial-bank");

        let (hsm, keystore) = provisioned_sim("trial");
        sign_bank_crypto(&hsm, &bank, 6, sample_identity()).unwrap();

        let pins = VerifyPins {
            expected_install_gen: Some(6),
            min_committed_gen: Some(5),
        };
        let back = verify_bank_crypto(&hsm, &bank, pins).unwrap();
        assert_eq!(back.gen, 6);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// A bank signed at gen 5 with a rename staged beside it: same files, same
    /// gen, a new identity and update id.
    fn bank_with_staged_rename(name: &str) -> (MockIvdHsm, PathBuf, PathBuf) {
        let bank = temp_bank(name);
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), &[0x5A; 512]);
        let (hsm, keystore) = provisioned_sim(name);
        sign_bank_crypto_at(
            &hsm,
            &bank,
            5,
            sample_identity(),
            Some("boot-1"),
            Some("u1"),
        )
        .unwrap();
        let staged = sign_staged_crypto(&hsm, &bank, renamed_identity(), Some("u2")).unwrap();
        assert_eq!(staged.gen, 5);
        assert_eq!(staged.install_boot_id.as_deref(), Some("boot-1"));
        assert_eq!(staged.update_id.as_deref(), Some("u2"));
        (hsm, bank, keystore)
    }

    fn renamed_identity() -> IvdIdentity {
        IvdIdentity {
            name: "renamed".into(),
            release_version: Some("2.0.0".into()),
            ..sample_identity()
        }
    }

    /// The launch gate with both pins as NV holds them for a committed bank at
    /// gen 5 — the same before, during and after a rename.
    fn gate(hsm: &MockIvdHsm, bank: &Path) -> Result<IvdManifest, IvdError> {
        verify_bank_crypto(
            hsm,
            bank,
            VerifyPins {
                expected_install_gen: Some(5),
                min_committed_gen: Some(5),
            },
        )
    }

    /// Every state a stage, commit or rollback can be cut in verifies through
    /// the launch gate with both pins, as the old identity until the first
    /// commit rename and as the new one from then on; the report-only read
    /// agrees.
    #[test]
    fn every_cut_of_a_staged_rename_passes_the_launch_gate() {
        let (hsm, bank, keystore) = bank_with_staged_rename("staged-cuts");
        let name_of = |b: &Path| gate(&hsm, b).map(|m| m.identity.name);
        let reported = |b: &Path| read_manifest_unverified(b).unwrap().manifest.identity.name;
        let old = sample_identity().name;

        // Staged: the live pair still rules, the staged pair reads back.
        assert_eq!(name_of(&bank).unwrap(), old);
        assert_eq!(reported(&bank), old);
        let staged = read_staged_manifest_unverified(&bank).unwrap().unwrap();
        assert_eq!(staged.manifest.identity, renamed_identity());

        // A stage cut after its manifest (or a rollback cut after removing the
        // signature): not staged, the live pair rules.
        let cut = temp_bank("staged-cuts-torn");
        for f in [
            "kernel",
            "rootfs.img",
            IVD_MANIFEST_FILE,
            IVD_SIGNATURE_FILE,
        ] {
            std::fs::copy(bank.join(f), cut.join(f)).unwrap();
        }
        std::fs::copy(
            bank.join(IVD_STAGED_MANIFEST_FILE),
            cut.join(IVD_STAGED_MANIFEST_FILE),
        )
        .unwrap();
        assert_eq!(name_of(&cut).unwrap(), old);
        assert!(read_staged_manifest_unverified(&cut).unwrap().is_none());
        assert!(!commit_staged(&cut).unwrap(), "nothing staged to commit");
        assert!(discard_staged(&cut).unwrap());
        assert_eq!(name_of(&cut).unwrap(), old);

        // A commit cut between its renames: the new manifest pairs with the
        // staged signature.
        std::fs::rename(
            bank.join(IVD_STAGED_MANIFEST_FILE),
            bank.join(IVD_MANIFEST_FILE),
        )
        .unwrap();
        assert_eq!(name_of(&bank).unwrap(), "renamed");
        assert_eq!(reported(&bank), "renamed");
        assert!(read_staged_manifest_unverified(&bank).unwrap().is_none());

        // Finished: the new live pair, nothing staged.
        assert!(finish_interrupted_commit(&bank).unwrap());
        assert!(!bank.join(IVD_STAGED_SIGNATURE_FILE).exists());
        assert_eq!(name_of(&bank).unwrap(), "renamed");
        assert_eq!(reported(&bank), "renamed");

        for d in [&bank, &cut, &keystore] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// `commit_staged` in one go and `discard_staged` leave a live pair the
    /// gate accepts: the new identity, resp. the old one, and no staged file.
    #[test]
    fn commit_and_discard_of_a_staged_rename() {
        let (hsm, bank, keystore) = bank_with_staged_rename("staged-commit");
        assert!(commit_staged(&bank).unwrap());
        assert_eq!(gate(&hsm, &bank).unwrap().identity, renamed_identity());
        assert!(!bank.join(IVD_STAGED_MANIFEST_FILE).exists());
        assert!(!bank.join(IVD_STAGED_SIGNATURE_FILE).exists());
        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);

        let (hsm, bank, keystore) = bank_with_staged_rename("staged-discard");
        let live_before = std::fs::read(bank.join(IVD_MANIFEST_FILE)).unwrap();
        assert!(discard_staged(&bank).unwrap());
        assert_eq!(gate(&hsm, &bank).unwrap().identity, sample_identity());
        assert_eq!(
            std::fs::read(bank.join(IVD_MANIFEST_FILE)).unwrap(),
            live_before
        );
        assert!(!bank.join(IVD_STAGED_MANIFEST_FILE).exists());
        assert!(!bank.join(IVD_STAGED_SIGNATURE_FILE).exists());
        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn manifest_digest_is_the_sha256_of_the_file_bytes() {
        let (_hsm, bank, keystore) = bank_with_staged_rename("manifest-digest");
        let live = std::fs::read(bank.join(IVD_MANIFEST_FILE)).unwrap();
        let (size, digest) = manifest_digest(&bank).unwrap();
        assert_eq!(size, live.len() as u64);
        assert_eq!(digest.to_vec(), sha256(&live));

        let staged = std::fs::read(bank.join(IVD_STAGED_MANIFEST_FILE)).unwrap();
        let (size, digest) = staged_manifest_digest(&bank).unwrap().unwrap();
        assert_eq!(size, staged.len() as u64);
        assert_eq!(digest.to_vec(), sha256(&staged));
        assert_ne!(staged, live);

        let empty = temp_bank("manifest-digest-absent");
        assert!(
            matches!(manifest_digest(&empty), Err(IvdError::Io(e, _)) if e.kind() == std::io::ErrorKind::NotFound)
        );
        for d in [&bank, &empty, &keystore] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A staged manifest without its signature (a stage or rollback cut) and
    /// a staged signature alone (a commit cut between its renames) are no
    /// staged manifest.
    #[test]
    fn staged_manifest_digest_is_none_for_a_cut_stage() {
        let (_hsm, bank, keystore) = bank_with_staged_rename("staged-digest-cut");
        std::fs::remove_file(bank.join(IVD_STAGED_SIGNATURE_FILE)).unwrap();
        assert!(staged_manifest_digest(&bank).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);

        let (_hsm, bank, keystore) = bank_with_staged_rename("staged-digest-cut-commit");
        std::fs::rename(
            bank.join(IVD_STAGED_MANIFEST_FILE),
            bank.join(IVD_MANIFEST_FILE),
        )
        .unwrap();
        assert!(staged_manifest_digest(&bank).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// The cut-commit state makes nothing verify that would not otherwise: a
    /// staged signature that is not the device's signature over the live
    /// manifest fails the gate closed — garbage, a signature over another
    /// manifest, or the live manifest's own pair swapped in by name.
    #[test]
    fn a_foreign_staged_signature_fails_the_gate_closed() {
        let (hsm, bank, keystore) = bank_with_staged_rename("staged-foreign");
        std::fs::remove_file(bank.join(IVD_STAGED_MANIFEST_FILE)).unwrap();
        // Staged signature over the RENAMED manifest, live manifest still old.
        assert!(matches!(gate(&hsm, &bank), Err(IvdError::SignatureInvalid)));
        std::fs::write(bank.join(IVD_STAGED_SIGNATURE_FILE), b"garbage").unwrap();
        assert!(gate(&hsm, &bank).is_err());
        // Another key's signature over the very live manifest bytes.
        let (other, other_keystore) = provisioned_sim("staged-foreign-other");
        let live = std::fs::read(bank.join(IVD_MANIFEST_FILE)).unwrap();
        let foreign = other.sign(KeyRole::IvdSigning.handle(), &live).unwrap();
        std::fs::write(bank.join(IVD_STAGED_SIGNATURE_FILE), foreign).unwrap();
        assert!(matches!(gate(&hsm, &bank), Err(IvdError::SignatureInvalid)));
        for d in [&bank, &keystore, &other_keystore] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// The staged pair and its temp files are records, not content: the walk
    /// skips them, so a bank with a staged pair holds no unexpected file.
    #[test]
    fn build_manifest_skips_the_staged_pair() {
        let bank = temp_bank("list-staged");
        write(&bank.join("kernel"), b"kernel bytes");
        for f in [
            IVD_STAGED_MANIFEST_FILE,
            IVD_STAGED_SIGNATURE_FILE,
            IVD_STAGED_MANIFEST_TMP,
            IVD_STAGED_SIGNATURE_TMP,
        ] {
            write(&bank.join(f), b"x");
        }
        let m = build_manifest(&bank, 1, sample_identity()).unwrap();
        let paths: Vec<&str> = m.files.iter().map(|f| f.relative_path.as_str()).collect();
        assert_eq!(paths, vec!["kernel"]);
        let _ = std::fs::remove_dir_all(&bank);
    }

    /// `sign_bank_with_files` skips the dir walk. Mimics the OTA
    /// streaming path: caller computed hashes during write, passes
    /// them in; verifier later re-reads the same files and finds the
    /// hashes match.
    #[test]
    fn sign_with_precomputed_files_roundtrips() {
        let bank = temp_bank("sign-with-files");
        // Write the files on disk so verify can re-hash them later.
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), b"rootfs bytes");

        // Pre-compute the same hashes the streaming pipeline would
        // emit. (In production these come from process_raw_payload's
        // [u8; 32] return; here we hash by hand.)
        let kernel_bytes = b"kernel bytes".to_vec();
        let rootfs_bytes = b"rootfs bytes".to_vec();
        let kernel_hash = sha256(&kernel_bytes);
        let rootfs_hash = sha256(&rootfs_bytes);
        // Intentionally pass un-sorted; build_manifest_from_files sorts.
        let files = vec![
            IvdFile {
                relative_path: "rootfs.img".into(),
                sha256: rootfs_hash,
                size: rootfs_bytes.len() as u64,
            },
            IvdFile {
                relative_path: "kernel".into(),
                sha256: kernel_hash,
                size: kernel_bytes.len() as u64,
            },
        ];

        let (hsm, keystore) = provisioned_sim("sign-with-files");
        let manifest =
            sign_bank_with_files_crypto(&hsm, &bank, 42, sample_identity(), files, None).unwrap();
        assert_eq!(manifest.gen, 42);
        assert_eq!(manifest.files.len(), 2);
        // Sorted result.
        assert_eq!(manifest.files[0].relative_path, "kernel");
        assert_eq!(manifest.files[1].relative_path, "rootfs.img");
        assert!(bank.join(IVD_MANIFEST_FILE).exists());
        assert!(bank.join(IVD_SIGNATURE_FILE).exists());

        // Verifier re-reads from disk and checks the manifest's
        // claims — proving the streaming-derived hashes are
        // interchangeable with dir-walk-derived ones.
        let pins = VerifyPins {
            expected_install_gen: Some(42),
            min_committed_gen: Some(42),
        };
        let back = verify_bank_crypto(&hsm, &bank, pins).unwrap();
        assert_eq!(back.gen, 42);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn identity_survives_encode_decode_roundtrip() {
        let bank = temp_bank("identity-roundtrip");
        write(&bank.join("kernel"), b"k");
        let m = build_manifest(&bank, 9, sample_identity()).unwrap();
        let bytes = encode_manifest(&m).unwrap();
        let back = decode_manifest(&bytes).unwrap();
        assert_eq!(back.ivd_version, IVD_MANIFEST_VERSION);
        assert_eq!(back.identity, sample_identity());
        let _ = std::fs::remove_dir_all(&bank);
    }

    #[test]
    fn read_manifest_unverified_reports_without_hsm_even_with_bad_signature() {
        let bank = temp_bank("read-manifest-unverified");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), &[0xCD; 64]);

        let (hsm, keystore) = provisioned_sim("read-manifest-unverified");
        sign_bank_crypto(&hsm, &bank, 9, sample_identity()).unwrap();

        // Baseline: report-only read decodes the manifest + hands back the
        // exact on-disk bytes + signature. Takes no HSM.
        let vm = read_manifest_unverified(&bank).unwrap();
        assert_eq!(vm.manifest.gen, 9);
        assert_eq!(vm.manifest.identity, sample_identity());
        assert_eq!(
            vm.manifest_bytes,
            std::fs::read(bank.join(IVD_MANIFEST_FILE)).unwrap()
        );
        assert_eq!(
            vm.signature,
            std::fs::read(bank.join(IVD_SIGNATURE_FILE)).unwrap()
        );

        // Tamper a byte: still structurally decodable, and the report-only read
        // still reports it, surfacing the raw (tampered) bytes for the
        // caller/client to verify independently. (The strict signature gate is
        // `verify_bank_crypto`, exercised elsewhere.)
        let mpath = bank.join(IVD_MANIFEST_FILE);
        let mut bytes = std::fs::read(&mpath).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&mpath, &bytes).unwrap();
        let vm = read_manifest_unverified(&bank).unwrap();
        assert_eq!(
            vm.manifest_bytes, bytes,
            "served bytes are the on-disk bytes"
        );

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// The manifest as encoded before `install_boot_id` existed: keys 0..5, no
    /// key "6".
    #[derive(Serialize)]
    struct ManifestWithoutBootId {
        #[serde(rename = "0")]
        ivd_version: u64,
        #[serde(rename = "2")]
        signed_at_unix: u64,
        #[serde(rename = "3")]
        files: Vec<IvdFile>,
        #[serde(rename = "4")]
        gen: u64,
        #[serde(rename = "5")]
        identity: IvdIdentity,
    }

    #[test]
    fn manifest_without_install_boot_id_decodes_as_none_and_encodes_unchanged() {
        let old = ManifestWithoutBootId {
            ivd_version: IVD_MANIFEST_VERSION,
            signed_at_unix: 7,
            files: Vec::new(),
            gen: 3,
            identity: sample_identity(),
        };
        let mut old_bytes = Vec::new();
        ciborium::into_writer(&old, &mut old_bytes).unwrap();

        let back = decode_manifest(&old_bytes).unwrap();
        assert_eq!(back.install_boot_id, None);
        assert_eq!(back.gen, 3);
        // An absent field encodes byte-identically to the old layout.
        assert_eq!(encode_manifest(&back).unwrap(), old_bytes);
    }

    #[test]
    fn manifest_install_boot_id_roundtrips() {
        let mut m = build_manifest_from_files(Vec::new(), 4, sample_identity());
        m.install_boot_id = Some("boot-a".into());
        let back = decode_manifest(&encode_manifest(&m).unwrap()).unwrap();
        assert_eq!(back.install_boot_id.as_deref(), Some("boot-a"));
        assert_eq!(back.ivd_version, IVD_MANIFEST_VERSION);
    }

    /// The identity as encoded before `release_version` existed: keys 0..9, no
    /// key "10". Deserialize too, to stand for a decoder that predates it.
    #[derive(Serialize, serde::Deserialize, Debug, PartialEq)]
    struct IdentityWithoutReleaseVersion {
        #[serde(rename = "0")]
        name: String,
        #[serde(rename = "1")]
        version: String,
        #[serde(rename = "2")]
        ecu_sw_number: String,
        #[serde(rename = "3")]
        supplier_sw_number: String,
        #[serde(rename = "4")]
        supplier_sw_version: String,
        #[serde(rename = "5")]
        spare_part_number: String,
        #[serde(rename = "6")]
        odx_file_id: String,
        #[serde(rename = "7")]
        system_name: String,
        #[serde(rename = "8")]
        programming_date: String,
        #[serde(rename = "9")]
        tester_serial: String,
    }

    fn identity_without_release_version() -> IdentityWithoutReleaseVersion {
        let id = sample_identity();
        IdentityWithoutReleaseVersion {
            name: id.name,
            version: id.version,
            ecu_sw_number: id.ecu_sw_number,
            supplier_sw_number: id.supplier_sw_number,
            supplier_sw_version: id.supplier_sw_version,
            spare_part_number: id.spare_part_number,
            odx_file_id: id.odx_file_id,
            system_name: id.system_name,
            programming_date: id.programming_date,
            tester_serial: id.tester_serial,
        }
    }

    #[test]
    fn identity_without_release_version_decodes_as_none_and_encodes_unchanged() {
        let mut old_bytes = Vec::new();
        ciborium::into_writer(&identity_without_release_version(), &mut old_bytes).unwrap();

        let back: IvdIdentity = ciborium::from_reader(old_bytes.as_slice()).unwrap();
        assert_eq!(back.release_version, None);
        assert_eq!(back.version, "1.2.0");
        let mut again = Vec::new();
        ciborium::into_writer(&back, &mut again).unwrap();
        assert_eq!(again, old_bytes);
    }

    #[test]
    fn identity_release_version_roundtrips_whole_and_an_older_decoder_ignores_it() {
        let m = build_manifest_from_files(Vec::new(), 4, sample_identity());
        let bytes = encode_manifest(&m).unwrap();
        let back = decode_manifest(&bytes).unwrap();
        assert_eq!(
            back.identity.release_version.as_deref(),
            Some("1.2.0-rc.1+build.7")
        );

        let mut id_bytes = Vec::new();
        ciborium::into_writer(&m.identity, &mut id_bytes).unwrap();
        let older: IdentityWithoutReleaseVersion =
            ciborium::from_reader(id_bytes.as_slice()).unwrap();
        assert_eq!(older, identity_without_release_version());
    }

    /// The decoder ignores an identity key it does not know, as a decoder that
    /// predates key 10 ignores key 10.
    #[test]
    fn manifest_with_an_unknown_identity_key_decodes() {
        let m = build_manifest_from_files(Vec::new(), 4, sample_identity());
        let mut value: ciborium::Value =
            ciborium::from_reader(encode_manifest(&m).unwrap().as_slice()).unwrap();
        let identity = value
            .as_map_mut()
            .unwrap()
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("5"))
            .map(|(_, v)| v)
            .unwrap();
        identity
            .as_map_mut()
            .unwrap()
            .push(("11".into(), "unknown".into()));
        let mut bytes = Vec::new();
        ciborium::into_writer(&value, &mut bytes).unwrap();

        let back = decode_manifest(&bytes).unwrap();
        assert_eq!(back.identity, m.identity);
    }

    /// The manifest as encoded before `update_id` existed: keys 0..6, no key
    /// "7".
    #[derive(Serialize)]
    struct ManifestWithoutUpdateId {
        #[serde(rename = "0")]
        ivd_version: u64,
        #[serde(rename = "2")]
        signed_at_unix: u64,
        #[serde(rename = "3")]
        files: Vec<IvdFile>,
        #[serde(rename = "4")]
        gen: u64,
        #[serde(rename = "5")]
        identity: IvdIdentity,
        #[serde(rename = "6")]
        install_boot_id: String,
    }

    #[test]
    fn manifest_without_update_id_decodes_as_none_and_encodes_unchanged() {
        let old = ManifestWithoutUpdateId {
            ivd_version: IVD_MANIFEST_VERSION,
            signed_at_unix: 7,
            files: Vec::new(),
            gen: 3,
            identity: sample_identity(),
            install_boot_id: "boot-a".into(),
        };
        let mut old_bytes = Vec::new();
        ciborium::into_writer(&old, &mut old_bytes).unwrap();

        let back = decode_manifest(&old_bytes).unwrap();
        assert_eq!(back.update_id, None);
        assert_eq!(back.install_boot_id.as_deref(), Some("boot-a"));
        // An absent field encodes byte-identically to the old layout.
        assert_eq!(encode_manifest(&back).unwrap(), old_bytes);
    }

    #[test]
    fn sign_bank_crypto_at_records_update_id() {
        let bank = temp_bank("sign-at-update-id");
        write(&bank.join("kernel"), b"kernel bytes");
        let (hsm, keystore) = provisioned_sim("sign-at-update-id");

        sign_bank_crypto_at(&hsm, &bank, 2, sample_identity(), None, Some("upd-1")).unwrap();
        let vm = read_manifest_unverified(&bank).unwrap();
        assert_eq!(vm.manifest.update_id.as_deref(), Some("upd-1"));
        verify_bank_crypto(&hsm, &bank, VerifyPins::default()).unwrap();

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn sign_bank_crypto_at_records_install_boot_id() {
        let bank = temp_bank("sign-at-boot-id");
        write(&bank.join("kernel"), b"kernel bytes");
        let (hsm, keystore) = provisioned_sim("sign-at-boot-id");

        sign_bank_crypto_at(&hsm, &bank, 2, sample_identity(), Some("boot-a"), None).unwrap();
        let vm = read_manifest_unverified(&bank).unwrap();
        assert_eq!(vm.manifest.install_boot_id.as_deref(), Some("boot-a"));
        verify_bank_crypto(&hsm, &bank, VerifyPins::default()).unwrap();

        // The old name records no boot id.
        sign_bank_crypto(&hsm, &bank, 3, sample_identity()).unwrap();
        let vm = read_manifest_unverified(&bank).unwrap();
        assert_eq!(vm.manifest.install_boot_id, None);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    #[test]
    fn read_manifest_unverified_absent_is_io_not_found() {
        let bank = temp_bank("read-manifest-unverified-absent");
        // No sign_bank → no manifest/signature files on disk.
        match read_manifest_unverified(&bank) {
            Err(IvdError::Io(e, _)) if e.kind() == std::io::ErrorKind::NotFound => {}
            other => panic!("expected Io(NotFound), got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&bank);
    }

    /// The sentinel written into a bank dir that does not exist yet: the writer
    /// creates it holding the IVD pair and nothing else, the record reads back
    /// verified as the sentinel, and the full verify — pins satisfied —
    /// short-circuits to `AdminDisabled`.
    #[test]
    fn disabled_record_signs_and_verify_short_circuits_as_admin_disabled() {
        let root = temp_bank("disabled-sentinel");
        let bank = root.join("bank_a");
        let (hsm, keystore) = provisioned_sim("disabled-sentinel");

        let m = sign_disabled_record_crypto(&hsm, &bank, 4, sample_identity()).unwrap();
        assert!(is_disabled_manifest(&m));
        assert_eq!(m.identity, sample_identity());
        let mut entries: Vec<String> = std::fs::read_dir(&bank)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, vec![IVD_MANIFEST_FILE, IVD_SIGNATURE_FILE]);

        let back = read_manifest_verified(&hsm, &bank).unwrap();
        assert!(is_disabled_manifest(&back));
        assert_eq!(back.gen, 4);

        let pins = VerifyPins {
            expected_install_gen: Some(4),
            min_committed_gen: Some(4),
        };
        match verify_bank_crypto(&hsm, &bank, pins) {
            Err(IvdError::AdminDisabled { gen }) => assert_eq!(gen, 4),
            other => panic!("expected AdminDisabled, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// The real flow: a sealed bank is disabled in place. Its images stay on
    /// disk beside the sentinel, and verify reports the disable — the file scan
    /// that would flag them as unexpected never runs.
    #[test]
    fn sentinel_on_populated_bank_is_admin_disabled_not_unexpected_file() {
        let bank = temp_bank("disabled-populated");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), &[0xAB; 4096]);
        let (hsm, keystore) = provisioned_sim("disabled-populated");
        sign_bank_crypto(&hsm, &bank, 6, sample_identity()).unwrap();

        sign_disabled_record_crypto(&hsm, &bank, 7, sample_identity()).unwrap();
        // The writer replaced the IVD pair and touched nothing else.
        assert_eq!(std::fs::read(bank.join("kernel")).unwrap(), b"kernel bytes");
        assert!(bank.join("rootfs.img").exists());

        let pins = VerifyPins {
            expected_install_gen: Some(7),
            min_committed_gen: Some(6),
        };
        match verify_bank_crypto(&hsm, &bank, pins) {
            Err(IvdError::AdminDisabled { gen }) => assert_eq!(gen, 7),
            other => panic!("expected AdminDisabled, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// The pins run BEFORE the sentinel check: a sentinel in a slot whose NV
    /// install-gen differs, or below the committed floor, still fails as the
    /// swap / rollback it is.
    #[test]
    fn sentinel_with_wrong_gen_is_gen_mismatch() {
        let bank = temp_bank("disabled-wrong-gen");
        let (hsm, keystore) = provisioned_sim("disabled-wrong-gen");
        sign_disabled_record_crypto(&hsm, &bank, 5, sample_identity()).unwrap();

        let pins = VerifyPins {
            expected_install_gen: Some(6),
            ..Default::default()
        };
        match verify_bank_crypto(&hsm, &bank, pins) {
            Err(IvdError::GenMismatch { expected, claimed }) => {
                assert_eq!(expected, 6);
                assert_eq!(claimed, 5);
            }
            other => panic!("expected GenMismatch, got {other:?}"),
        }

        let pins = VerifyPins {
            min_committed_gen: Some(6),
            ..Default::default()
        };
        match verify_bank_crypto(&hsm, &bank, pins) {
            Err(IvdError::GenBelowFloor { manifest, floor }) => {
                assert_eq!(manifest, 5);
                assert_eq!(floor, 6);
            }
            other => panic!("expected GenBelowFloor, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// A REAL empty file at the sentinel path hashes to SHA-256(""), never the
    /// all-zero digest: it is an ordinary inventory entry, and a bank holding
    /// one verifies as an ordinary bank.
    #[test]
    fn empty_real_file_is_not_a_sentinel() {
        let entry = IvdFile {
            relative_path: IVD_DISABLED_RECORD_PATH.into(),
            sha256: sha256(&[]),
            size: 0,
        };
        assert!(!is_disabled_record(&entry));
        let m = build_manifest_from_files(vec![entry], 1, IvdIdentity::default());
        assert!(!is_disabled_manifest(&m));

        let bank = temp_bank("disabled-empty-real-file");
        write(&bank.join(IVD_DISABLED_RECORD_PATH), &[]);
        let (hsm, keystore) = provisioned_sim("disabled-empty-real-file");
        let m = sign_bank_crypto(&hsm, &bank, 2, sample_identity()).unwrap();
        assert!(!is_disabled_manifest(&m));
        let pins = VerifyPins {
            expected_install_gen: Some(2),
            min_committed_gen: Some(2),
        };
        assert_eq!(verify_bank_crypto(&hsm, &bank, pins).unwrap().gen, 2);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// Only a full-length all-zero digest is the sentinel: an entry at the
    /// sentinel path with an empty or short digest is not. (component-mgr's
    /// `read_installed` zero-pads short digests to 32 bytes — why nothing may
    /// gate on its copy.)
    #[test]
    fn short_digest_is_not_a_sentinel() {
        let empty = IvdFile {
            relative_path: IVD_DISABLED_RECORD_PATH.into(),
            sha256: vec![],
            size: 0,
        };
        assert!(!is_disabled_record(&empty));
        let short = IvdFile {
            sha256: vec![0u8; 31],
            ..empty
        };
        assert!(!is_disabled_record(&short));
        assert!(is_disabled_record(&disabled_record()), "control");
    }

    /// The sentinel is a whole inventory, not an entry among others.
    #[test]
    fn sentinel_must_be_the_whole_inventory() {
        let alone = build_manifest_from_files(vec![disabled_record()], 1, IvdIdentity::default());
        assert!(is_disabled_manifest(&alone), "control");
        let files = vec![
            disabled_record(),
            IvdFile {
                relative_path: "kernel".into(),
                sha256: sha256(b"k"),
                size: 1,
            },
        ];
        let mixed = build_manifest_from_files(files, 1, IvdIdentity::default());
        assert!(!is_disabled_manifest(&mixed));
    }

    /// `read_manifest_verified` is phase 1 alone: absent → `Io(NotFound)` like
    /// the unverified reader; intact → the decoded manifest; a tampered
    /// signature → `SignatureInvalid`, where the report-only reader still
    /// reports.
    #[test]
    fn read_manifest_verified_rejects_a_tampered_signature() {
        let bank = temp_bank("read-manifest-verified");
        let (hsm, keystore) = provisioned_sim("read-manifest-verified");
        match read_manifest_verified(&hsm, &bank) {
            Err(IvdError::Io(e, _)) if e.kind() == std::io::ErrorKind::NotFound => {}
            other => panic!("expected Io(NotFound), got {other:?}"),
        }

        sign_disabled_record_crypto(&hsm, &bank, 3, sample_identity()).unwrap();
        assert_eq!(read_manifest_verified(&hsm, &bank).unwrap().gen, 3);

        // Flip the last byte: still well-formed DER, no longer a valid signature.
        let spath = bank.join(IVD_SIGNATURE_FILE);
        let mut sig = std::fs::read(&spath).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        std::fs::write(&spath, &sig).unwrap();
        match read_manifest_verified(&hsm, &bank) {
            Err(IvdError::SignatureInvalid) => {}
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
        assert!(read_manifest_unverified(&bank).is_ok());

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// Both IVD files are replaced through a temp file + rename: afterwards the
    /// dir holds the pair and no `*.tmp` beside it, and the pair reads back as
    /// exactly what was signed. The pre-existing pair is longer than what
    /// replaces it, so a write that appended, or overwrote in place without
    /// truncating, would leave its tail behind and fail the read-back.
    #[test]
    fn ivd_pair_write_leaves_no_temp_files_and_reads_back() {
        let bank = temp_bank("pair-durable");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join(IVD_MANIFEST_FILE), &[0xAA; 4096]);
        write(&bank.join(IVD_SIGNATURE_FILE), &[0xBB; 4096]);
        let (hsm, keystore) = provisioned_sim("pair-durable");
        let entries = || {
            let mut names: Vec<String> = std::fs::read_dir(&bank)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };

        let signed = sign_bank_crypto(&hsm, &bank, 5, sample_identity()).unwrap();
        assert_eq!(entries(), [IVD_MANIFEST_FILE, IVD_SIGNATURE_FILE, "kernel"]);
        let back = read_manifest_unverified(&bank).unwrap();
        assert_eq!(back.manifest_bytes, encode_manifest(&signed).unwrap());
        assert_eq!(back.manifest.gen, 5);
        assert_eq!(back.manifest.identity, sample_identity());
        let pins = VerifyPins {
            expected_install_gen: Some(5),
            min_committed_gen: Some(5),
        };
        assert_eq!(verify_bank_crypto(&hsm, &bank, pins).unwrap().gen, 5);

        // A signed pair replaced by another: the in-place disable.
        let disabled = sign_disabled_record_crypto(&hsm, &bank, 6, sample_identity()).unwrap();
        assert_eq!(entries(), [IVD_MANIFEST_FILE, IVD_SIGNATURE_FILE, "kernel"]);
        let back = read_manifest_unverified(&bank).unwrap();
        assert_eq!(back.manifest_bytes, encode_manifest(&disabled).unwrap());
        assert_eq!(read_manifest_verified(&hsm, &bank).unwrap().gen, 6);

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }

    /// A power cut between creating an IVD temp file and its rename leaves the
    /// temp behind. It is skipped like the pair: a healthy bank still verifies,
    /// and the next walk-based sign does not attest it. Every sign clears a
    /// leftover first, even one whose HSM op then fails.
    #[test]
    fn a_leftover_ivd_temp_file_is_neither_unexpected_nor_signed() {
        let bank = temp_bank("leftover-temp");
        write(&bank.join("kernel"), b"kernel bytes");
        write(&bank.join("rootfs.img"), &[0xAB; 4096]);
        let (hsm, keystore) = provisioned_sim("leftover-temp");
        sign_bank_crypto(&hsm, &bank, 3, sample_identity()).unwrap();

        write(&bank.join(IVD_MANIFEST_TMP), b"half-written manifest");
        write(&bank.join(IVD_SIGNATURE_TMP), b"half-written signature");
        let pins = VerifyPins {
            expected_install_gen: Some(3),
            min_committed_gen: Some(3),
        };
        assert_eq!(verify_bank_crypto(&hsm, &bank, pins).unwrap().gen, 3);

        let resigned = sign_bank_crypto(&hsm, &bank, 4, sample_identity()).unwrap();
        let paths: Vec<&str> = resigned
            .files
            .iter()
            .map(|f| f.relative_path.as_str())
            .collect();
        assert_eq!(paths, ["kernel", "rootfs.img"]);
        assert!(!bank.join(IVD_MANIFEST_TMP).exists());
        assert!(!bank.join(IVD_SIGNATURE_TMP).exists());

        // The clearing runs before the HSM op, so a sign that fails still did it.
        write(&bank.join(IVD_MANIFEST_TMP), b"half-written manifest");
        let failed = sign_bank_with_files_inner(
            |_, _| Err(HsmError::NotSupported("sign".into())),
            &bank,
            5,
            sample_identity(),
            Vec::new(),
            None,
            None,
            None,
        );
        assert!(failed.is_err());
        assert!(!bank.join(IVD_MANIFEST_TMP).exists());

        let _ = std::fs::remove_dir_all(&bank);
        let _ = std::fs::remove_dir_all(&keystore);
    }
}
