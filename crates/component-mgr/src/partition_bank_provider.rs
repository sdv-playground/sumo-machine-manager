//! `PartitionBankProvider` — a [`machine_mgr::BankProvider`] for **raw-partition
//! A/B banks** that stream straight to the eMMC partition (no staging file).
//!
//! This is the reusable pattern behind the host OS bank today, and RT/M7 + the
//! future bootloader bank tomorrow: a raw eMMC partition holding an image, with
//! no filesystem "bank dir" to boot from. The OTA payload is written ONCE,
//! straight to the partition; the seal **hashes the partition back** over the
//! delivered length (so it attests the real boot medium, catching a bad/short
//! write), and the tiny IVD manifest + signature live in a small side dir (they
//! can't sit in the full image or on the full partition).
//!
//! # What a part's digest covers
//! A part is attested by the SHA-256 of the **first `size` bytes** of its
//! partition, `size` being the length the install delivered — the same check
//! the boot stage makes. A filesystem image is normally **partition-exact**
//! (built to EXACTLY the partition size — mandatory for the raw qnx6 mount:
//! `fs-qnx6.so` needs `num_sectors == medium size`), so its digest covers the
//! whole partition, as it always did. A shorter image (a bootloader on a larger
//! partition) is attested over its own length; whatever lies beyond it on the
//! partition is NOT covered, by the seal, the verify or the boot stage.
//!
//! Contrast with the file path ([`IvdBankProvider`]): that streams to
//! `target_bank_dir/<name>` and boots the bank dir. The old host path ALSO staged
//! to a file, then a `BankActivator` did `fs::read`(whole image → Vec) +
//! `fs::write`(raw to the partition) — a double write + a full-image RAM read (the
//! same whole-file-read OOM pattern fixed for verify). This provider removes both:
//! the sink IS the partition.
//!
//! # Composition
//! It composes an [`IvdBankProvider`] (built with `bank_activator = None`, so its
//! `activate()` is the boot-selector flip ONLY — no byte-copy) for all the NV /
//! selector / commit / rollback bookkeeping, and OVERRIDES the three device-facing
//! methods:
//! - [`open_payload_writer`](PartitionBankProvider::open_payload_writer) → opens the
//!   A/B partition device as the write sink (not a staging file).
//! - [`seal`](PartitionBankProvider::seal) → hashes back exactly the partitions the
//!   install DELIVERED, over the delivered sizes, refuses any that differ from
//!   the delivered digests, and signs an IVD manifest over them (no dir-walk).
//! - [`verify_payload`](PartitionBankProvider::verify_payload) → re-hashes the
//!   first `size` bytes of the partition device.
//!
//! All three are **fail-closed on the part map**: a name it does not hold is
//! refused ([`BankError::UnknownPart`]), never staged as a file. And the seal
//! attests the install's own inventory (`required`), never the whole map —
//! nothing copies an unchanged part between raw partitions, so hashing a
//! sibling the manifest never named would sign for whatever happens to be on
//! it (a stale image under the new bank's signature).
//!
//! Per-consumer variance is only the part→partition A/B path map ([`PartitionPart`],
//! data). host/rt/bootloader each construct the provider with their own map.

use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use nv_store::block::BlockDevice;
use nv_store::types::Bank;

use machine_mgr::bank_provider::{
    BankError, BankProvider, ComponentBanks, FirmwareIdentity, InstalledFirmware, RequiredPart,
    StagingRecord,
};
use machine_mgr::{ImageRecord, ResetKind};

use crate::bank_provider::{firmware_to_ivd_identity, IvdBankProvider};

/// One part of a raw-partition bank: its on-disk payload name (the SUIT
/// component-id's last segment, e.g. `application.img`) and the A/B eMMC device
/// paths it is written to. The map is deployment config, not code — the consumer
/// (host/rt/bootloader) fills it at construction.
#[derive(Clone)]
pub struct PartitionPart {
    /// Payload name as it arrives on the wire (`payload_target_name_for_id`).
    pub file: String,
    /// Device path for bank A (e.g. `/dev/emmc0.lnxdata.bank0-application`).
    pub partition_a: String,
    /// Device path for bank B (e.g. `/dev/emmc0.lnxdata.bank1-application`).
    pub partition_b: String,
    /// The platform's own record of this part's image (a hardware boot manager's
    /// image table), when the deployment has one. `None` — the default — is
    /// today's behaviour exactly: nothing recorded, nothing routed.
    pub record: Option<Arc<dyn ImageRecord>>,
}

// Hand-written because `ImageRecord` is `Send + Sync` only (a record is a
// platform handle, not a value); the part renders it as present/absent.
impl std::fmt::Debug for PartitionPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartitionPart")
            .field("file", &self.file)
            .field("partition_a", &self.partition_a)
            .field("partition_b", &self.partition_b)
            .field("record", &self.record.is_some())
            .finish()
    }
}

impl PartitionPart {
    /// Attach the platform's image record to this part — see [`ImageRecord`] for
    /// the ordering the provider then guarantees.
    pub fn with_record(mut self, r: Arc<dyn ImageRecord>) -> Self {
        self.record = Some(r);
        self
    }

    /// The device path for `bank`.
    fn device(&self, bank: Bank) -> &str {
        match bank {
            Bank::A => &self.partition_a,
            Bank::B => &self.partition_b,
        }
    }
}

/// A sink whose terminal `flush` forces its accumulated writes DURABLE to the
/// medium (`sync_all` = fsync). The OTA streaming pipeline calls `flush()` once
/// when the payload is fully written, so wrapping the device file guarantees the
/// bytes are on the eMMC before `seal` hashes the partition back, before the
/// readback-verify, and before any post-flash reboot/reset — a raw partition left
/// with dirty pages either wedges the node on reboot (the kernel flushes 133 MB
/// on the way down) or, worse, is TRUNCATED when a post-"staged" node reset races
/// the write-behind flush (observed twice on RDB3). `BufWriter` calls this inner
/// `flush` when the buffer drains, so a `BufWriter<SyncingWriter>` fsyncs on its
/// terminal flush.
///
/// The device is also opened `O_SYNC` (see [`open_payload_writer`]), so in
/// production every write is already write-through and this `flush` is a
/// belt-and-suspenders barrier. The [`DurableSink`] seam keeps the barrier
/// unit-testable: production wraps a `std::fs::File` (fsync); a test double
/// substitutes a recorder that observes the sync fires AFTER the last write.
///
/// [`open_payload_writer`]: PartitionBankProvider::open_payload_writer
trait DurableSink: std::io::Write {
    fn sync(&self) -> std::io::Result<()>;
}

impl DurableSink for std::fs::File {
    fn sync(&self) -> std::io::Result<()> {
        self.sync_all()
    }
}

struct SyncingWriter<W: DurableSink> {
    inner: W,
    path: String,
}

impl<W: DurableSink> std::io::Write for SyncingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        // fsync the device — the whole point. sync (not just a buffer drain)
        // forces dirty pages out to the eMMC so a subsequent reboot/reset has
        // nothing to drain and cannot truncate the just-written partition.
        self.inner.sync()?;
        tracing::info!(device = %self.path, "partition bank: fsync'd device (payload durable)");
        Ok(())
    }
}

/// A [`BankProvider`] that streams raw-partition banks straight to their eMMC
/// device. See the module docs.
pub struct PartitionBankProvider<D: BlockDevice + Send + 'static> {
    inner: IvdBankProvider<D>,
    parts: Vec<PartitionPart>,
    /// HSM provisioning authority — `seal` gates signing on `is_provisioned()`,
    /// mirroring `IvdBankProvider::seal`. Same handle the inner holds.
    hsm: Option<Arc<std::sync::Mutex<dyn hsm::HsmProvider>>>,
    /// Crypto handle `seal` signs the IVD manifest with (its lone `sign` op).
    hsm_crypto: Option<Arc<dyn hsm::HsmCryptoProvider>>,
}

impl<D: BlockDevice + Send + 'static> PartitionBankProvider<D> {
    /// Build a raw-partition provider. `inner` MUST be constructed with
    /// `bank_activator = None` (its `activate()` becomes the selector flip only).
    /// `hsm` + `hsm_crypto` are the same handles the inner was given — held here
    /// so the overridden `seal` can gate + sign without reaching into `inner`.
    pub fn new(
        inner: IvdBankProvider<D>,
        parts: Vec<PartitionPart>,
        hsm: Option<Arc<std::sync::Mutex<dyn hsm::HsmProvider>>>,
        hsm_crypto: Option<Arc<dyn hsm::HsmCryptoProvider>>,
    ) -> Self {
        Self {
            inner,
            parts,
            hsm,
            hsm_crypto,
        }
    }

    /// The small side dir holding the IVD manifest + signature for `bank`
    /// (`images_dir/<dir_name>/bank_{a,b}`). The partition holds the image; this
    /// dir holds only the ~200 B of IVD metadata `read_installed` reads back.
    fn metadata_dir(&self, bank: Bank) -> Result<PathBuf, BankError> {
        self.inner
            .target_bank_dir(bank)
            .ok_or_else(|| BankError::Failed("no images_dir configured".into()))
    }

    /// Point every attached [`ImageRecord`] at `bank`. Called by `activate` and
    /// `rollback` BEFORE the boot selector moves — never by `commit`. Parts with
    /// no record (the default) make this a no-op.
    fn route_records(&self, bank: Bank) -> Result<(), BankError> {
        for part in &self.parts {
            if let Some(r) = &part.record {
                r.route(bank)?;
            }
        }
        Ok(())
    }

    /// Hash the first `size` bytes of a device path, streamed (never slurps the
    /// whole image). `None` when the device holds fewer than `size` bytes.
    fn hash_device(path: &str, size: u64) -> Result<Option<[u8; 32]>, BankError> {
        use std::io::Read;
        let file = std::fs::File::open(path)
            .map_err(|e| BankError::Failed(format!("open {path} for hashing: {e}")))?;
        let (len, sha) = crate::streaming::hash_reader(std::io::BufReader::new(file).take(size))
            .map_err(|e| BankError::Failed(format!("hash {path}: {e}")))?;
        Ok((len == size).then_some(sha))
    }
}

impl<D: BlockDevice + Send + 'static> BankProvider for PartitionBankProvider<D> {
    // --- reads / bookkeeping: delegate to the inner IvdBankProvider ------------
    fn active_bank(&self) -> Bank {
        self.inner.active_bank()
    }
    fn selected_bank(&self) -> Option<Bank> {
        self.inner.selected_bank()
    }
    fn target_bank(&self) -> Bank {
        self.inner.target_bank()
    }
    fn pending_reboot(&self) -> bool {
        self.inner.pending_reboot()
    }
    fn prepare_target(&self, bank: Bank) -> Result<(), BankError> {
        // Clears the metadata dir (old manifest/sig) — the partition itself is
        // overwritten by the stream. Reuses the inner's dir prep.
        self.inner.prepare_target(bank)
    }
    fn prune_target(&self, bank: Bank, _keep: &[String]) -> Result<(), BankError> {
        // The parts are devices, not files in the metadata dir: nothing there
        // to keep. Clearing it still unseals the bank — its old IVD pair would
        // otherwise vouch for partitions this install is about to overwrite.
        self.inner.prepare_target(bank)
    }
    fn read_installed(&self, bank: Bank) -> Result<InstalledFirmware, BankError> {
        // The IVD manifest+sig live in the metadata dir exactly as for a file
        // bank, so the inner's report-only read works unchanged.
        self.inner.read_installed(bank)
    }
    fn activate(&self, bank: Bank) -> Result<ResetKind, BankError> {
        // The routing is not undone when the seal fails, so the boot vector
        // proves first that its seal can run: a vector that cannot seal fails
        // the activation with no record routed.
        self.inner.check_activate(bank)?;
        // Route next: every attached record points at `bank` BEFORE the inner
        // switches the boot selector to it, so the platform is never asked to
        // boot a bank it has not been pointed at. A route error returns here,
        // with the selector still on the old bank.
        self.route_records(bank)?;
        // inner has NO activator → activate() is the boot-selector stage+seal
        // only (the bytes are already on the partition from the sink). No
        // byte-copy, no RAM read.
        self.inner.activate(bank)
    }
    fn settle_armed(&self, bank: Bank) {
        self.inner.settle_armed(bank)
    }
    fn commit(&self) -> Result<(), BankError> {
        // No routing here, ever: commit confirms the bank that ALREADY booted —
        // it moves nothing, so there is nothing to point a record at.
        self.inner.commit()
    }
    fn rollback(&self) -> Result<(), BankError> {
        // Same ordering as `activate`, with the target read rather than handed
        // in: `rollback_target` is the bank NV will land on (the sibling of NV
        // `active_bank`, from the boot state `ota::rollback` itself swaps), so
        // the records are pointed at it BEFORE the flip.
        let target = self.inner.rollback_target()?;
        self.route_records(target)?;
        self.inner.rollback()
    }
    fn can_persist_disabled_record(&self) -> Result<(), BankError> {
        self.inner.can_persist_disabled_record()
    }
    fn write_disabled_record(&self, bank: Bank, gen: u64) -> Result<(), BankError> {
        // The IVD pair lives in the metadata dir exactly as for a file bank.
        self.inner.write_disabled_record(bank, gen)
    }
    fn disabled_record(&self, bank: Bank) -> Result<Option<u64>, BankError> {
        self.inner.disabled_record(bank)
    }
    fn banks(&self) -> Option<ComponentBanks> {
        // The IVD manifests live in the metadata dir exactly as for a file bank;
        // `pending_reset` follows this provider's reset kind, not the inner one's.
        self.inner.banks_for(self.reset_kind())
    }
    fn reset_kind(&self) -> ResetKind {
        // A raw partition takes effect only after the node reboots + the
        // bootloader re-selects — always a full ECU reset.
        ResetKind::RequiresEcuReset
    }
    fn staging_record(&self, bank: Bank) -> Result<Option<StagingRecord>, BankError> {
        // The record sits beside the metadata dir exactly as for a file bank.
        self.inner.staging_record(bank)
    }
    fn write_staging_record(
        &self,
        bank: Bank,
        record: Option<&StagingRecord>,
    ) -> Result<(), BankError> {
        self.inner.write_staging_record(bank, record)
    }
    // An update staged in place is a signed pair beside the live one in the
    // active bank's metadata dir, over the live pair's file list: no partition
    // is read or written, so no record is routed or told of a seal.
    fn supports_in_place(&self) -> bool {
        self.inner.supports_in_place()
    }
    fn stage_in_place(
        &self,
        identity: FirmwareIdentity,
        required: &[String],
        update_id: Option<&str>,
    ) -> Result<(), BankError> {
        self.inner.stage_in_place(identity, required, update_id)
    }
    fn commit_in_place(&self) -> Result<(), BankError> {
        self.inner.commit_in_place()
    }
    fn rollback_in_place(&self) -> Result<(), BankError> {
        self.inner.rollback_in_place()
    }
    fn staged_in_place(&self) -> Result<Option<InstalledFirmware>, BankError> {
        self.inner.staged_in_place()
    }

    // --- device-facing overrides ----------------------------------------------

    /// Open the A/B partition device for `name` as the payload sink. `File::create`
    /// on a block device does NOT truncate/resize the partition (the kernel
    /// ignores O_TRUNC on block devices); it opens the node for writing. A name
    /// not in the part map is REFUSED: this bank has no place to put those bytes,
    /// and staging them as a file in the metadata dir would ack an install
    /// nothing ever boots (and fill the small side dir with a full image).
    fn open_payload_writer(
        &self,
        bank: Bank,
        name: &str,
    ) -> Result<Box<dyn std::io::Write + Send>, BankError> {
        let Some(part) = self.parts.iter().find(|p| p.file == name) else {
            return Err(BankError::UnknownPart(name.into()));
        };
        let device = part.device(bank);
        // Open write-through (`O_SYNC`): each write reaches the eMMC before it
        // returns, so there is NO write-behind cache for a post-flash node reset
        // to race. Without it the 133 MB sits in the block driver's cache: seal's
        // hash-back + the readback-verify read THROUGH that cache and PASS, but the
        // bytes aren't durable — then either the post-flash reboot wedges the node
        // flushing 133 MB on the way down, or (observed twice on RDB3) a node reset
        // fired seconds after the "staged" ack truncates the partition mid-flush,
        // leaving a bank the qnx6 mount rejects. Write-through also keeps the driver
        // cache coherent with the medium, so the readback-verify reflects what
        // actually landed. The old HostBankActivator ran `sync(1)` for this; the
        // streaming redesign must not lose durability.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_SYNC)
            .open(device)
            .map_err(|e| BankError::Failed(format!("open partition {device} for write: {e}")))?;
        tracing::info!(part = %name, device = %device, ?bank, "partition bank: streaming payload straight to device (O_SYNC)");
        // 4 MiB buffer — same rationale as IvdBankProvider (the eMMC write is the
        // #1 upload stage post decrypt/decompress speedups). Wrapped in a
        // SyncingWriter so the pipeline's terminal `flush()` fsyncs as a final
        // barrier on top of O_SYNC.
        const WRITE_BUF: usize = 4 * 1024 * 1024;
        let sink = SyncingWriter {
            inner: file,
            path: device.to_string(),
        };
        Ok(Box::new(std::io::BufWriter::with_capacity(WRITE_BUF, sink)))
    }

    /// Seal by hashing BACK exactly the partitions `required` names — the part
    /// inventory this install's manifest declared — over each part's delivered
    /// `size`, refusing a part whose bytes there differ from its delivered
    /// digest, and signing an IVD manifest over the delivered `(size, sha256)`.
    /// The seal verifies; it does not discover. No dir-walk (there are no
    /// staged files); the manifest and its signature are written into the
    /// small metadata dir.
    ///
    /// `required` IS the inventory, not a filter over `self.parts`: a raw
    /// partition has no Ship-or-Reuse seam (nothing copies an unchanged part
    /// from the peer bank), so a mapped part this install did not deliver holds
    /// whatever it held before and must not be signed for.
    fn seal(
        &self,
        bank: Bank,
        identity: FirmwareIdentity,
        gen: u64,
        required: &[RequiredPart],
    ) -> Result<(), BankError> {
        // The engine's list may name a part twice (a manifest can declare the
        // same part in two components); the IVD names each part once.
        let mut inventory: Vec<&RequiredPart> = Vec::with_capacity(required.len());
        for part in required {
            if !inventory.iter().any(|p| p.name == part.name) {
                inventory.push(part);
            }
        }
        if inventory.is_empty() {
            return Err(BankError::Failed(
                "partition bank seal: the install declared no parts — nothing to attest".into(),
            ));
        }

        let metadata_dir = self.metadata_dir(bank)?;
        std::fs::create_dir_all(&metadata_dir).map_err(|e| {
            BankError::Failed(format!(
                "create metadata dir {}: {e}",
                metadata_dir.display()
            ))
        })?;

        // Build the IVD file list by hashing back the device behind each
        // declared part. Every one of them must be mapped and present — this
        // install claimed to deliver it, so a missing map entry or absent
        // device is a hard failure, not something to skip past.
        let mut files = Vec::with_capacity(inventory.len());
        for delivered in &inventory {
            let name = &delivered.name;
            let part = self
                .parts
                .iter()
                .find(|p| &p.file == name)
                .ok_or_else(|| BankError::UnknownPart(name.clone()))?;
            let device = part.device(bank);
            if !std::path::Path::new(device).exists() {
                return Err(BankError::Failed(format!(
                    "partition bank seal: part '{name}' declared by the install but its device \
                     {device} does not exist"
                )));
            }
            // A regular file under the metadata dir named like a part is a
            // payload an older build staged as a FILE (the retired unmapped
            // fallback): the device was never written, so signing here would
            // attest the previous image. The operator deletes it and re-flashes.
            let residue = metadata_dir.join(name.as_str());
            if residue.is_file() {
                return Err(BankError::Failed(format!(
                    "partition bank seal: staging-file residue {} — this payload was staged as a \
                     file, so {device} was never written; delete it and re-flash",
                    residue.display()
                )));
            }
            let (size, sha) = (delivered.size, delivered.sha256);
            let Some(on_medium) = Self::hash_device(device, size)? else {
                return Err(BankError::Failed(format!(
                    "partition bank seal: part '{name}': {device} holds fewer than the {size} \
                     bytes delivered"
                )));
            };
            if on_medium != sha {
                return Err(BankError::Failed(format!(
                    "partition bank seal: part '{name}': the first {size} bytes of {device} hash \
                     to {} — delivered {}",
                    hex::encode(on_medium),
                    hex::encode(sha)
                )));
            }
            tracing::info!(part = %name, device = %device, size, "partition bank: hashed partition for IVD");
            // The record learns the image BEFORE the bank is signed: a refusal
            // aborts here, with no IvdFile pushed for the parts after this one
            // and nothing signed below.
            if let Some(r) = &part.record {
                r.sealed(bank, size, &sha)?;
            }
            files.push(hsm::ivd::IvdFile {
                relative_path: name.clone(),
                sha256: sha.to_vec(),
                size,
            });
        }

        // Mapped parts outside the install's inventory are neither hashed nor
        // attested — say so once, so a partial flash is legible in the log.
        let unattested: Vec<&str> = self
            .parts
            .iter()
            .map(|p| p.file.as_str())
            .filter(|f| !inventory.iter().any(|p| p.name == *f))
            .collect();
        if !unattested.is_empty() {
            tracing::warn!(
                "partition bank seal: sealed without: {} — this install did not deliver them, so \
                 the IVD does not attest them",
                unattested.join(", ")
            );
        }

        // Provisioning gate — mirror IvdBankProvider::seal: HSM must be present +
        // provisioned before signing (a not-yet-provisioned HSM ⇒ skip, the bank
        // is intentionally un-sealed until re-flashed post-provision).
        let hsm_arc = self.hsm.as_ref().ok_or_else(|| {
            BankError::Failed("partition bank seal: no HSM provider attached — wiring bug".into())
        })?;
        {
            let hsm = hsm_arc
                .lock()
                .map_err(|_| BankError::Failed("partition bank seal: hsm mutex poisoned".into()))?;
            match hsm.is_provisioned() {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        "partition bank seal: HSM not yet provisioned — skipping (bank not boot-eligible until re-flashed post-provision)"
                    );
                    return Ok(());
                }
                Err(e) => {
                    return Err(BankError::Failed(format!(
                        "partition bank seal: hsm provisioning probe failed: {e}"
                    )))
                }
            }
        }

        let crypto = self.hsm_crypto.as_ref().ok_or_else(|| {
            BankError::Failed(
                "partition bank seal: no HSM crypto handle — IVD signing needs an HsmCryptoProvider (wiring bug)".into(),
            )
        })?;
        hsm::ivd::sign_bank_with_files_crypto_at(
            crypto.as_ref(),
            &metadata_dir,
            gen,
            firmware_to_ivd_identity(&identity),
            files,
            None,
            self.inner.node_boot_id(),
            self.inner.staged_update_id(bank).as_deref(),
        )
        .map_err(|e| BankError::Failed(format!("partition bank seal: ivd sign: {e}")))?;
        tracing::info!(metadata_dir = %metadata_dir.display(), gen, "partition bank sealed (IVD signed over partition hash)");
        self.inner.seal_staging(bank);
        Ok(())
    }

    /// Verify a part by re-hashing the first `size` bytes of its partition
    /// device. A name not in the part map is refused, for the same reason the
    /// sink refuses it: there is no such part here.
    fn verify_payload(
        &self,
        bank: Bank,
        name: &str,
        size: u64,
        expected_sha256: &[u8; 32],
    ) -> Result<(), BankError> {
        let Some(part) = self.parts.iter().find(|p| p.file == name) else {
            return Err(BankError::UnknownPart(name.into()));
        };
        let device = part.device(bank);
        let Some(recomputed) = Self::hash_device(device, size)? else {
            return Err(BankError::Unverifiable(format!(
                "{name}: partition {device} holds fewer than the {size} bytes delivered"
            )));
        };
        if &recomputed == expected_sha256 {
            Ok(())
        } else {
            Err(BankError::Unverifiable(format!(
                "{name}: partition {device} sha256 mismatch — recomputed {} vs expected {}",
                hex::encode(recomputed),
                hex::encode(expected_sha256)
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use machine_mgr::system_bank_state::{
        InMemorySelectorStore, SharedSystemBankState, SystemBankManager,
    };
    use nv_store::block::MemBlockDevice;
    use nv_store::slots;
    use nv_store::store::{NvStore, MIN_NV_DEVICE_SIZE};
    use nv_store::types::{BankBootState, NvBootState};
    use std::io::Write;
    use std::sync::{Mutex, RwLock};

    // A file stands in for the eMMC partition device: File::create + hash-back
    // behave identically to a block device for the provider's logic (the
    // block-device-specific concern — O_TRUNC being ignored — doesn't affect
    // correctness of the stream+hash path we test here).
    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("pbp-test-{name}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// The part `name` as the install delivered it: `bytes`.
    fn delivered(name: &str, bytes: &[u8]) -> RequiredPart {
        use sha2::{Digest, Sha256};
        RequiredPart {
            name: name.into(),
            size: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }

    /// The part `name` as delivered when `device` holds exactly it
    /// (partition-exact).
    fn delivered_as_on(name: &str, device: &std::path::Path) -> RequiredPart {
        delivered(name, &std::fs::read(device).unwrap())
    }

    fn nv() -> Arc<Mutex<NvStore<MemBlockDevice>>> {
        let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
        nv.write_boot_state(&mut NvBootState::default()).unwrap();
        Arc::new(Mutex::new(nv))
    }

    /// Provision the IVD signing slot in a fresh keystore dir and return the dir.
    /// (SimHsm isn't Clone, so callers open their own SimHsm handles over the same
    /// dir — a keystore path is all a SimHsm is.)
    fn provisioned_keystore(tag: &str) -> PathBuf {
        use hsm::payload::*;
        let ks_dir = std::env::temp_dir().join(format!("pbp-ks-{tag}"));
        let _ = std::fs::remove_dir_all(&ks_dir);
        std::fs::create_dir_all(&ks_dir).unwrap();
        let hsm = hsm_sim_backend::SimHsm::new(ks_dir.clone());
        hsm.write_keystore(&HsmKeystore {
            schema_version: SCHEMA_VERSION,
            security_version: 1,
            identities: vec![],
            slots: vec![KeySlot {
                key_id: hsm::ivd::IVD_KEY_ID.to_string(),
                key_kind: KEY_TYPE_EC_P256,
                anchor_public_key: None,
                allowed_guests: None,
                allowed_ops: Some(vec![OP_SIGN, OP_VERIFY, OP_GET_PUBKEY]),
            }],
            certificates: Vec::new(),
            trust_anchors: Vec::new(),
        })
        .unwrap();
        std::fs::write(ks_dir.join("provision_state"), b"1\n").unwrap();
        ks_dir
    }

    fn build(
        images_dir: PathBuf,
        parts: Vec<PartitionPart>,
        tag: &str,
    ) -> PartitionBankProvider<MemBlockDevice> {
        build_with(images_dir, parts, tag, nv(), None)
    }

    /// `build` with the boot authorities handed in: an NV store seeded by the
    /// caller and (optionally) a shared boot selector, so the record tests can
    /// watch the switch the records are ordered against.
    fn build_with(
        images_dir: PathBuf,
        parts: Vec<PartitionPart>,
        tag: &str,
        nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
        selector: Option<SharedSystemBankState>,
    ) -> PartitionBankProvider<MemBlockDevice> {
        build_in_boot(images_dir, parts, tag, nv, selector, None)
    }

    /// `build_with` running in node boot `boot_id`.
    fn build_in_boot(
        images_dir: PathBuf,
        parts: Vec<PartitionPart>,
        tag: &str,
        nv: Arc<Mutex<NvStore<MemBlockDevice>>>,
        selector: Option<SharedSystemBankState>,
        boot_id: Option<&str>,
    ) -> PartitionBankProvider<MemBlockDevice> {
        let ks = provisioned_keystore(tag);
        // Two independent SimHsm handles over the same keystore dir — one as the
        // provisioning-gate HsmProvider, one as the signing HsmCryptoProvider.
        let hsm: Arc<Mutex<dyn hsm::HsmProvider>> =
            Arc::new(Mutex::new(hsm_sim_backend::SimHsm::new(ks.clone())));
        let crypto: Arc<dyn hsm::HsmCryptoProvider> =
            Arc::new(hsm_sim_backend::SimHsm::new(ks.clone()));
        let inner = IvdBankProvider::new(
            nv,
            slots::OS,
            false,
            Some(images_dir),
            "os".into(),
            Some(hsm.clone()),
            None, // activator = None → activate() is selector-flip only
            selector,
        )
        .with_hsm_crypto(crypto.clone())
        .with_node_boot_id(boot_id.map(str::to_owned));
        PartitionBankProvider::new(inner, parts, Some(hsm), Some(crypto))
    }

    #[test]
    fn open_writer_targets_the_mapped_device_and_streams() {
        let base = tmp("write");
        let dev_a = base.join("bankA.img");
        let dev_b = base.join("bankB.img");
        // Pre-create the "devices" (OpenOptions::write needs them to exist, like
        // a real partition node does).
        std::fs::write(&dev_a, b"").unwrap();
        std::fs::write(&dev_b, b"").unwrap();
        let parts = vec![PartitionPart {
            file: "application.img".into(),
            partition_a: dev_a.to_string_lossy().into(),
            partition_b: dev_b.to_string_lossy().into(),
            record: None,
        }];
        let p = build(base.join("images"), parts, "write");

        let mut w = p.open_payload_writer(Bank::B, "application.img").unwrap();
        w.write_all(b"PARTITION-PAYLOAD-B").unwrap();
        w.flush().unwrap();
        drop(w);

        assert_eq!(std::fs::read(&dev_b).unwrap(), b"PARTITION-PAYLOAD-B");
        // bank B write must not touch bank A
        assert_eq!(std::fs::read(&dev_a).unwrap(), b"");
    }

    #[test]
    fn seal_hashes_partition_back_and_verify_matches() {
        let base = tmp("seal");
        let dev_a = base.join("bankA.img");
        let payload = b"the real host application image bytes";
        std::fs::write(&dev_a, payload).unwrap();
        let parts = vec![PartitionPart {
            file: "application.img".into(),
            partition_a: dev_a.to_string_lossy().into(),
            partition_b: base.join("bankB.img").to_string_lossy().into(),
            record: None,
        }];
        let p = build(base.join("images"), parts, "seal");

        // Seal → hashes dev_a back, signs a manifest into the metadata dir.
        p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("application.img", payload)],
        )
        .unwrap();

        // The IVD artefacts landed in the metadata dir (NOT a 133MB staging file).
        let md = p.metadata_dir(Bank::A).unwrap();
        assert!(
            md.join(hsm::ivd::IVD_MANIFEST_FILE).exists(),
            "manifest written"
        );
        assert!(
            md.join(hsm::ivd::IVD_SIGNATURE_FILE).exists(),
            "signature written"
        );
        assert!(
            !md.join("application.img").exists(),
            "NO staged image in metadata dir"
        );

        // verify_payload re-hashes the partition and matches the true digest.
        let expected = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(payload);
            let d: [u8; 32] = h.finalize().into();
            d
        };
        let size = payload.len() as u64;
        p.verify_payload(Bank::A, "application.img", size, &expected)
            .unwrap();

        // A wrong digest is rejected.
        let bad = [0u8; 32];
        assert!(matches!(
            p.verify_payload(Bank::A, "application.img", size, &bad),
            Err(BankError::Unverifiable(_))
        ));
    }

    #[test]
    fn unmapped_part_name_is_refused_and_nothing_is_staged() {
        // A name not in the partition map has nowhere to go on this bank. The
        // old fallback staged it as a FILE in the metadata dir: the payload was
        // ack'd, the device never written, and the bank sealed over the PREVIOUS
        // image. Both device-facing entry points must refuse it instead, and
        // leave no artifact behind.
        let base = tmp("unmapped");
        let images = base.join("images");
        let parts = vec![PartitionPart {
            file: "application.img".into(),
            partition_a: base.join("a.img").to_string_lossy().into(),
            partition_b: base.join("b.img").to_string_lossy().into(),
            record: None,
        }];
        let p = build(images.clone(), parts, "unmapped");

        match p.open_payload_writer(Bank::A, "ifs").err() {
            Some(BankError::UnknownPart(name)) => assert_eq!(name, "ifs"),
            other => panic!("an unmapped part must be refused, got {other:?}"),
        }
        match p.verify_payload(Bank::A, "ifs", 0, &[0u8; 32]) {
            Err(BankError::UnknownPart(name)) => assert_eq!(name, "ifs"),
            other => panic!("an unmapped part must be refused, got {other:?}"),
        }
        assert!(
            !images.join("os").join("bank_a").join("ifs").exists(),
            "a refused part leaves NO staged file under images/"
        );
    }

    #[test]
    fn seal_attests_exactly_the_required_parts() {
        // Two mapped parts, both devices present, but the install delivered only
        // one. The IVD must name that one: the other partition still holds the
        // PREVIOUS image (nothing copies a raw partition forward), so attesting
        // it would sign stale bytes into the new bank's manifest.
        let base = tmp("seal-required");
        let appl = base.join("bankA-appl.img");
        let ifs = base.join("bankA-ifs.img");
        std::fs::write(&appl, b"the delivered application image").unwrap();
        std::fs::write(&ifs, b"the PREVIOUS ifs image, untouched by this install").unwrap();
        let parts = vec![
            part("application.img", &appl, &base.join("bankB-appl.img")),
            part("ifs", &ifs, &base.join("bankB-ifs.img")),
        ];
        let p = build(base.join("images"), parts, "seal-required");

        p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered_as_on("application.img", &appl)],
        )
        .unwrap();

        let names: Vec<String> = p
            .read_installed(Bank::A)
            .unwrap()
            .files
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(
            names,
            ["application.img"],
            "the IVD attests exactly what the install delivered"
        );
    }

    /// A raw partition always needs a node reset, so a bank sealed in the boot
    /// still running is pending one, though the inner provider has no
    /// activator (reset kind `Local`). After the node booted again it is not.
    #[test]
    fn banks_pending_reset_follows_the_partition_reset_kind() {
        let base = tmp("pending-reset");
        let appl = base.join("bankB-appl.img");
        std::fs::write(&appl, b"the delivered application image").unwrap();
        let parts = || vec![part("application.img", &base.join("bankA-appl.img"), &appl)];
        let images = base.join("images");
        let nv = nv_armed(Bank::B);

        let p = build_in_boot(
            images.clone(),
            parts(),
            "pending-reset",
            nv.clone(),
            None,
            Some("boot-a"),
        );
        p.seal(
            Bank::B,
            FirmwareIdentity::default(),
            1,
            &[delivered_as_on("application.img", &appl)],
        )
        .unwrap();
        let b = p.banks().expect("banks");
        assert_eq!(b.active.bank, Bank::B);
        assert_eq!(b.active.install_boot_id.as_deref(), Some("boot-a"));
        assert!(b.pending_reset, "sealed in the running boot");

        let p = build_in_boot(images, parts(), "pending-reset", nv, None, Some("boot-b"));
        let b = p.banks().expect("banks");
        assert_eq!(b.active.install_boot_id.as_deref(), Some("boot-a"));
        assert!(!b.pending_reset, "the node booted since the seal");
    }

    #[test]
    fn seal_refuses_a_required_part_with_no_mapping() {
        let base = tmp("seal-unmapped");
        let appl = base.join("bankA-appl.img");
        std::fs::write(&appl, b"application image").unwrap();
        let parts = vec![part("application.img", &appl, &base.join("bankB-appl.img"))];
        let p = build(base.join("images"), parts, "seal-unmapped");

        match p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("ifs", b"ifs image")],
        ) {
            Err(BankError::UnknownPart(name)) => assert_eq!(name, "ifs"),
            other => panic!("a required part with no mapping must be refused, got {other:?}"),
        }
        assert!(matches!(
            p.read_installed(Bank::A),
            Err(BankError::NotInstalled)
        ));
    }

    #[test]
    fn seal_refuses_a_required_part_whose_device_is_absent() {
        // The install claimed to deliver this part, so an absent device means
        // the write never landed — sign nothing.
        let base = tmp("seal-absent");
        let parts = vec![part(
            "application.img",
            &base.join("absent-a"),
            &base.join("absent-b"),
        )];
        let p = build(base.join("images"), parts, "seal-absent");

        match p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("application.img", b"application image")],
        ) {
            Err(BankError::Failed(msg)) => assert!(
                msg.contains("absent-a"),
                "the failure names the missing device: {msg}"
            ),
            other => panic!("an absent device must fail the seal, got {other:?}"),
        }
    }

    #[test]
    fn seal_refuses_an_empty_inventory() {
        // Nothing declared ⇒ nothing to attest. Sealing the whole part map here
        // is exactly the stale-sibling bug; an empty inventory is a wiring error.
        let base = tmp("seal-empty");
        let appl = base.join("bankA-appl.img");
        std::fs::write(&appl, b"application image").unwrap();
        let parts = vec![part("application.img", &appl, &base.join("bankB-appl.img"))];
        let p = build(base.join("images"), parts, "seal-empty");

        match p.seal(Bank::A, FirmwareIdentity::default(), 1, &[]) {
            Err(BankError::Failed(msg)) => assert!(
                msg.contains("declared no parts"),
                "the failure says the install declared nothing: {msg}"
            ),
            other => panic!("an empty inventory must fail the seal, got {other:?}"),
        }
    }

    #[test]
    fn seal_refuses_staging_file_residue() {
        // A payload an older build staged as a FILE under the metadata dir: the
        // partition was never written, so hashing it back would attest the
        // previous image under this install's signature.
        let base = tmp("seal-residue");
        let appl = base.join("bankA-appl.img");
        std::fs::write(&appl, b"the PREVIOUS application image").unwrap();
        let parts = vec![part("application.img", &appl, &base.join("bankB-appl.img"))];
        let p = build(base.join("images"), parts, "seal-residue");
        let md = p.metadata_dir(Bank::A).unwrap();
        std::fs::create_dir_all(&md).unwrap();
        std::fs::write(md.join("application.img"), b"the payload, staged as a file").unwrap();

        match p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered(
                "application.img",
                b"the payload, staged as a file",
            )],
        ) {
            Err(BankError::Failed(msg)) => assert!(
                msg.contains("staging-file residue"),
                "the failure names the residue: {msg}"
            ),
            other => panic!("staging-file residue must fail the seal, got {other:?}"),
        }
    }

    // A DurableSink double that records the order of writes vs the durability
    // barrier (sync), so we can assert the fsync fires only AFTER the last byte is
    // written — the property the post-flash node reset depends on. A sync that ran
    // before the final write would leave dirty bytes for the reset to lose.
    #[derive(Clone, Default)]
    struct SyncLog(Arc<Mutex<Vec<&'static str>>>);
    struct RecordingSink(SyncLog);
    impl std::io::Write for RecordingSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 .0.lock().unwrap().push("write");
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl DurableSink for RecordingSink {
        fn sync(&self) -> std::io::Result<()> {
            self.0 .0.lock().unwrap().push("sync");
            Ok(())
        }
    }

    #[test]
    fn syncing_writer_syncs_after_all_writes() {
        // Mirror production: BufWriter<SyncingWriter<_>>. The terminal flush must
        // drain every buffered byte to the sink (`write`s) and THEN fsync (`sync`),
        // with nothing written after the barrier.
        let log = SyncLog::default();
        let mut w = std::io::BufWriter::new(SyncingWriter {
            inner: RecordingSink(log.clone()),
            path: "test-device".into(),
        });
        w.write_all(b"first-chunk").unwrap();
        w.write_all(b"second-chunk").unwrap();
        w.flush().unwrap();

        let events = log.0.lock().unwrap().clone();
        let sync_pos = events
            .iter()
            .position(|e| *e == "sync")
            .expect("durability barrier (sync) must fire");
        assert_eq!(
            sync_pos,
            events.len() - 1,
            "sync is the terminal op — nothing written after the barrier: {events:?}"
        );
        assert!(
            events[..sync_pos].iter().all(|e| *e == "write"),
            "every write precedes the sync: {events:?}"
        );
        assert!(
            sync_pos >= 1,
            "at least one write reached the sink before the sync"
        );
    }

    #[test]
    fn verify_payload_fails_on_truncated_partition() {
        // Models the RDB3 failure: the streaming pipeline computed the hash of the
        // FULL image, but a node reset raced the flush and only part of it landed
        // on the medium. verify_payload re-hashes what is actually on the device
        // and must reject it — so the staged/finalized ack fails loudly instead of
        // sealing a partition the post-reset boot can't mount. The device holds
        // fewer bytes than were delivered, so there is nothing to hash.
        let base = tmp("truncated");
        let dev_a = base.join("bankA.img");
        let full_image = vec![0xABu8; 4096];
        let expected_full = {
            use sha2::{Digest, Sha256};
            let d: [u8; 32] = Sha256::digest(&full_image).into();
            d
        };
        // Only the first 1 KiB actually landed (short/interrupted write).
        std::fs::write(&dev_a, &full_image[..1024]).unwrap();
        let parts = vec![PartitionPart {
            file: "application.img".into(),
            partition_a: dev_a.to_string_lossy().into(),
            partition_b: base.join("bankB.img").to_string_lossy().into(),
            record: None,
        }];
        let p = build(base.join("images"), parts, "truncated");

        match p.verify_payload(Bank::A, "application.img", 4096, &expected_full) {
            Err(BankError::Unverifiable(msg)) => {
                assert!(
                    msg.contains("fewer than the 4096 bytes"),
                    "loud failure must name the delivered size: {msg}"
                );
            }
            other => panic!("truncated partition must fail verify, got {other:?}"),
        }
    }

    // --- ImageRecord: the ordering seam ---------------------------------------

    /// One recorded call: the op, the bank it was given, and — for `sealed` —
    /// the `(size, sha256)` that came with it.
    type RecCall = (&'static str, Bank, Option<(u64, [u8; 32])>);

    /// A recording [`ImageRecord`]. Beyond the call log it captures, INSIDE
    /// `route`, what the boot authorities said at that moment — the ordering
    /// guarantee ("routed before the switch") is only observable from in there.
    #[derive(Default)]
    struct Rec {
        calls: Mutex<Vec<RecCall>>,
        fail_sealed: bool,
        fail_route: bool,
        /// Authorities to read at `route` time; `None` in tests that only count.
        witness: Option<(SharedSystemBankState, Arc<Mutex<NvStore<MemBlockDevice>>>)>,
        /// `(selector PRIMARY, NV active_bank)` as of each `route` call.
        seen_at_route: Mutex<Vec<(Option<Bank>, Bank)>>,
    }

    impl Rec {
        fn watching(
            selector: &SharedSystemBankState,
            nv: &Arc<Mutex<NvStore<MemBlockDevice>>>,
        ) -> Self {
            Self {
                witness: Some((selector.clone(), nv.clone())),
                ..Self::default()
            }
        }

        /// The ops recorded so far, in order.
        fn ops(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().iter().map(|c| c.0).collect()
        }

        /// The banks `route` was called with, in order.
        fn routes(&self) -> Vec<Bank> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.0 == "route")
                .map(|c| c.1)
                .collect()
        }
    }

    impl ImageRecord for Rec {
        fn sealed(&self, bank: Bank, size: u64, sha256: &[u8; 32]) -> Result<(), BankError> {
            self.calls
                .lock()
                .unwrap()
                .push(("sealed", bank, Some((size, *sha256))));
            if self.fail_sealed {
                return Err(BankError::Failed("record refuses this image".into()));
            }
            Ok(())
        }

        fn route(&self, bank: Bank) -> Result<(), BankError> {
            if let Some((sel, nv)) = &self.witness {
                let selected = sel.read().unwrap().active_bank("os");
                self.seen_at_route
                    .lock()
                    .unwrap()
                    .push((selected, nv_os(nv).active_bank));
            }
            self.calls.lock().unwrap().push(("route", bank, None));
            if self.fail_route {
                return Err(BankError::Failed("record refuses this route".into()));
            }
            Ok(())
        }
    }

    /// A mapped part with no record attached; tests add one with `with_record`.
    fn part(file: &str, a: &std::path::Path, b: &std::path::Path) -> PartitionPart {
        PartitionPart {
            file: file.into(),
            partition_a: a.to_string_lossy().into(),
            partition_b: b.to_string_lossy().into(),
            record: None,
        }
    }

    /// NV for the Os set in the state an install+activate leaves: `active` is
    /// the next-boot bank, armed but not yet booted (`committed=false`,
    /// `boot_count=0`) — the only state `ota::rollback` accepts.
    fn nv_armed(active: Bank) -> Arc<Mutex<NvStore<MemBlockDevice>>> {
        let mut nv = NvStore::new(MemBlockDevice::new(MIN_NV_DEVICE_SIZE as usize));
        let mut state = NvBootState::default();
        state.banks[slots::OS.as_index()] = BankBootState {
            active_bank: active,
            committed: false,
            boot_count: 0,
        };
        nv.write_boot_state(&mut state).unwrap();
        Arc::new(Mutex::new(nv))
    }

    /// The Os slot's boot state as NV has it right now.
    fn nv_os(nv: &Arc<Mutex<NvStore<MemBlockDevice>>>) -> BankBootState {
        nv.lock().unwrap().read_boot_state().unwrap().banks[slots::OS.as_index()].clone()
    }

    /// A boot selector whose PRIMARY (booted selection) for Os is `bank`.
    fn selector_on(bank: Bank) -> SharedSystemBankState {
        let mgr = SystemBankManager::load(Box::new(InMemorySelectorStore::new())).unwrap();
        let shared: SharedSystemBankState = Arc::new(RwLock::new(mgr));
        {
            let mut g = shared.write().unwrap();
            g.stage("os", bank, Default::default());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
        }
        shared
    }

    /// A boot selector mid-trial: PRIMARY = `armed`, rollback floor = `floor`.
    fn selector_armed(floor: Bank, armed: Bank) -> SharedSystemBankState {
        let shared = selector_on(floor);
        {
            let mut g = shared.write().unwrap();
            g.commit().unwrap(); // floor := the booted selection
            g.stage("os", armed, Default::default());
            assert_eq!(g.seal(None).unwrap(), machine_mgr::SealOutcome::Written);
            // PRIMARY := the trial bank
        }
        shared
    }

    fn sha_of(bytes: &[u8]) -> (u64, [u8; 32]) {
        use sha2::{Digest, Sha256};
        (bytes.len() as u64, Sha256::digest(bytes).into())
    }

    #[test]
    fn sealed_called_once_per_part_with_the_delivered_values() {
        let base = tmp("rec-sealed");
        let appl = base.join("bankA-appl.img");
        let ifs = base.join("bankA-ifs.img");
        std::fs::write(&appl, b"the real host application image bytes").unwrap();
        std::fs::write(&ifs, vec![0x5Au8; 3000]).unwrap();
        let rec = Arc::new(Rec::default());
        let parts = vec![
            part("application.img", &appl, &base.join("bankB-appl.img")).with_record(rec.clone()),
            part("ifs", &ifs, &base.join("bankB-ifs.img")).with_record(rec.clone()),
            // Mapped but NOT delivered by this install → never hashed, so never
            // recorded either (and its device need not even exist).
            part("rootfs", &base.join("absent-a"), &base.join("absent-b")).with_record(rec.clone()),
        ];
        let p = build(base.join("images"), parts, "rec-sealed");

        p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[
                delivered_as_on("application.img", &appl),
                delivered_as_on("ifs", &ifs),
            ],
        )
        .unwrap();

        let calls = rec.calls.lock().unwrap().clone();
        assert_eq!(
            calls.len(),
            2,
            "one `sealed` per DELIVERED part (the undelivered one stays untouched): {calls:?}"
        );
        // The values are the delivered ones, which the seal confirmed against
        // an independent read+hash of the partition.
        assert_eq!(
            calls[0],
            (
                "sealed",
                Bank::A,
                Some(sha_of(&std::fs::read(&appl).unwrap()))
            )
        );
        assert_eq!(
            calls[1],
            (
                "sealed",
                Bank::A,
                Some(sha_of(&std::fs::read(&ifs).unwrap()))
            )
        );
    }

    #[test]
    fn sealed_error_aborts_seal_before_signing() {
        let base = tmp("rec-sealed-err");
        let appl = base.join("bankA-appl.img");
        let ifs = base.join("bankA-ifs.img");
        std::fs::write(&appl, b"application image bytes").unwrap();
        std::fs::write(&ifs, b"ifs image bytes").unwrap();
        let rec = Arc::new(Rec {
            fail_sealed: true,
            ..Rec::default()
        });
        let parts = vec![
            part("application.img", &appl, &base.join("bankB-appl.img")).with_record(rec.clone()),
            part("ifs", &ifs, &base.join("bankB-ifs.img")).with_record(rec.clone()),
        ];
        let p = build(base.join("images"), parts, "rec-sealed-err");

        assert!(matches!(
            p.seal(
                Bank::A,
                FirmwareIdentity::default(),
                1,
                &[
                    delivered_as_on("application.img", &appl),
                    delivered_as_on("ifs", &ifs),
                ],
            ),
            Err(BankError::Failed(_))
        ));

        // Aborted AT the refusing part: the next part was never hashed…
        assert_eq!(rec.ops(), ["sealed"], "seal stopped at the refusing part");
        // …and nothing was signed — the success test's observables, inverted.
        let md = p.metadata_dir(Bank::A).unwrap();
        assert!(
            !md.join(hsm::ivd::IVD_MANIFEST_FILE).exists(),
            "no manifest written"
        );
        assert!(
            !md.join(hsm::ivd::IVD_SIGNATURE_FILE).exists(),
            "no signature written"
        );
        assert!(matches!(
            p.read_installed(Bank::A),
            Err(BankError::NotInstalled)
        ));
    }

    /// A part shorter than its partition (a bootloader image on a larger
    /// partition) is attested over its own length: the IVD and the record carry
    /// the delivered `(size, sha256)`, whatever lies beyond it on the device.
    #[test]
    fn shorter_part_seals_with_the_delivered_size_and_digest() {
        let base = tmp("short-part");
        let dev_a = base.join("bankA-boot.img");
        let image = vec![0x42u8; 3000];
        let mut on_device = image.clone();
        on_device.extend(vec![0xEEu8; 5192]); // stale bytes beyond the image
        std::fs::write(&dev_a, &on_device).unwrap();
        let rec = Arc::new(Rec::default());
        let parts =
            vec![part("boot.img", &dev_a, &base.join("bankB-boot.img")).with_record(rec.clone())];
        let p = build(base.join("images"), parts, "short-part");

        p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("boot.img", &image)],
        )
        .unwrap();

        assert_eq!(
            rec.calls.lock().unwrap().clone(),
            vec![("sealed", Bank::A, Some(sha_of(&image)))],
            "the record learns the delivered image, not the whole partition"
        );
        let files = p.read_installed(Bank::A).unwrap().files;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "boot.img");
        assert_eq!(
            files[0].sha256,
            sha_of(&image).1,
            "the IVD attests the image"
        );
        p.verify_payload(Bank::A, "boot.img", 3000, &sha_of(&image).1)
            .expect("the first 3000 bytes are the image");
    }

    /// A partition-exact image attests exactly as before: the digest of the
    /// whole device.
    #[test]
    fn partition_exact_part_seals_with_the_whole_device_digest() {
        let base = tmp("exact-part");
        let dev_a = base.join("bankA-appl.img");
        let image = vec![0x17u8; 4096];
        std::fs::write(&dev_a, &image).unwrap();
        let parts = vec![part(
            "application.img",
            &dev_a,
            &base.join("bankB-appl.img"),
        )];
        let p = build(base.join("images"), parts, "exact-part");

        p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("application.img", &image)],
        )
        .unwrap();

        let whole_device = sha_of(&std::fs::read(&dev_a).unwrap()).1;
        let files = p.read_installed(Bank::A).unwrap().files;
        assert_eq!(files[0].sha256, whole_device);
    }

    /// The seal verifies, it does not discover: when the first `size` bytes on
    /// the device are not the delivered image, nothing is recorded or signed.
    #[test]
    fn seal_refuses_a_part_whose_device_differs_from_the_delivered_digest() {
        let base = tmp("seal-mismatch");
        let dev_a = base.join("bankA-appl.img");
        std::fs::write(&dev_a, vec![0x01u8; 4096]).unwrap();
        let rec = Arc::new(Rec::default());
        let parts = vec![
            part("application.img", &dev_a, &base.join("bankB-appl.img")).with_record(rec.clone()),
        ];
        let p = build(base.join("images"), parts, "seal-mismatch");

        match p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("application.img", &[0x02u8; 4096])],
        ) {
            Err(BankError::Failed(msg)) => assert!(msg.contains("hash"), "{msg}"),
            other => panic!("a digest mismatch must fail the seal, got {other:?}"),
        }
        assert!(rec.ops().is_empty(), "nothing recorded");
        assert!(matches!(
            p.read_installed(Bank::A),
            Err(BankError::NotInstalled)
        ));
    }

    /// A device shorter than the delivered size cannot hold the image: refused.
    #[test]
    fn seal_refuses_a_device_shorter_than_the_delivered_size() {
        let base = tmp("seal-short-device");
        let dev_a = base.join("bankA-appl.img");
        let image = vec![0x33u8; 4096];
        std::fs::write(&dev_a, &image[..1024]).unwrap();
        let parts = vec![part(
            "application.img",
            &dev_a,
            &base.join("bankB-appl.img"),
        )];
        let p = build(base.join("images"), parts, "seal-short-device");

        match p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered("application.img", &image)],
        ) {
            Err(BankError::Failed(msg)) => assert!(msg.contains("fewer than"), "{msg}"),
            other => panic!("a short device must fail the seal, got {other:?}"),
        }
        assert!(matches!(
            p.read_installed(Bank::A),
            Err(BankError::NotInstalled)
        ));
    }

    #[test]
    fn activate_routes_before_the_switch() {
        let base = tmp("rec-activate");
        let nv = nv();
        let selector = selector_on(Bank::A);
        let rec = Arc::new(Rec::watching(&selector, &nv));
        let parts = vec![
            part("application.img", &base.join("a.img"), &base.join("b.img"))
                .with_record(rec.clone()),
        ];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-activate",
            nv,
            Some(selector),
        );
        assert_eq!(
            p.selected_bank(),
            Some(Bank::A),
            "selector starts on the old bank"
        );

        p.activate(Bank::B).unwrap();

        assert_eq!(rec.routes(), [Bank::B], "routed at the activated bank");
        assert_eq!(
            rec.seen_at_route.lock().unwrap().clone(),
            vec![(Some(Bank::A), Bank::A)],
            "the record was routed while the boot authority still said A"
        );
        assert_eq!(
            p.selected_bank(),
            Some(Bank::B),
            "…and only then did the switch happen"
        );
    }

    #[test]
    fn route_error_leaves_selector_untouched() {
        let base = tmp("rec-route-err");
        let selector = selector_on(Bank::A);
        let rec = Arc::new(Rec {
            fail_route: true,
            ..Rec::default()
        });
        let parts = vec![
            part("application.img", &base.join("a.img"), &base.join("b.img"))
                .with_record(rec.clone()),
        ];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-route-err",
            nv(),
            Some(selector),
        );

        assert!(matches!(p.activate(Bank::B), Err(BankError::Failed(_))));
        assert_eq!(
            p.selected_bank(),
            Some(Bank::A),
            "a refused route aborts with the selector still on the old bank"
        );
    }

    #[test]
    fn activate_with_the_signer_unavailable_routes_nothing_and_writes_nothing() {
        use machine_mgr::system_bank_state::{FileSelectorStore, SignerMode, SwitchableSigner};
        let base = tmp("rec-activate-signer");
        let vector = base.join("vector");
        let signer = SwitchableSigner::new();
        let mut m = SystemBankManager::load(Box::new(FileSelectorStore::new(
            &vector,
            Box::new(signer.clone()),
        )))
        .unwrap();
        m.stage("os", Bank::A, Default::default());
        m.seal(None).unwrap();
        m.commit().unwrap();
        let selector: SharedSystemBankState = Arc::new(RwLock::new(m));
        let nv = nv_armed(Bank::B);
        let rec = Arc::new(Rec::default());
        let parts = vec![
            part("application.img", &base.join("a.img"), &base.join("b.img"))
                .with_record(rec.clone()),
        ];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-activate-signer",
            Arc::clone(&nv),
            Some(Arc::clone(&selector)),
        );
        let (files, before) = (snapshot(&vector), nv_os(&nv));

        signer.set(SignerMode::Unavailable);
        let err = p.activate(Bank::B).expect_err("the vector cannot seal");
        assert!(err.to_string().contains("nothing activated"), "{err}");
        assert!(rec.routes().is_empty(), "no record routed");
        assert_eq!(snapshot(&vector), files, "every boot-vector file unchanged");
        assert_eq!(nv_os(&nv), before, "NV untouched");
        assert_eq!(p.selected_bank(), Some(Bank::A));

        signer.set(SignerMode::Ok);
        p.activate(Bank::B).expect("activate");
        assert_eq!(rec.routes(), [Bank::B]);
        assert_eq!(p.selected_bank(), Some(Bank::B));
    }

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

    #[test]
    fn commit_never_routes() {
        let base = tmp("rec-commit");
        let dev_a = base.join("bankA.img");
        std::fs::write(&dev_a, b"host application image").unwrap();
        // Armed on A: the trial `commit` then has real work to do.
        let nv = nv_armed(Bank::A);
        let selector = selector_on(Bank::A);
        let rec = Arc::new(Rec::default());
        let parts =
            vec![part("application.img", &dev_a, &base.join("bankB.img")).with_record(rec.clone())];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-commit",
            nv.clone(),
            Some(selector),
        );

        p.seal(
            Bank::A,
            FirmwareIdentity::default(),
            1,
            &[delivered_as_on("application.img", &dev_a)],
        )
        .unwrap();
        p.activate(Bank::A).unwrap();
        let routes_before = rec.routes().len();
        p.commit().unwrap();

        assert_eq!(routes_before, 1, "the one route came from activate");
        assert_eq!(
            rec.routes().len(),
            routes_before,
            "commit routed nothing — it confirms the booted bank, it moves nothing"
        );
        assert!(
            nv_os(&nv).committed,
            "…and it was a real commit, not a no-op"
        );
    }

    #[test]
    fn rollback_routes_the_bank_nv_lands_on() {
        let base = tmp("rec-rollback");
        // Armed-not-booted (boot_count 0): NV says the trial bank B is next, the
        // selector's PRIMARY is B over an A floor. NOTE `active_bank()` is B
        // here — routing that (instead of the rollback target) is the bug this
        // test exists to catch.
        let nv = nv_armed(Bank::B);
        let selector = selector_armed(Bank::A, Bank::B);
        let rec = Arc::new(Rec::watching(&selector, &nv));
        let parts = vec![
            part("application.img", &base.join("a.img"), &base.join("b.img"))
                .with_record(rec.clone()),
        ];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-rollback",
            nv.clone(),
            Some(selector),
        );
        assert_eq!(p.active_bank(), Bank::B, "the trial bank is the active one");

        p.rollback().unwrap();

        // Routed at the bank NV actually landed on …
        assert_eq!(nv_os(&nv).active_bank, Bank::A, "rollback landed NV on A");
        assert_eq!(p.active_bank(), Bank::A, "…and the selector with it");
        assert_eq!(rec.routes(), [p.active_bank()]);
        // … and routed BEFORE either authority flipped (both still on B).
        assert_eq!(
            rec.seen_at_route.lock().unwrap().clone(),
            vec![(Some(Bank::B), Bank::B)],
            "the record was routed before ota/selector flipped to A"
        );
    }

    #[test]
    fn rollback_ignores_the_providers_cached_running_bank() {
        let base = tmp("rec-rollback-stale");
        // The provider is long-lived: it cached `running_bank` = A at boot, and
        // the install that armed the trial on B ran later. Routing off that
        // cache — or off its sibling — points at the wrong bank; only the NV
        // boot state says where `ota::rollback` will actually land.
        let nv = nv();
        let rec = Arc::new(Rec::default());
        let parts = vec![
            part("application.img", &base.join("a.img"), &base.join("b.img"))
                .with_record(rec.clone()),
        ];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-rollback-stale",
            nv.clone(),
            None, // no selector → active_bank() IS the cached running bank
        );
        assert_eq!(p.active_bank(), Bank::A, "cached at construction");
        {
            // The install lands: NV arms the trial on B (what `ota::install`
            // writes), while the cache still names the booted bank A.
            let mut g = nv.lock().unwrap();
            let mut state = g.read_boot_state().unwrap();
            state.banks[slots::OS.as_index()] = BankBootState {
                active_bank: Bank::B,
                committed: false,
                boot_count: 0,
            };
            g.write_boot_state(&mut state).unwrap();
        }

        p.rollback().unwrap();

        assert_eq!(nv_os(&nv).active_bank, Bank::A, "rollback landed NV on A");
        assert_eq!(
            rec.routes(),
            [Bank::A],
            "routed where NV landed — not the cached bank's sibling (B)"
        );
    }

    #[test]
    fn rollback_on_a_committed_set_routes_nothing() {
        let base = tmp("rec-rollback-committed");
        // Committed: there is no trial to discard, so `ota::rollback` refuses.
        // The refusal must come BEFORE any record is touched — a rollback that
        // does not happen must not leave a record pointed somewhere.
        let nv = nv(); // NvBootState default = committed on A
        let selector = selector_on(Bank::A);
        let rec = Arc::new(Rec::default());
        let parts = vec![
            part("application.img", &base.join("a.img"), &base.join("b.img"))
                .with_record(rec.clone()),
        ];
        let p = build_with(
            base.join("images"),
            parts,
            "rec-rollback-committed",
            nv.clone(),
            Some(selector),
        );
        assert!(nv_os(&nv).committed, "the set starts committed");

        // The error is the one `ota::rollback` would have raised — identical
        // with or without a record attached.
        match p.rollback() {
            Err(BankError::Failed(msg)) => {
                assert_eq!(msg, crate::ota::OtaError::NotInTrial.to_string())
            }
            other => panic!("a committed set must refuse rollback, got {other:?}"),
        }
        assert!(
            rec.routes().is_empty(),
            "a refused rollback routes nothing: {:?}",
            rec.routes()
        );
        assert_eq!(
            p.active_bank(),
            Bank::A,
            "…and leaves the boot authority alone"
        );
    }

    /// The partition provider keeps its staging record through the inner
    /// provider: beside the metadata dir, round-tripping, `None` removes it,
    /// a corrupt file reads as absent.
    #[test]
    fn staging_record_delegates_to_the_inner_provider() {
        use machine_mgr::bank_provider::StagedPart;
        let base = tmp("staging-record");
        let p = build(base.join("images"), Vec::new(), "staging-record");
        let rec = StagingRecord {
            version: StagingRecord::VERSION,
            update_id: None,
            node_boot_id: None,
            started_unix: 1,
            parts: vec![StagedPart {
                name: "application.img".into(),
                size: 19,
                sha256: "ab".repeat(32),
            }],
            sealed: false,
        };
        p.write_staging_record(Bank::B, Some(&rec)).unwrap();
        assert_eq!(p.staging_record(Bank::B).unwrap(), Some(rec));
        let path = base.join("images").join("os").join("staging-bank_b.cbor");
        assert!(path.is_file());

        p.write_staging_record(Bank::B, None).unwrap();
        assert!(!path.exists());
        assert_eq!(p.staging_record(Bank::B).unwrap(), None);

        std::fs::write(&path, [0xffu8, 0x00, 0x13]).unwrap();
        assert_eq!(p.staging_record(Bank::B).unwrap(), None);
    }
}
