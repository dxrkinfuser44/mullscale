//! Encrypted sync vault (`share-<share_id>.{a,b}`) for FAT32/ESP and shared
//! data partitions.
//!
//! Uses dual-slot alternating writes with atomic temp+sync+rename+read-back,
//! monotonic sequence and generation counters, and rollback detection.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{DeviceShareError, Key32, PublicKey32, ShareId, TunnelKeyRecord};
use crate::redact::REDACTED;

/// Vault format magic bytes.
pub const VAULT_MAGIC: &[u8; 8] = b"BRWVLT01";
/// Current vault format version.
pub const VAULT_VERSION: u16 = 1;
/// Fixed header size: magic(8) + version(2) + share_id(16) + sequence(8) + nonce(24).
pub const VAULT_HEADER_LEN: usize = 58;
/// Poly1305 authentication tag length.
const AEAD_TAG_LEN: usize = 16;
/// Strict upper bound on a vault slot file (16 KiB).
pub const MAX_VAULT_BYTES: usize = 16 * 1024;

/// Lifecycle state recorded inside the encrypted vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultDeviceState {
    Active,
    Revoked,
}

/// Write-ahead pending key rotation recorded before calling `PUT .../pubkey`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingKey {
    pub private_key: Key32,
    pub public_key: PublicKey32,
    pub started_at: i64,
}

impl fmt::Debug for PendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingKey")
            .field("private_key", &REDACTED)
            .field("public_key", &self.public_key)
            .field("started_at", &self.started_at)
            .finish()
    }
}

/// Encrypted payload stored in each vault slot. Never contains an account number
/// or `K_share`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRecord {
    pub state: VaultDeviceState,
    pub generation: u64,
    pub current: TunnelKeyRecord,
    pub pending: Option<PendingKey>,
    pub device_id: String,
    pub writer: [u8; 16],
}

impl fmt::Debug for VaultRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultRecord")
            .field("state", &self.state)
            .field("generation", &self.generation)
            .field("current", &self.current)
            .field("pending", &self.pending)
            .field("device_id", &self.device_id)
            .finish()
    }
}

/// Authenticated clear header metadata from a vault slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultSlotMeta {
    pub share_id: ShareId,
    pub sequence: u64,
}

/// Seals a [`VaultRecord`] into a single slot payload.
pub fn seal_vault_slot(
    share_id: ShareId,
    sequence: u64,
    k_share: &Key32,
    tpm_hmac: Option<&[u8]>,
    record: &VaultRecord,
) -> Result<Vec<u8>, DeviceShareError> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| DeviceShareError::RngUnavailable)?;

    let mut header = [0u8; VAULT_HEADER_LEN];
    header[0..8].copy_from_slice(VAULT_MAGIC);
    header[8..10].copy_from_slice(&VAULT_VERSION.to_le_bytes());
    header[10..26].copy_from_slice(share_id.as_bytes());
    header[26..34].copy_from_slice(&sequence.to_le_bytes());
    header[34..58].copy_from_slice(&nonce);

    let key = derive_vault_key(k_share, tpm_hmac, share_id)?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(record)
            .map_err(|_| DeviceShareError::InvalidFormat("serialize vault"))?,
    );
    if VAULT_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN > MAX_VAULT_BYTES {
        return Err(DeviceShareError::SizeLimitExceeded);
    }

    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| DeviceShareError::KdfFailed)?;
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| DeviceShareError::VaultCorrupt)?;

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens and authenticates a single vault slot payload.
pub fn open_vault_slot(
    bytes: &[u8],
    expected_share_id: ShareId,
    k_share: &Key32,
    tpm_hmac: Option<&[u8]>,
) -> Result<(VaultSlotMeta, VaultRecord), DeviceShareError> {
    if bytes.len() > MAX_VAULT_BYTES {
        return Err(DeviceShareError::SizeLimitExceeded);
    }
    if bytes.len() < VAULT_HEADER_LEN + AEAD_TAG_LEN {
        return Err(DeviceShareError::VaultCorrupt);
    }

    let header = &bytes[..VAULT_HEADER_LEN];
    if &header[0..8] != VAULT_MAGIC {
        return Err(DeviceShareError::VaultCorrupt);
    }
    let version = u16::from_le_bytes([header[8], header[9]]);
    if version != VAULT_VERSION {
        return Err(DeviceShareError::VaultCorrupt);
    }
    let mut sid_bytes = [0u8; 16];
    sid_bytes.copy_from_slice(&header[10..26]);
    let share_id = ShareId::from_bytes(sid_bytes);
    if share_id != expected_share_id {
        return Err(DeviceShareError::VaultIdentityMismatch);
    }

    let sequence = u64::from_le_bytes([
        header[26], header[27], header[28], header[29], header[30], header[31], header[32],
        header[33],
    ]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&header[34..58]);

    let key = derive_vault_key(k_share, tpm_hmac, share_id)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| DeviceShareError::KdfFailed)?;
    let xnonce = XNonce::from(nonce);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &bytes[VAULT_HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| DeviceShareError::VaultCorrupt)?,
    );

    let record: VaultRecord =
        serde_json::from_slice(plaintext.as_slice()).map_err(|_| DeviceShareError::VaultCorrupt)?;
    Ok((VaultSlotMeta { share_id, sequence }, record))
}

fn derive_vault_key(
    k_share: &Key32,
    tpm_hmac: Option<&[u8]>,
    share_id: ShareId,
) -> Result<Zeroizing<[u8; 32]>, DeviceShareError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + tpm_hmac.map_or(0, |t| t.len())));
    ikm.extend_from_slice(k_share.expose_bytes());
    if let Some(tpm) = tpm_hmac {
        ikm.extend_from_slice(tpm);
    }
    let hk = Hkdf::<Sha256>::new(Some(share_id.as_bytes()), ikm.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"burrow-vault/v1", out.as_mut())
        .map_err(|_| DeviceShareError::KdfFailed)?;
    Ok(out)
}

/// Abstract vault storage used by the state machine and tests.
pub trait VaultStore {
    /// Reads the highest-sequence authentic vault slot, rejecting generation
    /// rollbacks below `min_generation`.
    fn read_latest(
        &self,
        share_id: ShareId,
        expected_device_id: &str,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
        min_generation: u64,
    ) -> Result<(u64, VaultRecord), DeviceShareError>;

    /// Atomically writes `record` to the alternating slot with `sequence + 1`
    /// and returns the new sequence number.
    fn write_next(
        &mut self,
        share_id: ShareId,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
        record: &VaultRecord,
    ) -> Result<u64, DeviceShareError>;
}

/// No-op vault store for `NoVault` / `StockCompanion` setups.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoVaultStore;

impl VaultStore for NoVaultStore {
    fn read_latest(
        &self,
        _share_id: ShareId,
        _expected_device_id: &str,
        _k_share: &Key32,
        _tpm_hmac: Option<&[u8]>,
        _min_generation: u64,
    ) -> Result<(u64, VaultRecord), DeviceShareError> {
        Err(DeviceShareError::VaultNotFound)
    }

    fn write_next(
        &mut self,
        _share_id: ShareId,
        _k_share: &Key32,
        _tpm_hmac: Option<&[u8]>,
        _record: &VaultRecord,
    ) -> Result<u64, DeviceShareError> {
        Err(DeviceShareError::VaultNotFound)
    }
}

/// Filesystem-backed dual-slot vault (`share-<id>.{a,b}`) suitable for FAT32/ESP.
#[derive(Debug, Clone)]
pub struct FsVaultStore {
    dir: PathBuf,
}

impl FsVaultStore {
    /// Creates a store rooted at `dir` (e.g., `<esp_mount>/EFI/Burrow`).
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn slot_paths(&self, share_id: ShareId) -> (PathBuf, PathBuf, PathBuf) {
        let hex = share_id.to_hex();
        (
            self.dir.join(format!("share-{hex}.a")),
            self.dir.join(format!("share-{hex}.b")),
            self.dir.join(format!("share-{hex}.tmp")),
        )
    }

    fn ensure_safe_dir(&self) -> Result<(), DeviceShareError> {
        // Refuse symlinked vault directory; create if missing (only leaf).
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(DeviceShareError::UnsafeVaultPath);
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(&self.dir)
                .map_err(|err| DeviceShareError::VaultIo(format!("create vault dir: {err}"))),
            Err(e) => Err(DeviceShareError::VaultIo(format!("stat vault dir: {e}"))),
        }
    }

    fn read_slot_file(path: &Path) -> Result<Option<Vec<u8>>, DeviceShareError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(DeviceShareError::UnsafeVaultPath);
                }
                if meta.len() > MAX_VAULT_BYTES as u64 {
                    return Err(DeviceShareError::SizeLimitExceeded);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(DeviceShareError::VaultIo(format!("stat slot: {e}"))),
        }

        let file =
            File::open(path).map_err(|e| DeviceShareError::VaultIo(format!("open slot: {e}")))?;
        let mut buf = Vec::new();
        let n = file
            .take((MAX_VAULT_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| DeviceShareError::VaultIo(format!("read slot: {e}")))?;
        if n > MAX_VAULT_BYTES {
            return Err(DeviceShareError::SizeLimitExceeded);
        }
        Ok(Some(buf))
    }

    fn inspect_slots(
        &self,
        share_id: ShareId,
        expected_device_id: Option<&str>,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
    ) -> Result<Option<InspectedSlot>, DeviceShareError> {
        let (slot_a, slot_b, _) = self.slot_paths(share_id);
        let mut best: Option<InspectedSlot> = None;
        let mut any_present = false;
        let mut last_err: Option<DeviceShareError> = None;

        for (idx, path) in [slot_a, slot_b].into_iter().enumerate() {
            let Some(bytes) = Self::read_slot_file(&path)? else {
                continue;
            };
            any_present = true;
            match open_vault_slot(&bytes, share_id, k_share, tpm_hmac) {
                Ok((meta, rec)) => {
                    if let Some(expected_dev) = expected_device_id
                        && rec.device_id != expected_dev
                    {
                        last_err = Some(DeviceShareError::VaultIdentityMismatch);
                        continue;
                    }
                    let replace = best.as_ref().is_none_or(|b| meta.sequence > b.sequence);
                    if replace {
                        best = Some(InspectedSlot {
                            slot_idx: idx,
                            sequence: meta.sequence,
                            record: rec,
                        });
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        if best.is_none() && any_present {
            return Err(last_err.unwrap_or(DeviceShareError::VaultCorrupt));
        }
        Ok(best)
    }
}

struct InspectedSlot {
    slot_idx: usize,
    sequence: u64,
    record: VaultRecord,
}

impl VaultStore for FsVaultStore {
    fn read_latest(
        &self,
        share_id: ShareId,
        expected_device_id: &str,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
        min_generation: u64,
    ) -> Result<(u64, VaultRecord), DeviceShareError> {
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(DeviceShareError::UnsafeVaultPath);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(DeviceShareError::VaultNotFound);
            }
            Err(e) => return Err(DeviceShareError::VaultIo(format!("stat vault dir: {e}"))),
        }

        let Some(best) =
            self.inspect_slots(share_id, Some(expected_device_id), k_share, tpm_hmac)?
        else {
            return Err(DeviceShareError::VaultNotFound);
        };
        if best.record.generation < min_generation {
            return Err(DeviceShareError::VaultRollbackDetected);
        }
        Ok((best.sequence, best.record))
    }

    fn write_next(
        &mut self,
        share_id: ShareId,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
        record: &VaultRecord,
    ) -> Result<u64, DeviceShareError> {
        self.ensure_safe_dir()?;

        // Determine current highest valid sequence (if any) to choose the
        // alternating slot and increment sequence monotonically.
        // Slots that cannot be read are not the same as slots that are bad:
        // guessing could overwrite the newest one and restart the sequence.
        let best = match self.inspect_slots(share_id, None, k_share, tpm_hmac) {
            Ok(best) => best,
            Err(e @ (DeviceShareError::VaultIo(_) | DeviceShareError::UnsafeVaultPath)) => {
                return Err(e);
            }
            Err(_) => None,
        };

        let (target_idx, next_seq) = match best {
            Some(b) => (1 - b.slot_idx, b.sequence.saturating_add(1)),
            None => (0, 1),
        };

        let sealed = seal_vault_slot(share_id, next_seq, k_share, tpm_hmac, record)?;
        let (slot_a, slot_b, tmp_path) = self.slot_paths(share_id);
        let target_path = if target_idx == 0 { &slot_a } else { &slot_b };

        if let Ok(meta) = fs::symlink_metadata(&tmp_path)
            && meta.file_type().is_symlink()
        {
            return Err(DeviceShareError::UnsafeVaultPath);
        }
        if let Ok(meta) = fs::symlink_metadata(target_path)
            && meta.file_type().is_symlink()
        {
            return Err(DeviceShareError::UnsafeVaultPath);
        }

        // A leftover temp file is replaced, never opened: `create_new` does
        // not follow a link planted after the check above.
        if let Err(e) = fs::remove_file(&tmp_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(DeviceShareError::VaultIo(format!("remove temp vault: {e}")));
        }

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| DeviceShareError::VaultIo(format!("create temp vault: {e}")))?;
            file.write_all(&sealed)
                .map_err(|e| DeviceShareError::VaultIo(format!("write temp vault: {e}")))?;
            file.sync_all()
                .map_err(|e| DeviceShareError::VaultIo(format!("sync temp vault: {e}")))?;
        }

        fs::rename(&tmp_path, target_path)
            .map_err(|e| DeviceShareError::VaultIo(format!("rename vault slot: {e}")))?;

        // Best-effort directory fsync (Unix persists directory entry; Windows/FAT32 may not allow).
        if let Ok(dir_handle) = File::open(&self.dir) {
            let _ = dir_handle.sync_all();
        }

        // Read back and verify AEAD authentication.
        let readback = Self::read_slot_file(target_path)?
            .ok_or_else(|| DeviceShareError::VaultIo("vault slot missing after rename".into()))?;
        let (meta, _) = open_vault_slot(&readback, share_id, k_share, tpm_hmac)?;
        if meta.sequence != next_seq {
            return Err(DeviceShareError::VaultCorrupt);
        }

        Ok(next_seq)
    }
}
