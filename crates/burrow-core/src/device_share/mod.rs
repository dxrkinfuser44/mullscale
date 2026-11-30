//! Core library for sharing a single Mullvad WireGuard device across OS
//! installs on one physical computer (dual boot).
//!
//! This module implements:
//!
//! * [`hwid`] — raw SMBIOS table parsing, placeholder rejection, HMAC-SHA256
//!   hardware factor binding, and a typed TPM extension point.
//! * [`bundle`] — Argon2id + XChaCha20-Poly1305 encrypted enrolment bundles
//!   (`*.burrowshare`), binding machine identity into the KDF and never storing
//!   the Mullvad account number.
//! * [`vault`] — FAT32/ESP-compatible dual-slot encrypted sync vault with
//!   atomic replacement, monotonic sequence/generation counters, and rollback
//!   detection.
//! * [`state`] — fail-closed state machine and reconcile logic for both
//!   drop-in pairs and stock-app-on-one-side setups.

use std::fmt;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::redact::{REDACTED, SecretString};

pub mod bundle;
pub mod hwid;
pub mod state;
pub mod vault;

#[cfg(test)]
mod tests;

/// Creates a 128-bit-random, 12-word English BIP-39 passphrase for an
/// enrolment bundle. The returned value redacts itself from `Debug`.
pub fn generate_share_passphrase() -> Result<SecretString, DeviceShareError> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *entropy).map_err(|_| DeviceShareError::RngUnavailable)?;
    let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &entropy[..])
        .map_err(|_| DeviceShareError::RngUnavailable)?;
    Ok(SecretString::new(mnemonic.to_string()))
}

/// Accepts only canonical 12-word English BIP-39 mnemonics for share bundles.
pub fn validate_share_passphrase(raw: &str) -> Result<(), DeviceShareError> {
    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, raw)
        .map_err(|_| DeviceShareError::InvalidFormat("invalid share passphrase"))?;
    if mnemonic.words().count() != 12 || mnemonic.to_string() != raw {
        return Err(DeviceShareError::InvalidFormat(
            "share passphrase must be a canonical 12-word English BIP-39 mnemonic",
        ));
    }
    Ok(())
}

/// Domain-separated 16-byte identifier for a device-share group.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShareId([u8; 16]);

impl ShareId {
    /// Generates a fresh random [`ShareId`] from the OS CSPRNG.
    pub fn random() -> Result<Self, DeviceShareError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| DeviceShareError::RngUnavailable)?;
        Ok(Self(bytes))
    }

    /// Wraps raw 16 bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hex encoding (32 ASCII characters, FAT32-safe).
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        for b in self.0 {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    /// Parses a 32-character hex [`ShareId`].
    pub fn from_hex(s: &str) -> Result<Self, DeviceShareError> {
        if s.len() != 32 || !s.is_ascii() {
            return Err(DeviceShareError::InvalidFormat("invalid share_id length"));
        }
        let mut out = [0u8; 16];
        for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0])?;
            let lo = hex_nibble(chunk[1])?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn hex_nibble(b: u8) -> Result<u8, DeviceShareError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DeviceShareError::InvalidFormat("invalid hex in share_id")),
    }
}

impl fmt::Debug for ShareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareId({})", self.to_hex())
    }
}

impl fmt::Display for ShareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte secret key material (zeroized on drop, never printed).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32([u8; 32]);

impl Key32 {
    /// Wraps a 32-byte secret key.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random 32-byte key from the OS CSPRNG.
    pub fn random() -> Result<Self, DeviceShareError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| DeviceShareError::RngUnavailable)?;
        Ok(Self(*bytes))
    }

    /// Explicit access to the raw key bytes. Never pass to logs or diagnostics.
    pub const fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for Key32 {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Key32 {}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Serialize for Key32 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Key32 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        Ok(Self(bytes))
    }
}

/// 32-byte WireGuard public key (non-secret).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey32([u8; 32]);

impl PublicKey32 {
    /// Wraps a 32-byte public key.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PublicKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey32({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Tunnel IP addresses assigned by Mullvad to the shared device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelAddresses {
    pub ipv4: Ipv4Net,
    pub ipv6: Option<Ipv6Net>,
}

/// WireGuard keypair + tunnel addresses for one key generation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelKeyRecord {
    pub private_key: Key32,
    pub public_key: PublicKey32,
    pub addresses: TunnelAddresses,
    pub created_at: i64,
}

impl fmt::Debug for TunnelKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelKeyRecord")
            .field("private_key", &REDACTED)
            .field("public_key", &self.public_key)
            .field("addresses", &self.addresses)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Shared Mullvad device metadata. Deliberately excludes the account number.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub wg_data: TunnelKeyRecord,
    pub hijack_dns: bool,
    pub created_at: i64,
}

impl fmt::Debug for DeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("wg_data", &self.wg_data)
            .field("hijack_dns", &self.hijack_dns)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Location of the shared sync vault on an ESP or shared FAT32/exFAT volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultLocator {
    pub gpt_partuuid: String,
    pub rel_path: String,
}

/// Which pairing model this installation is configured for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareMode {
    /// Both OS installs run the Burrow drop-in daemon and coordinate via vault.
    DropInPair,
    /// The other OS runs the stock Mullvad app; this OS adopts state only and
    /// cannot prevent the stock side from rotating keys on its own.
    StockCompanion,
}

/// Errors produced by `device_share` operations. Messages never include keys,
/// passphrases, or account numbers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeviceShareError {
    #[error("OS random number generator unavailable")]
    RngUnavailable,
    #[error("invalid format: {0}")]
    InvalidFormat(&'static str),
    #[error("input exceeds maximum allowed size")]
    SizeLimitExceeded,
    #[error("Argon2id parameters out of allowed bounds")]
    KdfParamsOutOfBounds,
    #[error("Argon2id key derivation failed")]
    KdfFailed,
    #[error("bundle decryption or authentication failed")]
    BundleAuthFailed,
    #[error("enrolment bundle has expired")]
    BundleExpired,
    #[error("enrolment bundle TTL exceeds maximum")]
    BundleTtlExceeded,
    #[error("no valid hardware identity factors available for enrolment")]
    NoValidHardwareFactor,
    #[error("hardware identity does not match enrolled machine")]
    WrongMachine,
    #[error("SMBIOS table is malformed or truncated")]
    MalformedSmbios,
    #[error("hardware identity reader I/O error: {0}")]
    HardwareIo(String),
    #[error("vault not found")]
    VaultNotFound,
    #[error("vault is corrupt or failed authentication")]
    VaultCorrupt,
    #[error("vault generation rollback detected")]
    VaultRollbackDetected,
    #[error("vault share_id or device_id mismatch")]
    VaultIdentityMismatch,
    #[error("vault path is unsafe (symlink or invalid path)")]
    UnsafeVaultPath,
    #[error("vault I/O error: {0}")]
    VaultIo(String),
}
