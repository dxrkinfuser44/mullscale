//! Encrypted enrolment bundle (`*.burrowshare`): Argon2id + HKDF-SHA256 +
//! XChaCha20-Poly1305 with the versioned header as AAD.
//!
//! The Mullvad account number is **never** stored in the bundle.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::hwid::{EnrolledFactor, HardwareFactor, factors_kdf_digest, verify_factors};
use super::{DeviceRecord, DeviceShareError, Key32, ShareId, ShareMode, VaultLocator};
use crate::redact::{REDACTED, SecretString};

/// Bundle format magic bytes.
pub const BUNDLE_MAGIC: &[u8; 8] = b"BRWSHR01";
/// Current bundle format version.
pub const BUNDLE_VERSION: u16 = 1;
/// Fixed header size: magic(8) + version(2) + m_kib(4) + t(4) + p(4) + salt(16) + nonce(24).
pub const BUNDLE_HEADER_LEN: usize = 62;
/// Poly1305 authentication tag length.
const AEAD_TAG_LEN: usize = 16;
/// Strict upper bound on bundle size (64 KiB).
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024;
/// Maximum bundle lifetime (24 hours).
pub const MAX_BUNDLE_TTL_SECS: i64 = 24 * 60 * 60;

/// Argon2id parameter floor and ceiling to prevent downgrade or DoS.
pub const MIN_ARGON2_M_KIB: u32 = 64 * 1024; // 64 MiB
pub const MAX_ARGON2_M_KIB: u32 = 512 * 1024; // 512 MiB
pub const MIN_ARGON2_T_COST: u32 = 2;
pub const MAX_ARGON2_T_COST: u32 = 16;
pub const MIN_ARGON2_P_COST: u32 = 1;
pub const MAX_ARGON2_P_COST: u32 = 8;

/// Argon2id KDF parameters stored in the authenticated bundle header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    /// Design-doc default: 256 MiB, 3 iterations, 1 lane.
    fn default() -> Self {
        Self {
            m_kib: 256 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    /// Validates parameters against the floor and ceiling.
    pub fn validate(self) -> Result<(), DeviceShareError> {
        if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&self.m_kib)
            || !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&self.t_cost)
            || !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&self.p_cost)
        {
            return Err(DeviceShareError::KdfParamsOutOfBounds);
        }
        Ok(())
    }
}

/// Plaintext payload inside an enrolment bundle. Never contains an account number.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundlePayload {
    pub share_id: ShareId,
    pub created_at: i64,
    pub expires_at: i64,
    pub mode: ShareMode,
    pub device: DeviceRecord,
    pub key_generation: u64,
    pub k_share: Key32,
    pub enrolled_factors: Vec<EnrolledFactor>,
    pub vault_locator: Option<VaultLocator>,
}

impl fmt::Debug for BundlePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BundlePayload")
            .field("share_id", &self.share_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("mode", &self.mode)
            .field("device", &self.device)
            .field("key_generation", &self.key_generation)
            .field("k_share", &REDACTED)
            .field("enrolled_factors", &self.enrolled_factors.len())
            .field("vault_locator", &self.vault_locator)
            .finish()
    }
}

/// Seals `payload` into a versioned `*.burrowshare` bundle using OS randomness,
/// Argon2id, HKDF-SHA256 bound to `current_factors`, and XChaCha20-Poly1305.
pub fn seal_bundle(
    payload: &BundlePayload,
    passphrase: &SecretString,
    current_factors: &[HardwareFactor],
    params: Argon2Params,
) -> Result<Vec<u8>, DeviceShareError> {
    params.validate()?;
    if passphrase.expose_secret().is_empty() {
        return Err(DeviceShareError::InvalidFormat("empty passphrase"));
    }
    if payload.expires_at < payload.created_at {
        return Err(DeviceShareError::InvalidFormat(
            "bundle expires_at before created_at",
        ));
    }
    if payload.expires_at - payload.created_at > MAX_BUNDLE_TTL_SECS {
        return Err(DeviceShareError::BundleTtlExceeded);
    }
    if current_factors.is_empty() || payload.enrolled_factors.is_empty() {
        return Err(DeviceShareError::NoValidHardwareFactor);
    }
    verify_factors(&payload.k_share, &payload.enrolled_factors, current_factors)?;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|_| DeviceShareError::RngUnavailable)?;
    getrandom::fill(&mut nonce).map_err(|_| DeviceShareError::RngUnavailable)?;

    let mut header = [0u8; BUNDLE_HEADER_LEN];
    header[0..8].copy_from_slice(BUNDLE_MAGIC);
    header[8..10].copy_from_slice(&BUNDLE_VERSION.to_le_bytes());
    header[10..14].copy_from_slice(&params.m_kib.to_le_bytes());
    header[14..18].copy_from_slice(&params.t_cost.to_le_bytes());
    header[18..22].copy_from_slice(&params.p_cost.to_le_bytes());
    header[22..38].copy_from_slice(&salt);
    header[38..62].copy_from_slice(&nonce);

    let key = derive_bundle_key(passphrase, params, &salt, current_factors)?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|_| DeviceShareError::InvalidFormat("serialize bundle"))?,
    );
    if BUNDLE_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN > MAX_BUNDLE_BYTES {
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
        .map_err(|_| DeviceShareError::BundleAuthFailed)?;

    let mut out = Vec::with_capacity(BUNDLE_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens, authenticates, and validates a `*.burrowshare` bundle.
///
/// Wrong passphrases, wrong machine factors, tampered headers/ciphertexts, and
/// truncated inputs all fail with [`DeviceShareError::BundleAuthFailed`] or a
/// format/size error before decryption.
pub fn open_bundle(
    bytes: &[u8],
    passphrase: &SecretString,
    current_factors: &[HardwareFactor],
    now_unix_secs: i64,
) -> Result<BundlePayload, DeviceShareError> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(DeviceShareError::SizeLimitExceeded);
    }
    if bytes.len() < BUNDLE_HEADER_LEN + AEAD_TAG_LEN {
        return Err(DeviceShareError::InvalidFormat("bundle too short"));
    }
    if current_factors.is_empty() {
        return Err(DeviceShareError::NoValidHardwareFactor);
    }

    let header = &bytes[..BUNDLE_HEADER_LEN];
    if &header[0..8] != BUNDLE_MAGIC {
        return Err(DeviceShareError::InvalidFormat("bad bundle magic"));
    }
    let version = u16::from_le_bytes([header[8], header[9]]);
    if version != BUNDLE_VERSION {
        return Err(DeviceShareError::InvalidFormat(
            "unsupported bundle version",
        ));
    }
    let params = Argon2Params {
        m_kib: u32::from_le_bytes([header[10], header[11], header[12], header[13]]),
        t_cost: u32::from_le_bytes([header[14], header[15], header[16], header[17]]),
        p_cost: u32::from_le_bytes([header[18], header[19], header[20], header[21]]),
    };
    params.validate()?;

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&header[22..38]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&header[38..62]);

    let key = derive_bundle_key(passphrase, params, &salt, current_factors)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| DeviceShareError::KdfFailed)?;
    let xnonce = XNonce::from(nonce);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &bytes[BUNDLE_HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| DeviceShareError::BundleAuthFailed)?,
    );

    let payload: BundlePayload = serde_json::from_slice(plaintext.as_slice())
        .map_err(|_| DeviceShareError::InvalidFormat("corrupt bundle payload"))?;

    if payload.expires_at < payload.created_at {
        return Err(DeviceShareError::InvalidFormat(
            "bundle expires_at before created_at",
        ));
    }
    if payload.expires_at - payload.created_at > MAX_BUNDLE_TTL_SECS {
        return Err(DeviceShareError::BundleTtlExceeded);
    }
    if now_unix_secs > payload.expires_at {
        return Err(DeviceShareError::BundleExpired);
    }

    verify_factors(&payload.k_share, &payload.enrolled_factors, current_factors)?;
    Ok(payload)
}

fn derive_bundle_key(
    passphrase: &SecretString,
    params: Argon2Params,
    salt: &[u8; 16],
    current_factors: &[HardwareFactor],
) -> Result<Zeroizing<[u8; 32]>, DeviceShareError> {
    let a2_params = Params::new(params.m_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| DeviceShareError::KdfParamsOutOfBounds)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut ikm = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.expose_secret().as_bytes(), salt, ikm.as_mut())
        .map_err(|_| DeviceShareError::KdfFailed)?;

    let factor_digest = factors_kdf_digest(current_factors);
    let mut info = Vec::with_capacity(15 + 32);
    info.extend_from_slice(b"burrow-share/v1");
    info.extend_from_slice(&factor_digest);

    let hk = Hkdf::<Sha256>::new(Some(salt), ikm.as_ref());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut())
        .map_err(|_| DeviceShareError::KdfFailed)?;
    Ok(out)
}
