//! Hardware identity binding: pure raw SMBIOS parser, placeholder rejection,
//! HMAC-SHA256 factor enrolment/verification, and typed TPM extension point.

use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{DeviceShareError, Key32};
use crate::redact::REDACTED;

type HmacSha256 = Hmac<Sha256>;

/// Maximum raw SMBIOS table size accepted (4 MiB).
pub const MAX_SMBIOS_TABLE_BYTES: usize = 4 * 1024 * 1024;

/// SMBIOS structure type 1: System Information.
const SMBIOS_TYPE_SYSTEM_INFO: u8 = 1;
/// SMBIOS structure type 2: Baseboard (Module) Information.
const SMBIOS_TYPE_BASEBOARD_INFO: u8 = 2;
/// SMBIOS structure type 127: End-of-Table.
const SMBIOS_TYPE_END_OF_TABLE: u8 = 127;

/// Kind of hardware identity factor bound to a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FactorKind {
    SmbiosSystemUuid,
    SmbiosSystemSerial,
    SmbiosBaseboardSerial,
    /// Reserved typed extension point for TPM 2.0 endorsement HMAC.
    TpmHmac,
}

impl FactorKind {
    /// Domain-separation label included in `HMAC-SHA256(K_share, label || 0x00 || value)`.
    pub const fn label(self) -> &'static [u8] {
        match self {
            FactorKind::SmbiosSystemUuid => b"smbios.system_uuid.v1",
            FactorKind::SmbiosSystemSerial => b"smbios.system_serial.v1",
            FactorKind::SmbiosBaseboardSerial => b"smbios.baseboard_serial.v1",
            FactorKind::TpmHmac => b"tpm.endorsement_hmac.v1",
        }
    }

    /// Human-readable factor name for status display (never includes values).
    pub const fn display_name(self) -> &'static str {
        match self {
            FactorKind::SmbiosSystemUuid => "SMBIOS UUID",
            FactorKind::SmbiosSystemSerial => "system serial",
            FactorKind::SmbiosBaseboardSerial => "board serial",
            FactorKind::TpmHmac => "TPM",
        }
    }
}

/// Raw hardware factor value, zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct HardwareFactor {
    pub kind: FactorKind,
    value: Zeroizing<Vec<u8>>,
}

impl HardwareFactor {
    /// Creates a new [`HardwareFactor`] from raw bytes.
    pub fn new(kind: FactorKind, value: Vec<u8>) -> Self {
        Self {
            kind,
            value: Zeroizing::new(value),
        }
    }

    /// Explicit access to raw factor bytes.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.value
    }
}

impl fmt::Debug for HardwareFactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardwareFactor")
            .field("kind", &self.kind)
            .field("value", &REDACTED)
            .finish()
    }
}

/// Enrolled factor stored in share metadata/bundle (HMAC only, never raw value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledFactor {
    pub kind: FactorKind,
    pub mac: [u8; 32],
}

/// Extracted, placeholder-filtered SMBIOS identifiers from a raw table.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SmbiosIdentifiers {
    pub system_uuid: Option<[u8; 16]>,
    pub system_serial: Option<String>,
    pub baseboard_serial: Option<String>,
}

impl fmt::Debug for SmbiosIdentifiers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbiosIdentifiers")
            .field("has_system_uuid", &self.system_uuid.is_some())
            .field("has_system_serial", &self.system_serial.is_some())
            .field("has_baseboard_serial", &self.baseboard_serial.is_some())
            .finish()
    }
}

impl SmbiosIdentifiers {
    /// Converts valid SMBIOS identifiers into [`HardwareFactor`] entries.
    pub fn into_factors(self) -> Vec<HardwareFactor> {
        let mut factors = Vec::with_capacity(3);
        if let Some(uuid) = self.system_uuid {
            factors.push(HardwareFactor::new(
                FactorKind::SmbiosSystemUuid,
                uuid.to_vec(),
            ));
        }
        if let Some(serial) = self.system_serial {
            factors.push(HardwareFactor::new(
                FactorKind::SmbiosSystemSerial,
                serial.into_bytes(),
            ));
        }
        if let Some(serial) = self.baseboard_serial {
            factors.push(HardwareFactor::new(
                FactorKind::SmbiosBaseboardSerial,
                serial.into_bytes(),
            ));
        }
        factors
    }
}

/// Typed extension point for future TPM 2.0 endorsement-hierarchy HMAC binding.
///
/// TPM 2.0 is out of scope for phase 1; callers pass [`NoTpmProvider`].
pub trait TpmFactorProvider {
    /// Derives a PCR-free deterministic HMAC under the endorsement hierarchy,
    /// or returns `Ok(None)` when TPM binding is not configured/available.
    fn endorsement_hmac(&self, salt: &[u8])
    -> Result<Option<Zeroizing<Vec<u8>>>, DeviceShareError>;
}

/// Default no-op TPM provider used while TPM 2.0 binding is out of scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTpmProvider;

impl TpmFactorProvider for NoTpmProvider {
    fn endorsement_hmac(
        &self,
        _salt: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, DeviceShareError> {
        Ok(None)
    }
}

/// Abstraction over hardware identity sources so tests can inject synthetic
/// fixtures without touching live firmware.
pub trait HardwareFactorProvider {
    fn collect_factors(&self) -> Result<Vec<HardwareFactor>, DeviceShareError>;
}

/// Test/fixture provider returning a fixed list of [`HardwareFactor`]s.
#[derive(Debug, Clone)]
pub struct StaticHardwareProvider {
    factors: Vec<HardwareFactor>,
}

impl StaticHardwareProvider {
    pub fn new(factors: Vec<HardwareFactor>) -> Self {
        Self { factors }
    }
}

impl HardwareFactorProvider for StaticHardwareProvider {
    fn collect_factors(&self) -> Result<Vec<HardwareFactor>, DeviceShareError> {
        Ok(self.factors.clone())
    }
}

/// Reads raw SMBIOS bytes from Linux sysfs (`/sys/firmware/dmi/tables/DMI`)
/// without following symlinks and enforcing [`MAX_SMBIOS_TABLE_BYTES`].
#[cfg(target_os = "linux")]
pub fn read_linux_smbios_table() -> Result<Vec<u8>, DeviceShareError> {
    use std::fs::{self, File};
    use std::io::Read;

    const DMI_PATH: &str = "/sys/firmware/dmi/tables/DMI";
    let meta = fs::symlink_metadata(DMI_PATH)
        .map_err(|e| DeviceShareError::HardwareIo(format!("stat DMI table: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DeviceShareError::HardwareIo(
            "DMI table path is not a regular file".to_owned(),
        ));
    }
    if meta.len() > MAX_SMBIOS_TABLE_BYTES as u64 {
        return Err(DeviceShareError::SizeLimitExceeded);
    }

    let file = File::open(DMI_PATH)
        .map_err(|e| DeviceShareError::HardwareIo(format!("open DMI table: {e}")))?;
    let mut buf = Vec::new();
    let read_bytes = file
        .take((MAX_SMBIOS_TABLE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| DeviceShareError::HardwareIo(format!("read DMI table: {e}")))?;
    if read_bytes > MAX_SMBIOS_TABLE_BYTES {
        return Err(DeviceShareError::SizeLimitExceeded);
    }
    Ok(buf)
}

/// Parses a raw SMBIOS structure table (DMTF DSP0134) and extracts valid,
/// non-placeholder system UUID, system serial, and baseboard serial.
///
/// Parsing raw bytes in shared code guarantees identical UUID byte order on
/// Windows (`GetSystemFirmwareTable('RSMB')`) and Linux (`/sys/firmware/dmi/tables/DMI`).
pub fn parse_smbios_table(table: &[u8]) -> Result<SmbiosIdentifiers, DeviceShareError> {
    if table.len() > MAX_SMBIOS_TABLE_BYTES {
        return Err(DeviceShareError::SizeLimitExceeded);
    }
    let mut out = SmbiosIdentifiers::default();
    let mut offset = 0usize;

    while offset < table.len() {
        if offset + 4 > table.len() {
            return Err(DeviceShareError::MalformedSmbios);
        }
        let struct_type = table[offset];
        let formatted_len = table[offset + 1] as usize;
        if formatted_len < 4 {
            return Err(DeviceShareError::MalformedSmbios);
        }
        let formatted_end = offset
            .checked_add(formatted_len)
            .ok_or(DeviceShareError::MalformedSmbios)?;
        if formatted_end > table.len() {
            return Err(DeviceShareError::MalformedSmbios);
        }
        let formatted = &table[offset..formatted_end];

        // Parse unformatted string-set terminated by a double NUL (0x00, 0x00).
        let (strings, next_offset) = parse_string_set(table, formatted_end)?;

        match struct_type {
            SMBIOS_TYPE_END_OF_TABLE => {
                break;
            }
            SMBIOS_TYPE_SYSTEM_INFO => {
                if out.system_serial.is_none() && formatted.len() >= 8 {
                    let idx = formatted[7];
                    if let Some(s) = lookup_smbios_string(&strings, idx)
                        && let Some(clean) = normalize_valid_serial(s)
                    {
                        out.system_serial = Some(clean);
                    }
                }
                if out.system_uuid.is_none() && formatted.len() >= 24 {
                    let mut uuid = [0u8; 16];
                    uuid.copy_from_slice(&formatted[8..24]);
                    if !is_placeholder_uuid(&uuid) {
                        out.system_uuid = Some(uuid);
                    }
                }
            }
            SMBIOS_TYPE_BASEBOARD_INFO
                if out.baseboard_serial.is_none() && formatted.len() >= 8 =>
            {
                let idx = formatted[7];
                if let Some(s) = lookup_smbios_string(&strings, idx)
                    && let Some(clean) = normalize_valid_serial(s)
                {
                    out.baseboard_serial = Some(clean);
                }
            }
            _ => {}
        }

        offset = next_offset;
    }

    Ok(out)
}

fn parse_string_set(table: &[u8], start: usize) -> Result<(Vec<&[u8]>, usize), DeviceShareError> {
    if start + 2 > table.len() {
        return Err(DeviceShareError::MalformedSmbios);
    }
    if table[start] == 0 && table[start + 1] == 0 {
        return Ok((Vec::new(), start + 2));
    }

    let mut strings = Vec::new();
    let mut pos = start;
    loop {
        let Some(rel_nul) = table[pos..].iter().position(|&b| b == 0) else {
            return Err(DeviceShareError::MalformedSmbios);
        };
        let nul_pos = pos + rel_nul;
        strings.push(&table[pos..nul_pos]);
        let after_nul = nul_pos + 1;
        if after_nul >= table.len() {
            return Err(DeviceShareError::MalformedSmbios);
        }
        if table[after_nul] == 0 {
            return Ok((strings, after_nul + 1));
        }
        pos = after_nul;
    }
}

fn lookup_smbios_string<'a>(strings: &[&'a [u8]], one_based_idx: u8) -> Option<&'a [u8]> {
    if one_based_idx == 0 {
        return None;
    }
    strings.get((one_based_idx as usize) - 1).copied()
}

/// Returns `true` if a 16-byte SMBIOS UUID is all zeros or all `0xFF`.
pub fn is_placeholder_uuid(uuid: &[u8; 16]) -> bool {
    uuid.iter().all(|&b| b == 0x00) || uuid.iter().all(|&b| b == 0xFF)
}

/// Returns `true` if a serial string is empty or a known OEM/vendor placeholder.
pub fn is_placeholder_serial(serial: &str) -> bool {
    normalize_valid_serial(serial.as_bytes()).is_none()
}

fn normalize_valid_serial(raw: &[u8]) -> Option<String> {
    let Ok(s) = std::str::from_utf8(raw) else {
        return None;
    };
    let trimmed = s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0');
    if trimmed.is_empty() {
        return None;
    }
    // Reject control characters or non-ASCII bytes.
    if trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return None;
    }
    if !trimmed.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return None;
    }

    // Collapse internal whitespace and lowercase for placeholder comparison.
    let normalized = trimmed
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if normalized.bytes().all(|b| b == b'0')
        || normalized.bytes().all(|b| b == b'f')
        || normalized.bytes().all(|b| b == b'x')
    {
        return None;
    }

    let stripped = normalized.trim_end_matches('.');
    const PLACEHOLDERS: &[&str] = &[
        "to be filled by o.e.m",
        "to be filled by oem",
        "default string",
        "not specified",
        "not applicable",
        "n/a",
        "na",
        "none",
        "null",
        "unknown",
        "undefined",
        "empty",
        "invalid",
        "system serial number",
        "baseboard serial number",
        "chassis serial number",
        "serial number",
        "serial",
        "board serial",
        "chassis serial",
        "oem",
        "o.e.m",
        "standard",
        "12345678",
        "123456789",
        "1234567890",
        "0123456789",
        "mb-1234567890",
    ];
    if PLACEHOLDERS.contains(&stripped) {
        return None;
    }

    Some(trimmed.to_owned())
}

fn compute_factor_mac(k_share: &Key32, factor: &HardwareFactor) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(k_share.expose_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(factor.kind.label());
    mac.update(&[0x00]);
    mac.update(factor.expose_bytes());
    mac.finalize().into_bytes().into()
}

/// Enrols all provided hardware factors using `HMAC-SHA256(K_share, label || 0x00 || value)`.
///
/// Refuses enrolment if `factors` is empty or contains duplicate factor kinds.
pub fn enroll_factors(
    k_share: &Key32,
    factors: &[HardwareFactor],
) -> Result<Vec<EnrolledFactor>, DeviceShareError> {
    if factors.is_empty() {
        return Err(DeviceShareError::NoValidHardwareFactor);
    }
    let mut by_kind = BTreeMap::new();
    for factor in factors {
        if factor.expose_bytes().is_empty() {
            return Err(DeviceShareError::NoValidHardwareFactor);
        }
        let mac = compute_factor_mac(k_share, factor);
        if by_kind.insert(factor.kind, mac).is_some() {
            return Err(DeviceShareError::InvalidFormat("duplicate hardware factor"));
        }
    }
    Ok(by_kind
        .into_iter()
        .map(|(kind, mac)| EnrolledFactor { kind, mac })
        .collect())
}

/// Verifies that **all** enrolled factors are present in `current` and match in
/// constant time. Missing or mismatched factors fail with [`DeviceShareError::WrongMachine`].
pub fn verify_factors(
    k_share: &Key32,
    enrolled: &[EnrolledFactor],
    current: &[HardwareFactor],
) -> Result<(), DeviceShareError> {
    if enrolled.is_empty() {
        return Err(DeviceShareError::WrongMachine);
    }
    let mut current_map = BTreeMap::new();
    for f in current {
        current_map.insert(f.kind, f);
    }

    for expected in enrolled {
        let Some(actual) = current_map.get(&expected.kind) else {
            return Err(DeviceShareError::WrongMachine);
        };
        let actual_mac = compute_factor_mac(k_share, actual);
        if !bool::from(actual_mac.ct_eq(&expected.mac)) {
            return Err(DeviceShareError::WrongMachine);
        }
    }
    Ok(())
}

/// Computes a canonical SHA-256 digest of the machine's hardware factors for
/// mixing into the bundle KDF (`HKDF` info).
pub fn factors_kdf_digest(factors: &[HardwareFactor]) -> [u8; 32] {
    let mut sorted = BTreeMap::new();
    for f in factors {
        sorted.insert(f.kind, f.expose_bytes());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"burrow-factors-kdf/v1");
    hasher.update((sorted.len() as u32).to_le_bytes());
    for (kind, value) in sorted {
        let label = kind.label();
        hasher.update((label.len() as u32).to_le_bytes());
        hasher.update(label);
        hasher.update((value.len() as u32).to_le_bytes());
        hasher.update(value);
    }
    hasher.finalize().into()
}
