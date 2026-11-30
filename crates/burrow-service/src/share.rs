//! Service-side device-share persistence and hardware factor reading.
//!
//! Uses `burrow_core::device_share` for SMBIOS parsing, placeholder rejection,
//! and state types, and `burrow_winsys::smbios::read_raw_smbios` on Windows /
//! `read_linux_smbios_table` on Linux.

use burrow_core::device_share::DeviceShareError;
use burrow_core::device_share::hwid::{HardwareFactor, parse_smbios_table};
use burrow_core::device_share::state::ShareState;
use serde::{Deserialize, Serialize};

use crate::mullvad::share_ext::DaemonShareStatus;
use crate::persist::{DEVICE_SHARE_FILE, Loaded, PersistError, Store};

/// Service-side persisted device-share marker/metadata (`device-share.json`).
/// Never stores an account number, private key, or passphrase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceShareRecord {
    pub device_id: String,
    pub device_name: String,
    pub key_generation: u64,
    pub bound_factors: Vec<String>,
    /// The device is held as a lease (patch 0013): the driver takes it over
    /// before every connect. Absent in records from older builds.
    #[serde(default)]
    pub lease: bool,
}

impl ServiceShareRecord {
    pub fn from_daemon_status(st: &DaemonShareStatus) -> Self {
        Self {
            device_id: st.device_id.clone(),
            device_name: st.device_name.clone(),
            key_generation: st.key_generation,
            bound_factors: st.bound_factors.clone(),
            lease: st.lease,
        }
    }
}

/// Outcome of inspecting the service-side `device-share.json` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareRecordPresence {
    Missing,
    Present(ServiceShareRecord),
    Corrupt(String),
}

pub fn load_share_record(store: &Store) -> ShareRecordPresence {
    match store.load::<ServiceShareRecord>(DEVICE_SHARE_FILE) {
        Loaded::Missing => ShareRecordPresence::Missing,
        Loaded::Ok(rec) => ShareRecordPresence::Present(rec),
        Loaded::Rejected(reason) => ShareRecordPresence::Corrupt(reason),
    }
}

pub fn save_share_record(store: &Store, rec: &ServiceShareRecord) -> Result<(), PersistError> {
    store.save(DEVICE_SHARE_FILE, rec)
}

pub fn remove_share_record(store: &Store) -> Result<(), PersistError> {
    store.remove(DEVICE_SHARE_FILE)
}

/// Reads the local machine's SMBIOS hardware factors.
/// Fails closed with `DeviceShareError::NoValidHardwareFactor` if no valid
/// non-placeholder SMBIOS factor is present.
pub fn read_local_smbios_factors() -> Result<Vec<HardwareFactor>, DeviceShareError> {
    #[cfg(windows)]
    let table = {
        let raw =
            burrow_winsys::read_raw_smbios().map_err(|_| DeviceShareError::MalformedSmbios)?;
        raw.table
    };
    #[cfg(target_os = "linux")]
    let table = burrow_core::device_share::hwid::read_linux_smbios_table()?;
    #[cfg(not(any(windows, target_os = "linux")))]
    let table: Vec<u8> = return Err(DeviceShareError::NoValidHardwareFactor);

    let ids = parse_smbios_table(&table)?;
    let factors = ids.into_factors();
    if factors.is_empty() {
        return Err(DeviceShareError::NoValidHardwareFactor);
    }
    Ok(factors)
}

/// User-facing guidance for a `ShareState`.
pub fn share_guidance(state: ShareState) -> &'static str {
    match state {
        ShareState::NotShared | ShareState::Healthy => "",
        ShareState::NoVault => {
            "No sync vault configured; timed key rotation is disabled for this shared device."
        }
        ShareState::VaultUnavailable => "Rotation paused; the shared partition is not available.",
        ShareState::Stale => {
            "The device key changed outside this share. Traffic stays blocked. Check that no other copy is running, then run takeover."
        }
        ShareState::WrongMachine => {
            "This installation is enrolled for a different computer (or its board was replaced). Leave the share and log in."
        }
        ShareState::Revoked => {
            "The shared device was removed from the account. Leave, then log in."
        }
        ShareState::Corrupt => {
            "The device share state is corrupt or unknown. Traffic stays blocked until repaired or left."
        }
    }
}
