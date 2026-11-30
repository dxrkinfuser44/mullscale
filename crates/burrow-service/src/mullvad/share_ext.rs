//! Wire contract for the Burrow device-share patch-series RPCs on the
//! daemon's `ManagementService` (see `docs/design/dual-boot-device.md`,
//! section 4.1).
//!
//! Hand-written prost messages so `burrow-service` builds against the pinned
//! upstream schema whether or not the patch has landed in the submodule's
//! `.proto` yet. An unpatched daemon answers `UNIMPLEMENTED`, which
//! `burrow-service` maps to a clear "daemon does not support device sharing"
//! failure (fail closed).

use burrow_core::device_share::VaultLocator;
use burrow_core::device_share::state::ShareState;

use super::{MullvadError, bounded};

pub const GET_DEVICE_SHARE_STATUS_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/GetDeviceShareStatus";
pub const EXPORT_DEVICE_SHARE_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/ExportDeviceShare";
pub const IMPORT_DEVICE_SHARE_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/ImportDeviceShare";
pub const TAKEOVER_DEVICE_SHARE_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/TakeoverDeviceShare";
pub const LEAVE_DEVICE_SHARE_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/LeaveDeviceShare";

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct VaultLocatorMsg {
    #[prost(string, tag = "1")]
    pub gpt_partuuid: String,
    #[prost(string, tag = "2")]
    pub rel_path: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
#[prost(skip_debug)]
pub struct DeviceShareExportRequestMsg {
    #[prost(string, tag = "1")]
    pub passphrase: String,
    #[prost(message, optional, tag = "2")]
    pub vault: Option<VaultLocatorMsg>,
    #[prost(message, optional, tag = "3")]
    pub ttl: Option<prost_types::Duration>,
}

// Both carry secrets: the type name only.
impl std::fmt::Debug for DeviceShareExportRequestMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceShareExportRequestMsg { .. }")
    }
}

impl std::fmt::Debug for DeviceShareImportRequestMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceShareImportRequestMsg { .. }")
    }
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DeviceShareExportMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub bundle: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
#[prost(skip_debug)]
pub struct DeviceShareImportRequestMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub bundle: Vec<u8>,
    #[prost(string, tag = "2")]
    pub passphrase: String,
    #[prost(string, optional, tag = "3")]
    pub account_number: Option<String>,
    #[prost(bool, tag = "4")]
    pub dry_run: bool,
    #[prost(bool, tag = "5")]
    pub confirm_remove_current_device: bool,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DeviceShareConfirmMsg {
    #[prost(string, tag = "1")]
    pub expected_device_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DeviceShareLeaveRequestMsg {
    #[prost(bool, tag = "1")]
    pub remove_device_from_account: bool,
    #[prost(string, tag = "2")]
    pub expected_device_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DeviceShareStatusMsg {
    #[prost(int32, tag = "1")]
    pub state: i32,
    #[prost(string, tag = "2")]
    pub device_name: String,
    #[prost(string, tag = "3")]
    pub device_id: String,
    #[prost(uint64, tag = "4")]
    pub key_generation: u64,
    #[prost(string, repeated, tag = "5")]
    pub bound_factors: Vec<String>,
}

/// Service-side representation of the daemon's device-share status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonShareStatus {
    pub state: ShareState,
    pub device_name: String,
    pub device_id: String,
    pub key_generation: u64,
    pub bound_factors: Vec<String>,
}

impl DeviceShareStatusMsg {
    /// Converts from wire message, mapping any unknown state to `ShareState::Corrupt`
    /// (fail closed).
    pub fn into_status(self) -> Result<DaemonShareStatus, MullvadError> {
        let state = match self.state {
            0 => ShareState::NotShared,
            1 => ShareState::Healthy,
            2 => ShareState::NoVault,
            3 => ShareState::VaultUnavailable,
            4 => ShareState::Stale,
            5 => ShareState::WrongMachine,
            6 => ShareState::Revoked,
            // 7 = CORRUPT; any unknown value also fails closed as Corrupt.
            _ => ShareState::Corrupt,
        };
        Ok(DaemonShareStatus {
            state,
            device_name: bounded(&self.device_name, 128),
            device_id: bounded(&self.device_id, 128),
            key_generation: self.key_generation,
            bound_factors: self
                .bound_factors
                .into_iter()
                .take(16)
                .map(|s| bounded(&s, 64))
                .collect(),
        })
    }
}

pub fn vault_to_msg(v: &VaultLocator) -> VaultLocatorMsg {
    VaultLocatorMsg {
        gpt_partuuid: v.gpt_partuuid.clone(),
        rel_path: v.rel_path.clone(),
    }
}
