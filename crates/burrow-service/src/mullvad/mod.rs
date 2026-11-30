//! Client side of the patched VPN daemon ("Mullvad daemon", installed as
//! `burrow-vpnd`).
//!
//! [`MullvadControl`] is the seam the driver codes against; the production
//! implementation is [`grpc::GrpcMullvad`] (gRPC over the daemon's Unix
//! management socket). Everything the daemon returns is untrusted input:
//! strings are length-bounded and error messages are redacted before they
//! reach logs or clients.

pub mod grpc;
pub mod mesh_ext;
pub mod share_ext;
#[cfg(target_os = "linux")]
pub mod supervisor;

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use burrow_core::device_share::VaultLocator;
use burrow_core::profile::ProtocolSettings;
use burrow_core::redact::{REDACTED, Redactor, SecretString};
use burrow_proto::v1;
use ipnet::IpNet;
use tokio_stream::Stream;

/// Boxed `Send` future (object-safe async trait methods).
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// Boxed `Send` stream.
pub type BoxStream<T> = Pin<Box<dyn Stream<Item = T> + Send>>;

/// Daemon call failure. Messages are already redacted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MullvadError {
    /// Daemon not reachable (socket missing, connection refused, timeout,
    /// stream ended).
    #[error("VPN daemon unavailable: {0}")]
    Unavailable(String),
    /// The daemon rejected the request.
    #[error("VPN daemon rejected the request: {0}")]
    Rejected(String),
    /// The daemon does not implement the call (e.g. an unpatched daemon
    /// without mesh integration).
    #[error("VPN daemon does not support {0}")]
    Unsupported(&'static str),
    /// Malformed/unexpected response.
    #[error("unexpected VPN daemon response: {0}")]
    Protocol(String),
}

impl MullvadError {
    /// Builds an error from a gRPC status, redacting its message.
    pub fn from_status(what: &'static str, status: &tonic::Status) -> Self {
        let msg = bounded(&Redactor::for_logs().redact(status.message()).text, 256);
        match status.code() {
            tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => {
                MullvadError::Unavailable(format!("{what}: {msg}"))
            }
            tonic::Code::Unimplemented => MullvadError::Unsupported(what),
            _ => MullvadError::Rejected(format!("{what}: {:?}: {msg}", status.code())),
        }
    }

    /// Replaces a secret this request sent (e.g. an account number in a form
    /// the pattern redactor does not recognise) wherever the error echoes it.
    #[must_use]
    pub fn without_secret(self, secret: &str) -> Self {
        let scrub = |m: String| {
            if secret.is_empty() {
                m
            } else {
                m.replace(secret, "[REDACTED]")
            }
        };
        match self {
            MullvadError::Unavailable(m) => MullvadError::Unavailable(scrub(m)),
            MullvadError::Rejected(m) => MullvadError::Rejected(scrub(m)),
            MullvadError::Protocol(m) => MullvadError::Protocol(scrub(m)),
            other => other,
        }
    }
}

/// Truncates untrusted text at a char boundary.
pub(crate) fn bounded(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Tunnel state as reported by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelKind {
    /// Disconnected (blocking only if lockdown is on).
    Disconnected,
    /// Connecting (daemon blocks non-tunnel traffic).
    Connecting,
    /// Connected.
    Connected,
    /// Disconnecting.
    Disconnecting,
    /// Error state (daemon blocks unless `blocking_failed`).
    Error,
}

/// Snapshot of the daemon's tunnel state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    /// State.
    pub kind: TunnelKind,
    /// Disconnected state is locked down (lockdown mode).
    pub locked_down: bool,
    /// In the error state the daemon *failed to apply its blocking
    /// firewall*: traffic may leak. Surfaced as a critical notice.
    pub blocking_failed: bool,
    /// Relay hostname, when known.
    pub relay_hostname: Option<String>,
    /// Exit location.
    pub location: Option<RelayLocation>,
    /// Exit IPs as seen by the daemon.
    pub exit_ips: Vec<String>,
    /// Post-quantum key exchange in use.
    pub quantum_resistant: bool,
    /// DAITA in use.
    pub daita: bool,
}

impl TunnelInfo {
    /// A disconnected placeholder.
    pub fn unknown() -> Self {
        Self {
            kind: TunnelKind::Disconnected,
            locked_down: false,
            blocking_failed: false,
            relay_hostname: None,
            location: None,
            exit_ips: Vec::new(),
            quantum_resistant: false,
            daita: false,
        }
    }
}

/// Subset of the daemon's settings that Burrow manages or observes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSettings {
    /// Lockdown mode (block when disconnected).
    pub lockdown_mode: bool,
    /// Allow LAN.
    pub allow_lan: bool,
    /// Daemon-level auto-connect.
    pub auto_connect: bool,
    /// Selected location (normal relay settings only).
    pub location: Option<RelayLocation>,
}

/// Daemon event stream item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonEvent {
    /// New tunnel state.
    Tunnel(TunnelInfo),
    /// New settings.
    Settings(DaemonSettings),
    /// Anything else (relay list, versions, devices...).
    Other,
}

/// Validated relay location constraint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLocation {
    /// ISO 3166-1 alpha-2, lower case.
    pub country: String,
    /// City code (2-4 lowercase letters).
    pub city: Option<String>,
    /// Relay hostname.
    pub hostname: Option<String>,
}

/// Location validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LocationError {
    /// Bad country code.
    #[error("country_code must be two lowercase ASCII letters")]
    Country,
    /// Bad city code.
    #[error("city_code must be 2-4 lowercase ASCII letters")]
    City,
    /// Bad hostname.
    #[error("hostname must be 1-64 characters of [a-z0-9-]")]
    Hostname,
    /// Hostname without city.
    #[error("hostname requires city_code")]
    HostnameWithoutCity,
}

impl RelayLocation {
    /// Validates a wire location (empty strings = unset).
    pub fn from_proto(l: &v1::RelayLocation) -> Result<Self, LocationError> {
        let lower = |s: &str, min: usize, max: usize| {
            (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase())
        };
        if !lower(&l.country_code, 2, 2) {
            return Err(LocationError::Country);
        }
        let city = if l.city_code.is_empty() {
            None
        } else if lower(&l.city_code, 2, 4) {
            Some(l.city_code.clone())
        } else {
            return Err(LocationError::City);
        };
        let hostname = if l.hostname.is_empty() {
            None
        } else if l.hostname.len() <= 64
            && !l.hostname.starts_with('-')
            && l.hostname
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            if city.is_none() {
                return Err(LocationError::HostnameWithoutCity);
            }
            Some(l.hostname.clone())
        } else {
            return Err(LocationError::Hostname);
        };
        Ok(Self {
            country: l.country_code.clone(),
            city,
            hostname,
        })
    }

    /// Wire form.
    pub fn to_proto(&self) -> v1::RelayLocation {
        v1::RelayLocation {
            country_code: self.country.clone(),
            city_code: self.city.clone().unwrap_or_default(),
            hostname: self.hostname.clone().unwrap_or_default(),
        }
    }
}

/// Mesh-integration policy requested from the patched daemon
/// (`SetMeshIntegration`). Mirrors `talpid_types::net::mesh::MeshPolicy`
/// plus the Mode B underlay switch; see `docs/design/service.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshConfig {
    /// Tailnet interface name.
    pub interface_name: String,
    /// Tailnet address ranges.
    pub tailnet_networks: Vec<IpNet>,
    /// Tailnet resolvers (must be inside `tailnet_networks`).
    pub tailnet_dns_servers: Vec<IpAddr>,
    /// Socket mark tailscaled puts on its underlay sockets.
    pub underlay_fwmark: u32,
    /// Mask for `underlay_fwmark`.
    pub underlay_fwmask: u32,
    /// tailscaled's routing table.
    pub tailnet_route_table: u32,
    /// Mode A: `true` (underlay confined to the tunnel). Mode B: `false`
    /// (underlay excluded from the tunnel by the daemon).
    pub underlay_via_tunnel: bool,
    /// Windows LUID of `interface_name` (0 = none; the fork installs no
    /// Windows permit without it). Unused on Linux.
    pub interface_luid: u64,
}

/// Mesh-integration state reported by the patched daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshStatus {
    /// Stored policy (`None` = mesh integration disabled).
    pub config: Option<MeshConfig>,
    /// The daemon reports the policy's firewall permits and routing rules
    /// as installed for the current tunnel state.
    pub enforced: bool,
}

/// Account/device login state reported by the VPN daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountDeviceState {
    /// Logged in to an account with a registered device.
    LoggedIn,
    /// Not logged in.
    LoggedOut,
    /// Current device was revoked from the account.
    Revoked,
}

/// Account/device status without any account number or private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeviceInfo {
    /// Login state.
    pub state: AccountDeviceState,
    /// Human-readable device name (empty when logged out).
    pub device_name: String,
    /// Daemon device identifier (empty when logged out).
    pub device_id: String,
    /// Account expiry as Unix seconds, when available.
    pub expiry_unix_secs: Option<i64>,
}

/// Request to export an encrypted device-share bundle from the daemon.
#[derive(Clone)]
pub struct DaemonShareExportReq {
    /// Passphrase used to seal the bundle (never logged).
    pub passphrase: SecretString,
    /// Optional shared vault locator.
    pub vault: Option<VaultLocator>,
    /// Bundle lifetime in seconds (capped at 24 h).
    pub ttl_secs: u64,
}

impl fmt::Debug for DaemonShareExportReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonShareExportReq")
            .field("passphrase", &REDACTED)
            .field("vault", &self.vault)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// Request to import an encrypted device-share bundle into the daemon.
#[derive(Clone)]
pub struct DaemonShareImportReq {
    /// Encrypted `*.burrowshare` bundle bytes.
    pub bundle: Vec<u8>,
    /// Passphrase used to unseal the bundle (never logged).
    pub passphrase: SecretString,
    /// Optional account number (never logged).
    pub account_number: Option<SecretString>,
    /// Validate without applying.
    pub dry_run: bool,
    /// Confirm replacing an existing device on this OS.
    pub confirm_remove_current_device: bool,
}

impl fmt::Debug for DaemonShareImportReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonShareImportReq")
            .field("bundle_len", &self.bundle.len())
            .field("passphrase", &REDACTED)
            .field(
                "account_number",
                &self.account_number.as_ref().map(|_| REDACTED),
            )
            .field("dry_run", &self.dry_run)
            .field(
                "confirm_remove_current_device",
                &self.confirm_remove_current_device,
            )
            .finish()
    }
}

/// Operations burrow-service performs on the VPN daemon.
pub trait MullvadControl: Send + Sync + 'static {
    /// Version string the daemon reports.
    fn daemon_version(&self) -> BoxFut<'_, Result<String, MullvadError>> {
        Box::pin(async { Err(MullvadError::Unsupported("GetCurrentVersion")) })
    }
    /// Current tunnel state.
    fn tunnel_state(&self) -> BoxFut<'_, Result<TunnelInfo, MullvadError>>;
    /// Current settings.
    fn settings(&self) -> BoxFut<'_, Result<DaemonSettings, MullvadError>>;
    /// Subscribes to daemon events. The stream ends (or yields an error)
    /// when the daemon goes away.
    fn events(
        &self,
    ) -> BoxFut<'_, Result<BoxStream<Result<DaemonEvent, MullvadError>>, MullvadError>>;
    /// Connects the tunnel.
    fn connect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Disconnects the tunnel.
    fn disconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Reconnects the tunnel.
    fn reconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Sets lockdown mode (block when disconnected).
    fn set_lockdown_mode(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Sets allow-LAN.
    fn set_allow_lan(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Applies tunnel protocol settings.
    fn set_protocol(&self, p: ProtocolSettings) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Sets the relay location constraint.
    fn set_location(&self, l: RelayLocation) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Relay list.
    fn list_relays(&self) -> BoxFut<'_, Result<v1::ListRelaysResponse, MullvadError>>;
    /// Applies (`Some`) or clears (`None`) the mesh-integration policy.
    fn set_mesh_integration(
        &self,
        config: Option<MeshConfig>,
    ) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Reads back the mesh-integration state.
    fn mesh_status(&self) -> BoxFut<'_, Result<MeshStatus, MullvadError>>;
    /// Logs in to a VPN account. The account number is never logged.
    fn login_account(&self, account_number: SecretString) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Logs out of the current VPN account.
    fn logout_account(&self) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Returns the current account/device status (without secrets).
    fn account_status(&self) -> BoxFut<'_, Result<AccountDeviceInfo, MullvadError>>;
    /// Reads the daemon's device-share status.
    fn device_share_status(&self)
    -> BoxFut<'_, Result<share_ext::DaemonShareStatus, MullvadError>>;
    /// Exports an encrypted device-share bundle from the daemon.
    fn export_device_share(
        &self,
        req: DaemonShareExportReq,
    ) -> BoxFut<'_, Result<Vec<u8>, MullvadError>>;
    /// Imports an encrypted device-share bundle into the daemon.
    fn import_device_share(
        &self,
        req: DaemonShareImportReq,
    ) -> BoxFut<'_, Result<share_ext::DaemonShareStatus, MullvadError>>;
    /// Explicitly takes over a stale shared device on the same device id.
    fn takeover_device_share(
        &self,
        expected_device_id: String,
    ) -> BoxFut<'_, Result<share_ext::DaemonShareStatus, MullvadError>>;
    /// Leaves the device share on this OS (optionally deleting the device).
    fn leave_device_share(
        &self,
        remove_device_from_account: bool,
        expected_device_id: String,
    ) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Adopts an existing device of the account as a lease (patch 0013).
    /// The account number is never logged and never appears in errors.
    fn adopt_device(
        &self,
        account: SecretString,
        device_id: String,
        confirm_remove_current_device: bool,
    ) -> BoxFut<'_, Result<share_ext::DaemonShareStatus, MullvadError>> {
        let _ = (account, device_id, confirm_remove_current_device);
        Box::pin(async { Err(MullvadError::Unsupported("AdoptDevice")) })
    }
    /// Takes the leased device over before connecting (patch 0013). Returns
    /// whether the key was rotated, and the resulting status.
    fn take_device_lease(
        &self,
    ) -> BoxFut<'_, Result<(bool, share_ext::DaemonShareStatus), MullvadError>> {
        Box::pin(async { Err(MullvadError::Unsupported("TakeDeviceLease")) })
    }
}

impl fmt::Display for TunnelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TunnelKind::Disconnected => "disconnected",
            TunnelKind::Connecting => "connecting",
            TunnelKind::Connected => "connected",
            TunnelKind::Disconnecting => "disconnecting",
            TunnelKind::Error => "error",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_validation() {
        let ok = v1::RelayLocation {
            country_code: "se".into(),
            city_code: "got".into(),
            hostname: "se-got-wg-001".into(),
        };
        let l = RelayLocation::from_proto(&ok).unwrap();
        assert_eq!(l.to_proto(), ok);
        for (c, ci, h) in [
            ("SE", "", ""),
            ("swe", "", ""),
            ("", "", ""),
            ("se", "Got", ""),
            ("se", "", "se-got-wg-001"),
            ("se", "got", "se got"),
            ("se", "got", "-x"),
        ] {
            let l = v1::RelayLocation {
                country_code: c.into(),
                city_code: ci.into(),
                hostname: h.into(),
            };
            assert!(RelayLocation::from_proto(&l).is_err(), "{c} {ci} {h}");
        }
    }

    #[test]
    fn status_errors_are_redacted_and_bounded() {
        let s = tonic::Status::internal("auth failed for account 1234 5678 9012 3456");
        let e = MullvadError::from_status("connect", &s);
        assert!(!e.to_string().contains("1234 5678"));
        let long = "x".repeat(10_000);
        let e = MullvadError::from_status("connect", &tonic::Status::internal(long));
        assert!(e.to_string().len() < 400);
        assert_eq!(
            MullvadError::from_status("mesh", &tonic::Status::unimplemented("")),
            MullvadError::Unsupported("mesh")
        );
    }
}
