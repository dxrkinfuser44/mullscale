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
#[cfg(target_os = "linux")]
pub mod supervisor;

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use burrow_core::profile::ProtocolSettings;
use burrow_core::redact::Redactor;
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

/// Operations burrow-service performs on the VPN daemon.
pub trait MullvadControl: Send + Sync + 'static {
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
