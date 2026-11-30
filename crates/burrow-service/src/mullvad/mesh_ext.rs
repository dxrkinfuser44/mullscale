//! Wire contract for the Burrow patch-series RPCs on the daemon's
//! `ManagementService` (see `docs/design/service.md`, "Mesh integration
//! RPC contract").
//!
//! These are hand-written prost messages so this crate builds against the
//! pinned upstream schema whether or not the patch has landed in the
//! submodule's `.proto` yet. Field numbers are the contract; an unpatched
//! daemon answers `UNIMPLEMENTED`, which the driver treats as a policy
//! failure (fail closed: Mullvad stays blocked, tailscaled stays stopped).

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;

use super::{MeshConfig, MeshStatus, MullvadError};

/// gRPC path of `SetMeshIntegration(MeshIntegrationSettings) -> Empty`.
pub const SET_MESH_INTEGRATION_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/SetMeshIntegration";
/// gRPC path of `GetMeshIntegrationStatus(Empty) -> MeshIntegrationStatus`.
pub const GET_MESH_INTEGRATION_STATUS_PATH: &str =
    "/mullvad_daemon.management_interface.ManagementService/GetMeshIntegrationStatus";

/// Upper bounds applied to daemon responses.
const MAX_NETWORKS: usize = 32;
const MAX_DNS: usize = 4;

/// `MeshIntegrationSettings`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MeshIntegrationSettings {
    /// `false` clears the policy (all other fields ignored).
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    /// Tailnet interface name (Linux).
    #[prost(string, tag = "2")]
    pub interface_name: String,
    /// Canonical CIDRs.
    #[prost(string, repeated, tag = "3")]
    pub tailnet_networks: Vec<String>,
    /// Resolver addresses.
    #[prost(string, repeated, tag = "4")]
    pub tailnet_dns_servers: Vec<String>,
    /// Underlay socket mark.
    #[prost(uint32, tag = "5")]
    pub underlay_fwmark: u32,
    /// Underlay mark mask.
    #[prost(uint32, tag = "6")]
    pub underlay_fwmask: u32,
    /// tailscaled routing table.
    #[prost(uint32, tag = "7")]
    pub tailnet_route_table: u32,
    /// Mode A: true. Mode B: false.
    #[prost(bool, tag = "8")]
    pub underlay_via_tunnel: bool,
    /// Windows interface LUID (unused on Linux).
    #[prost(uint64, tag = "9")]
    pub interface_luid: u64,
}

/// `MeshIntegrationStatus`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MeshIntegrationStatus {
    /// Stored settings; `enabled == false` when integration is off.
    #[prost(message, optional, tag = "1")]
    pub settings: Option<MeshIntegrationSettings>,
    /// Firewall permits and routing rules are installed for the current
    /// tunnel state.
    #[prost(bool, tag = "2")]
    pub enforced: bool,
}

impl MeshIntegrationSettings {
    /// Wire form of a policy (`None` = disable).
    pub fn from_config(c: Option<&MeshConfig>) -> Self {
        match c {
            None => Self::default(),
            Some(c) => Self {
                enabled: true,
                interface_name: c.interface_name.clone(),
                tailnet_networks: c.tailnet_networks.iter().map(|n| n.to_string()).collect(),
                tailnet_dns_servers: c
                    .tailnet_dns_servers
                    .iter()
                    .map(|a| a.to_string())
                    .collect(),
                underlay_fwmark: c.underlay_fwmark,
                underlay_fwmask: c.underlay_fwmask,
                tailnet_route_table: c.tailnet_route_table,
                underlay_via_tunnel: c.underlay_via_tunnel,
                interface_luid: c.interface_luid,
            },
        }
    }

    /// Strictly parses a daemon-reported policy. Anything malformed is a
    /// protocol error (which fails verification).
    pub fn to_config(&self) -> Result<Option<MeshConfig>, MullvadError> {
        if !self.enabled {
            return Ok(None);
        }
        if self.tailnet_networks.len() > MAX_NETWORKS || self.tailnet_dns_servers.len() > MAX_DNS {
            return Err(MullvadError::Protocol("mesh status too large".into()));
        }
        let nets = self
            .tailnet_networks
            .iter()
            .map(|s| IpNet::from_str(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MullvadError::Protocol("malformed tailnet network".into()))?;
        let dns = self
            .tailnet_dns_servers
            .iter()
            .map(|s| IpAddr::from_str(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MullvadError::Protocol("malformed tailnet resolver".into()))?;
        Ok(Some(MeshConfig {
            interface_name: super::bounded(&self.interface_name, 16),
            tailnet_networks: nets,
            tailnet_dns_servers: dns,
            underlay_fwmark: self.underlay_fwmark,
            underlay_fwmask: self.underlay_fwmask,
            tailnet_route_table: self.tailnet_route_table,
            underlay_via_tunnel: self.underlay_via_tunnel,
            interface_luid: self.interface_luid,
        }))
    }
}

impl MeshIntegrationStatus {
    /// Domain form.
    pub fn to_status(&self) -> Result<MeshStatus, MullvadError> {
        let config = match &self.settings {
            Some(s) => s.to_config()?,
            None => None,
        };
        Ok(MeshStatus {
            config,
            enforced: self.enforced,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    fn sample() -> MeshConfig {
        MeshConfig {
            interface_name: "tailscale0".into(),
            tailnet_networks: vec![
                "100.64.0.0/10".parse().unwrap(),
                "fd7a:115c:a1e0::/48".parse().unwrap(),
            ],
            tailnet_dns_servers: vec!["100.100.100.100".parse().unwrap()],
            underlay_fwmark: 0x80000,
            underlay_fwmask: 0xff0000,
            tailnet_route_table: 52,
            underlay_via_tunnel: true,
            interface_luid: 0x0006_0000_0100_0000,
        }
    }

    #[test]
    fn round_trip_through_wire_bytes() {
        let c = sample();
        let wire = MeshIntegrationSettings::from_config(Some(&c));
        let bytes = wire.encode_to_vec();
        let back = MeshIntegrationSettings::decode(bytes.as_slice()).unwrap();
        assert_eq!(back.to_config().unwrap(), Some(c));
        let off = MeshIntegrationSettings::from_config(None);
        assert_eq!(off.to_config().unwrap(), None);
    }

    #[test]
    fn malformed_status_is_rejected() {
        let mut wire = MeshIntegrationSettings::from_config(Some(&sample()));
        wire.tailnet_networks.push("not-a-cidr".into());
        assert!(wire.to_config().is_err());
        let mut wire = MeshIntegrationSettings::from_config(Some(&sample()));
        wire.tailnet_dns_servers = vec!["1.1.1.1".into(); 10];
        assert!(wire.to_config().is_err());
    }
}
