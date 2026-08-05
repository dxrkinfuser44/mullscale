//! Core type definitions for MullScale

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Connection states for VPN providers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
    Reconnecting,
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self::Disconnected
    }
}

/// VPN provider identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VPNProvider {
    Tailscale,
    Mullvad,
}

/// Tailscale-specific status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleStatus {
    pub provider: VPNProvider,
    pub state: ConnectionState,
    pub connected: bool,
    pub tailscale_ip: Option<String>,
    pub public_ip: Option<String>,
    pub endpoint: Option<String>,
    pub latency_ms: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub uptime_seconds: Option<u64>,
    pub error: Option<String>,
    pub last_update: DateTime<Utc>,

    // Tailscale-specific fields
    pub magic_dns: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan: bool,
    pub shields_up: bool,
    pub subnet_routes: Vec<String>,
    pub peers: Vec<TailscalePeer>,
    pub dns: Option<TailscaleDNS>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub ip: String,
    pub allowed_ips: Vec<String>,
    pub online: bool,
    pub last_seen: DateTime<Utc>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub endpoint: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleDNS {
    pub enabled: bool,
    pub servers: Vec<String>,
    pub domains: Vec<String>,
    pub magic_dns_suffix: Option<String>,
}

/// Mullvad-specific status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadStatus {
    pub provider: VPNProvider,
    pub state: ConnectionState,
    pub connected: bool,
    pub public_ip: Option<String>,
    pub endpoint: Option<String>,
    pub latency_ms: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub uptime_seconds: Option<u64>,
    pub error: Option<String>,
    pub last_update: DateTime<Utc>,

    // Mullvad-specific fields
    pub account_number: Option<String>,
    pub account_expiry: Option<DateTime<Utc>>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub hostname: Option<String>,
    pub protocol: Option<String>, // "wireguard" | "openvpn"
    pub port: Option<u16>,
    pub mtu: Option<u16>,
    pub dns: Option<MullvadDNS>,
    pub kill_switch: Option<bool>,
    pub obfuscation: Option<bool>,
    pub split_tunneling: Option<MullvadSplitTunnel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadDNS {
    pub enabled: bool,
    pub servers: Vec<String>,
    pub block_ads: Option<bool>,
    pub block_trackers: Option<bool>,
    pub block_malware: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadSplitTunnel {
    pub enabled: bool,
    pub apps: Option<Vec<String>>,
    pub ips: Option<Vec<String>>,
    pub mode: String, // "include" | "exclude"
}

/// Unified VPN status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedVPNStatus {
    pub tailscale: TailscaleStatus,
    pub mullvad: MullvadStatus,
    pub overall: ConnectionState,
    pub routing: RoutingStatus,
    pub dns: DNSStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingStatus {
    pub tailscale_routes: Vec<RouteEntry>,
    pub mullvad_routes: Vec<RouteEntry>,
    pub default_route: Option<RouteEntry>,
    pub conflicts: Vec<RoutingConflict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    pub metric: u32,
    pub route_type: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConflict {
    pub destination: String,
    pub interfaces: Vec<String>,
    pub severity: String, // "warning" | "error"
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DNSStatus {
    pub tailscale_dns: Vec<DNSServer>,
    pub mullvad_dns: Vec<DNSServer>,
    pub system_dns: Vec<DNSServer>,
    pub nrpt_rules: Vec<NRPTRule>,
    pub conflicts: Vec<DNSConflict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DNSServer {
    pub ip: String,
    pub interface: String,
    pub priority: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NRPTRule {
    pub namespace: String,
    pub dns_servers: Vec<String>,
    pub direct_query: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DNSConflict {
    pub domain: String,
    pub servers: Vec<String>,
    pub severity: String,
}

/// VPN events for real-time updates
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VPNEvent {
    pub event_type: String,
    pub provider: String,
    pub timestamp: i64,
    pub data: serde_json::Value,
}

/// Configuration structures
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub tailscale: TailscaleConfig,
    pub mullvad: MullvadConfig,
    pub routing: RoutingConfig,
    pub dns: DNSConfig,
    pub ui: UIConfig,
    pub advanced: AdvancedConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleConfig {
    pub auto_connect: bool,
    pub accept_dns: bool,
    pub accept_routes: bool,
    pub advertise_routes: Vec<String>,
    pub advertise_exit_node: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan: bool,
    pub shields_up: bool,
    pub stateful_filtering: bool,
    pub snat_subnet_routes: bool,
    pub login_server: Option<String>,
    pub auth_key: Option<String>,
    pub hostname: Option<String>,
    pub netfilter_mode: String, // "on" | "off" | "nodivert"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadConfig {
    pub auto_connect: bool,
    pub account_number: String,
    pub protocol: String, // "wireguard" | "openvpn"
    pub country: Option<String>,
    pub city: Option<String>,
    pub port: Option<u16>,
    pub mtu: Option<u16>,
    pub dns: MullvadDNSConfig,
    pub kill_switch: bool,
    pub obfuscation: bool,
    pub split_tunneling: MullvadSplitTunnelConfig,
    pub wireguard: WireGuardConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadDNSConfig {
    pub enabled: bool,
    pub block_ads: bool,
    pub block_trackers: bool,
    pub block_malware: bool,
    pub custom_servers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadSplitTunnelConfig {
    pub enabled: bool,
    pub mode: String, // "include" | "exclude"
    pub apps: Vec<String>,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub mtu: u16,
    pub keepalive: u16,
    pub private_key: Option<String>,
    pub public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    pub enable_policy_routing: bool,
    pub tailscale_metric: u32,
    pub mullvad_metric: u32,
    pub physical_metric: u32,
    pub preserve_local_routes: bool,
    pub custom_routes: Vec<CustomRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRoute {
    pub destination: String,
    pub gateway: String,
    pub interface: String, // "tailscale" | "mullvad" | "physical"
    pub metric: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DNSConfig {
    pub enable_split_dns: bool,
    pub tailscale_dns_priority: u32,
    pub mullvad_dns_priority: u32,
    pub fallback_dns: Vec<String>,
    pub nrpt_rules: Vec<NRPTRuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NRPTRuleConfig {
    pub namespace: String,
    pub dns_servers: Vec<String>,
    pub provider: String, // "tailscale" | "mullvad" | "custom"
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UIConfig {
    pub theme: String, // "light" | "dark" | "system"
    pub start_minimized: bool,
    pub minimize_to_tray: bool,
    pub close_to_tray: bool,
    pub show_notifications: bool,
    pub language: String,
    pub compact_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvancedConfig {
    pub log_level: String, // "debug" | "info" | "warn" | "error"
    pub enable_debug_logging: bool,
    pub tailscale_socket: Option<String>,
    pub mullvad_daemon_path: Option<String>,
    pub wintun_adapter_names: WintunAdapterNames,
    pub health_check_interval_seconds: u64,
    pub reconnect_attempts: u32,
    pub reconnect_delay_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WintunAdapterNames {
    pub tailscale: String,
    pub mullvad: String,
}

/// Health check results
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckResult {
    pub healthy: bool,
    pub checks: Vec<HealthCheck>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheck {
    pub name: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub message: String,
    pub duration_ms: u64,
}

/// Version information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionInfo {
    pub app: String,
    pub tailscale: String,
    pub mullvad: String,
    pub wintun: String,
    pub tauri: String,
    pub rust: String,
}

/// Daemon process info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub name: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub install_path: Option<String>,
    pub config_path: Option<String>,
    pub log_path: Option<String>,
}

/// Adapter information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub name: String,
    pub ip: String,
    pub mtu: u16,
    pub running: bool,
    pub adapter_type: String,
}

/// Log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub provider: VPNProvider,
    pub message: String,
}

/// Test connection result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionTestResult {
    pub success: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

/// Mullvad account info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadAccount {
    pub number: String,
    pub expiry: DateTime<Utc>,
    pub bridges: bool,
}

/// Mullvad server location
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadLocation {
    pub country: String,
    pub country_code: String,
    pub cities: Vec<MullvadCity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadCity {
    pub name: String,
    pub code: String,
    pub hostname: String,
}

/// Mullvad relay
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadRelay {
    pub hostname: String,
    pub country: String,
    pub city: String,
    pub ipv4: String,
    pub ipv6: String,
    pub pubkey: String,
    pub multihop: Option<String>,
}

/// Mullvad WireGuard config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadWireGuardConfig {
    pub private_key: String,
    pub public_key: String,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
}

/// Tailscale preferences
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePrefs {
    pub prefs: HashMap<String, serde_json::Value>,
}

/// Tailscale auth URL
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleAuthURL {
    pub url: String,
}

/// Tailscale subnet route
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleSubnetRoute {
    pub id: String,
    pub prefix: String,
    pub advertised: bool,
    pub enabled: bool,
}

/// Tailscale exit node
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleExitNode {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub location: Option<String>,
}

/// Tray menu item
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayMenuItem {
    pub id: String,
    pub label: String,
    pub icon: Option<String>,
    pub enabled: bool,
    pub checked: Option<bool>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            tailscale: TailscaleConfig {
                auto_connect: true,
                accept_dns: true,
                accept_routes: true,
                advertise_routes: vec![],
                advertise_exit_node: false,
                exit_node: None,
                exit_node_allow_lan: false,
                shields_up: false,
                stateful_filtering: false,
                snat_subnet_routes: false,
                login_server: None,
                auth_key: None,
                hostname: None,
                netfilter_mode: "on".to_string(),
            },
            mullvad: MullvadConfig {
                auto_connect: false,
                account_number: String::new(),
                protocol: "wireguard".to_string(),
                country: None,
                city: None,
                port: None,
                mtu: None,
                dns: MullvadDNSConfig {
                    enabled: true,
                    block_ads: true,
                    block_trackers: true,
                    block_malware: true,
                    custom_servers: None,
                },
                kill_switch: true,
                obfuscation: false,
                split_tunneling: MullvadSplitTunnelConfig {
                    enabled: false,
                    mode: "exclude".to_string(),
                    apps: vec![],
                    ips: vec![],
                },
                wireguard: WireGuardConfig {
                    mtu: 1420,
                    keepalive: 25,
                    private_key: None,
                    public_key: None,
                },
            },
            routing: RoutingConfig {
                enable_policy_routing: true,
                tailscale_metric: 10,
                mullvad_metric: 20,
                physical_metric: 30,
                preserve_local_routes: true,
                custom_routes: vec![],
            },
            dns: DNSConfig {
                enable_split_dns: true,
                tailscale_dns_priority: 10,
                mullvad_dns_priority: 20,
                fallback_dns: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
                nrpt_rules: vec![],
            },
            ui: UIConfig {
                theme: "system".to_string(),
                start_minimized: false,
                minimize_to_tray: true,
                close_to_tray: true,
                show_notifications: true,
                language: "en".to_string(),
                compact_mode: false,
            },
            advanced: AdvancedConfig {
                log_level: "info".to_string(),
                enable_debug_logging: false,
                tailscale_socket: None,
                mullvad_daemon_path: None,
                wintun_adapter_names: WintunAdapterNames {
                    tailscale: "Wintun-Tailscale".to_string(),
                    mullvad: "Wintun-Mullvad".to_string(),
                },
                health_check_interval_seconds: 30,
                reconnect_attempts: 10,
                reconnect_delay_seconds: 5,
            },
        }
    }
}
