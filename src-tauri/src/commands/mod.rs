//! Tauri command modules for MullScale
//!
//! All Tauri commands are organized into modules by domain:
//! - status: VPN status queries and subscriptions
//! - connection: Connect/disconnect VPNs
//! - config: Configuration management
//! - routing: Windows routing table management
//! - dns: DNS and NRPT management
//! - health: Health checks and diagnostics
//! - version: Version info and updates
//! - tailscale: Tailscale-specific commands
//! - mullvad: Mullvad-specific commands
//! - system: System-level commands
//! - tray: System tray commands

pub mod status;
pub mod connection;
pub mod config;
pub mod routing;
pub mod dns;
pub mod health;
pub mod version;
pub mod tailscale;
pub mod mullvad;
pub mod system;
pub mod tray;
