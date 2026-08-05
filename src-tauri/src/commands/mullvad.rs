//! Mullvad-specific commands for MullScale
//!
//! Provides direct access to Mullvad's management interface
//! via named pipe RPC and the Mullvad CLI.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;

/// Get Mullvad account information
#[tauri::command]
pub async fn get_account(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<serde_json::Value, String> {
    debug!("get_account called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    // Query Mullvad via CLI
    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("account")
        .arg("history")
        .output()
        .map_err(|e| format!("Failed to get account: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad account history failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse account JSON: {}", e))?;

    Ok(json)
}

/// Get available Mullvad server locations
#[tauri::command]
pub async fn get_locations(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<crate::types::MullvadLocation>, String> {
    debug!("get_locations called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("relay")
        .arg("list")
        .arg("--json")
        .output()
        .map_err(|e| format!("Failed to get locations: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad relay list failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse locations JSON: {}", e))?;

    let mut locations = Vec::new();

    if let Some(loc_array) = json.as_array() {
        for loc in loc_array {
            let country = loc.get("country").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let country_code = loc.get("country_code").and_then(|v| v.as_str()).unwrap_or("").to_string();

            let cities: Vec<crate::types::MullvadCity> = loc.get("cities")
                .and_then(|c| c.as_array())
                .map(|arr| arr.iter().filter_map(|c| {
                    Some(crate::types::MullvadCity {
                        name: c.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string(),
                        code: c.get("code").and_then(|c| c.as_str()).unwrap_or("").to_string(),
                        hostname: c.get("hostname").and_then(|h| h.as_str()).unwrap_or("").to_string(),
                    })
                }).collect())
                .unwrap_or_default();

            locations.push(crate::types::MullvadLocation {
                country,
                country_code,
                cities,
            });
        }
    }

    Ok(locations)
}

/// Get available Mullvad relays
#[tauri::command]
pub async fn get_relays(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<crate::types::MullvadRelay>, String> {
    debug!("get_relays called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("relay")
        .arg("list")
        .arg("--json")
        .output()
        .map_err(|e| format!("Failed to get relays: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad relay list failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse relays JSON: {}", e))?;

    let mut relays = Vec::new();

    if let Some(relay_array) = json.as_array() {
        for relay in relay_array {
            relays.push(crate::types::MullvadRelay {
                hostname: relay.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                country: relay.get("country").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                city: relay.get("city").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                ipv4: relay.get("ipv4").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                ipv6: relay.get("ipv6").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                pubkey: relay.get("pubkey").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                multihop: relay.get("multihop").and_then(|v| v.as_str()).map(|s| s.to_string()),
            });
        }
    }

    Ok(relays)
}

/// Set Mullvad connection location
#[tauri::command]
pub async fn set_location(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    country: String,
    city: Option<String>,
) -> Result<String, String> {
    debug!("set_location called: {}/{}", country, city.as_deref().unwrap_or(""));

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let mut cmd = std::process::Command::new(mullvad_path);
    cmd.arg("relay").arg("set").arg(&country);

    if let Some(ref c) = city {
        cmd.arg(c);
    }

    let output = cmd.output()
        .map_err(|e| format!("Failed to set location: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad relay set failed: {}", stderr));
    }

    info!("Mullvad location set to {}/{}", country, city.as_deref().unwrap_or("any"));
    Ok(format!("Location set to {}/{}", country, city.as_deref().unwrap_or("any")))
}

/// Set Mullvad protocol (wireguard or openvpn)
#[tauri::command]
pub async fn set_protocol(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    protocol: String,
) -> Result<String, String> {
    debug!("set_protocol called: {}", protocol);

    if protocol != "wireguard" && protocol != "openvpn" {
        return Err(format!("Invalid protocol: {}. Must be 'wireguard' or 'openvpn'", protocol));
    }

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("wireguard")
        .arg("enabled")
        .arg(if protocol == "wireguard" { "true" } else { "false" })
        .output()
        .map_err(|e| format!("Failed to set protocol: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad protocol set to: {}", protocol);
    Ok(format!("Protocol set to {}", protocol))
}

/// Set Mullvad port
#[tauri::command]
pub async fn set_port(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    port: u16,
) -> Result<String, String> {
    debug!("set_port called: {}", port);

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("port")
        .arg(port.to_string())
        .output()
        .map_err(|e| format!("Failed to set port: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad port set to: {}", port);
    Ok(format!("Port set to {}", port))
}

/// Set Mullvad MTU
#[tauri::command]
pub async fn set_mtu(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    mtu: u16,
) -> Result<String, String> {
    debug!("set_mtu called: {}", mtu);

    if mtu < 576 || mtu > 1500 {
        return Err(format!("Invalid MTU: {}. Must be between 576 and 1500", mtu));
    }

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("mtu")
        .arg(mtu.to_string())
        .output()
        .map_err(|e| format!("Failed to set MTU: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad MTU set to: {}", mtu);
    Ok(format!("MTU set to {}", mtu))
}

/// Set Mullvad kill switch
#[tauri::command]
pub async fn set_kill_switch(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    enabled: bool,
) -> Result<String, String> {
    debug!("set_kill_switch called: {}", enabled);

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("killswitch")
        .arg(if enabled { "on" } else { "off" })
        .output()
        .map_err(|e| format!("Failed to set kill switch: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad kill switch set to: {}", enabled);
    Ok(format!("Kill switch {}", if enabled { "enabled" } else { "disabled" }))
}

/// Set Mullvad obfuscation
#[tauri::command]
pub async fn set_obfuscation(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    enabled: bool,
) -> Result<String, String> {
    debug!("set_obfuscation called: {}", enabled);

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("obfuscation")
        .arg(if enabled { "on" } else { "off" })
        .output()
        .map_err(|e| format!("Failed to set obfuscation: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad obfuscation set to: {}", enabled);
    Ok(format!("Obfuscation {}", if enabled { "enabled" } else { "disabled" }))
}

/// Set Mullvad split tunneling
#[tauri::command]
pub async fn set_split_tunnel(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    enabled: bool,
    mode: String,
    apps: Vec<String>,
    ips: Vec<String>,
) -> Result<String, String> {
    debug!("set_split_tunnel called: enabled={}, mode={}", enabled, mode);

    if mode != "include" && mode != "exclude" {
        return Err(format!("Invalid split tunnel mode: {}. Must be 'include' or 'exclude'", mode));
    }

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    // Enable/disable split tunneling
    let output = std::process::Command::new(&mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("split_tunnel")
        .arg(if enabled { "on" } else { "off" })
        .output()
        .map_err(|e| format!("Failed to set split tunnel: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    // Set mode if enabled
    if enabled {
        let mode_output = std::process::Command::new(mullvad_path)
            .arg("settings")
            .arg("set")
            .arg("split_tunnel_mode")
            .arg(&mode)
            .output()
            .map_err(|e| format!("Failed to set split tunnel mode: {}", e))?;

        if !mode_output.status.success() {
            let stderr = String::from_utf8_lossy(&mode_output.stderr);
            return Err(format!("mullvad settings failed: {}", stderr));
        }
    }

    info!("Mullvad split tunneling set to enabled={}, mode={}", enabled, mode);
    Ok(format!("Split tunnel {}", if enabled { "enabled" } else { "disabled" }))
}

/// Set Mullvad DNS servers
#[tauri::command]
pub async fn set_dns(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    servers: Vec<String>,
) -> Result<String, String> {
    debug!("set_dns called: {:?}", servers);

    for server in &servers {
        if server.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("Invalid DNS server: {}", server));
        }
    }

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let servers_arg = servers.join(",");

    let output = std::process::Command::new(mullvad_path)
        .arg("settings")
        .arg("set")
        .arg("dns")
        .arg(&servers_arg)
        .output()
        .map_err(|e| format!("Failed to set DNS: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad DNS set to: {:?}", servers);
    Ok(format!("DNS set to {:?}", servers))
}

/// Refresh Mullvad account
#[tauri::command]
pub async fn refresh_account(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("refresh_account called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("account")
        .arg("history")
        .output()
        .map_err(|e| format!("Failed to refresh account: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad account history failed: {}", stderr));
    }

    info!("Mullvad account refreshed");
    Ok("Account refreshed".to_string())
}

/// Get Mullvad WireGuard configuration
#[tauri::command]
pub async fn get_wireguard_config(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<crate::types::MullvadWireGuardConfig, String> {
    debug!("get_wireguard_config called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("wireguard")
        .arg("config")
        .arg("--json")
        .output()
        .map_err(|e| format!("Failed to get WireGuard config: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad wireguard config failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse WireGuard config JSON: {}", e))?;

    Ok(crate::types::MullvadWireGuardConfig {
        private_key: json.get("private_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        public_key: json.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        endpoint: json.get("endpoint").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        allowed_ips: json.get("allowed_ips").and_then(|v| v.as_array()).map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
    })
}
