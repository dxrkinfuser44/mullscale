//! Tailscale-specific commands for MullScale
//!
//! Provides direct access to Tailscale CLI operations
//! including peer management, exit nodes, subnet routes,
//! authentication, and preferences.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;

/// Get Tailscale peers
#[tauri::command]
pub async fn get_peers(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<crate::types::TailscalePeer>, String> {
    debug!("get_peers called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("status")
        .arg("--json")
        .output()
        .map_err(|e| format!("Failed to get Tailscale status: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale status failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let status_json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse tailscale status: {}", e))?;

    let mut peers = Vec::new();

    // Parse peers from the JSON
    if let Some(peer_map) = status_json.get("Peer").and_then(|p| p.as_object()) {
        for (peer_id, peer_data) in peer_map {
            let peer = crate::types::TailscalePeer {
                id: peer_id.clone(),
                name: peer_data.get("Name").and_then(|n| n.as_str()).unwrap_or("").to_string(),
                hostname: peer_data.get("HostName").and_then(|h| h.as_str()).unwrap_or("").to_string(),
                ip: peer_data.get("TailscaleIPs").and_then(|ips| ips.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("").to_string(),
                allowed_ips: peer_data.get("AllowedIPs").and_then(|a| a.as_array()).map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
                online: peer_data.get("Online").and_then(|o| o.as_bool()).unwrap_or(false),
                last_seen: chrono::Utc::now(), // Would need to parse from timestamp
                rx_bytes: peer_data.get("RxBytes").and_then(|b| b.as_u64()).unwrap_or(0),
                tx_bytes: peer_data.get("TxBytes").and_then(|b| b.as_u64()).unwrap_or(0),
                endpoint: peer_data.get("Endpoint").and_then(|e| e.as_str()).map(|s| s.to_string()),
                tags: peer_data.get("Tags").and_then(|t| t.as_array()).map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
            };
            peers.push(peer);
        }
    }

    info!("Found {} Tailscale peers", peers.len());
    Ok(peers)
}

/// Get Tailscale DNS configuration
#[tauri::command]
pub async fn get_dns(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<crate::types::TailscaleDNS, String> {
    debug!("get_dns called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("dns")
        .arg("status")
        .output()
        .map_err(|e| format!("Failed to get Tailscale DNS status: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale dns status failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse DNS status output
    let enabled = stdout.contains("DNS: enabled") || stdout.contains("MagicDNS: on");
    let servers: Vec<String> = stdout.lines()
        .filter(|l| l.contains("nameserver") || l.contains("DNS server"))
        .filter_map(|l| {
            l.split_whitespace()
                .find(|s| s.parse::<std::net::IpAddr>().is_ok())
                .map(|s| s.to_string())
        })
        .collect();

    Ok(crate::types::TailscaleDNS {
        enabled,
        servers,
        domains: vec!["ts.net".to_string(), "tailscale.com".to_string()],
        magic_dns_suffix: Some("ts.net".to_string()),
    })
}

/// Get available Tailscale exit nodes
#[tauri::command]
pub async fn get_exit_nodes(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<crate::types::TailscaleExitNode>, String> {
    debug!("get_exit_nodes called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("exit-node")
        .arg("list")
        .arg("--json")
        .output()
        .map_err(|e| format!("Failed to get exit nodes: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale exit-node list failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse exit nodes JSON: {}", e))?;

    let mut exit_nodes = Vec::new();

    if let Some(nodes) = json.as_array() {
        for node in nodes {
            exit_nodes.push(crate::types::TailscaleExitNode {
                id: node.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                name: node.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                ip: node.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                location: node.get("location").and_then(|v| v.as_str()).map(|s| s.to_string()),
            });
        }
    }

    Ok(exit_nodes)
}

/// Set a Tailscale exit node
#[tauri::command]
pub async fn set_exit_node(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    exit_node: String,
) -> Result<String, String> {
    debug!("set_exit_node called: {}", exit_node);

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("up")
        .arg(format!("--exit-node={}", exit_node))
        .arg("--accept-dns=true")
        .output()
        .map_err(|e| format!("Failed to set exit node: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale up with exit node failed: {}", stderr));
    }

    info!("Tailscale exit node set to: {}", exit_node);
    Ok(format!("Exit node set to {}", exit_node))
}

/// Disable Tailscale exit node
#[tauri::command]
pub async fn disable_exit_node(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("disable_exit_node called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("up")
        .arg("--exit-node=none")
        .arg("--accept-dns=true")
        .output()
        .map_err(|e| format!("Failed to disable exit node: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale up failed: {}", stderr));
    }

    info!("Tailscale exit node disabled");
    Ok("Exit node disabled".to_string())
}

/// Get Tailscale subnet routes
#[tauri::command]
pub async fn get_subnet_routes(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<crate::types::TailscaleSubnetRoute>, String> {
    debug!("get_subnet_routes called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("status")
        .arg("--json")
        .output()
        .map_err(|e| format!("Failed to get subnet routes: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale status failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse subnet routes JSON: {}", e))?;

    let mut routes = Vec::new();

    // Parse subnet routes from the JSON
    if let Some(self_info) = json.get("Self") {
        if let Some(advertised_routes) = self_info.get("AdvertisedRoutes").and_then(|r| r.as_array()) {
            for route in advertised_routes {
                routes.push(crate::types::TailscaleSubnetRoute {
                    id: route.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    prefix: route.get("prefix").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    advertised: route.get("advertised").and_then(|v| v.as_bool()).unwrap_or(false),
                    enabled: route.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                });
            }
        }
    }

    Ok(routes)
}

/// Set Tailscale subnet routes
#[tauri::command]
pub async fn set_subnet_routes(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    routes: Vec<String>,
) -> Result<String, String> {
    debug!("set_subnet_routes called: {:?}", routes);

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let mut cmd = std::process::Command::new(tailscale_path);
    cmd.arg("up");

    for route in &routes {
        cmd.arg(format!("--advertise-route={}", route));
    }

    cmd.arg("--accept-dns=true");

    let output = cmd.output()
        .map_err(|e| format!("Failed to set subnet routes: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale up with subnet routes failed: {}", stderr));
    }

    info!("Tailscale subnet routes set: {:?}", routes);
    Ok(format!("Subnet routes set: {:?}", routes))
}

/// Get Tailscale authentication URL
#[tauri::command]
pub async fn get_auth_url(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<crate::types::TailscaleAuthURL, String> {
    debug!("get_auth_url called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("configure")
        .arg("--authkey")
        .output()
        .map_err(|e| format!("Failed to get auth URL: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale configure failed: {}", stderr));
    }

    // For a fresh auth URL, we use `tailscale up` with `--authkey` or `tailscale login`
    // The actual auth URL is typically generated by the Tailscale control server
    let stdout = String::from_utf8_lossy(&output.stdout);

    Ok(crate::types::TailscaleAuthURL {
        url: stdout.trim().to_string(),
    })
}

/// Logout from Tailscale
#[tauri::command]
pub async fn logout(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("logout called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("logout")
        .output()
        .map_err(|e| format!("Failed to logout: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale logout failed: {}", stderr));
    }

    info!("Tailscale logout successful");
    Ok("Logged out from Tailscale".to_string())
}

/// Get Tailscale preferences
#[tauri::command]
pub async fn get_prefs(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<crate::types::TailscalePrefs, String> {
    debug!("get_prefs called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("prefs")
        .arg("show")
        .output()
        .map_err(|e| format!("Failed to get prefs: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale prefs show failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse prefs JSON: {}", e))?;

    Ok(crate::types::TailscalePrefs {
        prefs: serde_json::from_value(json).unwrap_or_default(),
    })
}

/// Set Tailscale preferences
#[tauri::command]
pub async fn set_prefs(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    prefs: serde_json::Value,
) -> Result<String, String> {
    debug!("set_prefs called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("prefs")
        .arg("set")
        .arg("--json")
        .arg(prefs.to_string())
        .output()
        .map_err(|e| format!("Failed to set prefs: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale prefs set failed: {}", stderr));
    }

    info!("Tailscale preferences updated");
    Ok("Preferences updated".to_string())
}
