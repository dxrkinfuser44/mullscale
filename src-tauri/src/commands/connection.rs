//! Connection commands for MullScale
//!
//! Provides connect/disconnect operations for both Tailscale and Mullvad VPNs.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;
use crate::types::{ConnectionState, VPNProvider};

/// Connect Tailscale VPN
#[tauri::command]
pub async fn connect_tailscale(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("connect_tailscale called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    // Use tailscale CLI to connect
    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("up")
        .arg("--accept-dns=true")
        .arg("--accept-routes=true")
        .arg("--snat-subnet-routes=true")
        .output()
        .map_err(|e| format!("Failed to run tailscale up: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale up failed: {}", stderr));
    }

    info!("Tailscale connected successfully");
    state.emit_status_change("tailscale", "connected");

    Ok("Tailscale connected".to_string())
}

/// Disconnect Tailscale VPN
#[tauri::command]
pub async fn disconnect_tailscale(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("disconnect_tailscale called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let tailscale_path = dm.tailscale_path().ok_or("tailscaled not found")?;

    let output = std::process::Command::new(tailscale_path)
        .arg("down")
        .output()
        .map_err(|e| format!("Failed to run tailscale down: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tailscale down failed: {}", stderr));
    }

    info!("Tailscale disconnected");
    state.emit_status_change("tailscale", "disconnected");

    Ok("Tailscale disconnected".to_string())
}

/// Connect Mullvad VPN
#[tauri::command]
pub async fn connect_mullvad(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("connect_mullvad called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    // Use mullvad CLI to connect
    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("connect")
        .output()
        .map_err(|e| format!("Failed to run mullvad connect: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad connect failed: {}", stderr));
    }

    info!("Mullvad connected successfully");
    state.emit_status_change("mullvad", "connected");

    Ok("Mullvad connected".to_string())
}

/// Disconnect Mullvad VPN
#[tauri::command]
pub async fn disconnect_mullvad(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("disconnect_mullvad called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("disconnect")
        .output()
        .map_err(|e| format!("Failed to run mullvad disconnect: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad disconnect failed: {}", stderr));
    }

    info!("Mullvad disconnected");
    state.emit_status_change("mullvad", "disconnected");

    Ok("Mullvad disconnected".to_string())
}

/// Connect both VPNs simultaneously
#[tauri::command]
pub async fn connect_both(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("connect_both called");

    let ts_result = connect_tailscale(state.clone()).await;
    let mv_result = connect_mullvad(state.clone()).await;

    match (ts_result, mv_result) {
        (Ok(ts), Ok(mv)) => Ok(format!("Both connected: {}, {}", ts, mv)),
        (Ok(ts), Err(e)) => Ok(format!("Tailscale connected, Mullvad failed: {}", e)),
        (Err(e), Ok(mv)) => Ok(format!("Mullvad connected, Tailscale failed: {}", e)),
        (Err(e1), Err(e2)) => Err(format!("Both failed: Tailscale: {}, Mullvad: {}", e1, e2)),
    }
}

/// Disconnect both VPNs simultaneously
#[tauri::command]
pub async fn disconnect_both(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("disconnect_both called");

    let ts_result = disconnect_tailscale(state.clone()).await;
    let mv_result = disconnect_mullvad(state.clone()).await;

    match (ts_result, mv_result) {
        (Ok(ts), Ok(mv)) => Ok(format!("Both disconnected: {}, {}", ts, mv)),
        (Ok(ts), Err(e)) => Ok(format!("Tailscale disconnected, Mullvad failed: {}", e)),
        (Err(e), Ok(mv)) => Ok(format!("Mullvad disconnected, Tailscale failed: {}", e)),
        (Err(e1), Err(e2)) => Err(format!("Both failed: Tailscale: {}, Mullvad: {}", e1, e2)),
    }
}

/// Set Tailscale exit node
#[tauri::command]
pub async fn set_tailscale_exit_node(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    exit_node: String,
) -> Result<String, String> {
    debug!("set_tailscale_exit_node called: {}", exit_node);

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
pub async fn disable_tailscale_exit_node(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("disable_tailscale_exit_node called");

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

/// Set Mullvad connection location
#[tauri::command]
pub async fn set_mullvad_location(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    country: String,
    city: Option<String>,
) -> Result<String, String> {
    debug!("set_mullvad_location called: {} {}", country, city.as_deref().unwrap_or(""));

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let mut cmd = std::process::Command::new(mullvad_path);
    cmd.arg("relay");

    if let Some(ref c) = city {
        cmd.arg("set").arg(&country).arg(c);
    } else {
        cmd.arg("set").arg(&country);
    }

    let output = cmd.output()
        .map_err(|e| format!("Failed to set Mullvad location: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad relay set failed: {}", stderr));
    }

    info!("Mullvad location set to {}/{}", country, city.as_deref().unwrap_or("any"));
    Ok(format!("Mullvad location set to {}/{}", country, city.as_deref().unwrap_or("any")))
}

/// Set Mullvad protocol (wireguard or openvpn)
#[tauri::command]
pub async fn set_mullvad_protocol(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    protocol: String,
) -> Result<String, String> {
    debug!("set_mullvad_protocol called: {}", protocol);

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
        .map_err(|e| format!("Failed to set Mullvad protocol: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad settings failed: {}", stderr));
    }

    info!("Mullvad protocol set to: {}", protocol);
    Ok(format!("Protocol set to {}", protocol))
}

/// Refresh Mullvad account info
#[tauri::command]
pub async fn refresh_mullvad_account(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("refresh_mullvad_account called");

    let daemon_manager = state.daemon_manager.read();
    let dm = daemon_manager.as_ref().ok_or("Daemon manager not initialized")?;

    let mullvad_path = which::which("mullvad").map_err(|_| "mullvad CLI not found")?;

    let output = std::process::Command::new(mullvad_path)
        .arg("account")
        .arg("history")
        .output()
        .map_err(|e| format!("Failed to refresh Mullvad account: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mullvad account history failed: {}", stderr));
    }

    info!("Mullvad account refreshed");
    Ok("Account refreshed".to_string())
}
