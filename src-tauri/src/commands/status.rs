//! Status commands for MullScale
//!
//! Provides unified status queries and real-time subscriptions
//! for both Tailscale and Mullvad VPN providers.

use tauri::State;
use tracing::{debug, warn};

use crate::types::UnifiedVPNStatus;

/// Get the unified VPN status for both providers
#[tauri::command]
pub async fn get_status(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<UnifiedVPNStatus, String> {
    debug!("get_status called");

    // Refresh status from both daemons
    let dm = {
        let daemon_manager = state.daemon_manager.read();
        daemon_manager.as_ref().ok_or("Daemon manager not initialized")?.clone()
    };
    if let Err(e) = dm.refresh_status().await {
        warn!("Failed to refresh status: {}", e);
    }

    let (ts_status, mv_status) = (dm.tailscale_status(), dm.mullvad_status());

    // Compute overall state
    let overall = compute_overall_state(&ts_status.state, &mv_status.state);

    // Build unified status
    let unified = UnifiedVPNStatus {
        tailscale: ts_status,
        mullvad: mv_status,
        overall,
        routing: crate::types::RoutingStatus {
            tailscale_routes: vec![],
            mullvad_routes: vec![],
            default_route: None,
            conflicts: vec![],
        },
        dns: crate::types::DNSStatus {
            tailscale_dns: vec![],
            mullvad_dns: vec![],
            system_dns: vec![],
            nrpt_rules: vec![],
            conflicts: vec![],
        },
    };

    // Store in state
    *state.status.write() = Some(unified.clone());

    // Emit event
    state.emit_status_change("system", "updated");

    Ok(unified)
}

/// Get Tailscale-specific status
#[tauri::command]
pub async fn get_tailscale_status(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<crate::types::TailscaleStatus, String> {
    debug!("get_tailscale_status called");

    let dm = {
        let daemon_manager = state.daemon_manager.read();
        daemon_manager.as_ref().ok_or("Daemon manager not initialized")?.clone()
    };
    if let Err(e) = dm.refresh_tailscale_status().await {
        warn!("Failed to refresh Tailscale status: {}", e);
    }

    Ok(dm.tailscale_status())
}

/// Get Mullvad-specific status
#[tauri::command]
pub async fn get_mullvad_status(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<crate::types::MullvadStatus, String> {
    debug!("get_mullvad_status called");

    let dm = {
        let daemon_manager = state.daemon_manager.read();
        daemon_manager.as_ref().ok_or("Daemon manager not initialized")?.clone()
    };
    if let Err(e) = dm.refresh_mullvad_status().await {
        warn!("Failed to refresh Mullvad status: {}", e);
    }

    Ok(dm.mullvad_status())
}

/// Subscribe to real-time status changes
#[tauri::command]
pub async fn subscribe_status(
    _state: State<'_, std::sync::Arc<crate::state::AppState>>,
) -> Result<String, String> {
    debug!("subscribe_status called");

    // The frontend listens to Tauri events emitted by the event bus
    // This command just confirms the subscription is active
    Ok("subscribed".to_string())
}

/// Compute overall connection state from individual provider states
fn compute_overall_state(ts_state: &crate::types::ConnectionState, mv_state: &crate::types::ConnectionState) -> crate::types::ConnectionState {
    use crate::types::ConnectionState;

    // If either is connecting/reconnecting, overall is connecting
    if matches!(ts_state, ConnectionState::Connecting | ConnectionState::Reconnecting)
        || matches!(mv_state, ConnectionState::Connecting | ConnectionState::Reconnecting)
    {
        return ConnectionState::Connecting;
    }

    // If either is disconnecting, overall is disconnecting
    if matches!(ts_state, ConnectionState::Disconnecting)
        || matches!(mv_state, ConnectionState::Disconnecting)
    {
        return ConnectionState::Disconnecting;
    }

    // If either is in error, overall is error
    if matches!(ts_state, ConnectionState::Error) || matches!(mv_state, ConnectionState::Error) {
        return ConnectionState::Error;
    }

    // If both are connected, overall is connected
    if matches!(ts_state, ConnectionState::Connected) && matches!(mv_state, ConnectionState::Connected) {
        return ConnectionState::Connected;
    }

    // If either is connected, overall is connected (partial)
    if matches!(ts_state, ConnectionState::Connected) || matches!(mv_state, ConnectionState::Connected) {
        return ConnectionState::Connected;
    }

    ConnectionState::Disconnected
}
