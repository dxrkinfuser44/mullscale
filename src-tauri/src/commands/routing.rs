//! Routing commands for MullScale
//!
//! Provides Windows routing table management for policy-based routing
//! between Tailscale and Mullvad VPN tunnels.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;
use crate::types::{CustomRoute, RouteEntry, RoutingConflict};

/// Get current routing table entries for both VPNs
#[tauri::command]
pub async fn get_routes(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<serde_json::Value, String> {
    debug!("get_routes called");

    let config = state.get_config();

    // Get Windows routing table via IP Helper API
    let routes = get_windows_routes()?;

    // Categorize routes
    let tailscale_routes: Vec<RouteEntry> = routes.iter()
        .filter(|r| r.interface == "tailscale" || r.destination.starts_with("100.64."))
        .cloned()
        .collect();

    let mullvad_routes: Vec<RouteEntry> = routes.iter()
        .filter(|r| r.interface == "mullvad" || r.destination == "0.0.0.0/0")
        .cloned()
        .collect();

    let default_route = routes.iter()
        .find(|r| r.destination == "0.0.0.0/0")
        .cloned();

    // Detect conflicts
    let conflicts = detect_routing_conflicts(&routes);

    Ok(serde_json::json!({
        "tailscaleRoutes": tailscale_routes,
        "mullvadRoutes": mullvad_routes,
        "defaultRoute": default_route,
        "conflicts": conflicts,
        "allRoutes": routes,
    }))
}

/// Add a custom routing rule
#[tauri::command]
pub async fn add_custom_route(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    destination: String,
    gateway: String,
    interface: String,
    metric: u32,
    description: String,
) -> Result<String, String> {
    debug!("add_custom_route called: {} -> {} via {} (metric {})", destination, gateway, interface, metric);

    // Validate interface
    if interface != "tailscale" && interface != "mullvad" && interface != "physical" {
        return Err(format!("Invalid interface: {}. Must be 'tailscale', 'mullvad', or 'physical'", interface));
    }

    // Validate destination is a valid CIDR
    if destination.parse::<ipnet::IpNet>().is_err() {
        return Err(format!("Invalid destination CIDR: {}", destination));
    }

    let config = state.get_config();
    let mut custom_routes = config.routing.custom_routes;

    // Check for duplicate
    if custom_routes.iter().any(|r| r.destination == destination && r.interface == interface) {
        return Err(format!("Route for {} on {} already exists", destination, interface));
    }

    let new_route = CustomRoute {
        destination,
        gateway,
        interface: interface.clone(),
        metric,
        description,
    };

    custom_routes.push(new_route.clone());

    state.update_config(|c| c.routing.custom_routes = custom_routes);
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    // Apply the route to Windows routing table
    apply_route_to_windows(&new_route)?;

    state.save_config().await.map_err(|e| e.to_string())?;
    info!("Custom route added successfully");
    Ok("Route added".to_string())
}

/// Remove a custom routing rule
#[tauri::command]
pub async fn remove_custom_route(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    destination: String,
    interface: String,
) -> Result<String, String> {
    debug!("remove_custom_route called: {} on {}", destination, interface);

    let mut config = state.get_config();
    let original_len = config.routing.custom_routes.len();

    config.routing.custom_routes.retain(|r| !(r.destination == destination && r.interface == interface));

    if config.routing.custom_routes.len() == original_len {
        return Err(format!("Route for {} on {} not found", destination, interface));
    }

    // Remove from Windows routing table
    remove_route_from_windows(&destination, &interface)?;

    state.update_config(|c| c.routing.custom_routes = config.routing.custom_routes);
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    info!("Custom route removed successfully");
    Ok("Route removed".to_string())
}

/// Flush all custom routes
#[tauri::command]
pub async fn flush_routes(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("flush_routes called");

    let config = state.get_config();

    for route in &config.routing.custom_routes {
        if let Err(e) = remove_route_from_windows(&route.destination, &route.interface) {
            warn!("Failed to remove route {} on {}: {}", route.destination, route.interface, e);
        }
    }

    state.update_config(|c| c.routing.custom_routes.clear());
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    info!("All custom routes flushed");
    Ok("All custom routes flushed".to_string())
}

/// Repair routing table (re-apply policy routes)
#[tauri::command]
pub async fn repair_routes(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("repair_routes called");

    let config = state.get_config();

    // Re-apply policy routes based on config
    apply_policy_routes(&config)?;

    // Re-apply custom routes
    for route in &config.routing.custom_routes {
        apply_route_to_windows(route)?;
    }

    info!("Routing table repaired");
    Ok("Routes repaired".to_string())
}

/// Detect routing conflicts between Tailscale and Mullvad
#[tauri::command]
pub async fn get_conflicts(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<RoutingConflict>, String> {
    debug!("get_conflicts called");

    let routes = get_windows_routes()?;
    let conflicts = detect_routing_conflicts(&routes);

    Ok(conflicts)
}

// ── Windows Routing Table Implementation ──────────────────────────

/// Get the current Windows routing table using IP Helper API
fn get_windows_routes() -> Result<Vec<RouteEntry>, String> {
    let output = std::process::Command::new("netsh")
        .args(["interface", "ipv4", "show", "routes"])
        .output()
        .map_err(|e| format!("Failed to get routes: {}", e))?;

    if !output.status.success() {
        return Err("Failed to get routing table".to_string());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut routes = Vec::new();

    for line in stdout.lines().skip(3) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 {
            let destination = parts[0].to_string();
            let metric: u32 = parts[1].parse().unwrap_or(0);
            let gateway = parts[2].to_string();
            let interface = parts[3].to_string();

            let interface_type = if destination.starts_with("100.64.") {
                "tailscale".to_string()
            } else if destination == "0.0.0.0/0" || destination == "0.0.0.0" {
                "mullvad".to_string()
            } else {
                "physical".to_string()
            };

            routes.push(RouteEntry {
                destination,
                gateway,
                interface: interface_type,
                metric,
                route_type: "unicast".to_string(),
                protocol: interface,
            });
        }
    }

    Ok(routes)
}

/// Apply a route to the Windows routing table
fn apply_route_to_windows(route: &CustomRoute) -> Result<(), String> {
    let mut args = vec!["interface", "ipv4", "add", "route"];

    let destination = &route.destination;
    let parts: Vec<&str> = destination.split('/').collect();
    args.push(parts[0]);
    if parts.len() > 1 {
        // prefix length
    }

    args.push(&route.gateway);

    let output = std::process::Command::new("netsh")
        .args(&args)
        .output()
        .map_err(|e| format!("Failed to add route: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Failed to add route: {}", stderr));
    }

    info!("Route added: {} -> {} (metric {})", route.destination, route.gateway, route.metric);
    Ok(())
}

/// Remove a route from the Windows routing table
fn remove_route_from_windows(destination: &str, _interface: &str) -> Result<(), String> {
    let parts: Vec<&str> = destination.split('/').collect();
    let network = parts[0];

    let output = std::process::Command::new("netsh")
        .args(["interface", "ipv4", "delete", "route", network])
        .output()
        .map_err(|e| format!("Failed to remove route: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!("Failed to remove route for {}: {}", destination, stderr);
    }

    info!("Route removed: {}", destination);
    Ok(())
}

/// Apply policy routes based on configuration
fn apply_policy_routes(config: &crate::types::AppConfig) -> Result<(), String> {
    if !config.routing.enable_policy_routing {
        info!("Policy routing disabled, skipping route application");
        return Ok(());
    }

    // Apply Tailscale route: 100.64.0.0/10 with low metric
    let tailscale_route = CustomRoute {
        destination: "100.64.0.0/10".to_string(),
        gateway: "on-link".to_string(),
        interface: "tailscale".to_string(),
        metric: config.routing.tailscale_metric,
        description: "Tailscale traffic route".to_string(),
    };
    apply_route_to_windows(&tailscale_route)?;

    // Apply Mullvad route: 0.0.0.0/0 with higher metric
    let mullvad_route = CustomRoute {
        destination: "0.0.0.0/0".to_string(),
        gateway: "on-link".to_string(),
        interface: "mullvad".to_string(),
        metric: config.routing.mullvad_metric,
        description: "Default route via Mullvad".to_string(),
    };
    apply_route_to_windows(&mullvad_route)?;

    info!("Policy routes applied successfully");
    Ok(())
}

/// Detect routing conflicts in the routing table
fn detect_routing_conflicts(routes: &[RouteEntry]) -> Vec<RoutingConflict> {
    let mut conflicts = Vec::new();

    // Check for duplicate default routes
    let default_routes: Vec<&RouteEntry> = routes.iter()
        .filter(|r| r.destination == "0.0.0.0/0")
        .collect();

    if default_routes.len() > 1 {
        let interfaces: Vec<String> = default_routes.iter()
            .map(|r| r.interface.clone())
            .collect();
        conflicts.push(RoutingConflict {
            destination: "0.0.0.0/0".to_string(),
            interfaces,
            severity: "warning".to_string(),
            description: "Multiple default routes detected. Policy routing will determine which is used based on metrics.".to_string(),
        });
    }

    // Check for overlapping routes
    for i in 0..routes.len() {
        for j in (i + 1)..routes.len() {
            if routes[i].destination == routes[j].destination && routes[i].interface != routes[j].interface {
                conflicts.push(RoutingConflict {
                    destination: routes[i].destination.clone(),
                    interfaces: vec![routes[i].interface.clone(), routes[j].interface.clone()],
                    severity: "warning".to_string(),
                    description: format!("Route {} is configured on multiple interfaces", routes[i].destination),
                });
            }
        }
    }

    conflicts
}
