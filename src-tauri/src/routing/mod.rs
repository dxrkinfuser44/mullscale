//! Routing module for MullScale
//!
//! Provides Windows routing table management using the IP Helper API
//! for policy-based routing between Tailscale and Mullvad VPN tunnels.

use anyhow::Result;
use tracing::{debug, error, info, warn};

use crate::types::{CustomRoute, RouteEntry, RoutingConflict};

/// RouteManager handles Windows routing table operations
pub struct RouteManager {
    /// Whether policy routing is enabled
    enabled: bool,

    /// Metric for Tailscale routes
    tailscale_metric: u32,

    /// Metric for Mullvad routes
    mullvad_metric: u32,

    /// Metric for physical (non-VPN) routes
    physical_metric: u32,

    /// Whether to preserve local routes
    preserve_local_routes: bool,
}

impl RouteManager {
    /// Create a new RouteManager with default settings
    pub fn new() -> Self {
        Self {
            enabled: true,
            tailscale_metric: 10,
            mullvad_metric: 20,
            physical_metric: 30,
            preserve_local_routes: true,
        }
    }

    /// Enable or disable policy routing
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Set the routing metrics
    pub fn set_metrics(&mut self, tailscale: u32, mullvad: u32, physical: u32) {
        self.tailscale_metric = tailscale;
        self.mullvad_metric = mullvad;
        self.physical_metric = physical;
    }

    /// Get the current routing table
    pub fn get_routes(&self) -> Result<Vec<RouteEntry>> {
        debug!("Getting Windows routing table...");

        let routes = self.query_windows_routes()?;
        Ok(routes)
    }

    /// Apply policy routes based on configuration
    pub fn apply_policy_routes(&self, config: &crate::types::AppConfig) -> Result<()> {
        if !self.enabled {
            info!("Policy routing disabled, skipping route application");
            return Ok(());
        }

        // Apply Tailscale route: 100.64.0.0/10 with low metric
        self.add_route("100.64.0.0/10", "on-link", "tailscale", self.tailscale_metric)?;

        // Apply Mullvad route: 0.0.0.0/0 with higher metric
        self.add_route("0.0.0.0/0", "on-link", "mullvad", self.mullvad_metric)?;

        // Apply custom routes
        for route in &config.routing.custom_routes {
            self.add_route(&route.destination, &route.gateway, &route.interface, route.metric)?;
        }

        info!("Policy routes applied successfully");
        Ok(())
    }

    /// Add a route to the Windows routing table
    pub fn add_route(&self, destination: &str, gateway: &str, interface: &str, metric: u32) -> Result<()> {
        debug!("Adding route: {} -> {} via {} (metric {})", destination, gateway, interface, metric);

        // Use Windows IP Helper API to add the route
        let result = self.create_route_entry(destination, gateway, metric);

        if let Err(e) = result {
            warn!("Failed to add route {}: {}", destination, e);
            return Err(e);
        }

        info!("Route added: {} -> {} (metric {})", destination, gateway, metric);
        Ok(())
    }

    /// Remove a route from the Windows routing table
    pub fn remove_route(&self, destination: &str, interface: &str) -> Result<()> {
        debug!("Removing route: {} from {}", destination, interface);

        // Use Windows IP Helper API to remove the route
        self.delete_route_entry(destination)?;

        info!("Route removed: {}", destination);
        Ok(())
    }

    /// Flush all custom routes
    pub fn flush_routes(&self) -> Result<()> {
        debug!("Flushing all custom routes...");

        // Get all current routes
        let routes = self.get_routes()?;

        // Remove custom routes (keep system routes)
        for route in routes {
            if route.interface == "tailscale" || route.interface == "mullvad" {
                self.remove_route(&route.destination, &route.interface)?;
            }
        }

        info!("All custom routes flushed");
        Ok(())
    }

    /// Repair routing table (re-apply policy routes)
    pub fn repair_routes(&self, config: &crate::types::AppConfig) -> Result<()> {
        debug!("Repairing routing table...");

        // Flush existing policy routes
        self.flush_routes()?;

        // Re-apply policy routes
        self.apply_policy_routes(config)?;

        info!("Routing table repaired");
        Ok(())
    }

    /// Detect routing conflicts
    pub fn detect_conflicts(&self) -> Result<Vec<RoutingConflict>> {
        debug!("Detecting routing conflicts...");

        let routes = self.get_routes()?;
        let conflicts = self.find_conflicts(&routes);

        Ok(conflicts)
    }

    // ── Windows API Implementation ──────────────────────────

    /// Query the Windows routing table using IP Helper API
    fn query_windows_routes(&self) -> Result<Vec<RouteEntry>> {
        let output = std::process::Command::new("netsh")
            .args(["interface", "ipv4", "show", "routes"])
            .output()
            .map_err(|e| anyhow::anyhow!("Failed to get routes: {}", e))?;

        if !output.status.success() {
            return Err(anyhow::anyhow!("Failed to get routing table"));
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

    /// Create a route entry using netsh
    fn create_route_entry(&self, destination: &str, gateway: &str, metric: u32) -> Result<()> {
        let parts: Vec<&str> = destination.split('/').collect();
        let network = parts[0];

        let mut args = vec!["interface", "ipv4", "add", "route", network, gateway];
        let metric_str = metric.to_string();
        args.push(&metric_str);

        let output = std::process::Command::new("netsh")
            .args(&args)
            .output()
            .map_err(|e| anyhow::anyhow!("Failed to add route: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow::anyhow!("Failed to add route: {}", stderr));
        }

        Ok(())
    }

    /// Delete a route entry using netsh
    fn delete_route_entry(&self, destination: &str) -> Result<()> {
        let parts: Vec<&str> = destination.split('/').collect();
        let network = parts[0];

        let output = std::process::Command::new("netsh")
            .args(["interface", "ipv4", "delete", "route", network])
            .output()
            .map_err(|e| anyhow::anyhow!("Failed to remove route: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!("Failed to remove route for {}: {}", destination, stderr);
        }

        Ok(())
    }

    /// Find routing conflicts in the routing table
    fn find_conflicts(&self, routes: &[RouteEntry]) -> Vec<RoutingConflict> {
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
}

impl Default for RouteManager {
    fn default() -> Self {
        Self::new()
    }
}
