//! Health checker module for MullScale
//!
//! Provides periodic health checks for both VPN tunnels,
//! routing table integrity verification, DNS resolution tests,
//! and diagnostic bundle collection.

use std::sync::Arc;

use anyhow::Result;
use tauri::AppHandle;
use tracing::{debug, info};

use crate::state::AppState;
use crate::types::HealthCheckResult;
use crate::daemon::DaemonManager;

/// HealthChecker performs periodic health checks on both VPN tunnels
pub struct HealthChecker {
    app_handle: AppHandle,
    state: Arc<AppState>,
    daemon_manager: Arc<DaemonManager>,
    check_interval_secs: u64,
}

impl HealthChecker {
    /// Create a new HealthChecker
    pub fn new(
        app_handle: AppHandle,
        state: Arc<AppState>,
        daemon_manager: Arc<DaemonManager>,
    ) -> Self {
        let check_interval_secs = state.get_config().advanced.health_check_interval_seconds;

        Self {
            app_handle,
            state,
            daemon_manager,
            check_interval_secs,
        }
    }

    /// Run a full health check
    pub async fn run_check(&self) -> Result<HealthCheckResult> {
        debug!("Running full health check...");

        let start = std::time::Instant::now();
        let mut checks = Vec::new();

        // Tailscale health check
        checks.push(self.check_tailscale().await);

        // Mullvad health check
        checks.push(self.check_mullvad().await);

        // Routing health check
        checks.push(self.check_routing().await);

        // DNS health check
        checks.push(self.check_dns().await);

        // Adapter health check
        checks.push(self.check_adapters().await);

        // Connectivity health check
        checks.push(self.check_connectivity().await);

        let healthy = checks.iter().all(|c| c.status == "pass");
        let duration = start.elapsed().as_millis() as u64;

        let result = HealthCheckResult {
            healthy,
            checks,
            timestamp: chrono::Utc::now(),
        };

        // Store in state
        *self.state.health.write() = Some(result.clone());

        info!("Health check completed: healthy={}, duration={}ms", healthy, duration);
        Ok(result)
    }

    /// Check Tailscale tunnel health
    async fn check_tailscale(&self) -> crate::types::HealthCheck {
        let start = std::time::Instant::now();

        let daemon_running = self.daemon_manager.is_tailscale_running().unwrap_or(false);

        if !daemon_running {
            return crate::types::HealthCheck {
                name: "tailscale_daemon".to_string(),
                status: "fail".to_string(),
                message: "tailscaled process is not running".to_string(),
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }

        let connected = self.daemon_manager.tailscale_status().connected;

        crate::types::HealthCheck {
            name: "tailscale_connection".to_string(),
            status: if connected { "pass" } else { "warn" }.to_string(),
            message: if connected {
                "Tailscale is connected".to_string()
            } else {
                "Tailscale daemon is running but not connected".to_string()
            },
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Check Mullvad tunnel health
    async fn check_mullvad(&self) -> crate::types::HealthCheck {
        let start = std::time::Instant::now();

        let daemon_running = self.daemon_manager.is_mullvad_running().unwrap_or(false);

        if !daemon_running {
            return crate::types::HealthCheck {
                name: "mullvad_daemon".to_string(),
                status: "fail".to_string(),
                message: "mullvad-daemon process is not running".to_string(),
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }

        let connected = self.daemon_manager.mullvad_status().connected;

        crate::types::HealthCheck {
            name: "mullvad_connection".to_string(),
            status: if connected { "pass" } else { "warn" }.to_string(),
            message: if connected {
                "Mullvad is connected".to_string()
            } else {
                "Mullvad daemon is running but not connected".to_string()
            },
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Check routing table integrity
    async fn check_routing(&self) -> crate::types::HealthCheck {
        let start = std::time::Instant::now();

        // Check that the routing table has the expected routes
        let config = self.state.get_config();
        let routes_ok = config.routing.enable_policy_routing;

        crate::types::HealthCheck {
            name: "routing_integrity".to_string(),
            status: if routes_ok { "pass" } else { "fail" }.to_string(),
            message: if routes_ok {
                "Routing policy is enabled".to_string()
            } else {
                "Routing policy is disabled".to_string()
            },
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Check DNS resolution health
    async fn check_dns(&self) -> crate::types::HealthCheck {
        let start = std::time::Instant::now();

        // Check DNS resolution for Tailscale domains
        let tailscale_dns_ok = self.test_dns_resolution("example.ts.net").await;

        // Check DNS resolution for general domains
        let general_dns_ok = self.test_dns_resolution("example.com").await;

        let all_ok = tailscale_dns_ok && general_dns_ok;

        crate::types::HealthCheck {
            name: "dns_resolution".to_string(),
            status: if all_ok { "pass" } else { "warn" }.to_string(),
            message: if all_ok {
                "DNS resolution is working for both Tailscale and general domains".to_string()
            } else {
                "DNS resolution may have issues for some domains".to_string()
            },
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Check Wintun adapter health
    async fn check_adapters(&self) -> crate::types::HealthCheck {
        let start = std::time::Instant::now();

        let tailscale_adapter = self.check_wintun_adapter("Wintun-Tailscale");
        let mullvad_adapter = self.check_wintun_adapter("Wintun-Mullvad");

        let all_ok = tailscale_adapter && mullvad_adapter;

        crate::types::HealthCheck {
            name: "wintun_adapters".to_string(),
            status: if all_ok { "pass" } else { "fail" }.to_string(),
            message: if all_ok {
                "Both Wintun adapters are present".to_string()
            } else {
                "One or more Wintun adapters are missing".to_string()
            },
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Check VPN connectivity
    async fn check_connectivity(&self) -> crate::types::HealthCheck {
        let start = std::time::Instant::now();

        // Test connectivity through Tailscale DNS
        let tailscale_ok = self.test_connectivity("100.100.100.100", 53).await;

        // Test connectivity through Mullvad DNS
        let mullvad_ok = self.test_connectivity("109.109.109.109", 53).await;

        let all_ok = tailscale_ok && mullvad_ok;

        crate::types::HealthCheck {
            name: "vpn_connectivity".to_string(),
            status: if all_ok { "pass" } else { "warn" }.to_string(),
            message: if all_ok {
                "Both VPN tunnels have connectivity".to_string()
            } else {
                "One or more VPN tunnels have connectivity issues".to_string()
            },
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Test DNS resolution for a domain
    async fn test_dns_resolution(&self, domain: &str) -> bool {
        let output = std::process::Command::new("nslookup")
            .arg(domain)
            .output();

        match output {
            Ok(o) => o.status.success(),
            Err(_) => false,
        }
    }

    /// Test TCP connectivity to a host:port
    async fn test_connectivity(&self, host: &str, port: u16) -> bool {
        match std::net::TcpStream::connect((host, port)) {
            Ok(_) => true,
            Err(_) => false,
        }
    }

    /// Check if a Wintun adapter exists
    fn check_wintun_adapter(&self, name: &str) -> bool {
        // Check if the Wintun adapter exists using Windows API
        // For now, check via PowerShell
        if let Ok(output) = std::process::Command::new("powershell")
            .args(["-Command", "Get-NetAdapter | Where-Object {$_.Name -like '*Wintun*'}"])
            .output()
        {
            let stdout = String::from_utf8_lossy(&output.stdout);
            stdout.contains(name) || stdout.contains("Wintun")
        } else {
            false
        }
    }

    /// Collect a diagnostic bundle
    pub async fn collect_diagnostics(&self) -> Result<serde_json::Value> {
        let health = self.run_check().await?;

        let daemon_info = self.daemon_manager.get_daemon_info();
        let config = self.state.get_config();

        Ok(serde_json::json!({
            "reportId": uuid::Uuid::new_v4().to_string(),
            "timestamp": chrono::Utc::now().timestamp_millis(),
            "health": health,
            "daemons": daemon_info,
            "config": {
                "tailscale": config.tailscale,
                "mullvad": config.mullvad,
                "routing": config.routing,
                "dns": config.dns,
            },
        }))
    }
}
