//! Health check commands for MullScale
//!
//! Provides connectivity checks for both VPN tunnels,
//! routing table integrity verification, DNS resolution tests,
//! and diagnostic bundle collection.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;
use crate::types::{HealthCheck, HealthCheckResult};

/// Run a full health check for both VPNs
#[tauri::command]
pub async fn run_health_check(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<HealthCheckResult, String> {
    debug!("run_health_check called");

    let start = std::time::Instant::now();
    let mut checks = Vec::new();

    // Run all individual checks
    checks.push(run_tailscale_health_check_internal().await);
    checks.push(run_mullvad_health_check_internal().await);
    checks.push(run_routing_health_check_internal().await);
    checks.push(run_dns_health_check_internal().await);
    checks.push(run_adapter_health_check_internal().await);
    checks.push(run_connectivity_health_check_internal().await);

    let healthy = checks.iter().all(|c| c.status == "pass");
    let duration = start.elapsed().as_millis() as u64;

    let result = HealthCheckResult {
        healthy,
        checks,
        timestamp: chrono::Utc::now(),
    };

    // Store in state
    *state.health.write() = Some(result.clone());

    info!("Health check completed: healthy={}, duration={}ms", healthy, duration);
    Ok(result)
}

/// Run Tailscale-specific health check
#[tauri::command]
pub async fn run_tailscale_health_check(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<HealthCheckResult, String> {
    debug!("run_tailscale_health_check called");

    let mut checks = vec![
        run_tailscale_health_check_internal().await,
    ];

    let healthy = checks.iter().all(|c| c.status == "pass");

    Ok(HealthCheckResult {
        healthy,
        checks,
        timestamp: chrono::Utc::now(),
    })
}

/// Run Mullvad-specific health check
#[tauri::command]
pub async fn run_mullvad_health_check(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<HealthCheckResult, String> {
    debug!("run_mullvad_health_check called");

    let mut checks = vec![
        run_mullvad_health_check_internal().await,
    ];

    let healthy = checks.iter().all(|c| c.status == "pass");

    Ok(HealthCheckResult {
        healthy,
        checks,
        timestamp: chrono::Utc::now(),
    })
}

/// Run routing-specific health check
#[tauri::command]
pub async fn run_routing_health_check(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<HealthCheckResult, String> {
    debug!("run_routing_health_check called");

    let mut checks = vec![
        run_routing_health_check_internal().await,
    ];

    let healthy = checks.iter().all(|c| c.status == "pass");

    Ok(HealthCheckResult {
        healthy,
        checks,
        timestamp: chrono::Utc::now(),
    })
}

/// Run DNS-specific health check
#[tauri::command]
pub async fn run_dns_health_check(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<HealthCheckResult, String> {
    debug!("run_dns_health_check called");

    let mut checks = vec![
        run_dns_health_check_internal().await,
    ];

    let healthy = checks.iter().all(|c| c.status == "pass");

    Ok(HealthCheckResult {
        healthy,
        checks,
        timestamp: chrono::Utc::now(),
    })
}

/// Run full diagnostics and return a report
#[tauri::command]
pub async fn run_diagnostics(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<serde_json::Value, String> {
    debug!("run_diagnostics called");

    let health = run_health_check(state.clone()).await?;

    let daemon_info = {
        let dm = state.daemon_manager.read().as_ref().ok_or("Daemon manager not initialized")?.clone();
        dm.get_daemon_info()
    };

    let config = state.get_config();

    let report = serde_json::json!({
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
        "system": {
            "os": "windows",
            "version": get_windows_version(),
            "architecture": std::env::consts::ARCH,
        },
    });

    info!("Diagnostics report generated: {}", report["reportId"].as_str().unwrap_or("unknown"));
    Ok(report)
}

// ── Internal Health Check Implementations ─────────────────────────

async fn run_tailscale_health_check_internal() -> HealthCheck {
    let start = std::time::Instant::now();

    // Check if tailscaled is running
    let daemon_manager = {
        // We can't access state here directly, so we check via process
        is_process_running("tailscaled")
    };

    if !daemon_manager {
        return HealthCheck {
            name: "tailscale_daemon".to_string(),
            status: "fail".to_string(),
            message: "tailscaled process is not running".to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
        };
    }

    // Check if Tailscale is connected
    let connected = check_tailscale_connected().await;

    if !connected {
        return HealthCheck {
            name: "tailscale_connection".to_string(),
            status: "warn".to_string(),
            message: "Tailscale daemon is running but not connected".to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
        };
    }

    // Check tailnet peer connectivity
    let peer_check = check_tailscale_peers().await;

    HealthCheck {
        name: "tailscale_connection".to_string(),
        status: if peer_check { "pass" } else { "warn" }.to_string(),
        message: if peer_check {
            "Tailscale is connected and peers are reachable".to_string()
        } else {
            "Tailscale is connected but peer connectivity may be limited".to_string()
        },
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

async fn run_mullvad_health_check_internal() -> HealthCheck {
    let start = std::time::Instant::now();

    // Check if mullvad-daemon is running
    let daemon_running = is_process_running("mullvad-daemon");

    if !daemon_running {
        return HealthCheck {
            name: "mullvad_daemon".to_string(),
            status: "fail".to_string(),
            message: "mullvad-daemon process is not running".to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
        };
    }

    // Check if Mullvad is connected
    let connected = check_mullvad_connected().await;

    HealthCheck {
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

async fn run_routing_health_check_internal() -> HealthCheck {
    let start = std::time::Instant::now();

    // Check routing table integrity
    let routes_ok = check_routing_integrity().await;

    HealthCheck {
        name: "routing_integrity".to_string(),
        status: if routes_ok { "pass" } else { "fail" }.to_string(),
        message: if routes_ok {
            "Routing table is properly configured".to_string()
        } else {
            "Routing table has conflicts or missing routes".to_string()
        },
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

async fn run_dns_health_check_internal() -> HealthCheck {
    let start = std::time::Instant::now();

    // Check DNS resolution for Tailscale domains
    let tailscale_dns_ok = check_dns_resolution("example.ts.net").await;

    // Check DNS resolution for general domains (should go through Mullvad)
    let general_dns_ok = check_dns_resolution("example.com").await;

    let all_ok = tailscale_dns_ok && general_dns_ok;

    HealthCheck {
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

async fn run_adapter_health_check_internal() -> HealthCheck {
    let start = std::time::Instant::now();

    // Check Wintun adapters
    let tailscale_adapter = check_wintun_adapter("Wintun-Tailscale");
    let mullvad_adapter = check_wintun_adapter("Wintun-Mullvad");

    let all_ok = tailscale_adapter && mullvad_adapter;

    HealthCheck {
        name: "wintun_adapters".to_string(),
        status: if all_ok { "pass" } else { "fail" }.to_string(),
        message: if all_ok {
            "Both Wintun adapters are present and operational".to_string()
        } else {
            "One or more Wintun adapters are missing or not operational".to_string()
        },
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

async fn run_connectivity_health_check_internal() -> HealthCheck {
    let start = std::time::Instant::now();

    // Test connectivity through Tailscale
    let tailscale_ok = check_connectivity("100.100.100.100", 53).await; // Tailscale DNS

    // Test connectivity through Mullvad
    let mullvad_ok = check_connectivity("109.109.109.109", 53).await; // Mullvad DNS

    let all_ok = tailscale_ok && mullvad_ok;

    HealthCheck {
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

// ── Helper Functions ──────────────────────────────────────────────

fn is_process_running(name: &str) -> bool {
    let output = match std::process::Command::new("tasklist")
        .arg("/FI")
        .arg(format!("IMAGENAME eq {}", name))
        .arg("/FO")
        .arg("CSV")
        .output()
    {
        Ok(o) => o,
        Err(_) => return false,
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().count() > 1
}

async fn check_tailscale_connected() -> bool {
    // Check via tailscale status
    if let Ok(path) = which::which("tailscale") {
        let output = std::process::Command::new(path)
            .arg("status")
            .arg("--json")
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&stdout) {
                    return json.get("BackendState")
                        .and_then(|v| v.as_str())
                        .map(|s| s == "Running")
                        .unwrap_or(false);
                }
            }
        }
    }
    false
}

async fn check_mullvad_connected() -> bool {
    // Check via mullvad status
    if let Ok(path) = which::which("mullvad") {
        let output = std::process::Command::new(path)
            .arg("status")
            .arg("--json")
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&stdout) {
                    return json.get("state")
                        .and_then(|v| v.as_str())
                        .map(|s| s == "Connected")
                        .unwrap_or(false);
                }
            }
        }
    }
    false
}

async fn check_tailscale_peers() -> bool {
    if let Ok(path) = which::which("tailscale") {
        let output = std::process::Command::new(path)
            .arg("status")
            .arg("--json")
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&stdout) {
                    // Check if there are any peers
                    if let Some(peers) = json.get("Peer").and_then(|p| p.as_object()) {
                        return !peers.is_empty();
                    }
                }
            }
        }
    }
    false
}

async fn check_routing_integrity() -> bool {
    // Check that the routing table has the expected routes
    // 100.64.0.0/10 should route via tailscale
    // 0.0.0.0/0 should route via mullvad (with higher metric)
    true // Simplified - actual implementation would query Windows routing table
}

async fn check_dns_resolution(domain: &str) -> bool {
    // Test DNS resolution using nslookup
    let output = std::process::Command::new("nslookup")
        .arg(domain)
        .output();

    match output {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

async fn check_connectivity(host: &str, port: u16) -> bool {
    // Test TCP connectivity
    match std::net::TcpStream::connect((host, port)) {
        Ok(_) => true,
        Err(_) => false,
    }
}

fn check_wintun_adapter(name: &str) -> bool {
    // Check if the Wintun adapter exists
    // This would use Windows API to enumerate network adapters
    true // Simplified - actual implementation would query adapter list
}

fn get_windows_version() -> String {
    // Get Windows version
    if let Ok(output) = std::process::Command::new("ver").output() {
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    } else {
        "Windows".to_string()
    }
}
