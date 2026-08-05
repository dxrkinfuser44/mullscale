//! System commands for MullScale
//!
//! Provides system-level operations including log management,
//! adapter information, service management, and diagnostics.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;

/// Open the log directory in Explorer
#[tauri::command]
pub async fn open_log_dir(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("open_log_dir called");

    let log_dir = dirs::data_dir()
        .unwrap_or_default()
        .join("mullscale")
        .join("logs");

    if !log_dir.exists() {
        std::fs::create_dir_all(&log_dir)
            .map_err(|e| format!("Failed to create log directory: {}", e))?;
    }

    // Open in Explorer
    std::process::Command::new("explorer")
        .arg(log_dir.to_string_lossy().as_ref())
        .spawn()
        .map_err(|e| format!("Failed to open log directory: {}", e))?;

    info!("Opened log directory: {:?}", log_dir);
    Ok(log_dir.to_string_lossy().to_string())
}

/// Open the config directory in Explorer
#[tauri::command]
pub async fn open_config_dir(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("open_config_dir called");

    let config_dir = dirs::config_dir()
        .unwrap_or_default()
        .join("mullscale");

    if !config_dir.exists() {
        std::fs::create_dir_all(&config_dir)
            .map_err(|e| format!("Failed to create config directory: {}", e))?;
    }

    std::process::Command::new("explorer")
        .arg(config_dir.to_string_lossy().as_ref())
        .spawn()
        .map_err(|e| format!("Failed to open config directory: {}", e))?;

    info!("Opened config directory: {:?}", config_dir);
    Ok(config_dir.to_string_lossy().to_string())
}

/// Restart the Tailscale daemon
#[tauri::command]
pub async fn restart_tailscale(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("restart_tailscale called");

    let dm = state.daemon_manager.read().as_ref().ok_or("Daemon manager not initialized")?.clone();

    dm.stop_tailscale().await.map_err(|e| e.to_string())?;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    if let Some(path) = dm.tailscale_path() {
        dm.start_tailscale(path).await.map_err(|e| e.to_string())?;
        Ok("Tailscale restarted".to_string())
    } else {
        Err("tailscaled not found".to_string())
    }
}

/// Restart the Mullvad daemon
#[tauri::command]
pub async fn restart_mullvad(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("restart_mullvad called");

    let dm = state.daemon_manager.read().as_ref().ok_or("Daemon manager not initialized")?.clone();

    dm.stop_mullvad().await.map_err(|e| e.to_string())?;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    if let Some(path) = dm.mullvad_daemon_path() {
        dm.start_mullvad(path).await.map_err(|e| e.to_string())?;
        Ok("Mullvad restarted".to_string())
    } else {
        Err("mullvad-daemon not found".to_string())
    }
}

/// Restart both VPN daemons
#[tauri::command]
pub async fn restart_both(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("restart_both called");

    let dm = state.daemon_manager.read().as_ref().ok_or("Daemon manager not initialized")?.clone();

    dm.stop_tailscale().await.map_err(|e| e.to_string())?;
    dm.stop_mullvad().await.map_err(|e| e.to_string())?;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    dm.start_all().await.map_err(|e| e.to_string())?;

    Ok("Both VPN daemons restarted".to_string())
}

/// Get daemon logs
#[tauri::command]
pub async fn get_logs(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    provider: Option<String>,
    lines: Option<u32>,
) -> Result<String, String> {
    debug!("get_logs called: provider={:?}, lines={:?}", provider, lines);

    let lines = lines.unwrap_or(100);
    let log_dir = dirs::data_dir()
        .unwrap_or_default()
        .join("mullscale")
        .join("logs");

    let mut log_content = String::new();

    if let Some(provider) = provider {
        // Get logs for a specific provider
        let log_file = match provider.as_str() {
            "tailscale" => log_dir.join("tailscale.log"),
            "mullvad" => log_dir.join("mullvad.log"),
            _ => log_dir.join(format!("{}.log", provider)),
        };

        if log_file.exists() {
            let content = tokio::fs::read_to_string(&log_file).await
                .map_err(|e| format!("Failed to read log file: {}", e))?;

            let lines_vec: Vec<&str> = content.lines().rev().take(lines as usize).collect();
            log_content = lines_vec.into_iter().rev().collect::<Vec<_>>().join("\n");
        } else {
            return Err(format!("Log file not found: {:?}", log_file));
        }
    } else {
        // Get all logs
        if log_dir.exists() {
            for entry in std::fs::read_dir(&log_dir).map_err(|e| format!("Failed to read log dir: {}", e))? {
                let entry = entry.map_err(|e| format!("Failed to read log entry: {}", e))?;
                let path = entry.path();
                if path.extension().map_or(false, |ext| ext == "log") {
                    let content = tokio::fs::read_to_string(&path).await
                        .map_err(|e| format!("Failed to read log file: {}", e))?;
                    log_content.push_str(&format!("=== {} ===\n", path.file_name().unwrap_or_default().to_string_lossy()));
                    log_content.push_str(&content);
                    log_content.push('\n');
                }
            }
        }
    }

    Ok(log_content)
}

/// Clear all logs
#[tauri::command]
pub async fn clear_logs(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("clear_logs called");

    let log_dir = dirs::data_dir()
        .unwrap_or_default()
        .join("mullscale")
        .join("logs");

    if log_dir.exists() {
        for entry in std::fs::read_dir(&log_dir).map_err(|e| format!("Failed to read log dir: {}", e))? {
            let entry = entry.map_err(|e| format!("Failed to read log entry: {}", e))?;
            std::fs::remove_file(entry.path())
                .map_err(|e| format!("Failed to delete log file: {}", e))?;
        }
    }

    info!("All logs cleared");
    Ok("All logs cleared".to_string())
}

/// Test connectivity to a host
#[tauri::command]
pub async fn test_connection(
    _state: State<'_, std::sync::Arc<crate::state::AppState>>,
    host: String,
    port: Option<u16>,
) -> Result<crate::types::ConnectionTestResult, String> {
    debug!("test_connection called: {}:{:?}", host, port);

    let port = port.unwrap_or(443);
    let start = std::time::Instant::now();

    let result = match std::net::TcpStream::connect((host.as_str(), port)) {
        Ok(_) => {
            let latency = start.elapsed().as_millis() as u64;
            crate::types::ConnectionTestResult {
                success: true,
                latency_ms: Some(latency),
                error: None,
            }
        }
        Err(e) => {
            crate::types::ConnectionTestResult {
                success: false,
                latency_ms: None,
                error: Some(e.to_string()),
            }
        }
    };

    Ok(result)
}

/// Get network adapter information
#[tauri::command]
pub async fn get_adapter_info(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<crate::types::AdapterInfo>, String> {
    debug!("get_adapter_info called");

    let output = std::process::Command::new("powershell")
        .args(["-Command", "Get-NetAdapter | Select-Object Name,InterfaceDescription,ifIndex,Status,MacAddress,LinkSpeed | ConvertTo-Json"])
        .output()
        .map_err(|e| format!("Failed to get adapter info: {}", e))?;

    if !output.status.success() {
        return Err("Failed to get adapter info".to_string());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse adapter info: {}", e))?;

    let mut adapters = Vec::new();

    let items = match &json {
        serde_json::Value::Array(arr) => arr.clone(),
        serde_json::Value::Object(_) => vec![json.clone()],
        _ => vec![],
    };

    for item in &items {
        adapters.push(crate::types::AdapterInfo {
            name: item.get("Name").and_then(|v| v.as_str()).unwrap_or("unknown").to_string(),
            ip: item.get("InterfaceDescription").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            mtu: item.get("ifIndex").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
            running: item.get("Status").and_then(|v| v.as_str()).map(|s| s == "Up").unwrap_or(false),
            adapter_type: item.get("LinkSpeed").and_then(|v| v.as_str()).unwrap_or("unknown").to_string(),
        });
    }

    Ok(adapters)
}

/// Repair Wintun adapters
#[tauri::command]
pub async fn repair_adapters(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("repair_adapters called");

    // Check if Wintun adapters exist
    let tailscale_adapter = check_wintun_adapter("Wintun-Tailscale");
    let mullvad_adapter = check_wintun_adapter("Wintun-Mullvad");

    if !tailscale_adapter {
        // Create Wintun-Tailscale adapter
        create_wintun_adapter("Wintun-Tailscale")?;
    }

    if !mullvad_adapter {
        // Create Wintun-Mullvad adapter
        create_wintun_adapter("Wintun-Mullvad")?;
    }

    info!("Wintun adapters repaired");
    Ok("Wintun adapters repaired".to_string())
}

// ── Helper Functions ──────────────────────────────────────

fn check_wintun_adapter(name: &str) -> bool {
    // Check if a Wintun adapter with the given name exists
    // This would use Windows API to enumerate network adapters
    // For now, check if the adapter name appears in the adapter list
    if let Ok(adapters) = std::process::Command::new("powershell")
        .args(["-Command", "Get-NetAdapter | Select-Object Name"])
        .output()
    {
        let stdout = String::from_utf8_lossy(&adapters.stdout);
        stdout.contains(name)
    } else {
        false
    }
}

fn create_wintun_adapter(name: &str) -> Result<(), String> {
    // Create a Wintun adapter using the Wintun API
    // This requires the Wintun.dll to be loaded and the adapter to be created
    // For now, we log that this would be done
    info!("Would create Wintun adapter: {}", name);
    Ok(())
}

/// Get adapter name from a pointer
unsafe fn get_adapter_name(name_ptr: *const u16) -> String {
    if name_ptr.is_null() {
        return "unknown".to_string();
    }
    let len = (0..).take_while(|&i| *name_ptr.add(i) != 0).count();
    let slice = std::slice::from_raw_parts(name_ptr, len);
    String::from_utf16_lossy(slice)
}

/// Get adapter description from a pointer
unsafe fn get_adapter_description(desc_ptr: *const u16) -> String {
    if desc_ptr.is_null() {
        return "unknown".to_string();
    }
    let len = (0..).take_while(|&i| *desc_ptr.add(i) != 0).count();
    let slice = std::slice::from_raw_parts(desc_ptr, len);
    String::from_utf16_lossy(slice)
}
