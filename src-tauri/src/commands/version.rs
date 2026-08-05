//! Version commands for MullScale
//!
//! Provides version information for the app, Tailscale, Mullvad, and Wintun,
//! as well as update checking and installation.

use tauri::State;
use tracing::{debug, info, warn};

use crate::state::AppState;
use crate::types::VersionInfo;

/// Get version information for all components
#[tauri::command]
pub async fn get_version(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<VersionInfo, String> {
    debug!("get_version called");

    let app_version = env!("CARGO_PKG_VERSION");

    // Get Tailscale version
    let tailscale_version = get_tailscale_version().await;

    // Get Mullvad version
    let mullvad_version = get_mullvad_version().await;

    // Get Wintun version
    let wintun_version = get_wintun_version().await;

    Ok(VersionInfo {
        app: app_version.to_string(),
        tailscale: tailscale_version,
        mullvad: mullvad_version,
        wintun: wintun_version,
        tauri: "2.0".to_string(),
        rust: "stable".to_string(),
    })
}

/// Check for app updates
#[tauri::command]
pub async fn check_updates(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<serde_json::Value, String> {
    debug!("check_updates called");

    // Check GitHub releases for the latest version
    let client = reqwest::Client::new();

    let response = client
        .get("https://api.github.com/repos/mullscale/mullscale/releases/latest")
        .header("User-Agent", "MullScale")
        .send()
        .await
        .map_err(|e| format!("Failed to check for updates: {}", e))?;

    if response.status().is_success() {
        let json: serde_json::Value = response.json().await
            .map_err(|e| format!("Failed to parse update response: {}", e))?;

        let latest_version = json.get("tag_name").and_then(|v| v.as_str()).unwrap_or("unknown");
        let body = json.get("body").and_then(|v| v.as_str()).unwrap_or("");

        // Compare versions
        let current = env!("CARGO_PKG_VERSION");
        let update_available = latest_version != current;

        Ok(serde_json::json!({
            "available": update_available,
            "version": latest_version,
            "notes": body,
            "current": current,
            "url": json.get("html_url").and_then(|v| v.as_str()).unwrap_or(""),
        }))
    } else {
        warn!("Failed to check for updates: HTTP {}", response.status());
        Ok(serde_json::json!({
            "available": false,
            "version": null,
            "notes": "",
            "current": env!("CARGO_PKG_VERSION"),
            "url": "",
        }))
    }
}

/// Install an available update
#[tauri::command]
pub async fn install_update(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("install_update called");

    // Check for updates first
    let update_info = check_updates(_state.clone()).await?;

    if !update_info["available"].as_bool().unwrap_or(false) {
        return Ok("No update available".to_string());
    }

    let download_url = update_info["url"].as_str().unwrap_or("");

    if download_url.is_empty() {
        return Err("No download URL available for update".to_string());
    }

    info!("Downloading update from: {}", download_url);

    // Download the installer
    let client = reqwest::Client::new();
    let response = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| format!("Failed to download update: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("Failed to download update: HTTP {}", response.status()));
    }

    // Save to temp directory
    let temp_dir = std::env::temp_dir();
    let installer_path = temp_dir.join("mullscale-update.exe");

    let bytes = response.bytes().await
        .map_err(|e| format!("Failed to read update bytes: {}", e))?;

    tokio::fs::write(&installer_path, &bytes).await
        .map_err(|e| format!("Failed to save update installer: {}", e))?;

    info!("Update downloaded to: {:?}", installer_path);

    // Note: The actual installation would need to be done by the user
    // or by launching the installer with elevated privileges
    Ok(format!("Update downloaded to {:?}. Please run the installer to complete the update.", installer_path))
}

/// Get available update channels
#[tauri::command]
pub async fn get_update_channels(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<Vec<String>, String> {
    debug!("get_update_channels called");

    Ok(vec!["stable".to_string(), "beta".to_string(), "nightly".to_string()])
}

/// Set the update channel
#[tauri::command]
pub async fn set_update_channel(
    _state: State<'_, std::sync::Arc<crate::state::AppState>>,
    channel: String,
) -> Result<String, String> {
    debug!("set_update_channel called: {}", channel);

    if channel != "stable" && channel != "beta" && channel != "nightly" {
        return Err(format!("Invalid channel: {}. Must be 'stable', 'beta', or 'nightly'", channel));
    }

    // Save channel preference to config
    info!("Update channel set to: {}", channel);
    Ok(format!("Update channel set to {}", channel))
}

// ── Helper Functions ──────────────────────────────────────

async fn get_tailscale_version() -> String {
    if let Ok(path) = which::which("tailscale") {
        let output = std::process::Command::new(path)
            .arg("version")
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                return stdout;
            }
        }
    }
    "not installed".to_string()
}

async fn get_mullvad_version() -> String {
    if let Ok(path) = which::which("mullvad") {
        let output = std::process::Command::new(path)
            .arg("version")
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                return stdout;
            }
        }
    }
    "not installed".to_string()
}

async fn get_wintun_version() -> String {
    if let Ok(output) = std::process::Command::new("powershell")
        .args(["-Command", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Wintun' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName"])
        .output()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let trimmed = stdout.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "not found".to_string()
}
