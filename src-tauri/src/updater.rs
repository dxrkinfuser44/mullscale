//! Auto-update module for MullScale
//!
//! Handles checking for and applying updates to the application.

use anyhow::Result;
use tracing::{debug, info, warn};

/// Check for available updates
pub async fn check_for_updates() -> Result<Option<UpdateInfo>> {
    debug!("Checking for updates...");

    let client = reqwest::Client::new();

    let response = client
        .get("https://api.github.com/repos/mullscale/mullscale/releases/latest")
        .header("User-Agent", "MullScale")
        .send()
        .await?;

    if !response.status().is_success() {
        warn!("Failed to check for updates: HTTP {}", response.status());
        return Ok(None);
    }

    let json: serde_json::Value = response.json().await?;

    let latest_version = json.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
    let current_version = env!("CARGO_PKG_VERSION");

    if latest_version != current_version {
        info!("Update available: {} -> {}", current_version, latest_version);
        Ok(Some(UpdateInfo {
            version: latest_version.to_string(),
            notes: json.get("body").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            url: json.get("html_url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        }))
    } else {
        info!("No updates available");
        Ok(None)
    }
}

/// Download and install an update
pub async fn install_update(url: &str) -> Result<()> {
    info!("Downloading update from: {}", url);

    let client = reqwest::Client::new();
    let response = client.get(url).send().await?;

    if !response.status().is_success() {
        anyhow::bail!("Failed to download update: HTTP {}", response.status());
    }

    let temp_dir = std::env::temp_dir();
    let installer_path = temp_dir.join("mullscale-update.exe");

    let bytes = response.bytes().await?;
    tokio::fs::write(&installer_path, &bytes).await?;

    info!("Update downloaded to: {:?}", installer_path);

    // Launch the installer
    std::process::Command::new(&installer_path)
        .spawn()?;

    Ok(())
}

/// Information about an available update
#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub version: String,
    pub notes: String,
    pub url: String,
}
