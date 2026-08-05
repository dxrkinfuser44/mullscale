//! ConfigManager implementation

use anyhow::{Context, Result};
use parking_lot::RwLock;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::AppHandle;

use crate::types::AppConfig;

pub struct ConfigManager {
    config_path: PathBuf,
    config: Arc<RwLock<AppConfig>>,
    _app_handle: AppHandle,
}

impl ConfigManager {
    pub fn new(app_handle: AppHandle) -> Result<Self> {
        let config_dir = dirs::config_dir()
            .context("Failed to get config directory")?
            .join("mullscale");

        std::fs::create_dir_all(&config_dir)
            .context("Failed to create config directory")?;

        let config_path = config_dir.join("config.yaml");

        Ok(Self {
            config_path,
            config: Arc::new(RwLock::new(AppConfig::default())),
            _app_handle: app_handle,
        })
    }

    pub async fn load(&self) -> Result<AppConfig> {
        if self.config_path.exists() {
            let content = tokio::fs::read_to_string(&self.config_path).await
                .context("Failed to read config file")?;

            let config: AppConfig = serde_yaml::from_str(&content)
                .context("Failed to parse config file")?;

            *self.config.write() = config.clone();
            Ok(config)
        } else {
            let config = AppConfig::default();
            *self.config.write() = config.clone();
            self.save(&config).await?;
            Ok(config)
        }
    }

    pub async fn save(&self, config: &AppConfig) -> Result<()> {
        let content = serde_yaml::to_string(config)
            .context("Failed to serialize config")?;

        tokio::fs::write(&self.config_path, content).await
            .context("Failed to write config file")?;

        *self.config.write() = config.clone();
        Ok(())
    }

    pub fn get(&self) -> AppConfig {
        self.config.read().clone()
    }

    pub fn config_path(&self) -> &PathBuf {
        &self.config_path
    }

    pub async fn reset(&self) -> Result<AppConfig> {
        let config = AppConfig::default();
        self.save(&config).await?;
        Ok(config)
    }

    pub async fn export_json(&self) -> Result<String> {
        let config = self.get();
        serde_json::to_string_pretty(&config)
            .context("Failed to export config as JSON")
    }

    pub async fn import_json(&self, json: &str) -> Result<AppConfig> {
        let config: AppConfig = serde_json::from_str(json)
            .context("Failed to parse JSON config")?;
        self.save(&config).await?;
        Ok(config)
    }

    pub fn validate(&self, config: &AppConfig) -> Result<()> {
        if config.mullvad.auto_connect && config.mullvad.account_number.is_empty() {
            return Err(anyhow::anyhow!("Mullvad account number required for auto-connect"));
        }

        let metrics = [
            config.routing.tailscale_metric,
            config.routing.mullvad_metric,
            config.routing.physical_metric,
        ];

        if metrics[0] == metrics[1] || metrics[1] == metrics[2] || metrics[0] == metrics[2] {
            return Err(anyhow::anyhow!("Routing metrics must be distinct"));
        }

        Ok(())
    }
}
