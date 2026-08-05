//! Application shared state for MullScale

use std::sync::Arc;

use anyhow::Result;
use parking_lot::RwLock;
use tauri::AppHandle;
use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};

use crate::config::ConfigManager;
use crate::daemon::DaemonManager;
use crate::events::EventBus;
use crate::types::{AppConfig, ConnectionState, VPNEvent};

pub struct AppState {
    pub config: Arc<RwLock<AppConfig>>,
    pub config_manager: Arc<RwLock<Option<Arc<ConfigManager>>>>,
    pub daemon_manager: Arc<RwLock<Option<Arc<DaemonManager>>>>,
    pub event_bus: Arc<RwLock<Option<Arc<EventBus>>>>,
    pub config_changed: std::sync::atomic::AtomicBool,
    pub status_tx: broadcast::Sender<VPNEvent>,
    pub health_tx: broadcast::Sender<VPNEvent>,
    pub status: Arc<RwLock<Option<crate::types::UnifiedVPNStatus>>>,
    pub health: Arc<RwLock<Option<crate::types::HealthCheckResult>>>,
    pub version: Arc<RwLock<Option<crate::types::VersionInfo>>>,
}

impl AppState {
    pub fn new(config: AppConfig) -> Self {
        let (status_tx, _) = broadcast::channel(100);
        let (health_tx, _) = broadcast::channel(100);

        Self {
            config: Arc::new(RwLock::new(config)),
            config_manager: Arc::new(RwLock::new(None)),
            daemon_manager: Arc::new(RwLock::new(None)),
            event_bus: Arc::new(RwLock::new(None)),
            config_changed: std::sync::atomic::AtomicBool::new(false),
            status_tx,
            health_tx,
            status: Arc::new(RwLock::new(None)),
            health: Arc::new(RwLock::new(None)),
            version: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_daemon_manager(&self, manager: Arc<DaemonManager>) {
        *self.daemon_manager.write() = Some(manager);
    }

    pub fn set_event_bus(&self, bus: Arc<EventBus>) {
        *self.event_bus.write() = Some(bus);
    }

    pub fn set_config_manager(&self, manager: Arc<ConfigManager>) {
        *self.config_manager.write() = Some(manager);
    }

    pub fn emit_event(&self, event: VPNEvent) {
        if let Err(e) = self.status_tx.send(event.clone()) {
            warn!("Failed to emit VPN event: {}", e);
        }
    }

    pub fn emit_status_change(&self, provider: &str, state: &str) {
        let event = VPNEvent {
            event_type: "state_change".to_string(),
            provider: provider.to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "state": state }),
        };
        self.emit_event(event);
    }

    pub fn emit_error(&self, provider: &str, message: &str) {
        let event = VPNEvent {
            event_type: "error".to_string(),
            provider: provider.to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "message": message }),
        };
        self.emit_event(event);
    }

    pub fn add_event(&self, event: VPNEvent) {
        self.emit_event(event);
    }

    pub async fn save_config(&self) -> Result<()> {
        let config = self.config.read().clone();
        let cm = self.config_manager.read().clone();
        if let Some(cm) = cm.as_ref() {
            cm.save(&config).await?;
        }
        info!("Config auto-saved");
        Ok(())
    }

    pub fn get_config(&self) -> AppConfig {
        self.config.read().clone()
    }

    pub fn update_config(&self, update: impl FnOnce(&mut AppConfig)) {
        let mut config = self.config.write();
        update(&mut config);
        self.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new(AppConfig::default())
    }
}
