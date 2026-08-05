//! Configuration commands for MullScale
//!
//! Provides load/save/update/reset/export/import operations
//! for the application configuration.

use tauri::State;
use tracing::{debug, error, info};

use crate::state::AppState;
use crate::types::AppConfig;

/// Load the current configuration
#[tauri::command]
pub async fn get_config(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<AppConfig, String> {
    debug!("get_config called");
    Ok(state.get_config())
}

/// Save the full configuration
#[tauri::command]
pub async fn save_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: AppConfig,
) -> Result<String, String> {
    debug!("save_config called");

    state.update_config(|c| *c = config.clone());
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    // Persist to disk
    if let Err(e) = state.save_config().await {
        return Err(format!("Failed to save config: {}", e));
    }

    info!("Configuration saved");
    Ok("Configuration saved".to_string())
}

/// Reset configuration to defaults
#[tauri::command]
pub async fn reset_config(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<AppConfig, String> {
    debug!("reset_config called");

    let default = AppConfig::default();
    state.update_config(|c| *c = default.clone());
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    if let Err(e) = state.save_config().await {
        return Err(format!("Failed to save default config: {}", e));
    }

    info!("Configuration reset to defaults");
    Ok(default)
}

/// Export configuration as JSON string
#[tauri::command]
pub async fn export_config(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("export_config called");

    let config = state.get_config();
    serde_json::to_string_pretty(&config)
        .map_err(|e| format!("Failed to export config: {}", e))
}

/// Import configuration from JSON string
#[tauri::command]
pub async fn import_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config_json: String,
) -> Result<AppConfig, String> {
    debug!("import_config called");

    let config: AppConfig = serde_json::from_str(&config_json)
        .map_err(|e| format!("Failed to parse config JSON: {}", e))?;

    // Validate the config
    if let Err(e) = validate_config(&config) {
        return Err(format!("Config validation failed: {}", e));
    }

    state.update_config(|c| *c = config.clone());
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    if let Err(e) = state.save_config().await {
        return Err(format!("Failed to save imported config: {}", e));
    }

    info!("Configuration imported successfully");
    Ok(config)
}

/// Update Tailscale configuration section
#[tauri::command]
pub async fn update_tailscale_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: serde_json::Value,
) -> Result<String, String> {
    debug!("update_tailscale_config called");

    state.update_config(|c| {
        if let Ok(ts_config) = serde_json::from_value::<crate::types::TailscaleConfig>(config.clone()) {
            c.tailscale = ts_config;
        }
    });
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    Ok("Tailscale config updated".to_string())
}

/// Update Mullvad configuration section
#[tauri::command]
pub async fn update_mullvad_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: serde_json::Value,
) -> Result<String, String> {
    debug!("update_mullvad_config called");

    state.update_config(|c| {
        if let Ok(mv_config) = serde_json::from_value::<crate::types::MullvadConfig>(config.clone()) {
            c.mullvad = mv_config;
        }
    });
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    Ok("Mullvad config updated".to_string())
}

/// Update routing configuration section
#[tauri::command]
pub async fn update_routing_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: serde_json::Value,
) -> Result<String, String> {
    debug!("update_routing_config called");

    state.update_config(|c| {
        if let Ok(routing_config) = serde_json::from_value::<crate::types::RoutingConfig>(config.clone()) {
            c.routing = routing_config;
        }
    });
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    Ok("Routing config updated".to_string())
}

/// Update DNS configuration section
#[tauri::command]
pub async fn update_dns_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: serde_json::Value,
) -> Result<String, String> {
    debug!("update_dns_config called");

    state.update_config(|c| {
        if let Ok(dns_config) = serde_json::from_value::<crate::types::DNSConfig>(config.clone()) {
            c.dns = dns_config;
        }
    });
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    Ok("DNS config updated".to_string())
}

/// Update UI configuration section
#[tauri::command]
pub async fn update_ui_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: serde_json::Value,
) -> Result<String, String> {
    debug!("update_ui_config called");

    state.update_config(|c| {
        if let Ok(ui_config) = serde_json::from_value::<crate::types::UIConfig>(config.clone()) {
            c.ui = ui_config;
        }
    });
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    Ok("UI config updated".to_string())
}

/// Update advanced configuration section
#[tauri::command]
pub async fn update_advanced_config(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    config: serde_json::Value,
) -> Result<String, String> {
    debug!("update_advanced_config called");

    state.update_config(|c| {
        if let Ok(adv_config) = serde_json::from_value::<crate::types::AdvancedConfig>(config.clone()) {
            c.advanced = adv_config;
        }
    });
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;
    Ok("Advanced config updated".to_string())
}

/// Validate a configuration object
fn validate_config(config: &AppConfig) -> Result<(), String> {
    // Validate routing metrics are distinct
    let metrics = [
        config.routing.tailscale_metric,
        config.routing.mullvad_metric,
        config.routing.physical_metric,
    ];

    if metrics[0] == metrics[1] || metrics[1] == metrics[2] || metrics[0] == metrics[2] {
        return Err("Routing metrics must be distinct".to_string());
    }

    // Validate Mullvad account if auto-connect is enabled
    if config.mullvad.auto_connect && config.mullvad.account_number.is_empty() {
        return Err("Mullvad account number required for auto-connect".to_string());
    }

    Ok(())
}
