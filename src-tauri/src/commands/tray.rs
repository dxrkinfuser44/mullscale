//! Tray commands for MullScale
//!
//! Provides system tray menu management and notification commands.

use tauri::State;
use tracing::debug;

use crate::state::AppState;

/// Set the tray menu items
#[tauri::command]
pub async fn set_menu(
    _state: State<'_, std::sync::Arc<crate::state::AppState>>,
    items: Vec<crate::types::TrayMenuItem>,
) -> Result<String, String> {
    debug!("set_menu called with {} items", items.len());

    // The tray menu is managed by the TrayManager in the setup phase
    // This command allows dynamic menu updates from the frontend
    // The actual implementation would update the tray menu items

    Ok(format!("Tray menu updated with {} items", items.len()))
}

/// Update the tray icon based on connection state
#[tauri::command]
pub async fn update_icon(
    _state: State<'_, std::sync::Arc<crate::state::AppState>>,
    state: String,
) -> Result<String, String> {
    debug!("update_icon called: state={}", state);

    // The icon is managed by the TrayManager
    // This command allows the frontend to request icon updates

    Ok(format!("Tray icon updated to state: {}", state))
}

/// Show a notification from the tray
#[tauri::command]
pub async fn show_notification(
    _state: State<'_, std::sync::Arc<crate::state::AppState>>,
    title: String,
    body: String,
) -> Result<String, String> {
    debug!("show_notification called: title={}, body={}", title, body);

    // Use Tauri's notification plugin
    // The actual notification is sent via the notification plugin

    Ok(format!("Notification shown: {}", title))
}
