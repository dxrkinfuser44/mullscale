//! Tray manager module for MullScale
//!
//! Provides system tray icon and menu management for the Windows taskbar.

use std::sync::Arc;

use anyhow::Result;
use tauri::{
    image::Image,
    menu::{MenuBuilder, MenuItemBuilder},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager,
};
use tracing::{debug, info};

use crate::daemon::DaemonManager;
use crate::state::AppState;

/// TrayManager handles the Windows system tray icon and menu
pub struct TrayManager {
    app_handle: AppHandle,
    state: Arc<AppState>,
    daemon_manager: Arc<DaemonManager>,
    tray_icon: parking_lot::Mutex<Option<tauri::tray::TrayIcon>>,
}

impl TrayManager {
    /// Create a new TrayManager
    pub fn new(
        app_handle: AppHandle,
        state: Arc<AppState>,
        daemon_manager: Arc<DaemonManager>,
    ) -> Result<Self> {
        Ok(Self {
            app_handle,
            state,
            daemon_manager,
            tray_icon: parking_lot::Mutex::new(None),
        })
    }

    /// Setup the system tray icon and menu
    pub fn setup(&self) -> Result<()> {
        debug!("Setting up system tray...");

        let menu = self.create_tray_menu()?;

        let icon_bytes = include_bytes!("../../icons/tray-icon.ico");
        let icon = Image::from_bytes(icon_bytes)?;

        let state_clone = self.state.clone();
        let daemon_clone = self.daemon_manager.clone();

        let tray = TrayIconBuilder::new()
            .with_id("main")
            .icon(icon)
            .tooltip("MullScale - Unified VPN")
            .menu(&menu)
            .on_menu_event(move |app, event| {
                let id = event.id().as_ref();
                debug!("Tray menu event: {}", id);
                match id {
                    "connect-tailscale" => {
                        let state = state_clone.clone();
                        let daemon = daemon_clone.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = (state, daemon);
                        });
                    }
                    "connect-mullvad" => {
                        let state = state_clone.clone();
                        let daemon = daemon_clone.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = (state, daemon);
                        });
                    }
                    "show-window" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "exit" => {
                        app.exit(0);
                    }
                    _ => {}
                }
            })
            .on_tray_icon_event(|_tray, event| match event {
                TrayIconEvent::Click {
                    button,
                    button_state,
                    ..
                } => {
                    if button == MouseButton::Left && button_state == MouseButtonState::Up {
                        debug!("Tray icon left-clicked");
                    }
                }
                _ => {}
            })
            .build(&self.app_handle)?;

        *self.tray_icon.lock() = Some(tray);

        info!("System tray setup complete");
        Ok(())
    }

    /// Create the tray context menu
    fn create_tray_menu(&self) -> Result<tauri::menu::Menu<tauri::Wry>> {
        let menu = MenuBuilder::new(&self.app_handle)
            .item(
                &MenuItemBuilder::new("MullScale")
                    .id("mullscale-title")
                    .enabled(false)
                    .build(&self.app_handle)?,
            )
            .separator()
            .item(
                &MenuItemBuilder::new("Connect Tailscale")
                    .id("connect-tailscale")
                    .build(&self.app_handle)?,
            )
            .item(
                &MenuItemBuilder::new("Connect Mullvad")
                    .id("connect-mullvad")
                    .build(&self.app_handle)?,
            )
            .separator()
            .item(
                &MenuItemBuilder::new("Show Window")
                    .id("show-window")
                    .build(&self.app_handle)?,
            )
            .separator()
            .item(
                &MenuItemBuilder::new("Exit")
                    .id("exit")
                    .build(&self.app_handle)?,
            )
            .build()?;

        Ok(menu)
    }

    /// Update the tray icon based on connection state
    pub fn update_icon(&self, state: &str) {
        debug!("Updating tray icon for state: {}", state);
        let tray = self.tray_icon.lock();
        if let Some(ref tray) = *tray {
            let icon_bytes: &[u8] = match state {
                "connected" => include_bytes!("../../icons/tray-connected.ico"),
                "partial" => include_bytes!("../../icons/tray-partial.ico"),
                _ => include_bytes!("../../icons/tray-icon.ico"),
            };
            if let Ok(icon) = Image::from_bytes(icon_bytes) {
                let _ = tray.set_icon(Some(icon));
            }
        }
    }

    /// Show a notification from the tray
    pub fn show_notification(&self, title: &str, body: &str) {
        debug!("Showing tray notification: {} - {}", title, body);
    }
}
