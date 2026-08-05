//! MullScale - Unified Tailscale + Mullvad VPN Client for Windows

pub mod config;
pub mod types;
pub mod state;
pub mod events;
pub mod daemon;
pub mod routing;
pub mod dns;
pub mod health;
pub mod commands;
pub mod tray;
pub mod updater;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use tauri::{AppHandle, Manager};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use crate::config::ConfigManager;
use crate::daemon::DaemonManager;
use crate::events::EventBus;
use crate::health::HealthChecker;
use crate::state::AppState;
use crate::tray::TrayManager;
use crate::types::*;

static APP_HANDLE: Lazy<parking_lot::Mutex<Option<AppHandle>>> = Lazy::new(|| parking_lot::Mutex::new(None));

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("mullscale=debug".parse().unwrap())
                .add_directive("tauri=warn".parse().unwrap()),
        )
        .with_target(false)
        .with_thread_ids(true)
        .with_file(true)
        .with_line_number(true)
        .init();

    info!("Starting MullScale v{}", env!("CARGO_PKG_VERSION"));

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            let _ = app.get_webview_window("main").map(|w| w.show());
            let _ = app.get_webview_window("main").map(|w| w.set_focus());
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_cli::init())
        .setup(|app| {
            let handle = app.handle().clone();
            *APP_HANDLE.lock() = Some(handle.clone());

            let config_manager = ConfigManager::new(handle.clone())?;
            let config = tauri::async_runtime::block_on(config_manager.load())?;
            let state = Arc::new(AppState::new(config));

            let daemon_manager = Arc::new(DaemonManager::new()?);

            let tray_manager = Arc::new(TrayManager::new(
                handle.clone(),
                state.clone(),
                daemon_manager.clone(),
            )?);
            tray_manager.setup()?;

            let health_checker = Arc::new(HealthChecker::new(
                handle.clone(),
                state.clone(),
                daemon_manager.clone(),
            ));

            let event_bus = Arc::new(EventBus::new(handle.clone()));

            daemon_manager.set_state(state.clone());
            daemon_manager.set_event_bus(event_bus.clone());

            state.set_daemon_manager(daemon_manager.clone());
            state.set_event_bus(event_bus.clone());
            state.set_config_manager(Arc::new(config_manager));

            app.manage(state.clone());
            app.manage(daemon_manager.clone());
            app.manage(tray_manager.clone());
            app.manage(health_checker.clone());
            app.manage(event_bus.clone());

            tauri::async_runtime::spawn(async move {
                if let Err(e) = daemon_manager.start_all().await {
                    error!("Failed to start daemons: {}", e);
                }
            });

            let state_bg = state.clone();
            let daemon_bg = daemon_manager.clone();
            let tray_bg = tray_manager.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = run_background_tasks(state_bg, daemon_bg, tray_bg).await {
                    error!("Background tasks error: {}", e);
                }
            });

            if let Some(window) = app.get_webview_window("main") {
                let start_minimized = state.get_config().ui.start_minimized;
                if start_minimized {
                    let _ = window.hide();
                }

                let close_to_tray = state.get_config().ui.close_to_tray;
                let state_win = state.clone();
                let window_clone = window.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        let config = state_win.config.read();
                        if config.ui.close_to_tray {
                            api.prevent_close();
                            let _ = window_clone.hide();
                        }
                    }
                });
            }

            info!("MullScale initialized successfully");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::status::get_status,
            commands::status::get_tailscale_status,
            commands::status::get_mullvad_status,
            commands::status::subscribe_status,
            commands::connection::connect_tailscale,
            commands::connection::disconnect_tailscale,
            commands::connection::connect_mullvad,
            commands::connection::disconnect_mullvad,
            commands::connection::connect_both,
            commands::connection::disconnect_both,
            commands::connection::set_tailscale_exit_node,
            commands::connection::disable_tailscale_exit_node,
            commands::connection::set_mullvad_location,
            commands::connection::set_mullvad_protocol,
            commands::connection::refresh_mullvad_account,
            commands::config::get_config,
            commands::config::save_config,
            commands::config::reset_config,
            commands::config::export_config,
            commands::config::import_config,
            commands::config::update_tailscale_config,
            commands::config::update_mullvad_config,
            commands::config::update_routing_config,
            commands::config::update_dns_config,
            commands::config::update_ui_config,
            commands::config::update_advanced_config,
            commands::routing::get_routes,
            commands::routing::add_custom_route,
            commands::routing::remove_custom_route,
            commands::routing::flush_routes,
            commands::routing::repair_routes,
            commands::routing::get_conflicts,
            commands::dns::get_dns_status,
            commands::dns::flush_dns,
            commands::dns::add_nrpt_rule,
            commands::dns::remove_nrpt_rule,
            commands::dns::repair_dns,
            commands::dns::test_dns,
            commands::health::run_health_check,
            commands::health::run_tailscale_health_check,
            commands::health::run_mullvad_health_check,
            commands::health::run_routing_health_check,
            commands::health::run_dns_health_check,
            commands::health::run_diagnostics,
            commands::version::get_version,
            commands::version::check_updates,
            commands::version::install_update,
            commands::tailscale::get_peers,
            commands::tailscale::get_dns,
            commands::tailscale::get_exit_nodes,
            commands::tailscale::set_exit_node,
            commands::tailscale::disable_exit_node,
            commands::tailscale::get_subnet_routes,
            commands::tailscale::set_subnet_routes,
            commands::tailscale::get_auth_url,
            commands::tailscale::logout,
            commands::tailscale::get_prefs,
            commands::tailscale::set_prefs,
            commands::mullvad::get_account,
            commands::mullvad::get_locations,
            commands::mullvad::get_relays,
            commands::mullvad::set_location,
            commands::mullvad::set_protocol,
            commands::mullvad::set_port,
            commands::mullvad::set_mtu,
            commands::mullvad::set_kill_switch,
            commands::mullvad::set_obfuscation,
            commands::mullvad::set_split_tunnel,
            commands::mullvad::set_dns,
            commands::mullvad::refresh_account,
            commands::mullvad::get_wireguard_config,
            commands::system::open_log_dir,
            commands::system::open_config_dir,
            commands::system::restart_tailscale,
            commands::system::restart_mullvad,
            commands::system::restart_both,
            commands::system::get_logs,
            commands::system::clear_logs,
            commands::system::test_connection,
            commands::system::get_adapter_info,
            commands::system::repair_adapters,
            commands::tray::set_menu,
            commands::tray::update_icon,
            commands::tray::show_notification,
        ])
        .build(tauri::generate_context!())
        .expect("Failed to build Tauri app")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                api.prevent_exit();
            }
        });
}

async fn run_background_tasks(
    state: Arc<AppState>,
    daemon_manager: Arc<DaemonManager>,
    _tray_manager: Arc<TrayManager>,
) -> Result<()> {
    let mut status_interval = tokio::time::interval(Duration::from_secs(5));
    let mut health_interval = tokio::time::interval(Duration::from_secs(30));
    let mut route_check_interval = tokio::time::interval(Duration::from_secs(10));
    let mut config_save_interval = tokio::time::interval(Duration::from_secs(60));

    loop {
        tokio::select! {
            _ = status_interval.tick() => {
                if let Err(e) = daemon_manager.refresh_status().await {
                    warn!("Failed to refresh status: {}", e);
                    state.add_event(VPNEvent {
                        event_type: "error".to_string(),
                        provider: "system".to_string(),
                        timestamp: chrono::Utc::now().timestamp_millis(),
                        data: serde_json::json!({ "message": e.to_string() }),
                    });
                }
            }
            _ = health_interval.tick() => {
                // Periodic health check placeholder
            }
            _ = route_check_interval.tick() => {
                if let Err(e) = daemon_manager.repair_routes_if_needed().await {
                    warn!("Route repair check failed: {}", e);
                }
            }
            _ = config_save_interval.tick() => {
                if state.config_changed.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Err(e) = state.save_config().await {
                        warn!("Failed to auto-save config: {}", e);
                    } else {
                        state.config_changed.store(false, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }
    }
}
