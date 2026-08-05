//! MullScale - Unified Tailscale + Mullvad VPN Client for Windows
//!
//! Entry point for the Tauri v2 application.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    mullscale::run()
}
