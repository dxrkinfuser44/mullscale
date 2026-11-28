//! `burrow-ui`: the unprivileged Burrow desktop application (GPUI + tray).
//!
//! The UI is a pure client of `burrow-service` over the `burrow.v1` API
//! ([`burrow_proto`]); it never talks to the Mullvad or `tailscaled` daemons
//! directly and never holds privileges.
//!
//! Layering (only the last three touch GPUI):
//! * [`state`], [`commands`], [`forms`], [`text`], [`prefs`], [`tray_model`]:
//!   pure view-models, the command gate and validation; unit-tested without
//!   a GPU.
//! * [`ipc`]: tonic client on its own Tokio thread.
//! * [`ui`]: the only module importing `gpui-component`.
//! * [`views`], [`tray`]: GPUI rendering and the native tray.

pub mod anim_clock;
pub mod assets;
pub mod commands;
pub mod dither_bg;
pub mod forms;
pub mod ipc;
pub mod metal_player;
pub mod perf;
pub mod prefs;
pub mod state;
pub mod text;
pub mod theme;
pub mod tray;
pub mod tray_model;
pub mod ui;
pub mod views;

/// Product display name (working name; avoids upstream trademarks).
pub const PRODUCT_NAME: &str = "Burrow";
