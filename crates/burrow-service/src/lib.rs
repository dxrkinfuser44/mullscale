//! `burrow-service`: the privileged Burrow service.
//!
//! The service owns the combined Mullvad + tailnet state, drives the pure
//! [`burrow_core::orchestrator::Orchestrator`] state machine, executes its
//! actions against the daemons, and exposes the `burrow.v1.Burrow` gRPC API
//! (see [`burrow_proto`]) to unprivileged clients over an ACL-protected local
//! IPC endpoint.
//!
//! Module map (see `docs/design/service.md`):
//!
//! * [`driver`] — the single task that owns the orchestrator and executes
//!   its actions strictly in order; persistence of the intent.
//! * [`mullvad`] — [`mullvad::MullvadControl`] and its gRPC implementation
//!   against the patched daemon (incl. the mesh-integration RPCs).
//! * [`tailscale`] — tailscaled supervisor and LocalAPI client.
//! * [`policy`] — mode → mesh policy, and verification against live state.
//! * [`server`] — the `burrow.v1` gRPC service, ACLs and the Unix listener.
//! * [`harness`] — `burrow.v1` over separately installed apps (control only,
//!   no protection guarantee).
//! * [`network`] — SSID / uplink observation.
//! * [`config`], [`persist`], [`settings`] — flags, state files.
//!
//! Platform code is `cfg(target_os = "linux")`; everything else is portable
//! so the crate builds and its logic is unit-tested on every host.

#![forbid(unsafe_code)]

pub mod coexist;
pub mod config;
pub mod detect;
pub mod driver;
pub mod harness;
pub mod mullvad;
pub mod network;
pub mod persist;
pub mod policy;
pub mod process;
pub mod server;
pub mod settings;
pub mod share;
pub mod tailscale;

#[cfg(target_os = "linux")]
pub mod notify;
#[cfg(target_os = "linux")]
pub mod runtime;
#[cfg(any(target_os = "linux", windows))]
pub mod runtime_common;
#[cfg(windows)]
pub mod runtime_windows;
#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
pub mod winsvc;

/// Name of the installed service/daemon unit.
pub const SERVICE_NAME: &str = "burrow-service";
