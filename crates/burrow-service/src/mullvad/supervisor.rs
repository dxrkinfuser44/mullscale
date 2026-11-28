//! Optional supervision of the patched VPN daemon (`--mullvad-bin`), used by
//! the network-namespace test harness and by installs that do not run the
//! daemon as its own systemd unit.
//!
//! Restarting the VPN daemon autonomously is safe: the orchestrator learns
//! about the restart through the daemon connection (`MullvadDaemonDown` →
//! `MullvadDaemonUp`) and re-runs apply → verify before tailscaled may run.
//! The daemon's management socket stays root-only (0600; no
//! `MULLVAD_MANAGEMENT_SOCKET_GROUP`).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::process::{self, Backoff};

/// Paths for a supervised daemon.
#[derive(Debug, Clone)]
pub struct VpnDaemonPaths {
    /// Daemon binary.
    pub bin: PathBuf,
    /// Management socket.
    pub socket: PathBuf,
    /// Settings/cache/log root (private, 0700).
    pub data_dir: PathBuf,
    /// Resource directory (relay list bundle etc.), if any.
    pub resource_dir: Option<PathBuf>,
}

/// Handle to the supervisor task.
#[derive(Debug)]
pub struct VpnDaemonSupervisor {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl VpnDaemonSupervisor {
    /// Starts supervising.
    pub fn start(paths: VpnDaemonPaths) -> Self {
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run(paths, stop_rx));
        Self { stop, task }
    }

    /// Stops the daemon (SIGTERM, then SIGKILL after a grace period). The
    /// caller must already have put the daemon into its blocking state
    /// (lockdown) so the firewall persists across the stop.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

async fn run(paths: VpnDaemonPaths, mut stop: watch::Receiver<bool>) {
    let mut backoff = Backoff::new(
        Duration::from_secs(1),
        Duration::from_secs(30),
        Duration::from_secs(60),
    );
    let mut last_run = None;
    loop {
        let delay = backoff.next_delay(last_run);
        if !delay.is_zero() {
            tracing::warn!(?delay, "restarting VPN daemon after backoff");
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = stop.changed() => return,
            }
        }
        if *stop.borrow() {
            return;
        }
        // A stale socket from a crashed instance would make the daemon fail
        // to bind; it lives in our private run directory.
        let _ = std::fs::remove_file(&paths.socket);
        let mut env: Vec<(&str, OsString)> = vec![
            ("MULLVAD_RPC_SOCKET_PATH", paths.socket.clone().into()),
            (
                "MULLVAD_SETTINGS_DIR",
                paths.data_dir.join("settings").into(),
            ),
            ("MULLVAD_CACHE_DIR", paths.data_dir.join("cache").into()),
            ("MULLVAD_LOG_DIR", paths.data_dir.join("log").into()),
        ];
        if let Some(r) = &paths.resource_dir {
            env.push(("MULLVAD_RESOURCE_DIR", r.clone().into()));
        }
        for sub in ["settings", "cache", "log"] {
            if let Err(e) = crate::persist::ensure_private_dir(&paths.data_dir.join(sub)) {
                tracing::error!(error = %e, "cannot prepare VPN daemon data dir");
            }
        }
        let args: Vec<OsString> = vec!["-v".into(), "--disable-stdout-timestamps".into()];
        let started = Instant::now();
        let mut child = match process::spawn("vpnd", &paths.bin, &args, &env) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, bin = %paths.bin.display(), "failed to spawn VPN daemon");
                last_run = Some(Duration::ZERO);
                continue;
            }
        };
        tracing::info!(pid = child.id(), "VPN daemon started");
        tokio::select! {
            status = child.wait() => {
                tracing::error!(?status, "VPN daemon exited unexpectedly");
                last_run = Some(started.elapsed());
            }
            _ = stop.changed() => {
                process::terminate(&mut child, Duration::from_secs(10)).await;
                tracing::info!("VPN daemon stopped");
                return;
            }
        }
    }
}
