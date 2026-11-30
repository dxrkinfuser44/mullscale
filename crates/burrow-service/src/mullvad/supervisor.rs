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
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::process::{self, Backoff, SocketState};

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
    stop: watch::Sender<StopCommand>,
    task: JoinHandle<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopCommand {
    Running,
    Graceful,
    ForceKill,
}

impl VpnDaemonSupervisor {
    /// Starts supervising.
    pub fn start(paths: VpnDaemonPaths) -> Self {
        let (stop, stop_rx) = watch::channel(StopCommand::Running);
        let task = tokio::spawn(run(paths, stop_rx));
        Self { stop, task }
    }

    /// Stops the daemon (SIGTERM, then SIGKILL after a grace period). The
    /// caller must already have put the daemon into its blocking state
    /// (lockdown) so the firewall persists across the stop.
    pub async fn stop(self) {
        let _ = self.stop.send(StopCommand::Graceful);
        let _ = self.task.await;
    }

    /// Kills the daemon without a graceful shutdown request. Use only when
    /// lockdown could not be confirmed, since graceful shutdown may remove
    /// the firewall policy.
    pub async fn force_kill(self) {
        let _ = self.stop.send(StopCommand::ForceKill);
        let _ = self.task.await;
    }
}

async fn run(paths: VpnDaemonPaths, mut stop: watch::Receiver<StopCommand>) {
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
        if *stop.borrow() != StopCommand::Running {
            return;
        }
        // A stale socket from a crashed instance would make the daemon fail
        // to bind. A live one belongs to a running daemon: unlinking it would
        // defeat that daemon's uniqueness check and start a second one.
        if let Err(why) = clear_stale_socket(&paths.socket).await {
            tracing::error!(%why, socket = %paths.socket.display(), "not spawning a VPN daemon");
            last_run = Some(Duration::ZERO);
            continue;
        }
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
            changed = stop.changed() => {
                if changed.is_ok() && *stop.borrow_and_update() == StopCommand::ForceKill {
                    if let Err(e) = child.start_kill() {
                        tracing::error!(error = %e, "failed to force-kill VPN daemon");
                    }
                    match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
                        Ok(Ok(status)) => tracing::info!(?status, "VPN daemon force-killed"),
                        Ok(Err(e)) => tracing::error!(error = %e, "failed to reap VPN daemon"),
                        Err(_) => tracing::error!("timed out waiting for VPN daemon to exit"),
                    }
                } else if process::terminate(&mut child, Duration::from_secs(10)).await {
                    tracing::info!("VPN daemon stopped");
                } else {
                    tracing::error!("VPN daemon did not exit after SIGKILL");
                }
                return;
            }
        }
    }
}

/// Leaves `socket` free for a new daemon, or explains why one must not start.
async fn clear_stale_socket(socket: &Path) -> Result<(), String> {
    match process::probe_socket(socket).await {
        Ok(SocketState::Absent) => Ok(()),
        Ok(SocketState::Stale) => {
            std::fs::remove_file(socket).map_err(|e| format!("cannot remove stale socket: {e}"))
        }
        Ok(SocketState::Live) => Err("another daemon is serving the socket".into()),
        Ok(SocketState::NotASocket) => Err("the socket path is not a socket".into()),
        Err(e) => Err(format!("cannot probe the socket: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_daemon_socket_prevents_a_spawn() {
        let d = std::env::temp_dir().join(format!("burrow-vpnd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let socket = d.join("vpnd.sock");
        assert!(clear_stale_socket(&socket).await.is_ok());
        let live = tokio::net::UnixListener::bind(&socket).unwrap();
        assert!(clear_stale_socket(&socket).await.is_err());
        assert!(socket.exists());
        drop(live);
        assert!(clear_stale_socket(&socket).await.is_ok());
        assert!(!socket.exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
