//! Supervisor for the unmodified tailscaled (Linux).
//!
//! tailscaled runs with a dedicated `--socket`, `--state`/`--statedir` and
//! `--tun`, so it never shares state with a system tailscaled. The
//! supervisor never restarts it on its own: unexpected exits are reported
//! as [`SupervisorEvent::Exited`] and the orchestrator decides (re-apply →
//! re-verify → start). Starts that follow a recent crash are delayed with an
//! exponential backoff.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tokio::sync::{mpsc, oneshot};

use super::{LocalApi, SupervisorEvent, TailscaledControl, TailscaledError};
use crate::mullvad::BoxFut;
use crate::process::{self, Backoff};

/// How long to wait for the LocalAPI after spawning.
const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// Grace period for SIGTERM.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Paths and options for tailscaled.
#[derive(Debug, Clone)]
pub struct TailscaledPaths {
    /// Binary.
    pub bin: PathBuf,
    /// LocalAPI socket.
    pub socket: PathBuf,
    /// State directory (0700).
    pub state_dir: PathBuf,
    /// PID file (in the run dir) for stale-instance cleanup.
    pub pid_file: PathBuf,
    /// TUN name.
    pub tun: String,
}

struct Running {
    seq: u64,
    pid: Option<u32>,
    stop: oneshot::Sender<oneshot::Sender<()>>,
    started: Instant,
}

struct Inner {
    running: Option<Running>,
    next_seq: u64,
    backoff: Backoff,
    /// Run time of the last run that ended in a crash.
    last_crash_run: Option<Duration>,
}

/// Production [`TailscaledControl`].
pub struct TailscaledSupervisor<L: LocalApi> {
    paths: TailscaledPaths,
    localapi: Arc<L>,
    events: mpsc::UnboundedSender<SupervisorEvent>,
    inner: Arc<Mutex<Inner>>,
}

impl<L: LocalApi> std::fmt::Debug for TailscaledSupervisor<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaledSupervisor")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl<L: LocalApi> TailscaledSupervisor<L> {
    /// New supervisor; unexpected exits are sent to `events`.
    pub fn new(
        paths: TailscaledPaths,
        localapi: Arc<L>,
        events: mpsc::UnboundedSender<SupervisorEvent>,
    ) -> Self {
        Self {
            paths,
            localapi,
            events,
            inner: Arc::new(Mutex::new(Inner {
                running: None,
                next_seq: 1,
                backoff: Backoff::new(
                    Duration::from_secs(1),
                    Duration::from_secs(30),
                    Duration::from_secs(60),
                ),
                last_crash_run: None,
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock only means a panic elsewhere; the data is a plain
        // state record, so keep going rather than cascading the panic.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn args(&self) -> Vec<OsString> {
        let p = &self.paths;
        let mut state = OsString::from("--state=");
        state.push(p.state_dir.join("tailscaled.state"));
        let mut statedir = OsString::from("--statedir=");
        statedir.push(&p.state_dir);
        let mut socket = OsString::from("--socket=");
        socket.push(&p.socket);
        vec![
            state,
            statedir,
            socket,
            format!("--tun={}", p.tun).into(),
            "--port=0".into(),
            // No log upload to the coordination vendor.
            "--no-logs-no-support".into(),
        ]
    }

    async fn stop_current(&self) -> Result<(), TailscaledError> {
        let running = self.lock().running.take();
        let stopped_something = if let Some(r) = running {
            let (done_tx, done_rx) = oneshot::channel();
            if r.stop.send(done_tx).is_ok() {
                let _ = tokio::time::timeout(STOP_GRACE * 2, done_rx).await;
            }
            tracing::info!(seq = r.seq, pid = ?r.pid, uptime = ?r.started.elapsed(), "tailscaled stopped");
            true
        } else {
            self.stop_stale().await
        };
        let _ = std::fs::remove_file(&self.paths.pid_file);
        if stopped_something {
            self.cleanup().await;
        }
        Ok(())
    }

    /// Stops a tailscaled left behind by a previous service instance, if the
    /// PID file names a process that is provably ours (same binary, our
    /// socket on its command line).
    async fn stop_stale(&self) -> bool {
        let Ok(text) = std::fs::read_to_string(&self.paths.pid_file) else {
            return false;
        };
        let Ok(pid) = text.trim().parse::<i32>() else {
            return false;
        };
        if pid <= 1 || !self.is_our_tailscaled(pid) {
            return false;
        }
        tracing::warn!(pid, "stopping stale tailscaled from a previous run");
        let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        let deadline = Instant::now() + STOP_GRACE;
        while Instant::now() < deadline && Path::new(&format!("/proc/{pid}")).exists() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if self.is_our_tailscaled(pid) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        true
    }

    fn is_our_tailscaled(&self, pid: i32) -> bool {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        let bin = std::fs::canonicalize(&self.paths.bin).ok();
        if exe.is_none() || exe != bin {
            return false;
        }
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            return false;
        };
        let want = format!("--socket={}", self.paths.socket.display());
        cmdline.split(|b| *b == 0).any(|arg| arg == want.as_bytes())
    }

    /// `tailscaled --cleanup` removes routes/rules/DNS config left by an
    /// unclean exit (what the upstream systemd unit runs in ExecStopPost).
    async fn cleanup(&self) {
        let mut socket = OsString::from("--socket=");
        socket.push(&self.paths.socket);
        let mut state = OsString::from("--state=");
        state.push(self.paths.state_dir.join("tailscaled.state"));
        let args = vec!["--cleanup".into(), socket, state];
        match process::spawn("tailscaled-cleanup", &self.paths.bin, &args, &[]) {
            Ok(mut c) => {
                if tokio::time::timeout(Duration::from_secs(15), c.wait())
                    .await
                    .is_err()
                {
                    let _ = c.kill().await;
                }
            }
            Err(e) => tracing::warn!(error = %e, "tailscaled --cleanup failed to spawn"),
        }
    }

    async fn wait_ready(&self, seq: u64) -> Result<(), TailscaledError> {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if self.lock().running.as_ref().map(|r| r.seq) != Some(seq) {
                return Err(TailscaledError::NotReady("exited during start-up".into()));
            }
            if self.localapi.status().await.is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TailscaledError::NotReady("LocalAPI did not answer".into()));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn start_inner(&self) -> Result<(), TailscaledError> {
        // Always start from a clean slate: a start request means the policy
        // for a *new* generation was just verified.
        self.stop_current().await?;
        let delay = {
            let mut g = self.lock();
            let last = g.last_crash_run.take();
            g.backoff.next_delay(last)
        };
        if !delay.is_zero() {
            tracing::warn!(?delay, "delaying tailscaled restart (backoff)");
            tokio::time::sleep(delay).await;
        }
        crate::persist::ensure_private_dir(&self.paths.state_dir)
            .map_err(|e| TailscaledError::Spawn(e.to_string()))?;
        let _ = std::fs::remove_file(&self.paths.socket);
        let mut child = process::spawn("tailscaled", &self.paths.bin, &self.args(), &[])
            .map_err(|e| TailscaledError::Spawn(e.to_string()))?;
        let pid = child.id();
        if let Some(pid) = pid {
            let _ = crate::persist::write_atomic(&self.paths.pid_file, pid.to_string().as_bytes());
        }
        let (stop_tx, mut stop_rx) = oneshot::channel::<oneshot::Sender<()>>();
        let seq = {
            let mut g = self.lock();
            let seq = g.next_seq;
            g.next_seq += 1;
            g.running = Some(Running {
                seq,
                pid,
                stop: stop_tx,
                started: Instant::now(),
            });
            seq
        };
        tracing::info!(seq, ?pid, "tailscaled spawned");
        let inner = Arc::clone(&self.inner);
        let events = self.events.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            tokio::select! {
                status = child.wait() => {
                    let mut g = inner.lock().unwrap_or_else(|p| p.into_inner());
                    if g.running.as_ref().map(|r| r.seq) == Some(seq) {
                        g.running = None;
                        g.last_crash_run = Some(started.elapsed());
                        drop(g);
                        tracing::error!(seq, ?status, "tailscaled exited unexpectedly");
                        let _ = events.send(SupervisorEvent::Exited { seq });
                    }
                }
                done = &mut stop_rx => {
                    process::terminate(&mut child, STOP_GRACE).await;
                    if let Ok(done) = done {
                        let _ = done.send(());
                    }
                }
            }
        });
        if let Err(e) = self.wait_ready(seq).await {
            let _ = self.stop_current().await;
            return Err(e);
        }
        Ok(())
    }
}

impl<L: LocalApi> TailscaledControl for TailscaledSupervisor<L> {
    fn start(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        Box::pin(self.start_inner())
    }

    fn stop(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        Box::pin(self.stop_current())
    }

    fn is_running(&self) -> bool {
        self.lock().running.is_some()
    }
}
