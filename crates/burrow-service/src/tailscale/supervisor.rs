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
    /// Asks the owning task to terminate the child; it replies whether the
    /// child was reaped.
    stop: oneshot::Sender<oneshot::Sender<bool>>,
    started: Instant,
}

struct Inner {
    running: Option<Running>,
    next_seq: u64,
    backoff: Backoff,
    /// Run time of the last run that ended in a crash.
    last_crash_run: Option<Duration>,
    /// PID that a stop could not get rid of.
    lingering: Option<i32>,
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
                lingering: None,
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

    /// Returns `Ok` only once no tailscaled of ours is left; otherwise the
    /// PID file is kept so that the next call tries again.
    async fn stop_current(&self) -> Result<(), TailscaledError> {
        let running = self.lock().running.take();
        let stopped_something = if let Some(r) = running {
            let pid = r.pid.and_then(|p| i32::try_from(p).ok());
            let (done_tx, done_rx) = oneshot::channel();
            let reaped = r.stop.send(done_tx).is_ok()
                && matches!(
                    tokio::time::timeout(STOP_GRACE * 3, done_rx).await,
                    Ok(Ok(true))
                );
            if !reaped
                && let Some(pid) = pid
                && !process_gone(pid)
            {
                self.lock().lingering = Some(pid);
                return Err(TailscaledError::Stop(format!(
                    "process {pid} is still running"
                )));
            }
            tracing::info!(seq = r.seq, pid = ?r.pid, uptime = ?r.started.elapsed(), "tailscaled stopped");
            true
        } else {
            self.stop_stale().await?
        };
        self.lock().lingering = None;
        if let Err(e) = std::fs::remove_file(&self.paths.pid_file)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "cannot remove the tailscaled PID file");
        }
        if stopped_something {
            self.cleanup().await;
        }
        Ok(())
    }

    /// Stops a tailscaled left behind by a previous service instance or by a
    /// failed stop. `Ok(true)` if one was stopped, `Ok(false)` if there was
    /// none. A process is only signalled if it is provably ours.
    async fn stop_stale(&self) -> Result<bool, TailscaledError> {
        let fail = |why: String| Err(TailscaledError::Stop(why));
        let lingering = self.lock().lingering;
        let pid = match std::fs::read_to_string(&self.paths.pid_file) {
            Ok(text) => match text.trim().parse::<i32>() {
                Ok(pid) if pid > 1 => pid,
                _ => {
                    return fail(format!(
                        "malformed PID file {}",
                        self.paths.pid_file.display()
                    ));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match lingering {
                Some(pid) => pid,
                None => return Ok(false),
            },
            Err(e) => return fail(format!("cannot read the PID file: {e}")),
        };
        match self.identify(pid) {
            Identity::Gone => return Ok(false),
            Identity::Unknown => {
                return fail(format!(
                    "cannot tell whether process {pid} is our tailscaled"
                ));
            }
            Identity::Ours => {}
        }
        tracing::warn!(pid, "stopping stale tailscaled from a previous run");
        for signal in [Signal::SIGTERM, Signal::SIGKILL] {
            // Re-checked before each signal in case the PID was reused.
            if self.identify(pid) != Identity::Ours {
                break;
            }
            if let Err(e) = kill(Pid::from_raw(pid), signal) {
                tracing::warn!(pid, %signal, error = %e, "cannot signal tailscaled");
            }
            let deadline = Instant::now() + STOP_GRACE;
            while Instant::now() < deadline && !process_gone(pid) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if process_gone(pid) || self.identify(pid) == Identity::Gone {
            Ok(true)
        } else {
            self.lock().lingering = Some(pid);
            fail(format!("process {pid} survived SIGKILL"))
        }
    }

    fn identify(&self, pid: i32) -> Identity {
        use std::io::ErrorKind;
        if process_gone(pid) {
            return Identity::Gone;
        }
        let cmdline = match std::fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::NotFound => return Identity::Gone,
            Err(_) => return Identity::Unknown,
        };
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        // The binary may be missing in the middle of an upgrade.
        let bin = std::fs::canonicalize(&self.paths.bin).unwrap_or_else(|_| self.paths.bin.clone());
        classify(exe.as_deref(), &cmdline, &bin, &self.paths.socket)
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
        // tailscaled makes its socket world-accessible: the directory is the
        // only thing keeping local users off the LocalAPI.
        let socket_dir = self
            .paths
            .socket
            .parent()
            .ok_or_else(|| TailscaledError::Spawn("socket has no parent directory".into()))?;
        crate::persist::ensure_private_dir(socket_dir)
            .map_err(|e| TailscaledError::Spawn(e.to_string()))?;
        let _ = std::fs::remove_file(&self.paths.socket);
        let mut child = process::spawn("tailscaled", &self.paths.bin, &self.args(), &[])
            .map_err(|e| TailscaledError::Spawn(e.to_string()))?;
        let pid = child.id();
        // Without the PID file a later instance could not find this process.
        if let Some(pid) = pid
            && let Err(e) =
                crate::persist::write_atomic(&self.paths.pid_file, pid.to_string().as_bytes())
        {
            process::terminate(&mut child, STOP_GRACE).await;
            return Err(TailscaledError::Spawn(e.to_string()));
        }
        let (stop_tx, mut stop_rx) = oneshot::channel::<oneshot::Sender<bool>>();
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
                    let reaped = process::terminate(&mut child, STOP_GRACE).await;
                    if let Ok(done) = done {
                        let _ = done.send(reaped);
                    }
                }
            }
        });
        let ready = match self.wait_ready(seq).await {
            // tailscaled must not have widened the directory.
            Ok(()) if !is_private(socket_dir) => Err(TailscaledError::NotReady(
                "the LocalAPI socket directory is no longer private".into(),
            )),
            other => other,
        };
        if let Err(e) = ready {
            if let Err(stop) = self.stop_current().await {
                tracing::error!(error = %stop, "failed to stop tailscaled after a failed start");
            }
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
        let g = self.lock();
        g.running.is_some() || g.lingering.is_some_and(|pid| !process_gone(pid))
    }
}

/// Whether a PID file entry is our tailscaled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    /// Our process no longer exists (the PID may now be someone else's).
    Gone,
    /// Provably ours.
    Ours,
    /// Cannot tell: never signal it, never claim it stopped.
    Unknown,
}

/// Both our socket argument and our binary: ours. Neither: an unrelated
/// process reusing the PID. Only one of them: unknown.
fn classify(exe: Option<&Path>, cmdline: &[u8], bin: &Path, socket: &Path) -> Identity {
    use std::os::unix::ffi::OsStrExt;
    let mut want = b"--socket=".to_vec();
    want.extend_from_slice(socket.as_os_str().as_bytes());
    let has_socket = cmdline.split(|b| *b == 0).any(|arg| arg == want);
    // The kernel appends " (deleted)" once the file has been replaced.
    let same_exe = exe.is_some_and(|exe| {
        let raw = exe.as_os_str().as_bytes();
        raw.strip_suffix(b" (deleted)").unwrap_or(raw) == bin.as_os_str().as_bytes()
    });
    match (has_socket, same_exe) {
        (true, true) => Identity::Ours,
        (false, false) => Identity::Gone,
        _ => Identity::Unknown,
    }
}

/// No such process, or only a zombie (which holds no sockets or devices).
fn process_gone(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .is_some_and(|(_, rest)| matches!(rest.trim_start().chars().next(), Some('Z' | 'X'))),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// A real directory with no group or other access.
fn is_private(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o077 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::localapi::LocalApiClient;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command};

    /// Kills the stand-in process however the test ends.
    struct Proc(Child);

    impl Drop for Proc {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("burrow-tsd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    fn supervisor(d: &Path, bin: PathBuf) -> TailscaledSupervisor<LocalApiClient> {
        let socket = d.join("sock").join("tailscaled.sock");
        let api = Arc::new(LocalApiClient::new(&socket));
        let (events, _) = mpsc::unbounded_channel();
        TailscaledSupervisor::new(
            TailscaledPaths {
                bin,
                socket,
                state_dir: d.join("state"),
                pid_file: d.join("tailscaled.pid"),
                tun: "bt-test0".into(),
            },
            api,
            events,
        )
    }

    /// A shell that ignores SIGTERM, with `last` as an extra argument.
    fn stubborn(shell: &Path, last: &str) -> Proc {
        // A freshly copied binary can briefly be "busy" (ETXTBSY) while
        // another test thread forks with the copy's write handle still
        // open in the child; retry rather than flake.
        let mut tries = 0;
        let child = loop {
            match Command::new(shell)
                .arg0("sh")
                .args(["-c", "trap '' TERM; while :; do sleep 0.1; done", last])
                .spawn()
            {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => break other.unwrap(),
            }
        };
        std::thread::sleep(Duration::from_millis(200));
        Proc(child)
    }

    fn record(s: &TailscaledSupervisor<LocalApiClient>, p: &Proc) {
        std::fs::write(&s.paths.pid_file, p.0.id().to_string()).unwrap();
    }

    #[test]
    fn classification() {
        let bin = Path::new("/usr/lib/burrow/tailscaled");
        let sock = Path::new("/run/burrow/tailscaled/tailscaled.sock");
        let ours = b"tailscaled\0--socket=/run/burrow/tailscaled/tailscaled.sock\0";
        let other = b"sleep\x00100\0";
        let deleted = Path::new("/usr/lib/burrow/tailscaled (deleted)");
        let sh = Path::new("/bin/sh");
        assert_eq!(classify(Some(bin), ours, bin, sock), Identity::Ours);
        assert_eq!(classify(Some(deleted), ours, bin, sock), Identity::Ours);
        assert_eq!(classify(Some(sh), other, bin, sock), Identity::Gone);
        assert_eq!(classify(None, other, bin, sock), Identity::Gone);
        assert_eq!(classify(None, ours, bin, sock), Identity::Unknown);
        assert_eq!(classify(Some(sh), ours, bin, sock), Identity::Unknown);
        assert_eq!(classify(Some(bin), other, bin, sock), Identity::Unknown);
    }

    #[tokio::test]
    async fn foreign_pid_is_never_signalled() {
        let d = tempdir("foreign");
        let s = supervisor(&d, d.join("tailscaled"));
        let mut p = stubborn(Path::new("/bin/sh"), "unrelated");
        record(&s, &p);
        s.stop().await.unwrap();
        assert!(p.0.try_wait().unwrap().is_none());
        assert!(!s.paths.pid_file.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn unverifiable_pid_is_an_error_and_keeps_the_pid_file() {
        let d = tempdir("unknown");
        let s = supervisor(&d, d.join("tailscaled"));
        // Our socket argument, but a different binary.
        let arg = format!("--socket={}", s.paths.socket.display());
        let mut p = stubborn(Path::new("/bin/sh"), &arg);
        record(&s, &p);
        assert!(matches!(s.stop().await, Err(TailscaledError::Stop(_))));
        assert!(p.0.try_wait().unwrap().is_none());
        assert!(s.paths.pid_file.exists());
        std::fs::write(&s.paths.pid_file, b"junk").unwrap();
        assert!(s.stop().await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn replaced_binary_is_still_recognised_and_killed() {
        let d = tempdir("deleted");
        let bin = d.join("tailscaled");
        std::fs::copy("/bin/sh", &bin).unwrap();
        let s = supervisor(&d, bin.clone());
        let arg = format!("--socket={}", s.paths.socket.display());
        let p = stubborn(&bin, &arg);
        record(&s, &p);
        std::fs::remove_file(&bin).unwrap();
        // Ignores SIGTERM, so this takes the grace period and then SIGKILL.
        s.stop().await.unwrap();
        assert!(process_gone(p.0.id() as i32));
        assert!(!s.paths.pid_file.exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
