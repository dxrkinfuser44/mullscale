//! Supervisor for Burrow's own tailscaled (`burrow-tailnetd`) on Windows.
//!
//! `docs/design/side-by-side.md` §2.2: tailscaled runs as a **child process**
//! of `burrow-service` (never an SCM service), with its own LocalAPI pipe,
//! state directory, port and log directory, so it shares nothing with an
//! installed Tailscale. While an installed Tailscale exists, it runs in
//! userspace-networking mode (no adapter, routes, NRPT or firewall objects).
//!
//! The child is placed in a kill-on-close job object, so it dies with the
//! service. As on Linux, the supervisor never restarts it on its own:
//! unexpected exits are reported as [`SupervisorEvent::Exited`] and the
//! orchestrator decides; starts that follow a recent crash are delayed by an
//! exponential backoff.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};

use super::localapi::LocalApiClient;
use super::{LocalApi, SupervisorEvent, TailscaledControl, TailscaledError};
use crate::mullvad::BoxFut;
use crate::process::{self, Backoff};

/// How long to wait for the LocalAPI after spawning.
const READY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait for a killed child to be reaped.
const STOP_GRACE: Duration = Duration::from_secs(10);
/// The UDP port of burrow-tailnetd (the installed app uses 41641).
pub const TAILNETD_PORT: u16 = 41642;
/// Wintun adapter name of the kernel flavour.
pub const KERNEL_TUN: &str = "BurrowTailnet";
/// SOCKS5 proxy of the userspace flavour.
pub const SOCKS5_LISTEN: &str = "127.0.0.1:1055";
/// HTTP proxy of the userspace flavour.
pub const HTTP_PROXY_LISTEN: &str = "127.0.0.1:1056";
/// SCM name of the installed Tailscale service.
pub const INSTALLED_TAILSCALE_SERVICE: &str = "Tailscale";

/// Which tailscaled networking mode burrow-tailnetd runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
    /// `--tun=userspace-networking` plus local SOCKS5/HTTP proxies: used
    /// whenever an installed Tailscale service exists.
    Userspace,
    /// `--tun=BurrowTailnet` (Wintun): only without an installed Tailscale.
    Kernel,
}

impl Flavour {
    /// The flavour for whether the installed Tailscale service exists
    /// (running or not).
    pub const fn for_installed_tailscale(installed: bool) -> Self {
        if installed {
            Flavour::Userspace
        } else {
            Flavour::Kernel
        }
    }

    /// The flavour as a backend capability.
    pub const fn capability(self) -> burrow_core::backend::TailnetFlavor {
        match self {
            Flavour::Kernel => burrow_core::backend::TailnetFlavor::Kernel,
            Flavour::Userspace => burrow_core::backend::TailnetFlavor::Userspace,
        }
    }

    /// The tailnet interface this flavour creates (`""` = none).
    pub const fn interface(self) -> &'static str {
        match self {
            Flavour::Userspace => "",
            Flavour::Kernel => KERNEL_TUN,
        }
    }
}

/// How burrow-tailnetd is launched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetdConfig {
    /// Burrow's bundled `tailscaled.exe`.
    pub bin: PathBuf,
    /// LocalAPI pipe.
    pub socket: String,
    /// `%ProgramData%\Burrow\tailnetd`.
    pub state_dir: PathBuf,
    /// Networking mode.
    pub flavour: Flavour,
}

impl TailnetdConfig {
    /// The configuration of side-by-side.md §2.2 under `program_data`.
    pub fn new(bin: PathBuf, program_data: &Path, flavour: Flavour) -> Self {
        Self {
            bin,
            socket: burrow_winsys::BURROW_TAILNETD_PIPE.to_owned(),
            state_dir: program_data.join("Burrow").join("tailnetd"),
            flavour,
        }
    }

    /// `TS_LOGS_DIR`.
    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    /// Command-line arguments, exactly as specified.
    pub fn args(&self) -> Vec<OsString> {
        let mut statedir = OsString::from("--statedir=");
        statedir.push(&self.state_dir);
        let mut args: Vec<OsString> = vec![
            format!("--socket={}", self.socket).into(),
            statedir,
            format!("--port={TAILNETD_PORT}").into(),
        ];
        match self.flavour {
            Flavour::Userspace => {
                args.push("--tun=userspace-networking".into());
                args.push(format!("--socks5-server={SOCKS5_LISTEN}").into());
                args.push(format!("--outbound-http-proxy-listen={HTTP_PROXY_LISTEN}").into());
            }
            Flavour::Kernel => args.push(format!("--tun={KERNEL_TUN}").into()),
        }
        args
    }

    /// Environment, exactly as specified.
    pub fn env(&self) -> Vec<(&'static str, OsString)> {
        vec![
            ("TS_LOGS_DIR", self.logs_dir().into_os_string()),
            ("TS_BIND_TO_INTERFACE_BY_ROUTE", "1".into()),
        ]
    }
}

/// Refuses a tailscaled binary that is not Burrow's own copy: it must be an
/// absolute path to a `tailscaled.exe`, not inside the installed Tailscale's
/// directory (`installed_dir`, from its SCM configuration).
pub fn check_binary(bin: &Path, installed_dir: Option<&Path>) -> Result<(), String> {
    if !bin.is_absolute() {
        return Err(format!("{} is not an absolute path", bin.display()));
    }
    if !bin
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("tailscaled.exe"))
    {
        return Err(format!("{} is not a tailscaled.exe", bin.display()));
    }
    if bin
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{} contains '..'", bin.display()));
    }
    if let Some(dir) = installed_dir
        && under(bin, dir)
    {
        return Err(format!(
            "{} belongs to the installed Tailscale; Burrow runs only its own copy",
            bin.display()
        ));
    }
    Ok(())
}

/// Case-insensitive, separator-normalised "is `path` inside `dir`".
fn under(path: &Path, dir: &Path) -> bool {
    let norm = |p: &Path| {
        let mut s = p.to_string_lossy().replace('/', "\\").to_lowercase();
        while s.ends_with('\\') {
            s.pop();
        }
        s
    };
    let (p, d) = (norm(path), norm(dir));
    !d.is_empty() && p.len() > d.len() && p.starts_with(&d) && p[d.len()..].starts_with('\\')
}

struct Running {
    seq: u64,
    pid: Option<u32>,
    /// Asks the owning task to kill the child; it replies whether the child
    /// was reaped.
    stop: oneshot::Sender<oneshot::Sender<bool>>,
    started: Instant,
}

struct Inner {
    running: Option<Running>,
    next_seq: u64,
    backoff: Backoff,
    /// Run time of the last run that ended in a crash.
    last_crash_run: Option<Duration>,
    /// A stop could not confirm the child gone.
    lingering: bool,
}

/// Production [`TailscaledControl`] on Windows.
pub struct WindowsTailscaledSupervisor {
    cfg: TailnetdConfig,
    localapi: Arc<LocalApiClient>,
    events: mpsc::UnboundedSender<SupervisorEvent>,
    inner: Arc<Mutex<Inner>>,
    job: Arc<burrow_winsys::KillOnCloseJob>,
}

impl std::fmt::Debug for WindowsTailscaledSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsTailscaledSupervisor")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl WindowsTailscaledSupervisor {
    /// New supervisor; unexpected exits are sent to `events`. `localapi`
    /// must talk to `cfg.socket`.
    pub fn new(
        cfg: TailnetdConfig,
        localapi: Arc<LocalApiClient>,
        events: mpsc::UnboundedSender<SupervisorEvent>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            cfg,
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
                lingering: false,
            })),
            job: Arc::new(burrow_winsys::KillOnCloseJob::new()?),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn stop_current(&self) -> Result<(), TailscaledError> {
        let running = self.lock().running.take();
        if let Some(r) = running {
            let (done_tx, done_rx) = oneshot::channel();
            let reaped = r.stop.send(done_tx).is_ok()
                && matches!(
                    tokio::time::timeout(STOP_GRACE * 2, done_rx).await,
                    Ok(Ok(true))
                );
            if !reaped {
                self.lock().lingering = true;
                return Err(TailscaledError::Stop(format!(
                    "process {:?} could not be confirmed stopped",
                    r.pid
                )));
            }
            tracing::info!(seq = r.seq, pid = ?r.pid, uptime = ?r.started.elapsed(), "burrow-tailnetd stopped");
        } else if self.lock().lingering {
            // Nothing left to kill through the handle: the job object is the
            // last line of defence, and only a restart of the service closes
            // it. Keep failing closed.
            return Err(TailscaledError::Stop(
                "an earlier burrow-tailnetd could not be confirmed stopped".into(),
            ));
        }
        Ok(())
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
        self.stop_current().await?;
        let installed_dir =
            crate::scm::binary_dir(INSTALLED_TAILSCALE_SERVICE).map_err(TailscaledError::Spawn)?;
        check_binary(&self.cfg.bin, installed_dir.as_deref()).map_err(TailscaledError::Spawn)?;
        let delay = {
            let mut g = self.lock();
            let last = g.last_crash_run.take();
            g.backoff.next_delay(last)
        };
        if !delay.is_zero() {
            tracing::warn!(?delay, "delaying burrow-tailnetd restart (backoff)");
            tokio::time::sleep(delay).await;
        }
        for dir in [&self.cfg.state_dir, &self.cfg.logs_dir()] {
            crate::persist::ensure_private_dir(dir)
                .map_err(|e| TailscaledError::Spawn(e.to_string()))?;
        }
        let mut child = spawn_in_job(
            &self.cfg.bin,
            &self.cfg.args(),
            &self
                .cfg
                .env()
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect::<Vec<_>>(),
        )
        .map_err(|e| TailscaledError::Spawn(e.to_string()))?;
        if let Err(e) = self.job.assign_suspended_and_resume(&child) {
            // Fail closed: the child never ran outside the job; kill it.
            process::terminate(&mut child, STOP_GRACE).await;
            return Err(TailscaledError::Spawn(format!("job object: {e}")));
        }
        forward_output(&mut child);
        let pid = child.id();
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
        tracing::info!(seq, ?pid, flavour = ?self.cfg.flavour, "burrow-tailnetd spawned");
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
                        tracing::error!(seq, ?status, "burrow-tailnetd exited unexpectedly");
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
            // MagicDNS stays off (side-by-side.md §2.2).
            Ok(()) => self
                .localapi
                .disable_magic_dns()
                .await
                .map_err(|e| TailscaledError::NotReady(format!("CorpDNS=false: {e}"))),
            other => other,
        };
        if let Err(e) = ready {
            if let Err(stop) = self.stop_current().await {
                tracing::error!(error = %stop, "failed to stop burrow-tailnetd after a failed start");
            }
            return Err(e);
        }
        Ok(())
    }
}

impl TailscaledControl for WindowsTailscaledSupervisor {
    fn start(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        Box::pin(self.start_inner())
    }

    fn stop(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        Box::pin(self.stop_current())
    }

    fn is_running(&self) -> bool {
        let g = self.lock();
        g.running.is_some() || g.lingering
    }
}

/// `CREATE_NO_WINDOW`: no console for the child.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Longest child output line kept in memory before it is dropped.
const MAX_LINE_READ: usize = 64 * 1024;
/// Longest child output line written to the log (after redaction).
const MAX_LOG_LINE: usize = 1024;

/// Spawns `bin args` like [`process::spawn`] (scrubbed environment, piped
/// output) but with `CREATE_SUSPENDED`, so it executes nothing until the
/// caller has put it in the job and resumed it
/// ([`burrow_winsys::KillOnCloseJob::assign_suspended_and_resume`]).
/// Output is forwarded by [`forward_output`] once it runs.
fn spawn_in_job(
    bin: &Path,
    args: &[OsString],
    env: &[(&str, OsString)],
) -> std::io::Result<tokio::process::Child> {
    use std::process::Stdio;
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut path = system_root.clone();
    path.push(r"\System32");
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("SystemRoot", &system_root)
        .env("windir", &system_root)
        .env("PATH", path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW | burrow_winsys::CREATE_SUSPENDED)
        .kill_on_drop(true);
    if let Some(pd) = std::env::var_os("ProgramData") {
        cmd.env("ProgramData", pd);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.spawn()
}

/// Forwards the child's stdout/stderr, redacted and line-bounded, to the
/// service log (as [`process::spawn`] does).
fn forward_output(child: &mut tokio::process::Child) {
    if let Some(out) = child.stdout.take() {
        tokio::spawn(forward_lines(out));
    }
    if let Some(err) = child.stderr.take() {
        tokio::spawn(forward_lines(err));
    }
}

async fn forward_lines<R: tokio::io::AsyncRead + Unpin>(r: R) {
    use tokio::io::AsyncBufReadExt;
    let redactor = burrow_core::redact::Redactor::for_logs();
    let mut reader = tokio::io::BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let mut oversized = false;
        let mut any = false;
        loop {
            let Ok(chunk) = reader.fill_buf().await else {
                return;
            };
            if chunk.is_empty() {
                break;
            }
            any = true;
            let newline = chunk.iter().position(|b| *b == b'\n');
            let part = &chunk[..newline.unwrap_or(chunk.len())];
            if !oversized && buf.len() + part.len() <= MAX_LINE_READ {
                buf.extend_from_slice(part);
            } else {
                oversized = true;
                buf.clear();
            }
            let used = newline.map_or(chunk.len(), |i| i + 1);
            reader.consume(used);
            if newline.is_some() {
                break;
            }
        }
        if !any {
            return;
        }
        let text = if oversized {
            "[oversized line dropped]".to_owned()
        } else {
            let line = String::from_utf8_lossy(&buf);
            let redacted = redactor.redact(line.trim_end_matches('\r')).text;
            crate::mullvad::bounded(&redacted, MAX_LOG_LINE)
        };
        tracing::debug!(target: "burrow_service::child", child = "burrow-tailnetd", "{text}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(flavour: Flavour) -> TailnetdConfig {
        TailnetdConfig::new(
            PathBuf::from(r"C:\Program Files\Burrow\tailscaled.exe"),
            Path::new(r"C:\ProgramData"),
            flavour,
        )
    }

    fn strings(v: &[OsString]) -> Vec<String> {
        v.iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn userspace_flags_are_exactly_the_spec() {
        assert_eq!(
            strings(&cfg(Flavour::Userspace).args()),
            [
                r"--socket=\\.\pipe\ProtectedPrefix\Administrators\Burrow\tailnetd",
                r"--statedir=C:\ProgramData\Burrow\tailnetd",
                "--port=41642",
                "--tun=userspace-networking",
                "--socks5-server=127.0.0.1:1055",
                "--outbound-http-proxy-listen=127.0.0.1:1056",
            ]
        );
    }

    #[test]
    fn kernel_flags_are_exactly_the_spec() {
        assert_eq!(
            strings(&cfg(Flavour::Kernel).args()),
            [
                r"--socket=\\.\pipe\ProtectedPrefix\Administrators\Burrow\tailnetd",
                r"--statedir=C:\ProgramData\Burrow\tailnetd",
                "--port=41642",
                "--tun=BurrowTailnet",
            ]
        );
    }

    #[test]
    fn environment_is_exactly_the_spec() {
        let env: Vec<(&str, String)> = cfg(Flavour::Kernel)
            .env()
            .into_iter()
            .map(|(k, v)| (k, v.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(
            env,
            [
                (
                    "TS_LOGS_DIR",
                    r"C:\ProgramData\Burrow\tailnetd\logs".to_owned()
                ),
                ("TS_BIND_TO_INTERFACE_BY_ROUTE", "1".to_owned()),
            ]
        );
    }

    #[test]
    fn flavour_follows_the_installed_service() {
        assert_eq!(Flavour::for_installed_tailscale(true), Flavour::Userspace);
        assert_eq!(Flavour::for_installed_tailscale(false), Flavour::Kernel);
        assert_eq!(Flavour::Userspace.interface(), "");
        assert_eq!(Flavour::Kernel.interface(), "BurrowTailnet");
        // Never the installed app's pipe.
        assert_ne!(cfg(Flavour::Kernel).socket, burrow_winsys::TAILSCALED_PIPE);
        assert!(burrow_winsys::admin_pipe_name(&cfg(Flavour::Kernel).socket));
    }

    #[test]
    fn only_burrows_own_binary_is_accepted() {
        let installed = Path::new(r"C:\Program Files\Tailscale");
        let ours = Path::new(r"C:\Program Files\Burrow\tailscaled.exe");
        assert!(check_binary(ours, Some(installed)).is_ok());
        assert!(check_binary(ours, None).is_ok());
        for bad in [
            r"C:\Program Files\Tailscale\tailscaled.exe",
            r"c:/program files/TAILSCALE/tailscaled.exe",
            r"C:\Program Files\Tailscale\sub\tailscaled.exe",
            r"tailscaled.exe",
            r"C:\Program Files\Burrow\other.exe",
            r"C:\Program Files\Burrow\..\Tailscale\tailscaled.exe",
        ] {
            assert!(
                check_binary(Path::new(bad), Some(installed)).is_err(),
                "{bad}"
            );
        }
        // A sibling directory with a common prefix is not "inside".
        assert!(
            check_binary(
                Path::new(r"C:\Program Files\Tailscale2\tailscaled.exe"),
                Some(installed)
            )
            .is_ok()
        );
    }
}
