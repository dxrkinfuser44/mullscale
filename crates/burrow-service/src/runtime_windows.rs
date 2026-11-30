//! Windows runtime. Two backends (`docs/design/side-by-side.md` §4):
//!
//! * **owned** ([`Backend::Owned`], the default when the `BurrowVpnd`
//!   service is installed): Burrow's own patched VPN daemon (adopted or
//!   started through the SCM, identified by its pipe server PID) and its own
//!   tailscaled as a child process, driven by the fail-closed
//!   [`crate::driver::Driver`] with the Windows live verifier and the
//!   [`crate::coexist`] arbiter. The installed apps are only observed.
//! * **harness** ([`Backend::Harness`]): [`crate::harness`] controls the
//!   separately installed VPN and mesh apps and makes no protection
//!   guarantee.
//!
//! Hosts:
//!
//! * [`run`], under the Service Control Manager (or `burrow-service run` in
//!   an elevated console), on the [`DEFAULT_PIPE`] (changes need an
//!   elevated client);
//! * [`run_user`], harness only, an ordinary foreground process for one
//!   user, on a pipe only that user can open. It refuses to run elevated, so
//!   it can never do more for a client than the user could do directly.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use burrow_core::orchestrator::OrchestratorConfig;
use burrow_core::split_tunnel::{ExecutablePath, PathFlavor, ProtectedComponents};
use tokio::sync::mpsc;

use crate::coexist::{ExternalVpnProbe, InstalledMullvadProbe};
use crate::driver::{Deps, Driver, DriverConfig, watch_daemon};
use crate::harness::HarnessService;
use crate::mullvad::grpc::GrpcMullvad;
use crate::persist::{self, Store};
use crate::policy::{PolicyParams, WindowsVerifier};
use crate::runtime_common::{load_intent, spawn_observers};
use crate::server::BurrowService;
use crate::server::acl::AccessPolicy;
use crate::server::pipe;
use crate::settings::{MeshTarget, load_profiles, load_rules, load_settings};
use crate::tailscale::installed::{
    INSTALLED_TAILSCALE_ADAPTER, INSTALLED_TAILSCALE_PIPE, InstalledServiceProbe,
    InstalledTailscale, ReadOnlyLocalApi, validate_installed_tailscaled,
};
use crate::tailscale::localapi::LocalApiClient;
use crate::tailscale::supervisor_windows::{
    Flavour, INSTALLED_TAILSCALE_SERVICE, TailnetdConfig, WindowsTailscaledSupervisor,
};
use crate::tailscale::{LocalApi, TailscaledControl};

/// Default SCM name of the patched VPN daemon: the name it registers itself
/// under (`patches/mullvad/0001`, `SERVICE_NAME`).
pub const DEFAULT_VPND_SERVICE: &str = "BurrowVpnd";
/// Management pipe of the patched VPN daemon (patches 0001/0002).
pub const VPND_PIPE: &str = r"\\.\pipe\burrow-vpnd";
/// Default `burrow.v1` pipe.
pub const DEFAULT_PIPE: &str = r"\\.\pipe\burrow-service";

/// What [`adopt_or_start`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Supervised {
    /// The service was already running; adopted as-is.
    Adopted,
    /// The service was stopped and has been started.
    Started,
}

/// Runtime errors.
#[derive(Debug, thiserror::Error)]
pub enum WinRuntimeError {
    /// SCM failure.
    #[error("service control manager: {0}")]
    Scm(#[from] windows_service::Error),
    /// Service did not reach the wanted state, or the name is invalid.
    #[error("service {0} did not reach the expected state")]
    State(String),
    /// Pipe, client or server failure.
    #[error("{0}")]
    Runtime(String),
}

/// Valid SCM service name we are willing to operate on.
pub fn valid_service_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !s.contains("..")
}

/// Adopts the daemon service `name` if it is running, else starts it and
/// waits up to `timeout` for `Running`.
pub async fn adopt_or_start(name: &str, timeout: Duration) -> Result<Supervised, WinRuntimeError> {
    if !valid_service_name(name) {
        return Err(WinRuntimeError::State(name.to_owned()));
    }
    // The SCM handles are not `Send`: every step opens its own, so the
    // future can run on any worker.
    let open = || -> Result<_, WinRuntimeError> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        Ok(manager.open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?)
    };
    let running = || -> Result<bool, WinRuntimeError> {
        Ok(open()?.query_status()?.current_state == ServiceState::Running)
    };
    if running()? {
        return Ok(Supervised::Adopted);
    }
    open()?.start::<&str>(&[])?;
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if running()? {
            return Ok(Supervised::Started);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(WinRuntimeError::State(name.to_owned()))
}

/// Stops the daemon service `name` (tailscaled on fail-closed paths).
/// Never used on the VPN daemon: its blocking firewall must persist.
pub async fn stop_service(name: &str, timeout: Duration) -> Result<(), WinRuntimeError> {
    if !valid_service_name(name) {
        return Err(WinRuntimeError::State(name.to_owned()));
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = manager.open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
    if svc.query_status()?.current_state == ServiceState::Stopped {
        return Ok(());
    }
    let _ = svc.stop();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if svc.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(WinRuntimeError::State(name.to_owned()))
}

/// The stock VPN app's management pipe.
pub const STOCK_VPN_PIPE: &str = r"\\.\pipe\Mullvad VPN";

/// Which backend the service runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Burrow's own daemons, fail-closed.
    Owned,
    /// The installed apps, control only.
    Harness,
}

/// Options of the Windows hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--backend`; `None` = decided at start-up by [`default_backend`].
    pub backend: Option<Backend>,
    /// Harness: management pipe of the VPN app to drive.
    pub vpn_pipe: String,
    /// Whether `--vpn-pipe` was given (harness only).
    pub vpn_pipe_set: bool,
    /// Owned: Burrow's bundled `tailscaled.exe` (default: next to
    /// `burrow-service.exe`).
    pub tailscaled: Option<PathBuf>,
    /// Installed service only: let unelevated users read status.
    pub public_read: bool,
}

/// Usage of the options.
pub const OPTIONS_USAGE: &str = r"options:
  --backend owned|harness  owned: Burrow's own VPN daemon and tailscaled (default
                           when the BurrowVpnd service is installed); harness:
                           drive the installed apps without guarantees
  --tailscaled <PATH>      (owned) Burrow's bundled tailscaled.exe
                           (default: next to burrow-service.exe)
  --vpn-pipe <PIPE>        (harness) VPN app to drive (default \\.\pipe\Mullvad VPN)
  --allow-public-read      (service) let unelevated users read status";

/// Parses host options. Unknown or repeated arguments and options of the
/// other backend are rejected.
pub fn parse_options(args: &[OsString]) -> Result<Options, String> {
    let mut options = Options {
        backend: None,
        vpn_pipe: STOCK_VPN_PIPE.to_owned(),
        vpn_pipe_set: false,
        tailscaled: None,
        public_read: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--allow-public-read") => options.public_read = true,
            Some("--vpn-pipe") if !options.vpn_pipe_set => {
                let value = args
                    .next()
                    .and_then(|v| v.to_str())
                    .filter(|v| burrow_winsys::local_pipe_name(v))
                    .ok_or("--vpn-pipe needs a local pipe name")?;
                options.vpn_pipe = value.to_owned();
                options.vpn_pipe_set = true;
            }
            Some("--backend") if options.backend.is_none() => {
                options.backend = Some(match args.next().and_then(|v| v.to_str()) {
                    Some("owned") => Backend::Owned,
                    Some("harness") => Backend::Harness,
                    _ => return Err("--backend needs owned or harness".into()),
                });
            }
            Some("--tailscaled") if options.tailscaled.is_none() => {
                let value = args
                    .next()
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .ok_or("--tailscaled needs an absolute path")?;
                options.tailscaled = Some(value);
            }
            _ => {
                return Err(format!(
                    "unknown or repeated argument {}",
                    arg.to_string_lossy()
                ));
            }
        }
    }
    match options.backend {
        Some(Backend::Owned) if options.vpn_pipe_set => {
            Err("--vpn-pipe is for the harness backend only".into())
        }
        Some(Backend::Harness) if options.tailscaled.is_some() => {
            Err("--tailscaled is for the owned backend only".into())
        }
        _ => Ok(options),
    }
}

/// The backend to run when `--backend` was not given: owned if the
/// `BurrowVpnd` service is installed, or if its state cannot be read (a
/// failure never silently drops the guarantees); harness otherwise.
pub fn default_backend(vpnd: &Result<crate::scm::ScmState, String>) -> Backend {
    match vpnd {
        Ok(crate::scm::ScmState::NotInstalled) => Backend::Harness,
        _ => Backend::Owned,
    }
}

fn runtime_error(e: impl std::fmt::Display) -> WinRuntimeError {
    WinRuntimeError::Runtime(e.to_string())
}

fn harness(options: &Options) -> Result<HarnessService, WinRuntimeError> {
    // Both clients connect lazily and verify the server on every connection.
    let vpn = GrpcMullvad::new(Path::new(&options.vpn_pipe)).map_err(runtime_error)?;
    let mesh = LocalApiClient::new(Path::new(burrow_winsys::TAILSCALED_PIPE));
    Ok(HarnessService::new(Arc::new(vpn), Arc::new(mesh)))
}

async fn serve(
    service: HarnessService,
    incoming: tokio_stream::wrappers::ReceiverStream<std::io::Result<pipe::AuthedPipe>>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), WinRuntimeError> {
    tonic::transport::Server::builder()
        .add_service(service.into_server())
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
        .map_err(runtime_error)
}

/// Service body: runs the selected backend until told to stop.
pub async fn run(options: Options, stop: watch::Receiver<bool>) -> Result<(), WinRuntimeError> {
    let backend = options
        .backend
        .unwrap_or_else(|| default_backend(&crate::scm::query(DEFAULT_VPND_SERVICE)));
    match backend {
        Backend::Owned => run_owned(options, stop).await,
        Backend::Harness => run_harness(options, stop).await,
    }
}

/// `burrow-service run` in an elevated console: the service body until
/// Ctrl+C.
pub async fn run_foreground(options: Options) -> Result<(), WinRuntimeError> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
    });
    run(options, rx).await
}

/// Harness backend: serves until told to stop. Stopping leaves both apps
/// exactly as they are.
async fn run_harness(
    options: Options,
    mut stop: watch::Receiver<bool>,
) -> Result<(), WinRuntimeError> {
    let service = harness(&options)?;
    let listener = pipe::bind(DEFAULT_PIPE, options.public_read).map_err(runtime_error)?;
    let incoming = pipe::incoming(
        listener,
        AccessPolicy {
            operator_gid: None,
            public_read: options.public_read,
            service_uid: 0,
        },
    );
    crate::winsvc::mark_ready();
    tracing::info!(pipe = DEFAULT_PIPE, "serving (controls installed apps)");
    serve(service, incoming, async move {
        let _ = stop.wait_for(|s| *s).await;
    })
    .await
}

/// Burrow's bundled `tailscaled.exe`: `--tailscaled`, else next to this
/// executable.
fn tailscaled_bin(options: &Options) -> Result<PathBuf, WinRuntimeError> {
    if let Some(p) = &options.tailscaled {
        return Ok(p.clone());
    }
    let exe = std::env::current_exe().map_err(runtime_error)?;
    let dir = exe
        .parent()
        .ok_or_else(|| WinRuntimeError::Runtime("cannot locate the install directory".into()))?;
    Ok(dir.join("tailscaled.exe"))
}

fn protected_components(paths: &[&Path], tailscaled: &Path) -> ProtectedComponents {
    let parse = |p: &Path| {
        p.to_str()
            .and_then(|s| ExecutablePath::parse(s, PathFlavor::Windows).ok())
    };
    let mut out = ProtectedComponents::default();
    if let Some(e) = parse(tailscaled) {
        out = out.with_tailscaled_path(e);
    }
    for p in paths {
        if let Some(e) = parse(p) {
            out = out.with_path(e);
        }
    }
    out
}

/// `%ProgramFiles%` (and the 64-bit one, if set separately): where the
/// installed Tailscale binary must live to be trusted as a mesh target.
fn program_files_dirs() -> Vec<PathBuf> {
    ["ProgramFiles", "ProgramW6432"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect()
}

/// The installed Tailscale's binary, read-only from its SCM `ImagePath`
/// and validated.
fn installed_tailscaled() -> Result<PathBuf, String> {
    let image = crate::scm::binary_path(INSTALLED_TAILSCALE_SERVICE)?;
    validate_installed_tailscaled(image.as_deref(), &program_files_dirs())
}

/// Read-only SCM probe of the installed Tailscale service.
struct InstalledScmProbe;

impl InstalledServiceProbe for InstalledScmProbe {
    fn running(&self) -> Result<bool, String> {
        crate::scm::query(INSTALLED_TAILSCALE_SERVICE)
            .map(|s| matches!(s, crate::scm::ScmState::Running { .. }))
    }
}

/// Keeps trying to bring the patched daemon's service up until it runs.
/// The driver stays blocked (daemon unavailable) meanwhile.
async fn keep_vpnd_running() {
    let mut delay = Duration::from_secs(5);
    loop {
        match adopt_or_start(DEFAULT_VPND_SERVICE, Duration::from_secs(60)).await {
            Ok(how) => {
                tracing::info!(
                    ?how,
                    service = DEFAULT_VPND_SERVICE,
                    "VPN daemon service running"
                );
                return;
            }
            Err(e) => {
                tracing::error!(error = %e, service = DEFAULT_VPND_SERVICE, "cannot start the VPN daemon service; staying blocked");
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(120));
    }
}

/// Owned backend (`docs/design/side-by-side.md` §4): Burrow's own VPN daemon
/// and tailscaled behind the fail-closed driver. The installed apps are only
/// observed, by the arbiter. Stopping leaves the VPN daemon running in its
/// blocking state and kills Burrow's tailscaled.
async fn run_owned(
    options: Options,
    mut stop: watch::Receiver<bool>,
) -> Result<(), WinRuntimeError> {
    if !burrow_winsys::current_process_privileged().map_err(runtime_error)? {
        return Err(WinRuntimeError::Runtime(
            "the owned backend needs LocalSystem or an elevated administrator".into(),
        ));
    }
    // Single instance: the API pipe is created first-instance-only before
    // any daemon is touched.
    let listener = pipe::bind(DEFAULT_PIPE, options.public_read).map_err(runtime_error)?;

    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| WinRuntimeError::Runtime("%ProgramData% is not set".into()))?;
    let burrow_dir = program_data.join("Burrow");
    persist::ensure_private_dir(&burrow_dir).map_err(runtime_error)?;
    let store = Store::open(&burrow_dir.join("service")).map_err(runtime_error)?;
    let intent = load_intent(&store);
    let settings = load_settings(&store);
    let profiles = load_profiles(&store);
    let tailscaled_bin = tailscaled_bin(&options)?;
    let vpnd_bin = crate::scm::binary_path(DEFAULT_VPND_SERVICE).ok().flatten();
    let me = std::env::current_exe().ok();
    let protected = protected_components(
        &[vpnd_bin.as_deref(), me.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>(),
        &tailscaled_bin,
    );
    let auto_connect = settings.auto_connect;
    let target = settings.mesh_target;
    tracing::info!(target = target.as_str(), "mesh target");

    tokio::spawn(keep_vpnd_running());
    let mullvad = Arc::new(
        GrpcMullvad::for_service(Path::new(VPND_PIPE), DEFAULT_VPND_SERVICE)
            .map_err(runtime_error)?,
    );
    let (sup_tx, sup_rx) = mpsc::unbounded_channel();
    let (tailscaled, localapi, interface, protected, tailnet_flavor): (
        Arc<dyn TailscaledControl>,
        Arc<dyn LocalApi>,
        String,
        ProtectedComponents,
        burrow_core::backend::TailnetFlavor,
    ) = match target {
        MeshTarget::Burrow => {
            // An installed Tailscale (even stopped) or an unreadable SCM:
            // userspace.
            let flavour = Flavour::for_installed_tailscale(!matches!(
                crate::scm::query(INSTALLED_TAILSCALE_SERVICE),
                Ok(crate::scm::ScmState::NotInstalled)
            ));
            tracing::info!(?flavour, "burrow-tailnetd flavour");
            let localapi = Arc::new(
                LocalApiClient::new(Path::new(burrow_winsys::BURROW_TAILNETD_PIPE))
                    .without_magic_dns(),
            );
            let sup = Arc::new(
                WindowsTailscaledSupervisor::new(
                    TailnetdConfig::new(tailscaled_bin, &program_data, flavour),
                    Arc::clone(&localapi),
                    sup_tx,
                )
                .map_err(runtime_error)?,
            );
            (
                sup,
                localapi,
                flavour.interface().to_owned(),
                protected,
                flavour.capability(),
            )
        }
        MeshTarget::Installed => {
            // burrow-tailnetd is never started; the installed app is only
            // observed (SCM state, LocalAPI status/prefs).
            drop(sup_tx);
            let binary = installed_tailscaled();
            match &binary {
                Ok(p) => tracing::info!(path = %p.display(), "mesh target: installed Tailscale"),
                Err(e) => {
                    tracing::error!(error = %e, "installed Tailscale rejected; staying blocked");
                }
            }
            // Its binary is the protected tailscaled (no split-tunnel rule
            // may exempt it).
            let protected = match &binary {
                Ok(p) => protected_components(
                    &[vpnd_bin.as_deref(), me.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>(),
                    p,
                ),
                Err(_) => protected,
            };
            let localapi: Arc<dyn LocalApi> = Arc::new(ReadOnlyLocalApi::new(Arc::new(
                LocalApiClient::new(Path::new(INSTALLED_TAILSCALE_PIPE)).without_magic_dns(),
            )));
            let ctl = Arc::new(InstalledTailscale::new(
                binary,
                Arc::new(InstalledScmProbe),
                Arc::clone(&localapi),
            ));
            (
                ctl,
                localapi,
                INSTALLED_TAILSCALE_ADAPTER.to_owned(),
                protected,
                // The installed app runs its own kernel (Wintun) adapter.
                burrow_core::backend::TailnetFlavor::Kernel,
            )
        }
    };
    let rules = load_rules(&store, &protected);
    let installed = Arc::new(InstalledMullvadProbe::new().map_err(runtime_error)?);
    let arbiter: Arc<dyn ExternalVpnProbe> = installed.clone();
    let deps = Deps {
        mullvad: mullvad.clone(),
        tailscaled: tailscaled.clone(),
        localapi: localapi.clone(),
        verifier: Arc::new(WindowsVerifier::default()),
        arbiter: Some(Arc::clone(&arbiter)),
    };
    let (driver, handle) = Driver::new(
        DriverConfig {
            orchestrator: OrchestratorConfig::default(),
            policy: PolicyParams { interface, target },
            protected: protected.clone(),
            backend: burrow_core::backend::BackendCapabilities::owned(
                burrow_core::backend::Os::Windows,
                tailnet_flavor,
            ),
        },
        deps,
        store.clone(),
        intent,
        settings,
        profiles,
        rules,
    );
    let driver_task = tokio::spawn(driver.run(auto_connect));
    tokio::spawn(watch_daemon(mullvad.clone(), handle.clone()));
    spawn_observers(&handle, sup_rx, tailscaled, localapi.clone());
    tokio::spawn(crate::coexist::watch(arbiter, handle.clone()));

    let incoming = pipe::incoming(
        listener,
        AccessPolicy {
            operator_gid: None,
            public_read: options.public_read,
            service_uid: 0,
        },
    );
    let svc = BurrowService::new(handle.clone(), mullvad, localapi, protected, store)
        .with_installed_app(installed)
        .into_server();
    crate::winsvc::mark_ready();
    tracing::info!(pipe = DEFAULT_PIPE, "serving (owned backend)");
    let served = tonic::transport::Server::builder()
        .concurrency_limit_per_connection(32)
        .add_service(svc)
        .serve_with_incoming_shutdown(incoming, async move {
            let _ = stop.wait_for(|s| *s).await;
        })
        .await;
    // Fail-closed shutdown: tailscaled stopped, the daemon left blocking.
    // BurrowVpnd itself keeps running (its SCM service is never stopped).
    if !handle.shutdown().await {
        tracing::error!("lockdown not confirmed at shutdown");
    }
    let _ = tokio::time::timeout(Duration::from_secs(30), driver_task).await;
    served.map_err(runtime_error)
}

/// Foreground host for the current, unelevated user. Runs until Ctrl+C.
pub async fn run_user(options: Options) -> Result<(), WinRuntimeError> {
    if burrow_winsys::current_process_privileged().map_err(runtime_error)? {
        return Err(WinRuntimeError::Runtime(
            "run this without administrator rights (or install the service instead)".into(),
        ));
    }
    let service = harness(&options)?;
    let sid = burrow_winsys::current_user_sid().map_err(runtime_error)?;
    let name = burrow_winsys::harness_pipe_name(&sid);
    let listener = pipe::bind_user(&name, &sid)
        .map_err(|e| WinRuntimeError::Runtime(format!("cannot create {name}: {e}")))?;
    println!(
        "Burrow is controlling your installed VPN and mesh apps. It does not enforce protection.\n\
         Use `burrow status` or the app in another window. Press Ctrl+C to stop."
    );
    serve(service, pipe::incoming_owner(listener), async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backend_prefers_owned() {
        use crate::scm::ScmState;
        assert_eq!(
            default_backend(&Ok(ScmState::NotInstalled)),
            Backend::Harness
        );
        assert_eq!(default_backend(&Ok(ScmState::Stopped)), Backend::Owned);
        assert_eq!(
            default_backend(&Ok(ScmState::Running { pid: Some(4) })),
            Backend::Owned
        );
        assert_eq!(default_backend(&Ok(ScmState::Pending)), Backend::Owned);
        assert_eq!(default_backend(&Err("denied".into())), Backend::Owned);
    }

    #[test]
    fn owned_pipes() {
        assert!(burrow_winsys::local_pipe_name(VPND_PIPE));
        assert_ne!(VPND_PIPE, STOCK_VPN_PIPE);
    }

    #[test]
    fn vpnd_service_name_matches_the_daemon_patch() {
        const PATCH: &str = include_str!(
            "../../../patches/mullvad/0001-burrow-product-neutral-daemon-service-IPC-and-data-d.patch"
        );
        let declared = format!("+    pub const SERVICE_NAME: &str = \"{DEFAULT_VPND_SERVICE}\";");
        assert!(PATCH.lines().any(|line| line == declared), "{declared}");
    }

    #[test]
    fn host_options() {
        let parse =
            |args: &[&str]| parse_options(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(parse(&[]).unwrap().vpn_pipe, STOCK_VPN_PIPE);
        assert!(!parse(&[]).unwrap().public_read);
        assert_eq!(parse(&[]).unwrap().backend, None);
        assert_eq!(
            parse(&["--backend", "owned"]).unwrap().backend,
            Some(Backend::Owned)
        );
        assert_eq!(
            parse(&["--backend", "harness", "--vpn-pipe", r"\\.\pipe\x"])
                .unwrap()
                .backend,
            Some(Backend::Harness)
        );
        assert_eq!(
            parse(&["--tailscaled", r"C:\Burrow\tailscaled.exe"])
                .unwrap()
                .tailscaled,
            Some(PathBuf::from(r"C:\Burrow\tailscaled.exe"))
        );
        for bad in [
            &["--backend"][..],
            &["--backend", "auto"],
            &["--backend", "owned", "--backend", "owned"],
            &["--backend", "owned", "--vpn-pipe", r"\\.\pipe\x"],
            &[
                "--backend",
                "harness",
                "--tailscaled",
                r"C:\t\tailscaled.exe",
            ],
            &["--tailscaled", "tailscaled.exe"],
            &["--tailscaled"],
            &["--vpn-pipe", r"\\.\pipe\x", "--vpn-pipe", r"\\.\pipe\y"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse(&["--vpn-pipe", r"\\.\pipe\burrow-vpnd"])
                .unwrap()
                .vpn_pipe,
            r"\\.\pipe\burrow-vpnd"
        );
        for bad in [
            &["--vpn-pipe"][..],
            &["--vpn-pipe", r"\\server\pipe\x"],
            &["--socket", "x"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn service_names() {
        assert!(valid_service_name(DEFAULT_VPND_SERVICE));
        assert!(valid_service_name(
            crate::coexist::INSTALLED_MULLVAD_SERVICE
        ));
        assert!(valid_service_name(INSTALLED_TAILSCALE_SERVICE));
        assert!(!valid_service_name(""));
        assert!(!valid_service_name("a b"));
        assert!(!valid_service_name(r"..\x"));
        assert!(!valid_service_name("a..b"));
    }
}
