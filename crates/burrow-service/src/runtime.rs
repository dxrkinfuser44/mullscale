//! Service wiring and lifecycle (Linux).
//!
//! Start-up order is fail-closed: the driver boots first (stop tailscaled,
//! hold the VPN daemon blocked) before any client can connect; readiness is
//! signalled to systemd only after the API socket is bound with its ACLs.
//! Shutdown stops tailscaled and leaves the VPN daemon in lockdown.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use burrow_core::orchestrator::{OrchestratorConfig, PersistedIntent};
use burrow_core::split_tunnel::{ExecutablePath, PathFlavor, ProtectedComponents};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use crate::config::Config;
use crate::driver::{Deps, Driver, DriverConfig, Input, watch_daemon};
use crate::mullvad::grpc::GrpcMullvad;
use crate::mullvad::supervisor::{VpnDaemonPaths, VpnDaemonSupervisor};
use crate::persist::{self, INTENT_FILE, InstanceLock, Loaded, Store};
use crate::policy::{PolicyParams, SystemVerifier};
use crate::process::{SocketState, probe_socket};
use crate::server::BurrowService;
use crate::server::acl::AccessPolicy;
use crate::server::listener;
use crate::settings::{load_profiles, load_rules, load_settings};
use crate::tailscale::localapi::LocalApiClient;
use crate::tailscale::supervisor::{TailscaledPaths, TailscaledSupervisor};
use crate::tailscale::{LocalApi, SupervisorEvent, TailscaledControl};

/// Fatal start-up errors.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    /// State/run directory problem.
    #[error(transparent)]
    Persist(#[from] persist::PersistError),
    /// API socket already served by someone else, or unprobeable.
    #[error("refusing to start: {0} is in use or cannot be checked")]
    SocketInUse(String),
    /// Socket problem.
    #[error("cannot bind {0}: {1}")]
    Bind(String, std::io::Error),
    /// Daemon client problem.
    #[error(transparent)]
    Mullvad(#[from] crate::mullvad::MullvadError),
    /// gRPC server failure.
    #[error("API server failed: {0}")]
    Serve(String),
    /// Signal setup failure.
    #[error("signal handling: {0}")]
    Signal(std::io::Error),
}

/// Where the packages install the patched VPN daemon.
const PACKAGED_VPND_BIN: &str = "/usr/lib/burrow/burrow-mullvad-daemon";

fn protected_components(cfg: &Config) -> ProtectedComponents {
    let mut p = ProtectedComponents::default();
    let mut paths = vec![
        // Packaged installs run the VPN daemon as its own unit.
        Path::new(PACKAGED_VPND_BIN).to_owned(),
    ];
    paths.extend(cfg.mullvad_bin.clone());
    if let Ok(me) = std::env::current_exe() {
        paths.push(me);
    }
    if let Some(s) = cfg.tailscaled_bin.to_str()
        && let Ok(e) = ExecutablePath::parse(s, PathFlavor::Unix)
    {
        p = p.with_tailscaled_path(e);
    }
    for path in paths {
        if let Some(s) = path.to_str()
            && let Ok(e) = ExecutablePath::parse(s, PathFlavor::Unix)
        {
            p = p.with_path(e);
        }
    }
    p
}

fn load_intent(store: &Store) -> PersistedIntent {
    match store.load::<PersistedIntent>(INTENT_FILE) {
        Loaded::Ok(i) => i,
        Loaded::Missing => PersistedIntent::default(),
        Loaded::Rejected(why) => {
            tracing::error!(%why, "ignoring persisted intent; using fail-closed defaults");
            PersistedIntent::default()
        }
    }
}

/// Runs the service until SIGTERM/SIGINT.
pub async fn run(cfg: Config) -> Result<(), RuntimeError> {
    // Everything we create is private unless explicitly widened.
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));

    persist::ensure_private_dir(&cfg.state_dir)?;
    persist::ensure_dir_mode(&cfg.run_dir, 0o755)?;
    // Single instance: taken before any daemon, PID file or state document is
    // touched, and held until this function returns.
    let _run_lock = InstanceLock::acquire(&cfg.run_dir)?;
    let _state_lock = (cfg.state_dir != cfg.run_dir)
        .then(|| InstanceLock::acquire(&cfg.state_dir))
        .transpose()?;
    if let Some(parent) = cfg.socket.parent()
        && parent != cfg.run_dir
    {
        persist::ensure_socket_parent(parent)?;
    }
    // Checked again by `bind`; checking here stops a misconfigured second
    // service before it drives a daemon.
    if !matches!(
        probe_socket(&cfg.socket).await,
        Ok(SocketState::Absent | SocketState::Stale)
    ) {
        return Err(RuntimeError::SocketInUse(cfg.socket.display().to_string()));
    }
    // Start-up fails if the LocalAPI socket cannot be kept private.
    persist::ensure_private_dir(&cfg.tailscaled_socket_dir())?;
    let operator_gid = match nix::unistd::Group::from_name(&cfg.group) {
        Ok(Some(g)) => Some(g.gid.as_raw()),
        _ => {
            tracing::warn!(group = %cfg.group, "operator group not found; only root may use mutating RPCs");
            None
        }
    };

    let store = Store::open(&cfg.state_dir.join("service"))?;
    let intent = load_intent(&store);
    let settings = load_settings(&store);
    let profiles = load_profiles(&store);
    let protected = protected_components(&cfg);
    let rules = load_rules(&store, &protected);
    let auto_connect = settings.auto_connect;

    // Optional supervised VPN daemon.
    let vpnd = cfg.mullvad_bin.as_ref().map(|bin| {
        VpnDaemonSupervisor::start(VpnDaemonPaths {
            bin: bin.clone(),
            socket: cfg.mullvad_socket.clone(),
            data_dir: cfg.mullvad_state_dir(),
            resource_dir: None,
        })
    });

    let mullvad = Arc::new(GrpcMullvad::new(&cfg.mullvad_socket)?);
    let localapi = Arc::new(LocalApiClient::new(&cfg.tailscaled_socket()));
    let (sup_tx, mut sup_rx) = mpsc::unbounded_channel();
    let tailscaled = Arc::new(TailscaledSupervisor::new(
        TailscaledPaths {
            bin: cfg.tailscaled_bin.clone(),
            socket: cfg.tailscaled_socket(),
            state_dir: cfg.tailscaled_state_dir(),
            pid_file: cfg.run_dir.join("tailscaled.pid"),
            tun: cfg.tailnet_interface.clone(),
        },
        Arc::clone(&localapi),
        sup_tx,
    ));
    let deps = Deps {
        mullvad: mullvad.clone(),
        tailscaled: tailscaled.clone(),
        localapi: localapi.clone(),
        verifier: Arc::new(SystemVerifier),
    };
    let (driver, handle) = Driver::new(
        DriverConfig {
            orchestrator: OrchestratorConfig::default(),
            policy: PolicyParams {
                interface: cfg.tailnet_interface.clone(),
            },
            protected: protected.clone(),
        },
        deps,
        store.clone(),
        intent,
        settings,
        profiles,
        rules,
    );
    let driver_task = tokio::spawn(driver.run(auto_connect));

    // Observers.
    tokio::spawn(watch_daemon(mullvad.clone(), handle.clone()));
    {
        let h = handle.clone();
        tokio::spawn(async move {
            while let Some(SupervisorEvent::Exited { .. }) = sup_rx.recv().await {
                if !h.send(Input::TailscaledExited).await {
                    return;
                }
            }
        });
    }
    {
        let h = handle.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(15));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                t.tick().await;
                if !h.send(Input::HealthTick).await {
                    return;
                }
            }
        });
    }
    {
        let h = handle.clone();
        let ts = tailscaled.clone();
        let api = localapi.clone();
        tokio::spawn(async move {
            loop {
                let status = if ts.is_running() {
                    api.status().await.ok().map(Box::new)
                } else {
                    None
                };
                h.try_send(Input::TailnetStatus(status));
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }
    if cfg.watch_network {
        tokio::spawn(crate::network::watch(
            handle.clone(),
            cfg.tailnet_interface.clone(),
        ));
    }

    // API socket.
    let listener = listener::bind(&cfg.socket, operator_gid, cfg.public_read)
        .await
        .map_err(|e| RuntimeError::Bind(cfg.socket.display().to_string(), e))?;
    let policy = AccessPolicy {
        operator_gid,
        public_read: cfg.public_read,
        service_uid: nix::unistd::geteuid().as_raw(),
    };
    let incoming = listener::incoming(listener, policy);
    let svc = BurrowService::new(
        handle.clone(),
        mullvad.clone(),
        localapi.clone(),
        protected,
        store.clone(),
    )
    .into_server();

    let mut sigterm = signal(SignalKind::terminate()).map_err(RuntimeError::Signal)?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(RuntimeError::Signal)?;
    let shutdown = async move {
        tokio::select! {
            _ = sigterm.recv() => tracing::info!("SIGTERM received"),
            _ = sigint.recv() => tracing::info!("SIGINT received"),
        }
    };

    crate::notify::ready();
    tracing::info!(socket = %cfg.socket.display(), "burrow-service ready");
    let served = tonic::transport::Server::builder()
        .concurrency_limit_per_connection(32)
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .serve_with_incoming_shutdown(svc, incoming, shutdown)
        .await;

    crate::notify::stopping();
    let locked_down = handle.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(30), driver_task).await;
    if let Some(v) = vpnd {
        if locked_down {
            // The daemon keeps its blocking firewall across the stop.
            v.stop().await;
        } else {
            // A graceful stop could reset the firewall, so kill the process
            // without sending it a shutdown request.
            tracing::error!(
                "lockdown not confirmed: force-killing the VPN daemon without a shutdown request"
            );
            v.force_kill().await;
        }
    }
    remove_socket(&cfg.socket);
    served.map_err(|e| RuntimeError::Serve(e.to_string()))
}

fn remove_socket(path: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
}
