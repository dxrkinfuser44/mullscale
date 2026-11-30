//! Windows runtime.
//!
//! Windows runs [`crate::harness`]: Burrow controls a separately installed
//! VPN app and mesh app and makes no protection guarantee. Two hosts serve it:
//!
//! * [`run`], under the Service Control Manager, on the [`DEFAULT_PIPE`]
//!   (changes need an elevated client);
//! * [`run_user`], an ordinary foreground process for one user, on a pipe
//!   only that user can open. It refuses to run elevated, so it can never do
//!   more for a client than the user could do directly.
//!
//! The fail-closed routing modes are **not** implemented on Windows: there is
//! no live firewall verifier. [`adopt_or_start`] and [`stop_service`] are
//! building blocks for them.

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::harness::HarnessService;
use crate::mullvad::grpc::GrpcMullvad;
use crate::server::acl::AccessPolicy;
use crate::server::pipe;
use crate::tailscale::localapi::LocalApiClient;

/// Default SCM name of the patched VPN daemon: the name it registers itself
/// under (`patches/mullvad/0001`, `SERVICE_NAME`).
pub const DEFAULT_VPND_SERVICE: &str = "BurrowVpnd";
/// Default SCM name under which Burrow installs the unmodified tailscaled.
pub const DEFAULT_TAILNETD_SERVICE: &str = "burrow-tailnetd";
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
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = manager.open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
    if svc.query_status()?.current_state == ServiceState::Running {
        return Ok(Supervised::Adopted);
    }
    svc.start::<&str>(&[])?;
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if svc.query_status()?.current_state == ServiceState::Running {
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

/// Options of the Windows hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Management pipe of the VPN daemon to drive.
    pub vpn_pipe: String,
    /// Installed service only: let unelevated users read status.
    pub public_read: bool,
}

/// Usage of the options.
pub const OPTIONS_USAGE: &str = "options:
  --vpn-pipe <PIPE>     VPN app to drive (default \\\\.\\pipe\\Mullvad VPN)
  --allow-public-read   (service) let unelevated users read status";

/// Parses host options.
pub fn parse_options(args: &[OsString]) -> Result<Options, String> {
    let mut options = Options {
        vpn_pipe: STOCK_VPN_PIPE.to_owned(),
        public_read: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--allow-public-read") => options.public_read = true,
            Some("--vpn-pipe") => {
                let value = args
                    .next()
                    .and_then(|v| v.to_str())
                    .filter(|v| burrow_winsys::local_pipe_name(v))
                    .ok_or("--vpn-pipe needs a local pipe name")?;
                options.vpn_pipe = value.to_owned();
            }
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    Ok(options)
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

/// Service body: serves the harness until told to stop. Stopping leaves both
/// apps exactly as they are.
pub async fn run(options: Options, mut stop: watch::Receiver<bool>) -> Result<(), WinRuntimeError> {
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
        assert!(valid_service_name(DEFAULT_TAILNETD_SERVICE));
        assert!(!valid_service_name(""));
        assert!(!valid_service_name("a b"));
        assert!(!valid_service_name(r"..\x"));
        assert!(!valid_service_name("a..b"));
    }
}
