//! Windows runtime building blocks.
//!
//! Wired today: SCM lifecycle ([`crate::winsvc`]), the `burrow.v1` named
//! pipe with DACL + per-connection identity ([`crate::server::pipe`]), and
//! adopt-if-running-else-start supervision of the two daemons as Windows
//! services ([`adopt_or_start`]).
//!
//! **Not wired yet** (P3): the VPN daemon client over its named pipe, the
//! LocalAPI client for Windows tailscaled, network observation (LUID/SSID)
//! and a WFP live verifier. Until they exist [`run`] refuses to start
//! (fail-closed: it touches neither daemon) rather than serving an API
//! whose actions cannot be executed.

use std::time::Duration;

use tokio::sync::watch;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Default SCM name of the patched VPN daemon (the fork's Burrow name).
pub const DEFAULT_VPND_SERVICE: &str = "burrow-vpnd";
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
    /// Not implemented on Windows yet.
    #[error("{0}")]
    Unsupported(&'static str),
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

/// Service body. Refuses to run until the Windows daemon clients exist.
pub async fn run(
    _cfg: crate::config::Config,
    _stop: watch::Receiver<bool>,
) -> Result<(), WinRuntimeError> {
    Err(WinRuntimeError::Unsupported(
        "Windows daemon clients (VPN daemon pipe, LocalAPI, WFP verifier) are not wired yet; \
         refusing to start (no daemon was touched)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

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
