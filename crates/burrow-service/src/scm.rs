//! Read-only Service Control Manager queries (Windows).
//!
//! Used by the owned backend to identify the patched VPN daemon behind its
//! pipe and to observe (never control) the separately installed apps.

use std::io;
use std::path::{Path, PathBuf};

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// `ERROR_SERVICE_DOES_NOT_EXIST`.
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// String SID of `LocalSystem`.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// What the SCM says about a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmState {
    /// No such service.
    NotInstalled,
    /// Installed and stopped.
    Stopped,
    /// Running in process `pid` (`None` if the SCM reported no PID).
    Running {
        /// Service process id.
        pid: Option<u32>,
    },
    /// Starting, stopping, pausing, paused or continuing.
    Pending,
}

fn manager() -> Result<ServiceManager, windows_service::Error> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
}

fn not_installed(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST))
}

/// Current state of the service `name` (query rights only).
pub fn query(name: &str) -> Result<ScmState, String> {
    if !crate::runtime_windows::valid_service_name(name) {
        return Err(format!("invalid service name {name:?}"));
    }
    let manager = manager().map_err(|e| e.to_string())?;
    let svc = match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        Err(e) if not_installed(&e) => return Ok(ScmState::NotInstalled),
        Err(e) => return Err(e.to_string()),
    };
    let status = svc.query_status().map_err(|e| e.to_string())?;
    Ok(match status.current_state {
        ServiceState::Stopped => ScmState::Stopped,
        ServiceState::Running => ScmState::Running {
            pid: status.process_id,
        },
        _ => ScmState::Pending,
    })
}

/// Directory of the binary the service `name` runs, `None` if there is no
/// such service (query-config rights only).
pub fn binary_dir(name: &str) -> Result<Option<PathBuf>, String> {
    Ok(binary_path(name)?.and_then(|p| p.parent().map(Path::to_path_buf)))
}

/// The binary the service `name` runs, `None` if there is no such service
/// (query-config rights only).
pub fn binary_path(name: &str) -> Result<Option<PathBuf>, String> {
    if !crate::runtime_windows::valid_service_name(name) {
        return Err(format!("invalid service name {name:?}"));
    }
    let manager = manager().map_err(|e| e.to_string())?;
    let svc = match manager.open_service(name, ServiceAccess::QUERY_CONFIG) {
        Ok(s) => s,
        Err(e) if not_installed(&e) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let config = svc.query_config().map_err(|e| e.to_string())?;
    let line = config.executable_path.to_string_lossy().into_owned();
    binary_from_command_line(&line)
        .map(Some)
        .ok_or_else(|| format!("cannot parse the {name} service command line"))
}

/// The executable of an SCM command line: the quoted first token, or for an
/// unquoted line everything up to and including the first `.exe`.
pub fn binary_from_command_line(line: &str) -> Option<PathBuf> {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(PathBuf::from(&rest[..end])).filter(|p| !p.as_os_str().is_empty());
    }
    let lower = line.to_ascii_lowercase();
    let end = lower.find(".exe").map_or(line.len(), |i| i + 4);
    Some(PathBuf::from(&line[..end])).filter(|p| !p.as_os_str().is_empty())
}

/// Checks that `pipe` is served by the running service `service` itself:
/// the pipe's server process must be the service's SCM process and run as
/// `LocalSystem`. Any failure is an error (fail closed).
pub fn check_pipe_server(pipe: &NamedPipeClient, service: &str) -> io::Result<()> {
    let server = burrow_winsys::pipe_server_pid(pipe)?;
    let deny = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, why);
    match query(service).map_err(io::Error::other)? {
        ScmState::Running { pid: Some(pid) } if pid == server => {}
        other => {
            return Err(deny(format!(
                "pipe server {server} is not the {service} service ({other:?})"
            )));
        }
    }
    let sid = burrow_winsys::process_user_sid(server)?;
    if sid != LOCAL_SYSTEM_SID {
        return Err(deny(format!("{service} does not run as LocalSystem")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines() {
        let p = |s: &str| binary_from_command_line(s).map(|p| p.display().to_string());
        assert_eq!(
            p(r#""C:\Program Files\Tailscale\tailscaled.exe" -x"#).as_deref(),
            Some(r"C:\Program Files\Tailscale\tailscaled.exe")
        );
        assert_eq!(
            p(r"C:\Tools\svc.EXE --flag").as_deref(),
            Some(r"C:\Tools\svc.EXE")
        );
        assert_eq!(p(r#""unterminated"#), None);
        assert_eq!(p(r#""""#), None);
        assert_eq!(p(""), None);
    }

    #[test]
    fn invalid_names_are_not_queried() {
        assert!(query("a b").is_err());
        assert!(binary_dir("..").is_err());
    }
}
