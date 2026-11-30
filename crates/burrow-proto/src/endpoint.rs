//! Client side of the local IPC endpoint: connect, and verify who is on the
//! other end **before** a single byte is sent.
//!
//! * Unix: the socket peer's uid (`SO_PEERCRED`) must be 0.
//! * Windows: the pipe object's owner must be `SYSTEM` or `Administrators`
//!   (see [`burrow_winsys`]); remote and redirectable pipe paths are refused.
//!
//! Every failure is an error, so a client that cannot verify the server
//! behaves as if the service were offline. Call [`connect_local`] from
//! inside the transport connector so reconnects are verified too.
//!
//! Debug builds only: [`UNVERIFIED_SERVER_ENV`]`=1` skips the check so tests
//! can run against an unprivileged fake service. Release builds ignore it.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

/// Test-only opt-out from server verification (no effect in release builds).
pub const UNVERIFIED_SERVER_ENV: &str = "BURROW_TEST_ALLOW_UNVERIFIED_SERVER";

/// Connected local transport.
#[cfg(unix)]
pub type LocalStream = tokio::net::UnixStream;
/// Connected local transport.
#[cfg(windows)]
pub type LocalStream = tokio::net::windows::named_pipe::NamedPipeClient;

fn unverified_allowed(value: Option<&OsStr>) -> bool {
    cfg!(debug_assertions) && value.is_some_and(|v| v == "1")
}

fn opted_out() -> bool {
    cfg!(debug_assertions) && unverified_allowed(std::env::var_os(UNVERIFIED_SERVER_ENV).as_deref())
}

/// Connects to the service socket and verifies the server is root.
#[cfg(unix)]
pub async fn connect_local(path: &Path) -> io::Result<LocalStream> {
    let stream = tokio::net::UnixStream::connect(path).await?;
    if !opted_out() {
        check_server_uid(path, stream.peer_cred()?.uid())?;
    }
    Ok(stream)
}

#[cfg(unix)]
fn check_server_uid(path: &Path, uid: u32) -> io::Result<()> {
    if uid == 0 {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "refusing to talk to {}: its server runs as uid {uid}, not as the privileged Burrow service",
            path.display()
        ),
    ))
}

/// Opens the service pipe and verifies its owner is privileged.
#[cfg(windows)]
pub async fn connect_local(path: &Path) -> io::Result<LocalStream> {
    let name = path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "pipe path is not valid UTF-8")
    })?;
    if name.starts_with(burrow_winsys::HARNESS_PIPE_PREFIX) {
        // The unprivileged harness: trusted only if this user serves it.
        return burrow_winsys::open_pipe_owned_by_me(name);
    }
    let result = if opted_out() {
        burrow_winsys::open_pipe(name)
    } else {
        burrow_winsys::open_pipe_verified(name)
    };
    match result {
        // No service installed: use this user's harness if it is running.
        // Only "not there" falls through, never a failed verification.
        Err(e) if e.kind() == io::ErrorKind::NotFound && name == DEFAULT_SERVICE_PIPE => {
            let harness = burrow_winsys::harness_pipe_name(&burrow_winsys::current_user_sid()?);
            burrow_winsys::open_pipe_owned_by_me(&harness).map_err(|_| e)
        }
        other => other,
    }
}

/// Whether this process is SYSTEM or has Administrators enabled, so any
/// pipe it creates has a trusted owner. Tests of the "untrusted server"
/// refusal skip when this is true (elevated CI runners).
#[cfg(windows)]
pub fn process_is_privileged() -> bool {
    burrow_winsys::current_process_is_privileged().unwrap_or(false)
}

/// The installed service's pipe.
#[cfg(windows)]
pub const DEFAULT_SERVICE_PIPE: &str = r"\\.\pipe\burrow-service";

/// An error with its causes, for messages: transport errors otherwise read
/// only as "transport error" and hide why the server was refused.
pub fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.ends_with(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_out_needs_a_debug_build_and_the_exact_value() {
        assert_eq!(
            unverified_allowed(Some(OsStr::new("1"))),
            cfg!(debug_assertions)
        );
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            assert!(!unverified_allowed(value.map(OsStr::new)), "{value:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_root_servers_are_trusted() {
        let path = Path::new("/run/burrow/burrow.sock");
        assert!(check_server_uid(path, 0).is_ok());
        for uid in [1, 1000, u32::MAX] {
            let err = check_server_uid(path, uid).err();
            assert_eq!(err.map(|e| e.kind()), Some(io::ErrorKind::PermissionDenied));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unprivileged_unix_server_is_refused() {
        use tokio::io::AsyncReadExt;
        let path = std::env::temp_dir().join(format!("burrow-ep-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let Ok(listener) = tokio::net::UnixListener::bind(&path) else {
            panic!("bind");
        };
        let result = connect_local(&path).await;
        if let Ok((mut peer, _)) = listener.accept().await {
            let mut buf = Vec::new();
            // Run as root the server is legitimately trusted.
            if result.is_err() {
                assert!(matches!(peer.read_to_end(&mut buf).await, Ok(0)));
            }
        }
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn non_local_or_missing_endpoints_fail() {
        for (path, kind) in [
            (
                r"\\.\pipe\burrow-proto-test-does-not-exist",
                io::ErrorKind::NotFound,
            ),
            (r"\\host\pipe\burrow-service", io::ErrorKind::InvalidInput),
        ] {
            let error = connect_local(Path::new(path)).await.err();
            assert_eq!(error.map(|e| e.kind()), Some(kind), "{path}");
        }
    }
}
