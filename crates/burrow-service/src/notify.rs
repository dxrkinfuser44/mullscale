//! Minimal systemd `sd_notify` (no libsystemd): sends a datagram to
//! `$NOTIFY_SOCKET` (path or Linux abstract socket starting with `@`).

use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// Sends `state` (e.g. `"READY=1"`). Returns whether a notification socket
/// was configured and the send succeeded.
pub fn notify(state: &str) -> bool {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    let bytes = path.as_bytes();
    let res = match bytes.split_first() {
        Some((b'@', name)) => SocketAddr::from_abstract_name(name)
            .and_then(|addr| sock.send_to_addr(state.as_bytes(), &addr)),
        Some((b'/', _)) => sock.send_to(state.as_bytes(), &path),
        _ => return false,
    };
    if let Err(e) = &res {
        tracing::warn!(error = %e, "sd_notify failed");
    }
    res.is_ok()
}

/// `READY=1`.
pub fn ready() -> bool {
    notify("READY=1\nSTATUS=burrow-service ready")
}

/// `STOPPING=1`.
pub fn stopping() -> bool {
    notify("STOPPING=1")
}
