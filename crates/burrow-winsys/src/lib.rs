//! Minimal Windows FFI shim for `burrow-service`.
//!
//! `burrow-service` forbids `unsafe`. Two things it needs on Windows have no
//! safe wrapper in the dependency tree:
//!
//! 1. creating the `burrow.v1` named pipe with an explicit DACL (tokio only
//!    exposes `create_with_security_attributes_raw`, which is `unsafe`), and
//! 2. identifying the process on the other end of an accepted pipe
//!    connection (`GetNamedPipeClientProcessId` + its token).
//!
//! Both are confined here, behind safe functions with narrow signatures.
//! Every `unsafe` block carries a `// SAFETY:` comment. On non-Windows
//! targets this crate is empty.

#![cfg_attr(not(windows), forbid(unsafe_code))]

#[cfg(windows)]
mod svc;
#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use svc::run_dispatcher;
#[cfg(windows)]
pub use win::*;

/// SDDL for the API pipe.
///
/// * `D:P` — protected DACL (no inheritance from the namespace).
/// * Deny `NU` (network logon) everything — defence in depth on top of
///   `PIPE_REJECT_REMOTE_CLIENTS`.
/// * `SY` (LocalSystem) and `BA` (Administrators) full control.
/// * With `public_read`, `IU` (interactive users) read/write — needed to
///   *connect*; what they may call is decided per connection and per RPC
///   (read-only role).
pub fn pipe_sddl(public_read: bool) -> String {
    let mut s = String::from("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)");
    if public_read {
        s.push_str("(A;;GRGW;;;IU)");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_shapes() {
        let s = pipe_sddl(false);
        assert!(s.starts_with("D:P(D;;GA;;;NU)"));
        assert!(!s.contains(";;;IU)"));
        assert!(!s.contains(";;;WD)"), "never grant Everyone");
        assert!(pipe_sddl(true).ends_with("(A;;GRGW;;;IU)"));
    }
}
