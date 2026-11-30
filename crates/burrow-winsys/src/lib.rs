//! Minimal Windows FFI shim for `burrow-service` and its clients.
//!
//! The rest of the workspace forbids `unsafe`. What Burrow needs on Windows
//! with no safe wrapper in the dependency tree:
//!
//! 1. creating the `burrow-service` named pipe with an explicit owner and
//!    DACL (tokio only exposes `create_with_security_attributes_raw`),
//! 2. identifying the peer of an accepted connection from the
//!    *connection's* token (`ImpersonateNamedPipeClient`), and
//! 3. for clients, opening the pipe with only the rights the DACL grants and
//!    reading the pipe object's owner before any byte is sent.
//!
//! All are confined here, behind safe functions with narrow signatures.
//! Every `unsafe` block carries a `// SAFETY:` comment. On non-Windows
//! targets this crate holds only the pure policy helpers below.

#![cfg_attr(not(windows), forbid(unsafe_code))]

#[cfg(windows)]
mod owned;
#[cfg(windows)]
mod smbios;
#[cfg(windows)]
mod svc;
#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use owned::{
    ADMIN_PIPE_PREFIX, CREATE_SUSPENDED, KillOnCloseJob, WfpFilterSummary, admin_pipe_name,
    dir_owner_acceptable, interface_by_alias, interface_index_by_alias, open_admin_pipe,
    pipe_server_pid, process_user_sid, protect_dir, wfp_provider_filters,
};
#[cfg(windows)]
pub use smbios::{MAX_RAW_SMBIOS_BYTES, RawSmbiosData, parse_raw_smbios_header, read_raw_smbios};
#[cfg(windows)]
pub use svc::run_dispatcher;
#[cfg(windows)]
pub use win::*;

/// The rights a pipe client needs: `FILE_GENERIC_READ`, `FILE_WRITE_DATA`,
/// `FILE_WRITE_EA` and `FILE_WRITE_ATTRIBUTES`.
///
/// This is deliberately **not** `GENERIC_WRITE`: on a pipe that includes
/// `FILE_APPEND_DATA`, which is `FILE_CREATE_PIPE_INSTANCE`. Anyone holding
/// it could add their own instance of the pipe, which shares the genuine
/// owner and so would pass the clients' owner check.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_019B;

/// SDDL owner of the production pipe: `LocalSystem`. Clients require the
/// owner to be `SYSTEM` or `Administrators` (see [`trusted_owner`]); only
/// a privileged creator can set such an owner.
pub const PIPE_OWNER_SDDL: &str = "O:SY";

/// DACL of the API pipe.
///
/// * `D:P`: protected DACL (no inheritance from the namespace).
/// * Deny `NU` (network logon) everything, as defence in depth on top of
///   `PIPE_REJECT_REMOTE_CLIENTS`.
/// * `SY` (LocalSystem) and `BA` (Administrators) full control.
/// * With `public_read`, `IU` (interactive users) get
///   [`PIPE_CLIENT_ACCESS`] only: enough to *connect*, not to create an
///   instance. What they may call is decided per connection and per RPC.
pub fn pipe_dacl_sddl(public_read: bool) -> String {
    let mut s = String::from("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)");
    if public_read {
        s.push_str(&format!("(A;;0x{PIPE_CLIENT_ACCESS:08x};;;IU)"));
    }
    s
}

/// Owner plus DACL for the production API pipe.
pub fn pipe_sddl(public_read: bool) -> String {
    format!("{PIPE_OWNER_SDDL}{}", pipe_dacl_sddl(public_read))
}

/// Owner the API pipe can be given by a process running as `user_sid`:
/// `LocalSystem` for the SCM service, `Administrators` otherwise. An
/// elevated administrator (`burrow-service run`) may not assign SYSTEM as
/// owner (ERROR_INVALID_OWNER, 1307), only its own Administrators group.
/// Both pass the clients' [`trusted_owner`] check, so the trust boundary is
/// unchanged: only SYSTEM or an administrator can create the pipe.
pub fn pipe_owner_sddl_for(user_sid: &str) -> &'static str {
    if user_sid == "S-1-5-18" {
        PIPE_OWNER_SDDL
    } else {
        "O:BA"
    }
}

/// [`pipe_sddl`] with the owner from [`pipe_owner_sddl_for`].
pub fn pipe_sddl_for(user_sid: &str, public_read: bool) -> String {
    format!(
        "{}{}",
        pipe_owner_sddl_for(user_sid),
        pipe_dacl_sddl(public_read)
    )
}

/// Whether a pipe owned by `sid` (string form) may be treated as the real
/// service: `LocalSystem` or the builtin `Administrators` group.
pub fn trusted_owner(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-32-544")
}

/// Prefix of the per-user harness pipe. A pipe under this name is trusted by
/// clients only if the connecting user owns it.
pub const HARNESS_PIPE_PREFIX: &str = r"\\.\pipe\burrow-harness-";

/// Where tailscaled serves its LocalAPI. Only administrators can create pipes
/// under `ProtectedPrefix\Administrators`.
pub const TAILSCALED_PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled";

/// Where Burrow's own tailscaled (`burrow-tailnetd`) serves its LocalAPI
/// (`docs/design/side-by-side.md` §2.2).
pub const BURROW_TAILNETD_PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\Burrow\tailnetd";

/// The harness pipe of the user with string SID `sid`.
pub fn harness_pipe_name(sid: &str) -> String {
    format!("{HARNESS_PIPE_PREFIX}{sid}")
}

/// Owner and DACL of a pipe only the user `sid` may open or serve.
pub fn user_pipe_sddl(sid: &str) -> String {
    format!("O:{sid}D:P(A;;GA;;;{sid})")
}

/// Whether `name` is a pipe on this machine in the plain `\\.\pipe\<leaf>`
/// form. Anything else (a remote host, or a path that Win32 normalisation
/// could redirect) is refused by clients.
pub fn local_pipe_name(name: &str) -> bool {
    const PREFIX: &str = r"\\.\pipe\";
    let name = name.replace('/', r"\");
    let Some((prefix, leaf)) = name.split_at_checked(PREFIX.len()) else {
        return false;
    };
    prefix.eq_ignore_ascii_case(PREFIX)
        && !leaf.is_empty()
        && !leaf.contains('\\')
        && !leaf.contains('\0')
        && leaf != "."
        && leaf != ".."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_shapes() {
        let s = pipe_sddl(false);
        assert!(s.starts_with("O:SYD:P(D;;GA;;;NU)"));
        assert!(!s.contains(";;;IU)"));
        assert!(!s.contains(";;;WD)"), "never grant Everyone");
        let public = pipe_sddl(true);
        assert!(public.ends_with("(A;;0x0012019b;;;IU)"));
        assert!(!public.contains("GW"), "GW includes create-instance");
        // FILE_CREATE_PIPE_INSTANCE == FILE_APPEND_DATA == 0x4.
        assert_eq!(PIPE_CLIENT_ACCESS & 0x4, 0);
        assert!(pipe_sddl_for("S-1-5-18", false).starts_with("O:SYD:P"));
        let admin = pipe_sddl_for("S-1-5-21-1-2-3-500", true);
        assert!(admin.starts_with("O:BAD:P(D;;GA;;;NU)"));
        assert!(admin.ends_with("(A;;0x0012019b;;;IU)"));
    }

    #[test]
    fn fixed_pipe_paths_are_local_pipes() {
        assert!(local_pipe_name(&harness_pipe_name("S-1-5-21-1-2-3-1001")));
        assert!(TAILSCALED_PIPE.starts_with(r"\\.\pipe\ProtectedPrefix\Administrators\"));
    }

    #[test]
    fn owner_and_name_checks() {
        assert!(trusted_owner("S-1-5-18"));
        assert!(trusted_owner("S-1-5-32-544"));
        for sid in ["S-1-5-21-1-2-3-1001", "S-1-5-19", "S-1-5-20", "S-1-1-0", ""] {
            assert!(!trusted_owner(sid), "{sid}");
        }
        assert!(local_pipe_name(r"\\.\pipe\burrow-service"));
        assert!(local_pipe_name("//./pipe/burrow-service"));
        for bad in [
            r"\\server\pipe\burrow-service",
            r"\\.\pipe\",
            r"\\.\pipe\..",
            r"\\.\pipe\..\UNC\host\pipe\x",
            r"\\?\pipe\x",
            "burrow-service",
            r"C:\x",
            "",
        ] {
            assert!(!local_pipe_name(bad), "{bad}");
        }
    }
}
