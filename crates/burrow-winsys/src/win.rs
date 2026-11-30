#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_QUERY,
    TokenGroups, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::{PIPE_CLIENT_ACCESS, local_pipe_name, trusted_owner};

/// `SE_GROUP_ENABLED` (winnt.h).
const SE_GROUP_ENABLED: u32 = 0x4;
/// `SE_GROUP_USE_FOR_DENY_ONLY` (winnt.h).
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

/// Identity of a pipe client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Client process id (logging only).
    pub pid: u32,
    /// String SID of the connection token's user.
    pub user_sid: String,
    /// The connection token is LocalSystem or has the Administrators group
    /// *enabled* (i.e. elevated; a filtered UAC token does not count).
    pub privileged: bool,
}

/// Owns a `LocalAlloc`ed block (security descriptor or string).
pub(crate) struct LocalSd(pub(crate) PSECURITY_DESCRIPTOR);
impl Drop for LocalSd {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an API documented to allocate with
        // LocalAlloc; it is freed exactly once here.
        unsafe { LocalFree(self.0) };
    }
}

/// Owns a kernel handle.
pub(crate) struct OwnedHandle(pub(crate) HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is a valid handle we opened and own; closed once.
        unsafe { CloseHandle(self.0) };
    }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Creates one instance of the named pipe `name` with the security
/// descriptor given as SDDL, rejecting remote clients. `first` sets
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` so a pre-existing (squatted) pipe of the
/// same name makes this fail instead of joining someone else's pipe.
/// `max_instances` (1..=254, fixed by the first instance) must exceed the
/// number of connections served at once, or no instance is left listening.
pub fn create_pipe(
    name: &str,
    sddl: &str,
    first: bool,
    max_instances: usize,
) -> io::Result<NamedPipeServer> {
    // tokio panics outside this range.
    if !(1..255).contains(&max_instances) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_instances must be 1..=254",
        ));
    }
    let sddl_w = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_w` is a NUL-terminated UTF-16 string alive for the call;
    // `sd` is a valid out-pointer; the size out-pointer may be null.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let sd = LocalSd(sd);
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
            .map_err(io::Error::other)?,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mut opts = ServerOptions::new();
    opts.reject_remote_clients(true)
        .first_pipe_instance(first)
        .max_instances(max_instances);
    // SAFETY: `attrs` is a fully initialised SECURITY_ATTRIBUTES whose
    // descriptor (`sd`) stays alive until after the call returns;
    // CreateNamedPipeW copies the descriptor into the kernel object.
    let server = unsafe {
        opts.create_with_security_attributes_raw(name, (&raw mut attrs).cast::<c_void>())
    };
    drop(sd);
    server
}

fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut len = u32::try_from(buf.len()).map_err(io::Error::other)?;
    // SAFETY: `buf` is writable for `len` bytes; domain SID may be null for
    // the builtin/local SIDs requested here.
    let ok =
        unsafe { CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

fn token_info(token: HANDLE, class: i32) -> io::Result<Vec<usize>> {
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer of length 0 is documented usage.
    unsafe { GetTokenInformation(token, class, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    // usize-aligned buffer: the returned structures contain pointers.
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    // SAFETY: `buf` is writable and at least `needed` bytes long.
    let ok =
        unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), needed, &mut needed) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// Process id of the client end of `pipe`. For logging only: it is the
/// process that *opened* the connection, which may have exited and had its
/// id reused, so it must never decide a role.
pub fn client_pid(pipe: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: the raw handle belongs to `pipe`, which outlives the call.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// The security token of the connection on `pipe`, obtained by
/// impersonating it on the current thread and reverting before returning.
///
/// Aborts the process if the thread cannot revert: continuing to run service
/// code under a client's identity is never acceptable.
fn connection_token(pipe: &NamedPipeServer) -> io::Result<OwnedHandle> {
    // SAFETY: the raw handle belongs to `pipe`, which outlives the call.
    // Everything from here to RevertToSelf is synchronous, so it stays on
    // this thread.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentThread returns a pseudo handle; `token` is a valid
    // out-pointer. OpenAsSelf (1) checks access as the service, which is
    // required with an identification-level client token.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let opened = if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(OwnedHandle(token))
    };
    // SAFETY: plain call that ends the impersonation started above.
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    opened
}

/// Whether this process runs as SYSTEM or with the Administrators group
/// enabled: the same test a pipe owner must pass to be trusted. Pipes this
/// process creates are then owned by a trusted principal, so tests that
/// need an untrusted server skip when this is true (elevated CI runners).
pub fn current_process_is_privileged() -> io::Result<bool> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a valid
    // out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_is_privileged(&OwnedHandle(token))
}

fn token_is_privileged(token: &OwnedHandle) -> io::Result<bool> {
    let system = well_known(WinLocalSystemSid)?;
    let admins = well_known(WinBuiltinAdministratorsSid)?;

    let user = token_info(token.0, TokenUser)?;
    // SAFETY: GetTokenInformation(TokenUser) filled `user` with a TOKEN_USER
    // whose first member is SID_AND_ATTRIBUTES; the buffer is aligned.
    let user_sid = unsafe { (*user.as_ptr().cast::<SID_AND_ATTRIBUTES>()).Sid };
    // SAFETY: both SIDs are valid for the duration of the call.
    if unsafe { EqualSid(user_sid, system.as_ptr() as *mut c_void) } != 0 {
        return Ok(true);
    }

    let groups = token_info(token.0, TokenGroups)?;
    // SAFETY: the buffer holds a TOKEN_GROUPS: a u32 count followed (at
    // pointer alignment) by `count` SID_AND_ATTRIBUTES entries, all within
    // the `needed` bytes GetTokenInformation wrote.
    Ok(unsafe {
        let base = groups.as_ptr().cast::<u8>();
        let count = *base.cast::<u32>() as usize;
        let first = base
            .add(std::mem::size_of::<usize>())
            .cast::<SID_AND_ATTRIBUTES>();
        (0..count).any(|i| {
            let g = &*first.add(i);
            g.Attributes & SE_GROUP_ENABLED != 0
                && g.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
                && EqualSid(g.Sid, admins.as_ptr() as *mut c_void) != 0
        })
    })
}

pub(crate) fn token_user_sid(token: &OwnedHandle) -> io::Result<String> {
    let user = token_info(token.0, TokenUser)?;
    // SAFETY: GetTokenInformation(TokenUser) filled `user` with a TOKEN_USER
    // whose first member is SID_AND_ATTRIBUTES; the buffer is aligned.
    let sid = unsafe { (*user.as_ptr().cast::<SID_AND_ATTRIBUTES>()).Sid };
    sid_to_string(sid)
}

pub(crate) fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: the SID is valid for this call and `text` is a valid out-pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let text_owner = LocalSd(text.cast());
    // SAFETY: ConvertSidToStringSidW returned a NUL-terminated UTF-16 string
    // which `text_owner` keeps alive; reading stops at the terminator.
    let out = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    };
    drop(text_owner);
    Ok(out)
}

/// Identifies the client connected to `pipe` from the connection's own
/// token. Windows only allows this after the server has read data from the
/// pipe, so call it once the first bytes have arrived. Any error means the
/// connection must be dropped.
pub fn client_identity(pipe: &NamedPipeServer) -> io::Result<ClientIdentity> {
    let pid = client_pid(pipe)?;
    let token = connection_token(pipe)?;
    let privileged = token_is_privileged(&token)?;
    let user_sid = token_user_sid(&token)?;
    Ok(ClientIdentity {
        pid,
        user_sid,
        privileged,
    })
}

/// Opens the client end of the local pipe `name` with exactly
/// [`PIPE_CLIENT_ACCESS`], at identification impersonation level.
///
/// This does **not** check who serves the pipe: use [`open_pipe_verified`],
/// which does so before anything can be sent.
pub fn open_pipe(name: &str) -> io::Result<NamedPipeClient> {
    if !local_pipe_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a local named pipe path",
        ));
    }
    open_path(name)
}

pub(crate) fn open_path(name: &str) -> io::Result<NamedPipeClient> {
    let wide_name = wide(name);
    // SAFETY: `wide_name` is NUL-terminated and alive for the call; the
    // security attributes and template handle may be null.
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            PIPE_CLIENT_ACCESS,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid, exclusively owned pipe handle opened with
    // FILE_FLAG_OVERLAPPED; ownership moves into the tokio object (which
    // closes it, also on failure).
    unsafe { NamedPipeClient::from_raw_handle(handle) }
}

/// String SID of the owner of the pipe object behind `pipe`.
pub fn pipe_owner_sid(pipe: &NamedPipeClient) -> io::Result<String> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the raw handle belongs to `pipe`; `owner` and `sd` are valid
    // out-pointers and the unrequested ones may be null.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).map_err(io::Error::other)?,
        ));
    }
    // `owner` points into `sd`, which stays alive until the end of scope.
    let _sd = LocalSd(sd);
    if owner.is_null() {
        return Err(io::Error::other("pipe has no owner"));
    }
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `owner` is a valid SID; `text` is a valid out-pointer.
    if unsafe { ConvertSidToStringSidW(owner, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let text_owner = LocalSd(text.cast());
    // SAFETY: ConvertSidToStringSidW returned a NUL-terminated UTF-16 string
    // which `text_owner` keeps alive; reading stops at the terminator.
    let sid = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    };
    drop(text_owner);
    Ok(sid)
}

/// Opens `name` and returns it only if the pipe is owned by `SYSTEM` or
/// `Administrators`. Nothing is written to the pipe. Every failure,
/// including not being able to read the owner, is an error.
pub fn open_pipe_verified(name: &str) -> io::Result<NamedPipeClient> {
    let client = open_pipe(name)?;
    let owner = pipe_owner_sid(&client)?;
    if !trusted_owner(&owner) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to talk to {name}: the pipe is owned by {owner}, not by a privileged Burrow service"
            ),
        ));
    }
    Ok(client)
}

pub(crate) fn require_owner(
    client: NamedPipeClient,
    name: &str,
    allowed: impl FnOnce(&str) -> bool,
) -> io::Result<NamedPipeClient> {
    let owner = pipe_owner_sid(&client)?;
    if !allowed(&owner) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to talk to {name}: unexpected pipe owner {owner}"),
        ));
    }
    Ok(client)
}

/// Opens tailscaled's LocalAPI pipe (a fixed path, not caller-supplied) and
/// checks that a privileged process serves it.
pub fn open_tailscaled_pipe() -> io::Result<NamedPipeClient> {
    let name = crate::TAILSCALED_PIPE;
    require_owner(open_path(name)?, name, crate::trusted_owner)
}

/// Opens `name` and returns it only if the current user owns it.
pub fn open_pipe_owned_by_me(name: &str) -> io::Result<NamedPipeClient> {
    let me = current_user_sid()?;
    require_owner(open_pipe(name)?, name, |owner| owner == me)
}

fn process_token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a valid
    // out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(token))
}

/// String SID of the user this process runs as.
pub fn current_user_sid() -> io::Result<String> {
    let token = process_token()?;
    token_user_sid(&token)
}

/// Whether this process is elevated or LocalSystem.
pub fn current_process_privileged() -> io::Result<bool> {
    token_is_privileged(&process_token()?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn unique(tag: &str) -> String {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        format!(
            r"\\.\pipe\burrow-winsys-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }

    /// The test user owns the pipe; owner rights stand in for the service.
    const OWNER_ONLY: &str = "D:P(A;;GA;;;OW)";

    #[tokio::test]
    async fn unprivileged_server_is_refused_and_receives_nothing() {
        // Elevated, this process's pipes have a trusted owner (CI runners).
        if current_process_is_privileged().unwrap() {
            eprintln!("skipped: needs an unelevated process");
            return;
        }
        let name = unique("squat");
        let mut server = create_pipe(&name, OWNER_ONLY, true, 2).unwrap();
        let err = open_pipe_verified(&name).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        // The refused client may already be gone (an error here is fine).
        let _ = server.connect().await;
        let mut buf = [0u8; 16];
        assert!(matches!(server.read(&mut buf).await, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn unprivileged_creator_cannot_claim_the_production_owner() {
        // Not meaningful when the test itself runs as LocalSystem.
        let name = unique("owner");
        let sddl = format!("{}{OWNER_ONLY}", crate::PIPE_OWNER_SDDL);
        assert!(create_pipe(&name, &sddl, true, 2).is_err());
    }

    #[tokio::test]
    async fn client_rights_connect_but_cannot_create_instances() {
        let name = unique("dacl");
        let dacl = format!("D:P(A;;0x{PIPE_CLIENT_ACCESS:08x};;;IU)");
        let mut server = create_pipe(&name, &dacl, true, 4).unwrap();
        let err = create_pipe(&name, &dacl, false, 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let mut client = open_pipe(&name).unwrap();
        // The owner is this process: untrusted unless it runs elevated.
        assert_eq!(
            trusted_owner(&pipe_owner_sid(&client).unwrap()),
            current_process_is_privileged().unwrap()
        );
        server.connect().await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn identity_comes_from_the_connection_token() {
        let name = unique("ident");
        let mut server = create_pipe(&name, OWNER_ONLY, true, 2).unwrap();
        let mut client = open_pipe(&name).unwrap();
        server.connect().await.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        server.read_exact(&mut buf).await.unwrap();
        let identity = client_identity(&server).unwrap();
        assert_eq!(identity.pid, std::process::id());
        // Reverted: a second identification gives the same answer.
        assert_eq!(identity, client_identity(&server).unwrap());
    }

    #[tokio::test]
    async fn own_pipes_are_recognised_and_others_refused() {
        let me = current_user_sid().unwrap();
        assert!(me.starts_with("S-1-"), "{me}");
        let name = unique("mine");
        let _server = create_pipe(&name, &crate::user_pipe_sddl(&me), true, 2).unwrap();
        assert!(open_pipe_owned_by_me(&name).is_ok());
        // A privileged-owner requirement must still refuse it.
        let name = unique("mine2");
        let _server = create_pipe(&name, &crate::user_pipe_sddl(&me), true, 2).unwrap();
        assert!(open_pipe_verified(&name).is_err());
    }

    #[test]
    fn non_local_paths_are_not_opened() {
        let err = open_pipe(r"\\host\pipe\burrow-service").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
