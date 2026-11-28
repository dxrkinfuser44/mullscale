#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, TOKEN_QUERY, TokenGroups, TokenUser, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// `SE_GROUP_ENABLED` (winnt.h).
const SE_GROUP_ENABLED: u32 = 0x4;
/// `SE_GROUP_USE_FOR_DENY_ONLY` (winnt.h).
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

/// Identity of a pipe client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Client process id.
    pub pid: u32,
    /// The client token is LocalSystem or has the Administrators group
    /// *enabled* (i.e. elevated; a filtered UAC token does not count).
    pub privileged: bool,
}

/// Owns a `LocalAlloc`ed security descriptor.
struct LocalSd(PSECURITY_DESCRIPTOR);
impl Drop for LocalSd {
    fn drop(&mut self) {
        // SAFETY: the pointer came from
        // ConvertStringSecurityDescriptorToSecurityDescriptorW, which
        // allocates with LocalAlloc; it is freed exactly once here.
        unsafe { LocalFree(self.0) };
    }
}

/// Owns a kernel handle.
struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is a valid handle we opened and own; closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Creates one instance of the named pipe `name` with the DACL given as
/// SDDL, rejecting remote clients. `first` sets
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` so a pre-existing (squatted) pipe of the
/// same name makes this fail instead of joining someone else's pipe.
pub fn create_pipe(name: &str, sddl: &str, first: bool) -> io::Result<NamedPipeServer> {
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
        .max_instances(64);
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

/// Identifies the client connected to `pipe`.
///
/// PID reuse: the pid is read while we hold the connected pipe handle. If
/// the client exits before the token is opened, its connection is dead and
/// any role computed for it is never used; a mismatch therefore cannot
/// grant a live unprivileged connection a privileged role.
pub fn client_identity(pipe: &NamedPipeServer) -> io::Result<ClientIdentity> {
    let mut pid = 0u32;
    // SAFETY: the raw handle belongs to `pipe`, which outlives the call.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain call; the returned handle is checked and then owned.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = OwnedHandle(process);
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is a valid handle; `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle(token);

    let system = well_known(WinLocalSystemSid)?;
    let admins = well_known(WinBuiltinAdministratorsSid)?;

    let user = token_info(token.0, TokenUser)?;
    // SAFETY: GetTokenInformation(TokenUser) filled `user` with a TOKEN_USER
    // whose first member is SID_AND_ATTRIBUTES; the buffer is aligned.
    let user_sid = unsafe { (*user.as_ptr().cast::<SID_AND_ATTRIBUTES>()).Sid };
    // SAFETY: both SIDs are valid for the duration of the call.
    if unsafe { EqualSid(user_sid, system.as_ptr() as *mut c_void) } != 0 {
        return Ok(ClientIdentity {
            pid,
            privileged: true,
        });
    }

    let groups = token_info(token.0, TokenGroups)?;
    // SAFETY: the buffer holds a TOKEN_GROUPS: a u32 count followed (at
    // pointer alignment) by `count` SID_AND_ATTRIBUTES entries, all within
    // the `needed` bytes GetTokenInformation wrote.
    let privileged = unsafe {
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
    };
    Ok(ClientIdentity { pid, privileged })
}
