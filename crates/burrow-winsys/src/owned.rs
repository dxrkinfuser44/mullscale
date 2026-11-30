//! FFI for the Windows owned backend: identifying the process behind a
//! pipe, keeping a child process tied to the service, and read-only checks of
//! the firewall (WFP) and network interfaces.
//!
//! Everything here only *reads* system state, except [`KillOnCloseJob`],
//! which only affects processes Burrow itself assigns to it.

#![allow(unsafe_code)]

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWPM_FILTER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::core::GUID;

use crate::win::{LocalSd, OwnedHandle, open_path, require_owner, token_user_sid, wide};

/// Makes the existing directory `dir` private: a protected DACL (nothing
/// inherited from `%ProgramData%`, which lets every user read) granting full
/// control to `SYSTEM`, `Administrators` and the user this process runs as,
/// inherited by everything inside. Refuses reparse points (symlinks,
/// junctions) so the DACL cannot be redirected onto another path.
pub fn protect_dir(dir: &std::path::Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let not_plain = |m: &std::fs::Metadata| {
        !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    if not_plain(&std::fs::symlink_metadata(dir)?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a plain directory (reparse point or file)",
        ));
    }
    let me = crate::current_user_sid()?;
    let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})");
    let sddl_w = wide(&sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_w` is NUL-terminated and alive for the call; `sd` is a
    // valid out-pointer; the size out-pointer may be null.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sd = LocalSd(sd);
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd.0` is a valid descriptor; the out-pointers are valid; the
    // returned ACL points into `sd`, which outlives its use below.
    if unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) } == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(io::Error::other("SDDL produced no DACL"));
    }
    let path_w: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `path_w` is NUL-terminated and alive; `dacl` is valid (see
    // above); owner, group and SACL are not changed (null).
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    drop(sd);
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    // Re-checked: a swap between the two checks would have been refused by
    // the DACL write (which does not follow a reparse point it did not see)
    // or is caught here.
    if not_plain(&std::fs::symlink_metadata(dir)?) {
        return Err(io::Error::other("directory changed while being protected"));
    }
    Ok(())
}

/// Prefix of pipes only administrators (and SYSTEM) can create.
pub const ADMIN_PIPE_PREFIX: &str = r"\\.\pipe\ProtectedPrefix\Administrators\";

/// Process id of the server end of `pipe`.
pub fn pipe_server_pid(pipe: &NamedPipeClient) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    let mut pid = 0u32;
    // SAFETY: the raw handle belongs to `pipe` and stays valid for the call;
    // `pid` is a valid out-pointer.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// String SID of the user the process `pid` runs as.
pub fn process_user_sid(pid: u32) -> io::Result<String> {
    // SAFETY: plain call; a null return is handled below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = OwnedHandle(process);
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process.0` is a valid process handle we own; `token` is a
    // valid out-pointer.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_user_sid(&OwnedHandle(token))
}

/// Whether `name` is a pipe under [`ADMIN_PIPE_PREFIX`] with a plain,
/// non-empty relative path (no `.`/`..` segments, no empty segments).
pub fn admin_pipe_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(ADMIN_PIPE_PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains('/')
        && !rest.contains('\0')
        && rest
            .split('\\')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Opens a pipe under [`ADMIN_PIPE_PREFIX`] and returns it only if a
/// privileged account owns the pipe object. Nothing is written.
pub fn open_admin_pipe(name: &str) -> io::Result<NamedPipeClient> {
    if !admin_pipe_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a pipe under ProtectedPrefix\\Administrators",
        ));
    }
    require_owner(open_path(name)?, name, crate::trusted_owner)
}

/// A job object that kills every process assigned to it when the last handle
/// to it closes, i.e. when this value is dropped or the service dies.
#[derive(Debug)]
pub struct KillOnCloseJob(JobHandle);

#[derive(Debug)]
struct JobHandle(OwnedHandle);

impl std::fmt::Debug for OwnedHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedHandle")
    }
}

// SAFETY: a job handle is a process-wide kernel handle; the job APIs used on
// it are thread-safe.
unsafe impl Send for JobHandle {}
// SAFETY: as above; no interior state besides the kernel object.
unsafe impl Sync for JobHandle {}

impl KillOnCloseJob {
    /// Creates an unnamed job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn new() -> io::Result<Self> {
        // SAFETY: null attributes and name create a private, unnamed job.
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle(job);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(io::Error::other)?;
        // SAFETY: `job.0` is a valid job handle; `info` is a properly sized
        // and initialised JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(JobHandle(job)))
    }

    /// Assigns the (running) child process to the job.
    pub fn assign(&self, child: &tokio::process::Child) -> io::Result<()> {
        let Some(process) = child.raw_handle() else {
            return Err(io::Error::other("child process has already been reaped"));
        };
        // SAFETY: both handles are valid: the job is owned by `self` and the
        // process handle is owned by `child`, which outlives this call.
        if unsafe { AssignProcessToJobObject(self.0.0.0, process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// What [`wfp_provider_filters`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WfpFilterSummary {
    /// Filters whose provider is the requested one.
    pub total: usize,
    /// Of those, filters with a (terminating) block action.
    pub blocking: usize,
}

struct Engine(HANDLE);
impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct FilterEnum<'a>(&'a Engine, HANDLE);
impl Drop for FilterEnum<'_> {
    fn drop(&mut self) {
        // SAFETY: the enum handle came from FwpmFilterCreateEnumHandle0 on
        // this engine, which is still open; destroyed once.
        unsafe { FwpmFilterDestroyEnumHandle0(self.0.0, self.1) };
    }
}

fn wfp_result(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ))
    }
}

/// Counts the WFP filters owned by `provider` (a GUID as `u128`, in the
/// usual `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` order). Read-only: opens a
/// dynamic engine session, enumerates, closes. Needs administrator rights.
pub fn wfp_provider_filters(provider: u128) -> io::Result<WfpFilterSummary> {
    let wanted = GUID::from_u128(provider);
    let mut engine: HANDLE = ptr::null_mut();
    // SAFETY: null server name = local engine; null identity and session are
    // allowed; `engine` is a valid out-pointer.
    wfp_result(unsafe {
        FwpmEngineOpen0(
            ptr::null(),
            RPC_C_AUTHN_WINNT,
            ptr::null(),
            ptr::null(),
            &mut engine,
        )
    })?;
    let engine = Engine(engine);
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: the engine is open; a null template enumerates every filter.
    wfp_result(unsafe { FwpmFilterCreateEnumHandle0(engine.0, ptr::null(), &mut handle) })?;
    let filters = FilterEnum(&engine, handle);
    let mut summary = WfpFilterSummary::default();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: valid engine and enum handles; out-pointers are valid.
        wfp_result(unsafe { FwpmFilterEnum0(engine.0, filters.1, 256, &mut entries, &mut count) })?;
        if entries.is_null() {
            break;
        }
        for i in 0..count as usize {
            // SAFETY: on success `entries` points to `count` valid filter
            // pointers, owned by WFP until FwpmFreeMemory0 below.
            let f = unsafe { &**entries.add(i) };
            // SAFETY: `providerKey` is either null or points to a GUID within
            // the same WFP allocation.
            let key = unsafe { f.providerKey.as_ref() };
            if key.is_some_and(|k| guid_eq(k, &wanted)) {
                summary.total += 1;
                if f.action.r#type == FWP_ACTION_BLOCK {
                    summary.blocking += 1;
                }
            }
        }
        let mut p = entries.cast::<std::ffi::c_void>();
        // SAFETY: `entries` was allocated by FwpmFilterEnum0; freed once.
        unsafe { FwpmFreeMemory0(&mut p) };
        if count < 256 {
            break;
        }
    }
    drop(filters);
    Ok(summary)
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Interface index of the network interface whose alias (the name shown in
/// "Network Connections") is `alias`, `None` if there is none.
pub fn interface_index_by_alias(alias: &str) -> io::Result<Option<u32>> {
    Ok(interface_by_alias(alias)?.map(|(index, _)| index))
}

/// `(interface index, LUID)` of the network interface whose alias is
/// `alias`, `None` if there is none. Read-only (IP helper table).
pub fn interface_by_alias(alias: &str) -> io::Result<Option<(u32, u64)>> {
    let wanted: Vec<u16> = alias.encode_utf16().collect();
    let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer.
    let status = unsafe { GetIfTable2(&mut table) };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    if table.is_null() {
        return Err(io::Error::other("GetIfTable2 returned no table"));
    }
    // SAFETY: GetIfTable2 returned a table of `NumEntries` rows laid out
    // contiguously from `Table`; it stays alive until FreeMibTable.
    let found = unsafe {
        let count = (*table).NumEntries as usize;
        let rows = (&raw const (*table).Table)
            .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2>();
        (0..count).find_map(|i| {
            let row = &*rows.add(i);
            let len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            (row.Alias[..len] == wanted[..])
                .then_some((row.InterfaceIndex, row.InterfaceLuid.Value))
        })
    };
    // SAFETY: allocated by GetIfTable2; freed once.
    unsafe { FreeMibTable(table.cast()) };
    Ok(found)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn admin_pipe_names() {
        assert!(admin_pipe_name(
            r"\\.\pipe\ProtectedPrefix\Administrators\Burrow\tailnetd"
        ));
        assert!(admin_pipe_name(crate::TAILSCALED_PIPE));
        for bad in [
            r"\\.\pipe\ProtectedPrefix\Administrators\",
            r"\\.\pipe\ProtectedPrefix\Administrators\..\x",
            r"\\.\pipe\ProtectedPrefix\Administrators\a\\b",
            r"\\.\pipe\ProtectedPrefix\Administrators\a/b",
            r"\\.\pipe\burrow-service",
            r"\\host\pipe\ProtectedPrefix\Administrators\x",
        ] {
            assert!(!admin_pipe_name(bad), "{bad}");
        }
        assert_eq!(
            open_admin_pipe(r"\\.\pipe\x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn protect_dir_refuses_files_and_protects_dirs() {
        let base =
            std::env::temp_dir().join(format!("burrow-winsys-protect-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        protect_dir(&base).unwrap();
        // Still usable by this user.
        std::fs::write(base.join("f"), b"x").unwrap();
        assert!(protect_dir(&base.join("f")).is_err());
        assert!(protect_dir(&base.join("missing")).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn job_object_is_created() {
        // Creating a job touches no other process.
        assert!(KillOnCloseJob::new().is_ok());
    }

    #[test]
    fn own_process_sid_matches_current_user() {
        assert_eq!(
            process_user_sid(std::process::id()).unwrap(),
            crate::current_user_sid().unwrap()
        );
    }

    #[test]
    fn missing_interface_alias_is_none() {
        assert_eq!(
            interface_index_by_alias("burrow-test-no-such-interface-7f3a").unwrap(),
            None
        );
    }
}
