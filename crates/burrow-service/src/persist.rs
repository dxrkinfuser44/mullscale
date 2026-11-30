//! Durable state: small JSON documents in the state directory, written
//! atomically (temp file + fsync + rename + directory fsync) with mode 0600
//! inside a 0700 directory.
//!
//! Loading is defensive: a document that is missing, unreadable, corrupt or
//! has unsafe permissions is ignored (and a corrupt one moved aside), and the
//! caller falls back to fail-closed defaults (Mode A, lockdown on, not
//! connected, no split-tunnel exclusions, no profiles).

#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Persisted orchestrator intent.
pub const INTENT_FILE: &str = "intent.json";
/// Persisted service settings.
pub const SETTINGS_FILE: &str = "settings.json";
/// Persisted network profiles.
pub const PROFILES_FILE: &str = "profiles.json";
/// Persisted split-tunnel rules (as drafts; re-validated on load).
pub const RULES_FILE: &str = "split_tunnel.json";
/// Persisted service-side device-share record (never holds an account number).
pub const DEVICE_SHARE_FILE: &str = "device-share.json";

/// Maximum size of a state document; larger files are treated as corrupt.
const MAX_DOC_BYTES: u64 = 4 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Persistence errors.
#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    /// I/O failure.
    #[error("{op} {path}: {source}")]
    Io {
        /// Operation.
        op: &'static str,
        /// Path.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// Serialization failure.
    #[error("serialize {0}: {1}")]
    Serialize(&'static str, serde_json::Error),
    /// The directory is unsafe (symlink, not a directory, wrong owner).
    #[error("unsafe state directory {0}: {1}")]
    UnsafeDir(PathBuf, &'static str),
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> PersistError + 'a {
    move |source| PersistError::Io {
        op,
        path: path.to_owned(),
        source,
    }
}

/// Creates `dir` (and parents) if needed and makes it private (0700 on
/// Unix). Refuses symlinks and, on Unix, directories not owned by the
/// effective user.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PersistError> {
    ensure_dir_mode(dir, 0o700)
}

/// Like [`ensure_private_dir`] with an explicit mode (e.g. 0750 for a run
/// directory shared with the operator group).
pub fn ensure_dir_mode(dir: &Path, mode: u32) -> Result<(), PersistError> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(PersistError::UnsafeDir(dir.to_owned(), "is a symlink"));
        }
        Ok(m) if !m.is_dir() => {
            return Err(PersistError::UnsafeDir(dir.to_owned(), "not a directory"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(io_err("create", dir))?;
        }
        Err(e) => return Err(io_err("stat", dir)(e)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = fs::symlink_metadata(dir).map_err(io_err("stat", dir))?;
        if m.uid() != nix::unistd::geteuid().as_raw() {
            return Err(PersistError::UnsafeDir(
                dir.to_owned(),
                "not owned by the service user",
            ));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).map_err(io_err("chmod", dir))?;
    }
    // Windows: a private directory gets a protected DACL (the defaults
    // under %ProgramData% let every user read).
    #[cfg(windows)]
    if mode & 0o077 == 0 {
        burrow_winsys::protect_dir(dir).map_err(io_err("protect", dir))?;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = mode;
    Ok(())
}

/// Prepares the directory that will hold a listening socket. A directory the
/// service creates gets 0755. An existing one is never chmodded (it may be
/// shared, e.g. `/run` or `/tmp`); instead it must be owned by the service
/// user and not writable by group or others, so nobody else can replace the
/// socket.
pub fn ensure_socket_parent(dir: &Path) -> Result<(), PersistError> {
    // Follows symlinks on purpose: `/var/run` is one.
    match fs::metadata(dir) {
        Ok(m) if !m.is_dir() => Err(PersistError::UnsafeDir(dir.to_owned(), "not a directory")),
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if m.uid() != nix::unistd::geteuid().as_raw() {
                    return Err(PersistError::UnsafeDir(
                        dir.to_owned(),
                        "not owned by the service user",
                    ));
                }
                if m.mode() & 0o022 != 0 {
                    return Err(PersistError::UnsafeDir(
                        dir.to_owned(),
                        "writable by group or others",
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = m;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => ensure_dir_mode(dir, 0o755),
        Err(e) => Err(io_err("stat", dir)(e)),
    }
}

/// Exclusive `flock` held for the life of the process; released by the kernel
/// when it exits. The descriptor is close-on-exec, so daemons the service
/// spawns do not keep it.
#[cfg(unix)]
#[derive(Debug)]
pub struct InstanceLock(#[allow(dead_code)] nix::fcntl::Flock<File>);

#[cfg(unix)]
impl InstanceLock {
    /// Takes the lock in `dir` (which must already exist and be ours).
    /// Fails without blocking if another instance holds it.
    pub fn acquire(dir: &Path) -> Result<Self, PersistError> {
        use nix::fcntl::{Flock, FlockArg};
        use std::os::unix::fs::OpenOptionsExt;
        let path = dir.join("burrow-service.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&path)
            .map_err(io_err("open", &path))?;
        Flock::lock(file, FlockArg::LockExclusiveNonblock)
            .map(Self)
            .map_err(|(_, e)| io_err("lock (is another burrow-service running?)", &path)(e.into()))
    }
}

/// Atomically replaces `path` with `bytes` (mode 0600 on Unix).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), PersistError> {
    let dir = path
        .parent()
        .ok_or_else(|| PersistError::UnsafeDir(path.to_owned(), "no parent directory"))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
        }
        let mut f = opts.open(&tmp).map_err(io_err("create", &tmp))?;
        f.write_all(bytes).map_err(io_err("write", &tmp))?;
        f.sync_all().map_err(io_err("fsync", &tmp))?;
        drop(f);
        fs::rename(&tmp, path).map_err(io_err("rename", path))?;
        #[cfg(unix)]
        {
            File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(io_err("fsync", dir))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Outcome of loading a document.
#[derive(Debug)]
pub enum Loaded<T> {
    /// Parsed successfully.
    Ok(T),
    /// No file.
    Missing,
    /// Present but unusable (reason is safe to log: no file contents).
    Rejected(String),
}

/// A directory of JSON state documents.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Opens (and creates/locks down) the store directory.
    pub fn open(dir: &Path) -> Result<Self, PersistError> {
        ensure_private_dir(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    /// Directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Serializes and atomically writes `name`.
    pub fn save<T: Serialize>(&self, name: &'static str, value: &T) -> Result<(), PersistError> {
        let bytes =
            serde_json::to_vec_pretty(value).map_err(|e| PersistError::Serialize(name, e))?;
        write_atomic(&self.dir.join(name), &bytes)
    }

    /// Loads `name`. A corrupt document is renamed to `<name>.corrupt` so it
    /// is not silently overwritten and can be inspected.
    pub fn load<T: DeserializeOwned>(&self, name: &'static str) -> Loaded<T> {
        let path = self.dir.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Missing,
            Err(e) => return Loaded::Rejected(format!("stat failed: {}", e.kind())),
        };
        if !meta.is_file() {
            return Loaded::Rejected("not a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o022 != 0 {
                return Loaded::Rejected("group/world-writable".into());
            }
            if meta.uid() != nix::unistd::geteuid().as_raw() {
                return Loaded::Rejected("not owned by the service user".into());
            }
        }
        if meta.len() > MAX_DOC_BYTES {
            return Loaded::Rejected("too large".into());
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => return Loaded::Rejected(format!("read failed: {}", e.kind())),
        };
        match serde_json::from_slice(&bytes) {
            Ok(v) => Loaded::Ok(v),
            Err(e) => {
                let _ = fs::rename(&path, self.dir.join(format!("{name}.corrupt")));
                // serde_json errors carry only line/column and a category.
                Loaded::Rejected(format!("corrupt ({:?} at line {})", e.classify(), e.line()))
            }
        }
    }

    /// Removes `name` if it exists.
    pub fn remove(&self, name: &'static str) -> Result<(), PersistError> {
        let path = self.dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err("remove", &path)(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_core::orchestrator::PersistedIntent;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "burrow-persist-{tag}-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn round_trip_and_missing() {
        let d = tempdir("rt");
        let s = Store::open(&d).unwrap();
        assert!(matches!(
            s.load::<PersistedIntent>(INTENT_FILE),
            Loaded::Missing
        ));
        let intent = PersistedIntent {
            want_connected: true,
            ..PersistedIntent::default()
        };
        s.save(INTENT_FILE, &intent).unwrap();
        match s.load::<PersistedIntent>(INTENT_FILE) {
            Loaded::Ok(v) => assert_eq!(v, intent),
            other => panic!("{other:?}"),
        }
        // No temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(d.join(INTENT_FILE)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
            let m = fs::metadata(&d).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o700);
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn second_instance_is_refused() {
        let d = tempdir("lock");
        ensure_private_dir(&d).unwrap();
        let first = InstanceLock::acquire(&d).unwrap();
        assert!(InstanceLock::acquire(&d).is_err());
        drop(first);
        InstanceLock::acquire(&d).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn socket_parent_is_never_chmodded() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let d = tempdir("parent");
        ensure_socket_parent(&d).unwrap();
        assert_eq!(mode(&d), 0o755);
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_socket_parent(&d).unwrap();
        assert_eq!(mode(&d), 0o700);
        fs::set_permissions(&d, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(ensure_socket_parent(&d).is_err());
        assert_eq!(mode(&d), 0o1777);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupt_is_moved_aside() {
        let d = tempdir("corrupt");
        let s = Store::open(&d).unwrap();
        write_atomic(&d.join(INTENT_FILE), b"{not json").unwrap();
        assert!(matches!(
            s.load::<PersistedIntent>(INTENT_FILE),
            Loaded::Rejected(_)
        ));
        assert!(d.join("intent.json.corrupt").exists());
        assert!(matches!(
            s.load::<PersistedIntent>(INTENT_FILE),
            Loaded::Missing
        ));
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_dir_and_writable_files() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempdir("sym");
        fs::create_dir_all(&d).unwrap();
        let link = d.with_extension("link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert!(Store::open(&link).is_err());
        let s = Store::open(&d).unwrap();
        s.save(INTENT_FILE, &PersistedIntent::default()).unwrap();
        fs::set_permissions(d.join(INTENT_FILE), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            s.load::<PersistedIntent>(INTENT_FILE),
            Loaded::Rejected(_)
        ));
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&d);
    }
}
