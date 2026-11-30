//! Mesh target "installed" (`docs/design/side-by-side.md` §3): the
//! separately installed Tailscale app is the tailscaled the mesh permits
//! serve. Burrow never starts, stops or reconfigures it:
//!
//! * [`InstalledTailscale`] stands in for the supervisor. `start` only checks
//!   (read-only) that the installed service runs and its LocalAPI answers;
//!   `stop` does nothing to the app. Fail-closed still holds because the
//!   driver withdraws the permits (guard-only policy) on every stop, so the
//!   installed app's tailnet traffic is blocked by Burrow's firewall.
//! * [`ReadOnlyLocalApi`] passes status and prefs reads through and refuses
//!   every call that would change the installed app's prefs.
//!
//! Portable so the logic is unit-tested everywhere; only the Windows owned
//! backend uses it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{
    LocalApi, LocalApiError, Prefs, TailnetStatus, TailscaledControl, TailscaledError, UpOptions,
};
use crate::mullvad::BoxFut;

/// Adapter the installed Tailscale app creates (Wintun, alias "Tailscale").
pub const INSTALLED_TAILSCALE_ADAPTER: &str = "Tailscale";
/// LocalAPI pipe of the installed app (read-only use).
pub const INSTALLED_TAILSCALE_PIPE: &str =
    r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled";

/// Text for every refused prefs change.
pub const READ_ONLY_REFUSAL: &str = "Burrow only observes the installed Tailscale app; change its settings in the Tailscale app itself.";

/// Validates the installed service's binary (from its SCM `ImagePath`): an
/// absolute `…\tailscaled.exe` under one of `program_files` (normally
/// `%ProgramFiles%`), with no relative components. Comparison is
/// case-insensitive (Windows paths).
pub fn validate_installed_tailscaled(
    binary: Option<&Path>,
    program_files: &[PathBuf],
) -> Result<PathBuf, String> {
    let binary = binary.ok_or("the installed Tailscale service is not installed")?;
    let text = binary
        .to_str()
        .ok_or("the installed Tailscale binary path is not valid Unicode")?;
    let norm = |s: &str| s.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let lower = norm(text);
    let absolute = lower.len() > 3
        && lower.as_bytes()[0].is_ascii_alphabetic()
        && lower[1..].starts_with(":\\");
    if !absolute {
        return Err(format!(
            "the installed Tailscale binary {text} is not an absolute path"
        ));
    }
    if lower
        .split('\\')
        .any(|c| c == ".." || c == "." || c.is_empty())
    {
        return Err(format!(
            "the installed Tailscale binary {text} is not a canonical path"
        ));
    }
    if !lower.ends_with("\\tailscaled.exe") {
        return Err(format!(
            "the installed Tailscale service runs {text}, not tailscaled.exe"
        ));
    }
    let under = program_files.iter().any(|pf| {
        pf.to_str().is_some_and(|pf| {
            let pf = norm(pf);
            !pf.is_empty() && lower.starts_with(&format!("{pf}\\"))
        })
    });
    if !under {
        return Err(format!(
            "the installed Tailscale binary {text} is not under Program Files"
        ));
    }
    Ok(binary.to_path_buf())
}

/// Read-only state probe of the installed app's service.
pub trait InstalledServiceProbe: Send + Sync + 'static {
    /// `Ok(true)` if the service is running.
    fn running(&self) -> Result<bool, String>;
}

impl<F> InstalledServiceProbe for F
where
    F: Fn() -> Result<bool, String> + Send + Sync + 'static,
{
    fn running(&self) -> Result<bool, String> {
        self()
    }
}

/// [`TailscaledControl`] for the installed app: observes, never controls.
pub struct InstalledTailscale {
    /// The validated binary, or why it was rejected (then `start` always
    /// fails, keeping the pipeline blocked).
    binary: Result<PathBuf, String>,
    probe: Arc<dyn InstalledServiceProbe>,
    localapi: Arc<dyn LocalApi>,
    /// Between a successful `start` and the next `stop`.
    active: AtomicBool,
}

impl std::fmt::Debug for InstalledTailscale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstalledTailscale")
            .field("binary", &self.binary)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl InstalledTailscale {
    /// New observer.
    pub fn new(
        binary: Result<PathBuf, String>,
        probe: Arc<dyn InstalledServiceProbe>,
        localapi: Arc<dyn LocalApi>,
    ) -> Self {
        Self {
            binary,
            probe,
            localapi,
            active: AtomicBool::new(false),
        }
    }

    /// The validated binary, if any.
    pub fn binary(&self) -> Option<&Path> {
        self.binary.as_deref().ok()
    }
}

impl TailscaledControl for InstalledTailscale {
    fn start(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        Box::pin(async move {
            self.active.store(false, Ordering::SeqCst);
            if let Err(why) = &self.binary {
                return Err(TailscaledError::Spawn(why.clone()));
            }
            match self.probe.running() {
                Ok(true) => {}
                Ok(false) => {
                    return Err(TailscaledError::NotReady(
                        "the installed Tailscale service is not running; start it from the Tailscale app (Burrow never does)".into(),
                    ));
                }
                Err(e) => return Err(TailscaledError::NotReady(e)),
            }
            self.localapi
                .status()
                .await
                .map_err(|e| TailscaledError::NotReady(e.to_string()))?;
            self.active.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn stop(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        // Never touches the installed app: the driver's guard-only policy
        // is what cuts its tailnet traffic.
        self.active.store(false, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn is_running(&self) -> bool {
        self.active.load(Ordering::SeqCst) && matches!(self.probe.running(), Ok(true))
    }
}

/// [`LocalApi`] that only reads.
pub struct ReadOnlyLocalApi {
    inner: Arc<dyn LocalApi>,
}

impl std::fmt::Debug for ReadOnlyLocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyLocalApi").finish_non_exhaustive()
    }
}

impl ReadOnlyLocalApi {
    /// Wraps `inner`.
    pub fn new(inner: Arc<dyn LocalApi>) -> Self {
        Self { inner }
    }
}

fn refused<T: Send + 'static>() -> BoxFut<'static, Result<T, LocalApiError>> {
    Box::pin(async { Err(LocalApiError::Unavailable(READ_ONLY_REFUSAL.into())) })
}

impl LocalApi for ReadOnlyLocalApi {
    fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>> {
        self.inner.status()
    }

    fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>> {
        self.inner.prefs()
    }

    fn up(&self, _opts: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>> {
        refused()
    }

    fn set_want_running(&self, _on: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        refused()
    }

    fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>> {
        refused()
    }

    fn set_exit_node(
        &self,
        _id: Option<String>,
        _allow_lan: bool,
    ) -> BoxFut<'_, Result<(), LocalApiError>> {
        refused()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    fn pf() -> Vec<PathBuf> {
        vec![PathBuf::from(r"C:\Program Files")]
    }

    #[test]
    fn binary_must_be_tailscaled_under_program_files() {
        let ok = validate_installed_tailscaled(
            Some(Path::new(r"C:\Program Files\Tailscale\tailscaled.exe")),
            &pf(),
        );
        assert_eq!(
            ok.unwrap(),
            PathBuf::from(r"C:\Program Files\Tailscale\tailscaled.exe")
        );
        assert!(
            validate_installed_tailscaled(
                Some(Path::new(r"c:\program files\TAILSCALE\TailscaleD.EXE")),
                &pf()
            )
            .is_ok()
        );
        for bad in [
            r"C:\Users\x\tailscaled.exe",
            r"C:\Program Files (x86)\Tailscale\tailscaled.exe",
            r"C:\Program FilesX\tailscaled.exe",
            r"C:\Program Files\..\Temp\tailscaled.exe",
            r"C:\Program Files\Tailscale\tailscale-ipn.exe",
            r"Program Files\Tailscale\tailscaled.exe",
            r"\\server\share\Program Files\tailscaled.exe",
            r"C:\Program Files\\tailscaled.exe",
        ] {
            assert!(
                validate_installed_tailscaled(Some(Path::new(bad)), &pf()).is_err(),
                "{bad}"
            );
        }
        assert!(validate_installed_tailscaled(None, &pf()).is_err());
        assert!(
            validate_installed_tailscaled(
                Some(Path::new(r"C:\Program Files\Tailscale\tailscaled.exe")),
                &[]
            )
            .is_err()
        );
    }

    /// LocalAPI fake that counts mutating calls.
    #[derive(Default)]
    struct Fake {
        status_ok: Mutex<bool>,
        mutations: AtomicUsize,
    }

    impl LocalApi for Fake {
        fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>> {
            let ok = *self.status_ok.lock().unwrap();
            Box::pin(async move {
                if ok {
                    Ok(TailnetStatus::default())
                } else {
                    Err(LocalApiError::Unavailable("pipe missing".into()))
                }
            })
        }
        fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>> {
            Box::pin(async { Ok(Prefs::default()) })
        }
        fn up(&self, _o: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(None) })
        }
        fn set_want_running(&self, _on: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
        fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
        fn set_exit_node(
            &self,
            _id: Option<String>,
            _l: bool,
        ) -> BoxFut<'_, Result<(), LocalApiError>> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn read_only_localapi_never_mutates() {
        let fake = Arc::new(Fake::default());
        *fake.status_ok.lock().unwrap() = true;
        let ro = ReadOnlyLocalApi::new(fake.clone());
        assert!(ro.status().await.is_ok());
        assert!(ro.prefs().await.is_ok());
        assert!(ro.up(UpOptions::default()).await.is_err());
        assert!(ro.down().await.is_err());
        assert!(ro.set_want_running(true).await.is_err());
        assert!(ro.set_exit_node(Some("n".into()), false).await.is_err());
        assert_eq!(fake.mutations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn start_observes_and_stop_does_nothing_to_the_app() {
        let running = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&running);
        let probe: Arc<dyn InstalledServiceProbe> =
            Arc::new(move || Ok::<bool, String>(r.load(Ordering::SeqCst)));
        let fake = Arc::new(Fake::default());
        let ctl = InstalledTailscale::new(
            Ok(PathBuf::from(r"C:\Program Files\Tailscale\tailscaled.exe")),
            probe,
            Arc::new(ReadOnlyLocalApi::new(fake.clone())),
        );
        // Service stopped: refused, and Burrow does not start it.
        assert!(ctl.start().await.is_err());
        assert!(!running.load(Ordering::SeqCst));
        running.store(true, Ordering::SeqCst);
        // Running but LocalAPI silent: not ready.
        assert!(ctl.start().await.is_err());
        assert!(!ctl.is_running());
        *fake.status_ok.lock().unwrap() = true;
        ctl.start().await.unwrap();
        assert!(ctl.is_running());
        // The app going down is seen.
        running.store(false, Ordering::SeqCst);
        assert!(!ctl.is_running());
        running.store(true, Ordering::SeqCst);
        ctl.stop().await.unwrap();
        assert!(!ctl.is_running());
        assert!(running.load(Ordering::SeqCst), "stop left the app alone");
        assert_eq!(fake.mutations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejected_binary_never_starts() {
        let probe: Arc<dyn InstalledServiceProbe> = Arc::new(|| Ok::<bool, String>(true));
        let fake = Arc::new(Fake::default());
        *fake.status_ok.lock().unwrap() = true;
        let ctl = InstalledTailscale::new(Err("not under Program Files".into()), probe, fake);
        let e = ctl.start().await.unwrap_err();
        assert!(e.to_string().contains("Program Files"), "{e}");
        assert!(!ctl.is_running());
    }
}
