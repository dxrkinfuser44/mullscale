//! Runtime arbiter between Burrow's own VPN daemon and an installed VPN app
//! (`docs/design/side-by-side.md` §3).
//!
//! Only one kill switch can be active. Burrow observes the installed Mullvad
//! app **read-only** (SCM state; `GetCurrentVersion`, `GetTunnelState`,
//! `GetSettings` over its pipe after the server-identity check) and refuses
//! or blocks itself when the two cannot run together. It never acts on the
//! installed app.
//!
//! The decision is the pure [`decide`]; [`ExternalVpnProbe`] is the seam the
//! driver uses before every tunnel connect, and [`watch`] feeds changes while
//! Burrow wants a connection (nothing is polled while idle).

use std::sync::Arc;
use std::time::Duration;

use crate::driver::{DriverHandle, Input};
use burrow_core::redact::SecretString;

use crate::mullvad::{BoxFut, MullvadError, TunnelKind};

/// Poll interval while Burrow wants a connection.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// One read-only observation of the installed VPN app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// Its service does not exist.
    NotInstalled,
    /// Its service is stopped.
    Stopped,
    /// Its service is starting, stopping or paused.
    Pending,
    /// The SCM could not be asked.
    Unknown,
    /// Its service runs; what its daemon said (`None` = not read, including
    /// a failed pipe-server identity check).
    Running(Reading),
}

/// What the running app's daemon reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// Daemon version.
    pub version: Option<String>,
    /// Tunnel state.
    pub tunnel: Option<TunnelKind>,
    /// Lockdown ("block when disconnected") setting.
    pub lockdown: Option<bool>,
}

/// The arbiter's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Burrow may connect.
    Clear,
    /// Burrow must not connect (or must block): why.
    Active(&'static str),
}

impl Verdict {
    /// Whether Burrow must refuse/block.
    pub const fn is_active(self) -> bool {
        matches!(self, Verdict::Active(_))
    }
}

/// Whether `version` is one the read-only client was checked against.
fn supported(version: Option<&str>) -> bool {
    version.is_some_and(|v| crate::harness::SUPPORTED_VPN_VERSIONS.contains(&v))
}

/// The decision table of side-by-side.md §3. Anything unknown is "active".
pub fn decide(obs: &Observation) -> Verdict {
    match obs {
        Observation::NotInstalled | Observation::Stopped => Verdict::Clear,
        Observation::Pending => Verdict::Active("installed VPN service is changing state"),
        Observation::Unknown => Verdict::Active("installed VPN service state is unknown"),
        Observation::Running(r) => {
            if !supported(r.version.as_deref()) {
                return Verdict::Active("installed VPN app version unknown or unverified");
            }
            match (r.tunnel, r.lockdown) {
                (Some(TunnelKind::Disconnected), Some(false)) => Verdict::Clear,
                (Some(TunnelKind::Disconnected), Some(true)) => {
                    Verdict::Active("installed VPN app is blocking (lockdown on)")
                }
                (Some(_), Some(_)) => {
                    Verdict::Active("installed VPN app is connecting or connected")
                }
                _ => Verdict::Active("installed VPN app state could not be read"),
            }
        }
    }
}

/// Seam: asks whether another VPN is active right now.
pub trait ExternalVpnProbe: Send + Sync + 'static {
    /// One read-only probe.
    fn probe(&self) -> BoxFut<'_, Verdict>;
}

/// Seam: reads the installed VPN app's logged-in account and device
/// (read-only `GetDevice`) for `AdoptDevice { from_installed_app }`. The
/// account is only ever held as a [`SecretString`].
pub trait InstalledDeviceSource: Send + Sync + 'static {
    /// `(account number, device id)` of the installed app.
    fn installed_device(&self) -> BoxFut<'_, Result<(SecretString, String), MullvadError>>;
}

/// Feeds [`Input::ExternalVpn`] every [`POLL_INTERVAL`] while Burrow wants a
/// connection; while idle it only waits for that to change.
pub async fn watch(probe: Arc<dyn ExternalVpnProbe>, handle: DriverHandle) {
    let mut published = handle.watch();
    loop {
        if handle.published().snapshot.want_connected {
            let verdict = probe.probe().await;
            if let Verdict::Active(why) = verdict {
                tracing::debug!(why, "installed VPN app is active");
            }
            if !handle.send(Input::ExternalVpn(verdict.is_active())).await {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        } else if published.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(windows)]
pub use windows::{INSTALLED_MULLVAD_SERVICE, InstalledMullvadProbe};

#[cfg(windows)]
mod windows {
    use std::path::Path;

    use burrow_core::redact::SecretString;

    use super::{
        ExternalVpnProbe, InstalledDeviceSource, Observation, Reading, Verdict, decide, supported,
    };
    use crate::mullvad::grpc::GrpcMullvad;
    use crate::mullvad::{BoxFut, MullvadControl, MullvadError};
    use crate::scm::{self, ScmState};

    /// SCM name of the installed Mullvad VPN app's daemon.
    pub const INSTALLED_MULLVAD_SERVICE: &str = "MullvadVPN";

    /// Read-only probe of the installed Mullvad app. Holds the client
    /// privately and only ever calls `GetCurrentVersion`, `GetTunnelState`,
    /// `GetSettings` and (for `AdoptDevice`) `GetDevice` on it.
    #[derive(Debug)]
    pub struct InstalledMullvadProbe {
        client: GrpcMullvad,
    }

    impl InstalledMullvadProbe {
        /// Client for `\\.\pipe\Mullvad VPN`; every connection requires the
        /// pipe's server to be the `MullvadVPN` service process, as
        /// `LocalSystem`, owning the pipe.
        pub fn new() -> Result<Self, MullvadError> {
            Ok(Self {
                client: GrpcMullvad::for_service(
                    Path::new(crate::runtime_windows::STOCK_VPN_PIPE),
                    INSTALLED_MULLVAD_SERVICE,
                )?,
            })
        }

        async fn observe(&self) -> Observation {
            match scm::query(INSTALLED_MULLVAD_SERVICE) {
                Err(_) => Observation::Unknown,
                Ok(ScmState::NotInstalled) => Observation::NotInstalled,
                Ok(ScmState::Stopped) => Observation::Stopped,
                Ok(ScmState::Pending) => Observation::Pending,
                Ok(ScmState::Running { .. }) => {
                    let version = self.client.daemon_version().await.ok();
                    if !supported(version.as_deref()) {
                        // Field numbers may differ: read nothing else.
                        return Observation::Running(Reading {
                            version,
                            ..Reading::default()
                        });
                    }
                    let (tunnel, settings) =
                        tokio::join!(self.client.tunnel_state(), self.client.settings());
                    Observation::Running(Reading {
                        version,
                        tunnel: tunnel.ok().map(|t| t.kind),
                        lockdown: settings.ok().map(|s| s.lockdown_mode),
                    })
                }
            }
        }
    }

    impl ExternalVpnProbe for InstalledMullvadProbe {
        fn probe(&self) -> BoxFut<'_, Verdict> {
            Box::pin(async move { decide(&self.observe().await) })
        }
    }

    impl InstalledDeviceSource for InstalledMullvadProbe {
        fn installed_device(&self) -> BoxFut<'_, Result<(SecretString, String), MullvadError>> {
            Box::pin(async move {
                match scm::query(INSTALLED_MULLVAD_SERVICE) {
                    Ok(ScmState::Running { .. }) => {}
                    _ => {
                        return Err(MullvadError::Unavailable(
                            "the installed Mullvad VPN app is not running".into(),
                        ));
                    }
                }
                let version = self.client.daemon_version().await.ok();
                if !supported(version.as_deref()) {
                    // Field numbers may differ: read nothing else.
                    return Err(MullvadError::Unsupported(
                        "reading an unverified installed VPN app version",
                    ));
                }
                self.client.logged_in_device().await
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running(
        version: Option<&str>,
        tunnel: Option<TunnelKind>,
        lockdown: Option<bool>,
    ) -> Observation {
        Observation::Running(Reading {
            version: version.map(str::to_owned),
            tunnel,
            lockdown,
        })
    }

    const V: Option<&str> = Some("2026.5");

    #[test]
    fn not_installed_or_stopped_is_clear() {
        assert_eq!(decide(&Observation::NotInstalled), Verdict::Clear);
        assert_eq!(decide(&Observation::Stopped), Verdict::Clear);
    }

    #[test]
    fn running_disconnected_without_lockdown_is_clear() {
        assert_eq!(
            decide(&running(V, Some(TunnelKind::Disconnected), Some(false))),
            Verdict::Clear
        );
    }

    #[test]
    fn running_connecting_connected_or_error_is_active() {
        for kind in [
            TunnelKind::Connecting,
            TunnelKind::Connected,
            TunnelKind::Error,
            TunnelKind::Disconnecting,
        ] {
            for lockdown in [false, true] {
                assert!(
                    decide(&running(V, Some(kind), Some(lockdown))).is_active(),
                    "{kind:?} {lockdown}"
                );
            }
        }
    }

    #[test]
    fn running_disconnected_with_lockdown_is_active() {
        assert!(decide(&running(V, Some(TunnelKind::Disconnected), Some(true))).is_active());
    }

    #[test]
    fn unknown_version_or_failed_identity_is_active() {
        // Unknown version.
        assert!(
            decide(&running(
                Some("2099.1"),
                Some(TunnelKind::Disconnected),
                Some(false)
            ))
            .is_active()
        );
        // Identity check failed: nothing could be read.
        assert!(decide(&running(None, None, None)).is_active());
        // Version read but the state reads failed.
        assert!(decide(&running(V, None, Some(false))).is_active());
        assert!(decide(&running(V, Some(TunnelKind::Disconnected), None)).is_active());
    }

    #[test]
    fn unknown_or_changing_service_state_is_active() {
        assert!(decide(&Observation::Pending).is_active());
        assert!(decide(&Observation::Unknown).is_active());
    }

    #[test]
    fn every_supported_version_is_accepted() {
        for v in crate::harness::SUPPORTED_VPN_VERSIONS {
            assert_eq!(
                decide(&running(
                    Some(v),
                    Some(TunnelKind::Disconnected),
                    Some(false)
                )),
                Verdict::Clear
            );
        }
    }
}
