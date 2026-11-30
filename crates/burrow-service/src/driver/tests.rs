//! Driver tests against fake daemons, a fake tailscaled and a fake kernel.
//! Nothing here touches the host network: every dependency is in-process.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::*;
use crate::mullvad::{
    AccountDeviceInfo, AccountDeviceState, BoxFut, BoxStream, DaemonEvent, MeshStatus,
};
use crate::tailscale::{LocalApiError, Prefs, TailscaledError, UpOptions};

const IFACE: &str = "tailscale0";

/// Shared fake world. The fake daemon behaves like the patched one where it
/// matters: a connected-state policy naming a missing interface fails.
#[derive(Default)]
struct World {
    log: Vec<String>,
    lockdown: bool,
    connected: bool,
    mesh: Option<MeshConfig>,
    /// Index of the tailnet interface, if it exists.
    iface: Option<u32>,
    next_index: u32,
    ts_running: bool,
    fail_lockdown: bool,
    fail_stop: bool,
    fail_mesh: bool,
    /// The daemon rejects a policy that has permits.
    fail_permit: bool,
    /// The live verifier rejects a policy that has permits.
    bad_permit_check: bool,
    /// tailscaled start never completes.
    hang_start: bool,
    /// tailscaled starts without creating its interface.
    no_iface_on_start: bool,
    /// The live verifier reports a mismatch.
    live_bad: bool,
    /// The arbiter reports another VPN as active.
    external_active: bool,
    /// `TakeDeviceLease` answer: `Ok((rotated, state))`, or an error.
    lease: Option<Result<(bool, ShareState), ()>>,
}

#[derive(Clone, Default)]
struct Fakes(Arc<Mutex<World>>);

impl Fakes {
    fn w(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn log(&self) -> Vec<String> {
        self.w().log.clone()
    }
    fn count(&self, entry: &str) -> usize {
        self.w().log.iter().filter(|l| *l == entry).count()
    }
    fn pos(&self, entry: &str) -> Option<usize> {
        self.w().log.iter().position(|l| l == entry)
    }
    fn push(&self, entry: impl Into<String>) {
        self.w().log.push(entry.into());
    }
    fn settings_now(&self) -> DaemonSettings {
        DaemonSettings {
            lockdown_mode: self.w().lockdown,
            allow_lan: false,
            auto_connect: false,
            location: None,
        }
    }
    fn tunnel_now(&self) -> TunnelInfo {
        let mut t = TunnelInfo::unknown();
        if self.w().connected {
            t.kind = TunnelKind::Connected;
        }
        t
    }
}

fn ready<'a, T: Send + 'a>(v: T) -> BoxFut<'a, T> {
    Box::pin(std::future::ready(v))
}

fn unavailable() -> MullvadError {
    MullvadError::Unavailable("fake".into())
}

impl MullvadControl for Fakes {
    fn tunnel_state(&self) -> BoxFut<'_, Result<TunnelInfo, MullvadError>> {
        ready(Ok(self.tunnel_now()))
    }
    fn settings(&self) -> BoxFut<'_, Result<DaemonSettings, MullvadError>> {
        ready(Ok(self.settings_now()))
    }
    fn events(
        &self,
    ) -> BoxFut<'_, Result<BoxStream<Result<DaemonEvent, MullvadError>>, MullvadError>> {
        ready(Err(unavailable()))
    }
    fn connect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.push("connect");
        ready(Ok(()))
    }
    fn disconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.push("disconnect");
        self.w().connected = false;
        ready(Ok(()))
    }
    fn reconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.push("reconnect");
        ready(Ok(()))
    }
    fn set_lockdown_mode(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        let mut w = self.w();
        if w.fail_lockdown {
            w.log.push(format!("lockdown-failed:{enabled}"));
            return ready(Err(unavailable()));
        }
        w.log.push(format!("lockdown:{enabled}"));
        w.lockdown = enabled;
        ready(Ok(()))
    }
    fn set_allow_lan(&self, _: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        ready(Ok(()))
    }
    fn set_protocol(&self, _: ProtocolSettings) -> BoxFut<'_, Result<(), MullvadError>> {
        ready(Ok(()))
    }
    fn set_location(&self, _: RelayLocation) -> BoxFut<'_, Result<(), MullvadError>> {
        ready(Ok(()))
    }
    fn list_relays(&self) -> BoxFut<'_, Result<v1::ListRelaysResponse, MullvadError>> {
        ready(Ok(v1::ListRelaysResponse::default()))
    }
    fn set_mesh_integration(
        &self,
        config: Option<MeshConfig>,
    ) -> BoxFut<'_, Result<(), MullvadError>> {
        let mut w = self.w();
        let entry = match &config {
            None => "mesh:clear",
            Some(c) if c.interface_name.is_empty() => "mesh:guard",
            Some(_) => "mesh:permit",
        };
        w.log.push(entry.into());
        let permits = config
            .as_ref()
            .is_some_and(|c| !c.interface_name.is_empty());
        if w.fail_mesh || (w.fail_permit && permits) {
            return ready(Err(unavailable()));
        }
        if w.connected
            && config
                .as_ref()
                .is_some_and(|c| !c.interface_name.is_empty())
            && w.iface.is_none()
        {
            w.log.push("daemon-blocked:missing-interface".into());
            return ready(Err(MullvadError::Rejected("no such interface".into())));
        }
        w.mesh = config;
        ready(Ok(()))
    }
    fn mesh_status(&self) -> BoxFut<'_, Result<MeshStatus, MullvadError>> {
        let config = self.w().mesh.clone();
        ready(Ok(MeshStatus {
            enforced: config.is_some(),
            config,
        }))
    }
    fn login_account(
        &self,
        _account_number: burrow_core::redact::SecretString,
    ) -> BoxFut<'_, Result<(), MullvadError>> {
        ready(Ok(()))
    }
    fn logout_account(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        ready(Ok(()))
    }
    fn account_status(&self) -> BoxFut<'_, Result<AccountDeviceInfo, MullvadError>> {
        ready(Ok(AccountDeviceInfo {
            state: AccountDeviceState::LoggedOut,
            device_name: String::new(),
            device_id: String::new(),
            expiry_unix_secs: None,
        }))
    }
    fn device_share_status(
        &self,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        ready(Err(MullvadError::Unsupported("GetDeviceShareStatus")))
    }
    fn export_device_share(
        &self,
        _req: crate::mullvad::DaemonShareExportReq,
    ) -> BoxFut<'_, Result<Vec<u8>, MullvadError>> {
        ready(Err(MullvadError::Unsupported("ExportDeviceShare")))
    }
    fn import_device_share(
        &self,
        _req: crate::mullvad::DaemonShareImportReq,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        ready(Err(MullvadError::Unsupported("ImportDeviceShare")))
    }
    fn takeover_device_share(
        &self,
        _expected_device_id: String,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        ready(Err(MullvadError::Unsupported("TakeoverDeviceShare")))
    }
    fn leave_device_share(
        &self,
        _remove_device_from_account: bool,
        _expected_device_id: String,
    ) -> BoxFut<'_, Result<(), MullvadError>> {
        ready(Err(MullvadError::Unsupported("LeaveDeviceShare")))
    }
    fn take_device_lease(
        &self,
    ) -> BoxFut<'_, Result<(bool, crate::mullvad::share_ext::DaemonShareStatus), MullvadError>>
    {
        self.push("lease:take");
        let answer = self.w().lease;
        ready(match answer {
            Some(Ok((rotated, state))) => Ok((
                rotated,
                crate::mullvad::share_ext::DaemonShareStatus {
                    state,
                    device_name: "Happy Seagull".into(),
                    device_id: "dev-1".into(),
                    key_generation: 2,
                    bound_factors: Vec::new(),
                    lease: true,
                    recent_takeovers: 1,
                },
            )),
            Some(Err(())) => Err(unavailable()),
            None => Err(MullvadError::Unsupported("TakeDeviceLease")),
        })
    }
}

impl TailscaledControl for Fakes {
    fn start(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        Box::pin(async move {
            self.push("ts:start");
            if self.w().hang_start {
                std::future::pending::<()>().await;
            }
            let mut w = self.w();
            w.ts_running = true;
            if !w.no_iface_on_start {
                w.next_index += 1;
                w.iface = Some(w.next_index);
            }
            w.log.push("ts:started".into());
            Ok(())
        })
    }
    fn stop(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        let mut w = self.w();
        if w.fail_stop {
            w.log.push("ts:stop-failed".into());
            return ready(Err(TailscaledError::Stop("fake".into())));
        }
        w.log.push("ts:stop".into());
        if w.ts_running {
            w.iface = None;
        }
        w.ts_running = false;
        ready(Ok(()))
    }
    fn is_running(&self) -> bool {
        self.w().ts_running
    }
}

impl LocalApi for Fakes {
    fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>> {
        ready(Ok(TailnetStatus::default()))
    }
    fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>> {
        ready(Ok(Prefs::default()))
    }
    fn up(&self, _: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>> {
        ready(Ok(None))
    }
    fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>> {
        ready(Ok(()))
    }
    fn set_exit_node(&self, _: Option<String>, _: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        ready(Ok(()))
    }
}

impl LiveVerifier for Fakes {
    fn check(&self, _: RoutingMode, expected: Option<MeshConfig>) -> BoxFut<'_, Vec<CheckResult>> {
        let permits = expected.is_some_and(|c| !c.interface_name.is_empty());
        let w = self.w();
        ready(vec![if w.live_bad || (w.bad_permit_check && permits) {
            CheckResult::fail("live", "mismatch")
        } else {
            CheckResult::pass("live", "ok")
        }])
    }
    fn interface_index<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<Option<u32>, String>> {
        assert_eq!(name, IFACE);
        ready(Ok(self.w().iface))
    }
}

struct Harness {
    fakes: Fakes,
    handle: DriverHandle,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn temp_dir() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "burrow-driver-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn intent(mode: RoutingMode, want_connected: bool) -> PersistedIntent {
    PersistedIntent {
        mode,
        want_connected,
        lockdown_enabled: true,
    }
}

impl crate::coexist::ExternalVpnProbe for Fakes {
    fn probe(&self) -> BoxFut<'_, crate::coexist::Verdict> {
        self.push("arbiter:probe");
        ready(if self.w().external_active {
            crate::coexist::Verdict::Active("test")
        } else {
            crate::coexist::Verdict::Clear
        })
    }
}

impl Harness {
    fn new(intent: PersistedIntent, fakes: Fakes) -> Self {
        Self::build(intent, fakes, false)
    }

    fn with_arbiter(intent: PersistedIntent, fakes: Fakes) -> Self {
        Self::build(intent, fakes, true)
    }

    fn build(intent: PersistedIntent, fakes: Fakes, arbiter: bool) -> Self {
        let dir = temp_dir();
        let store = Store::open(&dir).expect("store");
        let shared = Arc::new(fakes.clone());
        let deps = Deps {
            mullvad: shared.clone(),
            tailscaled: shared.clone(),
            localapi: shared.clone(),
            verifier: shared.clone(),
            arbiter: arbiter.then_some(shared as Arc<dyn crate::coexist::ExternalVpnProbe>),
        };
        let (driver, handle) = Driver::new(
            DriverConfig {
                orchestrator: OrchestratorConfig::default(),
                policy: PolicyParams {
                    interface: IFACE.into(),
                    target: crate::settings::MeshTarget::Burrow,
                },
                protected: ProtectedComponents::default(),
                backend: burrow_core::backend::BackendCapabilities::owned(
                    burrow_core::backend::Os::Windows,
                    burrow_core::backend::TailnetFlavor::Kernel,
                ),
            },
            deps,
            store,
            intent,
            ServiceSettings::default(),
            ProfileSet::default(),
            RuleSet::default(),
        );
        tokio::spawn(driver.run(false));
        Self { fakes, handle, dir }
    }

    async fn daemon_up(&self) {
        let input = DaemonInput::Up {
            tunnel: self.fakes.tunnel_now(),
            settings: self.fakes.settings_now(),
        };
        assert!(self.handle.send(Input::Daemon(input)).await);
        self.settle().await;
    }

    async fn tunnel_up(&self) {
        self.fakes.w().connected = true;
        let t = self.fakes.tunnel_now();
        assert!(
            self.handle
                .send(Input::Daemon(DaemonInput::Tunnel(t)))
                .await
        );
    }

    /// Lets the driver process everything queued (paused clock).
    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    async fn connect(&self) {
        self.handle
            .command(Command::Connect {
                mode: None,
                confirmed_weaker: false,
            })
            .await
            .expect("connect");
        self.settle().await;
        self.tunnel_up().await;
    }

    async fn wait(&self, what: &str, pred: impl Fn(&Published) -> bool) {
        for _ in 0..2_000 {
            if pred(&self.handle.published()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "timed out waiting for {what}: {:?} log={:?}",
            self.handle.published().snapshot,
            self.fakes.log()
        );
    }

    async fn wait_phase(&self, phase: Phase) {
        self.wait(&format!("{phase:?}"), |p| p.snapshot.phase == phase)
            .await;
    }

    async fn active(mode: RoutingMode) -> Self {
        let h = Self::new(intent(mode, false), Fakes::default());
        h.daemon_up().await;
        h.connect().await;
        h.wait_phase(Phase::Active).await;
        h
    }

    fn has_notice(&self, code: &str) -> bool {
        self.handle
            .published()
            .state
            .notices
            .iter()
            .any(|n| n.code == code)
    }
}

fn blocked(p: &Published) -> bool {
    matches!(p.snapshot.phase, Phase::Blocked(_))
}

// ---- L7: a failed tailscaled stop is contained ------------------------------

/// Seen on Windows and Linux with the real daemon: after a fresh boot
/// (disconnected, lockdown on) the boot hold kept the daemon in lockdown
/// after the user turned lockdown off, while status said "lockdown off".
#[tokio::test(start_paused = true)]
async fn lockdown_off_after_boot_releases_the_daemon() {
    let h = Harness::new(intent(RoutingMode::C, false), Fakes::default());
    h.daemon_up().await;
    assert!(h.fakes.w().lockdown, "boot holds the daemon blocked");
    h.handle
        .command(Command::UpdateSettings(SettingsPatch {
            lockdown_enabled: Some(false),
            confirm_weaker: true,
            ..SettingsPatch::default()
        }))
        .await
        .expect("lockdown off");
    h.settle().await;
    assert!(!h.fakes.w().lockdown, "daemon lockdown follows the setting");
    assert!(!h.handle.published().state.lockdown_enabled);
}

#[tokio::test(start_paused = true)]
async fn stop_failure_keeps_guard_and_lockdown_on_disconnect() {
    // Lockdown off by the user's choice (not possible in Mode A), so only
    // the containment can hold it.
    let h = Harness::new(intent(RoutingMode::C, false), Fakes::default());
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::Active).await;
    h.handle
        .command(Command::UpdateSettings(SettingsPatch {
            lockdown_enabled: Some(false),
            confirm_weaker: true,
            ..SettingsPatch::default()
        }))
        .await
        .expect("lockdown off");
    h.settle().await;
    {
        let mut w = h.fakes.w();
        w.fail_stop = true;
        w.log.clear();
    }
    h.handle
        .command(Command::Disconnect)
        .await
        .expect("disconnect");
    h.settle().await;
    assert_eq!(h.fakes.count("mesh:clear"), 0);
    assert_eq!(h.fakes.count("lockdown:false"), 0);
    assert!(h.fakes.count("mesh:guard") > 0);
    assert!(h.fakes.w().lockdown);
    assert!(
        h.fakes
            .w()
            .mesh
            .as_ref()
            .expect("guard")
            .interface_name
            .is_empty()
    );
    assert!(h.has_notice("tailscaled_stop_failed"));
    assert_eq!(
        h.handle.published().state.protection,
        i32::from(v1::ProtectionStatus::Blocked)
    );

    // Once the stop works the containment is released.
    h.fakes.w().fail_stop = false;
    assert!(h.handle.send(Input::HealthTick).await);
    h.wait("released", |p| {
        p.state.protection == i32::from(v1::ProtectionStatus::Disconnected)
    })
    .await;
    assert!(h.fakes.count("mesh:clear") > 0);
    assert!(!h.fakes.w().lockdown);
}

/// The stop can also succeed outside the health-tick retry (here: on VPN
/// daemon loss); the containment must still be released.
#[tokio::test(start_paused = true)]
async fn containment_is_released_when_another_path_stops_tailscaled() {
    let h = Harness::active(RoutingMode::A).await;
    {
        let mut w = h.fakes.w();
        w.fail_stop = true;
        w.lockdown = false;
        w.fail_lockdown = true;
        w.log.clear();
    }
    let settings = h.fakes.settings_now();
    assert!(
        h.handle
            .send(Input::Daemon(DaemonInput::Settings(settings)))
            .await
    );
    h.handle
        .command(Command::Disconnect)
        .await
        .expect("disconnect");
    h.settle().await;
    assert_eq!(h.fakes.count("disconnect"), 0);
    {
        let mut w = h.fakes.w();
        w.fail_stop = false;
        w.fail_lockdown = false;
    }
    assert!(h.handle.send(Input::Daemon(DaemonInput::Down)).await);
    h.settle().await;
    assert!(!h.fakes.w().ts_running);
    h.daemon_up().await;
    assert!(h.handle.send(Input::HealthTick).await);
    h.settle().await;
    assert_eq!(h.fakes.count("disconnect"), 1);
    assert!(h.fakes.count("mesh:clear") > 0);
}

#[tokio::test(start_paused = true)]
async fn stop_failure_without_lockdown_keeps_the_tunnel_until_safe() {
    let h = Harness::active(RoutingMode::A).await;
    {
        let mut w = h.fakes.w();
        w.fail_stop = true;
        w.lockdown = false;
        w.fail_lockdown = true;
        w.log.clear();
    }
    let settings = h.fakes.settings_now();
    assert!(
        h.handle
            .send(Input::Daemon(DaemonInput::Settings(settings)))
            .await
    );
    h.handle
        .command(Command::Disconnect)
        .await
        .expect("disconnect");
    h.settle().await;
    assert_eq!(h.fakes.count("disconnect"), 0);
    assert_eq!(h.fakes.count("mesh:clear"), 0);
    assert_ne!(
        h.handle.published().state.protection,
        i32::from(v1::ProtectionStatus::Blocked)
    );

    {
        let mut w = h.fakes.w();
        w.fail_stop = false;
        w.fail_lockdown = false;
    }
    assert!(h.handle.send(Input::HealthTick).await);
    h.settle().await;
    // The withheld disconnect is completed once tailscaled is gone.
    assert_eq!(h.fakes.count("disconnect"), 1);
    let stop = h.fakes.pos("ts:stop").expect("stop");
    assert!(stop < h.fakes.pos("disconnect").expect("disconnect"));
}

#[tokio::test(start_paused = true)]
async fn stop_failure_never_restarts_or_permits() {
    let h = Harness::active(RoutingMode::A).await;
    {
        let mut w = h.fakes.w();
        w.fail_stop = true;
        w.live_bad = true;
        w.log.clear();
    }
    assert!(h.handle.send(Input::HealthTick).await);
    h.wait("blocked", blocked).await;
    h.fakes.w().live_bad = false;
    // Several retry periods.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.fakes.count("ts:start"), 0);
    assert_eq!(h.fakes.count("mesh:permit"), 0);
    assert_eq!(h.fakes.count("mesh:clear"), 0);
    assert!(h.fakes.count("ts:stop-failed") > 1);

    h.fakes.w().fail_stop = false;
    tokio::time::sleep(Duration::from_secs(70)).await;
    h.wait_phase(Phase::Active).await;
}

// ---- E3: publish only on change ---------------------------------------------

#[tokio::test(start_paused = true)]
async fn no_op_inputs_do_not_republish() {
    let h = Harness::active(RoutingMode::A).await;
    assert!(h.handle.send(Input::HealthTick).await);
    h.settle().await;
    let mut watch = h.handle.watch();
    watch.mark_unchanged();
    let mut events = h.handle.subscribe_events();
    let revision = h.handle.published().state.revision;
    for input in [
        Input::HealthTick,
        Input::TailnetStatus(None),
        Input::Network(Vec::new()),
        Input::HealthTick,
    ] {
        assert!(h.handle.send(input).await);
    }
    h.settle().await;
    assert!(!watch.has_changed().expect("driver alive"));
    assert!(events.try_recv().is_err());
    assert_eq!(h.handle.published().state.revision, revision);

    // A real change is still published.
    let status = TailnetStatus {
        tailnet_name: "example".into(),
        ..TailnetStatus::default()
    };
    assert!(
        h.handle
            .send(Input::TailnetStatus(Some(Box::new(status.clone()))))
            .await
    );
    h.settle().await;
    assert!(watch.has_changed().expect("driver alive"));
    assert_eq!(h.handle.published().tailnet, Some(status));
    assert_eq!(h.handle.published().state.revision, revision + 1);
}

// ---- L11: a slow tailscaled start is cancellable ----------------------------

async fn hanging_start() -> Harness {
    let fakes = Fakes::default();
    fakes.w().hang_start = true;
    let h = Harness::new(intent(RoutingMode::A, false), fakes);
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::StartingTailscaled).await;
    h.settle().await;
    assert_eq!(h.fakes.count("ts:start"), 1);
    h.fakes.w().log.clear();
    h
}

#[tokio::test(start_paused = true)]
async fn disconnect_cancels_a_hanging_start() {
    let h = hanging_start().await;
    // Inputs that change nothing do not cancel it.
    assert!(h.handle.send(Input::HealthTick).await);
    h.settle().await;
    assert_eq!(h.fakes.count("ts:stop"), 0);
    h.handle
        .command(Command::Disconnect)
        .await
        .expect("disconnect");
    h.wait_phase(Phase::Stopped).await;
    h.settle().await;
    // Stopped first, then the queued actions in their usual order.
    let stop = h.fakes.pos("ts:stop").expect("stop");
    let clear = h.fakes.pos("mesh:clear").expect("clear");
    let disconnect = h.fakes.pos("disconnect").expect("disconnect");
    assert!(stop < clear && clear < disconnect, "{:?}", h.fakes.log());
    assert_eq!(h.fakes.count("mesh:permit"), 0);
}

#[tokio::test(start_paused = true)]
async fn tunnel_loss_cancels_a_hanging_start() {
    let h = hanging_start().await;
    h.fakes.w().connected = false;
    let t = h.fakes.tunnel_now();
    assert!(h.handle.send(Input::Daemon(DaemonInput::Tunnel(t))).await);
    h.wait_phase(Phase::ConnectingTunnel).await;
    h.settle().await;
    assert!(h.fakes.count("ts:stop") > 0);
    assert!(h.fakes.count("mesh:guard") > 0);
    // And the pipeline recovers.
    h.fakes.w().hang_start = false;
    h.tunnel_up().await;
    h.wait_phase(Phase::Active).await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_a_hanging_start() {
    let h = hanging_start().await;
    let confirmed = tokio::time::timeout(Duration::from_secs(5), h.handle.shutdown())
        .await
        .expect("shutdown is not blocked by the start");
    assert!(confirmed);
    assert!(h.fakes.count("ts:stop") > 0);
    assert_eq!(h.fakes.count("mesh:permit"), 0);
}

// ---- L12: unpermitted tailscaled is observed --------------------------------

#[tokio::test(start_paused = true)]
async fn unpermitted_running_tailscaled_is_stopped() {
    let h = Harness::new(intent(RoutingMode::A, false), Fakes::default());
    h.daemon_up().await;
    {
        let mut w = h.fakes.w();
        w.ts_running = true;
        w.log.clear();
    }
    assert!(h.handle.send(Input::HealthTick).await);
    h.settle().await;
    assert!(h.fakes.count("ts:stop") > 0);
    assert!(!h.fakes.w().ts_running);
}

// ---- L10: shutdown reports whether lockdown is confirmed --------------------

#[tokio::test(start_paused = true)]
async fn shutdown_confirms_lockdown_and_leaves_only_the_guard() {
    let h = Harness::active(RoutingMode::A).await;
    assert!(h.handle.shutdown().await);
    let w = h.fakes.w();
    assert!(w.lockdown && !w.ts_running);
    assert!(w.mesh.as_ref().expect("guard").interface_name.is_empty());
}

#[tokio::test(start_paused = true)]
async fn shutdown_reports_unconfirmed_lockdown() {
    let h = Harness::active(RoutingMode::A).await;
    {
        let mut w = h.fakes.w();
        w.lockdown = false;
        w.fail_lockdown = true;
    }
    assert!(!h.handle.shutdown().await);
    // A driver that is gone cannot confirm anything either.
    assert!(!h.handle.shutdown().await);
}

// ---- L9: an unconfirmed lockdown is not "Blocked" ---------------------------

#[tokio::test(start_paused = true)]
async fn failed_lockdown_is_not_reported_as_blocked_and_is_retried() {
    let h = Harness::active(RoutingMode::A).await;
    {
        let mut w = h.fakes.w();
        // Lockdown silently lost and cannot be set again.
        w.lockdown = false;
        w.fail_lockdown = true;
    }
    let settings = h.fakes.settings_now();
    assert!(
        h.handle
            .send(Input::Daemon(DaemonInput::Settings(settings)))
            .await
    );
    assert!(h.handle.send(Input::HealthTick).await);
    h.wait("blocked", blocked).await;
    h.settle().await;
    assert!(h.has_notice("lockdown_unconfirmed"));
    let state = h.handle.published().state.clone();
    assert_eq!(
        state.protection,
        i32::from(v1::ProtectionStatus::Unspecified)
    );
    assert_ne!(state.phase, i32::from(v1::OrchestratorPhase::Blocked));
    let failures = h.fakes.count("lockdown-failed:true");
    // Retried on its own, without any further input.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(h.fakes.count("lockdown-failed:true") > failures);

    h.fakes.w().fail_lockdown = false;
    h.wait("confirmed", |p| {
        !p.state
            .notices
            .iter()
            .any(|n| n.code == "lockdown_unconfirmed")
    })
    .await;
    assert!(h.fakes.w().lockdown);
}

/// Seen on Windows: the daemon's firewall policy failed (error state with a
/// blocking error) while the orchestrator was Blocked. The service must not
/// publish that as Blocked/fail-closed.
#[tokio::test(start_paused = true)]
async fn daemon_blocking_failure_is_not_reported_as_blocked() {
    let h = Harness::active(RoutingMode::A).await;
    let mut t = TunnelInfo::unknown();
    t.kind = TunnelKind::Error;
    t.blocking_failed = true;
    assert!(h.handle.send(Input::Daemon(DaemonInput::Tunnel(t))).await);
    h.wait("blocked", blocked).await;
    h.settle().await;
    assert!(h.has_notice("daemon_blocking_failed"));
    let state = h.handle.published().state.clone();
    assert_eq!(
        state.protection,
        i32::from(v1::ProtectionStatus::Unspecified)
    );
    assert_ne!(state.phase, i32::from(v1::OrchestratorPhase::Blocked));
}

#[tokio::test(start_paused = true)]
async fn tunnel_connect_waits_until_lockdown_is_confirmed() {
    let fakes = Fakes::default();
    {
        let mut w = fakes.w();
        w.fail_lockdown = true;
        w.lockdown = false;
    }
    let h = Harness::new(intent(RoutingMode::A, false), fakes.clone());
    h.daemon_up().await;
    h.handle
        .command(Command::Connect {
            mode: None,
            confirmed_weaker: false,
        })
        .await
        .expect("connect request is accepted");
    h.settle().await;

    assert_eq!(fakes.count("connect"), 0);
    assert!(!fakes.w().lockdown);
    assert!(h.has_notice("lockdown_unconfirmed"));

    fakes.w().fail_lockdown = false;
    tokio::time::advance(Duration::from_secs(5)).await;
    h.settle().await;

    assert_eq!(fakes.count("connect"), 1);
    assert!(fakes.w().lockdown);
}

// ---- M3: every running mode has a guard; unwired modes are refused ----------

#[tokio::test(start_paused = true)]
async fn mode_c_runs_guard_only() {
    let h = Harness::new(intent(RoutingMode::C, false), Fakes::default());
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::Active).await;
    assert!(h.fakes.count("mesh:guard") >= 2);
    assert_eq!(h.fakes.count("mesh:permit"), 0);
    assert_eq!(h.fakes.count("mesh:clear"), 0);
    assert!(h.has_notice("mode_limited"));
}

#[tokio::test(start_paused = true)]
async fn unsupported_modes_are_refused() {
    let h = Harness::new(intent(RoutingMode::A, false), Fakes::default());
    h.daemon_up().await;
    for mode in [RoutingMode::B, RoutingMode::D] {
        for command in [
            Command::Connect {
                mode: Some(mode),
                confirmed_weaker: true,
            },
            Command::SetMode {
                mode,
                confirmed_weaker: true,
            },
            Command::UpdateSettings(SettingsPatch {
                default_mode: Some(mode),
                confirm_weaker: true,
                ..SettingsPatch::default()
            }),
        ] {
            let r = h.handle.command(command).await;
            assert!(
                matches!(&r, Err(CommandError::FailedPrecondition(m)) if m.contains("not supported")),
                "{mode}: {r:?}"
            );
        }
    }
    assert_eq!(h.handle.published().snapshot.mode, RoutingMode::A);
    assert_eq!(h.fakes.count("connect"), 0);
}

#[tokio::test(start_paused = true)]
async fn persisted_unsupported_mode_stays_blocked_behind_the_guard() {
    let h = Harness::new(intent(RoutingMode::B, true), Fakes::default());
    h.daemon_up().await;
    h.tunnel_up().await;
    h.wait("blocked", blocked).await;
    h.settle().await;
    assert_eq!(h.fakes.count("ts:start"), 0);
    assert_eq!(h.fakes.count("mesh:permit"), 0);
    assert_eq!(h.fakes.count("mesh:clear"), 0);
    assert!(h.fakes.count("mesh:guard") > 0);
    assert!(h.has_notice("mode_unsupported"));
}

// ---- Side-by-side arbiter ---------------------------------------------------

#[tokio::test(start_paused = true)]
async fn active_external_vpn_refuses_the_connect_until_clear() {
    let fakes = Fakes::default();
    fakes.w().external_active = true;
    let h = Harness::with_arbiter(intent(RoutingMode::A, false), fakes);
    h.daemon_up().await;
    h.handle
        .command(Command::Connect {
            mode: None,
            confirmed_weaker: false,
        })
        .await
        .expect("connect");
    h.wait_phase(Phase::Blocked(
        burrow_core::orchestrator::BlockReason::ExternalVpnActive,
    ))
    .await;
    assert!(h.fakes.count("arbiter:probe") >= 1);
    assert_eq!(h.fakes.count("connect"), 0, "{:?}", h.fakes.log());
    assert!(h.has_notice("external_vpn_active"));
    assert_eq!(
        h.handle.published().state.block_reason,
        v1::BlockReason::ExternalVpnActive as i32
    );
    {
        let w = h.fakes.w();
        assert!(!w.ts_running && w.lockdown);
    }
    // The other VPN is gone: the pipeline re-runs and connects.
    h.fakes.w().external_active = false;
    assert!(h.handle.send(Input::ExternalVpn(false)).await);
    h.settle().await;
    assert_eq!(h.fakes.count("connect"), 1, "{:?}", h.fakes.log());
    assert!(!h.has_notice("external_vpn_active"));
    h.tunnel_up().await;
    h.wait_phase(Phase::Active).await;
}

#[tokio::test(start_paused = true)]
async fn external_vpn_appearing_blocks_and_stops_tailscaled() {
    let fakes = Fakes::default();
    let h = Harness::with_arbiter(intent(RoutingMode::A, false), fakes);
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::Active).await;
    assert!(h.fakes.w().ts_running);
    assert!(h.handle.send(Input::ExternalVpn(true)).await);
    h.wait_phase(Phase::Blocked(
        burrow_core::orchestrator::BlockReason::ExternalVpnActive,
    ))
    .await;
    let w = h.fakes.w();
    assert!(!w.ts_running && w.lockdown);
    assert!(w.mesh.as_ref().is_none_or(|m| m.interface_name.is_empty()));
    assert!(!w.log.iter().any(|l| l == "disconnect"), "{:?}", w.log);
}

/// End to end through `coexist::watch`: the arbiter flips clear → active
/// while Active, then back to clear.
#[tokio::test(start_paused = true)]
async fn watched_arbiter_flip_blocks_then_recovers() {
    let h = Harness::with_arbiter(intent(RoutingMode::A, false), Fakes::default());
    tokio::spawn(crate::coexist::watch(
        Arc::new(h.fakes.clone()),
        h.handle.clone(),
    ));
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::Active).await;
    assert!(h.fakes.w().ts_running);

    h.fakes.w().log.clear();
    h.fakes.w().external_active = true;
    h.wait_phase(Phase::Blocked(
        burrow_core::orchestrator::BlockReason::ExternalVpnActive,
    ))
    .await;
    h.settle().await;
    {
        let w = h.fakes.w();
        assert!(w.log.iter().any(|l| l == "arbiter:probe"), "{:?}", w.log);
        assert!(!w.ts_running && w.lockdown, "{:?}", w.log);
        assert!(w.mesh.as_ref().is_none_or(|m| m.interface_name.is_empty()));
        assert!(!w.log.iter().any(|l| l == "disconnect"), "{:?}", w.log);
    }
    assert!(h.has_notice("external_vpn_active"));
    assert!(h.handle.published().snapshot.want_connected);

    // Clear again: the next poll re-runs the pipeline back to Active.
    h.fakes.w().log.clear();
    h.fakes.w().external_active = false;
    h.wait_phase(Phase::Active).await;
    assert!(!h.has_notice("external_vpn_active"));
    let w = h.fakes.w();
    assert!(w.ts_running && w.lockdown, "{:?}", w.log);
    assert!(w.log.iter().any(|l| l == "ts:start"), "{:?}", w.log);
    assert!(!w.log.iter().any(|l| l == "disconnect"), "{:?}", w.log);
}

// ---- H1: two-phase apply ----------------------------------------------------

#[tokio::test(start_paused = true)]
async fn stopped_to_active_without_a_preexisting_interface() {
    let h = Harness::active(RoutingMode::A).await;
    let log = h.fakes.log();
    assert_eq!(h.fakes.count("daemon-blocked:missing-interface"), 0);
    // guard, then start, then permit
    let start = h.fakes.pos("ts:start").expect("started");
    let permit = h.fakes.pos("mesh:permit").expect("permitted");
    assert!(log[..start].iter().any(|l| l == "mesh:guard"), "{log:?}");
    assert!(start < permit, "{log:?}");
    let w = h.fakes.w();
    assert_eq!(w.mesh.as_ref().expect("mesh").interface_name, IFACE);
    assert!(w.ts_running && w.lockdown);
}

#[tokio::test(start_paused = true)]
async fn foreign_interface_is_refused() {
    let fakes = Fakes::default();
    fakes.w().iface = Some(99);
    let h = Harness::new(intent(RoutingMode::A, false), fakes);
    h.daemon_up().await;
    h.connect().await;
    h.wait("blocked", blocked).await;
    assert_eq!(h.fakes.count("mesh:permit"), 0);
    assert_eq!(h.fakes.count("ts:start"), 0);
    assert!(h.fakes.count("mesh:guard") > 0, "guard is never skipped");
    assert!(h.has_notice("foreign_tailnet_interface"));
}

#[tokio::test(start_paused = true)]
async fn missing_interface_after_start_blocks_without_permits() {
    let fakes = Fakes::default();
    fakes.w().no_iface_on_start = true;
    let h = Harness::new(intent(RoutingMode::A, false), fakes);
    h.daemon_up().await;
    h.connect().await;
    h.wait("blocked", blocked).await;
    h.settle().await;
    assert_eq!(h.fakes.count("mesh:permit"), 0);
    assert!(!h.fakes.w().ts_running);
}

#[tokio::test(start_paused = true)]
async fn tailscaled_exit_withdraws_permits_and_recovers() {
    let h = Harness::active(RoutingMode::A).await;
    {
        let mut w = h.fakes.w();
        w.ts_running = false;
        w.iface = None;
        w.log.clear();
    }
    assert!(h.handle.send(Input::TailscaledExited).await);
    h.settle().await;
    h.wait_phase(Phase::Active).await;
    let guard = h.fakes.pos("mesh:guard").expect("guard");
    assert!(guard < h.fakes.pos("mesh:permit").expect("permit"));
    assert_eq!(h.fakes.count("daemon-blocked:missing-interface"), 0);
}

#[tokio::test(start_paused = true)]
async fn rejected_permits_and_bad_permit_verification_never_become_active() {
    for fail_apply in [true, false] {
        let h = Harness::new(intent(RoutingMode::A, false), Fakes::default());
        h.daemon_up().await;
        {
            let mut w = h.fakes.w();
            w.fail_permit = fail_apply;
            w.bad_permit_check = !fail_apply;
        }
        h.connect().await;
        h.wait("blocked", blocked).await;
        h.settle().await;
        assert!(h.fakes.count("mesh:permit") > 0, "{fail_apply}");
        let w = h.fakes.w();
        assert!(!w.ts_running && w.lockdown, "{fail_apply}");
        assert!(w.mesh.as_ref().expect("guard").interface_name.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn replaced_interface_fails_the_health_check() {
    let h = Harness::active(RoutingMode::A).await;
    h.fakes.w().iface = Some(4242);
    assert!(h.handle.send(Input::HealthTick).await);
    h.wait("blocked", blocked).await;
    h.settle().await;
    assert!(!h.fakes.w().ts_running);
    assert!(
        h.fakes
            .w()
            .mesh
            .as_ref()
            .expect("guard")
            .interface_name
            .is_empty()
    );
}

// ---- Device lease (patch 0013) ---------------------------------------------

fn lease_harness(answer: Result<(bool, ShareState), ()>) -> Harness {
    let fakes = Fakes::default();
    fakes.w().lease = Some(answer);
    let h = Harness::new(intent(RoutingMode::A, false), fakes);
    let store = Store::open(&h.dir).expect("store");
    crate::share::save_share_record(
        &store,
        &crate::share::ServiceShareRecord {
            device_id: "dev-1".into(),
            device_name: "Happy Seagull".into(),
            key_generation: 1,
            bound_factors: Vec::new(),
            lease: true,
        },
    )
    .expect("save share record");
    h
}

#[tokio::test(start_paused = true)]
async fn healthy_rotated_lease_is_taken_before_connecting() {
    let h = lease_harness(Ok((true, ShareState::Healthy)));
    h.daemon_up().await;
    h.connect().await;
    h.settle().await;
    let take = h.fakes.pos("lease:take").expect("lease taken");
    let connect = h.fakes.pos("connect").expect("connected");
    assert!(take < connect, "{:?}", h.fakes.log());
    assert!(!h.has_notice("device_share_blocked"));
    h.tunnel_up().await;
    h.wait_phase(Phase::Active).await;
}

#[tokio::test(start_paused = true)]
async fn stale_lease_blocks_without_connecting() {
    let h = lease_harness(Ok((false, ShareState::Stale)));
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::Blocked(
        burrow_core::orchestrator::BlockReason::DeviceShareBlocked,
    ))
    .await;
    assert_eq!(h.fakes.count("lease:take"), 1, "{:?}", h.fakes.log());
    assert_eq!(h.fakes.count("connect"), 0, "{:?}", h.fakes.log());
    assert!(h.has_notice("device_share_blocked"));
    assert_eq!(
        h.handle.published().state.block_reason,
        v1::BlockReason::DeviceShareBlocked as i32
    );
    let w = h.fakes.w();
    assert!(!w.ts_running && w.lockdown);
}

#[tokio::test(start_paused = true)]
async fn lease_error_blocks_without_connecting() {
    let h = lease_harness(Err(()));
    h.daemon_up().await;
    h.connect().await;
    h.wait_phase(Phase::Blocked(
        burrow_core::orchestrator::BlockReason::DeviceShareBlocked,
    ))
    .await;
    assert_eq!(h.fakes.count("connect"), 0, "{:?}", h.fakes.log());
    assert_eq!(h.fakes.count("reconnect"), 0, "{:?}", h.fakes.log());
    assert!(h.has_notice("device_share_blocked"));
    let w = h.fakes.w();
    assert!(!w.ts_running && w.lockdown);
}

#[tokio::test(start_paused = true)]
async fn no_lease_record_never_takes_the_lease() {
    let h = Harness::new(intent(RoutingMode::A, false), Fakes::default());
    h.daemon_up().await;
    h.connect().await;
    h.settle().await;
    assert_eq!(h.fakes.count("lease:take"), 0);
    assert_eq!(h.fakes.count("connect"), 1);
}
