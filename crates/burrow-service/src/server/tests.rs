//! API tests against a real driver with inert fake daemons. Nothing here
//! touches the host network or a real daemon.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use burrow_core::orchestrator::{OrchestratorConfig, PersistedIntent};
use burrow_core::profile::{ProfileSet, ProtocolSettings};
use burrow_core::split_tunnel::RuleSet;
use tonic::Code;

use super::acl::Peer;
use super::*;
use crate::driver::{Deps, Driver, DriverConfig};
use crate::mullvad::{
    BoxFut, BoxStream, DaemonEvent, DaemonSettings, MeshConfig, MeshStatus, MullvadError,
    TunnelInfo,
};
use crate::persist::Store;
use crate::policy::{CheckResult, LiveVerifier, PolicyParams};
use crate::settings::ServiceSettings;
use crate::tailscale::{
    LocalApiError, Prefs, TailnetStatus, TailscaledControl, TailscaledError, UpOptions,
};

#[test]
fn share_passphrase_must_be_a_canonical_twelve_word_mnemonic() {
    let valid = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert!(validate_passphrase(valid).is_ok());
    assert!(validate_passphrase("secret").is_err());
}

#[test]
fn read_only_state_and_events_hide_network_and_profile_inventory() {
    let mut state = v1::State {
        tailnet: Some(v1::TailnetSummary {
            tailnet_name: "example.ts.net".into(),
            self_hostname: "workstation".into(),
            self_addresses: vec!["100.64.0.1".into()],
            exit_node_id: "peer-1".into(),
            peers_online: 2,
            ..Default::default()
        }),
        active_profile: Some(v1::ActiveProfile {
            profile_id: "trusted-home".into(),
            profile_name: "Home Wi-Fi".into(),
            ..Default::default()
        }),
        notices: vec![v1::Notice {
            severity: v1::Severity::Warning.into(),
            code: "profile_not_applied".into(),
            message: "Failed to apply profile Home Wi-Fi on wlan0".into(),
        }],
        ..Default::default()
    };

    redact_state_for_role(&mut state, Role::ReadOnly);
    let tailnet = state.tailnet.as_ref().unwrap();
    assert!(tailnet.tailnet_name.is_empty());
    assert!(tailnet.self_hostname.is_empty());
    assert!(tailnet.self_addresses.is_empty());
    assert!(tailnet.exit_node_id.is_empty());
    assert_eq!(tailnet.peers_online, 2);
    let profile = state.active_profile.as_ref().unwrap();
    assert!(profile.profile_id.is_empty());
    assert!(profile.profile_name.is_empty());
    assert_eq!(
        state.notices[0].message,
        "Details are hidden from read-only clients."
    );

    let mut event = v1::Event {
        kind: Some(v1::event::Kind::StateChanged(v1::StateChanged {
            state: Some(v1::State {
                tailnet: Some(v1::TailnetSummary {
                    tailnet_name: "example.ts.net".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        })),
        ..Default::default()
    };
    redact_event_for_role(&mut event, Role::ReadOnly);
    let Some(v1::event::Kind::StateChanged(changed)) = event.kind else {
        panic!("state change event expected");
    };
    assert!(
        changed
            .state
            .unwrap()
            .tailnet
            .unwrap()
            .tailnet_name
            .is_empty()
    );

    let mut event = v1::Event {
        kind: Some(v1::event::Kind::Notice(v1::Notice {
            severity: v1::Severity::Warning.into(),
            code: "profile_not_applied".into(),
            message: "Failed to apply profile Home Wi-Fi on wlan0".into(),
        })),
        ..Default::default()
    };
    redact_event_for_role(&mut event, Role::ReadOnly);
    let Some(v1::event::Kind::Notice(notice)) = event.kind else {
        panic!("notice event expected");
    };
    assert_eq!(notice.code, "profile_not_applied");
    assert_eq!(notice.message, "Details are hidden from read-only clients.");
}

/// Shared fake state for all four daemon interfaces.
#[derive(Default)]
struct Fake {
    tailscaled_running: AtomicBool,
    status_calls: AtomicUsize,
    prefs_calls: AtomicUsize,
    logged_in: AtomicBool,
    share_unsupported: AtomicBool,
    shared: AtomicBool,
    /// When set, `adopt_device` fails with this daemon message.
    adopt_error: std::sync::Mutex<Option<String>>,
    /// Device id of the last `adopt_device` call.
    adopted: std::sync::Mutex<Option<String>>,
}

fn ready<'a, T: Send + 'a>(v: T) -> BoxFut<'a, T> {
    Box::pin(std::future::ready(v))
}

fn ok<'a, E: Send + 'a>() -> BoxFut<'a, Result<(), E>> {
    ready(Ok(()))
}

impl MullvadControl for Fake {
    fn tunnel_state(&self) -> BoxFut<'_, Result<TunnelInfo, MullvadError>> {
        ready(Ok(TunnelInfo::unknown()))
    }
    fn settings(&self) -> BoxFut<'_, Result<DaemonSettings, MullvadError>> {
        ready(Ok(DaemonSettings {
            lockdown_mode: true,
            allow_lan: false,
            auto_connect: false,
            location: None,
        }))
    }
    fn events(
        &self,
    ) -> BoxFut<'_, Result<BoxStream<Result<DaemonEvent, MullvadError>>, MullvadError>> {
        Box::pin(std::future::pending())
    }
    fn connect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn disconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn reconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn set_lockdown_mode(&self, _: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn set_allow_lan(&self, _: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn set_protocol(&self, _: ProtocolSettings) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn set_location(&self, _: RelayLocation) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn list_relays(&self) -> BoxFut<'_, Result<v1::ListRelaysResponse, MullvadError>> {
        ready(Ok(v1::ListRelaysResponse::default()))
    }
    fn set_mesh_integration(&self, _: Option<MeshConfig>) -> BoxFut<'_, Result<(), MullvadError>> {
        ok()
    }
    fn mesh_status(&self) -> BoxFut<'_, Result<MeshStatus, MullvadError>> {
        ready(Ok(MeshStatus {
            config: None,
            enforced: false,
        }))
    }
    fn login_account(&self, _account_number: SecretString) -> BoxFut<'_, Result<(), MullvadError>> {
        self.logged_in.store(true, Ordering::SeqCst);
        ok()
    }
    fn logout_account(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.logged_in.store(false, Ordering::SeqCst);
        ok()
    }
    fn account_status(&self) -> BoxFut<'_, Result<AccountDeviceInfo, MullvadError>> {
        if self.logged_in.load(Ordering::SeqCst) {
            ready(Ok(AccountDeviceInfo {
                state: AccountDeviceState::LoggedIn,
                device_name: "Happy Seagull".into(),
                device_id: "dev-001".into(),
                expiry_unix_secs: Some(1_800_000_000),
            }))
        } else {
            ready(Ok(AccountDeviceInfo {
                state: AccountDeviceState::LoggedOut,
                device_name: String::new(),
                device_id: String::new(),
                expiry_unix_secs: None,
            }))
        }
    }
    fn device_share_status(
        &self,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        if self.share_unsupported.load(Ordering::SeqCst) {
            return ready(Err(MullvadError::Unsupported("GetDeviceShareStatus")));
        }
        if self.shared.load(Ordering::SeqCst) {
            ready(Ok(crate::mullvad::share_ext::DaemonShareStatus {
                state: burrow_core::device_share::state::ShareState::Healthy,
                device_name: "Happy Seagull".into(),
                device_id: "dev-share-001".into(),
                key_generation: 3,
                bound_factors: vec!["SMBIOS UUID".into()],
                lease: false,
                recent_takeovers: 0,
            }))
        } else {
            ready(Ok(crate::mullvad::share_ext::DaemonShareStatus {
                state: burrow_core::device_share::state::ShareState::NotShared,
                device_name: String::new(),
                device_id: String::new(),
                key_generation: 0,
                bound_factors: Vec::new(),
                lease: false,
                recent_takeovers: 0,
            }))
        }
    }
    fn export_device_share(
        &self,
        _req: crate::mullvad::DaemonShareExportReq,
    ) -> BoxFut<'_, Result<Vec<u8>, MullvadError>> {
        if self.share_unsupported.load(Ordering::SeqCst) {
            return ready(Err(MullvadError::Unsupported("ExportDeviceShare")));
        }
        self.shared.store(true, Ordering::SeqCst);
        ready(Ok(b"BRWSHR01fakebundle".to_vec()))
    }
    fn import_device_share(
        &self,
        req: crate::mullvad::DaemonShareImportReq,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        if self.share_unsupported.load(Ordering::SeqCst) {
            return ready(Err(MullvadError::Unsupported("ImportDeviceShare")));
        }
        if !req.dry_run {
            self.shared.store(true, Ordering::SeqCst);
        }
        ready(Ok(crate::mullvad::share_ext::DaemonShareStatus {
            state: burrow_core::device_share::state::ShareState::Healthy,
            device_name: "Happy Seagull".into(),
            device_id: "dev-share-001".into(),
            key_generation: 3,
            bound_factors: vec!["SMBIOS UUID".into()],
            lease: false,
            recent_takeovers: 0,
        }))
    }
    fn takeover_device_share(
        &self,
        _expected_device_id: String,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        if self.share_unsupported.load(Ordering::SeqCst) {
            return ready(Err(MullvadError::Unsupported("TakeoverDeviceShare")));
        }
        ready(Ok(crate::mullvad::share_ext::DaemonShareStatus {
            state: burrow_core::device_share::state::ShareState::Healthy,
            device_name: "Happy Seagull".into(),
            device_id: "dev-share-001".into(),
            key_generation: 4,
            bound_factors: vec!["SMBIOS UUID".into()],
            lease: false,
            recent_takeovers: 0,
        }))
    }
    fn leave_device_share(
        &self,
        _remove_device_from_account: bool,
        _expected_device_id: String,
    ) -> BoxFut<'_, Result<(), MullvadError>> {
        if self.share_unsupported.load(Ordering::SeqCst) {
            return ready(Err(MullvadError::Unsupported("LeaveDeviceShare")));
        }
        self.shared.store(false, Ordering::SeqCst);
        ok()
    }
    fn adopt_device(
        &self,
        _account: SecretString,
        device_id: String,
        _confirm_remove_current_device: bool,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        if let Some(msg) = self.adopt_error.lock().unwrap().clone() {
            return ready(Err(MullvadError::Rejected(msg)));
        }
        *self.adopted.lock().unwrap() = Some(device_id.clone());
        ready(Ok(crate::mullvad::share_ext::DaemonShareStatus {
            state: burrow_core::device_share::state::ShareState::Healthy,
            device_name: "Happy Seagull".into(),
            device_id,
            key_generation: 1,
            bound_factors: vec!["SMBIOS UUID".into()],
            lease: true,
            recent_takeovers: 2,
        }))
    }
}

impl TailscaledControl for Fake {
    fn start(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        ok()
    }
    fn stop(&self) -> BoxFut<'_, Result<(), TailscaledError>> {
        ok()
    }
    fn is_running(&self) -> bool {
        self.tailscaled_running.load(Ordering::SeqCst)
    }
}

impl LocalApi for Fake {
    fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        ready(Ok(TailnetStatus::default()))
    }
    fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>> {
        self.prefs_calls.fetch_add(1, Ordering::SeqCst);
        ready(Ok(Prefs::default()))
    }
    fn up(&self, _: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>> {
        ready(Ok(None))
    }
    fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>> {
        ok()
    }
    fn set_exit_node(&self, _: Option<String>, _: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        ok()
    }
}

impl LiveVerifier for Fake {
    fn check(&self, _: RoutingMode, _: Option<MeshConfig>) -> BoxFut<'_, Vec<CheckResult>> {
        ready(Vec::new())
    }
    fn interface_index<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<Option<u32>, String>> {
        ready(Ok(None))
    }
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Harness {
    service: BurrowService,
    /// Owns the driver until a test runs it.
    // Held so the driver outlives the server; only Windows tests take it.
    #[cfg_attr(not(windows), allow(dead_code))]
    driver: Option<Driver>,
    _dir: TempDir,
}

fn harness_with(fake: Arc<Fake>) -> Harness {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "burrow-server-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let deps = Deps {
        mullvad: fake.clone(),
        tailscaled: fake.clone(),
        localapi: fake.clone(),
        verifier: fake.clone(),
        arbiter: None,
    };
    let (driver, handle) = Driver::new(
        DriverConfig {
            orchestrator: OrchestratorConfig::default(),
            policy: PolicyParams {
                interface: "burrow-test0".into(),
                target: crate::settings::MeshTarget::Burrow,
            },
            protected: ProtectedComponents::default(),
            backend: burrow_core::backend::BackendCapabilities::owned(
                burrow_core::backend::Os::Windows,
                burrow_core::backend::TailnetFlavor::Kernel,
            ),
        },
        deps,
        Store::open(&dir).expect("store"),
        PersistedIntent {
            mode: RoutingMode::A,
            want_connected: false,
            lockdown_enabled: true,
        },
        ServiceSettings::default(),
        ProfileSet::default(),
        RuleSet::default(),
    );
    Harness {
        service: BurrowService::new(
            handle,
            fake.clone(),
            fake,
            ProtectedComponents::default(),
            Store::open(&dir).unwrap(),
        ),
        driver: Some(driver),
        _dir: TempDir(dir),
    }
}

fn harness() -> Harness {
    harness_with(Arc::new(Fake::default()))
}

/// A request as the listener would deliver it.
fn from_peer<T>(message: T, uid: u32, role: Role) -> Request<T> {
    let mut request = Request::new(message);
    request.extensions_mut().insert(Peer {
        uid,
        gid: uid,
        pid: Some(1),
        role,
    });
    request
}

fn reader<T>(message: T) -> Request<T> {
    from_peer(message, 1000, Role::ReadOnly)
}

fn operator<T>(message: T) -> Request<T> {
    from_peer(message, 0, Role::Operator)
}

fn code<T>(result: Result<T, Status>) -> Option<Code> {
    result.err().map(|status| status.code())
}

#[tokio::test]
async fn subscriptions_are_limited_per_peer_and_keep_operator_capacity() {
    let h = harness();
    let s = &h.service;
    let mut held = Vec::new();
    // One user cannot take more than its share.
    for _ in 0..quota::MAX_PER_PEER {
        let r = s
            .subscribe_state(from_peer(
                v1::SubscribeStateRequest {},
                1000,
                Role::ReadOnly,
            ))
            .await;
        held.push(r.ok().map(|r| r.into_inner()));
        assert!(held.last().is_some_and(Option::is_some));
    }
    let over = s
        .subscribe_events(from_peer(
            v1::SubscribeEventsRequest {},
            1000,
            Role::ReadOnly,
        ))
        .await;
    assert_eq!(code(over), Some(Code::ResourceExhausted));
    // Other users fill the read-only share; operators still get in.
    let mut uid = 2000;
    while held.len() < quota::MAX_SUBSCRIPTIONS - quota::OPERATOR_RESERVE {
        let r = s
            .subscribe_state(from_peer(v1::SubscribeStateRequest {}, uid, Role::ReadOnly))
            .await;
        if r.is_err() {
            uid += 1;
            continue;
        }
        held.push(r.ok().map(|r| r.into_inner()));
    }
    let full = s
        .subscribe_state(from_peer(
            v1::SubscribeStateRequest {},
            9999,
            Role::ReadOnly,
        ))
        .await;
    assert_eq!(code(full), Some(Code::ResourceExhausted));
    let op = s
        .subscribe_state(from_peer(v1::SubscribeStateRequest {}, 0, Role::Operator))
        .await;
    assert!(op.is_ok());
}

#[tokio::test]
async fn read_only_peers_get_no_ssids_peers_or_paths() {
    let h = harness();
    let s = &h.service;
    let denied = Some(Code::PermissionDenied);
    assert_eq!(
        code(
            s.list_network_profiles(reader(v1::ListNetworkProfilesRequest {}))
                .await
        ),
        denied
    );
    assert_eq!(
        code(
            s.list_tailnet_peers(reader(v1::ListTailnetPeersRequest {}))
                .await
        ),
        denied
    );
    assert_eq!(
        code(
            s.list_split_tunnel_rules(reader(v1::ListSplitTunnelRulesRequest {}))
                .await
        ),
        denied
    );
    // Status stays readable.
    assert!(s.get_state(reader(v1::GetStateRequest {})).await.is_ok());
    assert!(
        s.get_settings(reader(v1::GetSettingsRequest {}))
            .await
            .is_ok()
    );
    // Operators get all three.
    assert!(
        s.list_network_profiles(operator(v1::ListNetworkProfilesRequest {}))
            .await
            .is_ok()
    );
    assert!(
        s.list_tailnet_peers(operator(v1::ListTailnetPeersRequest {}))
            .await
            .is_ok()
    );
    assert!(
        s.list_split_tunnel_rules(operator(v1::ListSplitTunnelRulesRequest {}))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn account_login_logout_status_and_acl() {
    let h = harness();
    let s = &h.service;
    let denied = Some(Code::PermissionDenied);

    // Read-only peers cannot login, logout, or read account status.
    assert_eq!(
        code(
            s.login_account(reader(v1::LoginAccountRequest {
                account_number: "0000000000000000".into(),
            }))
            .await
        ),
        denied
    );
    assert_eq!(
        code(s.logout_account(reader(v1::LogoutAccountRequest {})).await),
        denied
    );
    assert_eq!(
        code(
            s.get_account_status(reader(v1::GetAccountStatusRequest {}))
                .await
        ),
        denied
    );

    // Invalid account numbers are rejected without echoing the input.
    let bad = s
        .login_account(operator(v1::LoginAccountRequest {
            account_number: "not-an-account-9999".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(bad.code(), Code::InvalidArgument);
    assert!(!bad.message().contains("9999"));

    // Initial status is logged out.
    let st = s
        .get_account_status(operator(v1::GetAccountStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.state, v1::AccountDeviceState::LoggedOut as i32);

    // Logging in succeeds and does not lift lockdown or change connection intent.
    let before = s
        .get_state(operator(v1::GetStateRequest {}))
        .await
        .unwrap()
        .into_inner();
    let st = s
        .login_account(operator(v1::LoginAccountRequest {
            account_number: "1111 2222 3333 4444".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.state, v1::AccountDeviceState::LoggedIn as i32);
    assert_eq!(st.device_name, "Happy Seagull");
    assert_eq!(st.device_id, "dev-001");
    assert!(st.expiry.is_some());
    let after = s
        .get_state(operator(v1::GetStateRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(before.phase, after.phase);
    assert_eq!(before.lockdown_enabled, after.lockdown_enabled);

    // Logging out transitions back to logged out.
    s.logout_account(operator(v1::LogoutAccountRequest {}))
        .await
        .unwrap();
    let st = s
        .get_account_status(operator(v1::GetAccountStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.state, v1::AccountDeviceState::LoggedOut as i32);
}

#[tokio::test]
async fn device_share_rpcs_acl_and_login_guard() {
    let fake = Arc::new(Fake::default());
    let h = harness_with(fake.clone());
    let s = &h.service;
    let denied = Some(Code::PermissionDenied);

    // Mutating device-share RPCs require Operator.
    assert_eq!(
        code(
            s.export_device_share(reader(v1::ExportDeviceShareRequest {
                vault: None,
                ttl_seconds: 3600,
            }))
            .await
        ),
        denied
    );
    assert_eq!(
        code(
            s.import_device_share(reader(v1::ImportDeviceShareRequest {
                bundle: vec![1, 2, 3],
                passphrase: "secret".into(),
                account_number: String::new(),
                dry_run: false,
                confirm_remove_current_device: false,
            }))
            .await
        ),
        denied
    );
    assert_eq!(
        code(
            s.takeover_device_share(reader(v1::TakeoverDeviceShareRequest {
                expected_device_id: "dev-share-001".into(),
            }))
            .await
        ),
        denied
    );
    assert_eq!(
        code(
            s.leave_device_share(reader(v1::LeaveDeviceShareRequest {
                remove_device_from_account: false,
                expected_device_id: "dev-share-001".into(),
            }))
            .await
        ),
        denied
    );

    // Read-only status omits device inventory details.
    fake.shared.store(true, Ordering::SeqCst);
    let ro = s
        .get_device_share_status(reader(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ro.state, v1::DeviceShareState::Healthy as i32);
    assert!(ro.device_name.is_empty());
    assert!(ro.device_id.is_empty());

    let op = s
        .get_device_share_status(operator(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(op.device_id, "dev-share-001");

    // Persist a service-side share record: LoginAccount must be refused until leave.
    crate::share::save_share_record(
        &s.store,
        &crate::share::ServiceShareRecord {
            device_id: "dev-share-001".into(),
            device_name: "Happy Seagull".into(),
            key_generation: 3,
            bound_factors: vec!["SMBIOS UUID".into()],
            lease: false,
        },
    )
    .unwrap();
    let login_err = s
        .login_account(operator(v1::LoginAccountRequest {
            account_number: "1111222233334444".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(login_err.code(), Code::FailedPrecondition);

    // Logout must not invalidate a device shared with the other OS.
    fake.logged_in.store(true, Ordering::SeqCst);
    let logout_err = s
        .logout_account(operator(v1::LogoutAccountRequest {}))
        .await
        .unwrap_err();
    assert_eq!(logout_err.code(), Code::FailedPrecondition);
    assert!(fake.logged_in.load(Ordering::SeqCst));

    // If the daemon does not support device sharing while a share record exists,
    // status fails closed as Corrupt (blocked).
    fake.share_unsupported.store(true, Ordering::SeqCst);
    let ro = s
        .get_device_share_status(reader(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ro.state, v1::DeviceShareState::Corrupt as i32);
    assert!(ro.device_name.is_empty());
    assert!(ro.device_id.is_empty());

    let st = s
        .get_device_share_status(operator(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.state, v1::DeviceShareState::Corrupt as i32);
    assert!(st.guidance.contains("does not support device sharing"));

    // Leaving clears the local share record and unblocks LoginAccount.
    s.leave_device_share(operator(v1::LeaveDeviceShareRequest {
        remove_device_from_account: false,
        expected_device_id: "dev-share-001".into(),
    }))
    .await
    .unwrap();

    // Without a local share record, an unpatched daemon reports Unimplemented.
    let err = s
        .get_device_share_status(operator(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unimplemented);

    fake.share_unsupported.store(false, Ordering::SeqCst);
    s.login_account(operator(v1::LoginAccountRequest {
        account_number: "1111222233334444".into(),
    }))
    .await
    .unwrap();
}

/// The whole Windows path: pipe, impersonated identity, replayed preface,
/// HTTP/2 and per-RPC authorization.
#[cfg(windows)]
#[tokio::test]
async fn serves_grpc_over_the_pipe_with_the_connection_role() {
    use burrow_proto::v1::burrow_client::BurrowClient;
    use tonic::transport::{Endpoint, Server};

    use super::acl::AccessPolicy;

    let h = harness();
    let (name, listener) = pipe::test_listener("grpc", 4).expect("pipe");
    let incoming = pipe::incoming(
        listener,
        AccessPolicy {
            operator_gid: None,
            public_read: true,
            service_uid: 0,
        },
    );
    let state = h.service.state();
    let Harness {
        service,
        driver,
        _dir,
    } = h;
    tokio::spawn(
        Server::builder()
            .add_service(service.into_server())
            .serve_with_incoming(incoming),
    );

    let channel = Endpoint::from_static("http://burrow.test")
        .connect_with_connector(tower::service_fn(move |_| {
            let name = name.clone();
            // The test server is unprivileged, so skip owner verification.
            async move { burrow_winsys::open_pipe(&name).map(hyper_util::rt::TokioIo::new) }
        }))
        .await
        .expect("connect");
    let mut client = BurrowClient::new(channel);
    let got = client
        .get_state(v1::GetStateRequest {})
        .await
        .expect("read-class RPC")
        .into_inner();
    assert_eq!(got, state);
    // An unelevated test run is read-only; an elevated one is an operator.
    let listed = client
        .list_network_profiles(v1::ListNetworkProfilesRequest {})
        .await;
    assert!(matches!(code(listed), None | Some(Code::PermissionDenied)));
    drop(driver);
}

/// `AdoptDevice` checks the hardware identity before its arguments; hosts
/// without readable SMBIOS cannot run the argument tests.
fn smbios_available() -> bool {
    let ok = crate::share::read_local_smbios_factors().is_ok();
    if !ok {
        eprintln!("skipping: SMBIOS hardware identity unavailable on this host");
    }
    ok
}

const ACCOUNT: &str = "1111222233334444";

fn adopt(account: &str, device_id: &str, from_installed_app: bool) -> v1::AdoptDeviceRequest {
    v1::AdoptDeviceRequest {
        account_number: account.into(),
        device_id: device_id.into(),
        from_installed_app,
        confirm_remove_current_device: false,
    }
}

struct InstalledApp(Result<(&'static str, &'static str), &'static str>);

impl crate::coexist::InstalledDeviceSource for InstalledApp {
    fn installed_device(&self) -> BoxFut<'_, Result<(SecretString, String), MullvadError>> {
        ready(match self.0 {
            Ok((account, id)) => Ok((SecretString::new(account.into()), id.into())),
            Err(m) => Err(MullvadError::Unavailable(m.into())),
        })
    }
}

fn no_share_record(store: &Store) -> bool {
    matches!(
        crate::share::load_share_record(store),
        crate::share::ShareRecordPresence::Missing
    )
}

#[tokio::test]
async fn adopt_device_is_operator_only() {
    let fake = Arc::new(Fake::default());
    let h = harness_with(fake.clone());
    let err = h
        .service
        .adopt_device(reader(adopt(ACCOUNT, "dev-adopt-1", false)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(fake.adopted.lock().unwrap().is_none());
    assert!(no_share_record(&h.service.store));
}

#[tokio::test]
async fn adopt_device_rejects_invalid_arguments() {
    if !smbios_available() {
        return;
    }
    let fake = Arc::new(Fake::default());
    let h = harness_with(fake.clone());
    let s = &h.service;
    let long = "d".repeat(129);
    for id in ["", "   ", long.as_str()] {
        assert_eq!(
            code(s.adopt_device(operator(adopt(ACCOUNT, id, false))).await),
            Some(Code::InvalidArgument),
            "device_id {id:?}"
        );
    }
    assert!(fake.adopted.lock().unwrap().is_none());
    assert!(no_share_record(&s.store));

    // A bad account number is rejected without echoing it back.
    let err = s
        .adopt_device(operator(adopt("not-an-account", "dev-adopt-1", false)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(!err.message().contains("not-an-account"));

    // from_installed_app takes neither an account nor a device id.
    for (account, id) in [(ACCOUNT, ""), ("", "dev-adopt-1"), (ACCOUNT, "dev-adopt-1")] {
        let err = s
            .adopt_device(operator(adopt(account, id, true)))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "{account:?} {id:?}");
        assert!(!err.message().contains(ACCOUNT));
    }
    assert!(fake.adopted.lock().unwrap().is_none());

    // Exactly 128 bytes is still accepted.
    let max = "d".repeat(128);
    s.adopt_device(operator(adopt(ACCOUNT, &max, false)))
        .await
        .unwrap();
    assert_eq!(fake.adopted.lock().unwrap().as_deref(), Some(max.as_str()));
}

#[tokio::test]
async fn adopt_from_installed_app_needs_a_source() {
    if !smbios_available() {
        return;
    }
    let fake = Arc::new(Fake::default());
    let h = harness_with(fake.clone());
    let err = h
        .service
        .adopt_device(operator(adopt("", "", true)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(fake.adopted.lock().unwrap().is_none());
    assert!(no_share_record(&h.service.store));
}

#[tokio::test]
async fn adopt_from_installed_app_uses_its_device() {
    if !smbios_available() {
        return;
    }
    let fake = Arc::new(Fake::default());
    let Harness {
        service,
        driver,
        _dir,
    } = harness_with(fake.clone());
    let service =
        service.with_installed_app(Arc::new(InstalledApp(Ok((ACCOUNT, "dev-installed")))));
    let st = service
        .adopt_device(operator(adopt("", "", true)))
        .await
        .unwrap()
        .into_inner();
    assert!(st.lease);
    assert_eq!(st.device_id, "dev-installed");
    assert_eq!(
        fake.adopted.lock().unwrap().as_deref(),
        Some("dev-installed")
    );
    drop(driver);

    let fake = Arc::new(Fake::default());
    let Harness {
        service,
        driver,
        _dir,
    } = harness_with(fake.clone());
    let service = service.with_installed_app(Arc::new(InstalledApp(Err("app not running"))));
    let err = service
        .adopt_device(operator(adopt("", "", true)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(fake.adopted.lock().unwrap().is_none());
    assert!(no_share_record(&service.store));
    drop(driver);
}

#[tokio::test]
async fn adopt_device_persists_a_lease_record_and_hides_ids_from_readers() {
    if !smbios_available() {
        return;
    }
    let fake = Arc::new(Fake::default());
    let h = harness_with(fake.clone());
    let s = &h.service;
    let st = s
        .adopt_device(operator(adopt(
            "1111 2222-3333 4444",
            " dev-adopt-1 ",
            false,
        )))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.state, v1::DeviceShareState::Healthy as i32);
    assert!(st.lease);
    assert_eq!(st.recent_takeovers, 2);
    assert_eq!(st.device_id, "dev-adopt-1");
    assert_eq!(fake.adopted.lock().unwrap().as_deref(), Some("dev-adopt-1"));

    let crate::share::ShareRecordPresence::Present(rec) = crate::share::load_share_record(&s.store)
    else {
        panic!("share record expected");
    };
    assert!(rec.lease);
    assert_eq!(rec.device_id, "dev-adopt-1");
    // The account number is never persisted.
    for entry in std::fs::read_dir(&h._dir.0).unwrap().flatten() {
        if entry.path().is_file() {
            let bytes = std::fs::read(entry.path()).unwrap_or_default();
            assert!(!String::from_utf8_lossy(&bytes).contains(ACCOUNT));
        }
    }

    // A read-only peer's adopt response would hide the id too.
    let ro = share_status_to_proto(
        crate::mullvad::share_ext::DaemonShareStatus {
            state: burrow_core::device_share::state::ShareState::Healthy,
            device_name: "Happy Seagull".into(),
            device_id: "dev-adopt-1".into(),
            key_generation: 1,
            bound_factors: Vec::new(),
            lease: true,
            recent_takeovers: 2,
        },
        Role::ReadOnly,
    );
    assert!(ro.device_id.is_empty());
    assert!(ro.device_name.is_empty());
    assert!(ro.lease);
    assert_eq!(ro.recent_takeovers, 2);

    // Status after adopting: operators see the device, readers do not.
    fake.shared.store(true, Ordering::SeqCst);
    let ro = s
        .get_device_share_status(reader(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert!(ro.device_id.is_empty());
    assert!(ro.device_name.is_empty());
    let op = s
        .get_device_share_status(operator(v1::GetDeviceShareStatusRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert!(!op.device_id.is_empty());
}

#[tokio::test]
async fn adopt_device_scrubs_the_account_number_from_daemon_errors() {
    if !smbios_available() {
        return;
    }
    let spaced = "1111 2222 3333 4444";
    let dashed = "1111-2222-3333-4444";
    for input in [ACCOUNT, spaced, dashed] {
        for echoed in [ACCOUNT, spaced, dashed] {
            let fake = Arc::new(Fake::default());
            *fake.adopt_error.lock().unwrap() =
                Some(format!("account {echoed} has no device dev-adopt-1"));
            let h = harness_with(fake.clone());
            let err = h
                .service
                .adopt_device(operator(adopt(input, "dev-adopt-1", false)))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::FailedPrecondition);
            let digits: String = err
                .message()
                .chars()
                .filter(char::is_ascii_digit)
                .collect();
            assert!(
                !digits.contains(ACCOUNT),
                "account leaked for input {input:?}, echo {echoed:?}: {}",
                err.message()
            );
            assert!(no_share_record(&h.service.store));
        }
    }
}
