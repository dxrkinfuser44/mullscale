#![allow(clippy::unwrap_used)]

use std::sync::Mutex as StdMutex;

use burrow_core::profile::ProtocolSettings;
use burrow_core::redact::SecretString;
use tokio_stream::StreamExt;

use super::*;
use crate::mullvad::{AccountDeviceInfo, BoxFut, BoxStream, DaemonEvent, MeshConfig, MeshStatus};
use crate::server::acl::Peer;
use crate::tailscale::{Peer as MeshPeer, UpOptions};

/// Records every call that would change something.
#[derive(Default)]
struct Fake {
    version: String,
    down: bool,
    backend: BackendState,
    calls: StdMutex<Vec<String>>,
}

impl Fake {
    fn log(&self, what: impl Into<String>) {
        self.calls.lock().unwrap().push(what.into());
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

fn ready<'a, T: Send + 'a>(v: T) -> BoxFut<'a, T> {
    Box::pin(async move { v })
}

fn ok<'a>() -> BoxFut<'a, Result<(), MullvadError>> {
    ready(Ok(()))
}

fn unused<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, MullvadError>> {
    ready(Err(MullvadError::Unsupported("unused")))
}

impl MullvadControl for Fake {
    fn daemon_version(&self) -> BoxFut<'_, Result<String, MullvadError>> {
        ready(Ok(self.version.clone()))
    }
    fn tunnel_state(&self) -> BoxFut<'_, Result<TunnelInfo, MullvadError>> {
        if self.down {
            return ready(Err(MullvadError::Unavailable("gone".into())));
        }
        let mut info = TunnelInfo::unknown();
        info.kind = TunnelKind::Connected;
        ready(Ok(info))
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
        unused()
    }
    fn connect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log("connect");
        ok()
    }
    fn disconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log("disconnect");
        ok()
    }
    fn reconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log("reconnect");
        ok()
    }
    fn set_lockdown_mode(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log(format!("lockdown {enabled}"));
        ok()
    }
    fn set_allow_lan(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log(format!("allow_lan {enabled}"));
        ok()
    }
    fn set_protocol(&self, _: ProtocolSettings) -> BoxFut<'_, Result<(), MullvadError>> {
        unused()
    }
    fn set_location(&self, l: RelayLocation) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log(format!("location {}", l.to_proto().country_code));
        ok()
    }
    fn list_relays(&self) -> BoxFut<'_, Result<v1::ListRelaysResponse, MullvadError>> {
        ready(Ok(v1::ListRelaysResponse::default()))
    }
    fn set_mesh_integration(&self, _: Option<MeshConfig>) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log("mesh integration");
        ok()
    }
    fn mesh_status(&self) -> BoxFut<'_, Result<MeshStatus, MullvadError>> {
        unused()
    }
    fn login_account(&self, _: SecretString) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log("login");
        ok()
    }
    fn logout_account(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        self.log("logout");
        ok()
    }
    fn account_status(&self) -> BoxFut<'_, Result<AccountDeviceInfo, MullvadError>> {
        unused()
    }
    fn device_share_status(
        &self,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        unused()
    }
    fn export_device_share(
        &self,
        _: crate::mullvad::DaemonShareExportReq,
    ) -> BoxFut<'_, Result<Vec<u8>, MullvadError>> {
        unused()
    }
    fn import_device_share(
        &self,
        _: crate::mullvad::DaemonShareImportReq,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        unused()
    }
    fn takeover_device_share(
        &self,
        _: String,
    ) -> BoxFut<'_, Result<crate::mullvad::share_ext::DaemonShareStatus, MullvadError>> {
        unused()
    }
    fn leave_device_share(&self, _: bool, _: String) -> BoxFut<'_, Result<(), MullvadError>> {
        unused()
    }
}

impl LocalApi for Fake {
    fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>> {
        ready(Ok(TailnetStatus {
            backend_state: self.backend,
            peers: vec![MeshPeer {
                id: "exit1".into(),
                exit_node_option: true,
                online: true,
                ..Default::default()
            }],
            ..Default::default()
        }))
    }
    fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>> {
        ready(Ok(Prefs::default()))
    }
    fn up(&self, _: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>> {
        self.log("full up");
        ready(Ok(None))
    }
    fn set_want_running(&self, on: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        self.log(format!("want_running {on}"));
        ready(Ok(()))
    }
    fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>> {
        self.set_want_running(false)
    }
    fn set_exit_node(&self, id: Option<String>, _: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        self.log(format!("exit {id:?}"));
        ready(Ok(()))
    }
}

fn service(fake: Fake) -> (HarnessService, Arc<Fake>) {
    let fake = Arc::new(fake);
    (HarnessService::new(fake.clone(), fake.clone()), fake)
}

fn supported_fake() -> Fake {
    Fake {
        version: "2026.5".into(),
        backend: BackendState::Running,
        ..Default::default()
    }
}

fn as_role<T>(role: Role, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .extensions_mut()
        .insert(Peer::windows(1, false, role));
    request
}

fn op<T>(message: T) -> Request<T> {
    as_role(Role::Operator, message)
}

#[tokio::test]
async fn state_is_never_reported_as_protected() {
    let (s, _) = service(supported_fake());
    let state = s
        .get_state(op(v1::GetStateRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(state.protection, v1::ProtectionStatus::Unmanaged as i32);
    assert_eq!(state.target_mode, v1::RoutingMode::Unspecified as i32);
    assert!(state.lockdown_enabled);
    assert!(state.notices.iter().any(|n| n.code == "harness_mode"));
    assert_eq!(
        state.tunnel.unwrap().kind,
        v1::TunnelStateKind::Connected as i32
    );
}

#[tokio::test]
async fn unreachable_vpn_app_is_unknown_not_disconnected() {
    let (s, _) = service(Fake {
        down: true,
        ..supported_fake()
    });
    let state = s
        .get_state(op(v1::GetStateRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        state.tunnel.unwrap().kind,
        v1::TunnelStateKind::Unspecified as i32
    );
    assert!(state.notices.iter().any(|n| n.code == "vpn_unreachable"));
}

#[tokio::test]
async fn controls_reach_the_apps() {
    let (s, fake) = service(supported_fake());
    s.start_connection(op(v1::StartConnectionRequest::default()))
        .await
        .unwrap();
    s.stop_connection(op(v1::StopConnectionRequest {}))
        .await
        .unwrap();
    s.reconnect(op(v1::ReconnectRequest {})).await.unwrap();
    s.set_location(op(v1::SetLocationRequest {
        location: Some(v1::RelayLocation {
            country_code: "se".into(),
            ..Default::default()
        }),
    }))
    .await
    .unwrap();
    s.tailnet_down(op(v1::TailnetDownRequest {})).await.unwrap();
    s.tailnet_up(op(v1::TailnetUpRequest::default()))
        .await
        .unwrap();
    s.set_exit_node(op(v1::SetExitNodeRequest {
        peer_id: "exit1".into(),
        allow_lan_access: false,
    }))
    .await
    .unwrap();
    assert_eq!(
        fake.calls(),
        [
            "connect",
            "disconnect",
            "reconnect",
            "location se",
            "want_running false",
            "want_running true",
            "exit Some(\"exit1\")",
        ]
    );
}

#[tokio::test]
async fn untested_vpn_version_is_status_only() {
    let (s, fake) = service(Fake {
        version: "2027.1".into(),
        ..supported_fake()
    });
    let e = s
        .start_connection(op(v1::StartConnectionRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), tonic::Code::FailedPrecondition);
    assert!(
        s.stop_connection(op(v1::StopConnectionRequest {}))
            .await
            .is_err()
    );
    assert!(s.list_relays(op(v1::ListRelaysRequest {})).await.is_err());
    let state = s
        .get_state(op(v1::GetStateRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert!(
        state
            .notices
            .iter()
            .any(|n| n.code == "vpn_version_untested")
    );
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn read_only_peers_cannot_change_anything() {
    let (s, fake) = service(supported_fake());
    let e = s
        .start_connection(as_role(
            Role::ReadOnly,
            v1::StartConnectionRequest::default(),
        ))
        .await
        .unwrap_err();
    assert_eq!(e.code(), tonic::Code::PermissionDenied);
    assert!(
        s.list_tailnet_peers(as_role(Role::ReadOnly, v1::ListTailnetPeersRequest {}))
            .await
            .is_err()
    );
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn things_that_need_burrows_daemons_are_refused() {
    let (s, fake) = service(supported_fake());
    let mode = s
        .start_connection(op(v1::StartConnectionRequest {
            mode: v1::RoutingMode::A as i32,
            confirm_weaker: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(mode.code(), tonic::Code::FailedPrecondition);
    assert!(
        s.login_account(op(v1::LoginAccountRequest::default()))
            .await
            .is_err()
    );
    assert!(
        s.set_mesh_integration(op(v1::SetMeshIntegrationRequest { enabled: true }))
            .await
            .is_err()
    );
    assert!(
        s.set_exit_node(op(v1::SetExitNodeRequest {
            peer_id: "stranger".into(),
            allow_lan_access: false,
        }))
        .await
        .is_err()
    );
    assert!(
        s.tailnet_up(op(v1::TailnetUpRequest {
            auth_key: "tskey-x".into(),
            ..Default::default()
        }))
        .await
        .is_err()
    );
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn signed_out_mesh_is_left_alone() {
    let (s, fake) = service(Fake {
        backend: BackendState::NeedsLogin,
        ..supported_fake()
    });
    assert!(
        s.tailnet_up(op(v1::TailnetUpRequest::default()))
            .await
            .is_err()
    );
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn settings_are_validated_as_a_whole_before_any_change() {
    let (s, fake) = service(supported_fake());
    let update = |mask: &[&str], lockdown: bool, confirm: bool| {
        op(v1::UpdateSettingsRequest {
            settings: Some(v1::Settings {
                lockdown_enabled: lockdown,
                ..Default::default()
            }),
            update_mask: mask.iter().map(|m| (*m).to_owned()).collect(),
            confirm_weaker: confirm,
        })
    };
    assert!(
        s.update_settings(update(&["lockdown_enabled"], false, false))
            .await
            .is_err()
    );
    assert!(
        s.update_settings(update(&["allow_lan", "default_mode"], true, true))
            .await
            .is_err()
    );
    assert!(fake.calls().is_empty());
    s.update_settings(update(&["lockdown_enabled"], false, true))
        .await
        .unwrap();
    assert_eq!(fake.calls(), ["lockdown false"]);
}

#[tokio::test(start_paused = true)]
async fn subscribers_get_one_state_until_something_changes() {
    let (s, _) = service(supported_fake());
    let mut stream = s
        .subscribe_state(op(v1::SubscribeStateRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert!(stream.next().await.unwrap().is_ok());
    let again = tokio::time::timeout(Duration::from_secs(10), stream.next()).await;
    assert!(again.is_err(), "unchanged state was sent again");
}
