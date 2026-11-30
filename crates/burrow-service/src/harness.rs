//! Harness mode: serve `burrow.v1` by driving separately installed VPN and
//! mesh apps (stock Mullvad and Tailscale).
//!
//! This is control, not protection. Burrow installs no firewall rules here,
//! the apps keep their own settings and identities, and anyone the apps
//! already allow can change them underneath Burrow. Every state therefore
//! reports `PROTECTION_STATUS_UNMANAGED`, never "protected".
//!
//! Routing modes, split tunnelling, profiles, leak checks and account or
//! device management are refused: they need Burrow's own daemons.
//!
//! Changes to the VPN app are refused unless it reports a version this was
//! checked against, because its protocol renumbers fields between releases.
//!
//! Nothing is polled while no client is asking.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use burrow_core::backend::{BackendCapabilities, Os};
use burrow_proto::v1;
use burrow_proto::v1::burrow_server::Burrow;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::mullvad::{
    DaemonSettings, MullvadControl, MullvadError, RelayLocation, TunnelInfo, TunnelKind,
};
use crate::server::acl::{Role, RpcClass, authorize};
use crate::server::{MAX_REQUEST_BYTES, peer_to_proto, quota};
use crate::tailscale::{BackendState, LocalApi, LocalApiError, Prefs, TailnetStatus};

/// VPN app versions whose management protocol is identical to the one this
/// build was generated from.
pub const SUPPORTED_VPN_VERSIONS: &[&str] = &["2026.5", "2026.6"];

/// How old cached app state may be before it is read again.
const CACHE_AGE: Duration = Duration::from_millis(1500);
/// How often a subscriber looks for changes.
const SUBSCRIBER_TICK: Duration = Duration::from_secs(2);

type Stream<T> = ReceiverStream<Result<T, Status>>;

/// One reading of both apps.
#[derive(Debug, Clone, Default)]
struct Reading {
    version: Option<String>,
    tunnel: Option<TunnelInfo>,
    settings: Option<DaemonSettings>,
    mesh: Option<TailnetStatus>,
    prefs: Option<Prefs>,
}

#[derive(Debug, Default)]
struct Cache {
    reading: Reading,
    state: v1::State,
    read_at: Option<Instant>,
}

struct Inner {
    vpn: Arc<dyn MullvadControl>,
    mesh: Arc<dyn LocalApi>,
    cache: Mutex<Cache>,
}

impl Inner {
    /// Current reading and state; reads the apps if the cache is old.
    async fn snapshot(&self, force: bool) -> (Reading, v1::State) {
        let mut cache = self.cache.lock().await;
        let fresh = cache.read_at.is_some_and(|t| t.elapsed() < CACHE_AGE);
        if force || !fresh {
            let (version, tunnel, settings, mesh, prefs) = tokio::join!(
                self.vpn.daemon_version(),
                self.vpn.tunnel_state(),
                self.vpn.settings(),
                self.mesh.status(),
                self.mesh.prefs(),
            );
            let reading = Reading {
                version: version.ok(),
                tunnel: tunnel.ok(),
                settings: settings.ok(),
                mesh: mesh.ok(),
                prefs: prefs.ok(),
            };
            let mut next = state_of(&reading);
            next.revision = cache.state.revision;
            next.updated_at = cache.state.updated_at;
            if next != cache.state || cache.read_at.is_none() {
                next.revision = cache.state.revision + 1;
                next.updated_at = Some(SystemTime::now().into());
                cache.state = next;
            }
            cache.reading = reading;
            cache.read_at = Some(Instant::now());
        }
        (cache.reading.clone(), cache.state.clone())
    }
}

fn notice(severity: v1::Severity, code: &str, message: &str) -> v1::Notice {
    v1::Notice {
        severity: severity.into(),
        code: code.into(),
        message: message.into(),
    }
}

fn backend_state(b: BackendState) -> v1::TailnetBackendState {
    match b {
        BackendState::Unknown => v1::TailnetBackendState::Unspecified,
        BackendState::Stopped => v1::TailnetBackendState::Stopped,
        BackendState::NeedsLogin => v1::TailnetBackendState::NeedsLogin,
        BackendState::NeedsMachineAuth => v1::TailnetBackendState::NeedsMachineAuth,
        BackendState::Starting => v1::TailnetBackendState::Starting,
        BackendState::Running => v1::TailnetBackendState::Running,
    }
}

fn tunnel_kind(k: TunnelKind) -> v1::TunnelStateKind {
    match k {
        TunnelKind::Disconnected => v1::TunnelStateKind::Disconnected,
        TunnelKind::Connecting => v1::TunnelStateKind::Connecting,
        TunnelKind::Connected => v1::TunnelStateKind::Connected,
        TunnelKind::Disconnecting => v1::TunnelStateKind::Disconnecting,
        TunnelKind::Error => v1::TunnelStateKind::Error,
    }
}

fn supported(version: Option<&str>) -> bool {
    version.is_some_and(|v| SUPPORTED_VPN_VERSIONS.contains(&v))
}

fn summary_of(r: &Reading) -> v1::TailnetSummary {
    let Some(mesh) = &r.mesh else {
        return v1::TailnetSummary::default();
    };
    let me = mesh.self_node.as_ref();
    v1::TailnetSummary {
        backend_state: backend_state(mesh.backend_state).into(),
        tailscaled_running: true,
        tailnet_name: mesh.tailnet_name.clone(),
        self_hostname: me.map(|n| n.hostname.clone()).unwrap_or_default(),
        self_addresses: me.map(|n| n.addresses.clone()).unwrap_or_default(),
        exit_node_id: mesh.exit_node_id.clone(),
        peers_online: u32::try_from(mesh.peers.iter().filter(|p| p.online).count())
            .unwrap_or(u32::MAX),
    }
}

/// Builds the state from a reading. Revision and time are left unset.
fn state_of(r: &Reading) -> v1::State {
    let mut notices = vec![notice(
        v1::Severity::Info,
        "harness_mode",
        "Controlling your installed VPN and mesh apps. Burrow does not enforce or verify \
         protection in this mode.",
    )];
    let mut block_reason = v1::BlockReason::Unspecified;
    if r.tunnel.is_none() {
        block_reason = v1::BlockReason::MullvadDaemonUnavailable;
        notices.push(notice(
            v1::Severity::Error,
            "vpn_unreachable",
            "The VPN app cannot be reached. Its state is unknown.",
        ));
    } else if !supported(r.version.as_deref()) {
        notices.push(notice(
            v1::Severity::Warning,
            "vpn_version_untested",
            "This VPN app version has not been checked. Status only; changes are refused.",
        ));
    }
    if r.tunnel.as_ref().is_some_and(|t| t.blocking_failed) {
        notices.push(notice(
            v1::Severity::Error,
            "vpn_blocking_failed",
            "The VPN app reports that it failed to block traffic. Traffic may be leaking.",
        ));
    }
    if r.mesh.is_none() {
        notices.push(notice(
            v1::Severity::Warning,
            "mesh_unreachable",
            "The mesh app cannot be reached.",
        ));
    }
    let tunnel = r
        .tunnel
        .as_ref()
        .map_or_else(v1::TunnelState::default, |t| v1::TunnelState {
            kind: tunnel_kind(t.kind).into(),
            location: t.location.as_ref().map(RelayLocation::to_proto),
            relay_hostname: t.relay_hostname.clone().unwrap_or_default(),
            protocol: None,
            exit_ips: t.exit_ips.clone(),
        });
    v1::State {
        protection: v1::ProtectionStatus::Unmanaged.into(),
        block_reason: block_reason.into(),
        tunnel: Some(tunnel),
        tailnet: Some(summary_of(r)),
        mesh_integration_enabled: false,
        lockdown_enabled: r.settings.as_ref().is_some_and(|s| s.lockdown_mode),
        notices,
        backend: Some(burrow_proto::convert::backend_info_to_proto(
            &BackendCapabilities::harness(if cfg!(windows) {
                Os::Windows
            } else {
                Os::Linux
            }),
            r.version.as_deref().unwrap_or_default(),
            "",
        )),
        ..Default::default()
    }
}

fn settings_of(r: &Reading) -> Result<v1::Settings, Status> {
    let s = r
        .settings
        .as_ref()
        .ok_or_else(|| Status::unavailable("the VPN app cannot be reached"))?;
    Ok(v1::Settings {
        lockdown_enabled: s.lockdown_mode,
        allow_lan: s.allow_lan,
        auto_connect: s.auto_connect,
        location: s.location.as_ref().map(RelayLocation::to_proto),
        ..Default::default()
    })
}

fn vpn_status(e: MullvadError) -> Status {
    match e {
        MullvadError::Unavailable(m) => Status::unavailable(m),
        MullvadError::Unsupported(what) => {
            Status::unimplemented(format!("the VPN app does not support {what}"))
        }
        other => Status::failed_precondition(other.to_string()),
    }
}

fn mesh_status(e: LocalApiError) -> Status {
    match e {
        LocalApiError::Http {
            status: 401 | 403, ..
        } => Status::permission_denied(
            "the mesh app refused this user; change it from the mesh app instead",
        ),
        LocalApiError::Unavailable(m) => Status::unavailable(m),
        other => Status::failed_precondition(other.to_string()),
    }
}

fn refused(what: &str) -> Status {
    Status::failed_precondition(format!(
        "{what} is not available when Burrow drives your installed VPN and mesh apps"
    ))
}

/// The `burrow.v1` service for harness mode.
pub struct HarnessService {
    inner: Arc<Inner>,
    subscriptions: quota::Quota,
}

impl std::fmt::Debug for HarnessService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HarnessService")
    }
}

impl HarnessService {
    /// Drives the given VPN and mesh clients.
    pub fn new(vpn: Arc<dyn MullvadControl>, mesh: Arc<dyn LocalApi>) -> Self {
        // Revisions must not go backwards for clients across restarts.
        let start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or_default();
        let cache = Cache {
            state: v1::State {
                revision: start,
                ..Default::default()
            },
            ..Default::default()
        };
        Self {
            inner: Arc::new(Inner {
                vpn,
                mesh,
                cache: Mutex::new(cache),
            }),
            subscriptions: quota::Quota::default(),
        }
    }

    /// Wraps the service with request-size limits.
    pub fn into_server(self) -> v1::burrow_server::BurrowServer<Self> {
        v1::burrow_server::BurrowServer::new(self)
            .max_decoding_message_size(MAX_REQUEST_BYTES)
            .max_encoding_message_size(16 * 1024 * 1024)
    }

    /// Fails unless the VPN app's version allows changes. Read now, not from
    /// the cache: the app may have been updated.
    async fn writable_vpn(&self) -> Result<(), Status> {
        let version = self.inner.vpn.daemon_version().await.map_err(vpn_status)?;
        if supported(Some(&version)) {
            return Ok(());
        }
        Err(Status::failed_precondition(format!(
            "VPN app version {version} has not been checked; Burrow will not change it"
        )))
    }

    async fn state_after_change(&self) -> v1::State {
        self.inner.snapshot(true).await.1
    }

    async fn tailnet(&self, role: Role, force: bool) -> Result<v1::TailnetStatus, Status> {
        let (reading, _) = self.inner.snapshot(force).await;
        let Some(mesh) = &reading.mesh else {
            return Err(Status::unavailable("the mesh app cannot be reached"));
        };
        let prefs = reading.prefs.clone().unwrap_or_default();
        Ok(v1::TailnetStatus {
            summary: Some(summary_of(&reading)),
            auth_url: if role == Role::Operator {
                mesh.auth_url.clone()
            } else {
                String::new()
            },
            magic_dns: prefs.corp_dns,
            shields_up: prefs.shields_up,
            accept_routes: prefs.route_all,
            advertised_routes: prefs.advertise_routes,
        })
    }

    fn slot(&self, peer: &crate::server::acl::Peer) -> Result<quota::Slot, Status> {
        self.subscriptions
            .acquire(peer.uid, peer.role)
            .map_err(|_| Status::resource_exhausted("too many subscriptions"))
    }
}

#[tonic::async_trait]
impl Burrow for HarnessService {
    async fn get_state(
        &self,
        request: Request<v1::GetStateRequest>,
    ) -> Result<Response<v1::State>, Status> {
        authorize(&request, RpcClass::Read)?;
        Ok(Response::new(self.inner.snapshot(false).await.1))
    }

    type SubscribeStateStream = Stream<v1::State>;

    async fn subscribe_state(
        &self,
        request: Request<v1::SubscribeStateRequest>,
    ) -> Result<Response<Self::SubscribeStateStream>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        let slot = self.slot(&peer)?;
        let inner = Arc::clone(&self.inner);
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let _slot = slot;
            let mut last = 0;
            loop {
                let state = inner.snapshot(false).await.1;
                if state.revision != last {
                    last = state.revision;
                    if tx.send(Ok(state)).await.is_err() {
                        return;
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(SUBSCRIBER_TICK) => {}
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type SubscribeEventsStream = Stream<v1::Event>;

    async fn subscribe_events(
        &self,
        request: Request<v1::SubscribeEventsRequest>,
    ) -> Result<Response<Self::SubscribeEventsStream>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        let slot = self.slot(&peer)?;
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let _slot = slot;
            // Harness mode raises no events; hold the stream open.
            tx.closed().await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn start_connection(
        &self,
        request: Request<v1::StartConnectionRequest>,
    ) -> Result<Response<v1::StartConnectionResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        if request.get_ref().mode != v1::RoutingMode::Unspecified as i32 {
            return Err(refused("choosing a routing mode"));
        }
        self.writable_vpn().await?;
        self.inner.vpn.connect_tunnel().await.map_err(vpn_status)?;
        Ok(Response::new(v1::StartConnectionResponse {
            state: Some(self.state_after_change().await),
        }))
    }

    async fn stop_connection(
        &self,
        request: Request<v1::StopConnectionRequest>,
    ) -> Result<Response<v1::StopConnectionResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        self.writable_vpn().await?;
        self.inner
            .vpn
            .disconnect_tunnel()
            .await
            .map_err(vpn_status)?;
        Ok(Response::new(v1::StopConnectionResponse {
            state: Some(self.state_after_change().await),
        }))
    }

    async fn reconnect(
        &self,
        request: Request<v1::ReconnectRequest>,
    ) -> Result<Response<v1::ReconnectResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        self.writable_vpn().await?;
        self.inner
            .vpn
            .reconnect_tunnel()
            .await
            .map_err(vpn_status)?;
        Ok(Response::new(v1::ReconnectResponse {
            state: Some(self.state_after_change().await),
        }))
    }

    async fn set_routing_mode(
        &self,
        request: Request<v1::SetRoutingModeRequest>,
    ) -> Result<Response<v1::SetRoutingModeResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("choosing a routing mode"))
    }

    async fn list_relays(
        &self,
        request: Request<v1::ListRelaysRequest>,
    ) -> Result<Response<v1::ListRelaysResponse>, Status> {
        authorize(&request, RpcClass::Read)?;
        // The relay list's layout also depends on the version.
        self.writable_vpn().await?;
        let relays = self.inner.vpn.list_relays().await.map_err(vpn_status)?;
        Ok(Response::new(relays))
    }

    async fn set_location(
        &self,
        request: Request<v1::SetLocationRequest>,
    ) -> Result<Response<v1::SetLocationResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let location = request
            .get_ref()
            .location
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("location is required"))?;
        let location = RelayLocation::from_proto(location)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.writable_vpn().await?;
        self.inner
            .vpn
            .set_location(location)
            .await
            .map_err(vpn_status)?;
        Ok(Response::new(v1::SetLocationResponse {
            state: Some(self.state_after_change().await),
        }))
    }

    async fn set_mesh_integration(
        &self,
        request: Request<v1::SetMeshIntegrationRequest>,
    ) -> Result<Response<v1::SetMeshIntegrationResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("running the mesh inside the VPN"))
    }

    async fn get_tailnet_status(
        &self,
        request: Request<v1::GetTailnetStatusRequest>,
    ) -> Result<Response<v1::TailnetStatus>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        Ok(Response::new(self.tailnet(peer.role, false).await?))
    }

    async fn tailnet_up(
        &self,
        request: Request<v1::TailnetUpRequest>,
    ) -> Result<Response<v1::TailnetUpResponse>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        let r = request.get_ref();
        if !r.auth_key.is_empty() || !r.control_url.is_empty() || r.accept_routes || r.shields_up {
            return Err(refused("signing in or changing mesh options"));
        }
        let status = self.inner.mesh.status().await.map_err(mesh_status)?;
        if matches!(
            status.backend_state,
            BackendState::NeedsLogin | BackendState::NeedsMachineAuth
        ) {
            return Err(Status::failed_precondition(
                "sign in or approve this device in the mesh app first",
            ));
        }
        self.inner
            .mesh
            .set_want_running(true)
            .await
            .map_err(mesh_status)?;
        Ok(Response::new(v1::TailnetUpResponse {
            status: Some(self.tailnet(peer.role, true).await?),
            auth_url: String::new(),
        }))
    }

    async fn tailnet_down(
        &self,
        request: Request<v1::TailnetDownRequest>,
    ) -> Result<Response<v1::TailnetDownResponse>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        self.inner.mesh.down().await.map_err(mesh_status)?;
        Ok(Response::new(v1::TailnetDownResponse {
            status: Some(self.tailnet(peer.role, true).await?),
        }))
    }

    async fn list_tailnet_peers(
        &self,
        request: Request<v1::ListTailnetPeersRequest>,
    ) -> Result<Response<v1::ListTailnetPeersResponse>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        let status = self.inner.mesh.status().await.map_err(mesh_status)?;
        Ok(Response::new(v1::ListTailnetPeersResponse {
            peers: status.peers.iter().map(peer_to_proto).collect(),
        }))
    }

    async fn set_exit_node(
        &self,
        request: Request<v1::SetExitNodeRequest>,
    ) -> Result<Response<v1::SetExitNodeResponse>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        let r = request.get_ref();
        let id = if r.peer_id.is_empty() {
            None
        } else {
            let status = self.inner.mesh.status().await.map_err(mesh_status)?;
            if !status
                .peers
                .iter()
                .any(|p| p.id == r.peer_id && p.exit_node_option)
            {
                return Err(Status::invalid_argument("that device is not an exit node"));
            }
            Some(r.peer_id.clone())
        };
        self.inner
            .mesh
            .set_exit_node(id, r.allow_lan_access)
            .await
            .map_err(mesh_status)?;
        Ok(Response::new(v1::SetExitNodeResponse {
            status: Some(self.tailnet(peer.role, true).await?),
        }))
    }

    async fn get_settings(
        &self,
        request: Request<v1::GetSettingsRequest>,
    ) -> Result<Response<v1::Settings>, Status> {
        authorize(&request, RpcClass::Read)?;
        let (reading, _) = self.inner.snapshot(false).await;
        Ok(Response::new(settings_of(&reading)?))
    }

    async fn update_settings(
        &self,
        request: Request<v1::UpdateSettingsRequest>,
    ) -> Result<Response<v1::Settings>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let r = request.get_ref();
        let s = r
            .settings
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("settings are required"))?;
        // Validate the whole request before changing anything.
        if r.update_mask.is_empty() {
            return Err(Status::invalid_argument("update_mask must not be empty"));
        }
        for field in &r.update_mask {
            match field.as_str() {
                "lockdown_enabled" if !s.lockdown_enabled && !r.confirm_weaker => {
                    return Err(Status::failed_precondition(
                        "turning lockdown off needs confirmation",
                    ));
                }
                "lockdown_enabled" | "allow_lan" => {}
                other => return Err(refused(&format!("the setting {other:?}"))),
            }
        }
        self.writable_vpn().await?;
        for field in &r.update_mask {
            match field.as_str() {
                "lockdown_enabled" => self.inner.vpn.set_lockdown_mode(s.lockdown_enabled).await,
                _ => self.inner.vpn.set_allow_lan(s.allow_lan).await,
            }
            .map_err(vpn_status)?;
        }
        let (reading, _) = self.inner.snapshot(true).await;
        Ok(Response::new(settings_of(&reading)?))
    }

    async fn list_network_profiles(
        &self,
        request: Request<v1::ListNetworkProfilesRequest>,
    ) -> Result<Response<v1::ListNetworkProfilesResponse>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        Ok(Response::new(Default::default()))
    }

    async fn create_network_profile(
        &self,
        request: Request<v1::CreateNetworkProfileRequest>,
    ) -> Result<Response<v1::NetworkProfile>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("network profiles"))
    }

    async fn update_network_profile(
        &self,
        request: Request<v1::UpdateNetworkProfileRequest>,
    ) -> Result<Response<v1::NetworkProfile>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("network profiles"))
    }

    async fn delete_network_profile(
        &self,
        request: Request<v1::DeleteNetworkProfileRequest>,
    ) -> Result<Response<v1::DeleteNetworkProfileResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("network profiles"))
    }

    async fn list_split_tunnel_rules(
        &self,
        request: Request<v1::ListSplitTunnelRulesRequest>,
    ) -> Result<Response<v1::ListSplitTunnelRulesResponse>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        Ok(Response::new(Default::default()))
    }

    async fn create_split_tunnel_rule(
        &self,
        request: Request<v1::CreateSplitTunnelRuleRequest>,
    ) -> Result<Response<v1::SplitTunnelRule>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("split tunnelling"))
    }

    async fn update_split_tunnel_rule(
        &self,
        request: Request<v1::UpdateSplitTunnelRuleRequest>,
    ) -> Result<Response<v1::SplitTunnelRule>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("split tunnelling"))
    }

    async fn delete_split_tunnel_rule(
        &self,
        request: Request<v1::DeleteSplitTunnelRuleRequest>,
    ) -> Result<Response<v1::DeleteSplitTunnelRuleResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("split tunnelling"))
    }

    async fn validate_split_tunnel_rules(
        &self,
        request: Request<v1::ValidateSplitTunnelRulesRequest>,
    ) -> Result<Response<v1::ValidateSplitTunnelRulesResponse>, Status> {
        authorize(&request, RpcClass::Read)?;
        Err(refused("split tunnelling"))
    }

    async fn inspect_path(
        &self,
        request: Request<v1::InspectPathRequest>,
    ) -> Result<Response<v1::PathInspection>, Status> {
        authorize(&request, RpcClass::Read)?;
        Err(refused("path inspection"))
    }

    async fn run_leak_check(
        &self,
        request: Request<v1::RunLeakCheckRequest>,
    ) -> Result<Response<v1::LeakCheckReport>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("the leak check"))
    }

    async fn export_diagnostics(
        &self,
        request: Request<v1::ExportDiagnosticsRequest>,
    ) -> Result<Response<v1::DiagnosticsBundle>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("diagnostics export"))
    }

    async fn login_account(
        &self,
        request: Request<v1::LoginAccountRequest>,
    ) -> Result<Response<v1::AccountStatus>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("signing in (use the VPN app)"))
    }

    async fn logout_account(
        &self,
        request: Request<v1::LogoutAccountRequest>,
    ) -> Result<Response<v1::LogoutAccountResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("signing out (use the VPN app)"))
    }

    async fn get_account_status(
        &self,
        request: Request<v1::GetAccountStatusRequest>,
    ) -> Result<Response<v1::AccountStatus>, Status> {
        authorize(&request, RpcClass::Read)?;
        Err(refused("account information (use the VPN app)"))
    }

    async fn get_device_share_status(
        &self,
        request: Request<v1::GetDeviceShareStatusRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        authorize(&request, RpcClass::Read)?;
        Err(refused("device sharing"))
    }

    async fn export_device_share(
        &self,
        request: Request<v1::ExportDeviceShareRequest>,
    ) -> Result<Response<v1::ExportDeviceShareResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("device sharing"))
    }

    async fn import_device_share(
        &self,
        request: Request<v1::ImportDeviceShareRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("device sharing"))
    }

    async fn takeover_device_share(
        &self,
        request: Request<v1::TakeoverDeviceShareRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("device sharing"))
    }

    async fn leave_device_share(
        &self,
        request: Request<v1::LeaveDeviceShareRequest>,
    ) -> Result<Response<v1::LeaveDeviceShareResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("device sharing"))
    }

    async fn adopt_device(
        &self,
        request: Request<v1::AdoptDeviceRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        Err(refused("device sharing"))
    }
}

#[cfg(test)]
mod tests;
