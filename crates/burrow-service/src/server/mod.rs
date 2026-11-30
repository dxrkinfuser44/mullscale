//! The `burrow.v1.Burrow` gRPC service.
//!
//! Every handler first authorizes the caller ([`acl::authorize`]) for the
//! RPC's class, then validates input strictly via `burrow_proto::convert`
//! and `burrow-core` validators, then forwards mutations to the driver.
//! Status messages never echo secrets.

pub mod acl;
#[cfg(target_os = "linux")]
pub mod listener;
#[cfg(windows)]
pub mod pipe;
pub mod quota;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use burrow_core::device_share::VaultLocator;
use burrow_core::device_share::bundle::{MAX_BUNDLE_BYTES, MAX_BUNDLE_TTL_SECS};
use burrow_core::device_share::state::ShareState;
use burrow_core::mode::RoutingMode;
use burrow_core::orchestrator::Phase;
use burrow_core::profile::ProfileId;
use burrow_core::redact::{RedactionOptions, Redactor, SecretString};
use burrow_core::split_tunnel::{
    EvalContext, ExecutablePath, Flow, ProtectedComponents, RuleId, Severity, SplitTunnelRule,
    analyze,
};
use burrow_proto::convert::{
    self, ConvertError, decision_to_proto, finding_to_proto, network_profile_draft_from_proto,
    network_profile_to_proto, optional_routing_mode_from_proto, path_flavor_from_proto,
    protocol_settings_from_proto, routing_mode_from_proto, rule_draft_from_proto, rule_to_proto,
};
use burrow_proto::v1;
use burrow_proto::v1::burrow_server::Burrow;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::coexist::InstalledDeviceSource;
use crate::driver::{Command, CommandError, DriverHandle, Published, Reply, SettingsPatch};
use crate::mullvad::share_ext::DaemonShareStatus;
use crate::mullvad::{
    AccountDeviceInfo, AccountDeviceState, DaemonShareExportReq, DaemonShareImportReq,
    MullvadControl, MullvadError, RelayLocation,
};
use crate::persist::Store;
use crate::settings::MeshTarget;
use crate::share::{
    ServiceShareRecord, ShareRecordPresence, load_share_record, read_local_smbios_factors,
    remove_share_record, save_share_record, share_guidance,
};
use crate::tailscale::{self, LocalApi, UpOptions};
use acl::{Role, RpcClass, authorize};

/// Maximum request size accepted by the server.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
pub use quota::MAX_SUBSCRIPTIONS;
/// Upper bound for a driver command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(90);
/// Maximum auth-key length.
const MAX_AUTH_KEY: usize = 512;

/// Settings field names accepted in `UpdateSettingsRequest.update_mask`.
pub const SETTINGS_FIELDS: &[&str] = &[
    "default_mode",
    "lockdown_enabled",
    "auto_connect",
    "mesh_integration_enabled",
    "auto_apply_network_profiles",
    "protocol",
    "location",
    "allow_lan",
    "notifications_enabled",
    "mesh_target",
];

/// Service implementation.
pub struct BurrowService {
    driver: DriverHandle,
    mullvad: Arc<dyn MullvadControl>,
    localapi: Arc<dyn LocalApi>,
    protected: ProtectedComponents,
    store: Store,
    subscriptions: quota::Quota,
    installed_app: Option<Arc<dyn InstalledDeviceSource>>,
}

impl std::fmt::Debug for BurrowService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BurrowService")
    }
}

impl BurrowService {
    /// Creates the service.
    pub fn new(
        driver: DriverHandle,
        mullvad: Arc<dyn MullvadControl>,
        localapi: Arc<dyn LocalApi>,
        protected: ProtectedComponents,
        store: Store,
    ) -> Self {
        Self {
            driver,
            mullvad,
            localapi,
            protected,
            store,
            subscriptions: quota::Quota::default(),
            installed_app: None,
        }
    }

    /// Read-only source for `AdoptDevice { from_installed_app }` (Windows,
    /// owned backend). Without one that request fails its precondition.
    #[must_use]
    pub fn with_installed_app(mut self, source: Arc<dyn InstalledDeviceSource>) -> Self {
        self.installed_app = Some(source);
        self
    }

    /// Wraps the service with request-size limits.
    pub fn into_server(self) -> v1::burrow_server::BurrowServer<Self> {
        v1::burrow_server::BurrowServer::new(self)
            .max_decoding_message_size(MAX_REQUEST_BYTES)
            .max_encoding_message_size(16 * 1024 * 1024)
    }

    async fn command(&self, c: Command) -> Result<Reply, Status> {
        match tokio::time::timeout(COMMAND_TIMEOUT, self.driver.command(c)).await {
            Ok(r) => r.map_err(command_status),
            Err(_) => Err(Status::deadline_exceeded(
                "the service did not complete the request in time",
            )),
        }
    }

    fn subscribe_slot(&self, peer: &acl::Peer) -> Result<quota::Slot, Status> {
        self.subscriptions
            .acquire(peer.uid, peer.role)
            .map_err(|why| match why {
                quota::Refused::PeerLimit => {
                    Status::resource_exhausted("too many subscriptions for this user")
                }
                quota::Refused::Full => Status::resource_exhausted("too many subscriptions"),
            })
    }

    fn state(&self) -> v1::State {
        self.driver.published().state.clone()
    }

    fn state_for_role(&self, role: Role) -> v1::State {
        let mut state = self.state();
        redact_state_for_role(&mut state, role);
        state
    }

    async fn tailnet_status(&self, role: Role) -> v1::TailnetStatus {
        let p = self.driver.published();
        let mut summary = p.state.tailnet.clone();
        if role == Role::ReadOnly
            && let Some(summary) = summary.as_mut()
        {
            redact_tailnet_summary(summary);
        }
        if !p
            .state
            .tailnet
            .as_ref()
            .is_some_and(|t| t.tailscaled_running)
        {
            return v1::TailnetStatus {
                summary,
                ..Default::default()
            };
        }
        // The status is only read for the login URL, which is for operators:
        // other roles skip that LocalAPI call. The two calls are independent.
        let (status, prefs) = tokio::join!(
            async {
                if role == Role::Operator {
                    self.localapi.status().await.ok()
                } else {
                    None
                }
            },
            self.localapi.prefs()
        );
        let prefs = prefs.ok().unwrap_or_default();
        v1::TailnetStatus {
            summary,
            // The login URL can enrol this node into whichever account
            // visits it: operators only.
            auth_url: if role == Role::Operator {
                status
                    .as_ref()
                    .map(|s| s.auth_url.clone())
                    .unwrap_or_default()
            } else {
                String::new()
            },
            magic_dns: prefs.corp_dns,
            shields_up: prefs.shields_up,
            accept_routes: prefs.route_all,
            advertised_routes: if role == Role::Operator {
                prefs.advertise_routes
            } else {
                Vec::new()
            },
        }
    }
}

fn redact_tailnet_summary(summary: &mut v1::TailnetSummary) {
    summary.tailnet_name.clear();
    summary.self_hostname.clear();
    summary.self_addresses.clear();
    summary.exit_node_id.clear();
}

fn redact_state_for_role(state: &mut v1::State, role: Role) {
    if role == Role::Operator {
        return;
    }
    for notice in &mut state.notices {
        redact_notice_for_role(notice, role);
    }
    if let Some(summary) = state.tailnet.as_mut() {
        redact_tailnet_summary(summary);
    }
    if let Some(profile) = state.active_profile.as_mut() {
        profile.profile_id.clear();
        profile.profile_name.clear();
    }
}

fn redact_notice_for_role(notice: &mut v1::Notice, role: Role) {
    if role != Role::Operator {
        notice.message = "Details are hidden from read-only clients.".into();
    }
}

fn redact_event_for_role(event: &mut v1::Event, role: Role) {
    if role == Role::Operator {
        return;
    }
    match event.kind.as_mut() {
        Some(v1::event::Kind::StateChanged(state)) => {
            if let Some(state) = state.state.as_mut() {
                redact_state_for_role(state, role);
            }
        }
        Some(v1::event::Kind::ProfileApplied(profile)) => {
            if let Some(profile) = profile.profile.as_mut() {
                profile.profile_id.clear();
                profile.profile_name.clear();
            }
        }
        Some(v1::event::Kind::Notice(notice)) => redact_notice_for_role(notice, role),
        _ => {}
    }
}

fn invalid(e: impl std::fmt::Display) -> Status {
    Status::invalid_argument(e.to_string())
}

fn convert_err(e: ConvertError) -> Status {
    invalid(e)
}

/// Maps driver errors to gRPC codes.
pub fn command_status(e: CommandError) -> Status {
    match e {
        CommandError::InvalidArgument(m) => Status::invalid_argument(m),
        CommandError::FailedPrecondition(m) => Status::failed_precondition(m),
        CommandError::NotFound(m) => Status::not_found(m),
        CommandError::Unavailable(m) => Status::unavailable(m),
        CommandError::Internal(m) => Status::internal(m),
    }
}

/// Wire form of a mesh target.
pub fn mesh_target_to_proto(t: MeshTarget) -> v1::MeshTarget {
    match t {
        MeshTarget::Burrow => v1::MeshTarget::Burrow,
        MeshTarget::Installed => v1::MeshTarget::Installed,
    }
}

/// Parses a wire mesh target (unspecified = Burrow; unknown values are
/// rejected).
pub fn mesh_target_from_proto(v: i32) -> Result<MeshTarget, Status> {
    match v1::MeshTarget::try_from(v) {
        Ok(v1::MeshTarget::Unspecified | v1::MeshTarget::Burrow) => Ok(MeshTarget::Burrow),
        Ok(v1::MeshTarget::Installed) => Ok(MeshTarget::Installed),
        Err(_) => Err(Status::invalid_argument(format!("unknown mesh_target {v}"))),
    }
}

/// `v1::Settings` from the published view.
pub fn settings_to_proto(p: &Published) -> v1::Settings {
    v1::Settings {
        default_mode: v1::RoutingMode::from(p.snapshot.mode).into(),
        lockdown_enabled: p.snapshot.lockdown_enabled,
        auto_connect: p.settings.auto_connect,
        mesh_integration_enabled: matches!(p.snapshot.mode, RoutingMode::A | RoutingMode::B),
        auto_apply_network_profiles: p.settings.auto_apply_network_profiles,
        protocol: Some(p.settings.protocol.into()),
        location: p.settings.location.as_ref().map(RelayLocation::to_proto),
        allow_lan: p.settings.allow_lan,
        notifications_enabled: p.settings.notifications_enabled,
        mesh_target: mesh_target_to_proto(p.settings.mesh_target).into(),
    }
}

/// Builds a validated patch from an `UpdateSettingsRequest`.
pub fn settings_patch(req: &v1::UpdateSettingsRequest) -> Result<SettingsPatch, Status> {
    let s = req
        .settings
        .as_ref()
        .ok_or_else(|| invalid(ConvertError::MissingField("settings")))?;
    if req.update_mask.is_empty() {
        return Err(Status::invalid_argument("update_mask must not be empty"));
    }
    let mut patch = SettingsPatch {
        confirm_weaker: req.confirm_weaker,
        ..Default::default()
    };
    for field in &req.update_mask {
        match field.as_str() {
            "default_mode" => {
                patch.default_mode =
                    Some(routing_mode_from_proto(s.default_mode).map_err(convert_err)?);
            }
            "lockdown_enabled" => patch.lockdown_enabled = Some(s.lockdown_enabled),
            "auto_connect" => patch.auto_connect = Some(s.auto_connect),
            "mesh_integration_enabled" => {
                patch.mesh_integration_enabled = Some(s.mesh_integration_enabled);
            }
            "auto_apply_network_profiles" => {
                patch.auto_apply_network_profiles = Some(s.auto_apply_network_profiles);
            }
            "protocol" => {
                patch.protocol =
                    Some(protocol_settings_from_proto(s.protocol.as_ref()).map_err(convert_err)?);
            }
            "location" => {
                let l = s
                    .location
                    .as_ref()
                    .ok_or_else(|| invalid(ConvertError::MissingField("location")))?;
                patch.location = Some(RelayLocation::from_proto(l).map_err(invalid)?);
            }
            "allow_lan" => patch.allow_lan = Some(s.allow_lan),
            "notifications_enabled" => patch.notifications_enabled = Some(s.notifications_enabled),
            "mesh_target" => patch.mesh_target = Some(mesh_target_from_proto(s.mesh_target)?),
            _ => {
                return Err(Status::invalid_argument(
                    "update_mask contains an unknown field name",
                ));
            }
        }
    }
    Ok(patch)
}

pub(crate) fn peer_to_proto(p: &tailscale::Peer) -> v1::TailnetPeer {
    v1::TailnetPeer {
        id: p.id.clone(),
        hostname: p.hostname.clone(),
        dns_name: p.dns_name.clone(),
        addresses: p.addresses.clone(),
        online: p.online,
        exit_node_option: p.exit_node_option,
        is_exit_node: p.is_exit_node,
        os: p.os.clone(),
        last_seen: p
            .last_seen
            .as_deref()
            .and_then(|s| s.parse::<prost_types::Timestamp>().ok()),
        tags: p.tags.clone(),
    }
}

/// Validates an optional pre-auth key and wraps it immediately.
pub fn auth_key(raw: &str) -> Result<Option<SecretString>, Status> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > MAX_AUTH_KEY || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        // Never echo the value.
        return Err(Status::invalid_argument("auth_key is malformed"));
    }
    Ok(Some(SecretString::new(raw.to_owned())))
}

type Stream<T> = ReceiverStream<Result<T, Status>>;

#[tonic::async_trait]
impl Burrow for BurrowService {
    async fn get_state(
        &self,
        request: Request<v1::GetStateRequest>,
    ) -> Result<Response<v1::State>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        Ok(Response::new(self.state_for_role(peer.role)))
    }

    type SubscribeStateStream = Stream<v1::State>;

    async fn subscribe_state(
        &self,
        request: Request<v1::SubscribeStateRequest>,
    ) -> Result<Response<Self::SubscribeStateStream>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        let permit = self.subscribe_slot(&peer)?;
        let mut watch = self.driver.watch();
        let (tx, rx) = mpsc::channel(16);
        let role = peer.role;
        tokio::spawn(async move {
            let _permit = permit;
            let mut last = 0u64;
            loop {
                let mut state = watch.borrow_and_update().state.clone();
                if state.revision != last {
                    last = state.revision;
                    redact_state_for_role(&mut state, role);
                    if tx.send(Ok(state)).await.is_err() {
                        return;
                    }
                }
                tokio::select! {
                    r = watch.changed() => if r.is_err() { return },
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
        let permit = self.subscribe_slot(&peer)?;
        let mut events = self.driver.subscribe_events();
        let (tx, rx) = mpsc::channel(64);
        let role = peer.role;
        tokio::spawn(async move {
            let _permit = permit;
            loop {
                tokio::select! {
                    r = events.recv() => match r {
                        Ok(mut ev) => {
                            redact_event_for_role(&mut ev, role);
                            if tx.send(Ok(ev)).await.is_err() { return }
                        },
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            tracing::debug!(skipped = n, "event subscriber lagged");
                        }
                        Err(_) => return,
                    },
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn start_connection(
        &self,
        request: Request<v1::StartConnectionRequest>,
    ) -> Result<Response<v1::StartConnectionResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let r = request.get_ref();
        let mode = optional_routing_mode_from_proto(r.mode).map_err(convert_err)?;
        self.command(Command::Connect {
            mode,
            confirmed_weaker: r.confirm_weaker,
        })
        .await?;
        Ok(Response::new(v1::StartConnectionResponse {
            state: Some(self.state()),
        }))
    }

    async fn stop_connection(
        &self,
        request: Request<v1::StopConnectionRequest>,
    ) -> Result<Response<v1::StopConnectionResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        self.command(Command::Disconnect).await?;
        Ok(Response::new(v1::StopConnectionResponse {
            state: Some(self.state()),
        }))
    }

    async fn reconnect(
        &self,
        request: Request<v1::ReconnectRequest>,
    ) -> Result<Response<v1::ReconnectResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        self.command(Command::Reconnect).await?;
        Ok(Response::new(v1::ReconnectResponse {
            state: Some(self.state()),
        }))
    }

    async fn set_routing_mode(
        &self,
        request: Request<v1::SetRoutingModeRequest>,
    ) -> Result<Response<v1::SetRoutingModeResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let r = request.get_ref();
        let mode = routing_mode_from_proto(r.mode).map_err(convert_err)?;
        self.command(Command::SetMode {
            mode,
            confirmed_weaker: r.confirm_weaker,
        })
        .await?;
        Ok(Response::new(v1::SetRoutingModeResponse {
            state: Some(self.state()),
        }))
    }

    async fn list_relays(
        &self,
        request: Request<v1::ListRelaysRequest>,
    ) -> Result<Response<v1::ListRelaysResponse>, Status> {
        authorize(&request, RpcClass::Read)?;
        self.mullvad
            .list_relays()
            .await
            .map(Response::new)
            .map_err(|e| command_status(e.into()))
    }

    async fn set_location(
        &self,
        request: Request<v1::SetLocationRequest>,
    ) -> Result<Response<v1::SetLocationResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let l = request
            .get_ref()
            .location
            .as_ref()
            .ok_or_else(|| invalid(ConvertError::MissingField("location")))?;
        let l = RelayLocation::from_proto(l).map_err(invalid)?;
        self.command(Command::SetLocation(l)).await?;
        Ok(Response::new(v1::SetLocationResponse {
            state: Some(self.state()),
        }))
    }

    async fn set_mesh_integration(
        &self,
        request: Request<v1::SetMeshIntegrationRequest>,
    ) -> Result<Response<v1::SetMeshIntegrationResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let patch = SettingsPatch {
            mesh_integration_enabled: Some(request.get_ref().enabled),
            ..Default::default()
        };
        self.command(Command::UpdateSettings(patch)).await?;
        Ok(Response::new(v1::SetMeshIntegrationResponse {
            state: Some(self.state()),
        }))
    }

    async fn get_tailnet_status(
        &self,
        request: Request<v1::GetTailnetStatusRequest>,
    ) -> Result<Response<v1::TailnetStatus>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        Ok(Response::new(self.tailnet_status(peer.role).await))
    }

    async fn tailnet_up(
        &self,
        request: Request<v1::TailnetUpRequest>,
    ) -> Result<Response<v1::TailnetUpResponse>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        let r = request.into_inner();
        let auth_key = auth_key(&r.auth_key)?;
        let control_url = if r.control_url.is_empty() {
            None
        } else if tailscale::valid_control_url(&r.control_url) {
            Some(r.control_url.clone())
        } else {
            return Err(Status::invalid_argument(
                "control_url is not an allowed URL",
            ));
        };
        // Fail closed: tailscaled only runs after the VPN policy for the
        // current generation was applied and verified.
        let snap = self.driver.published().snapshot;
        if !(snap.tailscaled_permitted && snap.phase == Phase::Active) {
            return Err(Status::failed_precondition(
                "the tailnet can only be brought up after the VPN policy is applied and verified (connect first, in a mode that runs the tailnet)",
            ));
        }
        let auth_url = self
            .localapi
            .up(UpOptions {
                auth_key,
                control_url,
                accept_routes: r.accept_routes,
                shields_up: r.shields_up,
            })
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?
            .unwrap_or_default();
        Ok(Response::new(v1::TailnetUpResponse {
            status: Some(self.tailnet_status(peer.role).await),
            auth_url,
        }))
    }

    async fn tailnet_down(
        &self,
        request: Request<v1::TailnetDownRequest>,
    ) -> Result<Response<v1::TailnetDownResponse>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        let running = self
            .driver
            .published()
            .state
            .tailnet
            .as_ref()
            .is_some_and(|t| t.tailscaled_running);
        if running {
            self.localapi
                .down()
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
        }
        Ok(Response::new(v1::TailnetDownResponse {
            status: Some(self.tailnet_status(peer.role).await),
        }))
    }

    async fn list_tailnet_peers(
        &self,
        request: Request<v1::ListTailnetPeersRequest>,
    ) -> Result<Response<v1::ListTailnetPeersResponse>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        let running = self
            .driver
            .published()
            .state
            .tailnet
            .as_ref()
            .is_some_and(|t| t.tailscaled_running);
        if !running {
            return Ok(Response::new(v1::ListTailnetPeersResponse::default()));
        }
        let s = self
            .localapi
            .status()
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        Ok(Response::new(v1::ListTailnetPeersResponse {
            peers: s.peers.iter().map(peer_to_proto).collect(),
        }))
    }

    async fn set_exit_node(
        &self,
        request: Request<v1::SetExitNodeRequest>,
    ) -> Result<Response<v1::SetExitNodeResponse>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        let r = request.into_inner();
        let id = if r.peer_id.is_empty() {
            None
        } else {
            if !tailscale::valid_node_id(&r.peer_id) {
                return Err(Status::invalid_argument("peer_id is malformed"));
            }
            // Exit-node traffic leaves via the tailnet interface; the mesh
            // policy in A/B only permits tailnet ranges there, so an exit
            // node is only meaningful (and allowed) in Mode D.
            let snap = self.driver.published().snapshot;
            if snap.mode != RoutingMode::D {
                return Err(Status::failed_precondition(
                    "a tailnet exit node can only be used in Mode D",
                ));
            }
            let status = self
                .localapi
                .status()
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
            if !status
                .peers
                .iter()
                .any(|p| p.id == r.peer_id && p.exit_node_option)
            {
                return Err(Status::not_found(
                    "no peer with that id offers an exit node",
                ));
            }
            Some(r.peer_id)
        };
        self.localapi
            .set_exit_node(id, r.allow_lan_access)
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        Ok(Response::new(v1::SetExitNodeResponse {
            status: Some(self.tailnet_status(peer.role).await),
        }))
    }

    async fn get_settings(
        &self,
        request: Request<v1::GetSettingsRequest>,
    ) -> Result<Response<v1::Settings>, Status> {
        authorize(&request, RpcClass::Read)?;
        Ok(Response::new(settings_to_proto(&self.driver.published())))
    }

    async fn update_settings(
        &self,
        request: Request<v1::UpdateSettingsRequest>,
    ) -> Result<Response<v1::Settings>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let patch = settings_patch(request.get_ref())?;
        self.command(Command::UpdateSettings(patch)).await?;
        Ok(Response::new(settings_to_proto(&self.driver.published())))
    }

    async fn list_network_profiles(
        &self,
        request: Request<v1::ListNetworkProfilesRequest>,
    ) -> Result<Response<v1::ListNetworkProfilesResponse>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        let p = self.driver.published();
        Ok(Response::new(v1::ListNetworkProfilesResponse {
            profiles: p.profiles.iter().map(network_profile_to_proto).collect(),
        }))
    }

    async fn create_network_profile(
        &self,
        request: Request<v1::CreateNetworkProfileRequest>,
    ) -> Result<Response<v1::NetworkProfile>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let p = request
            .get_ref()
            .profile
            .as_ref()
            .ok_or_else(|| invalid(ConvertError::MissingField("profile")))?;
        let draft = network_profile_draft_from_proto(p).map_err(convert_err)?;
        match self.command(Command::CreateProfile(draft)).await? {
            Reply::Profile(p) => Ok(Response::new(network_profile_to_proto(&p))),
            _ => Err(Status::internal("unexpected reply")),
        }
    }

    async fn update_network_profile(
        &self,
        request: Request<v1::UpdateNetworkProfileRequest>,
    ) -> Result<Response<v1::NetworkProfile>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let p = request
            .get_ref()
            .profile
            .as_ref()
            .ok_or_else(|| invalid(ConvertError::MissingField("profile")))?;
        let id = ProfileId::new(&p.id).map_err(invalid)?;
        let draft = network_profile_draft_from_proto(p).map_err(convert_err)?;
        match self.command(Command::UpdateProfile(id, draft)).await? {
            Reply::Profile(p) => Ok(Response::new(network_profile_to_proto(&p))),
            _ => Err(Status::internal("unexpected reply")),
        }
    }

    async fn delete_network_profile(
        &self,
        request: Request<v1::DeleteNetworkProfileRequest>,
    ) -> Result<Response<v1::DeleteNetworkProfileResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let id = ProfileId::new(&request.get_ref().id).map_err(invalid)?;
        self.command(Command::DeleteProfile(id)).await?;
        Ok(Response::new(v1::DeleteNetworkProfileResponse {}))
    }

    async fn list_split_tunnel_rules(
        &self,
        request: Request<v1::ListSplitTunnelRulesRequest>,
    ) -> Result<Response<v1::ListSplitTunnelRulesResponse>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        let p = self.driver.published();
        Ok(Response::new(v1::ListSplitTunnelRulesResponse {
            rules: p
                .rules
                .rules()
                .map(|r| rule_to_proto(r, p.rules.is_suspended(r.id())))
                .collect(),
        }))
    }

    async fn create_split_tunnel_rule(
        &self,
        request: Request<v1::CreateSplitTunnelRuleRequest>,
    ) -> Result<Response<v1::SplitTunnelRule>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let r = request
            .get_ref()
            .rule
            .as_ref()
            .ok_or_else(|| invalid(ConvertError::MissingField("rule")))?;
        let draft = rule_draft_from_proto(r).map_err(convert_err)?;
        match self.command(Command::CreateRule(draft)).await? {
            Reply::Rule(r) => Ok(Response::new(rule_to_proto(&r, false))),
            _ => Err(Status::internal("unexpected reply")),
        }
    }

    async fn update_split_tunnel_rule(
        &self,
        request: Request<v1::UpdateSplitTunnelRuleRequest>,
    ) -> Result<Response<v1::SplitTunnelRule>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let req = request.get_ref();
        let id = RuleId::parse(&req.rule_id)
            .ok_or_else(|| Status::invalid_argument("rule_id is malformed"))?;
        let r = req
            .rule
            .as_ref()
            .ok_or_else(|| invalid(ConvertError::MissingField("rule")))?;
        let draft = rule_draft_from_proto(r).map_err(convert_err)?;
        match self.command(Command::UpdateRule(id, draft)).await? {
            Reply::Rule(r) => Ok(Response::new(rule_to_proto(&r, false))),
            _ => Err(Status::internal("unexpected reply")),
        }
    }

    async fn delete_split_tunnel_rule(
        &self,
        request: Request<v1::DeleteSplitTunnelRuleRequest>,
    ) -> Result<Response<v1::DeleteSplitTunnelRuleResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let id = RuleId::parse(&request.get_ref().rule_id)
            .ok_or_else(|| Status::invalid_argument("rule_id is malformed"))?;
        self.command(Command::DeleteRule(id)).await?;
        Ok(Response::new(v1::DeleteSplitTunnelRuleResponse {}))
    }

    async fn validate_split_tunnel_rules(
        &self,
        request: Request<v1::ValidateSplitTunnelRulesRequest>,
    ) -> Result<Response<v1::ValidateSplitTunnelRulesResponse>, Status> {
        authorize(&request, RpcClass::Read)?;
        let wire = &request.get_ref().rules;
        if wire.len() > burrow_core::split_tunnel::MAX_RULES {
            return Err(Status::invalid_argument("too many rules"));
        }
        let mut rules: Vec<SplitTunnelRule> = Vec::with_capacity(wire.len());
        for (i, r) in wire.iter().enumerate() {
            let draft = rule_draft_from_proto(r)
                .map_err(|e| Status::invalid_argument(format!("rule {i}: {e}")))?;
            let rule = SplitTunnelRule::validate(&draft, &self.protected)
                .map_err(|e| Status::invalid_argument(format!("rule {i}: {e}")))?;
            rules.push(rule);
        }
        let findings = analyze(&rules);
        Ok(Response::new(v1::ValidateSplitTunnelRulesResponse {
            valid: !findings.iter().any(|f| f.severity() == Severity::Error),
            findings: findings.iter().map(finding_to_proto).collect(),
        }))
    }

    async fn inspect_path(
        &self,
        request: Request<v1::InspectPathRequest>,
    ) -> Result<Response<v1::PathInspection>, Status> {
        authorize(&request, RpcClass::Read)?;
        let r = request.get_ref();
        let destination: IpAddr = r
            .destination_ip
            .parse()
            .map_err(|_| Status::invalid_argument("destination_ip is not an IP address"))?;
        let executable = match &r.executable {
            None => None,
            Some(e) => {
                let flavor = path_flavor_from_proto(e.flavor).map_err(convert_err)?;
                Some(ExecutablePath::parse(&e.path, flavor).map_err(invalid)?)
            }
        };
        let p = self.driver.published();
        let ctx = EvalContext {
            mode: p.snapshot.mode,
            active: p.snapshot.phase == Phase::Active,
        };
        let d = p.rules.evaluate(
            &Flow {
                executable,
                destination,
            },
            &ctx,
            &self.protected,
        );
        Ok(Response::new(decision_to_proto(&d, p.snapshot.mode)))
    }

    async fn run_leak_check(
        &self,
        request: Request<v1::RunLeakCheckRequest>,
    ) -> Result<Response<v1::LeakCheckReport>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let checks = match self.command(Command::RunLeakCheck).await? {
            Reply::Checks(c) => c,
            _ => return Err(Status::internal("unexpected reply")),
        };
        Ok(Response::new(v1::LeakCheckReport {
            at: Some(prost_types::Timestamp::from(std::time::SystemTime::now())),
            passed: crate::policy::all_passed(&checks),
            results: checks
                .into_iter()
                .map(|c| v1::LeakCheckResult {
                    check: c.name.to_owned(),
                    passed: c.passed,
                    detail: c.detail,
                })
                .collect(),
        }))
    }

    async fn export_diagnostics(
        &self,
        request: Request<v1::ExportDiagnosticsRequest>,
    ) -> Result<Response<v1::DiagnosticsBundle>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let r = request.get_ref();
        let p = self.driver.published();
        let report = diagnostics_report(&p);
        let mut known_ssids: Vec<String> = p
            .profiles
            .iter()
            .map(|pr| pr.ssid().as_str().to_owned())
            .collect();
        known_ssids.extend(p.observed_ssids.iter().cloned());
        let mut known_hostnames = Vec::new();
        if let Some(t) = &p.tailnet {
            for n in t.self_node.iter().chain(t.peers.iter()) {
                known_hostnames.push(n.hostname.clone());
                known_hostnames.push(n.dns_name.clone());
            }
            known_hostnames.push(t.tailnet_name.clone());
        }
        if let Some(h) = &p.tunnel.relay_hostname {
            known_hostnames.push(h.clone());
        }
        known_hostnames.retain(|h| !h.is_empty());
        let redacted = Redactor::new(RedactionOptions {
            include_ip_addresses: r.include_ip_addresses,
            include_ssids: r.include_ssids,
            include_hostnames: r.include_hostnames,
            known_ssids,
            known_hostnames,
        })
        .redact(&report);
        Ok(Response::new(v1::DiagnosticsBundle {
            content: redacted.text.into_bytes(),
            disclosed_categories: redacted
                .disclosed
                .iter()
                .map(|c| c.code().to_owned())
                .collect(),
            redactions: u32::try_from(redacted.redactions).unwrap_or(u32::MAX),
        }))
    }

    async fn login_account(
        &self,
        request: Request<v1::LoginAccountRequest>,
    ) -> Result<Response<v1::AccountStatus>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        match load_share_record(&self.store) {
            ShareRecordPresence::Missing => {}
            ShareRecordPresence::Present(_) | ShareRecordPresence::Corrupt(_) => {
                return Err(Status::failed_precondition(
                    "cannot log in while a device share record exists; run `burrow device share leave` first",
                ));
            }
        }
        let account_number = normalize_account_number(&request.get_ref().account_number)?;
        let sent = account_number.clone();
        self.mullvad
            .login_account(account_number)
            .await
            .map_err(|e| without_secrets(mullvad_status(e), &[sent.expose_secret()]))?;
        let info = self
            .mullvad
            .account_status()
            .await
            .map_err(mullvad_status)?;
        Ok(Response::new(account_info_to_proto(info)))
    }

    async fn logout_account(
        &self,
        request: Request<v1::LogoutAccountRequest>,
    ) -> Result<Response<v1::LogoutAccountResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        match load_share_record(&self.store) {
            ShareRecordPresence::Missing => {}
            ShareRecordPresence::Present(_) | ShareRecordPresence::Corrupt(_) => {
                return Err(Status::failed_precondition(
                    "cannot log out while a device share record exists; run `burrow device share leave` first",
                ));
            }
        }
        self.mullvad
            .logout_account()
            .await
            .map_err(mullvad_status)?;
        Ok(Response::new(v1::LogoutAccountResponse {}))
    }

    async fn get_account_status(
        &self,
        request: Request<v1::GetAccountStatusRequest>,
    ) -> Result<Response<v1::AccountStatus>, Status> {
        authorize(&request, RpcClass::Sensitive)?;
        let info = self
            .mullvad
            .account_status()
            .await
            .map_err(mullvad_status)?;
        Ok(Response::new(account_info_to_proto(info)))
    }

    async fn get_device_share_status(
        &self,
        request: Request<v1::GetDeviceShareStatusRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        let peer = authorize(&request, RpcClass::Read)?;
        let local = load_share_record(&self.store);
        if let ShareRecordPresence::Corrupt(_) = local {
            return Ok(Response::new(v1::DeviceShareStatus {
                state: v1::DeviceShareState::Corrupt.into(),
                device_name: String::new(),
                device_id: String::new(),
                key_generation: 0,
                bound_factors: Vec::new(),
                guidance: share_guidance(ShareState::Corrupt).to_owned(),
                lease: false,
                recent_takeovers: 0,
            }));
        }
        match self.mullvad.device_share_status().await {
            Ok(st) => {
                // If the local service has a share record but the daemon says NotShared,
                // fail closed as Corrupt (crash or mismatch between records).
                if st.state == ShareState::NotShared
                    && matches!(local, ShareRecordPresence::Present(_))
                {
                    return Ok(Response::new(v1::DeviceShareStatus {
                        state: v1::DeviceShareState::Corrupt.into(),
                        device_name: String::new(),
                        device_id: String::new(),
                        key_generation: 0,
                        bound_factors: Vec::new(),
                        guidance: share_guidance(ShareState::Corrupt).to_owned(),
                        lease: false,
                        recent_takeovers: 0,
                    }));
                }
                Ok(Response::new(share_status_to_proto(st, peer.role)))
            }
            Err(MullvadError::Unsupported(_)) => {
                if let ShareRecordPresence::Present(rec) = local {
                    Ok(Response::new(v1::DeviceShareStatus {
                        state: v1::DeviceShareState::Corrupt.into(),
                        device_name: if peer.role == Role::Operator {
                            rec.device_name
                        } else {
                            String::new()
                        },
                        device_id: if peer.role == Role::Operator {
                            rec.device_id
                        } else {
                            String::new()
                        },
                        key_generation: rec.key_generation,
                        bound_factors: rec.bound_factors,
                        guidance: "daemon does not support device sharing (blocked)".to_owned(),
                        lease: rec.lease,
                        recent_takeovers: 0,
                    }))
                } else {
                    Err(Status::unimplemented(
                        "daemon does not support device sharing",
                    ))
                }
            }
            Err(e) => Err(mullvad_status(e)),
        }
    }

    async fn export_device_share(
        &self,
        request: Request<v1::ExportDeviceShareRequest>,
    ) -> Result<Response<v1::ExportDeviceShareResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        require_smbios_factors()?;
        let req = request.get_ref();
        let passphrase = burrow_core::device_share::generate_share_passphrase()
            .map_err(|e| Status::internal(format!("failed to generate share passphrase: {e}")))?;
        let ttl_secs = if req.ttl_seconds == 0 {
            u64::try_from(MAX_BUNDLE_TTL_SECS).unwrap_or(86_400)
        } else if req.ttl_seconds <= u64::try_from(MAX_BUNDLE_TTL_SECS).unwrap_or(86_400) {
            req.ttl_seconds
        } else {
            return Err(Status::invalid_argument(
                "ttl_seconds must not exceed 86400 (24 hours)",
            ));
        };
        let vault = req
            .vault
            .as_ref()
            .filter(|v| !v.gpt_partuuid.is_empty() || !v.rel_path.is_empty())
            .map(validate_vault_locator)
            .transpose()?;

        let sent = passphrase.clone();
        let bundle = self
            .mullvad
            .export_device_share(DaemonShareExportReq {
                passphrase,
                vault,
                ttl_secs,
            })
            .await
            .map_err(|e| without_secrets(mullvad_status(e), &[sent.expose_secret()]))?;

        let st = self
            .mullvad
            .device_share_status()
            .await
            .map_err(mullvad_status)?;
        if st.state == ShareState::NotShared {
            return Err(Status::failed_precondition(
                "daemon did not activate the device share",
            ));
        }
        save_share_record(&self.store, &ServiceShareRecord::from_daemon_status(&st))
            .map_err(|e| Status::internal(format!("failed to persist share record: {e}")))?;

        Ok(Response::new(v1::ExportDeviceShareResponse {
            bundle,
            passphrase: sent.expose_secret().to_owned(),
        }))
    }

    async fn import_device_share(
        &self,
        request: Request<v1::ImportDeviceShareRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        require_smbios_factors()?;
        let req = request.get_ref();
        if req.bundle.is_empty() || req.bundle.len() > MAX_BUNDLE_BYTES {
            return Err(Status::invalid_argument(
                "bundle is empty or exceeds maximum size",
            ));
        }
        let passphrase = validate_passphrase(&req.passphrase)?;
        let account_number = if req.account_number.is_empty() {
            None
        } else {
            Some(normalize_account_number(&req.account_number)?)
        };

        let sent_passphrase = passphrase.clone();
        let sent_account = account_number.clone().unwrap_or_default();
        let st = self
            .mullvad
            .import_device_share(DaemonShareImportReq {
                bundle: req.bundle.clone(),
                passphrase,
                account_number,
                dry_run: req.dry_run,
                confirm_remove_current_device: req.confirm_remove_current_device,
            })
            .await
            .map_err(|e| {
                without_secrets(
                    mullvad_status(e),
                    &[
                        sent_passphrase.expose_secret(),
                        sent_account.expose_secret(),
                    ],
                )
            })?;

        if !req.dry_run && st.state != ShareState::NotShared {
            save_share_record(&self.store, &ServiceShareRecord::from_daemon_status(&st))
                .map_err(|e| Status::internal(format!("failed to persist share record: {e}")))?;
        }

        Ok(Response::new(share_status_to_proto(st, peer.role)))
    }

    async fn takeover_device_share(
        &self,
        request: Request<v1::TakeoverDeviceShareRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        require_smbios_factors()?;
        let expected = request.get_ref().expected_device_id.trim();
        if expected.is_empty() || expected.len() > 128 {
            return Err(Status::invalid_argument("expected_device_id is required"));
        }
        let st = self
            .mullvad
            .takeover_device_share(expected.to_owned())
            .await
            .map_err(mullvad_status)?;
        if st.state != ShareState::NotShared {
            save_share_record(&self.store, &ServiceShareRecord::from_daemon_status(&st))
                .map_err(|e| Status::internal(format!("failed to persist share record: {e}")))?;
        }
        Ok(Response::new(share_status_to_proto(st, peer.role)))
    }

    async fn leave_device_share(
        &self,
        request: Request<v1::LeaveDeviceShareRequest>,
    ) -> Result<Response<v1::LeaveDeviceShareResponse>, Status> {
        authorize(&request, RpcClass::Mutate)?;
        let req = request.get_ref();
        let expected = req.expected_device_id.trim();
        if expected.is_empty() || expected.len() > 128 {
            return Err(Status::invalid_argument("expected_device_id is required"));
        }
        if let ShareRecordPresence::Present(rec) = load_share_record(&self.store)
            && !rec.device_id.is_empty()
            && rec.device_id != expected
        {
            return Err(Status::failed_precondition(
                "expected_device_id does not match the active share record",
            ));
        }

        match self
            .mullvad
            .leave_device_share(req.remove_device_from_account, expected.to_owned())
            .await
        {
            Ok(()) => {}
            Err(MullvadError::Unsupported(_)) if !req.remove_device_from_account => {}
            Err(e) => return Err(mullvad_status(e)),
        }
        remove_share_record(&self.store)
            .map_err(|e| Status::internal(format!("failed to remove share record: {e}")))?;
        Ok(Response::new(v1::LeaveDeviceShareResponse {}))
    }

    async fn adopt_device(
        &self,
        request: Request<v1::AdoptDeviceRequest>,
    ) -> Result<Response<v1::DeviceShareStatus>, Status> {
        let peer = authorize(&request, RpcClass::Mutate)?;
        require_smbios_factors()?;
        let req = request.get_ref();
        let (account, device_id) = if req.from_installed_app {
            if !req.account_number.is_empty() || !req.device_id.trim().is_empty() {
                return Err(Status::invalid_argument(
                    "from_installed_app takes no account_number or device_id",
                ));
            }
            let Some(source) = self.installed_app.as_ref() else {
                return Err(Status::failed_precondition(
                    "reading the installed Mullvad VPN app is only available on Windows",
                ));
            };
            let (account, id) = source.installed_device().await.map_err(|e| {
                Status::failed_precondition(format!(
                    "could not read the installed Mullvad VPN app's device: {e}"
                ))
            })?;
            (normalize_account_number(account.expose_secret())?, id)
        } else {
            let id = req.device_id.trim();
            if id.is_empty() || id.len() > 128 {
                return Err(Status::invalid_argument(
                    "device_id is required (at most 128 bytes)",
                ));
            }
            (
                normalize_account_number(&req.account_number)?,
                id.to_owned(),
            )
        };
        if device_id.is_empty() || device_id.len() > 128 {
            return Err(Status::invalid_argument("device_id is invalid"));
        }

        let sent = account.clone();
        let st = self
            .mullvad
            .adopt_device(account, device_id, req.confirm_remove_current_device)
            .await
            .map_err(|e| {
                without_secrets(
                    mullvad_status(e.without_secret(sent.expose_secret())),
                    &[sent.expose_secret()],
                )
            })?;
        if st.state != ShareState::NotShared {
            save_share_record(&self.store, &ServiceShareRecord::from_daemon_status(&st))
                .map_err(|e| Status::internal(format!("failed to persist share record: {e}")))?;
        }
        Ok(Response::new(share_status_to_proto(st, peer.role)))
    }
}

fn require_smbios_factors() -> Result<(), Status> {
    read_local_smbios_factors().map(|_| ()).map_err(|e| {
        Status::failed_precondition(format!(
            "hardware identity unavailable for device sharing: {e}"
        ))
    })
}

fn validate_passphrase(raw: &str) -> Result<SecretString, Status> {
    if raw.len() > 1024 {
        return Err(Status::invalid_argument(
            "share passphrase exceeds 1024 bytes",
        ));
    }
    burrow_core::device_share::validate_share_passphrase(raw).map_err(|_| {
        Status::invalid_argument(
            "share passphrase must be a canonical 12-word English BIP-39 mnemonic",
        )
    })?;
    Ok(SecretString::new(raw.to_owned()))
}

/// Removes secrets this request sent from an error coming back from the
/// daemon. The pattern-based redactor only knows 16-digit account numbers and
/// cannot know a passphrase.
fn without_secrets(status: Status, secrets: &[&String]) -> Status {
    let mut message = status.message().to_owned();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        message = message.replace(secret.as_str(), "[REDACTED]");
    }
    Status::new(status.code(), message)
}

/// The privileged daemon resolves `rel_path` below the vault volume, so it
/// must not be able to leave it: plain components only, no root, drive,
/// stream or parent references.
fn validate_vault_locator(v: &v1::DeviceShareVaultLocator) -> Result<VaultLocator, Status> {
    let partuuid_byte = |b: u8| b.is_ascii_hexdigit() || b == b'-';
    if v.gpt_partuuid.is_empty()
        || v.gpt_partuuid.len() > 64
        || !v.gpt_partuuid.bytes().all(partuuid_byte)
    {
        return Err(Status::invalid_argument("invalid vault gpt_partuuid"));
    }
    let forbidden = |c: char| c.is_control() || matches!(c, '\\' | ':');
    if v.rel_path.len() > 256
        || v.rel_path.chars().any(forbidden)
        || v.rel_path.split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return Err(Status::invalid_argument("invalid vault rel_path"));
    }
    Ok(VaultLocator {
        gpt_partuuid: v.gpt_partuuid.clone(),
        rel_path: v.rel_path.clone(),
    })
}

fn share_status_to_proto(st: DaemonShareStatus, role: Role) -> v1::DeviceShareStatus {
    let proto_state = match st.state {
        ShareState::NotShared => v1::DeviceShareState::NotShared,
        ShareState::Healthy => v1::DeviceShareState::Healthy,
        ShareState::NoVault => v1::DeviceShareState::NoVault,
        ShareState::VaultUnavailable => v1::DeviceShareState::VaultUnavailable,
        ShareState::Stale => v1::DeviceShareState::Stale,
        ShareState::WrongMachine => v1::DeviceShareState::WrongMachine,
        ShareState::Revoked => v1::DeviceShareState::Revoked,
        ShareState::Corrupt => v1::DeviceShareState::Corrupt,
    };
    v1::DeviceShareStatus {
        state: proto_state.into(),
        device_name: if role == Role::Operator {
            st.device_name
        } else {
            String::new()
        },
        device_id: if role == Role::Operator {
            st.device_id
        } else {
            String::new()
        },
        key_generation: st.key_generation,
        bound_factors: st.bound_factors,
        guidance: share_guidance(st.state).to_owned(),
        lease: st.lease,
        recent_takeovers: st.recent_takeovers,
    }
}

fn normalize_account_number(raw: &str) -> Result<SecretString, Status> {
    if raw.len() > 64 {
        return Err(Status::invalid_argument("account number is too long"));
    }
    let digits: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if !(10..=32).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Status::invalid_argument(
            "account number must be 10 to 32 ASCII digits",
        ));
    }
    Ok(SecretString::new(digits))
}

fn mullvad_status(e: MullvadError) -> Status {
    let redactor = Redactor::for_logs();
    match e {
        MullvadError::Unavailable(m) => Status::unavailable(redactor.redact(&m).text),
        MullvadError::Rejected(m) => Status::failed_precondition(redactor.redact(&m).text),
        MullvadError::Unsupported(what) => {
            Status::unimplemented(format!("VPN daemon does not support {what}"))
        }
        MullvadError::Protocol(m) => Status::internal(redactor.redact(&m).text),
    }
}

fn account_info_to_proto(info: AccountDeviceInfo) -> v1::AccountStatus {
    let state = match info.state {
        AccountDeviceState::LoggedIn => v1::AccountDeviceState::LoggedIn,
        AccountDeviceState::LoggedOut => v1::AccountDeviceState::LoggedOut,
        AccountDeviceState::Revoked => v1::AccountDeviceState::Revoked,
    };
    let expiry = info.expiry_unix_secs.map(|secs| prost_types::Timestamp {
        seconds: secs,
        nanos: 0,
    });
    v1::AccountStatus {
        state: state.into(),
        device_name: info.device_name,
        device_id: info.device_id,
        expiry,
    }
}

/// Plain-text diagnostics report (redacted by the caller).
pub fn diagnostics_report(p: &Published) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let snap = &p.snapshot;
    let _ = writeln!(s, "burrow-service {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(s, "mode: {} ({})", snap.mode, snap.mode.display_name());
    let _ = writeln!(s, "phase: {:?}", snap.phase);
    let _ = writeln!(s, "protection: {:?}", snap.protection);
    let _ = writeln!(s, "generation: {}", snap.generation);
    let _ = writeln!(s, "want_connected: {}", snap.want_connected);
    let _ = writeln!(s, "lockdown_enabled: {}", snap.lockdown_enabled);
    let _ = writeln!(s, "tailscaled_permitted: {}", snap.tailscaled_permitted);
    let _ = writeln!(s, "tunnel: {}", p.tunnel.kind);
    if let Some(h) = &p.tunnel.relay_hostname {
        let _ = writeln!(s, "relay: {h}");
    }
    for ip in &p.tunnel.exit_ips {
        let _ = writeln!(s, "exit_ip: {ip}");
    }
    let _ = writeln!(
        s,
        "settings: auto_connect={} auto_apply_profiles={} allow_lan={} protocol={:?}",
        p.settings.auto_connect,
        p.settings.auto_apply_network_profiles,
        p.settings.allow_lan,
        p.settings.protocol
    );
    let _ = writeln!(s, "profiles: {}", p.profiles.len());
    for pr in p.profiles.iter() {
        let _ = writeln!(
            s,
            "  profile {} ssid={} mode={} auto_apply={}",
            pr.id(),
            pr.ssid().as_str(),
            pr.mode(),
            pr.auto_apply()
        );
    }
    let _ = writeln!(s, "split_tunnel_rules: {}", p.rules.len());
    for r in p.rules.rules() {
        let _ = writeln!(
            s,
            "  rule {} {:?} suspended={}",
            r.id(),
            r.action(),
            p.rules.is_suspended(r.id())
        );
    }
    if let Some(t) = &p.tailnet {
        let _ = writeln!(
            s,
            "tailnet: backend={:?} name={} peers={}",
            t.backend_state,
            t.tailnet_name,
            t.peers.len()
        );
        if let Some(me) = &t.self_node {
            let _ = writeln!(s, "  self {} {}", me.hostname, me.addresses.join(","));
        }
    }
    let _ = writeln!(s, "last_checks:");
    for c in &p.last_checks {
        let _ = writeln!(
            s,
            "  {} {} {}",
            if c.passed { "PASS" } else { "FAIL" },
            c.name,
            c.detail
        );
    }
    for n in &p.state.notices {
        let _ = writeln!(s, "notice: {} {}", n.code, n.message);
    }
    s
}

// Re-exported for tests and the CLI contract.
pub use convert::block_reason_to_proto;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod helper_tests {
    use super::*;

    #[test]
    fn vault_paths_cannot_leave_the_volume() {
        let locator = |id: &str, path: &str| {
            validate_vault_locator(&v1::DeviceShareVaultLocator {
                gpt_partuuid: id.into(),
                rel_path: path.into(),
            })
            .is_ok()
        };
        let id = "11111111-2222-3333-4444-555555555555";
        assert!(locator(id, "EFI/Burrow/share.vault"));
        let bad = [
            "",
            "/etc/shadow",
            "a/../b",
            "..",
            "a//b",
            "a/",
            r"..\x",
            r"\\host\share",
            "C:/x",
            "a\0b",
        ];
        for path in bad {
            assert!(!locator(id, path), "{path:?}");
        }
        for bad_id in ["", "../sda1", "/dev/sda1"] {
            assert!(!locator(bad_id, "EFI/Burrow"), "{bad_id:?}");
        }
    }

    #[test]
    fn daemon_errors_do_not_echo_what_was_sent() {
        let status = without_secrets(
            Status::failed_precondition("account 1234567890 rejected"),
            &[&"1234567890".to_owned(), &String::new()],
        );
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), "account [REDACTED] rejected");
    }
}
