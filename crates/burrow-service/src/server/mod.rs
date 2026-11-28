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

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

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
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::driver::{Command, CommandError, DriverHandle, Published, Reply, SettingsPatch};
use crate::mullvad::{MullvadControl, RelayLocation};
use crate::tailscale::{self, LocalApi, UpOptions};
use acl::{Role, RpcClass, authorize};

/// Maximum request size accepted by the server.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Maximum concurrent streaming subscriptions.
pub const MAX_SUBSCRIPTIONS: usize = 32;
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
];

/// Service implementation.
pub struct BurrowService {
    driver: DriverHandle,
    mullvad: Arc<dyn MullvadControl>,
    localapi: Arc<dyn LocalApi>,
    protected: ProtectedComponents,
    subscriptions: Arc<Semaphore>,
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
    ) -> Self {
        Self {
            driver,
            mullvad,
            localapi,
            protected,
            subscriptions: Arc::new(Semaphore::new(MAX_SUBSCRIPTIONS)),
        }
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

    fn state(&self) -> v1::State {
        self.driver.published().state.clone()
    }

    async fn tailnet_status(&self, role: Role) -> v1::TailnetStatus {
        let p = self.driver.published();
        let summary = p.state.tailnet.clone();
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
        let status = self.localapi.status().await.ok();
        let prefs = self.localapi.prefs().await.ok().unwrap_or_default();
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
            advertised_routes: prefs.advertise_routes,
        }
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
            _ => {
                return Err(Status::invalid_argument(
                    "update_mask contains an unknown field name",
                ));
            }
        }
    }
    Ok(patch)
}

fn peer_to_proto(p: &tailscale::Peer) -> v1::TailnetPeer {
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
        authorize(&request, RpcClass::Read)?;
        Ok(Response::new(self.state()))
    }

    type SubscribeStateStream = Stream<v1::State>;

    async fn subscribe_state(
        &self,
        request: Request<v1::SubscribeStateRequest>,
    ) -> Result<Response<Self::SubscribeStateStream>, Status> {
        authorize(&request, RpcClass::Read)?;
        let permit = Arc::clone(&self.subscriptions)
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("too many subscriptions"))?;
        let mut watch = self.driver.watch();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let _permit = permit;
            let mut last = 0u64;
            loop {
                let state = watch.borrow_and_update().state.clone();
                if state.revision != last {
                    last = state.revision;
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
        authorize(&request, RpcClass::Read)?;
        let permit = Arc::clone(&self.subscriptions)
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("too many subscriptions"))?;
        let mut events = self.driver.subscribe_events();
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let _permit = permit;
            loop {
                tokio::select! {
                    r = events.recv() => match r {
                        Ok(ev) => if tx.send(Ok(ev)).await.is_err() { return },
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
        authorize(&request, RpcClass::Read)?;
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
        authorize(&request, RpcClass::Read)?;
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
        authorize(&request, RpcClass::Read)?;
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
