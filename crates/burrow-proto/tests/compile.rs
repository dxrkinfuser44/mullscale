//! Compile and round-trip tests for the generated `burrow.v1` API.
//!
//! Implementing the generated server trait here pins the RPC surface: adding,
//! removing or renaming an RPC without updating dependants fails this test at
//! compile time.

use burrow_proto::v1::{
    self, NetworkProfile, RoutingMode, SplitTunnelAction, SplitTunnelRule, SplitTunnelSelector,
    State, burrow_client::BurrowClient, burrow_server::BurrowServer,
};
use prost::Message;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

/// Uninhabited implementation: proves the trait shape without behaviour.
#[derive(Debug)]
enum Uninhabited {}

type Rpc<T> = Result<Response<T>, Status>;

#[tonic::async_trait]
impl v1::burrow_server::Burrow for Uninhabited {
    type SubscribeStateStream = BoxStream<State>;
    type SubscribeEventsStream = BoxStream<v1::Event>;

    async fn get_state(&self, _: Request<v1::GetStateRequest>) -> Rpc<State> {
        match *self {}
    }
    async fn subscribe_state(
        &self,
        _: Request<v1::SubscribeStateRequest>,
    ) -> Rpc<Self::SubscribeStateStream> {
        match *self {}
    }
    async fn subscribe_events(
        &self,
        _: Request<v1::SubscribeEventsRequest>,
    ) -> Rpc<Self::SubscribeEventsStream> {
        match *self {}
    }
    async fn start_connection(
        &self,
        _: Request<v1::StartConnectionRequest>,
    ) -> Rpc<v1::StartConnectionResponse> {
        match *self {}
    }
    async fn stop_connection(
        &self,
        _: Request<v1::StopConnectionRequest>,
    ) -> Rpc<v1::StopConnectionResponse> {
        match *self {}
    }
    async fn reconnect(&self, _: Request<v1::ReconnectRequest>) -> Rpc<v1::ReconnectResponse> {
        match *self {}
    }
    async fn set_routing_mode(
        &self,
        _: Request<v1::SetRoutingModeRequest>,
    ) -> Rpc<v1::SetRoutingModeResponse> {
        match *self {}
    }
    async fn list_relays(&self, _: Request<v1::ListRelaysRequest>) -> Rpc<v1::ListRelaysResponse> {
        match *self {}
    }
    async fn set_location(
        &self,
        _: Request<v1::SetLocationRequest>,
    ) -> Rpc<v1::SetLocationResponse> {
        match *self {}
    }
    async fn set_mesh_integration(
        &self,
        _: Request<v1::SetMeshIntegrationRequest>,
    ) -> Rpc<v1::SetMeshIntegrationResponse> {
        match *self {}
    }
    async fn get_tailnet_status(
        &self,
        _: Request<v1::GetTailnetStatusRequest>,
    ) -> Rpc<v1::TailnetStatus> {
        match *self {}
    }
    async fn tailnet_up(&self, _: Request<v1::TailnetUpRequest>) -> Rpc<v1::TailnetUpResponse> {
        match *self {}
    }
    async fn tailnet_down(
        &self,
        _: Request<v1::TailnetDownRequest>,
    ) -> Rpc<v1::TailnetDownResponse> {
        match *self {}
    }
    async fn list_tailnet_peers(
        &self,
        _: Request<v1::ListTailnetPeersRequest>,
    ) -> Rpc<v1::ListTailnetPeersResponse> {
        match *self {}
    }
    async fn set_exit_node(
        &self,
        _: Request<v1::SetExitNodeRequest>,
    ) -> Rpc<v1::SetExitNodeResponse> {
        match *self {}
    }
    async fn get_settings(&self, _: Request<v1::GetSettingsRequest>) -> Rpc<v1::Settings> {
        match *self {}
    }
    async fn update_settings(&self, _: Request<v1::UpdateSettingsRequest>) -> Rpc<v1::Settings> {
        match *self {}
    }
    async fn list_network_profiles(
        &self,
        _: Request<v1::ListNetworkProfilesRequest>,
    ) -> Rpc<v1::ListNetworkProfilesResponse> {
        match *self {}
    }
    async fn create_network_profile(
        &self,
        _: Request<v1::CreateNetworkProfileRequest>,
    ) -> Rpc<NetworkProfile> {
        match *self {}
    }
    async fn update_network_profile(
        &self,
        _: Request<v1::UpdateNetworkProfileRequest>,
    ) -> Rpc<NetworkProfile> {
        match *self {}
    }
    async fn delete_network_profile(
        &self,
        _: Request<v1::DeleteNetworkProfileRequest>,
    ) -> Rpc<v1::DeleteNetworkProfileResponse> {
        match *self {}
    }
    async fn list_split_tunnel_rules(
        &self,
        _: Request<v1::ListSplitTunnelRulesRequest>,
    ) -> Rpc<v1::ListSplitTunnelRulesResponse> {
        match *self {}
    }
    async fn create_split_tunnel_rule(
        &self,
        _: Request<v1::CreateSplitTunnelRuleRequest>,
    ) -> Rpc<SplitTunnelRule> {
        match *self {}
    }
    async fn update_split_tunnel_rule(
        &self,
        _: Request<v1::UpdateSplitTunnelRuleRequest>,
    ) -> Rpc<SplitTunnelRule> {
        match *self {}
    }
    async fn delete_split_tunnel_rule(
        &self,
        _: Request<v1::DeleteSplitTunnelRuleRequest>,
    ) -> Rpc<v1::DeleteSplitTunnelRuleResponse> {
        match *self {}
    }
    async fn validate_split_tunnel_rules(
        &self,
        _: Request<v1::ValidateSplitTunnelRulesRequest>,
    ) -> Rpc<v1::ValidateSplitTunnelRulesResponse> {
        match *self {}
    }
    async fn inspect_path(&self, _: Request<v1::InspectPathRequest>) -> Rpc<v1::PathInspection> {
        match *self {}
    }
    async fn run_leak_check(
        &self,
        _: Request<v1::RunLeakCheckRequest>,
    ) -> Rpc<v1::LeakCheckReport> {
        match *self {}
    }
    async fn export_diagnostics(
        &self,
        _: Request<v1::ExportDiagnosticsRequest>,
    ) -> Rpc<v1::DiagnosticsBundle> {
        match *self {}
    }
    async fn login_account(&self, _: Request<v1::LoginAccountRequest>) -> Rpc<v1::AccountStatus> {
        match *self {}
    }
    async fn logout_account(
        &self,
        _: Request<v1::LogoutAccountRequest>,
    ) -> Rpc<v1::LogoutAccountResponse> {
        match *self {}
    }
    async fn get_account_status(
        &self,
        _: Request<v1::GetAccountStatusRequest>,
    ) -> Rpc<v1::AccountStatus> {
        match *self {}
    }
    async fn get_device_share_status(
        &self,
        _: Request<v1::GetDeviceShareStatusRequest>,
    ) -> Rpc<v1::DeviceShareStatus> {
        match *self {}
    }
    async fn export_device_share(
        &self,
        _: Request<v1::ExportDeviceShareRequest>,
    ) -> Rpc<v1::ExportDeviceShareResponse> {
        match *self {}
    }
    async fn import_device_share(
        &self,
        _: Request<v1::ImportDeviceShareRequest>,
    ) -> Rpc<v1::DeviceShareStatus> {
        match *self {}
    }
    async fn takeover_device_share(
        &self,
        _: Request<v1::TakeoverDeviceShareRequest>,
    ) -> Rpc<v1::DeviceShareStatus> {
        match *self {}
    }
    async fn leave_device_share(
        &self,
        _: Request<v1::LeaveDeviceShareRequest>,
    ) -> Rpc<v1::LeaveDeviceShareResponse> {
        match *self {}
    }
    async fn adopt_device(&self, _: Request<v1::AdoptDeviceRequest>) -> Rpc<v1::DeviceShareStatus> {
        match *self {}
    }
}

#[test]
fn constants_match_schema() {
    assert_eq!(burrow_proto::API_PACKAGE, "burrow.v1");
    assert_eq!(
        <BurrowServer<Uninhabited> as tonic::server::NamedService>::NAME,
        burrow_proto::SERVICE_NAME
    );
}

#[test]
fn enums_have_unspecified_zero() {
    assert_eq!(RoutingMode::Unspecified as i32, 0);
    assert_eq!(SplitTunnelAction::Unspecified as i32, 0);
    assert_eq!(v1::OrchestratorPhase::Unspecified as i32, 0);
    assert_eq!(v1::ProtectionStatus::Unspecified as i32, 0);
    assert_eq!(v1::PathFlavor::Unspecified as i32, 0);
    assert_eq!(RoutingMode::default(), RoutingMode::Unspecified);
    assert_eq!(
        RoutingMode::from_str_name("ROUTING_MODE_A"),
        Some(RoutingMode::A)
    );
}

#[test]
fn messages_round_trip() {
    let rule = SplitTunnelRule {
        id: String::new(),
        action: SplitTunnelAction::Exclude as i32,
        selector: Some(SplitTunnelSelector {
            executable: Some(v1::ExecutableSelector {
                path: "/usr/bin/foo".into(),
                flavor: v1::PathFlavor::Unix as i32,
            }),
            cidr: Some(v1::CidrSelector {
                cidr: "192.0.2.0/24".into(),
            }),
        }),
        label: "test".into(),
        suspended: false,
    };
    let decoded = SplitTunnelRule::decode(rule.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded, rule);

    let state = State {
        revision: 7,
        target_mode: RoutingMode::A as i32,
        phase: v1::OrchestratorPhase::Active as i32,
        protection: v1::ProtectionStatus::Protected as i32,
        ..Default::default()
    };
    let decoded = State::decode(state.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.revision, 7);
    assert_eq!(decoded.target_mode(), RoutingMode::A);
    assert_eq!(decoded.phase(), v1::OrchestratorPhase::Active);
}

#[test]
fn unknown_enum_values_are_not_silently_mapped() {
    // A future/unknown enum value decodes as a raw i32 and the typed accessor
    // falls back to UNSPECIFIED, which the service must reject.
    let req = v1::SetRoutingModeRequest {
        mode: 99,
        confirm_weaker: false,
    };
    let decoded = v1::SetRoutingModeRequest::decode(req.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.mode, 99);
    assert_eq!(decoded.mode(), RoutingMode::Unspecified);
}

#[tokio::test]
async fn client_type_is_constructible() {
    // A lazy channel performs no I/O until the first request.
    let channel = tonic::transport::Endpoint::from_static("http://[::1]:1").connect_lazy();
    let _client = BurrowClient::new(channel);
}
