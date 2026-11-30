//! gRPC client for the patched daemon's management interface over its Unix
//! socket.
//!
//! The connector only talks to a socket owned by root (or by the service's
//! own effective user) and whose peer process runs as root/the service user,
//! so an unprivileged process can never impersonate the daemon.

use std::path::{Path, PathBuf};
use std::time::Duration;

use burrow_core::profile::{Obfuscation, ProtocolSettings};
use burrow_core::redact::SecretString;
use burrow_proto::v1;
use tokio_stream::StreamExt;
use tonic::transport::Channel;

use super::mesh_ext::{
    GET_MESH_INTEGRATION_STATUS_PATH, MeshIntegrationSettings, MeshIntegrationStatus,
    SET_MESH_INTEGRATION_PATH,
};
use super::share_ext::{
    ADOPT_DEVICE_PATH, AdoptDeviceRequestMsg, DaemonShareStatus, DeviceShareConfirmMsg,
    DeviceShareExportMsg, DeviceShareExportRequestMsg, DeviceShareImportRequestMsg,
    DeviceShareLeaveRequestMsg, DeviceShareStatusMsg, EXPORT_DEVICE_SHARE_PATH,
    GET_DEVICE_SHARE_STATUS_PATH, IMPORT_DEVICE_SHARE_PATH, LEAVE_DEVICE_SHARE_PATH,
    TAKE_DEVICE_LEASE_PATH, TAKEOVER_DEVICE_SHARE_PATH, TakeDeviceLeaseResultMsg, vault_to_msg,
};
use super::{
    AccountDeviceInfo, AccountDeviceState, BoxFut, BoxStream, DaemonEvent, DaemonSettings,
    DaemonShareExportReq, DaemonShareImportReq, MeshConfig, MeshStatus, MullvadControl,
    MullvadError, RelayLocation, TunnelInfo, TunnelKind, bounded,
};

/// Generated upstream client/messages.
#[allow(
    missing_docs,
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    rust_2018_idioms
)]
pub mod proto {
    tonic::include_proto!("mullvad_daemon.management_interface");
}

use proto::management_service_client::ManagementServiceClient;

/// Per-call deadline for unary RPCs.
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum accepted response size.
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Production [`MullvadControl`].
#[derive(Debug, Clone)]
pub struct GrpcMullvad {
    channel: Channel,
    socket: PathBuf,
}

impl GrpcMullvad {
    /// Creates a lazily-connecting client for the daemon socket at `socket`.
    /// Every (re)connection re-checks socket ownership and peer credentials.
    pub fn new(socket: &Path) -> Result<Self, MullvadError> {
        let channel = connect_lazy(socket)?;
        Ok(Self {
            channel,
            socket: socket.to_owned(),
        })
    }

    /// Windows owned backend: a client for the pipe of the SCM service
    /// `service`. On top of the pipe-owner check, every (re)connection
    /// requires the pipe's server process to be that service's running
    /// process and to run as `LocalSystem`.
    #[cfg(windows)]
    pub fn for_service(pipe: &Path, service: &str) -> Result<Self, MullvadError> {
        let channel = connect_lazy_windows(pipe, Some(service.to_owned()))?;
        Ok(Self {
            channel,
            socket: pipe.to_owned(),
        })
    }

    /// Socket path.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    fn client(&self) -> ManagementServiceClient<Channel> {
        ManagementServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_RESPONSE_BYTES)
    }

    /// Read-only `GetDevice`: the logged-in account number (as a secret)
    /// and device id. Fails unless logged in with a device. Used on the
    /// installed app's daemon (`crate::coexist`); never logs either value.
    pub async fn logged_in_device(&self) -> Result<(SecretString, String), MullvadError> {
        let ds = Self::call("GetDevice", self.client().get_device(())).await?;
        if proto::device_state::State::try_from(ds.state).ok()
            != Some(proto::device_state::State::LoggedIn)
        {
            return Err(MullvadError::Rejected(
                "GetDevice: the installed app is not logged in".into(),
            ));
        }
        let ad = ds
            .device
            .ok_or_else(|| MullvadError::Protocol("GetDevice: missing account".into()))?;
        let account = SecretString::new(ad.account_number);
        let id = ad
            .device
            .map(|d| d.id)
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .ok_or_else(|| MullvadError::Protocol("GetDevice: missing device id".into()))?;
        if account.expose_secret().is_empty() {
            return Err(MullvadError::Protocol("GetDevice: missing account".into()));
        }
        Ok((account, id))
    }

    async fn call<T, F>(what: &'static str, f: F) -> Result<T, MullvadError>
    where
        F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    {
        match tokio::time::timeout(CALL_TIMEOUT, f).await {
            Ok(Ok(r)) => Ok(r.into_inner()),
            Ok(Err(s)) => Err(MullvadError::from_status(what, &s)),
            Err(_) => Err(MullvadError::Unavailable(format!("{what}: timed out"))),
        }
    }

    async fn raw_unary<Req, Resp>(
        &self,
        what: &'static str,
        path: &'static str,
        req: Req,
    ) -> Result<Resp, MullvadError>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
    {
        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(MAX_RESPONSE_BYTES);
        let fut = async move {
            grpc.ready()
                .await
                .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
            let codec = tonic_prost::ProstCodec::<Req, Resp>::default();
            grpc.unary(
                tonic::Request::new(req),
                http::uri::PathAndQuery::from_static(path),
                codec,
            )
            .await
        };
        Self::call(what, fut).await
    }

    async fn get_settings_raw(&self) -> Result<proto::Settings, MullvadError> {
        Self::call("GetSettings", self.client().get_settings(())).await
    }
}

#[cfg(unix)]
fn connect_lazy(socket: &Path) -> Result<Channel, MullvadError> {
    use hyper_util::rt::TokioIo;
    use tonic::transport::{Endpoint, Uri};

    let path = socket.to_owned();
    // The URI is required by the API but unused: the connector ignores it.
    let ep =
        Endpoint::from_static("http://burrow-vpnd.invalid").connect_timeout(Duration::from_secs(5));
    let channel = ep.connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
        let path = path.clone();
        async move {
            check_socket_owner(&path)?;
            let stream = tokio::net::UnixStream::connect(&path).await?;
            check_peer(&stream)?;
            Ok::<_, std::io::Error>(TokioIo::new(stream))
        }
    }));
    Ok(channel)
}

/// Windows: the daemon's named pipe. Every (re)connection checks that a
/// privileged process serves it, so an unprivileged program cannot stand in
/// for a stopped daemon.
#[cfg(windows)]
fn connect_lazy(socket: &Path) -> Result<Channel, MullvadError> {
    connect_lazy_windows(socket, None)
}

#[cfg(windows)]
fn connect_lazy_windows(socket: &Path, service: Option<String>) -> Result<Channel, MullvadError> {
    use hyper_util::rt::TokioIo;
    use tonic::transport::{Endpoint, Uri};

    let name = socket
        .to_str()
        .ok_or_else(|| MullvadError::Unavailable("pipe path is not valid UTF-8".into()))?
        .to_owned();
    let ep =
        Endpoint::from_static("http://burrow-vpnd.invalid").connect_timeout(Duration::from_secs(5));
    let channel = ep.connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
        let name = name.clone();
        let service = service.clone();
        async move {
            let pipe = burrow_winsys::open_pipe_verified(&name)?;
            if let Some(service) = service {
                crate::scm::check_pipe_server(&pipe, &service)?;
            }
            Ok::<_, std::io::Error>(TokioIo::new(pipe))
        }
    }));
    Ok(channel)
}

#[cfg(not(any(unix, windows)))]
fn connect_lazy(_socket: &Path) -> Result<Channel, MullvadError> {
    Err(MullvadError::Unavailable(
        "daemon IPC is not supported on this platform".into(),
    ))
}

/// Accept only sockets owned by root or by the service's effective user.
#[cfg(unix)]
fn check_socket_owner(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = std::fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() {
        return Err(std::io::Error::other("daemon endpoint is not a socket"));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if m.uid() != 0 && m.uid() != euid {
        return Err(std::io::Error::other(
            "daemon socket is not owned by root; refusing to connect",
        ));
    }
    Ok(())
}

/// Accept only a peer process running as root or as the service user.
#[cfg(unix)]
fn check_peer(stream: &tokio::net::UnixStream) -> std::io::Result<()> {
    let cred = stream.peer_cred()?;
    let euid = nix::unistd::geteuid().as_raw();
    if cred.uid() != 0 && cred.uid() != euid {
        return Err(std::io::Error::other(
            "daemon peer is not privileged; refusing to talk to it",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Upstream message mapping
// ---------------------------------------------------------------------------

fn location_from_geo(g: &proto::GeoIpLocation) -> Option<RelayLocation> {
    let country = g.country.to_ascii_lowercase();
    // GeoIpLocation.country is a display name upstream; only keep it when it
    // looks like a code. Hostname/city codes are optional.
    if country.len() == 2 && country.bytes().all(|b| b.is_ascii_lowercase()) {
        Some(RelayLocation {
            country,
            city: None,
            hostname: g.hostname.as_deref().map(|h| bounded(h, 64)),
        })
    } else {
        None
    }
}

/// Maps an upstream tunnel state.
pub fn tunnel_info(ts: &proto::TunnelState) -> TunnelInfo {
    use proto::tunnel_state::State;
    let mut info = TunnelInfo::unknown();
    let relay = |ri: &Option<proto::TunnelStateRelayInfo>, info: &mut TunnelInfo| {
        let Some(ri) = ri else { return };
        if let Some(ep) = &ri.tunnel_endpoint {
            info.quantum_resistant = ep.quantum_resistant;
            info.daita = ep.daita;
        }
        if let Some(loc) = &ri.location {
            info.relay_hostname = loc.hostname.as_deref().map(|h| bounded(h, 64));
            info.location = location_from_geo(loc);
            info.exit_ips = [loc.ipv4.as_deref(), loc.ipv6.as_deref()]
                .into_iter()
                .flatten()
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
                .map(str::to_owned)
                .collect();
        }
    };
    match &ts.state {
        None => {
            info.kind = TunnelKind::Error;
        }
        Some(State::Disconnected(d)) => {
            info.kind = TunnelKind::Disconnected;
            info.locked_down = d.locked_down;
        }
        Some(State::Connecting(c)) => {
            info.kind = TunnelKind::Connecting;
            relay(&c.relay_info, &mut info);
        }
        Some(State::Connected(c)) => {
            info.kind = TunnelKind::Connected;
            relay(&c.relay_info, &mut info);
        }
        Some(State::Disconnecting(_)) => info.kind = TunnelKind::Disconnecting,
        Some(State::Error(e)) => {
            info.kind = TunnelKind::Error;
            info.blocking_failed = e
                .error_state
                .as_ref()
                .is_some_and(|s| s.blocking_error.is_some());
        }
    }
    info
}

/// Maps upstream settings.
pub fn daemon_settings(s: &proto::Settings) -> DaemonSettings {
    use proto::location_constraint::Type;
    use proto::relay_settings::Endpoint;
    let location = s
        .relay_settings
        .as_ref()
        .and_then(|r| match &r.endpoint {
            Some(Endpoint::Normal(n)) => n.location.as_ref(),
            _ => None,
        })
        .and_then(|l| match &l.r#type {
            Some(Type::Location(g)) => Some(RelayLocation {
                country: bounded(&g.country, 8),
                city: g.city.as_deref().map(|c| bounded(c, 8)),
                hostname: g.hostname.as_deref().map(|h| bounded(h, 64)),
            }),
            _ => None,
        });
    DaemonSettings {
        lockdown_mode: s.lockdown_mode,
        allow_lan: s.allow_lan,
        auto_connect: s.auto_connect,
        location,
    }
}

fn relays_to_proto(list: &proto::RelayList) -> v1::ListRelaysResponse {
    v1::ListRelaysResponse {
        countries: list
            .countries
            .iter()
            .map(|c| v1::RelayCountry {
                code: bounded(&c.code, 8),
                name: bounded(&c.name, 64),
                cities: c
                    .cities
                    .iter()
                    .map(|ci| v1::RelayCity {
                        code: bounded(&ci.code, 8),
                        name: bounded(&ci.name, 64),
                        latitude: ci.latitude,
                        longitude: ci.longitude,
                        relays: ci
                            .relays
                            .iter()
                            .map(|r| v1::Relay {
                                hostname: bounded(&r.hostname, 64),
                                active: r.active,
                                owned: r.owned,
                                provider: bounded(&r.provider, 64),
                                daita: r.endpoint_data.as_ref().is_some_and(|e| e.daita),
                                quic: r.endpoint_data.as_ref().is_some_and(|e| e.quic.is_some()),
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn obfuscation_to_proto(o: Obfuscation) -> proto::obfuscation_settings::SelectedObfuscation {
    use proto::obfuscation_settings::SelectedObfuscation as S;
    match o {
        Obfuscation::Auto => S::Auto,
        Obfuscation::Off => S::Off,
        Obfuscation::Udp2Tcp => S::Udp2tcp,
        Obfuscation::Shadowsocks => S::Shadowsocks,
        Obfuscation::Quic => S::Quic,
    }
}

impl MullvadControl for GrpcMullvad {
    fn daemon_version(&self) -> BoxFut<'_, Result<String, MullvadError>> {
        Box::pin(async move {
            let v = Self::call("GetCurrentVersion", self.client().get_current_version(())).await?;
            Ok(bounded(&v, 64))
        })
    }

    fn tunnel_state(&self) -> BoxFut<'_, Result<TunnelInfo, MullvadError>> {
        Box::pin(async move {
            let ts = Self::call("GetTunnelState", self.client().get_tunnel_state(())).await?;
            Ok(tunnel_info(&ts))
        })
    }

    fn settings(&self) -> BoxFut<'_, Result<DaemonSettings, MullvadError>> {
        Box::pin(async move { Ok(daemon_settings(&self.get_settings_raw().await?)) })
    }

    fn events(
        &self,
    ) -> BoxFut<'_, Result<BoxStream<Result<DaemonEvent, MullvadError>>, MullvadError>> {
        Box::pin(async move {
            let stream = Self::call("EventsListen", self.client().events_listen(())).await?;
            let mapped = stream.map(|item| match item {
                Ok(ev) => Ok(match ev.event {
                    Some(proto::daemon_event::Event::TunnelState(ts)) => {
                        DaemonEvent::Tunnel(tunnel_info(&ts))
                    }
                    Some(proto::daemon_event::Event::Settings(s)) => {
                        DaemonEvent::Settings(daemon_settings(&s))
                    }
                    _ => DaemonEvent::Other,
                }),
                Err(s) => Err(MullvadError::from_status("EventsListen", &s)),
            });
            Ok(Box::pin(mapped) as BoxStream<_>)
        })
    }

    fn connect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            Self::call("ConnectTunnel", self.client().connect_tunnel(()))
                .await
                .map(|_| ())
        })
    }

    fn disconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            Self::call(
                "DisconnectTunnel",
                self.client().disconnect_tunnel(String::new()),
            )
            .await
            .map(|_| ())
        })
    }

    fn reconnect_tunnel(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            Self::call("ReconnectTunnel", self.client().reconnect_tunnel(()))
                .await
                .map(|_| ())
        })
    }

    fn set_lockdown_mode(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            Self::call("SetLockdownMode", self.client().set_lockdown_mode(enabled)).await
        })
    }

    fn set_allow_lan(&self, enabled: bool) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(
            async move { Self::call("SetAllowLan", self.client().set_allow_lan(enabled)).await },
        )
    }

    fn set_protocol(&self, p: ProtocolSettings) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            let qr = proto::QuantumResistantState {
                state: if p.quantum_resistant {
                    proto::quantum_resistant_state::State::On
                } else {
                    proto::quantum_resistant_state::State::Off
                }
                .into(),
            };
            Self::call(
                "SetQuantumResistantTunnel",
                self.client().set_quantum_resistant_tunnel(qr),
            )
            .await?;
            Self::call("SetEnableDaita", self.client().set_enable_daita(p.daita)).await?;
            let mut obfs = self
                .get_settings_raw()
                .await?
                .obfuscation_settings
                .unwrap_or_default();
            obfs.selected_obfuscation = obfuscation_to_proto(p.obfuscation).into();
            Self::call(
                "SetObfuscationSettings",
                self.client().set_obfuscation_settings(obfs),
            )
            .await
        })
    }

    fn set_location(&self, l: RelayLocation) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            use proto::relay_settings::Endpoint;
            let settings = self.get_settings_raw().await?;
            let mut normal = match settings.relay_settings.and_then(|r| r.endpoint) {
                Some(Endpoint::Normal(n)) => n,
                Some(Endpoint::Custom(_)) => {
                    return Err(MullvadError::Rejected(
                        "a custom relay is configured; location cannot be set".into(),
                    ));
                }
                None => proto::NormalRelaySettings::default(),
            };
            normal.location = Some(proto::LocationConstraint {
                r#type: Some(proto::location_constraint::Type::Location(
                    proto::GeographicLocationConstraint {
                        country: l.country,
                        city: l.city,
                        hostname: l.hostname,
                    },
                )),
            });
            let rs = proto::RelaySettings {
                endpoint: Some(Endpoint::Normal(normal)),
            };
            Self::call("SetRelaySettings", self.client().set_relay_settings(rs)).await
        })
    }

    fn list_relays(&self) -> BoxFut<'_, Result<v1::ListRelaysResponse, MullvadError>> {
        Box::pin(async move {
            let list =
                Self::call("GetRelayLocations", self.client().get_relay_locations(())).await?;
            Ok(relays_to_proto(&list))
        })
    }

    fn set_mesh_integration(
        &self,
        config: Option<MeshConfig>,
    ) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            let req = MeshIntegrationSettings::from_config(config.as_ref());
            self.raw_unary::<_, ()>("SetMeshIntegration", SET_MESH_INTEGRATION_PATH, req)
                .await
        })
    }

    fn mesh_status(&self) -> BoxFut<'_, Result<MeshStatus, MullvadError>> {
        Box::pin(async move {
            let st: MeshIntegrationStatus = self
                .raw_unary(
                    "GetMeshIntegrationStatus",
                    GET_MESH_INTEGRATION_STATUS_PATH,
                    (),
                )
                .await?;
            st.to_status()
        })
    }

    fn login_account(&self, account_number: SecretString) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            Self::call(
                "LoginAccount",
                self.client()
                    .login_account(account_number.expose_secret().clone()),
            )
            .await
        })
    }

    fn logout_account(&self) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            Self::call(
                "LogoutAccount",
                self.client().logout_account("burrow".to_owned()),
            )
            .await
        })
    }

    fn account_status(&self) -> BoxFut<'_, Result<AccountDeviceInfo, MullvadError>> {
        Box::pin(async move {
            let ds = Self::call("GetDevice", self.client().get_device(())).await?;
            let raw_state = proto::device_state::State::try_from(ds.state)
                .map_err(|_| MullvadError::Protocol("unknown device state".into()))?;
            let state = match raw_state {
                proto::device_state::State::LoggedIn => AccountDeviceState::LoggedIn,
                proto::device_state::State::LoggedOut => AccountDeviceState::LoggedOut,
                proto::device_state::State::Revoked => AccountDeviceState::Revoked,
            };
            let (device_name, device_id, account_number) = match ds.device {
                Some(ad) => {
                    let (name, id) = match ad.device {
                        Some(d) => (bounded(&d.name, 128), bounded(&d.id, 128)),
                        None if state == AccountDeviceState::LoggedIn => {
                            return Err(MullvadError::Protocol(
                                "missing device in LoggedIn state".into(),
                            ));
                        }
                        None => (String::new(), String::new()),
                    };
                    (name, id, SecretString::new(ad.account_number))
                }
                None if state == AccountDeviceState::LoggedIn => {
                    return Err(MullvadError::Protocol(
                        "missing account_and_device in LoggedIn state".into(),
                    ));
                }
                None => (String::new(), String::new(), SecretString::default()),
            };

            let expiry_unix_secs = if state == AccountDeviceState::LoggedIn
                && !account_number.expose_secret().is_empty()
            {
                Self::call(
                    "GetAccountData",
                    self.client()
                        .get_account_data(account_number.expose_secret().clone()),
                )
                .await
                .ok()
                .and_then(|ad| ad.expiry.map(|ts| ts.seconds))
            } else {
                None
            };

            Ok(AccountDeviceInfo {
                state,
                device_name,
                device_id,
                expiry_unix_secs,
            })
        })
    }

    fn device_share_status(&self) -> BoxFut<'_, Result<DaemonShareStatus, MullvadError>> {
        Box::pin(async move {
            let msg: DeviceShareStatusMsg = self
                .raw_unary("GetDeviceShareStatus", GET_DEVICE_SHARE_STATUS_PATH, ())
                .await?;
            msg.into_status()
        })
    }

    fn export_device_share(
        &self,
        req: DaemonShareExportReq,
    ) -> BoxFut<'_, Result<Vec<u8>, MullvadError>> {
        Box::pin(async move {
            let msg = DeviceShareExportRequestMsg {
                passphrase: req.passphrase.expose_secret().clone(),
                vault: req.vault.as_ref().map(vault_to_msg),
                ttl: Some(prost_types::Duration {
                    seconds: i64::try_from(req.ttl_secs).unwrap_or(i64::MAX),
                    nanos: 0,
                }),
            };
            let resp: DeviceShareExportMsg = self
                .raw_unary("ExportDeviceShare", EXPORT_DEVICE_SHARE_PATH, msg)
                .await?;
            Ok(resp.bundle)
        })
    }

    fn import_device_share(
        &self,
        req: DaemonShareImportReq,
    ) -> BoxFut<'_, Result<DaemonShareStatus, MullvadError>> {
        Box::pin(async move {
            let msg = DeviceShareImportRequestMsg {
                bundle: req.bundle,
                passphrase: req.passphrase.expose_secret().clone(),
                account_number: req.account_number.map(|a| a.into_inner()),
                dry_run: req.dry_run,
                confirm_remove_current_device: req.confirm_remove_current_device,
            };
            let resp: DeviceShareStatusMsg = self
                .raw_unary("ImportDeviceShare", IMPORT_DEVICE_SHARE_PATH, msg)
                .await?;
            resp.into_status()
        })
    }

    fn takeover_device_share(
        &self,
        expected_device_id: String,
    ) -> BoxFut<'_, Result<DaemonShareStatus, MullvadError>> {
        Box::pin(async move {
            let msg = DeviceShareConfirmMsg { expected_device_id };
            let resp: DeviceShareStatusMsg = self
                .raw_unary("TakeoverDeviceShare", TAKEOVER_DEVICE_SHARE_PATH, msg)
                .await?;
            resp.into_status()
        })
    }

    fn leave_device_share(
        &self,
        remove_device_from_account: bool,
        expected_device_id: String,
    ) -> BoxFut<'_, Result<(), MullvadError>> {
        Box::pin(async move {
            let msg = DeviceShareLeaveRequestMsg {
                remove_device_from_account,
                expected_device_id,
            };
            self.raw_unary::<_, ()>("LeaveDeviceShare", LEAVE_DEVICE_SHARE_PATH, msg)
                .await
        })
    }

    fn adopt_device(
        &self,
        account: SecretString,
        device_id: String,
        confirm_remove_current_device: bool,
    ) -> BoxFut<'_, Result<DaemonShareStatus, MullvadError>> {
        Box::pin(async move {
            let msg = AdoptDeviceRequestMsg {
                account_number: account.expose_secret().clone(),
                device_id,
                confirm_remove_current_device,
            };
            let resp: DeviceShareStatusMsg = self
                .raw_unary("AdoptDevice", ADOPT_DEVICE_PATH, msg)
                .await
                .map_err(|e| e.without_secret(account.expose_secret()))?;
            resp.into_status()
        })
    }

    fn take_device_lease(&self) -> BoxFut<'_, Result<(bool, DaemonShareStatus), MullvadError>> {
        Box::pin(async move {
            let resp: TakeDeviceLeaseResultMsg = self
                .raw_unary("TakeDeviceLease", TAKE_DEVICE_LEASE_PATH, ())
                .await?;
            let status = resp
                .status
                .ok_or_else(|| MullvadError::Protocol("TakeDeviceLease without status".into()))?
                .into_status()?;
            Ok((resp.rotated, status))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_tunnel_states() {
        use proto::tunnel_state::{Connected, Disconnected, Error, State};
        let d = proto::TunnelState {
            state: Some(State::Disconnected(Disconnected {
                disconnected_location: None,
                locked_down: true,
            })),
        };
        let i = tunnel_info(&d);
        assert_eq!(i.kind, TunnelKind::Disconnected);
        assert!(i.locked_down);

        let c = proto::TunnelState {
            state: Some(State::Connected(Connected {
                relay_info: Some(proto::TunnelStateRelayInfo {
                    tunnel_endpoint: Some(proto::TunnelEndpoint {
                        quantum_resistant: true,
                        ..Default::default()
                    }),
                    location: Some(proto::GeoIpLocation {
                        ipv4: Some("198.51.100.10".into()),
                        ipv6: Some("garbage".into()),
                        hostname: Some("se-got-wg-001".into()),
                        ..Default::default()
                    }),
                }),
                feature_indicators: None,
            })),
        };
        let i = tunnel_info(&c);
        assert_eq!(i.kind, TunnelKind::Connected);
        assert!(i.quantum_resistant);
        assert_eq!(i.exit_ips, vec!["198.51.100.10".to_owned()]);
        assert_eq!(i.relay_hostname.as_deref(), Some("se-got-wg-001"));

        let e = proto::TunnelState {
            state: Some(State::Error(Error {
                error_state: Some(proto::ErrorState {
                    blocking_error: Some(proto::error_state::FirewallPolicyError::default()),
                    ..Default::default()
                }),
            })),
        };
        let i = tunnel_info(&e);
        assert_eq!(i.kind, TunnelKind::Error);
        assert!(i.blocking_failed);

        // A missing oneof is treated as an error state, never as connected.
        assert_eq!(
            tunnel_info(&proto::TunnelState { state: None }).kind,
            TunnelKind::Error
        );
    }

    #[test]
    fn maps_settings_location() {
        use proto::relay_settings::Endpoint;
        let s = proto::Settings {
            lockdown_mode: true,
            relay_settings: Some(proto::RelaySettings {
                endpoint: Some(Endpoint::Normal(proto::NormalRelaySettings {
                    location: Some(proto::LocationConstraint {
                        r#type: Some(proto::location_constraint::Type::Location(
                            proto::GeographicLocationConstraint {
                                country: "se".into(),
                                city: Some("got".into()),
                                hostname: None,
                            },
                        )),
                    }),
                    ..Default::default()
                })),
            }),
            ..Default::default()
        };
        let d = daemon_settings(&s);
        assert!(d.lockdown_mode);
        assert_eq!(
            d.location,
            Some(RelayLocation {
                country: "se".into(),
                city: Some("got".into()),
                hostname: None
            })
        );
    }
}
