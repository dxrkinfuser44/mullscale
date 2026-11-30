//! Unprivileged `tonic` client for `burrow.v1` over the local IPC endpoint
//! (Unix socket / Windows named pipe).
//!
//! Runs on a dedicated Tokio runtime thread so the GPUI thread never blocks.
//! While connected it keeps `SubscribeState` and `SubscribeEvents` open, and
//! polls `GetState` every [`LIVENESS_PROBE`] so the UI can tell a quiet
//! stream from a dead one (`screens.md` §2.3 rule 5). It reconnects with
//! exponential backoff (250 ms … 5 s) and never queues mutations while
//! offline.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use burrow_proto::v1;
use burrow_proto::v1::burrow_client::BurrowClient;
use hyper_util::rt::TokioIo;
use tokio::sync::mpsc as tokio_mpsc;
use tokio_stream::StreamExt;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use crate::commands::UiCommand;
use crate::state::IpcConnectionState;

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// `GetState` poll interval while connected (must stay below `STALE_AFTER`).
pub const LIVENESS_PROBE: Duration = Duration::from_secs(2);
/// Tailnet status / peer list refresh interval (read-only).
pub const TAILNET_REFRESH: Duration = Duration::from_secs(10);
/// `GetState` poll interval while the client is in the background
/// ([`IpcServiceHandle::set_background`]); the state stream stays open, so
/// real changes still arrive at once.
pub const BACKGROUND_LIVENESS_PROBE: Duration = Duration::from_secs(10);
/// Tailnet refresh interval while the client is in the background.
pub const BACKGROUND_TAILNET_REFRESH: Duration = Duration::from_secs(60);
/// Per-RPC deadline for unary calls.
const RPC_TIMEOUT: Duration = Duration::from_secs(20);

/// Local IPC endpoint for `burrow-service`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcEndpoint {
    UnixSocket(PathBuf),
    NamedPipe(String),
}

impl IpcEndpoint {
    /// `BURROW_IPC_ENDPOINT` override, else the platform default.
    pub fn default_for_platform() -> Self {
        if let Ok(override_ep) = std::env::var("BURROW_IPC_ENDPOINT") {
            let trimmed = override_ep.trim();
            if !trimmed.is_empty() {
                #[cfg(windows)]
                return Self::NamedPipe(trimmed.to_string());
                #[cfg(not(windows))]
                return Self::UnixSocket(PathBuf::from(trimmed));
            }
        }
        #[cfg(windows)]
        {
            Self::NamedPipe(r"\\.\pipe\burrow-service".to_string())
        }
        #[cfg(not(windows))]
        {
            Self::UnixSocket(PathBuf::from("/run/burrow/burrow.sock"))
        }
    }

    pub fn display(&self) -> String {
        match self {
            IpcEndpoint::UnixSocket(p) => p.display().to_string(),
            IpcEndpoint::NamedPipe(name) => name.clone(),
        }
    }
}

/// Messages from the IPC worker to the view-model.
#[derive(Debug, Clone)]
pub enum IpcUpdate {
    ConnectionStatus(IpcConnectionState),
    State(v1::State),
    Event(v1::Event),
    Relays(Vec<v1::RelayCountry>),
    TailnetStatus(v1::TailnetStatus),
    TailnetAuthUrl(String),
    TailnetPeers(Vec<v1::TailnetPeer>),
    Settings(v1::Settings),
    Profiles(Vec<v1::NetworkProfile>),
    SplitRules(Vec<v1::SplitTunnelRule>),
    RuleFindings(Vec<v1::RuleFinding>),
    /// Rule saved (create/update) after a clean dry-run.
    RuleSaved,
    PathInspection(v1::PathInspection),
    LeakReport(v1::LeakCheckReport),
    Diagnostics(v1::DiagnosticsBundle),
    DeviceShare(v1::DeviceShareStatus),
    /// A command finished successfully (label for a toast).
    CommandOk(&'static str),
    /// A command failed; the service's message is shown verbatim (escaped by
    /// the view) and never retried with a stronger confirmation.
    CommandError(String),
}

/// Exponential backoff helper (250ms → 500ms → 1s → 2s → 4s → 5s cap).
pub fn next_backoff(current: Duration) -> Duration {
    (current * 2).min(MAX_BACKOFF)
}

/// Format a gRPC status for display: code + verbatim message.
pub fn describe_status(op: &str, status: &tonic::Status) -> String {
    let code = match status.code() {
        tonic::Code::PermissionDenied => "PERMISSION DENIED",
        tonic::Code::FailedPrecondition => "FAILED PRECONDITION",
        tonic::Code::InvalidArgument => "INVALID ARGUMENT",
        tonic::Code::Unavailable => "UNAVAILABLE",
        tonic::Code::NotFound => "NOT FOUND",
        tonic::Code::AlreadyExists => "ALREADY EXISTS",
        tonic::Code::Unimplemented => "NOT SUPPORTED BY THIS SERVICE",
        tonic::Code::DeadlineExceeded => "TIMED OUT",
        tonic::Code::ResourceExhausted => "RESOURCE EXHAUSTED",
        _ => "ERROR",
    };
    format!("{op} failed — {code}: {}", status.message())
}

/// Connect a channel to the local IPC endpoint.
pub async fn connect_channel(endpoint: &IpcEndpoint) -> Result<Channel, String> {
    // The URI is required by tonic but never resolved: the connector below
    // always dials the local socket / pipe.
    let ep = Endpoint::try_from("http://burrow.local").map_err(|e| e.to_string())?;
    let target = endpoint.clone();

    // The server is verified inside the connector, so nothing is sent to an
    // impostor (it shows as disconnected) and reconnects are checked again.
    ep.connect_with_connector(service_fn(move |_: Uri| {
        let target = target.clone();
        async move {
            let path = match target {
                IpcEndpoint::NamedPipe(name) if cfg!(windows) => PathBuf::from(name),
                IpcEndpoint::UnixSocket(path) if cfg!(unix) => path,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "this endpoint type is not supported on this platform",
                    ));
                }
            };
            burrow_proto::endpoint::connect_local(&path)
                .await
                .map(TokioIo::new)
        }
    }))
    .await
    .map_err(|e| burrow_proto::endpoint::error_chain(&e))
}

/// Update sender that also wakes the UI thread, so the UI never has to poll
/// the IPC channel on a timer.
#[derive(Debug, Clone)]
pub struct UpdateTx {
    tx: mpsc::Sender<IpcUpdate>,
    wake: tokio_mpsc::UnboundedSender<()>,
}

impl UpdateTx {
    #[allow(clippy::result_large_err)] // channel error hands the update back
    pub fn send(&self, update: IpcUpdate) -> Result<(), mpsc::SendError<IpcUpdate>> {
        self.tx.send(update)?;
        let _ = self.wake.send(());
        Ok(())
    }
}

/// Non-blocking handle to the IPC worker.
#[derive(Debug)]
pub struct IpcServiceHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<UiCommand>,
    updates_rx: mpsc::Receiver<IpcUpdate>,
    wake_rx: Option<tokio_mpsc::UnboundedReceiver<()>>,
    endpoint: IpcEndpoint,
    background: Arc<AtomicBool>,
}

impl IpcServiceHandle {
    /// Spawn the worker thread and start connecting.
    pub fn spawn(endpoint: IpcEndpoint) -> Self {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        let (tx, updates_rx) = mpsc::channel();
        let (wake, wake_rx) = tokio_mpsc::unbounded_channel();
        let updates_tx = UpdateTx { tx, wake };
        let ep = endpoint.clone();
        let background = Arc::new(AtomicBool::new(false));
        let pacing = Arc::clone(&background);

        let spawned = std::thread::Builder::new()
            .name("burrow-ui-ipc".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = updates_tx.send(IpcUpdate::ConnectionStatus(
                            IpcConnectionState::Disconnected {
                                reason: format!("failed to start IPC runtime: {err}"),
                                next_retry_ms: 0,
                            },
                        ));
                        return;
                    }
                };
                rt.block_on(run_ipc_loop(ep, cmd_rx, updates_tx, pacing));
            });
        if let Err(err) = spawned {
            tracing::error!("failed to spawn IPC thread: {err}");
        }

        Self {
            cmd_tx,
            updates_rx,
            wake_rx: Some(wake_rx),
            endpoint,
            background,
        }
    }

    /// Opt-in slow pacing for a client whose window is hidden: the liveness
    /// probe drops to [`BACKGROUND_LIVENESS_PROBE`] and the tailnet refresh
    /// to [`BACKGROUND_TAILNET_REFRESH`] (applied from the next tick).
    /// Off by default; a client that enables it must widen
    /// `AppViewModel::stale_after` to match.
    pub fn set_background(&self, background: bool) {
        self.background.store(background, Ordering::Relaxed);
    }

    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Queue an already-gated command.
    pub fn send_command(&self, cmd: UiCommand) -> Result<(), String> {
        self.cmd_tx
            .send(cmd)
            .map_err(|_| "IPC worker is not running".to_string())
    }

    /// Wake-up signal: one `()` per update sent by the worker. The UI awaits
    /// it (runtime-agnostic `tokio::sync`) and then drains; taken once.
    pub fn take_wakeup(&mut self) -> Option<tokio_mpsc::UnboundedReceiver<()>> {
        self.wake_rx.take()
    }

    /// Drain pending updates (called when woken, and from the slow tick).
    pub fn drain_updates(&self) -> Vec<IpcUpdate> {
        let mut out = Vec::new();
        while let Ok(item) = self.updates_rx.try_recv() {
            out.push(item);
        }
        out
    }
}

async fn run_ipc_loop(
    endpoint: IpcEndpoint,
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<UiCommand>,
    updates_tx: UpdateTx,
    background: Arc<AtomicBool>,
) {
    let mut backoff = INITIAL_BACKOFF;
    let mut attempt: u32 = 0;

    loop {
        attempt = attempt.saturating_add(1);
        let _ = updates_tx.send(IpcUpdate::ConnectionStatus(
            IpcConnectionState::Connecting { attempt },
        ));

        let reason = match connect_channel(&endpoint).await {
            Ok(channel) => {
                backoff = INITIAL_BACKOFF;
                attempt = 0;
                let _ = updates_tx.send(IpcUpdate::ConnectionStatus(IpcConnectionState::Connected));
                let mut client = BurrowClient::new(channel)
                    .max_decoding_message_size(burrow_proto::MAX_RESPONSE_BYTES);
                fetch_snapshot(&mut client, &updates_tx).await;
                drive_connected_session(&mut client, &mut cmd_rx, &updates_tx, &background).await
            }
            Err(err) => err,
        };
        let Some(reason) = reason_or_shutdown(reason) else {
            return;
        };
        let _ = updates_tx.send(IpcUpdate::ConnectionStatus(
            IpcConnectionState::Disconnected {
                reason,
                next_retry_ms: u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
            },
        ));

        // Refuse commands while offline instead of queueing stale mutations.
        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                maybe_cmd = cmd_rx.recv() => match maybe_cmd {
                    Some(UiCommand::RefreshAll) => break,
                    Some(cmd) => {
                        let _ = updates_tx.send(IpcUpdate::CommandError(format!(
                            "{} not sent — burrow-service is offline",
                            cmd.label()
                        )));
                    }
                    None => return,
                }
            }
        }
        backoff = next_backoff(backoff);
    }
}

const SHUTDOWN: &str = "\u{0}shutdown";

fn reason_or_shutdown(reason: String) -> Option<String> {
    (reason != SHUTDOWN).then_some(reason)
}

fn req<T>(msg: T) -> tonic::Request<T> {
    let mut r = tonic::Request::new(msg);
    r.set_timeout(RPC_TIMEOUT);
    r
}

async fn fetch_snapshot(client: &mut BurrowClient<Channel>, tx: &UpdateTx) {
    if let Ok(resp) = client.get_state(req(v1::GetStateRequest {})).await {
        let _ = tx.send(IpcUpdate::State(resp.into_inner()));
    }
    if let Ok(resp) = client.get_settings(req(v1::GetSettingsRequest {})).await {
        let _ = tx.send(IpcUpdate::Settings(resp.into_inner()));
    }
    if let Ok(resp) = client.list_relays(req(v1::ListRelaysRequest {})).await {
        let _ = tx.send(IpcUpdate::Relays(resp.into_inner().countries));
    }
    refresh_tailnet(client, tx).await;
    refresh_profiles(client, tx).await;
    refresh_rules(client, tx).await;
    refresh_device_share(client, tx).await;
}

/// Best effort: older services answer `Unimplemented`; the card then stays
/// in its "not reported" state.
async fn refresh_device_share(client: &mut BurrowClient<Channel>, tx: &UpdateTx) {
    if let Ok(resp) = client
        .get_device_share_status(req(v1::GetDeviceShareStatusRequest {}))
        .await
    {
        let _ = tx.send(IpcUpdate::DeviceShare(resp.into_inner()));
    }
}

async fn refresh_tailnet(client: &mut BurrowClient<Channel>, tx: &UpdateTx) {
    if let Ok(resp) = client
        .get_tailnet_status(req(v1::GetTailnetStatusRequest {}))
        .await
    {
        let _ = tx.send(IpcUpdate::TailnetStatus(resp.into_inner()));
    }
    if let Ok(resp) = client
        .list_tailnet_peers(req(v1::ListTailnetPeersRequest {}))
        .await
    {
        let _ = tx.send(IpcUpdate::TailnetPeers(resp.into_inner().peers));
    }
}

async fn refresh_profiles(client: &mut BurrowClient<Channel>, tx: &UpdateTx) {
    if let Ok(list) = client
        .list_network_profiles(req(v1::ListNetworkProfilesRequest {}))
        .await
    {
        let _ = tx.send(IpcUpdate::Profiles(list.into_inner().profiles));
    }
}

async fn refresh_rules(client: &mut BurrowClient<Channel>, tx: &UpdateTx) {
    if let Ok(list) = client
        .list_split_tunnel_rules(req(v1::ListSplitTunnelRulesRequest {}))
        .await
    {
        let _ = tx.send(IpcUpdate::SplitRules(list.into_inner().rules));
    }
}

/// Returns the disconnect reason ([`SHUTDOWN`] when the UI is closing).
async fn drive_connected_session(
    client: &mut BurrowClient<Channel>,
    cmd_rx: &mut tokio_mpsc::UnboundedReceiver<UiCommand>,
    tx: &UpdateTx,
    background: &AtomicBool,
) -> String {
    let state_stream = match client.subscribe_state(v1::SubscribeStateRequest {}).await {
        Ok(resp) => resp.into_inner(),
        Err(err) => return describe_status("SubscribeState", &err),
    };
    let mut event_stream = client
        .subscribe_events(v1::SubscribeEventsRequest {})
        .await
        .ok()
        .map(tonic::Response::into_inner);
    tokio::pin!(state_stream);

    // One-shot timers re-armed after each tick (like `interval` with
    // `MissedTickBehavior::Delay`, first tick immediate), so the period can
    // follow `background` without restarting the session.
    let probe_every = || {
        if background.load(Ordering::Relaxed) {
            BACKGROUND_LIVENESS_PROBE
        } else {
            LIVENESS_PROBE
        }
    };
    let tailnet_every = || {
        if background.load(Ordering::Relaxed) {
            BACKGROUND_TAILNET_REFRESH
        } else {
            TAILNET_REFRESH
        }
    };
    let probe = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(probe);
    let tailnet_tick = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(tailnet_tick);

    // Commands run serially, in order, on their own task so a slow RPC
    // (leak check, diagnostics) never stalls the state stream or the
    // liveness probe.
    let (exec_tx, mut exec_rx) = tokio_mpsc::unbounded_channel::<UiCommand>();
    let mut exec_client = client.clone();
    let exec_updates = tx.clone();
    let executor = tokio::spawn(async move {
        while let Some(cmd) = exec_rx.recv().await {
            match execute_command(&mut exec_client, cmd, &exec_updates).await {
                Ok(Some(label)) => {
                    let _ = exec_updates.send(IpcUpdate::CommandOk(label));
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = exec_updates.send(IpcUpdate::CommandError(err));
                }
            }
        }
    });
    let _abort_on_exit = AbortOnDrop(executor);

    loop {
        tokio::select! {
            item = state_stream.next() => match item {
                Some(Ok(state)) => { let _ = tx.send(IpcUpdate::State(state)); }
                Some(Err(status)) => return describe_status("State stream", &status),
                None => return "state stream closed by service".to_string(),
            },
            ev = async {
                match &mut event_stream {
                    Some(s) => s.next().await,
                    None => std::future::pending().await,
                }
            } => match ev {
                Some(Ok(ev)) => { let _ = tx.send(IpcUpdate::Event(ev)); }
                // The event stream is auxiliary; status comes from State.
                _ => event_stream = None,
            },
            () = &mut probe => {
                probe.as_mut().reset(tokio::time::Instant::now() + probe_every());
                match client.get_state(req(v1::GetStateRequest {})).await {
                    Ok(resp) => { let _ = tx.send(IpcUpdate::State(resp.into_inner())); }
                    Err(status) => return describe_status("GetState", &status),
                }
            }
            () = &mut tailnet_tick => {
                tailnet_tick.as_mut().reset(tokio::time::Instant::now() + tailnet_every());
                refresh_tailnet(client, tx).await;
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    return SHUTDOWN.to_string();
                };
                if exec_tx.send(cmd).is_err() {
                    return "command executor stopped".to_string();
                }
            }
        }
    }
}

/// Aborts the command executor when the session ends, so commands queued for
/// a dead connection are dropped rather than replayed later.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn send_state(tx: &UpdateTx, state: Option<v1::State>) {
    if let Some(s) = state {
        let _ = tx.send(IpcUpdate::State(s));
    }
}

/// Execute one gated command. `Ok(Some(label))` = success worth a toast.
async fn execute_command(
    client: &mut BurrowClient<Channel>,
    cmd: UiCommand,
    tx: &UpdateTx,
) -> Result<Option<&'static str>, String> {
    let label = cmd.label();
    let fail = |s: tonic::Status| describe_status(label, &s);
    match cmd {
        UiCommand::RefreshAll => {
            fetch_snapshot(client, tx).await;
            return Ok(None);
        }
        UiCommand::StartConnection {
            mode,
            confirm_weaker,
        } => {
            let resp = client
                .start_connection(req(v1::StartConnectionRequest {
                    mode: mode.map_or(0, |m| v1::RoutingMode::from(m) as i32),
                    confirm_weaker,
                }))
                .await
                .map_err(fail)?;
            send_state(tx, resp.into_inner().state);
        }
        UiCommand::StopConnection => {
            let resp = client
                .stop_connection(req(v1::StopConnectionRequest {}))
                .await
                .map_err(fail)?;
            send_state(tx, resp.into_inner().state);
        }
        UiCommand::Reconnect => {
            let resp = client
                .reconnect(req(v1::ReconnectRequest {}))
                .await
                .map_err(fail)?;
            send_state(tx, resp.into_inner().state);
        }
        UiCommand::SetRoutingMode {
            mode,
            confirm_weaker,
        } => {
            let resp = client
                .set_routing_mode(req(v1::SetRoutingModeRequest {
                    mode: v1::RoutingMode::from(mode) as i32,
                    confirm_weaker,
                }))
                .await
                .map_err(fail)?;
            send_state(tx, resp.into_inner().state);
        }
        UiCommand::SetLocation { location } => {
            let resp = client
                .set_location(req(v1::SetLocationRequest {
                    location: Some(location),
                }))
                .await
                .map_err(fail)?;
            send_state(tx, resp.into_inner().state);
        }
        UiCommand::TailnetUp {
            accept_routes,
            shields_up,
        } => {
            let resp = client
                .tailnet_up(req(v1::TailnetUpRequest {
                    auth_key: String::new(),
                    control_url: String::new(),
                    accept_routes,
                    shields_up,
                }))
                .await
                .map_err(fail)?
                .into_inner();
            if !resp.auth_url.is_empty() {
                let _ = tx.send(IpcUpdate::TailnetAuthUrl(resp.auth_url));
            }
            if let Some(status) = resp.status {
                let _ = tx.send(IpcUpdate::TailnetStatus(status));
            }
            refresh_tailnet(client, tx).await;
        }
        UiCommand::TailnetDown => {
            let resp = client
                .tailnet_down(req(v1::TailnetDownRequest {}))
                .await
                .map_err(fail)?;
            if let Some(status) = resp.into_inner().status {
                let _ = tx.send(IpcUpdate::TailnetStatus(status));
            }
        }
        UiCommand::SetExitNode {
            peer_id,
            allow_lan_access,
        } => {
            let resp = client
                .set_exit_node(req(v1::SetExitNodeRequest {
                    peer_id,
                    allow_lan_access,
                }))
                .await
                .map_err(fail)?;
            if let Some(status) = resp.into_inner().status {
                let _ = tx.send(IpcUpdate::TailnetStatus(status));
            }
            refresh_tailnet(client, tx).await;
        }
        UiCommand::UpdateSettings {
            settings,
            update_mask,
            confirm_weaker,
        } => {
            let resp = client
                .update_settings(req(v1::UpdateSettingsRequest {
                    settings: Some(settings),
                    update_mask,
                    confirm_weaker,
                }))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::Settings(resp.into_inner()));
        }
        UiCommand::CreateNetworkProfile { profile } => {
            client
                .create_network_profile(req(v1::CreateNetworkProfileRequest {
                    profile: Some(profile),
                }))
                .await
                .map_err(fail)?;
            refresh_profiles(client, tx).await;
        }
        UiCommand::UpdateNetworkProfile { profile } => {
            client
                .update_network_profile(req(v1::UpdateNetworkProfileRequest {
                    profile: Some(profile),
                }))
                .await
                .map_err(fail)?;
            refresh_profiles(client, tx).await;
        }
        UiCommand::DeleteNetworkProfile { id } => {
            client
                .delete_network_profile(req(v1::DeleteNetworkProfileRequest { id }))
                .await
                .map_err(fail)?;
            refresh_profiles(client, tx).await;
        }
        UiCommand::SaveSplitTunnelRule {
            replace_rule_id,
            rule,
            mut existing,
        } => {
            existing.push(rule.clone());
            let report = client
                .validate_split_tunnel_rules(req(v1::ValidateSplitTunnelRulesRequest {
                    rules: existing,
                }))
                .await
                .map_err(|s| describe_status("Validate rules", &s))?
                .into_inner();
            let blocked = !report.valid
                || report
                    .findings
                    .iter()
                    .any(|f| f.severity == v1::Severity::Error as i32);
            let _ = tx.send(IpcUpdate::RuleFindings(report.findings));
            if blocked {
                return Err("Rule not saved — fix the errors listed under the builder.".into());
            }
            match replace_rule_id {
                Some(rule_id) => {
                    client
                        .update_split_tunnel_rule(req(v1::UpdateSplitTunnelRuleRequest {
                            rule_id,
                            rule: Some(rule),
                        }))
                        .await
                        .map_err(fail)?;
                }
                None => {
                    client
                        .create_split_tunnel_rule(req(v1::CreateSplitTunnelRuleRequest {
                            rule: Some(rule),
                        }))
                        .await
                        .map_err(fail)?;
                }
            }
            let _ = tx.send(IpcUpdate::RuleSaved);
            refresh_rules(client, tx).await;
        }
        UiCommand::DeleteSplitTunnelRule { rule_id } => {
            client
                .delete_split_tunnel_rule(req(v1::DeleteSplitTunnelRuleRequest { rule_id }))
                .await
                .map_err(fail)?;
            refresh_rules(client, tx).await;
        }
        UiCommand::InspectPath {
            destination_ip,
            executable,
        } => {
            let resp = client
                .inspect_path(req(v1::InspectPathRequest {
                    destination_ip,
                    executable,
                }))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::PathInspection(resp.into_inner()));
            return Ok(None);
        }
        UiCommand::RunLeakCheck => {
            let resp = client
                .run_leak_check(req(v1::RunLeakCheckRequest {}))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::LeakReport(resp.into_inner()));
            return Ok(None);
        }
        UiCommand::ExportDiagnostics {
            include_ip_addresses,
            include_ssids,
            include_hostnames,
        } => {
            let resp = client
                .export_diagnostics(req(v1::ExportDiagnosticsRequest {
                    include_ip_addresses,
                    include_ssids,
                    include_hostnames,
                }))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::Diagnostics(resp.into_inner()));
            return Ok(None);
        }
        UiCommand::RefreshDeviceShare => {
            let resp = client
                .get_device_share_status(req(v1::GetDeviceShareStatusRequest {}))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::DeviceShare(resp.into_inner()));
            return Ok(None);
        }
        UiCommand::AdoptInstalledDevice { .. } => {
            let resp = client
                .adopt_device(req(v1::AdoptDeviceRequest {
                    account_number: String::new(),
                    device_id: String::new(),
                    confirm_remove_current_device: false,
                    from_installed_app: true,
                }))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::DeviceShare(resp.into_inner()));
        }
        UiCommand::TakeoverDeviceShare {
            expected_device_id, ..
        } => {
            let resp = client
                .takeover_device_share(req(v1::TakeoverDeviceShareRequest { expected_device_id }))
                .await
                .map_err(fail)?;
            let _ = tx.send(IpcUpdate::DeviceShare(resp.into_inner()));
        }
        UiCommand::LeaveDeviceShare {
            expected_device_id, ..
        } => {
            client
                .leave_device_share(req(v1::LeaveDeviceShareRequest {
                    remove_device_from_account: false,
                    expected_device_id,
                }))
                .await
                .map_err(fail)?;
            refresh_device_share(client, tx).await;
        }
    }
    Ok(Some(label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_caps_at_five_seconds() {
        let mut d = INITIAL_BACKOFF;
        for expected in [500, 1000, 2000, 4000, 5000, 5000] {
            d = next_backoff(d);
            assert_eq!(d, Duration::from_millis(expected));
        }
    }

    #[test]
    fn liveness_probe_is_faster_than_staleness_threshold() {
        assert!(LIVENESS_PROBE * 2 <= crate::state::STALE_AFTER);
        assert!(BACKGROUND_LIVENESS_PROBE >= Duration::from_secs(5));
    }

    #[test]
    fn status_errors_are_shown_verbatim_with_code() {
        let s =
            tonic::Status::failed_precondition("a tailnet exit node can only be used in Mode D");
        assert_eq!(
            describe_status("Set exit node", &s),
            "Set exit node failed — FAILED PRECONDITION: a tailnet exit node can only be used in Mode D"
        );
    }

    /// A pipe served by an unprivileged user is refused and gets no bytes.
    #[cfg(windows)]
    #[test]
    fn unprivileged_pipe_server_receives_nothing() {
        use tokio::io::AsyncReadExt;
        use tokio::net::windows::named_pipe::ServerOptions;
        // An elevated test process creates pipes owned by Administrators,
        // which the client rightly trusts (CI runners are elevated).
        if burrow_proto::endpoint::process_is_privileged() {
            eprintln!(
                "skipped: needs an unelevated process (the pipe owner would be Administrators)"
            );
            return;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let name = format!(r"\\.\pipe\burrow-ui-test-squat-{}", std::process::id());
            let mut server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name)
                .expect("pipe");
            let error = connect_channel(&IpcEndpoint::NamedPipe(name))
                .await
                .expect_err("an unverified server must be refused");
            assert!(error.contains("refusing to talk to"), "{error}");
            // The client may already have closed its end.
            let _ = server.connect().await;
            let mut received = Vec::new();
            let _ = server.read_to_end(&mut received).await;
            assert!(received.is_empty(), "{received:?}");
        });
    }

    #[test]
    fn offline_endpoint_fails_fast() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let ep = if cfg!(windows) {
            IpcEndpoint::NamedPipe(r"\\.\pipe\burrow-ui-test-does-not-exist".into())
        } else {
            IpcEndpoint::UnixSocket(PathBuf::from("/nonexistent/burrow-ui-test.sock"))
        };
        assert!(rt.block_on(connect_channel(&ep)).is_err());
    }
}
