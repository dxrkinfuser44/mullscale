//! The driver: the single task that owns the [`Orchestrator`] and executes
//! its actions.
//!
//! Contract (see `burrow_core::orchestrator` and `docs/design/modes.md`):
//!
//! * Actions are executed **strictly serially, in emission order**, from one
//!   queue. Each action's result is fed back as the matching event carrying
//!   the action's generation, and the resulting actions are appended to the
//!   same queue.
//! * Inputs (daemon observations, client commands, timers) are handled
//!   between actions, so a long action never blocks a disconnect for longer
//!   than its own timeout. Generation tags make interleaving safe; in
//!   addition the executor refuses to *start* tailscaled unless the action's
//!   generation is still current and the orchestrator still permits it.
//! * [`Orchestrator::intent`] is persisted atomically whenever it changes.
//! * On start-up the driver calls [`Orchestrator::boot`], executes its
//!   fail-closed actions, and only reports `MullvadDaemonUp` (then
//!   `TunnelUp`) once the daemon connection is up and the daemon has been put
//!   into the required blocking posture.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use burrow_core::mode::{RoutingMode, check_mode_request};
use burrow_core::orchestrator::{
    Action, Event, Orchestrator, OrchestratorConfig, PersistedIntent, Phase, Snapshot,
};
use burrow_core::profile::{
    NetworkProfile, NetworkProfileDraft, ObservedLink, ProfileError, ProfileId, ProfileSet,
    ProtocolSettings, Resolution, ResolutionSource,
};
use burrow_core::redact::Redactor;
use burrow_core::split_tunnel::{
    ProtectedComponents, RuleAction, RuleDraft, RuleId, RuleSet, SplitTunnelRule,
};
use burrow_proto::convert::block_reason_to_proto;
use burrow_proto::v1;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::mullvad::{
    DaemonSettings, MullvadControl, MullvadError, RelayLocation, TunnelInfo, TunnelKind,
};
use crate::persist::{INTENT_FILE, PROFILES_FILE, RULES_FILE, SETTINGS_FILE, Store};
use crate::policy::{self, CheckResult, LiveVerifier, PolicyParams};
use crate::settings::{ServiceSettings, rules_doc};
use crate::tailscale::{LocalApi, TailnetStatus, TailscaledControl};

/// Maximum notices kept in the state.
const MAX_NOTICES: usize = 16;
/// Input queue depth.
const INPUT_QUEUE: usize = 256;

/// Observations from the VPN-daemon connection watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonInput {
    /// Connected; initial state read.
    Up {
        /// Tunnel state.
        tunnel: TunnelInfo,
        /// Settings.
        settings: DaemonSettings,
    },
    /// Connection lost.
    Down,
    /// Tunnel state changed.
    Tunnel(TunnelInfo),
    /// Settings changed.
    Settings(DaemonSettings),
}

/// Validated settings change (from `UpdateSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsPatch {
    /// Selected mode.
    pub default_mode: Option<RoutingMode>,
    /// Global lockdown.
    pub lockdown_enabled: Option<bool>,
    /// Auto-connect.
    pub auto_connect: Option<bool>,
    /// Mesh integration (must agree with the mode).
    pub mesh_integration_enabled: Option<bool>,
    /// Auto-apply profiles.
    pub auto_apply_network_profiles: Option<bool>,
    /// Protocol.
    pub protocol: Option<ProtocolSettings>,
    /// Location.
    pub location: Option<RelayLocation>,
    /// Allow LAN.
    pub allow_lan: Option<bool>,
    /// Notifications.
    pub notifications_enabled: Option<bool>,
    /// Explicit confirmation for weakening changes.
    pub confirm_weaker: bool,
}

/// Client commands (all mutating; authorization happens in the server).
#[derive(Debug, Clone)]
pub enum Command {
    /// Connect.
    Connect {
        /// Mode (None = keep).
        mode: Option<RoutingMode>,
        /// Confirmation for weaker routing (currently Mode B).
        confirmed_weaker: bool,
    },
    /// Disconnect.
    Disconnect,
    /// Reconnect.
    Reconnect,
    /// Select a mode.
    SetMode {
        /// Mode.
        mode: RoutingMode,
        /// Confirmation for weaker routing (currently Mode B).
        confirmed_weaker: bool,
    },
    /// Set the relay location.
    SetLocation(RelayLocation),
    /// Settings change.
    UpdateSettings(SettingsPatch),
    /// Create a network profile.
    CreateProfile(NetworkProfileDraft),
    /// Update a network profile.
    UpdateProfile(ProfileId, NetworkProfileDraft),
    /// Delete a network profile.
    DeleteProfile(ProfileId),
    /// Create a split-tunnel rule.
    CreateRule(RuleDraft),
    /// Replace a split-tunnel rule.
    UpdateRule(RuleId, RuleDraft),
    /// Delete a split-tunnel rule.
    DeleteRule(RuleId),
    /// Run the verification checks now.
    RunLeakCheck,
}

/// Command results.
#[derive(Debug, Clone)]
pub enum Reply {
    /// Done; read the published state.
    Done,
    /// A profile.
    Profile(NetworkProfile),
    /// A rule.
    Rule(SplitTunnelRule),
    /// Leak-check results.
    Checks(Vec<CheckResult>),
}

/// Command failure (mapped to gRPC status codes by the server). Messages
/// never contain secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// Malformed or rejected input.
    #[error("{0}")]
    InvalidArgument(String),
    /// Not allowed in the current state.
    #[error("{0}")]
    FailedPrecondition(String),
    /// Unknown id.
    #[error("{0}")]
    NotFound(String),
    /// A daemon is unavailable.
    #[error("{0}")]
    Unavailable(String),
    /// Internal failure.
    #[error("{0}")]
    Internal(String),
}

impl From<ProfileError> for CommandError {
    fn from(e: ProfileError) -> Self {
        match e {
            ProfileError::NotFound(_) => CommandError::NotFound(e.to_string()),
            _ => CommandError::InvalidArgument(e.to_string()),
        }
    }
}

impl From<MullvadError> for CommandError {
    fn from(e: MullvadError) -> Self {
        match e {
            MullvadError::Unavailable(_) => CommandError::Unavailable(e.to_string()),
            MullvadError::Rejected(_) | MullvadError::Unsupported(_) => {
                CommandError::FailedPrecondition(e.to_string())
            }
            MullvadError::Protocol(_) => CommandError::Internal(e.to_string()),
        }
    }
}

/// Driver inputs.
#[derive(Debug)]
pub enum Input {
    /// VPN daemon observation.
    Daemon(DaemonInput),
    /// tailscaled exited unexpectedly.
    TailscaledExited,
    /// Retry timer fired.
    Retry {
        /// Attempt.
        attempt: u32,
    },
    /// Periodic health check.
    HealthTick,
    /// Fresh tailnet status (`None` = LocalAPI unavailable).
    TailnetStatus(Option<Box<TailnetStatus>>),
    /// Observed uplinks.
    Network(Vec<ObservedLink>),
    /// Client command.
    Command(Command, oneshot::Sender<Result<Reply, CommandError>>),
    /// Graceful shutdown; replies when done.
    Shutdown(oneshot::Sender<()>),
}

/// Everything clients can read, published after every change.
#[derive(Debug, Clone)]
pub struct Published {
    /// Wire state.
    pub state: v1::State,
    /// Orchestrator snapshot.
    pub snapshot: Snapshot,
    /// Service settings.
    pub settings: ServiceSettings,
    /// Profiles.
    pub profiles: ProfileSet,
    /// Split-tunnel rules.
    pub rules: RuleSet,
    /// Latest tailnet status.
    pub tailnet: Option<TailnetStatus>,
    /// Latest tunnel info.
    pub tunnel: TunnelInfo,
    /// Last verification results.
    pub last_checks: Vec<CheckResult>,
    /// SSIDs currently observed (for diagnostics masking).
    pub observed_ssids: Vec<String>,
}

/// Handle used by the server and runtime.
#[derive(Debug, Clone)]
pub struct DriverHandle {
    tx: mpsc::Sender<Input>,
    published: watch::Receiver<Arc<Published>>,
    events: broadcast::Sender<v1::Event>,
}

impl DriverHandle {
    /// Sends a command and waits for its result.
    pub async fn command(&self, c: Command) -> Result<Reply, CommandError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Input::Command(c, tx))
            .await
            .map_err(|_| CommandError::Unavailable("service is shutting down".into()))?;
        rx.await
            .map_err(|_| CommandError::Unavailable("service is shutting down".into()))?
    }

    /// Sends an input (observations).
    pub async fn send(&self, i: Input) -> bool {
        self.tx.send(i).await.is_ok()
    }

    /// Non-blocking send (drops when the queue is full; observations are
    /// periodic and idempotent).
    pub fn try_send(&self, i: Input) -> bool {
        self.tx.try_send(i).is_ok()
    }

    /// Current published view.
    pub fn published(&self) -> Arc<Published> {
        self.published.borrow().clone()
    }

    /// Watch for published views.
    pub fn watch(&self) -> watch::Receiver<Arc<Published>> {
        self.published.clone()
    }

    /// Event stream.
    pub fn subscribe_events(&self) -> broadcast::Receiver<v1::Event> {
        self.events.subscribe()
    }

    /// Requests graceful shutdown and waits for it.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Input::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// External dependencies.
#[derive(Clone)]
pub struct Deps {
    /// VPN daemon.
    pub mullvad: Arc<dyn MullvadControl>,
    /// tailscaled supervisor.
    pub tailscaled: Arc<dyn TailscaledControl>,
    /// LocalAPI.
    pub localapi: Arc<dyn LocalApi>,
    /// Live-state verifier.
    pub verifier: Arc<dyn LiveVerifier>,
}

impl std::fmt::Debug for Deps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Deps")
    }
}

/// Static driver configuration.
#[derive(Debug, Clone)]
pub struct DriverConfig {
    /// Orchestrator tunables.
    pub orchestrator: OrchestratorConfig,
    /// Policy compilation inputs.
    pub policy: PolicyParams,
    /// Protected components for split-tunnel validation.
    pub protected: ProtectedComponents,
}

/// The driver task state.
pub struct Driver {
    cfg: DriverConfig,
    deps: Deps,
    store: Store,
    orch: Orchestrator,
    queue: VecDeque<Action>,
    rx: mpsc::Receiver<Input>,
    tx: mpsc::Sender<Input>,
    published_tx: watch::Sender<Arc<Published>>,
    events_tx: broadcast::Sender<v1::Event>,
    retry: Option<JoinHandle<()>>,

    settings: ServiceSettings,
    profiles: ProfileSet,
    rules: RuleSet,
    persisted_intent: PersistedIntent,

    /// Hold the daemon in lockdown regardless of the user's setting (set by
    /// `HoldMullvadBlocked`/`ConnectMullvad`, cleared by `DisconnectMullvad`).
    hold_block: bool,
    daemon_connected: bool,
    daemon_up_reported: bool,
    daemon_settings: Option<DaemonSettings>,
    tunnel: TunnelInfo,
    tunnel_up_reported: bool,
    tailnet: Option<TailnetStatus>,
    links: Vec<ObservedLink>,
    resolution: Option<Resolution>,
    manual_selection: bool,
    last_checks: Vec<CheckResult>,
    notices: BTreeMap<&'static str, v1::Notice>,
    revision: u64,
    last_state: Option<v1::State>,
    event_seq: u64,
}

impl std::fmt::Debug for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Driver")
            .field("snapshot", &self.orch.snapshot())
            .finish_non_exhaustive()
    }
}

fn now_ts() -> prost_types::Timestamp {
    prost_types::Timestamp::from(SystemTime::now())
}

impl Driver {
    /// Creates the driver from persisted state. Nothing is executed until
    /// [`Driver::run`].
    pub fn new(
        cfg: DriverConfig,
        deps: Deps,
        store: Store,
        intent: PersistedIntent,
        settings: ServiceSettings,
        profiles: ProfileSet,
        rules: RuleSet,
    ) -> (Self, DriverHandle) {
        let (orch, boot_actions) = Orchestrator::boot(cfg.orchestrator, intent);
        let (tx, rx) = mpsc::channel(INPUT_QUEUE);
        let (events_tx, _) = broadcast::channel(256);
        let placeholder = Arc::new(Published {
            state: v1::State::default(),
            snapshot: orch.snapshot(),
            settings: settings.clone(),
            profiles: profiles.clone(),
            rules: rules.clone(),
            tailnet: None,
            tunnel: TunnelInfo::unknown(),
            last_checks: Vec::new(),
            observed_ssids: Vec::new(),
        });
        let (published_tx, published_rx) = watch::channel(placeholder);
        let mut d = Self {
            cfg,
            deps,
            store,
            orch,
            queue: boot_actions.into(),
            rx,
            tx: tx.clone(),
            published_tx,
            events_tx: events_tx.clone(),
            retry: None,
            settings,
            profiles,
            rules,
            persisted_intent: intent,
            hold_block: false,
            daemon_connected: false,
            daemon_up_reported: false,
            daemon_settings: None,
            tunnel: TunnelInfo::unknown(),
            tunnel_up_reported: false,
            tailnet: None,
            links: Vec::new(),
            resolution: None,
            manual_selection: false,
            last_checks: Vec::new(),
            notices: BTreeMap::new(),
            revision: 0,
            last_state: None,
            event_seq: 0,
        };
        d.publish();
        let handle = DriverHandle {
            tx,
            published: published_rx,
            events: events_tx,
        };
        (d, handle)
    }

    /// Runs until shutdown.
    pub async fn run(mut self, auto_connect: bool) {
        tracing::info!(snapshot = ?self.orch.snapshot(), "driver starting (fail-closed boot)");
        if self.drain_queue().await {
            return;
        }
        if auto_connect && !self.orch.snapshot().want_connected {
            self.feed(Event::ConnectRequested {
                mode: None,
                confirmed_weaker: false,
            });
            if self.drain_queue().await {
                return;
            }
        }
        self.publish();
        while let Some(input) = self.rx.recv().await {
            if let Input::Shutdown(done) = input {
                self.shutdown().await;
                let _ = done.send(());
                return;
            }
            self.handle_input(input).await;
            if self.drain_queue().await {
                return;
            }
            self.publish();
        }
        // All handles dropped: still leave the system fail-closed.
        self.shutdown().await;
    }

    /// Feeds an event to the orchestrator and enqueues its actions.
    fn feed(&mut self, ev: Event) -> Option<burrow_core::orchestrator::Rejection> {
        let generation_before = self.orch.generation();
        let out = self.orch.handle(ev.clone());
        if !out.actions.is_empty() || self.orch.generation() != generation_before {
            tracing::debug!(?ev, actions = ?out.actions, phase = ?self.orch.phase(), "orchestrator step");
        }
        self.queue.extend(out.actions);
        self.persist_intent();
        out.rejection
    }

    fn persist_intent(&mut self) {
        let intent = self.orch.intent();
        if intent == self.persisted_intent {
            return;
        }
        match self.store.save(INTENT_FILE, &intent) {
            Ok(()) => {
                self.persisted_intent = intent;
                self.notices.remove("persist_failed");
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to persist intent");
                self.notice(
                    v1::Severity::Error,
                    "persist_failed",
                    "Failed to save state; changes may not survive a restart.",
                );
            }
        }
    }

    fn save<T: serde::Serialize>(&mut self, name: &'static str, v: &T) -> Result<(), CommandError> {
        self.store.save(name, v).map_err(|e| {
            tracing::error!(error = %e, file = name, "failed to persist");
            CommandError::Internal("failed to persist the change".into())
        })
    }

    /// Executes queued actions serially, handling inputs that arrive in
    /// between. Returns `true` if a shutdown was processed.
    async fn drain_queue(&mut self) -> bool {
        while let Some(action) = self.queue.pop_front() {
            if let Some(ev) = self.execute(action).await {
                self.feed(ev);
            }
            self.publish();
            // Handle inputs that arrived meanwhile (except shutdown, which is
            // re-queued for the main loop).
            while let Ok(input) = self.rx.try_recv() {
                if let Input::Shutdown(done) = input {
                    self.queue.clear();
                    self.shutdown().await;
                    let _ = done.send(());
                    return true;
                }
                self.handle_input(input).await;
            }
        }
        false
    }

    // -----------------------------------------------------------------------
    // Action execution
    // -----------------------------------------------------------------------

    async fn execute(&mut self, action: Action) -> Option<Event> {
        tracing::debug!(?action, "execute");
        match action {
            Action::HoldMullvadBlocked => {
                self.hold_block = true;
                self.assert_lockdown().await;
                None
            }
            Action::ConnectMullvad => {
                // Block-when-disconnected is part of modes A–C.
                self.hold_block = true;
                self.assert_lockdown().await;
                match self.deps.mullvad.connect_tunnel().await {
                    Ok(()) => {
                        self.notices.remove("vpn_connect_failed");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "ConnectTunnel failed");
                        self.notice(v1::Severity::Error, "vpn_connect_failed", &e.to_string());
                    }
                }
                None
            }
            Action::ReconnectMullvad => {
                if let Err(e) = self.deps.mullvad.reconnect_tunnel().await {
                    tracing::error!(error = %e, "ReconnectTunnel failed");
                    self.notice(v1::Severity::Error, "vpn_connect_failed", &e.to_string());
                }
                None
            }
            Action::DisconnectMullvad => {
                if let Err(e) = self.deps.mullvad.disconnect_tunnel().await {
                    tracing::error!(error = %e, "DisconnectTunnel failed");
                }
                self.hold_block = false;
                self.assert_lockdown().await;
                None
            }
            Action::ApplyPolicy { generation, mode } => {
                if generation != self.orch.generation() {
                    return None; // stale; the orchestrator would ignore it
                }
                let cfg = policy::mesh_config_for(mode, &self.cfg.policy);
                match self.deps.mullvad.set_mesh_integration(cfg).await {
                    Ok(()) => {
                        self.notices.remove("policy_apply_failed");
                        if self
                            .rules
                            .rules()
                            .any(|r| r.action() == RuleAction::Exclude)
                        {
                            self.notice(
                                v1::Severity::Warning,
                                "split_tunnel_not_enforced",
                                "Split-tunnel exclusions are not enforced on this platform yet; matching traffic stays in the tunnel.",
                            );
                        } else {
                            self.notices.remove("split_tunnel_not_enforced");
                        }
                        Some(Event::PolicyApplied { generation })
                    }
                    Err(e) => {
                        tracing::error!(error = %e, %mode, generation, "policy apply failed; failing closed");
                        self.notice(v1::Severity::Error, "policy_apply_failed", &e.to_string());
                        Some(Event::PolicyApplyFailed { generation })
                    }
                }
            }
            Action::VerifyPolicy { generation, mode } => {
                if generation != self.orch.generation() {
                    return None;
                }
                let checks = self.verify(mode).await;
                let ok = policy::all_passed(&checks);
                self.last_checks = checks;
                if ok {
                    self.notices.remove("policy_verify_failed");
                    Some(Event::PolicyVerified { generation })
                } else {
                    let failed: Vec<&str> = self
                        .last_checks
                        .iter()
                        .filter(|c| !c.passed)
                        .map(|c| c.name)
                        .collect();
                    tracing::error!(?failed, %mode, generation, "policy verification failed; failing closed");
                    self.notice(
                        v1::Severity::Error,
                        "policy_verify_failed",
                        &format!("Policy verification failed: {}", failed.join(", ")),
                    );
                    Some(Event::PolicyVerifyFailed { generation })
                }
            }
            Action::ClearMeshPolicy => {
                if let Err(e) = self.deps.mullvad.set_mesh_integration(None).await {
                    tracing::error!(error = %e, "failed to clear mesh policy");
                    self.notice(v1::Severity::Warning, "mesh_clear_failed", &e.to_string());
                } else {
                    self.notices.remove("mesh_clear_failed");
                }
                None
            }
            Action::StartTailscaled { generation } => {
                // Defence in depth: never start tailscaled for a stale
                // generation or when the orchestrator no longer permits it.
                if generation != self.orch.generation() || !self.orch.tailscaled_permitted() {
                    tracing::warn!(generation, "refusing stale/unpermitted tailscaled start");
                    return Some(Event::TailscaledStartFailed { generation });
                }
                match self.deps.tailscaled.start().await {
                    Ok(()) => {
                        self.notices.remove("tailscaled_start_failed");
                        Some(Event::TailscaledStarted { generation })
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "tailscaled start failed");
                        self.notice(
                            v1::Severity::Error,
                            "tailscaled_start_failed",
                            &e.to_string(),
                        );
                        Some(Event::TailscaledStartFailed { generation })
                    }
                }
            }
            Action::StopTailscaled => {
                if let Err(e) = self.deps.tailscaled.stop().await {
                    tracing::error!(error = %e, "CRITICAL: failed to stop tailscaled");
                    self.notice(
                        v1::Severity::Error,
                        "tailscaled_stop_failed",
                        &e.to_string(),
                    );
                } else {
                    self.notices.remove("tailscaled_stop_failed");
                }
                self.tailnet = None;
                None
            }
            Action::ScheduleRetry { attempt, delay_ms } => {
                self.cancel_retry();
                let tx = self.tx.clone();
                self.retry = Some(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let _ = tx.send(Input::Retry { attempt }).await;
                }));
                None
            }
            Action::CancelRetry => {
                self.cancel_retry();
                None
            }
        }
    }

    fn cancel_retry(&mut self) {
        if let Some(h) = self.retry.take() {
            h.abort();
        }
    }

    /// Lockdown the daemon must have right now.
    fn desired_lockdown(&self) -> bool {
        self.orch.intent().lockdown_enabled || self.hold_block
    }

    /// Makes the daemon's lockdown setting match [`Self::desired_lockdown`].
    /// Returns whether the daemon is (now) in the desired posture.
    async fn assert_lockdown(&mut self) -> bool {
        let want = self.desired_lockdown();
        if self
            .daemon_settings
            .as_ref()
            .is_some_and(|s| s.lockdown_mode == want)
        {
            return true;
        }
        match self.deps.mullvad.set_lockdown_mode(want).await {
            Ok(()) => {
                if let Some(s) = &mut self.daemon_settings {
                    s.lockdown_mode = want;
                }
                true
            }
            Err(e) => {
                tracing::error!(error = %e, want, "failed to set VPN daemon lockdown mode");
                false
            }
        }
    }

    async fn verify(&mut self, mode: RoutingMode) -> Vec<CheckResult> {
        let expected = policy::mesh_config_for(mode, &self.cfg.policy);
        let mesh = self
            .deps
            .mullvad
            .mesh_status()
            .await
            .map_err(|e| e.to_string());
        let tunnel = self
            .deps
            .mullvad
            .tunnel_state()
            .await
            .map_err(|e| e.to_string());
        let lockdown = self
            .deps
            .mullvad
            .settings()
            .await
            .map(|s| s.lockdown_mode)
            .map_err(|e| e.to_string());
        let mut checks = policy::daemon_checks(
            mode,
            expected.as_ref(),
            mesh.as_ref().map_err(Clone::clone),
            tunnel.as_ref().map_err(Clone::clone),
            lockdown,
        );
        checks.extend(self.deps.verifier.check(mode, expected).await);
        checks
    }

    // -----------------------------------------------------------------------
    // Inputs
    // -----------------------------------------------------------------------

    async fn handle_input(&mut self, input: Input) {
        match input {
            Input::Daemon(d) => self.on_daemon(d).await,
            Input::TailscaledExited => {
                self.tailnet = None;
                self.feed(Event::TailscaledExited);
            }
            Input::Retry { attempt } => {
                self.feed(Event::RetryTimerFired { attempt });
            }
            Input::HealthTick => self.on_health_tick().await,
            Input::TailnetStatus(s) => self.tailnet = s.map(|b| *b),
            Input::Network(links) => self.on_network(links).await,
            Input::Command(c, reply) => {
                let r = self.on_command(c).await;
                // Publish first so the reply's caller reads the new state.
                self.publish();
                let _ = reply.send(r);
            }
            Input::Shutdown(done) => {
                // Only reachable through `handle_input` callers that do not
                // special-case shutdown; handle it anyway.
                self.shutdown().await;
                let _ = done.send(());
            }
        }
    }

    async fn on_daemon(&mut self, d: DaemonInput) {
        match d {
            DaemonInput::Up { tunnel, settings } => {
                self.daemon_connected = true;
                self.daemon_settings = Some(settings);
                self.tunnel = tunnel;
                self.try_report_daemon_up().await;
            }
            DaemonInput::Down => {
                self.daemon_connected = false;
                self.daemon_settings = None;
                self.tunnel = TunnelInfo::unknown();
                self.tunnel_up_reported = false;
                if self.daemon_up_reported {
                    self.daemon_up_reported = false;
                    self.feed(Event::MullvadDaemonDown);
                }
            }
            DaemonInput::Settings(s) => {
                let drifted = s.lockdown_mode != self.desired_lockdown() && !s.lockdown_mode;
                self.daemon_settings = Some(s);
                if drifted {
                    tracing::warn!("VPN daemon lockdown was turned off externally; re-asserting");
                    self.assert_lockdown().await;
                }
            }
            DaemonInput::Tunnel(t) => {
                if t.blocking_failed {
                    tracing::error!("VPN daemon reports it failed to apply its blocking firewall");
                    self.notice(
                        v1::Severity::Error,
                        "daemon_blocking_failed",
                        "The VPN daemon could not apply its blocking firewall; traffic may leak.",
                    );
                    self.feed(Event::HealthCheckFailed);
                } else {
                    self.notices.remove("daemon_blocking_failed");
                }
                self.tunnel = t;
                self.sync_tunnel_events();
            }
        }
    }

    /// Reports `MullvadDaemonUp` once the daemon is connected *and* in the
    /// required blocking posture.
    async fn try_report_daemon_up(&mut self) {
        if !self.daemon_connected || self.daemon_up_reported {
            return;
        }
        if !self.assert_lockdown().await {
            tracing::warn!(
                "VPN daemon reachable but blocking posture not confirmed; not reporting it up yet"
            );
            return;
        }
        self.daemon_up_reported = true;
        self.feed(Event::MullvadDaemonUp);
        self.sync_tunnel_events();
    }

    fn sync_tunnel_events(&mut self) {
        if !self.daemon_up_reported {
            return;
        }
        let up = self.tunnel.kind == TunnelKind::Connected;
        if up && !self.tunnel_up_reported {
            self.tunnel_up_reported = true;
            self.feed(Event::TunnelUp);
        } else if !up && self.tunnel_up_reported {
            self.tunnel_up_reported = false;
            self.feed(Event::TunnelDown);
        }
    }

    async fn on_health_tick(&mut self) {
        self.try_report_daemon_up().await;
        let snap = self.orch.snapshot();
        if snap.phase != Phase::Active {
            return;
        }
        if snap.mode.runs_tailscaled() && !self.deps.tailscaled.is_running() {
            self.feed(Event::TailscaledExited);
            return;
        }
        let checks = self.verify(snap.mode).await;
        let ok = policy::all_passed(&checks);
        self.last_checks = checks;
        if ok {
            self.feed(Event::HealthCheckPassed);
        } else {
            tracing::error!("periodic health check failed; failing closed");
            self.notice(
                v1::Severity::Error,
                "health_check_failed",
                "Periodic policy verification failed.",
            );
            self.feed(Event::HealthCheckFailed);
        }
    }

    async fn on_network(&mut self, links: Vec<ObservedLink>) {
        if links == self.links {
            return;
        }
        self.links = links;
        self.reresolve().await;
        self.feed(Event::NetworkChanged);
    }

    /// Re-resolves the active network profile and, with auto-apply on,
    /// applies its mode/protocol. An SSID can never change lockdown: the
    /// resolver ignores Mode D profiles while lockdown is on, and the
    /// orchestrator re-checks the mode request.
    async fn reresolve(&mut self) {
        let lockdown = self.orch.intent().lockdown_enabled;
        let resolution = self.profiles.resolve(&self.links, lockdown);
        if self.settings.auto_apply_network_profiles {
            self.manual_selection = false;
            if resolution.mode != self.orch.mode()
                && let Some(rej) = self.feed(Event::ModeChangeRequested {
                    mode: resolution.mode,
                    confirmed_weaker: resolution.confirmed(),
                })
            {
                tracing::warn!(error = %rej, "network profile mode not applied");
                self.notice(
                    v1::Severity::Warning,
                    "profile_not_applied",
                    &rej.to_string(),
                );
            }
            if resolution.protocol != self.settings.protocol {
                match self.deps.mullvad.set_protocol(resolution.protocol).await {
                    Ok(()) => {
                        self.settings.protocol = resolution.protocol;
                        let s = self.settings.clone();
                        let _ = self.save(SETTINGS_FILE, &s);
                        self.feed(Event::PolicyInputsChanged);
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "failed to apply profile protocol settings");
                        self.notice(v1::Severity::Warning, "profile_not_applied", &e.to_string());
                    }
                }
            }
            if matches!(resolution.source, ResolutionSource::Profile(_)) {
                self.emit_event(v1::event::Kind::ProfileApplied(v1::ProfileApplied {
                    profile: Some(self.active_profile(Some(&resolution))),
                    mode: v1::RoutingMode::from(resolution.mode).into(),
                }));
            }
        }
        self.resolution = Some(resolution);
    }

    // -----------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------

    async fn on_command(&mut self, c: Command) -> Result<Reply, CommandError> {
        match c {
            Command::Connect {
                mode,
                confirmed_weaker,
            } => {
                if mode.is_some() {
                    self.manual_selection = true;
                }
                self.request(Event::ConnectRequested {
                    mode,
                    confirmed_weaker,
                })
            }
            Command::Disconnect => self.request(Event::DisconnectRequested),
            Command::Reconnect => {
                if !self.orch.snapshot().want_connected {
                    return Err(CommandError::FailedPrecondition("not connected".into()));
                }
                self.request(Event::ReconnectRequested)
            }
            Command::SetMode {
                mode,
                confirmed_weaker,
            } => {
                self.manual_selection = true;
                self.request(Event::ModeChangeRequested {
                    mode,
                    confirmed_weaker,
                })
            }
            Command::SetLocation(l) => {
                self.deps.mullvad.set_location(l.clone()).await?;
                self.settings.location = Some(l);
                let s = self.settings.clone();
                self.save(SETTINGS_FILE, &s)?;
                Ok(Reply::Done)
            }
            Command::UpdateSettings(p) => self.update_settings(p).await,
            Command::CreateProfile(draft) => {
                let id = self.new_profile_id()?;
                let p = NetworkProfile::create(id, &draft)?;
                let mut next = self.profiles.clone();
                next.insert(p.clone())?;
                self.save(PROFILES_FILE, &next)?;
                self.profiles = next;
                self.reresolve().await;
                Ok(Reply::Profile(p))
            }
            Command::UpdateProfile(id, draft) => {
                let mut next = self.profiles.clone();
                let p = next.update(&id, &draft)?.clone();
                self.save(PROFILES_FILE, &next)?;
                self.profiles = next;
                self.reresolve().await;
                Ok(Reply::Profile(p))
            }
            Command::DeleteProfile(id) => {
                let mut next = self.profiles.clone();
                next.remove(&id)?;
                self.save(PROFILES_FILE, &next)?;
                self.profiles = next;
                self.reresolve().await;
                Ok(Reply::Done)
            }
            Command::CreateRule(draft) => {
                let rule = SplitTunnelRule::validate(&draft, &self.cfg.protected)
                    .map_err(|e| CommandError::InvalidArgument(e.to_string()))?;
                if self.rules.get(rule.id()).is_some() {
                    return Err(CommandError::InvalidArgument(
                        "an identical rule already exists".into(),
                    ));
                }
                let (next, _) = self
                    .rules
                    .with_rule(rule.clone())
                    .map_err(|e| CommandError::InvalidArgument(e.to_string()))?;
                self.commit_rules(next)?;
                Ok(Reply::Rule(rule))
            }
            Command::UpdateRule(id, draft) => {
                let rule = SplitTunnelRule::validate(&draft, &self.cfg.protected)
                    .map_err(|e| CommandError::InvalidArgument(e.to_string()))?;
                let without = self
                    .rules
                    .without_rule(&id)
                    .ok_or_else(|| CommandError::NotFound("rule not found".into()))?;
                let (next, _) = without
                    .with_rule(rule.clone())
                    .map_err(|e| CommandError::InvalidArgument(e.to_string()))?;
                self.commit_rules(next)?;
                Ok(Reply::Rule(rule))
            }
            Command::DeleteRule(id) => {
                let next = self
                    .rules
                    .without_rule(&id)
                    .ok_or_else(|| CommandError::NotFound("rule not found".into()))?;
                self.commit_rules(next)?;
                Ok(Reply::Done)
            }
            Command::RunLeakCheck => {
                let mode = self.orch.mode();
                let mut checks = self.verify(mode).await;
                let phase = self.orch.phase();
                checks.insert(
                    0,
                    if phase == Phase::Active {
                        CheckResult::pass("orchestrator", "active")
                    } else {
                        CheckResult::fail("orchestrator", format!("not active ({phase:?})"))
                    },
                );
                if phase == Phase::Active && !policy::all_passed(&checks) {
                    self.feed(Event::HealthCheckFailed);
                }
                self.last_checks = checks.clone();
                Ok(Reply::Checks(checks))
            }
        }
    }

    fn request(&mut self, ev: Event) -> Result<Reply, CommandError> {
        match self.feed(ev) {
            None => Ok(Reply::Done),
            Some(r) => Err(CommandError::FailedPrecondition(r.to_string())),
        }
    }

    fn commit_rules(&mut self, next: RuleSet) -> Result<(), CommandError> {
        self.save(RULES_FILE, &rules_doc(&next))?;
        self.rules = next;
        self.feed(Event::PolicyInputsChanged);
        Ok(())
    }

    fn new_profile_id(&self) -> Result<ProfileId, CommandError> {
        for n in 1..=burrow_core::profile::MAX_PROFILES + 1 {
            let id = ProfileId::new(&format!("profile-{n}"))?;
            if self.profiles.get(&id).is_none() {
                return Ok(id);
            }
        }
        Err(CommandError::FailedPrecondition("too many profiles".into()))
    }

    async fn update_settings(&mut self, p: SettingsPatch) -> Result<Reply, CommandError> {
        let snap = self.orch.snapshot();
        let target_mode = p.default_mode.unwrap_or(snap.mode);
        // ---- validate everything first ----
        if let Some(false) = p.lockdown_enabled {
            if snap.lockdown_enabled && !p.confirm_weaker {
                return Err(CommandError::FailedPrecondition(
                    "disabling lockdown weakens protection and requires confirm_weaker".into(),
                ));
            }
            if target_mode == RoutingMode::A {
                return Err(CommandError::FailedPrecondition(
                    "lockdown is mandatory in Mode A".into(),
                ));
            }
        }
        let lockdown_after = p.lockdown_enabled.unwrap_or(snap.lockdown_enabled);
        if let Some(m) = p.default_mode
            && m != snap.mode
        {
            check_mode_request(m, lockdown_after, p.confirm_weaker)
                .map_err(|e| CommandError::FailedPrecondition(e.to_string()))?;
        }
        if let Some(mesh) = p.mesh_integration_enabled
            && mesh != matches!(target_mode, RoutingMode::A | RoutingMode::B)
        {
            return Err(CommandError::FailedPrecondition(
                "mesh integration follows the routing mode (on in A/B, off in C/D); change the mode instead".into(),
            ));
        }
        if let Some(proto) = &p.protocol {
            proto
                .validate()
                .map_err(|e| CommandError::InvalidArgument(e.to_string()))?;
        }

        // ---- apply ----
        // Order: strengthen first (lockdown on), then mode, then weaken.
        if p.lockdown_enabled == Some(true) && !snap.lockdown_enabled {
            self.feed(Event::LockdownSettingChanged { enabled: true });
            self.assert_lockdown().await;
        }
        if let Some(m) = p.default_mode
            && m != self.orch.mode()
        {
            self.manual_selection = true;
            if let Some(r) = self.feed(Event::ModeChangeRequested {
                mode: m,
                confirmed_weaker: p.confirm_weaker,
            }) {
                return Err(CommandError::FailedPrecondition(r.to_string()));
            }
        }
        if p.lockdown_enabled == Some(false) && snap.lockdown_enabled {
            self.feed(Event::LockdownSettingChanged { enabled: false });
            self.assert_lockdown().await;
        }
        let mut next = self.settings.clone();
        let mut policy_inputs_changed = false;
        if let Some(v) = p.auto_connect {
            next.auto_connect = v;
        }
        if let Some(v) = p.notifications_enabled {
            next.notifications_enabled = v;
        }
        if let Some(v) = p.allow_lan
            && v != next.allow_lan
        {
            self.deps.mullvad.set_allow_lan(v).await?;
            next.allow_lan = v;
            policy_inputs_changed = true;
        }
        if let Some(proto) = p.protocol
            && proto != next.protocol
        {
            self.deps.mullvad.set_protocol(proto).await?;
            next.protocol = proto;
            policy_inputs_changed = true;
        }
        if let Some(l) = p.location {
            self.deps.mullvad.set_location(l.clone()).await?;
            next.location = Some(l);
        }
        let reresolve = p
            .auto_apply_network_profiles
            .is_some_and(|v| v != next.auto_apply_network_profiles);
        if let Some(v) = p.auto_apply_network_profiles {
            next.auto_apply_network_profiles = v;
        }
        self.save(SETTINGS_FILE, &next)?;
        self.settings = next;
        if policy_inputs_changed {
            self.feed(Event::PolicyInputsChanged);
        }
        if reresolve {
            self.reresolve().await;
        }
        Ok(Reply::Done)
    }

    // -----------------------------------------------------------------------
    // Shutdown
    // -----------------------------------------------------------------------

    /// Graceful shutdown: stop tailscaled, keep the VPN daemon blocking.
    /// The intent is kept so the next start resumes (fail-closed boot).
    async fn shutdown(&mut self) {
        tracing::info!("shutting down: stopping tailscaled and holding the VPN daemon blocked");
        self.cancel_retry();
        if let Err(e) = self.deps.tailscaled.stop().await {
            tracing::error!(error = %e, "failed to stop tailscaled during shutdown");
        }
        self.hold_block = true;
        // Force the RPC even if the cached settings say lockdown is on.
        if let Err(e) = self.deps.mullvad.set_lockdown_mode(true).await {
            tracing::error!(error = %e, "could not put the VPN daemon into lockdown during shutdown");
        }
        self.persist_intent();
    }

    // -----------------------------------------------------------------------
    // Publishing
    // -----------------------------------------------------------------------

    fn notice(&mut self, severity: v1::Severity, code: &'static str, message: &str) {
        let message = crate::mullvad::bounded(&Redactor::for_logs().redact(message).text, 300);
        let n = v1::Notice {
            severity: severity.into(),
            code: code.to_owned(),
            message,
        };
        if self.notices.get(code) != Some(&n) {
            self.emit_event(v1::event::Kind::Notice(n.clone()));
        }
        if self.notices.len() >= MAX_NOTICES && !self.notices.contains_key(code) {
            return;
        }
        self.notices.insert(code, n);
    }

    fn emit_event(&mut self, kind: v1::event::Kind) {
        self.event_seq += 1;
        let _ = self.events_tx.send(v1::Event {
            sequence: self.event_seq,
            at: Some(now_ts()),
            kind: Some(kind),
        });
    }

    fn active_profile(&self, r: Option<&Resolution>) -> v1::ActiveProfile {
        let mode = self.orch.mode();
        let weaker = mode.is_weaker_than_default();
        if self.manual_selection || !self.settings.auto_apply_network_profiles {
            return v1::ActiveProfile {
                source: v1::ProfileSource::Manual.into(),
                weaker_mode_active: weaker,
                ..Default::default()
            };
        }
        match r.map(|r| &r.source) {
            Some(ResolutionSource::Profile(id)) => v1::ActiveProfile {
                source: v1::ProfileSource::NetworkProfile.into(),
                profile_id: id.as_str().to_owned(),
                profile_name: self
                    .profiles
                    .get(id)
                    .map(|p| p.name().as_str().to_owned())
                    .unwrap_or_default(),
                weaker_mode_active: weaker,
            },
            _ => v1::ActiveProfile {
                source: v1::ProfileSource::Default.into(),
                weaker_mode_active: weaker,
                ..Default::default()
            },
        }
    }

    fn build_state(&self) -> v1::State {
        let snap = self.orch.snapshot();
        let tunnel_kind = match self.tunnel.kind {
            _ if !self.daemon_connected => v1::TunnelStateKind::Unspecified,
            TunnelKind::Disconnected => v1::TunnelStateKind::Disconnected,
            TunnelKind::Connecting => v1::TunnelStateKind::Connecting,
            TunnelKind::Connected => v1::TunnelStateKind::Connected,
            TunnelKind::Disconnecting => v1::TunnelStateKind::Disconnecting,
            TunnelKind::Error => v1::TunnelStateKind::Error,
        };
        let tailnet = self.tailnet.as_ref();
        let backend = match tailnet.map(|t| t.backend_state) {
            None => v1::TailnetBackendState::Stopped,
            Some(b) => tailnet_backend_to_proto(b),
        };
        let mut notices: Vec<v1::Notice> = self.notices.values().cloned().collect();
        if snap.mode.is_weaker_than_default() && snap.want_connected {
            notices.push(v1::Notice {
                severity: v1::Severity::Warning.into(),
                code: "weaker_mode_active".into(),
                message: format!(
                    "Mode {} ({}) is weaker than Mode A.",
                    snap.mode,
                    snap.mode.display_name()
                ),
            });
        }
        v1::State {
            revision: self.revision,
            updated_at: None,
            target_mode: v1::RoutingMode::from(snap.mode).into(),
            phase: v1::OrchestratorPhase::from(snap.phase).into(),
            protection: v1::ProtectionStatus::from(snap.protection).into(),
            block_reason: block_reason_to_proto(snap.phase).into(),
            tunnel: Some(v1::TunnelState {
                kind: tunnel_kind.into(),
                location: self.tunnel.location.as_ref().map(RelayLocation::to_proto),
                relay_hostname: self.tunnel.relay_hostname.clone().unwrap_or_default(),
                protocol: Some(self.settings.protocol.into()),
                exit_ips: self.tunnel.exit_ips.clone(),
            }),
            tailnet: Some(v1::TailnetSummary {
                backend_state: backend.into(),
                tailscaled_running: self.deps.tailscaled.is_running(),
                tailnet_name: tailnet.map(|t| t.tailnet_name.clone()).unwrap_or_default(),
                self_hostname: tailnet
                    .and_then(|t| t.self_node.as_ref())
                    .map(|n| n.hostname.clone())
                    .unwrap_or_default(),
                self_addresses: tailnet
                    .and_then(|t| t.self_node.as_ref())
                    .map(|n| n.addresses.clone())
                    .unwrap_or_default(),
                exit_node_id: tailnet.map(|t| t.exit_node_id.clone()).unwrap_or_default(),
                peers_online: tailnet
                    .map(|t| t.peers.iter().filter(|p| p.online).count())
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or_default(),
            }),
            mesh_integration_enabled: matches!(snap.mode, RoutingMode::A | RoutingMode::B),
            active_profile: Some(self.active_profile(self.resolution.as_ref())),
            lockdown_enabled: snap.lockdown_enabled,
            notices,
        }
    }

    fn publish(&mut self) {
        let mut state = self.build_state();
        let changed = self.last_state.as_ref() != Some(&state);
        if changed {
            let prev_phase = self.last_state.as_ref().map(|s| (s.phase, s.block_reason));
            self.last_state = Some(state.clone());
            self.revision += 1;
            state.revision = self.revision;
            state.updated_at = Some(now_ts());
            if state.phase == i32::from(v1::OrchestratorPhase::Blocked)
                && prev_phase != Some((state.phase, state.block_reason))
            {
                self.emit_event(v1::event::Kind::ProtectionBlocked(v1::ProtectionBlocked {
                    reason: state.block_reason,
                    detail: String::new(),
                }));
            }
            self.emit_event(v1::event::Kind::StateChanged(v1::StateChanged {
                state: Some(state.clone()),
            }));
        } else {
            state = self.published_tx.borrow().state.clone();
        }
        let observed_ssids = self
            .links
            .iter()
            .filter_map(|l| match l {
                ObservedLink::Wifi { ssid: Some(b) } => {
                    std::str::from_utf8(b).ok().map(str::to_owned)
                }
                _ => None,
            })
            .collect();
        self.published_tx.send_replace(Arc::new(Published {
            state,
            snapshot: self.orch.snapshot(),
            settings: self.settings.clone(),
            profiles: self.profiles.clone(),
            rules: self.rules.clone(),
            tailnet: self.tailnet.clone(),
            tunnel: self.tunnel.clone(),
            last_checks: self.last_checks.clone(),
            observed_ssids,
        }));
    }
}

/// Maps the LocalAPI backend state.
pub fn tailnet_backend_to_proto(b: crate::tailscale::BackendState) -> v1::TailnetBackendState {
    use crate::tailscale::BackendState as B;
    match b {
        B::Unknown => v1::TailnetBackendState::Unspecified,
        B::Stopped => v1::TailnetBackendState::Stopped,
        B::NeedsLogin => v1::TailnetBackendState::NeedsLogin,
        B::NeedsMachineAuth => v1::TailnetBackendState::NeedsMachineAuth,
        B::Starting => v1::TailnetBackendState::Starting,
        B::Running => v1::TailnetBackendState::Running,
    }
}

/// Watches the VPN daemon connection: on connect reads the state and
/// streams events; on loss reports `Down` and reconnects with backoff.
pub async fn watch_daemon(mullvad: Arc<dyn MullvadControl>, handle: DriverHandle) {
    let mut delay = Duration::from_millis(500);
    let mut was_up = false;
    loop {
        let session = async {
            let stream = mullvad.events().await?;
            let tunnel = mullvad.tunnel_state().await?;
            let settings = mullvad.settings().await?;
            Ok::<_, MullvadError>((stream, tunnel, settings))
        }
        .await;
        match session {
            Ok((mut stream, tunnel, settings)) => {
                delay = Duration::from_millis(500);
                was_up = true;
                if !handle
                    .send(Input::Daemon(DaemonInput::Up { tunnel, settings }))
                    .await
                {
                    return;
                }
                use tokio_stream::StreamExt;
                while let Some(item) = stream.next().await {
                    let input = match item {
                        Ok(crate::mullvad::DaemonEvent::Tunnel(t)) => DaemonInput::Tunnel(t),
                        Ok(crate::mullvad::DaemonEvent::Settings(s)) => DaemonInput::Settings(s),
                        Ok(crate::mullvad::DaemonEvent::Other) => continue,
                        Err(e) => {
                            tracing::warn!(error = %e, "VPN daemon event stream failed");
                            break;
                        }
                    };
                    if !handle.send(Input::Daemon(input)).await {
                        return;
                    }
                }
                tracing::warn!("VPN daemon connection lost");
                if !handle.send(Input::Daemon(DaemonInput::Down)).await {
                    return;
                }
            }
            Err(e) => {
                if was_up {
                    was_up = false;
                    if !handle.send(Input::Daemon(DaemonInput::Down)).await {
                        return;
                    }
                }
                tracing::debug!(error = %e, ?delay, "VPN daemon not reachable");
            }
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(10));
    }
}

#[cfg(test)]
mod tests;
