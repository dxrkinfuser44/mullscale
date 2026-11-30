//! Pure orchestrator state machine (events in, actions out).
//!
//! `burrow-service` owns one [`Orchestrator`], feeds it every relevant
//! observation as an [`Event`], and executes the returned [`Action`]s against
//! the Mullvad daemon, the platform firewall/routing layer and tailscaled.
//! Results of those actions come back as further events. The orchestrator
//! performs no I/O and has no clock: timers are requested with
//! [`Action::ScheduleRetry`] and reported back with [`Event::RetryTimerFired`].
//!
//! # Fail-closed ordering
//!
//! For every mode, the pipeline is strictly
//!
//! 1. Mullvad tunnel connected, with block-when-disconnected;
//! 2. [`Action::ApplyPolicy`] (guard and routing, **no permits**: the mesh
//!    interface does not exist yet) → [`Event::PolicyApplied`];
//! 3. [`Action::VerifyPolicy`] → [`Event::PolicyVerified`];
//! 4. [`Action::StartTailscaled`] → [`Event::TailscaledStarted`];
//! 5. [`Action::ApplyPermits`] (permits for the interface tailscaled created)
//!    → [`Event::PermitsApplied`];
//! 6. [`Action::VerifyPermits`] → [`Event::PermitsVerified`] → `Active`.
//!
//! Steps 4 to 6 are all reported as [`Phase::StartingTailscaled`].
//!
//! Whenever tailscaled is stopped while a connection is still wanted,
//! [`Action::GuardMeshPolicy`] withdraws the permits so they never outlive the
//! interface they were issued for.
//!
//! Every step is tagged with a [`Generation`]. Any invalidating event (tunnel
//! loss, daemon loss, health failure, network change, policy input change,
//! mode change, ...) bumps the generation, so late results from an older
//! generation are ignored and can never start tailscaled. Any policy or
//! health failure enters [`Phase::Blocked`] and emits
//! [`Action::StopTailscaled`] and [`Action::HoldMullvadBlocked`]; there is no
//! clear-network fallback.
//!
//! # Contract for the executor (burrow-service)
//!
//! * Actions are executed **serially, in emission order**, across calls to
//!   [`Orchestrator::handle`] (a single action queue). This guarantees e.g.
//!   that a [`Action::ClearMeshPolicy`] emitted after an
//!   [`Action::ApplyPolicy`] wins.
//! * Every action result is reported back as the matching event carrying the
//!   action's generation.
//! * The service persists [`Orchestrator::intent`] and calls
//!   [`Orchestrator::boot`] on start-up, then reports
//!   [`Event::MullvadDaemonUp`] once the daemon state is known, followed by
//!   [`Event::TunnelUp`] if the tunnel is connected.

use serde::{Deserialize, Serialize};

use crate::mode::{ModeRequestError, RoutingMode, check_mode_setting, setting_is_weaker};

/// Monotonic tag identifying one run of the apply → verify → start pipeline.
pub type Generation = u64;

/// Why the orchestrator is holding traffic blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockReason {
    /// Applying the mesh/firewall policy failed.
    PolicyApplyFailed,
    /// The applied policy could not be verified.
    PolicyVerifyFailed,
    /// A health check failed after activation.
    HealthCheckFailed,
    /// The (patched) Mullvad daemon is unavailable or its state is unknown.
    MullvadDaemonUnavailable,
    /// tailscaled exited repeatedly.
    TailscaledCrashLoop,
    /// Mode D is selected but no tailnet exit node is selected (or applying
    /// it is impossible). Waits for [`Event::ExitNodeSelectionChanged`].
    ExitNodeUnavailable,
    /// Retained for persisted states from older builds; current modes do not
    /// conflict with Mullvad lockdown.
    LockdownConflict,
    /// Another VPN on this machine (the installed Mullvad app) is connected
    /// or blocking, so Burrow's tunnel cannot work next to it. Waits for
    /// [`Event::ExternalVpnChanged`] reporting it clear; never retried on a
    /// timer and never resolved by acting on the other app.
    ExternalVpnActive,
    /// The shared (leased) Mullvad device could not be taken over before
    /// connecting (stale, revoked, corrupt, or the daemon failed). Waits for
    /// the user (takeover/leave, then connect or reconnect); never retried
    /// on a timer.
    DeviceShareBlocked,
}

impl BlockReason {
    /// Whether the orchestrator retries automatically (with backoff). Daemon
    /// unavailability waits for [`Event::MullvadDaemonUp`]; a lockdown
    /// conflict waits for the user.
    pub const fn retryable(self) -> bool {
        matches!(
            self,
            BlockReason::PolicyApplyFailed
                | BlockReason::PolicyVerifyFailed
                | BlockReason::HealthCheckFailed
                | BlockReason::TailscaledCrashLoop
        )
    }
}

/// Orchestrator phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// The user has not requested a connection. tailscaled is stopped and no
    /// mesh permits exist; Mullvad's own lockdown setting governs traffic.
    Stopped,
    /// Waiting for the Mullvad tunnel (Mullvad blocks meanwhile).
    ConnectingTunnel,
    /// Waiting for [`Event::PolicyApplied`] for the current generation.
    ApplyingPolicy,
    /// Waiting for [`Event::PolicyVerified`] for the current generation.
    VerifyingPolicy,
    /// Policy verified; waiting for [`Event::TailscaledStarted`].
    StartingTailscaled,
    /// Fully established in the current mode.
    Active,
    /// Fail-closed: traffic held blocked, tailscaled stopped.
    Blocked(BlockReason),
}

/// User-facing protection summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionStatus {
    /// Mode A, C or D fully established with shielded underlay.
    Protected,
    /// Mode B fully established; must be surfaced prominently.
    ProtectedWeaker,
    /// Transitioning; tailscaled not running, Mullvad blocking.
    Transitioning,
    /// Fail-closed.
    Blocked,
    /// Stopped by the user.
    Disconnected,
}

/// Inputs to the orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    // ---- user/API requests ------------------------------------------------
    /// Connect, optionally switching to `mode` (None keeps the selected mode).
    ConnectRequested {
        /// Mode to connect in.
        mode: Option<RoutingMode>,
        /// Explicit confirmation for weaker-than-A modes.
        confirmed_weaker: bool,
    },
    /// Disconnect (user intent).
    DisconnectRequested,
    /// Reconnect the tunnel and re-run the pipeline.
    ReconnectRequested,
    /// Select a different mode (re-runs the pipeline if connected).
    ModeChangeRequested {
        /// Requested mode.
        mode: RoutingMode,
        /// Explicit confirmation for weaker-than-A modes.
        confirmed_weaker: bool,
    },
    /// Select Mode C's underlay (`direct = true` is weaker and needs
    /// confirmation). Re-runs the pipeline if connected in Mode C.
    UnderlayChangeRequested {
        /// Direct (side-by-side) underlay for Mode C.
        direct: bool,
        /// Explicit confirmation for the weaker direct underlay.
        confirmed_weaker: bool,
    },
    /// The tailnet exit-node selection used by Mode D changed (selected,
    /// cleared or switched to another node).
    ExitNodeSelectionChanged {
        /// Whether an exit node is now selected.
        selected: bool,
    },
    /// The global Mullvad lockdown setting changed.
    LockdownSettingChanged {
        /// New value.
        enabled: bool,
    },
    /// The arbiter's view of another VPN on this machine changed (Windows:
    /// the installed Mullvad app; `active` = connected, connecting, in an
    /// error state, blocking, or unknown).
    ExternalVpnChanged {
        /// Whether the other VPN is active (Burrow must not connect).
        active: bool,
    },
    /// The service refused to connect because the leased shared device could
    /// not be taken (see [`BlockReason::DeviceShareBlocked`]).
    DeviceLeaseRefused,

    // ---- Mullvad daemon observations --------------------------------------
    /// The Mullvad daemon is reachable and its state is known.
    MullvadDaemonUp,
    /// The Mullvad daemon went away (crash, restart, IPC loss).
    MullvadDaemonDown,
    /// The Mullvad tunnel reached the connected state.
    TunnelUp,
    /// The Mullvad tunnel left the connected state.
    TunnelDown,

    // ---- results of policy actions ----------------------------------------
    /// [`Action::ApplyPolicy`] succeeded.
    PolicyApplied {
        /// Generation of the action.
        generation: Generation,
    },
    /// [`Action::ApplyPolicy`] failed.
    PolicyApplyFailed {
        /// Generation of the action.
        generation: Generation,
    },
    /// [`Action::VerifyPolicy`] succeeded.
    PolicyVerified {
        /// Generation of the action.
        generation: Generation,
    },
    /// [`Action::VerifyPolicy`] or [`Action::VerifyPermits`] failed, or a
    /// later re-verification failed.
    PolicyVerifyFailed {
        /// Generation of the action.
        generation: Generation,
    },
    /// [`Action::ApplyPermits`] succeeded. Failure is reported as
    /// [`Event::PolicyApplyFailed`].
    PermitsApplied {
        /// Generation of the action.
        generation: Generation,
    },
    /// [`Action::VerifyPermits`] succeeded.
    PermitsVerified {
        /// Generation of the action.
        generation: Generation,
    },

    // ---- tailscaled observations ------------------------------------------
    /// tailscaled is up after [`Action::StartTailscaled`].
    TailscaledStarted {
        /// Generation of the start action.
        generation: Generation,
    },
    /// [`Action::StartTailscaled`] failed.
    TailscaledStartFailed {
        /// Generation of the start action.
        generation: Generation,
    },
    /// tailscaled exited unexpectedly.
    TailscaledExited,
    /// tailscaled was observed running without having been started by this
    /// generation (e.g. started by the OS service manager).
    TailscaledObservedRunning,

    // ---- environment ------------------------------------------------------
    /// Periodic health check failed (leak probe, route/firewall drift, ...).
    HealthCheckFailed,
    /// Periodic health check passed.
    HealthCheckPassed,
    /// Network interfaces/routes changed (adapter identity may be stale).
    NetworkChanged,
    /// Policy inputs changed: split-tunnel rules, executable identity events,
    /// active network profile protocol settings, mesh integration toggle.
    PolicyInputsChanged,
    /// A timer requested with [`Action::ScheduleRetry`] fired.
    RetryTimerFired {
        /// Attempt number from the action.
        attempt: u32,
    },
}

/// Outputs of the orchestrator, executed by the service in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// Ensure Mullvad's firewall is in a blocking state for all non-tunnel
    /// traffic. Idempotent; must never cause an unblock.
    HoldMullvadBlocked,
    /// Connect the Mullvad tunnel with block-when-disconnected enforced.
    ConnectMullvad,
    /// Reconnect the Mullvad tunnel (stays blocking while reconnecting).
    ReconnectMullvad,
    /// Disconnect the Mullvad tunnel. Only emitted for user disconnects and
    /// when the user disconnects.
    DisconnectMullvad,
    /// Compile and apply the policy snapshot for `mode` **without mesh
    /// permits** (`SetMeshIntegration`): tailnet guard, tailnet routing,
    /// firewall rules and split-tunnel rules.
    ApplyPolicy {
        /// Pipeline generation.
        generation: Generation,
        /// Mode to apply.
        mode: RoutingMode,
    },
    /// Verify the applied policy against the live firewall/routing state.
    VerifyPolicy {
        /// Pipeline generation.
        generation: Generation,
        /// Mode to verify.
        mode: RoutingMode,
    },
    /// Add the permits `mode` needs for the interface the just-started
    /// tailscaled created.
    ApplyPermits {
        /// Pipeline generation.
        generation: Generation,
        /// Mode to apply.
        mode: RoutingMode,
    },
    /// Verify the policy including the permits.
    VerifyPermits {
        /// Pipeline generation.
        generation: Generation,
        /// Mode to verify.
        mode: RoutingMode,
    },
    /// Replace the mesh policy with the guard and routing only: withdraws all
    /// permits and keeps blocking the tailnet ranges.
    GuardMeshPolicy,
    /// Remove all mesh permits (strictly narrows what is allowed).
    ClearMeshPolicy,
    /// Start (or adopt) tailscaled.
    StartTailscaled {
        /// Pipeline generation.
        generation: Generation,
    },
    /// Stop tailscaled. Idempotent.
    StopTailscaled,
    /// Fire [`Event::RetryTimerFired`] with `attempt` after `delay_ms`.
    ScheduleRetry {
        /// Attempt number.
        attempt: u32,
        /// Delay in milliseconds.
        delay_ms: u64,
    },
    /// Cancel any pending retry timer.
    CancelRetry,
}

/// A request that was refused without changing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    /// The mode cannot be selected.
    #[error(transparent)]
    Mode(#[from] ModeRequestError),
}

/// Result of handling one event.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// Actions to execute, in order.
    pub actions: Vec<Action>,
    /// Set when the event was a request that was refused.
    pub rejection: Option<Rejection>,
}

impl Outcome {
    fn actions(actions: Vec<Action>) -> Self {
        Self {
            actions,
            rejection: None,
        }
    }

    fn rejected(r: impl Into<Rejection>) -> Self {
        Self {
            actions: Vec::new(),
            rejection: Some(r.into()),
        }
    }
}

/// Tunables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestratorConfig {
    /// tailscaled exits tolerated (without a passing health check in
    /// between) before entering [`BlockReason::TailscaledCrashLoop`].
    pub max_tailscaled_restarts: u32,
    /// First retry delay.
    pub retry_base_ms: u64,
    /// Maximum retry delay.
    pub retry_max_ms: u64,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            max_tailscaled_restarts: 3,
            retry_base_ms: 1_000,
            retry_max_ms: 60_000,
        }
    }
}

impl OrchestratorConfig {
    /// Exponential backoff delay for `attempt` (1-based), capped.
    pub fn retry_delay_ms(&self, attempt: u32) -> u64 {
        let exp = attempt.saturating_sub(1).min(32);
        self.retry_base_ms
            .saturating_mul(1u64 << exp)
            .min(self.retry_max_ms)
    }
}

/// State persisted across service restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedIntent {
    /// Selected routing mode.
    pub mode: RoutingMode,
    /// Whether the user wants to be connected.
    pub want_connected: bool,
    /// Global Mullvad lockdown setting.
    pub lockdown_enabled: bool,
}

impl Default for PersistedIntent {
    fn default() -> Self {
        Self {
            mode: RoutingMode::DEFAULT,
            want_connected: false,
            lockdown_enabled: true,
        }
    }
}

/// Read-only view of the orchestrator for publishing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Selected mode.
    pub mode: RoutingMode,
    /// User wants to be connected.
    pub want_connected: bool,
    /// Current phase.
    pub phase: Phase,
    /// Current pipeline generation.
    pub generation: Generation,
    /// Derived protection summary.
    pub protection: ProtectionStatus,
    /// Global lockdown setting as last reported.
    pub lockdown_enabled: bool,
    /// Whether tailscaled is permitted to run right now.
    pub tailscaled_permitted: bool,
    /// Mode C direct-underlay option (only meaningful in Mode C).
    pub c_direct_underlay: bool,
    /// Whether a tailnet exit node is selected (required by Mode D).
    pub exit_node_selected: bool,
    /// Whether the full selected setting is weaker than Mode A.
    pub weaker_setting: bool,
}

/// Progress inside [`Phase::StartingTailscaled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartStage {
    /// Waiting for [`Event::TailscaledStarted`].
    Daemon,
    /// Waiting for [`Event::PermitsApplied`].
    ApplyingPermits,
    /// Waiting for [`Event::PermitsVerified`].
    VerifyingPermits,
}

/// The orchestrator state machine. See the module docs.
#[derive(Debug, Clone)]
pub struct Orchestrator {
    config: OrchestratorConfig,
    mode: RoutingMode,
    want_connected: bool,
    lockdown_enabled: bool,
    phase: Phase,
    generation: Generation,
    /// Generation whose policy has been applied *and* verified.
    verified: Option<Generation>,
    start_stage: StartStage,
    daemon_up: bool,
    tunnel_up: bool,
    tailscaled_restarts: u32,
    retry_attempt: u32,
    c_direct_underlay: bool,
    exit_node_selected: bool,
    /// Last arbiter report: another VPN is active. Not persisted; the
    /// service re-reports it after boot.
    external_vpn_active: bool,
}

impl Orchestrator {
    /// Creates the orchestrator at service start-up.
    ///
    /// The real state of the system is unknown at this point (the service may
    /// have crashed mid-transition), so start-up is fail-closed: tailscaled is
    /// stopped and, if the user wanted a connection or lockdown is enabled,
    /// Mullvad is held blocked. The pipeline starts once
    /// [`Event::MullvadDaemonUp`] arrives.
    pub fn boot(config: OrchestratorConfig, intent: PersistedIntent) -> (Self, Vec<Action>) {
        let mut o = Self {
            config,
            mode: intent.mode,
            want_connected: intent.want_connected,
            lockdown_enabled: intent.lockdown_enabled,
            phase: Phase::Stopped,
            generation: 0,
            verified: None,
            start_stage: StartStage::Daemon,
            daemon_up: false,
            tunnel_up: false,
            tailscaled_restarts: 0,
            retry_attempt: 0,
            // Not persisted: re-reported by the service after boot. Until
            // then the strongest interpretation applies (shielded underlay,
            // no exit node so Mode D stays blocked).
            c_direct_underlay: false,
            exit_node_selected: false,
            external_vpn_active: false,
        };
        let mut actions = vec![Action::StopTailscaled];
        if o.want_connected || o.lockdown_enabled {
            actions.push(Action::HoldMullvadBlocked);
        }
        if o.want_connected {
            o.phase = Phase::Blocked(BlockReason::MullvadDaemonUnavailable);
        }
        (o, actions)
    }

    /// Current read-only snapshot.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            mode: self.mode,
            want_connected: self.want_connected,
            phase: self.phase,
            generation: self.generation,
            protection: self.protection(),
            lockdown_enabled: self.lockdown_enabled,
            tailscaled_permitted: self.tailscaled_permitted(),
            c_direct_underlay: self.c_direct_underlay,
            exit_node_selected: self.exit_node_selected,
            weaker_setting: self.weaker_setting(),
        }
    }

    /// Current phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Selected mode.
    pub fn mode(&self) -> RoutingMode {
        self.mode
    }

    /// Current pipeline generation.
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// Intent to persist so a restarted service resumes correctly.
    pub fn intent(&self) -> PersistedIntent {
        PersistedIntent {
            mode: self.mode,
            want_connected: self.want_connected,
            lockdown_enabled: self.lockdown_enabled,
        }
    }

    /// Whether the selected setting (mode + Mode C underlay) is weaker than A.
    pub fn weaker_setting(&self) -> bool {
        setting_is_weaker(self.mode, self.c_direct_underlay)
    }

    /// Mode C direct-underlay option; the executor compiles the policy for
    /// `ApplyPolicy`/`VerifyPolicy` with this value.
    pub fn c_direct_underlay(&self) -> bool {
        self.c_direct_underlay
    }

    /// Whether tailscaled may be running right now: only after the current
    /// generation's policy has been applied and verified, in a mode that runs
    /// tailscaled.
    pub fn tailscaled_permitted(&self) -> bool {
        self.want_connected
            && self.mode.runs_tailscaled()
            && matches!(self.phase, Phase::StartingTailscaled | Phase::Active)
            && self.verified == Some(self.generation)
            && (!self.mode.requires_mullvad_tunnel() || self.tunnel_up)
            && (self.mode != RoutingMode::D || self.exit_node_selected)
    }

    /// Derived protection summary.
    pub fn protection(&self) -> ProtectionStatus {
        match self.phase {
            Phase::Stopped => ProtectionStatus::Disconnected,
            Phase::Blocked(_) => ProtectionStatus::Blocked,
            Phase::Active if self.weaker_setting() => ProtectionStatus::ProtectedWeaker,
            Phase::Active => ProtectionStatus::Protected,
            Phase::ConnectingTunnel
            | Phase::ApplyingPolicy
            | Phase::VerifyingPolicy
            | Phase::StartingTailscaled => ProtectionStatus::Transitioning,
        }
    }

    /// Handles one event. Deterministic: the same state and event always
    /// produce the same outcome.
    pub fn handle(&mut self, event: Event) -> Outcome {
        match event {
            Event::ConnectRequested {
                mode,
                confirmed_weaker,
            } => self.on_connect(mode, confirmed_weaker),
            Event::DisconnectRequested => Outcome::actions(self.on_disconnect()),
            Event::ReconnectRequested => Outcome::actions(self.on_reconnect()),
            Event::ModeChangeRequested {
                mode,
                confirmed_weaker,
            } => self.on_mode_change(mode, confirmed_weaker),
            Event::UnderlayChangeRequested {
                direct,
                confirmed_weaker,
            } => self.on_underlay_change(direct, confirmed_weaker),
            Event::ExitNodeSelectionChanged { selected } => {
                Outcome::actions(self.on_exit_node_changed(selected))
            }
            Event::LockdownSettingChanged { enabled } => {
                Outcome::actions(self.on_lockdown_changed(enabled))
            }
            Event::ExternalVpnChanged { active } => {
                Outcome::actions(self.on_external_vpn_changed(active))
            }
            Event::DeviceLeaseRefused => Outcome::actions(self.on_device_lease_refused()),
            Event::MullvadDaemonUp => Outcome::actions(self.on_daemon_up()),
            Event::MullvadDaemonDown => Outcome::actions(self.on_daemon_down()),
            Event::TunnelUp => Outcome::actions(self.on_tunnel_up()),
            Event::TunnelDown => Outcome::actions(self.on_tunnel_down()),
            Event::PolicyApplied { generation } => {
                Outcome::actions(self.on_policy_applied(generation))
            }
            Event::PolicyApplyFailed { generation } => {
                Outcome::actions(self.on_policy_failure(generation, BlockReason::PolicyApplyFailed))
            }
            Event::PolicyVerified { generation } => {
                Outcome::actions(self.on_policy_verified(generation))
            }
            Event::PolicyVerifyFailed { generation } => Outcome::actions(
                self.on_policy_failure(generation, BlockReason::PolicyVerifyFailed),
            ),
            Event::PermitsApplied { generation } => {
                Outcome::actions(self.on_permits_applied(generation))
            }
            Event::PermitsVerified { generation } => {
                Outcome::actions(self.on_permits_verified(generation))
            }
            Event::TailscaledStarted { generation } => {
                Outcome::actions(self.on_tailscaled_started(generation))
            }
            Event::TailscaledStartFailed { generation } => {
                Outcome::actions(self.on_tailscaled_start_failed(generation))
            }
            Event::TailscaledExited => Outcome::actions(self.on_tailscaled_exited()),
            Event::TailscaledObservedRunning => Outcome::actions(self.on_tailscaled_observed()),
            Event::HealthCheckFailed => Outcome::actions(self.on_health_failed()),
            Event::HealthCheckPassed => {
                if self.phase == Phase::Active {
                    self.tailscaled_restarts = 0;
                }
                Outcome::default()
            }
            Event::NetworkChanged | Event::PolicyInputsChanged => {
                Outcome::actions(self.on_reapply_needed())
            }
            Event::RetryTimerFired { attempt } => Outcome::actions(self.on_retry(attempt)),
        }
    }

    // ---------------------------------------------------------------------
    // Pipeline helpers
    // ---------------------------------------------------------------------

    /// Invalidates the current generation.
    fn bump(&mut self) {
        self.generation += 1;
        self.verified = None;
        self.start_stage = StartStage::Daemon;
    }

    /// Starts the pipeline from the beginning for the selected mode.
    fn begin(&mut self) -> Vec<Action> {
        self.bump();
        let mut actions = vec![Action::StopTailscaled];
        if !self.daemon_up {
            actions.push(Action::HoldMullvadBlocked);
            self.phase = Phase::Blocked(BlockReason::MullvadDaemonUnavailable);
            return actions;
        }
        if self.external_vpn_active {
            // Never connect next to an active VPN; keep our own block.
            actions.push(Action::GuardMeshPolicy);
            actions.push(Action::HoldMullvadBlocked);
            self.phase = Phase::Blocked(BlockReason::ExternalVpnActive);
            return actions;
        }
        // Withdraw stale permits before the daemon (re)connects with them.
        actions.push(Action::GuardMeshPolicy);
        actions.push(Action::HoldMullvadBlocked);
        if self.tunnel_up {
            actions.extend(self.start_apply());
        } else {
            actions.push(Action::ConnectMullvad);
            self.phase = Phase::ConnectingTunnel;
        }
        actions
    }

    fn start_apply(&mut self) -> Vec<Action> {
        if self.mode == RoutingMode::D && !self.exit_node_selected {
            // No direct-internet fallback: wait blocked for an exit node.
            self.phase = Phase::Blocked(BlockReason::ExitNodeUnavailable);
            return vec![Action::StopTailscaled, Action::HoldMullvadBlocked];
        }
        self.phase = Phase::ApplyingPolicy;
        vec![Action::ApplyPolicy {
            generation: self.generation,
            mode: self.mode,
        }]
    }

    /// Restarts from the apply step (new generation) after something made the
    /// verified policy stale, without treating it as a failure.
    fn reapply(&mut self) -> Vec<Action> {
        self.bump();
        let mut actions = vec![Action::StopTailscaled, Action::GuardMeshPolicy];
        if !self.tunnel_up {
            self.phase = Phase::ConnectingTunnel;
            actions.push(Action::HoldMullvadBlocked);
            return actions;
        }
        actions.extend(self.start_apply());
        actions
    }

    fn fail(&mut self, reason: BlockReason) -> Vec<Action> {
        self.fail_with(Vec::new(), reason)
    }

    /// Fail-closed transition: block, stop tailscaled, maybe schedule retry.
    fn fail_with(&mut self, mut actions: Vec<Action>, reason: BlockReason) -> Vec<Action> {
        self.bump();
        self.phase = Phase::Blocked(reason);
        if !actions.contains(&Action::StopTailscaled) {
            actions.push(Action::StopTailscaled);
        }
        if self.daemon_up {
            actions.push(Action::GuardMeshPolicy);
        }
        actions.push(Action::HoldMullvadBlocked);
        if reason.retryable() {
            self.retry_attempt = self.retry_attempt.saturating_add(1);
            actions.push(Action::ScheduleRetry {
                attempt: self.retry_attempt,
                delay_ms: self.config.retry_delay_ms(self.retry_attempt),
            });
        }
        actions
    }

    fn connected_and_running(&self) -> bool {
        self.want_connected && !matches!(self.phase, Phase::Stopped | Phase::Blocked(_))
    }

    // ---------------------------------------------------------------------
    // Request handlers
    // ---------------------------------------------------------------------

    fn on_connect(&mut self, mode: Option<RoutingMode>, confirmed_weaker: bool) -> Outcome {
        let mode = mode.unwrap_or(self.mode);
        let changing = mode != self.mode;
        // Confirmation is required when *selecting* a weaker mode. Connecting
        // in the already-selected mode reuses the confirmation given when it
        // was selected; the lockdown conflict is always re-checked.
        if let Err(e) = check_mode_setting(
            mode,
            self.c_direct_underlay,
            self.exit_node_selected,
            self.lockdown_enabled,
            confirmed_weaker || !changing,
        ) {
            return Outcome::rejected(e);
        }
        if self.want_connected && !changing && !matches!(self.phase, Phase::Blocked(_)) {
            // Already connecting/connected in this mode.
            return Outcome::default();
        }
        self.mode = mode;
        self.want_connected = true;
        self.retry_attempt = 0;
        self.tailscaled_restarts = 0;
        let mut actions = vec![Action::CancelRetry];
        actions.extend(self.begin());
        Outcome::actions(actions)
    }

    fn on_mode_change(&mut self, mode: RoutingMode, confirmed_weaker: bool) -> Outcome {
        if mode == self.mode {
            return Outcome::default();
        }
        if let Err(e) = check_mode_setting(
            mode,
            self.c_direct_underlay,
            self.exit_node_selected,
            self.lockdown_enabled,
            confirmed_weaker,
        ) {
            return Outcome::rejected(e);
        }
        self.mode = mode;
        if !self.want_connected {
            return Outcome::default();
        }
        self.restart_pipeline()
    }

    fn on_underlay_change(&mut self, direct: bool, confirmed_weaker: bool) -> Outcome {
        if direct == self.c_direct_underlay {
            return Outcome::default();
        }
        if direct && !confirmed_weaker {
            return Outcome::rejected(ModeRequestError::WeakerModeNotConfirmed(RoutingMode::C));
        }
        self.c_direct_underlay = direct;
        if self.mode != RoutingMode::C || !self.want_connected {
            return Outcome::default();
        }
        self.restart_pipeline()
    }

    fn on_exit_node_changed(&mut self, selected: bool) -> Vec<Action> {
        self.exit_node_selected = selected;
        if self.mode != RoutingMode::D || !self.want_connected {
            return Vec::new();
        }
        match self.phase {
            Phase::Blocked(BlockReason::ExitNodeUnavailable) if selected => {
                self.restart_pipeline().actions
            }
            Phase::Stopped | Phase::Blocked(_) => Vec::new(),
            _ if !selected => {
                let mut actions = vec![Action::CancelRetry];
                actions.extend(self.fail(BlockReason::ExitNodeUnavailable));
                actions
            }
            // A (possibly different) exit node: the policy is stale.
            _ => self.on_reapply_needed(),
        }
    }

    /// User-initiated restart of the whole pipeline (mode/setting change).
    fn restart_pipeline(&mut self) -> Outcome {
        self.retry_attempt = 0;
        self.tailscaled_restarts = 0;
        let mut actions = vec![Action::CancelRetry];
        actions.extend(self.begin());
        Outcome::actions(actions)
    }

    fn on_disconnect(&mut self) -> Vec<Action> {
        self.want_connected = false;
        self.bump();
        self.phase = Phase::Stopped;
        self.retry_attempt = 0;
        self.tailscaled_restarts = 0;
        self.tunnel_up = false;
        vec![
            Action::CancelRetry,
            Action::StopTailscaled,
            Action::ClearMeshPolicy,
            Action::DisconnectMullvad,
        ]
    }

    fn on_reconnect(&mut self) -> Vec<Action> {
        if !self.want_connected {
            return Vec::new();
        }
        self.retry_attempt = 0;
        self.tailscaled_restarts = 0;
        let mut actions = vec![Action::CancelRetry];
        if self.daemon_up && !self.external_vpn_active {
            self.bump();
            self.tunnel_up = false;
            self.phase = Phase::ConnectingTunnel;
            actions.push(Action::StopTailscaled);
            actions.push(Action::GuardMeshPolicy);
            actions.push(Action::ReconnectMullvad);
        } else {
            actions.extend(self.begin());
        }
        actions
    }

    fn on_lockdown_changed(&mut self, _enabled: bool) -> Vec<Action> {
        self.lockdown_enabled = _enabled;
        Vec::new()
    }

    // ---------------------------------------------------------------------
    // Daemon / tunnel observations
    // ---------------------------------------------------------------------

    fn on_external_vpn_changed(&mut self, active: bool) -> Vec<Action> {
        if active == self.external_vpn_active {
            return Vec::new();
        }
        self.external_vpn_active = active;
        if !self.want_connected {
            return Vec::new();
        }
        if active {
            return match self.phase {
                // Already blocked: whatever re-runs the pipeline next goes
                // through `begin`, which refuses to connect.
                Phase::Stopped | Phase::Blocked(_) => Vec::new(),
                _ => {
                    let mut actions = vec![Action::CancelRetry];
                    actions.extend(self.fail(BlockReason::ExternalVpnActive));
                    actions
                }
            };
        }
        if self.phase == Phase::Blocked(BlockReason::ExternalVpnActive) {
            self.retry_attempt = 0;
            self.tailscaled_restarts = 0;
            return self.begin();
        }
        Vec::new()
    }

    fn on_device_lease_refused(&mut self) -> Vec<Action> {
        if !self.want_connected || self.phase == Phase::Stopped {
            return Vec::new();
        }
        let mut actions = vec![Action::CancelRetry];
        actions.extend(self.fail(BlockReason::DeviceShareBlocked));
        actions
    }

    fn on_daemon_up(&mut self) -> Vec<Action> {
        self.daemon_up = true;
        if self.want_connected
            && self.phase == Phase::Blocked(BlockReason::MullvadDaemonUnavailable)
        {
            return self.begin();
        }
        Vec::new()
    }

    fn on_daemon_down(&mut self) -> Vec<Action> {
        self.daemon_up = false;
        self.tunnel_up = false;
        if !self.want_connected {
            return vec![Action::StopTailscaled];
        }
        if self.phase == Phase::Blocked(BlockReason::MullvadDaemonUnavailable) {
            return vec![Action::StopTailscaled, Action::HoldMullvadBlocked];
        }
        let mut actions = vec![Action::CancelRetry];
        actions.extend(self.fail(BlockReason::MullvadDaemonUnavailable));
        actions
    }

    fn on_tunnel_up(&mut self) -> Vec<Action> {
        if !self.daemon_up {
            // Cannot trust a tunnel report without the daemon; ignore.
            return Vec::new();
        }
        self.tunnel_up = true;
        if self.want_connected && self.phase == Phase::ConnectingTunnel {
            return self.start_apply();
        }
        Vec::new()
    }

    fn on_tunnel_down(&mut self) -> Vec<Action> {
        self.tunnel_up = false;
        if !self.want_connected {
            return Vec::new();
        }
        match self.phase {
            Phase::ApplyingPolicy
            | Phase::VerifyingPolicy
            | Phase::StartingTailscaled
            | Phase::Active => {
                self.bump();
                self.phase = Phase::ConnectingTunnel;
                vec![
                    Action::StopTailscaled,
                    Action::GuardMeshPolicy,
                    Action::HoldMullvadBlocked,
                ]
            }
            Phase::ConnectingTunnel | Phase::Stopped | Phase::Blocked(_) => Vec::new(),
        }
    }

    // ---------------------------------------------------------------------
    // Policy results
    // ---------------------------------------------------------------------

    fn on_policy_applied(&mut self, generation: Generation) -> Vec<Action> {
        if generation != self.generation || self.phase != Phase::ApplyingPolicy {
            return Vec::new();
        }
        self.phase = Phase::VerifyingPolicy;
        vec![Action::VerifyPolicy {
            generation,
            mode: self.mode,
        }]
    }

    fn on_policy_verified(&mut self, generation: Generation) -> Vec<Action> {
        if generation != self.generation || self.phase != Phase::VerifyingPolicy {
            return Vec::new();
        }
        self.verified = Some(generation);
        if self.mode.runs_tailscaled() {
            self.phase = Phase::StartingTailscaled;
            vec![Action::StartTailscaled { generation }]
        } else {
            self.phase = Phase::Active;
            self.retry_attempt = 0;
            Vec::new()
        }
    }

    fn on_policy_failure(&mut self, generation: Generation, reason: BlockReason) -> Vec<Action> {
        // A failure report for the current generation is acted on in any
        // non-stopped phase (a late re-verification failure while Active must
        // still block). Stale failures are ignored: their generation has
        // already been invalidated and tailscaled stopped.
        if generation != self.generation || !self.connected_and_running() {
            return Vec::new();
        }
        self.fail(reason)
    }

    // ---------------------------------------------------------------------
    // tailscaled observations
    // ---------------------------------------------------------------------

    fn on_tailscaled_started(&mut self, generation: Generation) -> Vec<Action> {
        if generation == self.generation
            && self.phase == Phase::StartingTailscaled
            && self.tailscaled_permitted()
        {
            if self.start_stage != StartStage::Daemon {
                return Vec::new(); // duplicate report
            }
            self.start_stage = StartStage::ApplyingPermits;
            return vec![Action::ApplyPermits {
                generation,
                mode: self.mode,
            }];
        }
        if self.tailscaled_permitted() && self.phase == Phase::Active {
            // Duplicate report while legitimately running.
            return Vec::new();
        }
        // Started for a stale generation or in a phase that forbids it.
        vec![Action::StopTailscaled]
    }

    fn on_permits_applied(&mut self, generation: Generation) -> Vec<Action> {
        if generation != self.generation
            || self.phase != Phase::StartingTailscaled
            || self.start_stage != StartStage::ApplyingPermits
            || !self.tailscaled_permitted()
        {
            return Vec::new();
        }
        self.start_stage = StartStage::VerifyingPermits;
        vec![Action::VerifyPermits {
            generation,
            mode: self.mode,
        }]
    }

    fn on_permits_verified(&mut self, generation: Generation) -> Vec<Action> {
        if generation != self.generation
            || self.phase != Phase::StartingTailscaled
            || self.start_stage != StartStage::VerifyingPermits
            || !self.tailscaled_permitted()
        {
            return Vec::new();
        }
        self.phase = Phase::Active;
        self.retry_attempt = 0;
        Vec::new()
    }

    fn on_tailscaled_start_failed(&mut self, generation: Generation) -> Vec<Action> {
        if generation != self.generation {
            return Vec::new();
        }
        // Treated exactly like an exit (also when contradicting an Active
        // phase): stop, re-apply, re-verify, count towards the crash loop.
        self.on_tailscaled_exited()
    }

    fn on_tailscaled_exited(&mut self) -> Vec<Action> {
        if !matches!(self.phase, Phase::StartingTailscaled | Phase::Active)
            || !self.mode.runs_tailscaled()
        {
            return Vec::new();
        }
        self.tailscaled_restarts = self.tailscaled_restarts.saturating_add(1);
        if self.tailscaled_restarts > self.config.max_tailscaled_restarts {
            return self.fail(BlockReason::TailscaledCrashLoop);
        }
        // Re-apply and re-verify before restarting: the crash may have been
        // caused by, or have left behind, policy drift.
        self.reapply()
    }

    fn on_tailscaled_observed(&mut self) -> Vec<Action> {
        if self.tailscaled_permitted() {
            Vec::new()
        } else {
            vec![Action::StopTailscaled]
        }
    }

    // ---------------------------------------------------------------------
    // Environment
    // ---------------------------------------------------------------------

    fn on_health_failed(&mut self) -> Vec<Action> {
        if !self.connected_and_running() {
            return Vec::new();
        }
        self.fail(BlockReason::HealthCheckFailed)
    }

    fn on_reapply_needed(&mut self) -> Vec<Action> {
        match self.phase {
            Phase::Stopped | Phase::Blocked(_) => Vec::new(),
            Phase::ConnectingTunnel => {
                // Nothing applied yet in this generation; still invalidate.
                self.bump();
                Vec::new()
            }
            Phase::ApplyingPolicy
            | Phase::VerifyingPolicy
            | Phase::StartingTailscaled
            | Phase::Active => self.reapply(),
        }
    }

    fn on_retry(&mut self, attempt: u32) -> Vec<Action> {
        match self.phase {
            Phase::Blocked(reason)
                if self.want_connected && reason.retryable() && attempt == self.retry_attempt =>
            {
                self.tailscaled_restarts = 0;
                self.begin()
            }
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests;
