use std::collections::{BTreeMap, VecDeque};

use proptest::prelude::*;

use super::*;
use crate::mode::RoutingMode::{self, A, B, C, D};

fn booted(mode: RoutingMode, want_connected: bool, lockdown: bool) -> (Orchestrator, Vec<Action>) {
    Orchestrator::boot(
        OrchestratorConfig::default(),
        PersistedIntent {
            mode,
            want_connected,
            lockdown_enabled: lockdown,
        },
    )
}

fn h(o: &mut Orchestrator, e: Event) -> Vec<Action> {
    let out = o.handle(e);
    assert!(out.rejection.is_none(), "unexpected rejection {out:?}");
    out.actions
}

fn gen_of(o: &Orchestrator) -> Generation {
    o.generation()
}

/// Drives the current generation's pipeline from `ApplyingPolicy` to Active.
fn finish_pipeline(o: &mut Orchestrator) {
    let g = gen_of(o);
    let mode = o.mode();
    assert_eq!(o.phase(), Phase::ApplyingPolicy);
    assert!(!o.tailscaled_permitted());
    let a = h(o, Event::PolicyApplied { generation: g });
    assert_eq!(
        a,
        vec![Action::VerifyPolicy {
            generation: g,
            mode
        }]
    );
    assert!(!o.tailscaled_permitted());
    let a = h(o, Event::PolicyVerified { generation: g });
    assert_eq!(a, vec![Action::StartTailscaled { generation: g }]);
    assert!(o.tailscaled_permitted());
    // Two-phase apply: permits only after tailscaled created its interface,
    // and Active only after they are verified.
    let a = h(o, Event::TailscaledStarted { generation: g });
    assert_eq!(
        a,
        vec![Action::ApplyPermits {
            generation: g,
            mode
        }]
    );
    assert_eq!(o.phase(), Phase::StartingTailscaled);
    assert!(h(o, Event::PermitsVerified { generation: g }).is_empty());
    assert!(h(o, Event::TailscaledStarted { generation: g }).is_empty());
    assert_eq!(o.phase(), Phase::StartingTailscaled);
    let a = h(o, Event::PermitsApplied { generation: g });
    assert_eq!(
        a,
        vec![Action::VerifyPermits {
            generation: g,
            mode
        }]
    );
    assert_eq!(o.phase(), Phase::StartingTailscaled);
    assert!(h(o, Event::PermitsVerified { generation: g }).is_empty());
    assert_eq!(o.phase(), Phase::Active);
}

/// Drives a connected orchestrator in `mode` to Active, asserting order.
fn drive_to_active(mode: RoutingMode) -> Orchestrator {
    let (mut o, boot) = booted(mode, false, true);
    assert_eq!(boot[0], Action::StopTailscaled);
    assert!(h(&mut o, Event::MullvadDaemonUp).is_empty());
    assert!(h(&mut o, Event::ExitNodeSelectionChanged { selected: true }).is_empty());
    let a = h(
        &mut o,
        Event::ConnectRequested {
            mode: None,
            confirmed_weaker: true,
        },
    );
    assert!(a.contains(&Action::StopTailscaled));
    assert!(a.contains(&Action::ConnectMullvad));
    assert!(!a.contains(&Action::DisconnectMullvad));
    assert!(!a.iter().any(|x| matches!(x, Action::ApplyPolicy { .. })));
    assert_eq!(o.phase(), Phase::ConnectingTunnel);
    let a = h(&mut o, Event::TunnelUp);
    assert_eq!(
        a,
        vec![Action::ApplyPolicy {
            generation: gen_of(&o),
            mode
        }]
    );
    finish_pipeline(&mut o);
    o
}

fn assert_blocked(a: &[Action], o: &Orchestrator) {
    assert!(a.contains(&Action::StopTailscaled), "{a:?}");
    assert!(a.contains(&Action::HoldMullvadBlocked), "{a:?}");
    assert!(matches!(o.phase(), Phase::Blocked(_)));
    assert!(!o.tailscaled_permitted());
}

#[test]
fn happy_path_every_mode() {
    for m in RoutingMode::ALL {
        let o = drive_to_active(m);
        let expected = if m == B {
            ProtectionStatus::ProtectedWeaker
        } else {
            ProtectionStatus::Protected
        };
        assert_eq!(o.protection(), expected, "{m}");
    }
}

#[test]
fn boot_is_fail_closed() {
    let (o, a) = booted(A, true, false);
    assert_eq!(a, vec![Action::StopTailscaled, Action::HoldMullvadBlocked]);
    assert_eq!(
        o.phase(),
        Phase::Blocked(BlockReason::MullvadDaemonUnavailable)
    );
    let (o, a) = booted(A, false, false);
    assert_eq!(a, vec![Action::StopTailscaled]);
    assert_eq!(o.phase(), Phase::Stopped);
    let (_, a) = booted(B, false, true);
    assert_eq!(a, vec![Action::StopTailscaled, Action::HoldMullvadBlocked]);
}

#[test]
fn service_restart_resumes_only_after_daemon() {
    let (mut o, _) = booted(A, true, true);
    assert!(h(&mut o, Event::TunnelUp).is_empty());
    let a = h(&mut o, Event::MullvadDaemonUp);
    assert!(a.contains(&Action::ConnectMullvad));
    h(&mut o, Event::TunnelUp);
    finish_pipeline(&mut o);
}

#[test]
fn external_vpn_refuses_connect_and_waits_without_retry() {
    let (mut o, _) = booted(A, false, true);
    h(&mut o, Event::MullvadDaemonUp);
    assert!(h(&mut o, Event::ExternalVpnChanged { active: true }).is_empty());
    let a = h(
        &mut o,
        Event::ConnectRequested {
            mode: None,
            confirmed_weaker: false,
        },
    );
    assert!(!a.contains(&Action::ConnectMullvad), "{a:?}");
    assert!(!a.iter().any(|x| matches!(x, Action::ScheduleRetry { .. })));
    assert_blocked(&a, &o);
    assert_eq!(o.phase(), Phase::Blocked(BlockReason::ExternalVpnActive));
    assert!(!BlockReason::ExternalVpnActive.retryable());
    // Reconnect and daemon restarts do not get around it.
    assert!(!h(&mut o, Event::ReconnectRequested).contains(&Action::ReconnectMullvad));
    assert!(!h(&mut o, Event::MullvadDaemonUp).contains(&Action::ConnectMullvad));
    assert_eq!(o.phase(), Phase::Blocked(BlockReason::ExternalVpnActive));
    // Clear: the pipeline re-runs from the start.
    let a = h(&mut o, Event::ExternalVpnChanged { active: false });
    assert!(a.contains(&Action::StopTailscaled));
    assert!(a.contains(&Action::ConnectMullvad));
    assert_eq!(o.phase(), Phase::ConnectingTunnel);
}

#[test]
fn external_vpn_while_active_blocks_and_stops_tailscaled() {
    for m in RoutingMode::ALL {
        let mut o = drive_to_active(m);
        let a = h(&mut o, Event::ExternalVpnChanged { active: true });
        assert_blocked(&a, &o);
        assert!(a.contains(&Action::GuardMeshPolicy));
        assert!(!a.contains(&Action::DisconnectMullvad));
        assert!(!a.iter().any(|x| matches!(x, Action::ScheduleRetry { .. })));
        assert_eq!(o.phase(), Phase::Blocked(BlockReason::ExternalVpnActive));
        // A repeated report changes nothing.
        assert!(h(&mut o, Event::ExternalVpnChanged { active: true }).is_empty());
        // Disconnect while blocked, then clear: stays stopped.
        h(&mut o, Event::DisconnectRequested);
        assert!(h(&mut o, Event::ExternalVpnChanged { active: false }).is_empty());
        assert_eq!(o.phase(), Phase::Stopped);
    }
}

#[test]
fn weaker_mode_requires_confirmation() {
    let mut o = drive_to_active(A);
    let out = o.handle(Event::ModeChangeRequested {
        mode: B,
        confirmed_weaker: false,
    });
    assert!(out.rejection.is_some() && out.actions.is_empty());
    assert_eq!(o.mode(), A);
    // Mode C direct underlay is weaker too.
    let out = o.handle(Event::UnderlayChangeRequested {
        direct: true,
        confirmed_weaker: false,
    });
    assert!(out.rejection.is_some());
    h(
        &mut o,
        Event::UnderlayChangeRequested {
            direct: true,
            confirmed_weaker: true,
        },
    );
    // Selecting C with direct underlay still needs confirmation at mode
    // selection time.
    let out = o.handle(Event::ModeChangeRequested {
        mode: C,
        confirmed_weaker: false,
    });
    assert!(out.rejection.is_some());
    h(
        &mut o,
        Event::ModeChangeRequested {
            mode: C,
            confirmed_weaker: true,
        },
    );
    h(&mut o, Event::TunnelUp);
    finish_pipeline(&mut o);
    assert_eq!(o.protection(), ProtectionStatus::ProtectedWeaker);
    // Back to shielded: not weaker, no confirmation, pipeline re-runs.
    let a = h(
        &mut o,
        Event::UnderlayChangeRequested {
            direct: false,
            confirmed_weaker: false,
        },
    );
    assert!(a.contains(&Action::StopTailscaled));
    finish_pipeline(&mut o);
    assert_eq!(o.protection(), ProtectionStatus::Protected);
}

#[test]
fn mode_d_requires_exit_node_and_never_falls_back() {
    let (mut o, _) = booted(A, false, true);
    h(&mut o, Event::MullvadDaemonUp);
    let out = o.handle(Event::ConnectRequested {
        mode: Some(D),
        confirmed_weaker: false,
    });
    assert_eq!(
        out.rejection,
        Some(Rejection::Mode(ModeRequestError::ExitNodeRequired(D)))
    );
    let mut o = drive_to_active(D);
    let a = h(&mut o, Event::ExitNodeSelectionChanged { selected: false });
    assert_blocked(&a, &o);
    assert_eq!(o.phase(), Phase::Blocked(BlockReason::ExitNodeUnavailable));
    assert!(!a.iter().any(|x| matches!(x, Action::ScheduleRetry { .. })));
    let a = h(&mut o, Event::ExitNodeSelectionChanged { selected: true });
    assert!(a.contains(&Action::StopTailscaled));
    finish_pipeline(&mut o);
    // Switching exit node re-applies.
    let a = h(&mut o, Event::ExitNodeSelectionChanged { selected: true });
    assert!(a.contains(&Action::StopTailscaled));
    assert_eq!(o.phase(), Phase::ApplyingPolicy);
}

#[test]
fn boot_into_mode_d_waits_for_exit_node() {
    let (mut o, _) = booted(D, true, true);
    h(&mut o, Event::MullvadDaemonUp);
    h(&mut o, Event::TunnelUp);
    assert_eq!(o.phase(), Phase::Blocked(BlockReason::ExitNodeUnavailable));
    assert!(!o.tailscaled_permitted());
    h(&mut o, Event::ExitNodeSelectionChanged { selected: true });
    finish_pipeline(&mut o);
}

#[test]
fn lockdown_changes_never_interrupt_or_unblock() {
    for m in RoutingMode::ALL {
        let mut o = drive_to_active(m);
        assert!(h(&mut o, Event::LockdownSettingChanged { enabled: false }).is_empty());
        assert!(h(&mut o, Event::LockdownSettingChanged { enabled: true }).is_empty());
        assert_eq!(o.phase(), Phase::Active);
    }
}

#[test]
fn policy_failure_blocks_and_stops_tailscaled() {
    for m in RoutingMode::ALL {
        for verify in [false, true] {
            let mut o = drive_to_active(m);
            h(&mut o, Event::NetworkChanged);
            let g = gen_of(&o);
            let e = if verify {
                h(&mut o, Event::PolicyApplied { generation: g });
                Event::PolicyVerifyFailed { generation: g }
            } else {
                Event::PolicyApplyFailed { generation: g }
            };
            let a = h(&mut o, e);
            assert_blocked(&a, &o);
            assert!(a.iter().any(|x| matches!(x, Action::ScheduleRetry { .. })));
        }
    }
}

#[test]
fn stale_results_never_start_tailscaled() {
    let mut o = drive_to_active(A);
    let old = gen_of(&o);
    h(&mut o, Event::NetworkChanged);
    assert!(h(&mut o, Event::PolicyApplied { generation: old }).is_empty());
    assert!(h(&mut o, Event::PolicyVerified { generation: old }).is_empty());
    assert!(!o.tailscaled_permitted());
}

#[test]
fn late_tailscaled_start_is_stopped() {
    let mut o = drive_to_active(A);
    let old = gen_of(&o);
    h(&mut o, Event::NetworkChanged);
    assert_eq!(
        h(&mut o, Event::TailscaledStarted { generation: old }),
        vec![Action::StopTailscaled]
    );
}

#[test]
fn tunnel_loss_stops_tailscaled_and_recovers_every_mode() {
    for m in RoutingMode::ALL {
        let mut o = drive_to_active(m);
        let a = h(&mut o, Event::TunnelDown);
        assert_eq!(
            a,
            vec![
                Action::StopTailscaled,
                Action::GuardMeshPolicy,
                Action::HoldMullvadBlocked
            ]
        );
        assert_eq!(o.phase(), Phase::ConnectingTunnel);
        h(&mut o, Event::TunnelUp);
        finish_pipeline(&mut o);
    }
}

#[test]
fn daemon_crash_blocks_until_daemon_returns() {
    let mut o = drive_to_active(C);
    let a = h(&mut o, Event::MullvadDaemonDown);
    assert_blocked(&a, &o);
    assert!(h(&mut o, Event::TunnelUp).is_empty());
    let a = h(&mut o, Event::MullvadDaemonUp);
    assert!(a.contains(&Action::ConnectMullvad));
}

#[test]
fn tailscaled_crash_loop_blocks() {
    let mut o = drive_to_active(A);
    for _ in 0..3 {
        let a = h(&mut o, Event::TailscaledExited);
        assert!(a.contains(&Action::StopTailscaled));
        finish_pipeline(&mut o);
    }
    let a = h(&mut o, Event::TailscaledExited);
    assert_blocked(&a, &o);
    assert_eq!(o.phase(), Phase::Blocked(BlockReason::TailscaledCrashLoop));
}

#[test]
fn health_pass_resets_crash_counter() {
    let mut o = drive_to_active(A);
    for _ in 0..10 {
        h(&mut o, Event::TailscaledExited);
        finish_pipeline(&mut o);
        h(&mut o, Event::HealthCheckPassed);
    }
    assert_eq!(o.phase(), Phase::Active);
}

#[test]
fn retry_recovers_after_backoff() {
    let mut o = drive_to_active(B);
    let a = h(&mut o, Event::HealthCheckFailed);
    assert_blocked(&a, &o);
    let attempt = a
        .iter()
        .find_map(|x| match x {
            Action::ScheduleRetry { attempt, .. } => Some(*attempt),
            _ => None,
        })
        .unwrap();
    assert!(
        h(
            &mut o,
            Event::RetryTimerFired {
                attempt: attempt + 1
            }
        )
        .is_empty()
    );
    let a = h(&mut o, Event::RetryTimerFired { attempt });
    assert!(a.contains(&Action::StopTailscaled));
    finish_pipeline(&mut o);
}

#[test]
fn backoff_is_capped() {
    let c = OrchestratorConfig::default();
    assert_eq!(c.retry_delay_ms(1), 1_000);
    assert_eq!(c.retry_delay_ms(2), 2_000);
    assert_eq!(c.retry_delay_ms(100), 60_000);
}

#[test]
fn disconnect_clears_everything() {
    for m in RoutingMode::ALL {
        let mut o = drive_to_active(m);
        let a = h(&mut o, Event::DisconnectRequested);
        assert_eq!(
            a,
            vec![
                Action::CancelRetry,
                Action::StopTailscaled,
                Action::ClearMeshPolicy,
                Action::DisconnectMullvad
            ]
        );
        assert_eq!(o.protection(), ProtectionStatus::Disconnected);
    }
}

#[test]
fn every_mode_pair_switch_stops_tailscaled_first() {
    for from in RoutingMode::ALL {
        for to in RoutingMode::ALL {
            if from == to {
                continue;
            }
            let mut o = drive_to_active(from);
            let a = h(
                &mut o,
                Event::ModeChangeRequested {
                    mode: to,
                    confirmed_weaker: true,
                },
            );
            assert_eq!(a[0], Action::CancelRetry);
            assert_eq!(a[1], Action::StopTailscaled);
            assert!(a.contains(&Action::HoldMullvadBlocked));
            assert!(!a.contains(&Action::DisconnectMullvad));
            assert!(!o.tailscaled_permitted());
            finish_pipeline(&mut o);
            assert_eq!(o.mode(), to);
        }
    }
}

#[test]
fn mid_transition_mode_change_cancels_old_pipeline() {
    let mut o = drive_to_active(A);
    h(
        &mut o,
        Event::ModeChangeRequested {
            mode: D,
            confirmed_weaker: false,
        },
    );
    let g_d = gen_of(&o);
    h(&mut o, Event::PolicyApplied { generation: g_d });
    h(
        &mut o,
        Event::ModeChangeRequested {
            mode: B,
            confirmed_weaker: true,
        },
    );
    assert!(h(&mut o, Event::PolicyVerified { generation: g_d }).is_empty());
    assert_eq!(
        h(&mut o, Event::TailscaledStarted { generation: g_d }),
        vec![Action::StopTailscaled]
    );
    finish_pipeline(&mut o);
    assert_eq!(o.mode(), B);
}

#[test]
fn reconnect_goes_through_tunnel() {
    let mut o = drive_to_active(A);
    let a = h(&mut o, Event::ReconnectRequested);
    assert!(a.contains(&Action::StopTailscaled));
    assert!(a.contains(&Action::ReconnectMullvad));
    assert_eq!(o.phase(), Phase::ConnectingTunnel);
    h(&mut o, Event::TunnelUp);
    finish_pipeline(&mut o);
}

#[test]
fn intent_round_trips_through_boot() {
    let o = drive_to_active(B);
    let intent = o.intent();
    assert_eq!(
        intent,
        PersistedIntent {
            mode: B,
            want_connected: true,
            lockdown_enabled: true
        }
    );
    let (o2, _) = Orchestrator::boot(OrchestratorConfig::default(), intent);
    assert_eq!(o2.mode(), B);
    assert!(!o2.tailscaled_permitted());
}

// =============================================================================
// Property / chaos tests
// =============================================================================

#[derive(Debug, Clone)]
enum Fuzz {
    /// Deliver the natural success response to the oldest pending action.
    Progress,
    Connect(Option<RoutingMode>, bool),
    Disconnect,
    Reconnect,
    ModeChange(RoutingMode, bool),
    Lockdown(bool),
    Underlay(bool, bool),
    ExitNode(bool),
    DaemonUp,
    DaemonDown,
    TunnelUp,
    TunnelDown,
    Applied(u8),
    ApplyFailed(u8),
    Verified(u8),
    VerifyFailed(u8),
    TsStarted(u8),
    PermitsApplied(u8),
    PermitsVerified(u8),
    TsStartFailed(u8),
    TsExited,
    TsObserved,
    HealthFail,
    HealthPass,
    NetChanged,
    InputsChanged,
    Retry(u8),
    ExternalVpn(bool),
}

fn mode_strategy() -> impl Strategy<Value = RoutingMode> {
    prop_oneof![Just(A), Just(B), Just(C), Just(D)]
}

fn fuzz_strategy() -> impl Strategy<Value = Fuzz> {
    let off = 0u8..3;
    prop_oneof![
        30 => Just(Fuzz::Progress),
        3 => (proptest::option::of(mode_strategy()), any::<bool>())
            .prop_map(|(m, c)| Fuzz::Connect(m, c)),
        1 => Just(Fuzz::Disconnect),
        1 => Just(Fuzz::Reconnect),
        2 => (mode_strategy(), any::<bool>()).prop_map(|(m, c)| Fuzz::ModeChange(m, c)),
        1 => any::<bool>().prop_map(Fuzz::Lockdown),
        1 => (any::<bool>(), any::<bool>()).prop_map(|(d, c)| Fuzz::Underlay(d, c)),
        2 => prop_oneof![3 => Just(true), 1 => Just(false)].prop_map(Fuzz::ExitNode),
        3 => Just(Fuzz::DaemonUp),
        1 => Just(Fuzz::DaemonDown),
        3 => Just(Fuzz::TunnelUp),
        2 => Just(Fuzz::TunnelDown),
        2 => off.clone().prop_map(Fuzz::Applied),
        1 => off.clone().prop_map(Fuzz::ApplyFailed),
        2 => off.clone().prop_map(Fuzz::Verified),
        1 => off.clone().prop_map(Fuzz::VerifyFailed),
        2 => off.clone().prop_map(Fuzz::TsStarted),
        2 => off.clone().prop_map(Fuzz::PermitsApplied),
        2 => off.clone().prop_map(Fuzz::PermitsVerified),
        1 => off.clone().prop_map(Fuzz::TsStartFailed),
        1 => Just(Fuzz::TsExited),
        1 => Just(Fuzz::TsObserved),
        1 => Just(Fuzz::HealthFail),
        2 => Just(Fuzz::HealthPass),
        1 => Just(Fuzz::NetChanged),
        1 => Just(Fuzz::InputsChanged),
        2 => off.prop_map(Fuzz::Retry),
        1 => prop_oneof![1 => Just(true), 3 => Just(false)].prop_map(Fuzz::ExternalVpn),
    ]
}

/// Simulated world plus an independent reference monitor for the
/// apply → verify → start ordering.
#[derive(Debug, Clone)]
struct Sim {
    o: Orchestrator,
    tailscaled_running: bool,
    pending: VecDeque<Action>,
    last_retry_attempt: u32,
    /// Monitor: generation whose policy is applied *and* verified and not
    /// invalidated since.
    safe: Option<Generation>,
    /// Monitor: progress of the current chain (generation, stage).
    chain: Option<(Generation, u8)>,
    /// Monitor: progress of the permit phase (generation, stage; 3 = permits
    /// applied and verified).
    permits: Option<(Generation, u8)>,
    /// Monitor: tunnel observed up (daemon up, no TunnelDown since).
    tunnel_observed_up: bool,
    daemon_observed_up: bool,
    /// Monitor: the arbiter last reported another VPN active.
    external_active: bool,
}

impl Sim {
    fn new(intent: PersistedIntent) -> Self {
        let (o, actions) = Orchestrator::boot(OrchestratorConfig::default(), intent);
        let mut s = Self {
            o,
            tailscaled_running: true, // unknown at boot: assume the worst
            pending: VecDeque::new(),
            last_retry_attempt: 0,
            safe: None,
            chain: None,
            permits: None,
            tunnel_observed_up: false,
            daemon_observed_up: false,
            external_active: false,
        };
        s.apply_actions(&actions, None);
        assert!(!s.tailscaled_running, "boot must stop tailscaled");
        s
    }

    fn invalidate(&mut self) {
        self.safe = None;
        self.chain = None;
        self.permits = None;
    }

    fn to_event(&self, f: &Fuzz) -> Option<Event> {
        let g = |off: &u8| self.o.generation().saturating_sub(u64::from(*off));
        Some(match f {
            Fuzz::Progress => match self.pending.front()? {
                Action::ConnectMullvad | Action::ReconnectMullvad => Event::TunnelUp,
                Action::ApplyPolicy { generation, .. } => Event::PolicyApplied {
                    generation: *generation,
                },
                Action::VerifyPolicy { generation, .. } => Event::PolicyVerified {
                    generation: *generation,
                },
                Action::StartTailscaled { generation } => Event::TailscaledStarted {
                    generation: *generation,
                },
                Action::ScheduleRetry { attempt, .. } => {
                    Event::RetryTimerFired { attempt: *attempt }
                }
                Action::ApplyPermits { generation, .. } => Event::PermitsApplied {
                    generation: *generation,
                },
                Action::VerifyPermits { generation, .. } => Event::PermitsVerified {
                    generation: *generation,
                },
                Action::GuardMeshPolicy
                | Action::HoldMullvadBlocked
                | Action::DisconnectMullvad
                | Action::ClearMeshPolicy
                | Action::StopTailscaled
                | Action::CancelRetry => return None,
            },
            Fuzz::Connect(m, c) => Event::ConnectRequested {
                mode: *m,
                confirmed_weaker: *c,
            },
            Fuzz::Disconnect => Event::DisconnectRequested,
            Fuzz::Reconnect => Event::ReconnectRequested,
            Fuzz::ModeChange(m, c) => Event::ModeChangeRequested {
                mode: *m,
                confirmed_weaker: *c,
            },
            Fuzz::Lockdown(e) => Event::LockdownSettingChanged { enabled: *e },
            Fuzz::Underlay(d, c) => Event::UnderlayChangeRequested {
                direct: *d,
                confirmed_weaker: *c,
            },
            Fuzz::ExitNode(sel) => Event::ExitNodeSelectionChanged { selected: *sel },
            Fuzz::DaemonUp => Event::MullvadDaemonUp,
            Fuzz::DaemonDown => Event::MullvadDaemonDown,
            Fuzz::TunnelUp => Event::TunnelUp,
            Fuzz::TunnelDown => Event::TunnelDown,
            Fuzz::Applied(o) => Event::PolicyApplied { generation: g(o) },
            Fuzz::ApplyFailed(o) => Event::PolicyApplyFailed { generation: g(o) },
            Fuzz::Verified(o) => Event::PolicyVerified { generation: g(o) },
            Fuzz::VerifyFailed(o) => Event::PolicyVerifyFailed { generation: g(o) },
            Fuzz::TsStarted(o) => Event::TailscaledStarted { generation: g(o) },
            Fuzz::PermitsApplied(o) => Event::PermitsApplied { generation: g(o) },
            Fuzz::PermitsVerified(o) => Event::PermitsVerified { generation: g(o) },
            Fuzz::TsStartFailed(o) => Event::TailscaledStartFailed { generation: g(o) },
            Fuzz::TsExited => Event::TailscaledExited,
            Fuzz::TsObserved => Event::TailscaledObservedRunning,
            Fuzz::HealthFail => Event::HealthCheckFailed,
            Fuzz::HealthPass => Event::HealthCheckPassed,
            Fuzz::NetChanged => Event::NetworkChanged,
            Fuzz::InputsChanged => Event::PolicyInputsChanged,
            Fuzz::Retry(o) => Event::RetryTimerFired {
                attempt: self.last_retry_attempt.saturating_sub(u32::from(*o)),
            },
            Fuzz::ExternalVpn(active) => Event::ExternalVpnChanged { active: *active },
        })
    }

    /// Updates the monitor and world for an event *before* the orchestrator
    /// sees it.
    fn observe_event(&mut self, e: &Event, before: &Snapshot) {
        let cur_safe = self.safe;
        match e {
            Event::MullvadDaemonUp => self.daemon_observed_up = true,
            Event::MullvadDaemonDown => {
                self.daemon_observed_up = false;
                self.tunnel_observed_up = false;
                self.invalidate();
            }
            Event::TunnelUp => {
                if self.daemon_observed_up {
                    self.tunnel_observed_up = true;
                }
            }
            Event::TunnelDown => {
                self.tunnel_observed_up = false;
                if before.mode.requires_mullvad_tunnel() {
                    self.invalidate();
                }
            }
            Event::PolicyApplied { generation } => {
                if self.chain == Some((*generation, 0)) {
                    self.chain = Some((*generation, 1));
                }
            }
            Event::PolicyVerified { generation } => {
                if self.chain == Some((*generation, 2)) {
                    self.safe = Some(*generation);
                }
            }
            Event::PermitsApplied { generation } => {
                if self.permits == Some((*generation, 0)) {
                    self.permits = Some((*generation, 1));
                }
            }
            Event::PermitsVerified { generation } => {
                if self.permits == Some((*generation, 2)) {
                    self.permits = Some((*generation, 3));
                }
            }
            Event::TailscaledStartFailed { generation } => {
                if *generation == before.generation && ts_expected(before) {
                    self.invalidate();
                }
            }
            Event::PolicyApplyFailed { generation } | Event::PolicyVerifyFailed { generation } => {
                if cur_safe == Some(*generation)
                    || self.chain.is_some_and(|(g, _)| g == *generation)
                {
                    self.invalidate();
                }
            }
            Event::TailscaledStarted { .. } | Event::TailscaledObservedRunning => {
                self.tailscaled_running = true;
            }
            Event::TailscaledExited => {
                self.tailscaled_running = false;
                if ts_expected(before) {
                    self.invalidate();
                }
            }
            Event::HealthCheckFailed
            | Event::DeviceLeaseRefused
            | Event::NetworkChanged
            | Event::PolicyInputsChanged
            | Event::DisconnectRequested
            | Event::ReconnectRequested => {
                self.invalidate();
            }
            Event::ConnectRequested { .. }
            | Event::ModeChangeRequested { .. }
            | Event::UnderlayChangeRequested { .. }
            | Event::ExitNodeSelectionChanged { .. }
            | Event::LockdownSettingChanged { .. } => {
                // Handled after the fact (depends on acceptance).
            }
            Event::ExternalVpnChanged { active } => {
                if *active && !self.external_active {
                    self.invalidate();
                }
                self.external_active = *active;
            }
            Event::HealthCheckPassed | Event::RetryTimerFired { .. } => {}
        }
    }

    fn apply_actions(&mut self, actions: &[Action], event: Option<&Event>) {
        for a in actions {
            match a {
                Action::StopTailscaled => {
                    self.tailscaled_running = false;
                    self.pending
                        .retain(|p| !matches!(p, Action::StartTailscaled { .. }));
                }
                Action::StartTailscaled { generation } => {
                    assert_eq!(
                        self.safe,
                        Some(*generation),
                        "StartTailscaled without applied+verified policy; event {event:?}"
                    );
                    assert_eq!(*generation, self.o.generation());
                    self.pending.push_back(a.clone());
                }
                Action::ApplyPolicy { generation, mode } => {
                    assert!(self.o.snapshot().want_connected);
                    assert!(
                        *mode != D || self.o.snapshot().exit_node_selected,
                        "Mode D policy without exit node"
                    );
                    if mode.requires_mullvad_tunnel() {
                        assert!(
                            self.tunnel_observed_up,
                            "policy applied for tunnel mode without tunnel; event {event:?}"
                        );
                    }
                    self.chain = Some((*generation, 0));
                    self.safe = None;
                    self.pending.clear();
                    self.pending.push_back(a.clone());
                }
                Action::VerifyPolicy { generation, .. } => {
                    assert_eq!(
                        self.chain,
                        Some((*generation, 1)),
                        "verify before apply confirmed"
                    );
                    self.chain = Some((*generation, 2));
                    self.pending
                        .retain(|p| !matches!(p, Action::ApplyPolicy { .. }));
                    self.pending.push_back(a.clone());
                }
                Action::ApplyPermits { generation, .. } => {
                    assert_eq!(
                        self.safe,
                        Some(*generation),
                        "permits without verified guard; event {event:?}"
                    );
                    assert!(self.tailscaled_running, "permits without tailscaled");
                    self.permits = Some((*generation, 0));
                    self.pending.clear();
                    self.pending.push_back(a.clone());
                }
                Action::VerifyPermits { generation, .. } => {
                    assert_eq!(
                        self.permits,
                        Some((*generation, 1)),
                        "permits verified before apply confirmed"
                    );
                    self.permits = Some((*generation, 2));
                    self.pending.clear();
                    self.pending.push_back(a.clone());
                }
                Action::GuardMeshPolicy => self.permits = None,
                Action::ConnectMullvad | Action::ReconnectMullvad => {
                    assert!(self.o.snapshot().want_connected);
                    assert!(
                        !self.external_active,
                        "{a:?} while another VPN is active; event {event:?}"
                    );
                    if matches!(a, Action::ReconnectMullvad) {
                        self.tunnel_observed_up = false;
                    }
                    self.pending.clear();
                    self.pending.push_back(a.clone());
                }
                Action::DisconnectMullvad => {
                    assert!(
                        matches!(event, Some(Event::DisconnectRequested)),
                        "unexpected DisconnectMullvad on {event:?}"
                    );
                    self.tunnel_observed_up = false;
                }
                Action::ScheduleRetry { attempt, .. } => {
                    self.last_retry_attempt = *attempt;
                    self.pending.push_back(a.clone());
                }
                Action::CancelRetry => {
                    self.pending
                        .retain(|p| !matches!(p, Action::ScheduleRetry { .. }));
                }
                Action::HoldMullvadBlocked | Action::ClearMeshPolicy => {}
            }
        }
    }

    fn step(&mut self, f: &Fuzz) {
        let Some(e) = self.to_event(f) else { return };
        if matches!(f, Fuzz::Progress) {
            self.pending.pop_front();
        }
        let before = self.o.snapshot();
        self.observe_event(&e, &before);

        let mut replay = self.o.clone();
        let out = self.o.handle(e.clone());
        assert_eq!(replay.handle(e.clone()), out);

        let after = self.o.snapshot();
        let accepted_mode_change = out.rejection.is_none()
            && (before.mode != after.mode || (!before.want_connected && after.want_connected));
        if accepted_mode_change
            || (matches!(e, Event::ConnectRequested { .. })
                && matches!(before.phase, Phase::Blocked(_)))
        {
            self.invalidate();
        }
        if matches!(
            e,
            Event::UnderlayChangeRequested { .. } | Event::ExitNodeSelectionChanged { .. }
        ) && after.generation != before.generation
        {
            self.invalidate();
        }
        if out.rejection.is_some() {
            assert!(out.actions.is_empty());
            assert_eq!(before, after, "rejected request changed state");
        }
        // Weaker settings are only entered with explicit confirmation.
        if after.weaker_setting && (!before.weaker_setting || before.mode != after.mode) {
            let confirmed = match &e {
                Event::ConnectRequested {
                    confirmed_weaker, ..
                }
                | Event::ModeChangeRequested {
                    confirmed_weaker, ..
                }
                | Event::UnderlayChangeRequested {
                    confirmed_weaker, ..
                } => *confirmed_weaker,
                _ => false,
            };
            assert!(
                confirmed,
                "weaker setting entered without confirmation: {e:?}"
            );
        }
        // Burrow never changes lockdown itself.
        if !matches!(e, Event::LockdownSettingChanged { .. }) {
            assert_eq!(before.lockdown_enabled, after.lockdown_enabled);
        }
        // Leaving Blocked is only by disconnect or a pipeline restart that
        // stops tailscaled first; never straight to running.
        if matches!(before.phase, Phase::Blocked(_)) && !matches!(after.phase, Phase::Blocked(_)) {
            assert!(
                after.phase == Phase::Stopped
                    || (out.actions.contains(&Action::StopTailscaled)
                        && !after.tailscaled_permitted),
                "left Blocked unsafely on {e:?}: {out:?}"
            );
        }

        let connected =
            before.want_connected && !matches!(before.phase, Phase::Stopped | Phase::Blocked(_));
        let is_failure = match &e {
            Event::HealthCheckFailed | Event::MullvadDaemonDown => true,
            Event::PolicyApplyFailed { generation } | Event::PolicyVerifyFailed { generation } => {
                *generation == before.generation
            }
            Event::ExitNodeSelectionChanged { selected: false } => before.mode == D,
            Event::ExternalVpnChanged { active: true } => true,
            _ => false,
        };
        if connected && is_failure {
            assert!(out.actions.contains(&Action::StopTailscaled), "{e:?}");
            assert!(out.actions.contains(&Action::HoldMullvadBlocked), "{e:?}");
            assert!(matches!(after.phase, Phase::Blocked(_)));
        }

        self.apply_actions(&out.actions, Some(&e));
        self.check_invariants(&e);
    }

    fn check_invariants(&self, e: &Event) {
        let s = self.o.snapshot();
        if self.external_active {
            assert!(
                !s.tailscaled_permitted && !self.tailscaled_running,
                "tailscaled allowed while another VPN is active after {e:?}"
            );
            assert!(
                !matches!(
                    s.phase,
                    Phase::ConnectingTunnel
                        | Phase::ApplyingPolicy
                        | Phase::VerifyingPolicy
                        | Phase::StartingTailscaled
                        | Phase::Active
                ),
                "pipeline running while another VPN is active after {e:?}: {s:?}"
            );
        }
        if self.tailscaled_running {
            assert!(
                s.tailscaled_permitted,
                "tailscaled running while not permitted after {e:?}: {s:?}"
            );
            assert_eq!(
                self.safe,
                Some(s.generation),
                "tailscaled running without verified policy after {e:?}"
            );
            assert!(s.mode.runs_tailscaled());
            if s.mode.requires_mullvad_tunnel() {
                assert!(self.tunnel_observed_up);
            }
        }
        if s.tailscaled_permitted {
            assert_eq!(self.safe, Some(s.generation));
            assert!(s.mode != D || s.exit_node_selected);
        }
        if s.phase == Phase::Active && s.mode.runs_tailscaled() {
            assert!(s.tailscaled_permitted);
            assert_eq!(
                self.permits,
                Some((s.generation, 3)),
                "Active without verified permits after {e:?}"
            );
        }
        if matches!(
            s.protection,
            ProtectionStatus::Protected | ProtectionStatus::ProtectedWeaker
        ) {
            assert_eq!(s.phase, Phase::Active);
            assert_eq!(
                s.protection == ProtectionStatus::ProtectedWeaker,
                s.weaker_setting
            );
            if s.mode == D {
                assert!(s.exit_node_selected);
            }
        }
        if !s.want_connected {
            assert_eq!(s.phase, Phase::Stopped);
            assert!(!self.tailscaled_running);
        }
    }
}

/// Whether tailscaled is expected to be (or becoming) live.
fn ts_expected(s: &Snapshot) -> bool {
    s.mode.runs_tailscaled() && matches!(s.phase, Phase::StartingTailscaled | Phase::Active)
}

fn intent_strategy() -> impl Strategy<Value = PersistedIntent> {
    (mode_strategy(), any::<bool>(), any::<bool>()).prop_map(|(mode, want_connected, lockdown)| {
        PersistedIntent {
            mode,
            want_connected,
            lockdown_enabled: lockdown,
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    /// Chaos across all four modes, Mode C underlay and Mode D exit node.
    #[test]
    fn chaos_sequences_preserve_fail_closed(
        intent in intent_strategy(),
        events in proptest::collection::vec(fuzz_strategy(), 0..120),
    ) {
        let mut sim = Sim::new(intent);
        for f in &events {
            sim.step(f);
        }
    }

    /// Simulated service crash at an arbitrary point.
    #[test]
    fn crash_restart_is_fail_closed(
        intent in intent_strategy(),
        before in proptest::collection::vec(fuzz_strategy(), 0..60),
        after in proptest::collection::vec(fuzz_strategy(), 0..60),
    ) {
        let mut sim = Sim::new(intent);
        for f in &before {
            sim.step(f);
        }
        let persisted = sim.o.intent();
        let mut sim2 = Sim::new(persisted);
        prop_assert!(!sim2.o.tailscaled_permitted());
        prop_assert_eq!(sim2.o.mode(), persisted.mode);
        for f in &after {
            sim2.step(f);
        }
    }

    /// Cooperative environment: any permitted setting reaches Active with
    /// the right protection status.
    #[test]
    fn cooperative_environment_reaches_active(mode in mode_strategy(), direct in any::<bool>()) {
        let mut sim = Sim::new(PersistedIntent { mode, want_connected: false, lockdown_enabled: true });
        sim.step(&Fuzz::DaemonUp);
        sim.step(&Fuzz::ExitNode(true));
        sim.step(&Fuzz::Underlay(direct, true));
        sim.step(&Fuzz::Connect(Some(mode), true));
        for _ in 0..10 {
            sim.step(&Fuzz::Progress);
        }
        prop_assert_eq!(sim.o.phase(), Phase::Active);
        let weaker = mode == B || (mode == C && direct);
        prop_assert_eq!(
            sim.o.protection(),
            if weaker { ProtectionStatus::ProtectedWeaker } else { ProtectionStatus::Protected }
        );
    }

    /// Cross-mode transitions with arbitrary mid-transition chaos are
    /// fail-closed and recover to Active in the target mode.
    #[test]
    fn cross_mode_transitions_are_fail_closed(
        from in mode_strategy(),
        to in mode_strategy(),
        mid in proptest::collection::vec(fuzz_strategy(), 0..20),
    ) {
        let mut sim = Sim::new(PersistedIntent { mode: from, want_connected: false, lockdown_enabled: true });
        sim.step(&Fuzz::DaemonUp);
        sim.step(&Fuzz::ExitNode(true));
        sim.step(&Fuzz::Connect(Some(from), true));
        for _ in 0..10 { sim.step(&Fuzz::Progress); }
        prop_assert_eq!(sim.o.phase(), Phase::Active);
        sim.step(&Fuzz::ModeChange(to, true));
        for f in &mid { sim.step(f); }
        sim.step(&Fuzz::ExternalVpn(false));
        sim.step(&Fuzz::DaemonUp);
        sim.step(&Fuzz::ExitNode(true));
        sim.step(&Fuzz::Connect(Some(to), true));
        sim.step(&Fuzz::Reconnect);
        for _ in 0..12 { sim.step(&Fuzz::Progress); }
        prop_assert_eq!(sim.o.mode(), to);
        prop_assert_eq!(sim.o.phase(), Phase::Active);
    }
}

/// Guards against a vacuous chaos test and checks per-mode coverage parity.
#[test]
fn chaos_generator_reaches_interesting_states() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    let strategy = (
        intent_strategy(),
        proptest::collection::vec(fuzz_strategy(), 60..120),
    );
    let (mut ran_tailscaled, mut blocked, mut recovered) = (0, 0, 0);
    let mut active_in: BTreeMap<RoutingMode, usize> = BTreeMap::new();
    let mut blocked_in: BTreeMap<RoutingMode, usize> = BTreeMap::new();
    let runs = 300;
    for _ in 0..runs {
        let (intent, events) = strategy.new_tree(&mut runner).unwrap().current();
        let mut sim = Sim::new(intent);
        let (mut saw_ts, mut saw_block, mut saw_recover) = (false, false, false);
        for f in &events {
            sim.step(f);
            saw_ts |= sim.tailscaled_running;
            let blocked_now = matches!(sim.o.phase(), Phase::Blocked(_));
            saw_recover |= saw_block && sim.o.phase() == Phase::Active;
            saw_block |= blocked_now;
            let m = sim.o.mode();
            if sim.o.phase() == Phase::Active {
                *active_in.entry(m).or_default() += 1;
            }
            if blocked_now {
                *blocked_in.entry(m).or_default() += 1;
            }
        }
        ran_tailscaled += usize::from(saw_ts);
        blocked += usize::from(saw_block);
        recovered += usize::from(saw_recover);
    }
    assert!(
        ran_tailscaled * 4 > runs,
        "tailscaled ran in {ran_tailscaled}/{runs}"
    );
    assert!(blocked * 4 > runs, "blocked in {blocked}/{runs}");
    assert!(recovered * 10 > runs, "recovered in {recovered}/{runs}");
    for m in RoutingMode::ALL {
        assert!(
            active_in.get(&m).copied().unwrap_or(0) > 50,
            "{m} active: {active_in:?}"
        );
        assert!(
            blocked_in.get(&m).copied().unwrap_or(0) > 50,
            "{m} blocked: {blocked_in:?}"
        );
    }
}
