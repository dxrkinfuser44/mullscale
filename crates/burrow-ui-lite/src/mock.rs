//! Synthetic state for screenshots and visual review (`BURROW_LITE_MOCK`,
//! debug-assertion builds only). Never used to decide what is shown for a
//! real service.

use std::time::{Duration, Instant};

use burrow_proto::v1;
use burrow_ui::state::{AppViewModel, IpcConnectionState};

/// `BURROW_LITE_MOCK` = `protected` (default) | `blocked` | `weaker` |
/// `unprotected`.
pub fn apply(vm: &mut AppViewModel, now: Instant) {
    let variant = std::env::var("BURROW_LITE_MOCK").unwrap_or_default();
    burrow_ui::views::list::apply_mock(vm);

    let s = &mut vm.service_state;
    s.revision = 1;
    s.lockdown_enabled = true;
    s.mesh_integration_enabled = true;
    s.target_mode = v1::RoutingMode::A as i32;
    s.protection = v1::ProtectionStatus::Protected as i32;
    match variant.as_str() {
        "blocked" => {
            s.protection = v1::ProtectionStatus::Blocked as i32;
            s.block_reason = v1::BlockReason::MullvadDaemonUnavailable as i32;
        }
        "weaker" => {
            s.protection = v1::ProtectionStatus::ProtectedWeaker as i32;
            s.target_mode = v1::RoutingMode::B as i32;
        }
        "unprotected" => {
            s.protection = v1::ProtectionStatus::Disconnected as i32;
            s.lockdown_enabled = false;
        }
        _ => {}
    }
    if variant != "unprotected" {
        s.tunnel = Some(v1::TunnelState {
            kind: v1::TunnelStateKind::Connected as i32,
            relay_hostname: "se-got-wg-003".into(),
            location: Some(v1::RelayLocation {
                country_code: "se".into(),
                city_code: "got".into(),
                hostname: "se-got-wg-003".into(),
            }),
            exit_ips: vec!["185.213.154.66".into()],
            ..Default::default()
        });
    }
    if let Some(t) = s.tailnet.as_mut() {
        t.backend_state = v1::TailnetBackendState::Running as i32;
    }
    vm.settings = Some(burrow_ui::state::default_settings());
    vm.split_rules = vec![
        v1::SplitTunnelRule {
            id: "r1".into(),
            action: v1::SplitTunnelAction::Exclude as i32,
            selector: Some(v1::SplitTunnelSelector {
                executable: None,
                cidr: Some(v1::CidrSelector {
                    cidr: "192.168.1.0/24".into(),
                }),
            }),
            label: "Home printer".into(),
            suspended: false,
        },
        v1::SplitTunnelRule {
            id: "r2".into(),
            action: v1::SplitTunnelAction::Exclude as i32,
            selector: Some(v1::SplitTunnelSelector {
                executable: Some(v1::ExecutableSelector {
                    path: r"C:\Games\Launcher\launcher.exe".into(),
                    ..Default::default()
                }),
                cidr: None,
            }),
            label: String::new(),
            suspended: true,
        },
    ];
    vm.leak_report = Some(v1::LeakCheckReport {
        at: None,
        passed: true,
        results: vec![
            v1::LeakCheckResult {
                check: "dns".into(),
                passed: true,
                detail: String::new(),
            },
            v1::LeakCheckResult {
                check: "ipv6".into(),
                passed: true,
                detail: String::new(),
            },
            v1::LeakCheckResult {
                check: "route".into(),
                passed: true,
                detail: String::new(),
            },
        ],
    });
    vm.ipc_status = IpcConnectionState::Connected;
    vm.last_state_at = Some(now);
    vm.last_revision = 1;
    // Mock state never goes stale.
    vm.stale_after = Duration::from_secs(60 * 60 * 24);
}
