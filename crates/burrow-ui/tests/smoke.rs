//! Headless end-to-end checks of the view-model, command gate, tray model,
//! theme and assets. No GPU, display or network is used.

use std::time::Instant;

use burrow_core::mode::RoutingMode;
use burrow_proto::v1;
use burrow_ui::assets::BurrowAssets;
use burrow_ui::commands::{
    CommandGate, ConfirmVariant, GateRejection, REASON_D_ENTRY, REASON_OFFLINE, UiCommand,
};
use burrow_ui::state::{
    AppAction, AppViewModel, IpcConnectionState, Screen, SettingsTab, StatusTone,
    default_offline_state,
};
use burrow_ui::theme::{DesignTokens, ResolvedTheme, ThemeMode};
use burrow_ui::tray_model::{TrayModeAction, TrayModel};

fn connected_vm(state: v1::State) -> (AppViewModel, Instant) {
    let now = Instant::now();
    let mut vm = AppViewModel::default();
    vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
    vm.reduce_at(AppAction::ApplyServiceState(state), now);
    (vm, now)
}

fn state(mode: v1::RoutingMode, prot: v1::ProtectionStatus) -> v1::State {
    v1::State {
        revision: 7,
        target_mode: mode as i32,
        protection: prot as i32,
        phase: v1::OrchestratorPhase::Active as i32,
        lockdown_enabled: true,
        tailnet: Some(v1::TailnetSummary::default()),
        ..default_offline_state()
    }
}

#[test]
fn theme_and_assets_load() {
    let tokens = DesignTokens::load_embedded().expect("embedded design-tokens.toml");
    assert_eq!(tokens.raw.meta.product, "Burrow");
    assert_eq!(ThemeMode::FollowOs.resolve(true), ResolvedTheme::Dark);
    assert_eq!(ThemeMode::FollowOs.resolve(false), ResolvedTheme::Light);
    for path in BurrowAssets::all_paths() {
        assert!(BurrowAssets::get_bytes(path).is_some(), "missing {path}");
    }
}

#[test]
fn navigation_and_escape() {
    let mut vm = AppViewModel::default();
    vm.reduce(AppAction::Navigate(Screen::Locations));
    assert_eq!(vm.active_screen, Screen::Locations);
    vm.reduce(AppAction::Navigate(Screen::Settings(
        SettingsTab::LeakPanel,
    )));
    assert_eq!(vm.active_screen, Screen::Settings(SettingsTab::LeakPanel));
    vm.reduce(AppAction::ToggleShortcutsHelp);
    assert!(vm.modal_open());
    vm.reduce(AppAction::Escape);
    assert!(!vm.modal_open());
}

#[test]
fn blocked_state_is_fail_closed_everywhere() {
    let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Blocked);
    st.block_reason = v1::BlockReason::HealthCheckFailed as i32;
    let (vm, now) = connected_vm(st);
    let s = vm.security_summary_at(now);
    assert!(s.fail_closed_blocked);
    assert_eq!(s.protection_badge.tone, StatusTone::Lockdown);
    assert_eq!(s.lockdown_badge.label, "LOCKDOWN: ON");
    let tray = TrayModel::build(&vm, now);
    assert!(tray.alert.is_some_and(|a| a.contains("BLOCKED")));
    assert_eq!(tray.connect_label, "Disconnect");
}

#[test]
fn full_mode_b_flow_requires_explicit_acknowledged_confirmation() {
    let (vm, now) = connected_vm(state(v1::RoutingMode::A, v1::ProtectionStatus::Protected));
    let ctx = vm.gate_context_at(now);
    let Err(GateRejection::NeedsConfirmation(mut dialog)) = CommandGate::prepare(
        UiCommand::SetRoutingMode {
            mode: RoutingMode::B,
            confirm_weaker: false,
        },
        &ctx,
    ) else {
        panic!("Mode B must open a dialog");
    };
    assert_eq!(dialog.variant, ConfirmVariant::ModeB);
    assert!(CommandGate::prepare_confirmed(&dialog, &ctx).is_err());
    dialog.acknowledged = true;
    assert_eq!(
        CommandGate::prepare_confirmed(&dialog, &ctx),
        Ok(UiCommand::SetRoutingMode {
            mode: RoutingMode::B,
            confirm_weaker: true
        })
    );

    // Tray: B opens the dialog in the main window; D is disabled.
    let tray = TrayModel::build(&vm, now);
    let b = tray.mode_items.iter().find(|i| i.mode == RoutingMode::B);
    assert_eq!(b.map(|i| i.action), Some(TrayModeAction::OpenConfirm));
    let d = tray.mode_items.iter().find(|i| i.mode == RoutingMode::D);
    assert_eq!(d.map(|i| i.action), Some(TrayModeAction::Disabled));
}

#[test]
fn mode_d_entry_and_c_direct_stay_unavailable() {
    let (vm, now) = connected_vm(state(v1::RoutingMode::A, v1::ProtectionStatus::Protected));
    let ctx = vm.gate_context_at(now);
    assert_eq!(
        CommandGate::prepare(
            UiCommand::SetRoutingMode {
                mode: RoutingMode::D,
                confirm_weaker: false
            },
            &ctx
        ),
        Err(GateRejection::Unavailable(REASON_D_ENTRY.to_string()))
    );
    assert!(!burrow_ui::forms::c_direct_underlay_availability().is_available());
}

#[test]
fn offline_service_shows_unknown_and_refuses_mutations() {
    let mut vm = AppViewModel::default();
    vm.reduce(AppAction::SetIpcStatus(IpcConnectionState::Disconnected {
        reason: "pipe not found".into(),
        next_retry_ms: 500,
    }));
    let now = Instant::now();
    let s = vm.security_summary_at(now);
    assert!(s.protection_badge.label.contains("STATUS UNKNOWN"));
    assert_eq!(
        CommandGate::prepare(UiCommand::StopConnection, &vm.gate_context_at(now)),
        Err(GateRejection::Unavailable(REASON_OFFLINE.to_string()))
    );
    assert!(!TrayModel::build(&vm, now).controls_enabled);
}

/// User-visible text stays product-neutral: no "Mullvad" / "Tailscale" in
/// string literals (comments and identifiers may keep the code names).
#[test]
fn ui_strings_do_not_name_third_party_products() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src];
    let mut offenders = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read source");
            for (n, line) in text.lines().enumerate() {
                let code = line.trim_start();
                // Device-share policy text must name the provider (the
                // installed app and its policy); such lines are marked.
                if code.starts_with("//") || code.contains("// ui-names-provider:") {
                    continue;
                }
                // Only the parts inside double quotes.
                for (i, part) in code.split('"').enumerate() {
                    // Literal install paths in test fixtures are not UI text.
                    if i % 2 == 1
                        && !part.contains("Program Files")
                        && (part.contains("Mullvad") || part.contains("Tailscale"))
                    {
                        offenders.push(format!("{}:{}: {part}", path.display(), n + 1));
                    }
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "product names in UI strings:\n{}",
        offenders.join("\n")
    );
}
