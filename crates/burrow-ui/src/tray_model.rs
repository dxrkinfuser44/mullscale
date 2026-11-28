//! Pure model of the tray menu (`screens.md` Screen 6). The native menu in
//! [`crate::tray`] renders these strings verbatim; tray menus cannot host a
//! checkbox or picker, so weakening items open the main window instead.

use std::time::Instant;

use burrow_core::mode::RoutingMode;

use crate::state::{
    AppViewModel, MODE_ORDER, StatusTone, exit_node_display, network_chip, target_mode,
    ui_mode_name,
};
use crate::text::escape_untrusted_text;

/// What clicking a tray mode item does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayModeAction {
    /// A / shielded C: send through the gate immediately.
    Apply,
    /// B: open the main window with `ConfirmWeakerDialog`.
    OpenConfirm,
    /// D: disabled until the service supports it (§C4).
    Disabled,
    /// Already the target mode.
    Current,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayModeItem {
    pub mode: RoutingMode,
    pub label: String,
    pub action: TrayModeAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayModel {
    pub tone: StatusTone,
    pub tooltip: String,
    pub lockdown: String,
    /// Weaker strip / exit-node mismatch / blocked / unknown line.
    pub alert: Option<String>,
    pub status: String,
    pub relay: String,
    pub connect_label: &'static str,
    pub controls_enabled: bool,
    pub location: String,
    pub mode: String,
    pub mode_items: Vec<TrayModeItem>,
    pub network: String,
    pub tailnet: String,
    pub split: Option<String>,
}

impl TrayModel {
    pub fn build(vm: &AppViewModel, now: Instant) -> Self {
        let s = vm.security_summary_at(now);
        let state = &vm.service_state;
        let mode = target_mode(state);
        let controls_enabled = s.mutations_enabled();

        let alert = if !controls_enabled {
            Some(s.protection_badge.text())
        } else {
            s.weaker_strip
                .clone()
                .or_else(|| s.exit_node_mismatch.clone())
                .or_else(|| s.fail_closed_blocked.then(|| s.protection_badge.text()))
        };

        let relay = state
            .tunnel
            .as_ref()
            .map(|t| escape_untrusted_text(&t.relay_hostname))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "no relay".to_string());
        let location = state
            .tunnel
            .as_ref()
            .and_then(|t| t.location.as_ref())
            .map(|l| {
                let mut parts = vec![l.country_code.to_uppercase()];
                if !l.city_code.is_empty() {
                    parts.push(l.city_code.clone());
                }
                format!("Location: {} ›", escape_untrusted_text(&parts.join(" · ")))
            })
            .unwrap_or_else(|| "Location: not reported ›".to_string());

        let mode_line = match mode {
            Some(RoutingMode::D) => format!(
                "Mode D · exit ‹{}› ›",
                exit_node_display(state, &vm.tailnet_peers).unwrap_or_else(|| "none".into())
            ),
            Some(m) => format!("Mode {} · {} ›", m.as_str(), ui_mode_name(m)),
            None => "Mode: unknown ›".to_string(),
        };

        let mode_items = MODE_ORDER
            .into_iter()
            .map(|m| {
                let action = if !controls_enabled {
                    TrayModeAction::Disabled
                } else if Some(m) == mode {
                    TrayModeAction::Current
                } else {
                    match m {
                        RoutingMode::A | RoutingMode::C => TrayModeAction::Apply,
                        RoutingMode::B => TrayModeAction::OpenConfirm,
                        RoutingMode::D => TrayModeAction::Disabled,
                    }
                };
                let label = match m {
                    RoutingMode::B => "▲ B · Split mesh (weaker)…".to_string(),
                    RoutingMode::D => {
                        "D · Tailnet exit over VPN… (needs service update)".to_string()
                    }
                    _ => format!("{} · {}", m.as_str(), ui_mode_name(m)),
                };
                let label = if action == TrayModeAction::Current {
                    format!("✓ {label}")
                } else {
                    label
                };
                TrayModeItem {
                    mode: m,
                    label,
                    action,
                }
            })
            .collect();

        let peers_online = state.tailnet.as_ref().map_or(0, |t| t.peers_online);
        let suspended = vm.suspended_rule_count();

        Self {
            tone: s.protection_badge.tone,
            // No product name: the icon already identifies the app, and the
            // tooltip has room for the status only.
            tooltip: format!("{} · {}", s.protection_badge.text(), s.lockdown_badge.label),
            lockdown: s.lockdown_badge.text(),
            alert,
            status: s.protection_badge.text(),
            relay,
            connect_label: if vm.is_connected_or_active() {
                "Disconnect"
            } else {
                "Connect"
            },
            controls_enabled,
            location,
            mode: mode_line,
            mode_items,
            network: format!("Network: {} ›", network_chip(state).text()),
            tailnet: format!("Tailnet: {peers_online} peers online ›"),
            split: (suspended > 0).then(|| format!("Split tunnel: ▲ {suspended} rule paused ›")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AppAction, IpcConnectionState, default_offline_state};
    use burrow_proto::v1;

    #[test]
    fn tray_disables_everything_while_status_unknown() {
        let vm = AppViewModel::default();
        let m = TrayModel::build(&vm, Instant::now());
        assert!(!m.controls_enabled);
        assert!(m.alert.is_some_and(|a| a.contains("STATUS UNKNOWN")));
        assert!(
            m.mode_items
                .iter()
                .all(|i| i.action == TrayModeAction::Disabled)
        );
    }

    #[test]
    fn tray_mode_items_follow_gate_rules() {
        let now = Instant::now();
        let mut vm = AppViewModel::default();
        vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
        vm.apply_service_state_at(
            v1::State {
                revision: 1,
                target_mode: v1::RoutingMode::A as i32,
                protection: v1::ProtectionStatus::Protected as i32,
                ..default_offline_state()
            },
            now,
        );
        let m = TrayModel::build(&vm, now);
        let action = |mode| {
            m.mode_items
                .iter()
                .find(|i| i.mode == mode)
                .map(|i| i.action)
        };
        assert_eq!(action(RoutingMode::A), Some(TrayModeAction::Current));
        assert_eq!(action(RoutingMode::C), Some(TrayModeAction::Apply));
        assert_eq!(action(RoutingMode::B), Some(TrayModeAction::OpenConfirm));
        assert_eq!(action(RoutingMode::D), Some(TrayModeAction::Disabled));
        assert_eq!(m.lockdown, "◆ LOCKDOWN: ON");
        assert!(m.alert.is_none());
        assert_eq!(m.connect_label, "Disconnect");
        assert!(m.tooltip.starts_with(&m.status), "{}", m.tooltip);
    }

    #[test]
    fn tray_text_never_names_the_product() {
        let now = Instant::now();
        let mut vm = AppViewModel::default();
        for m in [TrayModel::build(&vm, now), {
            vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
            TrayModel::build(&vm, now)
        }] {
            let mut text = vec![
                m.tooltip.clone(),
                m.lockdown.clone(),
                m.status.clone(),
                m.relay.clone(),
                m.location.clone(),
                m.mode.clone(),
                m.network.clone(),
                m.tailnet.clone(),
            ];
            text.extend(m.mode_items.iter().map(|i| i.label.clone()));
            for t in text {
                assert!(!t.contains(crate::PRODUCT_NAME), "{t}");
            }
        }
    }
}
