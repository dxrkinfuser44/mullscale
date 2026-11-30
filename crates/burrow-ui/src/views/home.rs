//! Screen 2: Home.
//!
//! Editorial layout: mono uppercase micro labels, one large serif word per section, hairline rules instead of
//! boxed cards, and a single left edge shared with the hero.

use burrow_core::mode::RoutingMode;
use burrow_proto::v1;
use gpui::prelude::FluentBuilder;
use gpui::{AnyElement, Context, Div, Hsla, IntoElement, ParentElement, Styled, Window, div, px};

use crate::forms::ExitPickerPurpose;
use crate::metal_player::MetalObjectKind;
use crate::state::{
    AppAction, MeshUnderlay, Screen, SecuritySummary, SettingsTab, StatusTone, current_network_row,
    event_line, exit_node_display, protection, protocol_summary, ui_mode_name,
};
use crate::text::escape_untrusted_text;
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind};
use crate::views::{BurrowApp, current_mode, widgets};

/// Hero object height (logical px) when the asset resolution allows it.
const HERO_OBJECT_PX: f32 = 300.0;

fn hero_state_word(app: &BurrowApp, summary: &SecuritySummary) -> &'static str {
    if !summary.mutations_enabled() && summary.health != crate::state::ServiceHealth::Live {
        return match summary.health {
            crate::state::ServiceHealth::Connecting => "Connecting",
            crate::state::ServiceHealth::Stale => "Status stale",
            _ => "Offline",
        };
    }
    match protection(&app.vm.service_state) {
        Some(v1::ProtectionStatus::Protected) => "Protected",
        Some(v1::ProtectionStatus::ProtectedWeaker) => "Weaker mode",
        Some(v1::ProtectionStatus::Transitioning) => "Securing",
        Some(v1::ProtectionStatus::Blocked) => "Blocked",
        Some(v1::ProtectionStatus::Disconnected) => "Disconnected",
        // Installed apps: say what the VPN app reports, never "protected".
        // Kept short: the cover type wraps mid-word beyond this.
        Some(v1::ProtectionStatus::Unmanaged) => {
            let kind = app.vm.service_state.tunnel.as_ref().map_or(0, |t| t.kind);
            match v1::TunnelStateKind::try_from(kind) {
                Ok(v1::TunnelStateKind::Connected) => "VPN on",
                Ok(v1::TunnelStateKind::Disconnected) => "VPN off",
                Ok(v1::TunnelStateKind::Connecting) => "Connecting",
                Ok(v1::TunnelStateKind::Disconnecting) => "Stopping",
                Ok(v1::TunnelStateKind::Error) => "VPN error",
                _ => "Unknown",
            }
        }
        _ => "Unknown",
    }
}

/// The tailnet name, stepped down when long; never wraps mid-word.
fn mesh_name(palette: &ThemePalette, mut text: String) -> Div {
    // GPUI's ellipsis collapses to nothing in this column, so shorten here.
    const MAX: usize = 34;
    let count = text.chars().count();
    if count > MAX {
        text = text.chars().take(MAX - 1).chain(['…']).collect();
    }
    let value = ui::value_serif(palette, text);
    if count > 16 {
        value.text_size(px(22.0)).line_height(px(32.0))
    } else {
        value
    }
}

/// One half of a two-column band.
fn column() -> Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .gap(px(space::MD))
}

/// Hairline-topped two-column band, aligned to the hero's left edge.
fn band(palette: &ThemePalette, left: Div, right: Div) -> Div {
    div()
        .flex()
        .flex_row()
        .w_full()
        .min_w_0()
        .gap(px(space::XXXL))
        .pt(px(space::XL))
        .border_t_1()
        .border_color(Hsla::from(palette.border_subtle))
        .child(left)
        .child(right)
}

#[allow(clippy::too_many_lines)]
pub fn render(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    summary: &SecuritySummary,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let enabled = summary.mutations_enabled();
    let mode = current_mode(app);
    let state = app.vm.service_state.clone();
    let connected = app.vm.is_connected_or_active();
    let exit_node = exit_node_display(&state, &app.vm.tailnet_peers);

    let mut root = ui::page(palette, "HOME");

    // Non-status alerts only: the protection state is shown once, in the hero.
    for (i, line) in summary.alerts.iter().enumerate() {
        if line.text.contains("SERVICE OFFLINE") || line.text.contains("STATUS UNKNOWN") {
            continue;
        }
        root = root.child(widgets::alert_strip(i, palette, line, enabled, window, cx));
    }
    if let Some(e) = &summary.egress_info {
        root = root.child(ui::strip_text(palette, StatusTone::Info, format!("ℹ {e}")));
    }

    let tunnel = state.tunnel.clone().unwrap_or_default();
    let relay = if tunnel.relay_hostname.is_empty() {
        "Not reported".to_string()
    } else {
        escape_untrusted_text(&tunnel.relay_hostname)
    };
    let tailnet = state.tailnet.clone().unwrap_or_default();
    // One address only: both families do not fit the column.
    let self_ips = tailnet
        .self_addresses
        .first()
        .map_or_else(|| "—".to_string(), |a| escape_untrusted_text(a));
    let action = if enabled {
        ui::button(
            "home-connect",
            if connected { "Disconnect" } else { "Connect" },
            palette,
            ButtonKind::Primary,
            true,
            window,
            cx,
            |this, _, w, cx| {
                let cmd = this.vm.toggle_connection_command();
                this.send_command(cmd, w, cx);
            },
        )
    } else {
        ui::button(
            "home-retry",
            "Retry connection",
            palette,
            ButtonKind::Primary,
            true,
            window,
            cx,
            |this, _, w, cx| this.send_command(crate::commands::UiCommand::RefreshAll, w, cx),
        )
    };
    let hero_opacity = if summary.protection_badge.tone == StatusTone::Protected {
        1.0
    } else {
        0.8
    };
    let hero_h = app.crisp_metal_height(MetalObjectKind::Torus, HERO_OBJECT_PX, window);
    let torus = app.render_metal_object(MetalObjectKind::Torus, hero_h, hero_opacity, window);
    let state_word = hero_state_word(app, summary);
    let tone = summary.protection_badge.tone;
    let unmanaged = protection(&state) == Some(v1::ProtectionStatus::Unmanaged);
    let status_line = if !enabled {
        "burrow-service is unreachable; controls are locked.".to_string()
    } else if unmanaged {
        "Using your installed apps. Burrow does not verify protection.".to_string()
    } else if let Some(m) = mode {
        format!(
            "Mode {} - {}. Ctrl+Shift+C toggles.",
            m.as_str(),
            ui_mode_name(m)
        )
    } else {
        "Mode not reported.".to_string()
    };

    // ---- Hero --------------------------------------------------------------
    // Text column is `flex_1().min_w_0()` and the object `flex_none()`, so
    // the status line wraps inside its column and never runs under the
    // chrome object.
    root = root.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .w_full()
            .min_w_0()
            .min_h(px(hero_h + space::XXL))
            .gap(px(space::XXXL))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(space::LG))
                    .flex_1()
                    .min_w_0()
                    .child(ui::label_mono(palette, "PROTECTION"))
                    .child(ui::display_cover(palette, state_word))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_start()
                            .w_full()
                            .min_w_0()
                            .max_w(px(560.0))
                            .gap(px(space::MD))
                            .child(
                                div()
                                    .mt(px(6.0))
                                    .size(px(8.0))
                                    .rounded(px(4.0))
                                    .flex_none()
                                    .bg(ui::tone_colors(palette, tone).2),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(ui::body(palette, status_line)),
                            ),
                    )
                    .child(div().flex().flex_row().pt(px(space::SM)).child(action)),
            )
            .child(div().flex_none().child(torus)),
    );

    // ---- VPN exit + mesh ---------------------------------------------------
    let role = match mode {
        Some(RoutingMode::C) => {
            "Internet exits here · also the exit for tailnet peers using this device".to_string()
        }
        Some(RoutingMode::D) => format!(
            "ℹ Carries the mesh underlay · internet exits via tailnet node ‹{}›",
            exit_node.clone().unwrap_or_else(|| "none".into())
        ),
        _ => "Internet exits here".to_string(),
    };
    let exit_ip_label = if mode == Some(RoutingMode::D) {
        "UNDERLAY EXIT IP"
    } else {
        "EXIT IP"
    };
    let exit_ips = if tunnel.exit_ips.is_empty() {
        "—".to_string()
    } else {
        tunnel.exit_ips.join(", ")
    };
    let loc = tunnel
        .location
        .as_ref()
        .map(|l| {
            format!(
                "{}{}",
                l.country_code.to_uppercase(),
                if l.city_code.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", l.city_code)
                }
            )
        })
        .unwrap_or_else(|| "Not reported".into());
    let change_loc = ui::button(
        "home-change-location",
        "Change location",
        palette,
        ButtonKind::Ghost,
        true,
        window,
        cx,
        |this, _, _, cx| this.dispatch_action(AppAction::Navigate(Screen::Locations), cx),
    );
    let exit_col = column()
        .child(ui::section_head(
            palette,
            "VPN EXIT",
            Some(change_loc.into_any_element()),
        ))
        .child(ui::value_serif(palette, escape_untrusted_text(&loc)))
        .child(
            ui::facts()
                .child(ui::fact(palette, "RELAY", relay))
                .child(ui::fact(
                    palette,
                    "PROTOCOL",
                    protocol_summary(tunnel.protocol.as_ref()),
                ))
                .child(ui::fact(palette, exit_ip_label, exit_ips)),
        )
        .child(ui::line(
            palette,
            if mode == Some(RoutingMode::D) {
                StatusTone::Info
            } else {
                StatusTone::Neutral
            },
            role,
        ));

    let underlay_tone = match summary.underlay {
        MeshUnderlay::Direct => StatusTone::Weaker,
        MeshUnderlay::Unknown => StatusTone::Neutral,
        MeshUnderlay::Shielded => StatusTone::Protected,
    };
    let mesh_dns = app
        .vm
        .tailnet_status
        .as_ref()
        .map_or("Not reported", |s| if s.magic_dns { "On" } else { "Off" });
    let exit_line: Option<(StatusTone, String)> = match mode {
        Some(RoutingMode::C) => {
            let adv = app.vm.tailnet_status.as_ref().is_some_and(|s| {
                s.advertised_routes.iter().any(|r| r == "0.0.0.0/0")
                    && s.advertised_routes.iter().any(|r| r == "::/0")
            });
            Some(if adv {
                (
                    StatusTone::Protected,
                    "● Advertised as exit node".to_string(),
                )
            } else {
                (StatusTone::Weaker, "▲ Not advertised yet".to_string())
            })
        }
        Some(RoutingMode::D) => Some((
            StatusTone::Info,
            format!(
                "ℹ Using exit node ‹{}›",
                exit_node.clone().unwrap_or_else(|| "none".into())
            ),
        )),
        _ => summary
            .exit_node_mismatch
            .clone()
            .map(|m| (StatusTone::Weaker, m)),
    };
    let view_peers = ui::button(
        "home-view-peers",
        "View peers",
        palette,
        ButtonKind::Ghost,
        true,
        window,
        cx,
        |this, _, _, cx| this.dispatch_action(AppAction::Navigate(Screen::Tailnet), cx),
    );
    let change_exit = (mode == Some(RoutingMode::D)).then(|| {
        ui::button(
            "home-change-exit",
            "Change…",
            palette,
            ButtonKind::Ghost,
            enabled,
            window,
            cx,
            |this, _, w, cx| {
                this.open_exit_picker(ExitPickerPurpose::ChangeInModeD, None, w, cx);
            },
        )
    });
    let mesh_col = column()
        .child(ui::section_head(
            palette,
            "TAILNET MESH",
            Some(view_peers.into_any_element()),
        ))
        .child(mesh_name(
            palette,
            if tailnet.tailnet_name.is_empty() {
                "Not joined".to_string()
            } else {
                escape_untrusted_text(&tailnet.tailnet_name)
            },
        ))
        .child(
            ui::facts()
                .child(ui::fact(palette, "DEVICE", self_ips))
                .child(ui::fact(palette, "MESH DNS", mesh_dns))
                .child(ui::fact(
                    palette,
                    "PEERS ONLINE",
                    tailnet.peers_online.to_string(),
                )),
        )
        .child(ui::message(
            palette,
            underlay_tone,
            format!("Underlay {}", summary.underlay.sentence()),
        ))
        .when_some(exit_line, |d, (tone, text)| {
            d.child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(space::SM))
                    .items_center()
                    .child(ui::line(palette, tone, text))
                    .children(change_exit),
            )
        });
    root = root.child(band(palette, exit_col, mesh_col));

    // ---- Network + verification ---------------------------------------------
    let (net_row, _) = current_network_row(&state);
    let manage = ui::button(
        "home-manage-profiles",
        "Manage profiles",
        palette,
        ButtonKind::Ghost,
        true,
        window,
        cx,
        |this, _, _, cx| {
            this.dispatch_action(
                AppAction::Navigate(Screen::Settings(SettingsTab::NetworkProfiles)),
                cx,
            );
        },
    );
    let open_leak = ui::button(
        "home-open-leak",
        "Leak panel (Ctrl+L)",
        palette,
        ButtonKind::Ghost,
        true,
        window,
        cx,
        |this, _, _, cx| {
            this.dispatch_action(
                AppAction::Navigate(Screen::Settings(SettingsTab::LeakPanel)),
                cx,
            );
        },
    );
    let (leak_word, leak_tone, leak_text) = match &app.vm.leak_report {
        Some(r) if r.passed => (
            "No leaks",
            StatusTone::Protected,
            "0 physical-interface leaks · verified this session".to_string(),
        ),
        Some(r) => (
            "Degraded",
            StatusTone::Lockdown,
            format!(
                "Leak / policy degradation detected ({} checks failed)",
                r.results.iter().filter(|x| !x.passed).count()
            ),
        ),
        None => (
            "Not checked",
            StatusTone::Neutral,
            "No leak check run this session".to_string(),
        ),
    };
    let net_word = match net_row.tone {
        StatusTone::Weaker => "Weaker profile",
        StatusTone::Protected => "Strongest",
        StatusTone::Neutral if state.active_profile.is_some() => "Manual",
        _ => "Unresolved",
    };
    let net_col = column()
        .child(ui::section_head(
            palette,
            "ACTIVE NETWORK",
            Some(manage.into_any_element()),
        ))
        .child(ui::value_serif(palette, net_word))
        .child(ui::line(palette, net_row.tone, net_row.text()))
        .child(ui::muted(
            palette,
            "Network names are unverified convenience triggers, never a security boundary.",
        ));
    let leak_col = column()
        .child(ui::section_head(
            palette,
            "VERIFICATION & LEAKS",
            Some(open_leak.into_any_element()),
        ))
        .child(ui::value_serif(palette, leak_word))
        .child(ui::message(palette, leak_tone, leak_text));
    root = root.child(band(palette, net_col, leak_col));

    // ---- Recent events -----------------------------------------------------
    let events: Vec<_> = app
        .vm
        .recent_events
        .iter()
        .filter_map(|e| event_line(e, &app.vm.profiles))
        .take(5)
        .collect();
    let mut ev_sec = div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .gap(px(space::MD))
        .pt(px(space::XL))
        .border_t_1()
        .border_color(Hsla::from(palette.border_subtle))
        .child(ui::section_head(palette, "RECENT EVENTS", None));
    if events.is_empty() {
        ev_sec = ev_sec
            .child(ui::value_serif(palette, "Quiet so far"))
            .child(ui::muted(
                palette,
                "Mode changes, reconnects and verification results appear here.",
            ));
    }
    let n = events.len();
    for (i, (tone, text)) in events.into_iter().enumerate() {
        ev_sec = ev_sec.child(
            div()
                .w_full()
                .min_w_0()
                .py(px(space::SM))
                .when(i + 1 < n, |d| {
                    d.border_b_1()
                        .border_color(Hsla::from(palette.border_subtle))
                })
                .child(ui::message(palette, tone, text)),
        );
    }
    root.child(ev_sec)
        .child(ui::editorial_footer(
            palette,
            "FAIL-CLOSED ROUTING · MODE A–D",
            "LOCAL IPC · NO TELEMETRY",
        ))
        .into_any_element()
}
