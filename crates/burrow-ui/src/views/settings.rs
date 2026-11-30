//! Screen 5: Settings — General (5A), Network Profiles (5B), Split Tunnel
//! (5C), Path Inspector (5D), Leak Panel (5E).

use burrow_core::mode::RoutingMode;
use burrow_core::profile::ProtocolSettings;
use burrow_core::split_tunnel::{PathFlavor, RuleAction};
use burrow_proto::convert::{optional_routing_mode_from_proto, protocol_settings_from_proto};
use burrow_proto::v1;
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, Context, Div, Hsla, IntoElement, ParentElement, PathPromptOptions, SharedString,
    Styled, Window, div, px,
};

use crate::commands::{REASON_D_DEFAULT, UiCommand};
use crate::forms::{
    Availability, ExitPickerPurpose, HOST_PATH_FLAVOR, MAX_RULES, ProfileFormState,
};
use crate::metal_player::MetalObjectKind;
use crate::state::{
    AppAction, RuleFilter, SecuritySummary, SettingsTab, StatusBadge, StatusTone,
    current_network_row, default_settings, device_share_state_label, device_share_tone,
    egress_badge, exit_node_display, identity_badge, profile_mode_badge, protocol_summary,
    rule_action_badge, rule_selector_text, split_tunnel_banner, target_mode,
};
use crate::text::escape_untrusted_text;
use crate::theme::{ThemeMode, ThemePalette, radius, space};
use crate::ui::{self, ButtonKind, TextInput};
use crate::views::{BurrowApp, widgets};

pub fn render(
    app: &mut BurrowApp,
    tab: SettingsTab,
    palette: &ThemePalette,
    summary: &SecuritySummary,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let enabled = summary.mutations_enabled();
    let body = match tab {
        SettingsTab::General => general(app, palette, enabled, window, cx),
        SettingsTab::NetworkProfiles => profiles(app, palette, enabled, window, cx),
        SettingsTab::SplitTunnel => split_tunnel(app, palette, enabled, window, cx),
        SettingsTab::PathInspector => path_inspector(app, palette, window, cx),
        SettingsTab::LeakPanel => leak_panel(app, palette, window, cx),
    };
    ui::page(palette, &format!("SETTINGS · {}", tab.label()))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                .child(ui::label_mono(palette, "SETTINGS"))
                .child(ui::display(palette, tab.label())),
        )
        .children(super::widgets::offline_notice(palette, enabled))
        .child(body)
        .into_any_element()
}

fn settings_update(field: &str, f: impl FnOnce(&mut v1::Settings)) -> UiCommand {
    let mut s = default_settings();
    f(&mut s);
    UiCommand::UpdateSettings {
        settings: s,
        update_mask: vec![field.to_string()],
        confirm_weaker: false,
    }
}

// ---------------------------------------------------------------------------
// 5A General
// ---------------------------------------------------------------------------

fn general(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let settings = app.vm.settings.clone();
    let loaded = settings.is_some();
    let s = settings.unwrap_or_else(default_settings);
    let can = enabled && loaded;
    let default_mode = optional_routing_mode_from_proto(s.default_mode)
        .ok()
        .flatten();
    let current = target_mode(&app.vm.service_state);

    let mut col = div().flex().flex_col().gap(px(space::LG));
    // Offline is already stated once by the page's offline notice.
    if !loaded && enabled {
        col = col.child(ui::message(
            palette,
            StatusTone::Neutral,
            "Settings not reported by burrow-service yet; controls are disabled.",
        ));
    }

    col = col.child(shared_device(app, palette, enabled, window, cx));

    // Routing modes need Burrow's own services.
    if crate::state::unmanaged(&app.vm.service_state) {
        return col
            .child(
                ui::card(palette)
                    .child(ui::label_mono(palette, "INSTALLED APPS"))
                    .child(ui::muted(
                        palette,
                        "Burrow is controlling your installed VPN and mesh apps. Routing modes, \
                         split tunnelling and leak checks are not available, and Burrow does not \
                         verify protection.",
                    )),
            )
            .into_any_element();
    }

    // Current mode (switch now).
    col = col.child(
        ui::card(palette)
            .child(ui::label_mono(palette, "CURRENT MODE"))
            .child(ui::muted(palette, "Switching re-applies and re-verifies policy; traffic stays blocked until verified."))
            .child(widgets::mode_cards(
                "now",
                palette,
                current,
                |_| Availability::Available,
                |m| match m {
                    RoutingMode::C => Some("Shielded underlay. The direct-underlay option needs a service update.".into()),
                    RoutingMode::D => Some("Opens the exit-node picker.".into()),
                    _ => None,
                },
                enabled,
                window,
                cx,
                |this, mode, w, cx| {
                    if mode == RoutingMode::D {
                        this.open_exit_picker(ExitPickerPurpose::EnterModeD, None, w, cx);
                    } else {
                        this.send_command(
                            UiCommand::SetRoutingMode {
                                mode,
                                confirm_weaker: false,
                            },
                            w,
                            cx,
                        );
                    }
                },
            )),
    );

    // Protection defaults.
    let lockdown = s.lockdown_enabled;
    let lockdown_toggle = ui::toggle(
        "set-lockdown",
        "Lockdown",
        lockdown,
        palette,
        can,
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(
                settings_update("lockdown_enabled", |s| s.lockdown_enabled = !lockdown),
                w,
                cx,
            );
        },
    );
    let lan = s.allow_lan;
    let lan_toggle = ui::toggle(
        "set-allow-lan",
        "Allow LAN",
        lan,
        palette,
        can,
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(settings_update("allow_lan", |s| s.allow_lan = !lan), w, cx);
        },
    );
    let ac = s.auto_connect;
    let auto_connect = ui::toggle(
        "set-auto-connect",
        "Connect on start",
        ac,
        palette,
        can,
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(
                settings_update("auto_connect", |s| s.auto_connect = !ac),
                w,
                cx,
            );
        },
    );
    let nt = s.notifications_enabled;
    let notifications = ui::toggle(
        "set-notifications",
        "Notifications",
        nt,
        palette,
        can,
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(
                settings_update("notifications_enabled", |s| s.notifications_enabled = !nt),
                w,
                cx,
            );
        },
    );
    let ps =
        protocol_settings_from_proto(s.protocol.as_ref()).unwrap_or(ProtocolSettings::STRONGEST);
    col = col.child(
        ui::card(palette)
            .child(ui::label_mono(palette, "DEFAULT MODE (USED WHEN CONNECTING)"))
            .child(widgets::mode_cards(
                "default",
                palette,
                default_mode,
                |m| {
                    if m == RoutingMode::D {
                        Availability::Unavailable(REASON_D_DEFAULT)
                    } else {
                        Availability::Available
                    }
                },
                |m| (m == RoutingMode::C).then(|| "Shielded underlay only until the service supports the direct option.".into()),
                can,
                window,
                cx,
                |this, mode, w, cx| {
                    this.send_command(
                        settings_update("default_mode", |s| s.default_mode = v1::RoutingMode::from(mode) as i32),
                        w,
                        cx,
                    );
                },
            ))
            .child(ui::label_mono(palette, "LOCKDOWN & LAN"))
            .child(div().flex().flex_row().flex_wrap().gap(px(space::SM)).child(lockdown_toggle).child(lan_toggle).child(auto_connect).child(notifications))
            .child(ui::muted(palette, "Every mode (A–D) still blocks traffic whenever the tunnel is not verified. Lockdown off only affects the disconnected state. No mode needs lockdown off."))
            .child(ui::muted(palette, "LAN, link-local and multicast access is controlled here, not by split-tunnel rules."))
            .child(ui::label_mono(palette, "DEFAULT PROTOCOL SETTINGS"))
            .child(widgets::protocol_group(
                "default-proto",
                palette,
                ps,
                "Applies in every mode, including D: the VPN tunnel always carries at least the mesh connections.",
                can,
                window,
                cx,
                |this, p, w, cx| {
                    this.send_command(
                        settings_update("protocol", |s| s.protocol = Some(p.into())),
                        w,
                        cx,
                    );
                },
            )),
    );

    // Appearance.
    let mut themes = div().flex().flex_row().gap(px(space::SM));
    for m in [ThemeMode::Dark, ThemeMode::Light, ThemeMode::FollowOs] {
        let sel = app.vm.theme_mode == m;
        themes = themes.child(ui::button(
            SharedString::from(format!("theme-{}", m.label())),
            if sel {
                format!("◉ {}", m.label())
            } else {
                format!("○ {}", m.label())
            },
            palette,
            if sel {
                ButtonKind::Selected
            } else {
                ButtonKind::Secondary
            },
            true,
            window,
            cx,
            move |this, _, _, cx| this.dispatch_action(AppAction::SetThemeMode(m), cx),
        ));
    }
    let rm = ui::toggle(
        "set-reduced-motion",
        "Reduced motion",
        app.vm.reduced_motion,
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| this.dispatch_action(AppAction::ToggleReducedMotion, cx),
    );
    let hc = ui::toggle(
        "set-high-contrast",
        "High-contrast focus ring",
        app.vm.high_contrast_focus,
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| this.dispatch_action(AppAction::ToggleHighContrastFocus, cx),
    );
    col = col.child(
        ui::card(palette)
            .child(ui::label_mono(palette, "APPEARANCE & ACCESSIBILITY"))
            .child(themes)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::SM))
                    .child(rm)
                    .child(hc),
            ),
    );

    // Service & updates.
    let reconnect = ui::button(
        "svc-refresh",
        "Reconnect to service / refresh",
        palette,
        ButtonKind::Secondary,
        true,
        window,
        cx,
        |this, _, w, cx| this.send_command(UiCommand::RefreshAll, w, cx),
    );
    let tunnel_reconnect = ui::button(
        "svc-tunnel-reconnect",
        "Reconnect tunnel",
        palette,
        ButtonKind::Secondary,
        enabled && app.vm.is_connected_or_active(),
        window,
        cx,
        |this, _, w, cx| this.send_command(UiCommand::Reconnect, w, cx),
    );
    let onboarding = ui::button(
        "svc-onboarding",
        "Run onboarding again",
        palette,
        ButtonKind::Secondary,
        true,
        window,
        cx,
        |this, _, _, cx| {
            this.vm.onboarding = Default::default();
            this.dispatch_action(AppAction::Navigate(crate::state::Screen::Onboarding), cx);
        },
    );
    col = col.child(
        ui::card(palette)
            .child(ui::label_mono(palette, "SERVICE & UPDATES"))
            .child(ui::pill(palette, &app.vm.security_summary().health.badge()))
            .child(ui::code(
                palette,
                format!("IPC endpoint: {}", app.ipc.endpoint().display()),
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::SM))
                    .items_center()
                    .child(app.render_metal_object(MetalObjectKind::Seal, 24.0, 0.7, window))
                    .child(ui::line(
                        palette,
                        StatusTone::Neutral,
                        "? Update signature status: not reported by this service version",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::SM))
                    .child(reconnect)
                    .child(tunnel_reconnect)
                    .child(onboarding),
            ),
    );

    // Diagnostics.
    let d = app.vm.diagnostics.clone();
    let ip = ui::checkbox(
        "diag-ip",
        d.include_ip_addresses,
        "Include IP addresses",
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| {
            this.vm.diagnostics.include_ip_addresses = !this.vm.diagnostics.include_ip_addresses;
            cx.notify();
        },
    );
    let ssid = ui::checkbox(
        "diag-ssid",
        d.include_ssids,
        "Include Wi-Fi network names (SSIDs)",
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| {
            this.vm.diagnostics.include_ssids = !this.vm.diagnostics.include_ssids;
            cx.notify();
        },
    );
    let host = ui::checkbox(
        "diag-host",
        d.include_hostnames,
        "Include hostnames / peer names",
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| {
            this.vm.diagnostics.include_hostnames = !this.vm.diagnostics.include_hostnames;
            cx.notify();
        },
    );
    let export = ui::button(
        "diag-export",
        "Export Redacted Bundle…",
        palette,
        ButtonKind::Secondary,
        app.vm.security_summary().health == crate::state::ServiceHealth::Live,
        window,
        cx,
        |this, _, w, cx| {
            let d = &this.vm.diagnostics;
            let cmd = UiCommand::ExportDiagnostics {
                include_ip_addresses: d.include_ip_addresses,
                include_ssids: d.include_ssids,
                include_hostnames: d.include_hostnames,
            };
            this.send_command(cmd, w, cx);
        },
    );
    col.child(
        ui::card(palette)
            .child(ui::label_mono(palette, "DIAGNOSTICS EXPORT"))
            .child(ui::muted(palette, "The bundle contains redacted service logs and a route/firewall snapshot. Private keys, account numbers, auth keys and tokens are always removed. IP addresses, network names and hostnames are masked unless you opt in below."))
            .child(ip)
            .child(ssid)
            .child(host)
            .child(export)
            .when(d.last_bytes > 0, |c| {
                c.child(ui::message(
                    palette,
                    StatusTone::Info,
                    format!(
                        "Last bundle: {} bytes · {} redactions · disclosed: {}{}",
                        d.last_bytes,
                        d.last_redactions,
                        if d.last_disclosed_categories.is_empty() {
                            "nothing beyond defaults".to_string()
                        } else {
                            d.last_disclosed_categories
                                .iter()
                                .map(|c| escape_untrusted_text(c))
                                .collect::<Vec<_>>()
                                .join(", ")
                        },
                        d.last_saved_path
                            .as_ref()
                            .map(|p| format!(" · saved to {p}"))
                            .unwrap_or_default()
                    ),
                ))
            }),
    )
    .into_any_element()
}

/// "Shared device" card (dual-boot device share, `dual-boot-device.md` §9).
/// Shows the device name, never its id; account numbers are never handled
/// here (adopting from the installed app is the only adopt path in the UI).
fn shared_device(
    app: &BurrowApp,
    palette: &ThemePalette,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> Div {
    let mut card = ui::card(palette).child(ui::label_mono(palette, "SHARED DEVICE"));
    let Some(ds) = app.vm.device_share.clone() else {
        return card.child(ui::muted(
            palette,
            "Shared device status not reported by burrow-service.",
        ));
    };
    let state = v1::DeviceShareState::try_from(ds.state).unwrap_or_default();
    let shared = !matches!(
        state,
        v1::DeviceShareState::NotShared | v1::DeviceShareState::Unspecified
    );
    let badge = StatusBadge::new(
        "■",
        device_share_state_label(ds.state),
        device_share_tone(ds.state),
    );
    card = card.child(widgets::badge(palette, &badge));
    let name = escape_untrusted_text(ds.device_name.trim());
    if shared && !name.is_empty() {
        card = card.child(ui::muted(palette, format!("Device: {name}")));
    }
    if shared {
        card = card.child(ui::muted(
            palette,
            if ds.lease {
                "Held as a lease: Burrow takes the device before every connect."
            } else {
                "Held permanently by this system."
            },
        ));
        card = card.child(ui::muted(
            palette,
            format!(
                "Takeovers while connected (last 24 h): {}",
                ds.recent_takeovers
            ),
        ));
    }
    let guidance = ds.guidance.trim();
    if !guidance.is_empty() {
        card = card.child(ui::message(
            palette,
            device_share_tone(ds.state),
            escape_untrusted_text(guidance),
        ));
    }

    let mut actions = div().flex().flex_row().flex_wrap().gap(px(space::SM));
    actions = actions.child(ui::button(
        "device-adopt",
        "Use the installed Mullvad app's device", // ui-names-provider: device-share policy wording
        palette,
        ButtonKind::Secondary,
        enabled,
        window,
        cx,
        |this, _, w, cx| {
            this.send_command(
                UiCommand::AdoptInstalledDevice {
                    acknowledged: false,
                },
                w,
                cx,
            );
        },
    ));
    if state == v1::DeviceShareState::Stale {
        let (id, nm) = (ds.device_id.clone(), ds.device_name.clone());
        actions = actions.child(ui::button(
            "device-takeover",
            "Take over…",
            palette,
            ButtonKind::Secondary,
            enabled,
            window,
            cx,
            move |this, _, w, cx| {
                let cmd = UiCommand::TakeoverDeviceShare {
                    expected_device_id: id.clone(),
                    device_name: nm.clone(),
                    acknowledged: false,
                };
                this.send_command(cmd, w, cx);
            },
        ));
    }
    if shared {
        let (id, nm) = (ds.device_id.clone(), ds.device_name.clone());
        actions = actions.child(ui::button(
            "device-leave",
            "Leave…",
            palette,
            ButtonKind::Ghost,
            enabled,
            window,
            cx,
            move |this, _, w, cx| {
                let cmd = UiCommand::LeaveDeviceShare {
                    expected_device_id: id.clone(),
                    device_name: nm.clone(),
                    acknowledged: false,
                };
                this.send_command(cmd, w, cx);
            },
        ));
    }
    card.child(actions)
}

// ---------------------------------------------------------------------------
// 5B Network profiles
// ---------------------------------------------------------------------------

fn profiles(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let weaker_n = app.vm.weaker_profile_count();
    let c_n = app.vm.mode_c_profile_count();
    let mut notice = div().flex().flex_col().gap(px(space::SM)).child(
        ui::strip_text(palette, StatusTone::Info, SharedString::from(
            "ℹ SSIDs are not a security boundary. Anyone nearby can broadcast any network name, so a profile is a convenience trigger only. Unknown, ambiguous or unmatched networks always use Mode A (Shielded mesh) with the strongest protocol settings. Profiles cannot change the lockdown setting.",
        )),
    );
    if weaker_n > 0 {
        notice = notice.child(ui::line(
            palette,
            StatusTone::Weaker,
            format!("▲ {weaker_n} profile(s) can switch this device into a weaker mode when their SSID is seen."),
        ));
    }
    if c_n > 0 {
        notice = notice.child(ui::line(
            palette,
            StatusTone::Info,
            format!(
                "ℹ {c_n} profile(s) make this device a tailnet exit node when their SSID is seen."
            ),
        ));
    }

    let (row, offers_save) = current_network_row(&app.vm.service_state);
    let _ = offers_save;
    let current = ui::card(palette)
        .child(ui::label_mono(palette, "CURRENT NETWORK"))
        .child(ui::line(palette, row.tone, row.text()))
        .child(ui::muted(
            palette,
            "The observed SSID and why a matching profile was not applied are not reported yet (§C2).",
        ));

    let settings = app.vm.settings.clone();
    let auto = settings
        .as_ref()
        .is_some_and(|s| s.auto_apply_network_profiles);
    let auto_toggle = ui::toggle(
        "profiles-auto-apply",
        "Automatically apply saved profiles when the network changes",
        auto,
        palette,
        enabled && settings.is_some(),
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(
                settings_update("auto_apply_network_profiles", |s| {
                    s.auto_apply_network_profiles = !auto;
                }),
                w,
                cx,
            );
        },
    );
    let add = ui::button(
        "profiles-add",
        "+ Add network profile (Ctrl+N)",
        palette,
        ButtonKind::Primary,
        enabled,
        window,
        cx,
        |this, _, w, cx| this.open_profile_form(ProfileFormState::new_profile(None), w, cx),
    );
    let controls = ui::card(palette)
        .flex_row()
        .justify_between()
        .items_center()
        .child(auto_toggle)
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::ROW_GAP))
                .items_center()
                .child(ui::muted(
                    palette,
                    format!("{} profiles", app.vm.profiles.len()),
                ))
                .child(add),
        );

    let active_id = app
        .vm
        .service_state
        .active_profile
        .as_ref()
        .filter(|a| a.source == v1::ProfileSource::NetworkProfile as i32)
        .map(|a| a.profile_id.clone());
    let mut list: Vec<v1::NetworkProfile> = app.vm.profiles.clone();
    list.sort_by(|a, b| {
        let aa = Some(&a.id) == active_id.as_ref();
        let bb = Some(&b.id) == active_id.as_ref();
        bb.cmp(&aa).then_with(|| a.name.cmp(&b.name))
    });

    let mut rows = div().flex().flex_col().gap(px(space::SM));
    if list.is_empty() {
        rows = rows
            .child(ui::display(palette, "No saved networks"))
            .child(ui::muted(palette, "Every network uses Mode A (Shielded mesh). Add a profile only to change protocol settings or mode for a specific Wi-Fi network."));
    }
    for p in list {
        let badge = profile_mode_badge(&p);
        let weaker = badge.tone == StatusTone::Weaker;
        let is_active = Some(&p.id) == active_id.as_ref();
        let mode = optional_routing_mode_from_proto(p.mode).ok().flatten();
        let below = crate::state::protocol_below_default(p.protocol.as_ref());
        let pe = p.clone();
        let edit = ui::button(
            SharedString::from(format!("prof-edit-{}", p.id)),
            "Edit",
            palette,
            ButtonKind::Secondary,
            enabled,
            window,
            cx,
            move |this, _, w, cx| this.open_profile_form(ProfileFormState::edit(&pe), w, cx),
        );
        let id = p.id.clone();
        let del = ui::button(
            SharedString::from(format!("prof-del-{}", p.id)),
            "Delete",
            palette,
            ButtonKind::Secondary,
            enabled,
            window,
            cx,
            move |this, _, w, cx| {
                this.open_modal_focus("delete-cancel", w, cx);
                this.dispatch_action(AppAction::AskDeleteProfile(id.clone()), cx);
            },
        );
        rows = rows.child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .items_center()
                .py(px(space::MD))
                .border_b_1()
                .border_color(Hsla::from(if weaker {
                    palette.status_weaker_border
                } else {
                    palette.border_subtle
                }))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(space::XS))
                        .min_w_0()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(space::SM))
                                .items_center()
                                .child(ui::heading(palette, escape_untrusted_text(&p.name)))
                                .when(is_active, |d| {
                                    d.child(ui::pill(palette, &StatusBadge::new("●", "ACTIVE NOW", StatusTone::Info)))
                                }),
                        )
                        .child(ui::code(palette, format!("SSID {}", escape_untrusted_text(&p.ssid))))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap(px(space::SM))
                                .child(ui::pill(palette, &badge))
                                .when(mode == Some(RoutingMode::C), |d| {
                                    d.child(ui::pill(palette, &StatusBadge::new("⬢", "ADVERTISES THIS DEVICE AS EXIT NODE", StatusTone::Info)))
                                })
                                .when(mode == Some(RoutingMode::D), |d| {
                                    d.child(ui::pill(palette, &StatusBadge::new("ℹ", "USES THE CURRENT TAILNET EXIT NODE — BLOCKS IF NONE IS SELECTED", StatusTone::Info)))
                                })
                                .when(below, |d| {
                                    d.child(ui::pill(palette, &StatusBadge::new("ℹ", "BELOW DEFAULT STRENGTH", StatusTone::Info)))
                                }),
                        )
                        .child(ui::label_mono(palette, protocol_summary(p.protocol.as_ref())))
                        .child(ui::label_mono(
                            palette,
                            if p.auto_apply {
                                "AUTO-APPLY ON"
                            } else {
                                "AUTO-APPLY OFF — never applied automatically"
                            },
                        )),
                )
                .child(div().flex().flex_row().gap(px(space::SM)).child(edit).child(del)),
        );
    }

    div()
        .flex()
        .flex_col()
        .gap(px(space::LG))
        .child(notice)
        .child(current)
        .child(controls)
        .child(rows)
        .into_any_element()
}

// ---------------------------------------------------------------------------
// 5C Split tunnel
// ---------------------------------------------------------------------------

const PROTECTED: &[&str] = &[
    "burrow-service",
    "burrow",
    "burrow-ui",
    "burrow-daemon",
    "burrow-vpn-daemon",
    "VPN daemon + CLI",
    "mesh daemon + CLI",
];

fn split_tunnel(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let banner = split_tunnel_banner(&app.vm.service_state, &app.vm.tailnet_peers);
    let mut col = div()
        .flex()
        .flex_col()
        .gap(px(space::LG))
        .child(ui::strip_text(palette, banner.tone, banner.text()));

    // Semantics.
    let steps = [
        "Policy not active → Blocked.",
        "Tailnet destination (100.64.0.0/10, fd7a:115c:a1e0::/48) while the mesh daemon runs → Tailnet.",
        "Protected component → user rules never apply. Mesh daemon underlay: VPN tunnel in A, D and shielded C; direct in B and direct-underlay C (Burrow's own system exclusion, never a user rule). Other protected components: always the VPN tunnel.",
        "Mode D → Tailnet (internet traffic goes to the selected exit node; rules ignored).",
        "Any matching Include → VPN tunnel.",
        "Any matching, non-suspended Exclude → Direct.",
        "Otherwise → VPN tunnel.",
    ];
    let mut order = div().flex().flex_col().gap(px(space::XXS));
    for (i, s) in steps.iter().enumerate() {
        order = order.child(ui::muted(palette, format!("{}. {s}", i + 1)));
    }
    col = col.child(
        div()
            .flex()
            .flex_col()
            .gap(px(space::SM))
            .p(px(space::CARD_PADDING))
            .rounded(px(radius::MD))
            .bg(Hsla::from(palette.bg_elevated))
            .border_1()
            .border_color(Hsla::from(palette.border_default))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::LG))
                    .child(
                        div().flex_1().flex().flex_col().gap(px(space::XS))
                            .child(ui::label_mono(palette, "⇢ EXCLUDE · BYPASS TUNNEL"))
                            .child(ui::muted(palette, "In Modes A–C, matching traffic leaves through the physical interface and reveals your real IP to the destination. Mode D ignores exclusions.")),
                    )
                    .child(
                        div().flex_1().flex().flex_col().gap(px(space::XS))
                            .child(ui::label_mono(palette, "⛨ INCLUDE · FORCE TUNNEL"))
                            .child(ui::muted(palette, "Matching traffic always uses the VPN tunnel. Include always beats Exclude, regardless of how specific either rule is.")),
                    ),
            )
            .child(ui::muted(palette, "No matching rule → VPN tunnel. · A rule with both a path and an IP/CIDR matches only when both match. · Rule order does not matter. · LAN access is set in Settings → General → Allow LAN."))
            .child(ui::label_mono(palette, "EVALUATION ORDER"))
            .child(order)
            .child(ui::muted(palette, "Traffic from an unidentified program only matches IP/CIDR-only rules.")),
    );

    // Protected components.
    let mut chips = div().flex().flex_row().flex_wrap().gap(px(space::SM));
    for p in PROTECTED {
        chips = chips.child(
            ui::code(palette, *p)
                .px(px(space::SM))
                .rounded(px(radius::XS))
                .bg(Hsla::from(palette.bg_elevated)),
        );
    }
    col = col.child(
        ui::strip(palette, StatusTone::Protected)
            .flex_col()
            .items_start()
            .child("◆ PROTECTED — CANNOT BE USED IN ANY RULE")
            .child(chips)
            .child(ui::muted(palette, "Matched by file name in any folder (copies and renames are refused too). IP/CIDR exclusions are enforced with a carve-out so these components never bypass the tunnel.")),
    );

    // Builder.
    let b = app.vm.rule_builder.clone();
    let mut actions = div().flex().flex_row().gap(px(space::SM));
    for (action, label) in [
        (RuleAction::Exclude, "⇢ Exclude (bypass)"),
        (RuleAction::Include, "⛨ Include (force tunnel)"),
    ] {
        let sel = b.action == Some(action);
        actions = actions.child(ui::button(
            SharedString::from(format!("rule-action-{label}")),
            if sel {
                format!("◉ {label}")
            } else {
                format!("○ {label}")
            },
            palette,
            if sel {
                ButtonKind::Selected
            } else {
                ButtonKind::Secondary
            },
            true,
            window,
            cx,
            move |this, _, _, cx| {
                this.vm.rule_builder.action = Some(action);
                this.vm.rule_builder.error = None;
                cx.notify();
            },
        ));
    }
    let browse = ui::button(
        "rule-browse",
        "Browse…",
        palette,
        ButtonKind::Secondary,
        true,
        window,
        cx,
        |_, _, w, cx| {
            let rx = cx.prompt_for_paths(PathPromptOptions {
                files: true,
                directories: false,
                multiple: false,
                prompt: Some("Choose program".into()),
            });
            cx.spawn_in(w, async move |this, cx| {
                if let Ok(Ok(Some(paths))) = rx.await
                    && let Some(path) = paths.into_iter().next()
                {
                    let s = path.display().to_string();
                    let _ = this.update_in(cx, |app, window, cx| {
                        app.inputs
                            .rule_path
                            .update(cx, |st, cx| st.set_value(s.clone(), window, cx));
                        app.vm.rule_builder.path = s;
                        cx.notify();
                    });
                }
            })
            .detach();
        },
    );
    let flavor_tag = match HOST_PATH_FLAVOR {
        PathFlavor::Windows => "WINDOWS PATH",
        PathFlavor::Unix => "UNIX PATH",
    };
    let existing: Vec<v1::SplitTunnelRule> = app.vm.split_rules.clone();
    let editing = b.editing_id.clone();
    let submit = ui::button(
        "rule-submit",
        if editing.is_some() {
            "Validate & Save"
        } else {
            "Validate & Add"
        },
        palette,
        ButtonKind::Primary,
        enabled && b.can_submit(),
        window,
        cx,
        move |this, _, w, cx| match this.vm.rule_builder.validate() {
            Ok(rule) => {
                let replace = this.vm.rule_builder.editing_id.clone();
                let others: Vec<_> = existing
                    .iter()
                    .filter(|r| Some(&r.id) != replace.as_ref())
                    .cloned()
                    .collect();
                this.send_command(
                    UiCommand::SaveSplitTunnelRule {
                        replace_rule_id: replace,
                        rule,
                        existing: others,
                    },
                    w,
                    cx,
                );
            }
            Err(_) => cx.notify(),
        },
    );
    let cancel_edit = editing.as_ref().map(|_| {
        ui::button(
            "rule-cancel-edit",
            "Cancel edit",
            palette,
            ButtonKind::Secondary,
            true,
            window,
            cx,
            |this, w, win, cx| {
                let _ = w;
                this.vm.rule_builder = Default::default();
                for e in [
                    this.inputs.rule_path.clone(),
                    this.inputs.rule_cidr.clone(),
                    this.inputs.rule_label.clone(),
                ] {
                    e.update(cx, |s, cx| s.set_value("", win, cx));
                }
                cx.notify();
            },
        )
    });

    let mut builder = ui::card(palette)
        .child(ui::label_mono(palette, if editing.is_some() { "EDIT RULE (CREATES A NEW RULE IDENTITY)" } else { "ADD RULE" }))
        .child(actions)
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::ROW_GAP))
                .items_end()
                .child(div().flex_1().child(ui::field(
                    palette,
                    &format!("Program path · {flavor_tag}"),
                    div().flex().flex_row().gap(px(space::SM)).child(div().flex_1().font_family(ui::MONO_FAMILY).child(TextInput::new(&app.inputs.rule_path))).child(browse),
                    b.canonical_path_preview().map(|c| format!("Canonical: {c}")),
                    None,
                )))
                .child(ui::label_mono(palette, if b.has_path() && b.has_cidr() { "AND" } else { "" }))
                .child(div().flex_1().child(ui::field(
                    palette,
                    "IP / CIDR",
                    div().font_family(ui::MONO_FAMILY).child(TextInput::new(&app.inputs.rule_cidr)),
                    (b.action == Some(RuleAction::Exclude)).then(|| "Exclusions need at least /8 (IPv4) or /16 (IPv6) and cannot touch reserved, tailnet or VPN-internal ranges.".to_string()),
                    None,
                ))),
        )
        .child(ui::field(
            palette,
            "Label",
            TextInput::new(&app.inputs.rule_label),
            Some(format!("{} / {}", b.label.chars().count(), crate::forms::MAX_RULE_LABEL)),
            None,
        ))
        .when_some(b.consequence_preview(), |d, c| d.child(ui::message(palette, StatusTone::Weaker, c)))
        .when_some(b.error.clone(), |d, e| d.child(ui::message(palette, StatusTone::Lockdown, e)))
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::SM))
                .items_center()
                .child(submit)
                .children(cancel_edit)
                .child(ui::muted(palette, format!("{} / {MAX_RULES} rules", app.vm.split_rules.len()))),
        )
        .child(ui::muted(palette, "Saving re-applies and re-verifies the firewall policy. Tailnet connectivity pauses briefly; traffic stays blocked until verification passes."));
    if b.action.is_none() {
        builder = builder.child(ui::muted(
            palette,
            "Choose Exclude or Include to enable Validate.",
        ));
    }
    for (i, f) in app.vm.rule_findings.iter().enumerate() {
        let (tone, glyph) = match v1::Severity::try_from(f.severity) {
            Ok(v1::Severity::Error) => (StatusTone::Lockdown, "■"),
            Ok(v1::Severity::Warning) => (StatusTone::Weaker, "▲"),
            _ => (StatusTone::Info, "ℹ"),
        };
        let _ = i;
        builder = builder.child(div().child(ui::line(
            palette,
            tone,
            format!(
                "{glyph} {} — {}{}",
                escape_untrusted_text(&f.code).to_uppercase(),
                escape_untrusted_text(&f.message),
                if f.rule_ids.is_empty() {
                    String::new()
                } else {
                    format!(" (rules: {})", f.rule_ids.join(", "))
                }
            ),
        )));
    }
    col = col.child(builder);

    // Rules table.
    let mut filters = div().flex().flex_row().gap(px(space::SM));
    for (f, label) in [
        (RuleFilter::All, "All"),
        (RuleFilter::Exclude, "Exclude"),
        (RuleFilter::Include, "Include"),
        (RuleFilter::Suspended, "Suspended"),
    ] {
        filters = filters.child(ui::button(
            SharedString::from(format!("rule-filter-{label}")),
            label,
            palette,
            if app.vm.rule_filter == f {
                ButtonKind::Selected
            } else {
                ButtonKind::Secondary
            },
            true,
            window,
            cx,
            move |this, _, _, cx| this.dispatch_action(AppAction::SetRuleFilter(f), cx),
        ));
    }
    let q = app.vm.search_query.to_lowercase();
    let rules: Vec<_> = app
        .vm
        .split_rules
        .iter()
        .filter(|r| match app.vm.rule_filter {
            RuleFilter::All => true,
            RuleFilter::Exclude => r.action == v1::SplitTunnelAction::Exclude as i32,
            RuleFilter::Include => r.action == v1::SplitTunnelAction::Include as i32,
            RuleFilter::Suspended => r.suspended,
        })
        .filter(|r| {
            q.is_empty()
                || rule_selector_text(r).to_lowercase().contains(&q)
                || r.label.to_lowercase().contains(&q)
        })
        .cloned()
        .collect();
    let mut table = ui::card(palette)
        .child(ui::label_mono(palette, "ACTIVE RULES"))
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::MD))
                .items_center()
                .child(div().flex_1().child(TextInput::new(&app.inputs.search)))
                .child(filters),
        );
    if rules.is_empty() {
        table = table.child(ui::muted(
            palette,
            "No rules. Everything uses the VPN tunnel.",
        ));
    }
    for r in rules {
        let exclude = r.action == v1::SplitTunnelAction::Exclude as i32;
        let suspended_exclude = r.suspended && exclude;
        let cause = app.vm.suspension_causes.get(&r.id).map(String::as_str);
        let idb = identity_badge(&r, cause);
        let re = r.clone();
        let edit = ui::button(
            SharedString::from(format!("rule-edit-{}", r.id)),
            "Edit",
            palette,
            ButtonKind::Secondary,
            enabled && !suspended_exclude,
            window,
            cx,
            move |this, _, w, cx| this.edit_rule(&re, w, cx),
        );
        let rid = r.id.clone();
        let del = ui::button(
            SharedString::from(format!("rule-del-{}", r.id)),
            "Delete",
            palette,
            ButtonKind::Secondary,
            enabled,
            window,
            cx,
            move |this, _, w, cx| {
                this.send_command(
                    UiCommand::DeleteSplitTunnelRule {
                        rule_id: rid.clone(),
                    },
                    w,
                    cx,
                );
            },
        );
        let rrid = r.id.clone();
        let review = r.suspended.then(|| {
            ui::button(
                SharedString::from(format!("rule-review-{}", r.id)),
                "Review…",
                palette,
                ButtonKind::Secondary,
                true,
                window,
                cx,
                move |this, _, w, cx| {
                    this.open_modal_focus("review-cancel", w, cx);
                    this.dispatch_action(AppAction::OpenRuleReview(rrid.clone()), cx);
                },
            )
        });
        let row_findings: Vec<_> = app
            .vm
            .rule_findings
            .iter()
            .filter(|f| f.rule_ids.iter().any(|id| id == &r.id))
            .map(|f| {
                format!(
                    "{} — {}",
                    escape_untrusted_text(&f.code),
                    escape_untrusted_text(&f.message)
                )
            })
            .collect();
        table = table.child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .items_center()
                .gap(px(space::MD))
                .py(px(space::MD))
                .border_b_1()
                .border_color(Hsla::from(palette.border_subtle))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(space::XS))
                        .min_w_0()
                        .child(div().flex().flex_row().gap(px(space::SM)).items_center().child(ui::pill(palette, &rule_action_badge(&r))).child(ui::code(palette, rule_selector_text(&r))))
                        .when(!r.label.is_empty(), |d| d.child(ui::muted(palette, escape_untrusted_text(&r.label))))
                        .child(ui::pill(palette, &idb))
                        .children(row_findings.into_iter().map(|t| ui::message(palette, StatusTone::Info, t)))
                        .when(suspended_exclude, |d| d.child(ui::muted(palette, "Edit is disabled for paused exclusions so a replaced program cannot be re-bound silently (§C5)."))),
                )
                .child(div().flex().flex_row().gap(px(space::SM)).children(review).child(edit).child(del)),
        );
    }
    col = col.child(table);

    // Test a flow.
    col.child(flow_query(app, palette, "split", window, cx))
        .into_any_element()
}

fn flow_query(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    id: &'static str,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let live = app.vm.security_summary().health == crate::state::ServiceHealth::Live;
    let run = ui::button(
        SharedString::from(format!("{id}-inspect")),
        "Inspect path",
        palette,
        ButtonKind::Primary,
        live && !app.vm.inspect_ip_input.trim().is_empty(),
        window,
        cx,
        |this, _, w, cx| {
            let dest = this.vm.inspect_ip_input.trim().to_string();
            let exec = this.vm.inspect_exec_input.trim();
            let executable = (!exec.is_empty()).then(|| v1::ExecutableSelector {
                path: exec.to_string(),
                flavor: match HOST_PATH_FLAVOR {
                    PathFlavor::Windows => v1::PathFlavor::Windows as i32,
                    PathFlavor::Unix => v1::PathFlavor::Unix as i32,
                },
            });
            this.send_command(
                UiCommand::InspectPath {
                    destination_ip: dest,
                    executable,
                },
                w,
                cx,
            );
        },
    );
    let mut card = ui::card(palette)
        .child(ui::label_mono(palette, "TEST A FLOW"))
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::ROW_GAP))
                .items_end()
                .child(
                    div()
                        .flex_1()
                        .font_family(ui::MONO_FAMILY)
                        .child(TextInput::new(&app.inputs.inspect_ip)),
                )
                .child(
                    div()
                        .flex_1()
                        .font_family(ui::MONO_FAMILY)
                        .child(TextInput::new(&app.inputs.inspect_path)),
                )
                .child(run),
        );
    if let Some(insp) = &app.vm.path_inspection {
        let mode = optional_routing_mode_from_proto(insp.mode).ok().flatten();
        let exit = exit_node_display(&app.vm.service_state, &app.vm.tailnet_peers);
        let verdict = egress_badge(insp.egress, mode, exit.as_deref());
        card = card
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::SM))
                    .items_center()
                    .child(ui::pill(palette, &verdict))
                    .child(ui::muted(
                        palette,
                        format!("Mode {}", mode.map_or("?", RoutingMode::as_str)),
                    ))
                    .when(!insp.matched_rule_id.is_empty(), |d| {
                        d.child(ui::code(
                            palette,
                            format!(
                                "Matched rule {}",
                                escape_untrusted_text(&insp.matched_rule_id)
                            ),
                        ))
                    }),
            )
            .children(insp.explanation.iter().enumerate().map(|(i, s)| {
                ui::muted(palette, format!("{}. {}", i + 1, escape_untrusted_text(s)))
            }));
    }
    card.into_any_element()
}

// ---------------------------------------------------------------------------
// 5D Path inspector
// ---------------------------------------------------------------------------

fn path_inspector(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(px(space::MD))
        .child(flow_query(app, palette, "inspector", window, cx))
        .child(
            ui::card(palette)
                .child(ui::label_mono(palette, "ROUTE & PERMIT TABLE"))
                .child(ui::message(
                    palette,
                    StatusTone::Neutral,
                    "A live route/permit snapshot is not exposed by this service version (deviations.md §C12). Use the flow query above, or the redacted diagnostics bundle.",
                )),
        )
        .into_any_element()
}

// ---------------------------------------------------------------------------
// 5E Leak panel
// ---------------------------------------------------------------------------

fn leak_panel(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let mode = target_mode(&app.vm.service_state);
    let exit = exit_node_display(&app.vm.service_state, &app.vm.tailnet_peers);
    let summary = app.vm.security_summary();
    let banner = match &app.vm.leak_report {
        Some(r) if r.passed => {
            let mut t = format!(
                "● NO LEAKS DETECTED — MODE {} VERIFIED",
                mode.map_or("?", RoutingMode::as_str)
            );
            match (mode, summary.underlay) {
                (Some(RoutingMode::B), _)
                | (Some(RoutingMode::C), crate::state::MeshUnderlay::Direct) => {
                    t.push_str(
                        " · ▲ by design, this mode sends the mesh daemon's underlay directly",
                    );
                }
                (Some(RoutingMode::D), _) => t.push_str(&format!(
                    " · ℹ internet traffic exits via tailnet node ‹{}› (inside the VPN tunnel)",
                    exit.unwrap_or_else(|| "none".into())
                )),
                _ => {}
            }
            (StatusTone::Protected, t)
        }
        Some(_) => (
            StatusTone::Lockdown,
            "■ LEAK / POLICY DEGRADATION DETECTED".to_string(),
        ),
        None => (
            StatusTone::Neutral,
            "○ No verification run this session".to_string(),
        ),
    };
    let run = ui::button(
        "leak-run",
        "Run Verification Check",
        palette,
        ButtonKind::Primary,
        summary.health == crate::state::ServiceHealth::Live,
        window,
        cx,
        |this, _, w, cx| this.send_command(UiCommand::RunLeakCheck, w, cx),
    );
    let mut grid = ui::card(palette).child(ui::label_mono(palette, "CHECKS"));
    match &app.vm.leak_report {
        None => {
            grid = grid
                .child(ui::muted(palette, "1. Physical-interface underlay — only WireGuard to the VPN relay crosses the physical NIC (B / direct-underlay C: the mesh daemon's underlay is the one allowed exception)."))
                .child(ui::muted(palette, "2. Firewall & kill-switch enforcement — drop rules active and verified before the mesh daemon runs, in every mode."))
                .child(ui::muted(palette, "3. DNS — no query leaves through the physical interface. Mode D's resolver path is an open decision (§C8); only the physical-interface result is shown."))
                .child(ui::muted(palette, "4. IPv6 & split-tunnel guard — IPv6 tunneled or blocked, protected components not exempted, paused exclusions tunneled."));
        }
        Some(r) => {
            for res in &r.results {
                let b = if res.passed {
                    StatusBadge::new("●", "PASS", StatusTone::Protected)
                } else {
                    StatusBadge::new("■", "FAIL", StatusTone::Lockdown)
                };
                grid = grid.child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .items_center()
                        .gap(px(space::MD))
                        .p(px(space::MD))
                        .rounded(px(radius::MD))
                        .bg(Hsla::from(palette.bg_elevated))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .min_w_0()
                                .child(ui::body(palette, escape_untrusted_text(&res.check)))
                                .child(ui::muted(palette, escape_untrusted_text(&res.detail))),
                        )
                        .child(ui::pill(palette, &b)),
                );
            }
        }
    }
    div()
        .flex()
        .flex_col()
        .gap(px(space::LG))
        .child(
            ui::strip(palette, banner.0)
                .child(div().flex_1().min_w_0().child(SharedString::from(banner.1)))
                .child(run),
        )
        .child(grid)
        .into_any_element()
}
