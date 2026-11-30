//! Modals: `ConfirmWeakerDialog` (§5.3), `ExitNodePicker` (§5.7), the
//! network-profile form (§5B.5), profile delete (§5B.6), suspended-rule
//! review (§5C.5) and keyboard help. Only the topmost modal is rendered;
//! initial focus goes to the safest control and `Esc` = Cancel.

use burrow_core::mode::RoutingMode;
use burrow_proto::v1;
use gpui::{
    AnyElement, Context, IntoElement, ParentElement, SharedString, Styled, Window, div, px,
};

use crate::commands::{REASON_C_DIRECT, UiCommand};
use crate::forms::{ExitPickerPurpose, WeakerGate, c_direct_underlay_availability};
use crate::state::{AppAction, StatusTone};
use crate::text::escape_untrusted_text;
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind, TextInput};
use crate::views::BurrowApp;
use crate::views::widgets;

pub fn render_topmost(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> Option<AnyElement> {
    let vm = &app.vm;
    if vm.confirm_dialog.is_some() {
        Some(confirm(app, palette, window, cx))
    } else if vm.exit_picker.is_some() {
        Some(exit_picker(app, palette, window, cx))
    } else if vm.delete_profile.is_some() {
        Some(delete_profile(app, palette, window, cx))
    } else if vm.review_rule.is_some() {
        Some(rule_review(app, palette, window, cx))
    } else if vm.profile_form.is_some() {
        Some(profile_form(app, palette, window, cx))
    } else if vm.shortcuts_help_open {
        Some(shortcuts(palette, window, cx))
    } else {
        None
    }
}

fn cancel_button(
    id: &'static str,
    close: AppAction,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    ui::button(
        id,
        "Cancel",
        palette,
        ButtonKind::Secondary,
        true,
        window,
        cx,
        move |this, _, w, cx| this.close_modal(close.clone(), w, cx),
    )
    .into_any_element()
}

fn footer(palette: &ThemePalette, hint: Option<&str>, buttons: Vec<AnyElement>) -> AnyElement {
    ui::modal_footer(
        palette,
        hint.map(|h| SharedString::from(h.to_string())),
        buttons,
    )
}

fn confirm(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let Some(d) = app.vm.confirm_dialog.clone() else {
        return div().into_any_element();
    };
    let ack = ui::checkbox(
        "confirm-ack",
        d.acknowledged,
        d.checkbox_label.clone(),
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| this.dispatch_action(AppAction::ToggleConfirmAcknowledged, cx),
    );
    let cancel = cancel_button(
        "confirm-cancel",
        AppAction::CancelConfirmDialog,
        palette,
        window,
        cx,
    );
    let ok = ui::button(
        "confirm-accept",
        "Confirm",
        palette,
        ButtonKind::Weaker,
        d.acknowledged,
        window,
        cx,
        |this, _, w, cx| this.confirm_dialog(w, cx),
    );
    ui::modal(
        palette,
        460.0,
        StatusTone::Weaker,
        format!("▲ {}", d.title),
        vec![
            ui::body(palette, d.body).into_any_element(),
            ack.into_any_element(),
            footer(
                palette,
                (!d.acknowledged).then_some("Check the box to enable Confirm."),
                vec![cancel, ok.into_any_element()],
            ),
        ],
    )
    .into_any_element()
}

/// Picker row text. Host name and OS both come from the tailnet: escaped.
fn exit_peer_label(peer: &v1::TailnetPeer, selected: bool) -> String {
    format!(
        "{} {} · {} · {}",
        if selected { "◉" } else { "○" },
        escape_untrusted_text(&peer.hostname),
        if peer.os.is_empty() {
            "?".to_string()
        } else {
            escape_untrusted_text(&peer.os)
        },
        if peer.online {
            "● online"
        } else {
            "○ offline"
        }
    )
}

fn exit_picker(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let Some(p) = app.vm.exit_picker.clone() else {
        return div().into_any_element();
    };
    let peers = app.vm.tailnet_peers.clone();
    let exit_peers: Vec<_> = peers
        .iter()
        .filter(|x| x.exit_node_option)
        .cloned()
        .collect();
    let query = app.vm.search_query.to_lowercase();
    let mut content: Vec<AnyElement> = Vec::new();

    if exit_peers.is_empty() {
        content.push(
            ui::body(
                palette,
                "No tailnet device offers an exit node. A tailnet admin must enable one.",
            )
            .into_any_element(),
        );
    } else {
        let mut list = div().flex().flex_col().gap(px(space::SM));
        for peer in exit_peers
            .iter()
            .filter(|x| query.is_empty() || x.hostname.to_lowercase().contains(&query))
        {
            let sel = p.selected.as_deref() == Some(peer.id.as_str());
            let id = peer.id.clone();
            let label = exit_peer_label(peer, sel);
            list = list.child(
                ui::button(
                    SharedString::from(format!("exit-peer-{}", peer.id)),
                    label,
                    palette,
                    if sel {
                        ButtonKind::Selected
                    } else {
                        ButtonKind::Secondary
                    },
                    peer.online,
                    window,
                    cx,
                    move |this, _, _, cx| {
                        this.dispatch_action(AppAction::SelectExitPeer(id.clone()), cx);
                    },
                )
                .justify_start()
                .font_family(ui::MONO_FAMILY),
            );
        }
        content.push(list.into_any_element());
        content.push(
            ui::toggle(
                "exit-allow-lan",
                "Allow LAN access",
                p.allow_lan_access,
                palette,
                true,
                window,
                cx,
                |this, _, _, cx| this.dispatch_action(AppAction::ToggleExitPickerLan, cx),
            )
            .into_any_element(),
        );
        content.push(
            ui::muted(
                palette,
                "Lets this device reach your local network while using the exit node.",
            )
            .into_any_element(),
        );
        content.push(
            ui::strip(palette, StatusTone::Info)
                .child(SharedString::from(format!("ℹ {}", p.trust_notice(&peers))))
                .into_any_element(),
        );
    }

    let avail = p.confirm_availability(&peers);
    let cancel = cancel_button(
        "exit-picker-cancel",
        AppAction::CloseExitPicker,
        palette,
        window,
        cx,
    );
    let mut buttons = vec![cancel];
    if !exit_peers.is_empty() {
        let label = p.confirm_label(&peers);
        buttons.push(
            ui::button(
                "exit-picker-confirm",
                label,
                palette,
                ButtonKind::Primary,
                avail.is_available() && app.vm.security_summary().mutations_enabled(),
                window,
                cx,
                |this, _, w, cx| {
                    let peers = this.vm.tailnet_peers.clone();
                    let cmd = this
                        .vm
                        .exit_picker
                        .as_ref()
                        .and_then(|p| p.change_command(&peers));
                    if let Some(cmd) = cmd {
                        this.vm.exit_picker = None;
                        this.restore_focus(w);
                        this.send_command(cmd, w, cx);
                    }
                },
            )
            .into_any_element(),
        );
        if let Some(reason) = avail.reason() {
            content.push(ui::message(palette, StatusTone::Neutral, reason).into_any_element());
        }
        if p.purpose == ExitPickerPurpose::ChangeInModeD {
            content.push(
                ui::muted(
                    palette,
                    "Changing the exit node re-applies and re-verifies policy; traffic stays blocked until verified, and blocks if the node fails.",
                )
                .into_any_element(),
            );
        }
    }
    content.push(footer(palette, None, buttons));
    ui::modal(
        palette,
        480.0,
        StatusTone::Info,
        format!("⇄ {}", p.title()),
        content,
    )
    .into_any_element()
}

fn delete_profile(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let id = app.vm.delete_profile.clone().unwrap_or_default();
    let Some(p) = app.vm.profiles.iter().find(|p| p.id == id).cloned() else {
        return div().into_any_element();
    };
    let active = app
        .vm
        .service_state
        .active_profile
        .as_ref()
        .is_some_and(|a| a.profile_id == p.id);
    let mut text = format!(
        "Delete profile \"{}\"? Network ‹{}› will use Mode A (Shielded mesh) with the strongest settings.",
        escape_untrusted_text(&p.name),
        escape_untrusted_text(&p.ssid)
    );
    if active {
        text.push_str(
            " Burrow will re-apply and re-verify policy now; tailnet connectivity pauses briefly.",
        );
    }
    let cancel = cancel_button(
        "delete-cancel",
        AppAction::CancelDeleteProfile,
        palette,
        window,
        cx,
    );
    let del = ui::button(
        "delete-confirm",
        "Delete profile",
        palette,
        ButtonKind::Danger,
        app.vm.security_summary().mutations_enabled(),
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(UiCommand::DeleteNetworkProfile { id: id.clone() }, w, cx);
        },
    );
    ui::modal(
        palette,
        460.0,
        StatusTone::Neutral,
        "DELETE NETWORK PROFILE",
        vec![
            ui::body(palette, text).into_any_element(),
            footer(
                palette,
                Some("This cannot be undone."),
                vec![cancel, del.into_any_element()],
            ),
        ],
    )
    .into_any_element()
}

fn rule_review(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let id = app.vm.review_rule.clone().unwrap_or_default();
    let Some(rule) = app.vm.split_rules.iter().find(|r| r.id == id).cloned() else {
        return div().into_any_element();
    };
    let cause = app
        .vm
        .suspension_causes
        .get(&id)
        .cloned()
        .unwrap_or_else(|| "not reported".into());
    let ack = app.vm.review_rule_ack;
    let check = ui::checkbox(
        "review-ack",
        ack,
        "I trust the program currently at this path",
        palette,
        true,
        window,
        cx,
        |this, _, _, cx| this.dispatch_action(AppAction::ToggleRuleReviewAck, cx),
    );
    let reconfirm = ui::button(
        "review-reconfirm",
        "Re-confirm identity",
        palette,
        ButtonKind::Weaker,
        false,
        window,
        cx,
        |_, _, _, _| {},
    );
    let cancel = cancel_button(
        "review-cancel",
        AppAction::CloseRuleReview,
        palette,
        window,
        cx,
    );
    let rid = rule.id.clone();
    let del = ui::button(
        "review-delete",
        "Delete rule",
        palette,
        ButtonKind::Danger,
        app.vm.security_summary().mutations_enabled(),
        window,
        cx,
        move |this, _, w, cx| {
            this.vm.review_rule = None;
            this.restore_focus(w);
            this.send_command(
                UiCommand::DeleteSplitTunnelRule {
                    rule_id: rid.clone(),
                },
                w,
                cx,
            );
        },
    );
    ui::modal(
        palette,
        500.0,
        StatusTone::Info,
        "▲ REVIEW PAUSED SPLIT-TUNNEL RULE",
        vec![
            ui::code(palette, crate::state::rule_selector_text(&rule)).into_any_element(),
            ui::muted(palette, format!("Cause: {}", escape_untrusted_text(&cause))).into_any_element(),
            ui::body(
                palette,
                "Resuming lets the program now at this path bypass the VPN tunnel. If you did not update this program yourself, delete the rule.",
            )
            .into_any_element(),
            check.into_any_element(),
            reconfirm.into_any_element(),
            ui::message(
                palette,
                StatusTone::Neutral,
                "Unavailable: re-confirming an identity needs a service update (deviations.md §C5). Until then this rule stays paused and its traffic stays tunneled.",
            )
            .into_any_element(),
            footer(palette, None, vec![cancel, del.into_any_element()]),
        ],
    )
    .into_any_element()
}

fn profile_form(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let Some(f) = app.vm.profile_form.clone() else {
        return div().into_any_element();
    };
    let editing = f.editing_id.is_some();
    let enabled = app.vm.security_summary().mutations_enabled();
    let mut content: Vec<AnyElement> = Vec::new();

    content.push(
        ui::field(
            palette,
            "Name",
            TextInput::new(&app.inputs.profile_name),
            None,
            f.errors.name.clone(),
        )
        .into_any_element(),
    );
    let use_current = ui::button(
        "profile-use-current",
        "Use current network",
        palette,
        ButtonKind::Secondary,
        false,
        window,
        cx,
        |_, _, _, _| {},
    );
    content.push(
        ui::field(
            palette,
            "SSID",
            div()
                .flex()
                .flex_row()
                .gap(px(space::SM))
                .items_center()
                .child(div().flex_1().font_family(ui::MONO_FAMILY).child(TextInput::new(&app.inputs.profile_ssid)))
                .child(use_current),
            Some(format!(
                "{} · Matching is exact and case-sensitive. Shown as: ‹{}› · \"Use current network\" needs the observed SSID, which the service does not report yet (§C2).",
                f.ssid_counter(),
                escape_untrusted_text(&f.ssid)
            )),
            f.errors.ssid.clone(),
        )
        .into_any_element(),
    );

    content.push(ui::label_mono(palette, "ROUTING MODE").into_any_element());
    let form_for_avail = f.clone();
    let stored_d = f.stored_mode == Some(RoutingMode::D);
    content.push(widgets::mode_cards(
        "profile",
        palette,
        Some(f.mode),
        move |m| form_for_avail.mode_availability(m),
        move |m| match m {
            RoutingMode::D if stored_d => {
                Some("USES THE CURRENT TAILNET EXIT NODE — BLOCKS IF NONE IS SELECTED".to_string())
            }
            _ => None,
        },
        true,
        window,
        cx,
        |this, mode, _, cx| {
            if let Some(f) = &mut this.vm.profile_form {
                f.select_mode(mode);
            }
            cx.notify();
        },
    ));
    if let Some(e) = f.errors.mode.clone() {
        content.push(ui::message(palette, StatusTone::Lockdown, e).into_any_element());
    }
    if f.mode == RoutingMode::C {
        let direct = c_direct_underlay_availability();
        let shielded_btn = ui::button(
            "profile-c-shielded",
            "◉ Shielded underlay (default)",
            palette,
            ButtonKind::Selected,
            false,
            window,
            cx,
            |_, _, _, _| {},
        );
        let direct_btn = ui::button(
            "profile-c-direct",
            "○ ▲ Direct underlay (weaker)",
            palette,
            ButtonKind::Weaker,
            direct.is_available(),
            window,
            cx,
            |_, _, _, _| {},
        );
        content.push(
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                .pl(px(space::CARD_PADDING))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(space::SM))
                        .child(shielded_btn)
                        .child(direct_btn),
                )
                .child(ui::message(
                    palette,
                    StatusTone::Neutral,
                    format!("Direct underlay unavailable: {REASON_C_DIRECT}"),
                ))
                .child(
                    ui::strip(palette, StatusTone::Info)
                        .child(SharedString::from(format!("ℹ {}", f.mode_c_copy()))),
                )
                .into_any_element(),
        );
    }

    let ps = f.protocol;
    content.push(widgets::protocol_group(
        "profile-proto",
        palette,
        ps,
        if f.mode == RoutingMode::D {
            "In Mode D the VPN tunnel carries the mesh connections; these settings still apply."
        } else {
            "Applies in every mode: the VPN tunnel is always used."
        },
        true,
        window,
        cx,
        |this, p, _, cx| {
            if let Some(f) = &mut this.vm.profile_form {
                f.protocol = p;
            }
            cx.notify();
        },
    ));

    content.push(
        ui::toggle(
            "profile-auto-apply",
            "Auto-apply",
            f.auto_apply,
            palette,
            true,
            window,
            cx,
            |this, _, _, cx| {
                if let Some(f) = &mut this.vm.profile_form {
                    f.auto_apply = !f.auto_apply;
                }
                cx.notify();
            },
        )
        .into_any_element(),
    );
    content.push(
        ui::muted(
            palette,
            "When off, this profile is never applied automatically and the network uses Mode A.",
        )
        .into_any_element(),
    );

    match f.weaker_gate() {
        WeakerGate::None => {}
        WeakerGate::StaticWarning => content.push(
            ui::strip(palette, StatusTone::Weaker)
                .child(SharedString::from(format!(
                    "▲ WEAKER · confirmed when saved. {}",
                    f.weaker_copy()
                )))
                .into_any_element(),
        ),
        WeakerGate::Checkbox => {
            let check = ui::checkbox(
                "profile-weaker-ack",
                f.weaker_ack,
                f.weaker_checkbox_copy(),
                palette,
                true,
                window,
                cx,
                |this, _, _, cx| {
                    if let Some(f) = &mut this.vm.profile_form {
                        f.weaker_ack = !f.weaker_ack;
                        f.errors.form = None;
                    }
                    cx.notify();
                },
            );
            content.push(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(space::SM))
                    .child(
                        ui::strip(palette, StatusTone::Weaker)
                            .child(SharedString::from(format!("▲ {}", f.weaker_copy()))),
                    )
                    .child(check)
                    .into_any_element(),
            );
        }
    }
    if let Some(e) = f.errors.form.clone() {
        content.push(ui::message(palette, StatusTone::Lockdown, e).into_any_element());
    }
    if !enabled {
        content.push(
            ui::message(
                palette,
                StatusTone::Lockdown,
                crate::commands::REASON_OFFLINE,
            )
            .into_any_element(),
        );
    }

    let cancel = cancel_button(
        "profile-cancel",
        AppAction::CloseProfileForm,
        palette,
        window,
        cx,
    );
    let save = ui::button(
        "profile-save",
        f.save_label(),
        palette,
        if f.weaker_gate() == WeakerGate::Checkbox {
            ButtonKind::Weaker
        } else {
            ButtonKind::Primary
        },
        enabled && f.save_enabled(),
        window,
        cx,
        |this, _, w, cx| {
            let profiles = this.vm.profiles.clone();
            let Some(form) = this.vm.profile_form.as_mut() else {
                return;
            };
            let editing = form.editing_id.is_some();
            match form.validate(&profiles) {
                Ok(p) => {
                    let cmd = if editing {
                        UiCommand::UpdateNetworkProfile { profile: p }
                    } else {
                        UiCommand::CreateNetworkProfile { profile: p }
                    };
                    this.send_command(cmd, w, cx);
                }
                Err(_) => cx.notify(),
            }
        },
    );
    content.push(footer(palette, None, vec![cancel, save.into_any_element()]));
    ui::modal(
        palette,
        560.0,
        StatusTone::Neutral,
        if editing {
            "EDIT NETWORK PROFILE"
        } else {
            "ADD NETWORK PROFILE"
        },
        content,
    )
    .into_any_element()
}

fn shortcuts(
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let groups: [(&str, &[(&str, &str)]); 3] = [
        (
            "NAVIGATE",
            &[
                ("Ctrl 1-4", "Home, Locations, Tailnet, Settings"),
                ("Ctrl 5", "Path Inspector"),
                ("Ctrl L", "Leak Panel"),
                ("Ctrl K", "Search or filter this screen"),
            ],
        ),
        (
            "ACT",
            &[
                ("Ctrl Shift C", "Connect or disconnect"),
                ("Ctrl N", "Add a profile or rule"),
                ("Enter / Space", "Use the focused control"),
            ],
        ),
        (
            "MOVE",
            &[
                ("Tab / Shift Tab", "Next or previous control"),
                ("Esc", "Close a dialog or clear the filter"),
                ("F1", "Show this sheet"),
            ],
        ),
    ];
    let mut content: Vec<AnyElement> = Vec::new();
    for (title, rows) in groups {
        let mut group = div()
            .flex()
            .flex_col()
            .gap(px(space::XS + space::XXS))
            .child(ui::label_mono(palette, title).pb(px(space::XXS)));
        for (keys, what) in rows {
            group = group.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(space::LG))
                    .child(div().w(px(132.0)).flex_none().child(keycap(palette, keys)))
                    .child(div().flex_1().min_w_0().child(ui::body(palette, *what))),
            );
        }
        content.push(group.into_any_element());
    }
    let close = ui::button(
        "close-shortcuts",
        "Close",
        palette,
        ButtonKind::Primary,
        true,
        window,
        cx,
        |this, _, w, cx| this.close_modal(AppAction::ToggleShortcutsHelp, w, cx),
    );
    content.push(footer(
        palette,
        Some("Press F1 any time."),
        vec![close.into_any_element()],
    ));
    ui::modal(
        palette,
        520.0,
        StatusTone::Neutral,
        "KEYBOARD SHORTCUTS",
        content,
    )
    .into_any_element()
}

/// Key combination drawn as a hairline key cap.
fn keycap(palette: &ThemePalette, keys: &str) -> AnyElement {
    div()
        .flex()
        .flex_row()
        .child(
            div()
                .px(px(space::SM - space::XXS))
                .py(px(0.0))
                .rounded(px(crate::theme::radius::XS))
                .border_1()
                .border_color(gpui::Hsla::from(palette.border_default))
                .bg(gpui::Hsla::from(palette.bg_elevated))
                .child(ui::code(palette, keys.to_string())),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_peer_label_escapes_tailnet_strings() {
        let peer = v1::TailnetPeer {
            hostname: "box".into(),
            os: "lin\u{202E}ux\u{a0}".into(),
            online: true,
            ..v1::TailnetPeer::default()
        };
        let label = exit_peer_label(&peer, false);
        assert!(label.contains("lin⟨U+202E⟩ux"), "{label}");
        assert!(!label.contains('\u{202E}'), "{label}");
        let no_os = v1::TailnetPeer::default();
        assert!(exit_peer_label(&no_os, true).contains("· ? ·"));
    }
}
