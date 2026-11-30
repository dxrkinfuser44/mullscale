//! Screen 4: Tailnet.
//!
//! Header (this device, exit node by mode) and a virtualized peer list
//! (`uniform_list`) whose rows are cached in [`super::list::PeerList`].

use burrow_core::mode::RoutingMode;
use gpui::prelude::FluentBuilder;
use std::ops::Range;

use gpui::{
    AnyElement, ClickEvent, ClipboardItem, Context, Div, ElementId, FontWeight, Hsla,
    InteractiveElement, IntoElement, ParentElement, SharedString, StatefulInteractiveElement,
    Styled, Window, div, px, uniform_list,
};

use crate::commands::UiCommand;
use crate::forms::ExitPickerPurpose;
use crate::state::{
    AppAction, MeshUnderlay, PeerFilter, SecuritySummary, StatusBadge, StatusTone,
    exit_node_display, exit_node_id,
};
use crate::text::{escape_untrusted_text, login_url_host};
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind, tok};
use crate::views::list::{self, PEER_ROW_H, row_action, row_shell};
use crate::views::{BurrowApp, current_mode};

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
    let tailnet = state.tailnet.clone().unwrap_or_default();
    let status = app.vm.tailnet_status.clone();
    let exit = exit_node_display(&state, &app.vm.tailnet_peers);
    let current_exit_id = exit_node_id(&state).map(str::to_string);

    let underlay_badge = StatusBadge::new(
        match summary.underlay {
            MeshUnderlay::Direct => "▲",
            MeshUnderlay::Unknown => "○",
            MeshUnderlay::Shielded => "●",
        },
        summary.underlay.label().trim_start_matches("▲ "),
        match summary.underlay {
            MeshUnderlay::Direct => StatusTone::Weaker,
            MeshUnderlay::Unknown => StatusTone::Neutral,
            MeshUnderlay::Shielded => StatusTone::Protected,
        },
    );

    // ---- Exit node control by mode --------------------------------------
    let exit_control: AnyElement = match mode {
        Some(RoutingMode::D) => {
            let peer_ok = current_exit_id.as_ref().is_some_and(|id| {
                app.vm
                    .tailnet_peers
                    .iter()
                    .any(|p| &p.id == id && p.online && p.exit_node_option)
            });
            let change = ui::button(
                "tailnet-change-exit",
                "Change…",
                palette,
                ButtonKind::Secondary,
                enabled,
                window,
                cx,
                |this, _, w, cx| {
                    this.open_exit_picker(ExitPickerPurpose::ChangeInModeD, None, w, cx);
                },
            );
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(space::SM))
                        .items_center()
                        .child(ui::code(
                            palette,
                            format!(
                                "Exit node: ‹{}›",
                                exit.clone().unwrap_or_else(|| "none".into())
                            ),
                        ))
                        .child(change),
                )
                .when(!peer_ok && !app.vm.tailnet_peers.is_empty(), |d| {
                    d.child(ui::line(
                        palette,
                        StatusTone::Lockdown,
                        "■ EXIT NODE UNAVAILABLE — TRAFFIC BLOCKED",
                    ))
                })
                .child(ui::muted(
                    palette,
                    "Leaving Mode D is a mode change; there is no clear here.",
                ))
                .into_any_element()
        }
        Some(RoutingMode::C) => {
            let adv = status.as_ref().is_some_and(|s| {
                s.advertised_routes.iter().any(|r| r == "0.0.0.0/0")
                    && s.advertised_routes.iter().any(|r| r == "::/0")
            });
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                .child(ui::pill(
                    palette,
                    &StatusBadge::new("⬢", "THIS DEVICE IS AN EXIT NODE", StatusTone::Info),
                ))
                .child(ui::line(
                    palette,
                    if adv {
                        StatusTone::Protected
                    } else {
                        StatusTone::Weaker
                    },
                    if adv {
                        "● ADVERTISED"
                    } else {
                        "▲ NOT ADVERTISED YET"
                    },
                ))
                .child(ui::muted(
                    palette,
                    "Tailnet admins must approve this exit node, and tailnet ACLs decide who may use it. Burrow cannot see approval status yet. Using a different exit node is not available while advertising.",
                ))
                .into_any_element()
        }
        Some(m) => {
            let use_exit = ui::button(
                "tailnet-use-exit",
                "Use a tailnet exit node…",
                palette,
                ButtonKind::Secondary,
                true,
                window,
                cx,
                |this, _, w, cx| this.open_exit_picker(ExitPickerPurpose::EnterModeD, None, w, cx),
            );
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                .child(ui::code(
                    palette,
                    format!("Exit node: not used in Mode {}", m.as_str()),
                ))
                .child(use_exit)
                .into_any_element()
        }
        None if app.vm.service_state.protection
            == burrow_proto::v1::ProtectionStatus::Unmanaged as i32 =>
        {
            ui::muted(palette, "Managed by your installed mesh app.").into_any_element()
        }
        None => ui::muted(palette, "Mode not reported.").into_any_element(),
    };

    // ---- Header ----------------------------------------------------------
    let running = tailnet.tailscaled_running;
    let accept_routes = status.as_ref().is_some_and(|s| s.accept_routes);
    let shields_up = status.as_ref().is_some_and(|s| s.shields_up);
    let up_down = ui::button(
        "tailnet-up-down",
        if running {
            "Tailnet down"
        } else {
            "Tailnet up / log in"
        },
        palette,
        ButtonKind::Secondary,
        enabled,
        window,
        cx,
        move |this, _, w, cx| {
            let cmd = if running {
                UiCommand::TailnetDown
            } else {
                UiCommand::TailnetUp {
                    accept_routes,
                    shields_up,
                }
            };
            this.send_command(cmd, w, cx);
        },
    );
    let accept = ui::toggle(
        "tailnet-accept-routes",
        "Accept subnet routes",
        accept_routes,
        palette,
        enabled && running,
        window,
        cx,
        move |this, _, w, cx| {
            this.send_command(
                UiCommand::TailnetUp {
                    accept_routes: !accept_routes,
                    shields_up,
                },
                w,
                cx,
            );
        },
    );
    let magic = status
        .as_ref()
        .map_or("Not reported", |s| if s.magic_dns { "On" } else { "Off" });

    let auth = app
        .vm
        .tailnet_auth_url
        .clone()
        .filter(|u| login_url_host(u).is_some());
    let auth_row = auth.map(|url| {
        let u1 = url.clone();
        let u2 = url.clone();
        let open = ui::button(
            "tailnet-open-login",
            "Open login page",
            palette,
            ButtonKind::Primary,
            true,
            window,
            cx,
            move |_, _, _, cx| cx.open_url(&u1),
        );
        let copy = ui::button(
            "tailnet-copy-login",
            "Copy link",
            palette,
            ButtonKind::Secondary,
            true,
            window,
            cx,
            move |_, _, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(u2.clone())),
        );
        ui::strip(palette, StatusTone::Info)
            .child(div().flex_1().min_w_0().child(SharedString::from(format!(
                "ℹ Mesh login needed at {}: {}",
                login_url_host(&url).unwrap_or_default(),
                escape_untrusted_text(&url)
            ))))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::SM))
                    .child(open)
                    .child(copy),
            )
    });

    let device = if tailnet.self_hostname.is_empty() {
        "—".to_string()
    } else {
        escape_untrusted_text(&tailnet.self_hostname)
    };
    let addrs = if tailnet.self_addresses.is_empty() {
        "—".to_string()
    } else {
        tailnet.self_addresses.join(" · ")
    };
    // One line of facts, then the exit node with the tailnet controls on
    // the same row (they wrap under it only when the exit control is wide).
    let facts = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .w_full()
        .min_w_0()
        .gap_x(px(space::XL))
        .gap_y(px(space::XS))
        .child(inline_fact(palette, "DEVICE", device))
        .child(inline_fact(palette, "ADDRESSES", addrs))
        .child(inline_fact(palette, "MESH DNS", magic.to_string()));
    let exit_row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .w_full()
        .gap_x(px(space::XL))
        .gap_y(px(space::SM))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .flex_1()
                .min_w(px(260.0))
                .child(ui::label_mono(palette, "EXIT NODE").flex_none())
                .child(div().flex_1().min_w_0().child(exit_control)),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_none()
                .items_center()
                .gap(px(space::SM))
                .child(up_down)
                .child(accept),
        );
    let header = div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .flex_none()
        .gap(px(space::SM))
        .child(facts)
        .child(exit_row);

    // ---- Peer list ---------------------------------------------------------
    app.lists.peers.sync(&app.vm);
    let counts = app.lists.peers.index.counts;
    let row_count = app.lists.peers.index.rows().len();
    let mut filters = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(space::SM));
    for (f, label) in [
        (PeerFilter::All, "All"),
        (PeerFilter::Online, "Online"),
        (PeerFilter::ExitNodes, "Exit nodes"),
    ] {
        filters = filters.child(list::chip(
            SharedString::from(format!("peer-filter-{label}")),
            label,
            counts.for_filter(f),
            app.vm.peer_filter == f,
            palette,
            window,
            cx,
            move |this, _, _, cx| this.dispatch_action(AppAction::SetPeerFilter(f), cx),
        ));
    }

    let joined = !tailnet.tailnet_name.is_empty() || !app.vm.tailnet_peers.is_empty();
    let col_head = div()
        .flex()
        .flex_row()
        .items_center()
        .w_full()
        .gap(px(space::MD))
        .pl(px(space::SM))
        .pr(px(space::MD))
        .pb(px(space::XS))
        .border_b_1()
        .border_color(Hsla::from(palette.border_subtle))
        .child(div().w(px(14.0)).flex_none())
        .child(col_name().child(ui::label_mono(palette, "DEVICE / OS")))
        .child(col_ip().child(ui::label_mono(palette, "MESH IP")))
        .child(col_role().child(ui::label_mono(palette, "ROLE")))
        .child(col_actions().child(ui::label_mono(palette, "ACTIONS")));

    let body: AnyElement = if !joined {
        list::empty_state(
            palette,
            "NOT JOINED",
            "This device is not on a tailnet",
            "Join with “Tailnet up / log in” above. Peers appear here once the mesh reports them; VPN protection is unaffected meanwhile.",
            None,
        )
        .into_any_element()
    } else if app.vm.tailnet_peers.is_empty() {
        list::empty_state(
            palette,
            "PEERS",
            "No other devices yet",
            "This device is the only one on the tailnet so far. Devices you add to the tailnet show up here with their mesh IP.",
            None,
        )
        .into_any_element()
    } else if row_count == 0 {
        let clear = ui::button(
            "peer-clear-filters",
            "Clear search and filter",
            palette,
            ButtonKind::Secondary,
            true,
            window,
            cx,
            |this, _, w, cx| this.clear_list_filters(w, cx),
        )
        .into_any_element();
        list::empty_state(
            palette,
            "NO MATCHES",
            "No matching peers",
            "Search covers device names, mesh IPs and operating systems.",
            Some(clear),
        )
        .into_any_element()
    } else {
        let focus = app
            .list_focus(window, cx)
            .expect("tailnet screen has a list");
        let focused = focus.is_focused(window);
        let palette_c = *palette;
        let rows = uniform_list(
            "peer-rows",
            row_count,
            cx.processor(move |this, range: Range<usize>, _window, cx| {
                render_peer_rows(this, range, &palette_c, mode, focused, cx)
            }),
        )
        .track_scroll(app.lists.peers.scroll.clone())
        .size_full();
        list::with_list_actions(
            div()
                .id("peer-list")
                .track_focus(&focus.clone().tab_stop(true))
                .flex_1()
                .min_h_0()
                .w_full(),
            cx,
        )
        .child(rows)
        .into_any_element()
    };

    let peer_summary = if app.vm.tailnet_peers.is_empty() {
        String::new()
    } else {
        format!("{} ONLINE · {} PEERS", counts.online, counts.all)
    };
    let peers_section = div()
        .flex()
        .flex_col()
        .flex_1()
        .w_full()
        .min_h_0()
        .min_w_0()
        .gap(px(space::SM))
        .pt(px(space::SM))
        .border_t_1()
        .border_color(Hsla::from(palette.border_subtle))
        .when(joined, |d| {
            d.child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(space::MD))
                    .items_center()
                    .child(list::search_field(app, cx))
                    .child(filters.flex_none())
                    .child(ui::label_mono(palette, peer_summary).flex_none()),
            )
        })
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .w_full()
                .when(row_count > 0, |d| d.child(col_head))
                .child(body),
        )
        .when(row_count > 0, |d| {
            d.child(
                list::key_hints(
                    palette,
                    &[
                        ("↑ ↓", "MOVE"),
                        ("ENTER", "COPY IP"),
                        ("SPACE", "USE AS EXIT NODE"),
                        ("CTRL+K", "FILTER"),
                        ("ESC", "CLEAR"),
                    ],
                )
                .pt_0(),
            )
        });

    // Compact header (title row, offline line tight under it) so the peer
    // list gets most of the window.
    let title_row = div()
        .flex()
        .flex_row()
        .items_end()
        .justify_between()
        .w_full()
        .min_w_0()
        .gap(px(space::XL))
        .child(
            super::locations::page_title(
                palette,
                tailnet_name(palette, &tailnet.tailnet_name),
                "TAILNET MESH",
            )
            .flex_1(),
        )
        .child(
            div()
                .flex_none()
                .pb(px(space::XS))
                .child(ui::pill(palette, &underlay_badge)),
        );
    ui::page(palette, "TAILNET")
        .flex_1()
        .min_h_0()
        .gap(px(space::MD))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(space::XS + space::XXS))
                .child(title_row)
                .children(super::widgets::offline_notice(palette, enabled)),
        )
        .children(auth_row)
        .child(header)
        .child(peers_section)
        .into_any_element()
}

/// Display title: the tailnet name, stepped down for long names (one line;
/// anything longer still ends in an ellipsis).
fn tailnet_name(palette: &ThemePalette, name: &str) -> Div {
    let text = if name.is_empty() {
        "Not joined".to_string()
    } else {
        escape_untrusted_text(name)
    };
    let (size, line) = match text.chars().count() {
        0..=24 => super::locations::TITLE_SIZE,
        25..=36 => (24.0, 30.0),
        _ => (20.0, 26.0),
    };
    ui::display(palette, text)
        .text_size(px(size))
        .line_height(px(line))
}

/// Mono label then mono value on one line (compact fact row); a long value
/// ends in an ellipsis rather than pushing the row wider.
fn inline_fact(palette: &ThemePalette, label: &'static str, value: String) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(space::SM))
        .min_w_0()
        .child(ui::label_mono(palette, label).flex_none())
        .child(ui::code(palette, value).min_w_0().truncate())
}

fn col_name() -> Div {
    div().flex_1().min_w(px(140.0)).overflow_hidden()
}
fn col_ip() -> Div {
    div().w(px(120.0)).flex_none()
}
fn col_role() -> Div {
    div().w(px(110.0)).flex_none()
}
fn col_actions() -> Div {
    div()
        .w(px(170.0))
        .flex_none()
        .flex()
        .flex_row()
        .justify_end()
        .gap(px(space::SM))
}

fn render_peer_rows(
    app: &mut BurrowApp,
    range: Range<usize>,
    palette: &ThemePalette,
    mode: Option<RoutingMode>,
    focused: bool,
    cx: &mut Context<'_, BurrowApp>,
) -> Vec<AnyElement> {
    let current_exit = exit_node_id(&app.vm.service_state).map(str::to_string);
    let selected = app.lists.peers.selected;
    let rows = app.lists.peers.index.rows();
    let end = range.end.min(rows.len());
    let visible: Vec<(usize, usize)> = (range.start..end).map(|i| (i, rows[i] as usize)).collect();
    visible
        .into_iter()
        .map(|(ix, p)| {
            peer_row(
                app,
                palette,
                ix,
                p,
                selected == Some(ix),
                focused,
                mode,
                current_exit.as_deref(),
                cx,
            )
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn peer_row(
    app: &BurrowApp,
    palette: &ThemePalette,
    ix: usize,
    p: usize,
    selected: bool,
    focused: bool,
    mode: Option<RoutingMode>,
    current_exit: Option<&str>,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let peer = &app.vm.tailnet_peers[p];
    let ip = peer.addresses.first().cloned().unwrap_or_default();
    let is_current = current_exit == Some(peer.id.as_str());
    let dot = Hsla::from(if peer.online {
        palette.status_protected_fg
    } else {
        palette.text_muted
    });
    let name_color = Hsla::from(if peer.online {
        palette.text_primary
    } else {
        palette.text_secondary
    });
    let os = if peer.os.is_empty() {
        String::new()
    } else {
        escape_untrusted_text(&peer.os).to_uppercase()
    };
    let role: AnyElement = if is_current {
        ui::label_mono(palette, "● CURRENT EXIT")
            .text_color(Hsla::from(palette.status_protected_fg))
            .font_weight(FontWeight::SEMIBOLD)
            .into_any_element()
    } else if peer.exit_node_option {
        ui::label_mono(palette, "⬢ EXIT NODE")
            .text_color(Hsla::from(palette.text_secondary))
            .into_any_element()
    } else {
        ui::label_mono(palette, if peer.online { "PEER" } else { "OFFLINE" }).into_any_element()
    };

    let copied = app.lists.peers.copied_recently(&peer.id);
    let copy = row_action(
        ElementId::NamedInteger("peer-copy".into(), ix as u64),
        if copied { "COPIED ✓" } else { "COPY IP" },
        palette,
        !ip.is_empty(),
        selected || copied,
        move |this, _, cx| this.copy_peer_ip(p, cx),
        cx,
    );
    let exit_action =
        (peer.exit_node_option && mode != Some(RoutingMode::C) && !is_current).then(|| {
            row_action(
                ElementId::NamedInteger("peer-exit".into(), ix as u64),
                "USE AS EXIT",
                palette,
                peer.online,
                selected,
                move |this, w, cx| this.use_peer_as_exit(p, w, cx),
                cx,
            )
        });

    row_shell(
        ElementId::NamedInteger("peer-row".into(), ix as u64),
        palette,
        PEER_ROW_H,
        selected,
        focused,
    )
    .pl(px(space::SM))
    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
        this.list_select(Some(ix), true, w, cx);
    }))
    .child(
        div()
            .w(px(14.0))
            .flex_none()
            .text_size(px(12.0))
            .text_color(dot)
            .child(if peer.online { "●" } else { "○" }),
    )
    .child(
        col_name().child(
            div()
                .flex()
                .flex_row()
                .items_baseline()
                .gap(px(space::SM))
                .child(
                    div()
                        .flex_none()
                        .text_size(px(tok::BODY_MD.0))
                        .line_height(px(tok::BODY_MD.1))
                        .text_color(name_color)
                        .whitespace_nowrap()
                        .when(selected, |d| d.font_weight(FontWeight::SEMIBOLD))
                        .child(SharedString::from(escape_untrusted_text(&peer.hostname))),
                )
                .child(ui::label_mono(palette, os).flex_none()),
        ),
    )
    .child(col_ip().child(ui::code(
        palette,
        if ip.is_empty() { "—".to_string() } else { ip },
    )))
    .child(col_role().child(role))
    .child(col_actions().children(exit_action).child(copy))
    .into_any_element()
}
