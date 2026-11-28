//! Screen 3: Locations (Mullvad relay picker).
//!
//! Country → city → relay tree in one virtualized list (`uniform_list`):
//! pinned relays first, filter chips and search narrow it, rows are cached in
//! [`super::list::LocationList`] and only rebuilt when their inputs change.

use std::ops::Range;
use std::time::Instant;

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, ClickEvent, Context, ElementId, FontWeight, Hsla, InteractiveElement, IntoElement,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, Window, div, px, uniform_list,
};

use crate::state::{
    AppAction, LocationFilter, ServiceHealth, StatusTone, exit_node_display, location_note,
};
use crate::text::escape_untrusted_text;
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind, tok};
use crate::views::list::{self, LOC_ROW_H, LocHeading, LocRow, row_action, row_shell};
use crate::views::{BurrowApp, current_mode};

/// Smallest list viewport; the page scrolls when the window is shorter.
const MIN_LIST_H: f32 = 240.0;

pub fn render(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let enabled = app.vm.security_summary().mutations_enabled();
    let mode = current_mode(app);
    let exit = exit_node_display(&app.vm.service_state, &app.vm.tailnet_peers);

    app.lists.locations.sync(&app.vm);
    let counts = app.lists.locations.index.counts;
    let row_count = app.lists.locations.index.rows().len();

    let mut filters = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(px(space::SM));
    for f in LocationFilter::ALL {
        filters = filters.child(list::chip(
            SharedString::from(format!("loc-filter-{}", f.label())),
            chip_label(f),
            counts.for_filter(f),
            app.vm.location_filter == f,
            palette,
            window,
            cx,
            move |this, _, _, cx| this.dispatch_action(AppAction::SetLocationFilter(f), cx),
        ));
    }

    let root = ui::page(palette, "LOCATIONS")
        .flex_1()
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                .child(ui::label_mono(palette, "VPN EXIT"))
                .child(ui::display(palette, "Locations")),
        )
        .children(super::widgets::offline_notice(palette, enabled))
        .child(ui::strip_text(
            palette,
            StatusTone::Info,
            format!(
                "ℹ {} Changing location pauses tailnet connectivity briefly; traffic stays blocked until verified.",
                location_note(mode, exit.as_deref())
            ),
        ))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(space::MD))
                .items_center()
                .w_full()
                .min_w_0()
                .child(list::search_field(app, cx))
                .child(filters.flex_none()),
        );

    // ---- List section -----------------------------------------------------
    let body: AnyElement = if row_count == 0 {
        empty_body(app, palette, window, cx)
    } else {
        let focus = app
            .list_focus(window, cx)
            .expect("locations screen has a list");
        let focused = focus.is_focused(window);
        let palette_c = *palette;
        let current_host = app
            .vm
            .service_state
            .tunnel
            .as_ref()
            .map(|t| t.relay_hostname.clone())
            .unwrap_or_default();
        let rows = uniform_list(
            "loc-rows",
            row_count,
            cx.processor(move |this, range: Range<usize>, _window, cx| {
                render_rows(this, range, &palette_c, enabled, focused, &current_host, cx)
            }),
        )
        .track_scroll(app.lists.locations.scroll.clone())
        .size_full();
        list::with_list_actions(
            div()
                .id("loc-list")
                .track_focus(&focus.clone().tab_stop(true))
                .flex_1()
                .min_h(px(MIN_LIST_H))
                .w_full(),
            cx,
        )
        .child(rows)
        .into_any_element()
    };

    root.child(
        div()
            .flex()
            .flex_col()
            .flex_1()
            .w_full()
            .min_w_0()
            .pt(px(space::XS))
            .border_t_1()
            .border_color(Hsla::from(palette.border_subtle))
            .child(body)
            .when(row_count > 0, |d| {
                d.child(list::key_hints(
                    palette,
                    &[
                        ("↑ ↓", "MOVE"),
                        ("ENTER", "OPEN / USE"),
                        ("SHIFT+ENTER", "USE ANY IN GROUP"),
                        ("→ ←", "EXPAND / COLLAPSE"),
                        ("SPACE", "PIN"),
                        ("CTRL+K", "FILTER"),
                        ("ESC", "CLEAR"),
                    ],
                ))
            }),
    )
    .into_any_element()
}

/// Short chip labels so search and chips share one row.
const fn chip_label(f: LocationFilter) -> &'static str {
    match f {
        LocationFilter::OwnedHardware => "Owned",
        other => other.label(),
    }
}

/// Loading / offline / empty / no-match states.
fn empty_body(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    if app.vm.relays.is_empty() {
        let (title, body) = match app.vm.health_at(Instant::now()) {
            ServiceHealth::Connecting => (
                "Loading relays…",
                "Waiting for burrow-service to report the VPN relay list.",
            ),
            ServiceHealth::Offline | ServiceHealth::Stale => (
                "No relay list",
                "The relay list appears here once burrow-service is reachable again.",
            ),
            ServiceHealth::Live => (
                "No relays reported",
                "burrow-service is connected but reported no VPN relays. Check its logs or try again later.",
            ),
        };
        return list::empty_state(palette, "RELAYS", title, body, None).into_any_element();
    }
    let q = app.vm.search_query.trim().to_string();
    let filter = app.vm.location_filter;
    let what = match (q.is_empty(), filter) {
        (true, f) => format!("No relays carry the {} filter.", f.label()),
        (false, LocationFilter::All) => format!(
            "Nothing matches “{}”. Search covers country, city and relay names.",
            escape_untrusted_text(&q)
        ),
        (false, f) => format!(
            "Nothing matches “{}” with the {} filter.",
            escape_untrusted_text(&q),
            f.label()
        ),
    };
    let clear = ui::button(
        "loc-clear-filters",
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
        "No matching relays",
        what,
        Some(clear),
    )
    .into_any_element()
}

fn render_rows(
    app: &mut BurrowApp,
    range: Range<usize>,
    palette: &ThemePalette,
    enabled: bool,
    focused: bool,
    current_host: &str,
    cx: &mut Context<'_, BurrowApp>,
) -> Vec<AnyElement> {
    let selected = app.lists.locations.selected;
    let rows = app.lists.locations.index.rows();
    let end = range.end.min(rows.len());
    let visible: Vec<(usize, LocRow)> = (range.start..end).map(|i| (i, rows[i])).collect();
    let mut out = Vec::with_capacity(visible.len());
    for (ix, row) in visible {
        let is_sel = selected == Some(ix);
        let el = match row {
            LocRow::Heading { kind, count } => heading_row(palette, kind, count),
            LocRow::Country {
                c,
                relays,
                expanded,
            } => country_row(
                app, palette, ix, c, relays, expanded, is_sel, focused, enabled, cx,
            ),
            LocRow::City {
                c,
                ci,
                relays,
                expanded,
            } => city_row(
                app, palette, ix, c, ci, relays, expanded, is_sel, focused, enabled, cx,
            ),
            LocRow::Relay {
                c,
                ci,
                r,
                pinned_row,
                pinned,
            } => relay_row(
                app,
                palette,
                ix,
                (c, ci, r),
                pinned_row,
                pinned,
                is_sel,
                focused,
                enabled,
                current_host,
                cx,
            ),
        };
        out.push(el);
    }
    out
}

fn heading_row(palette: &ThemePalette, kind: LocHeading, count: u32) -> AnyElement {
    let label = match kind {
        LocHeading::Pinned => format!("★ PINNED · {count}"),
        LocHeading::All => format!("ALL LOCATIONS · {count} RELAYS"),
    };
    div()
        .flex()
        .flex_row()
        .items_end()
        .h(px(LOC_ROW_H))
        .w_full()
        .pb(px(space::SM))
        .border_b_1()
        .border_color(Hsla::from(palette.border_subtle))
        .child(ui::label_mono(palette, label).text_color(Hsla::from(palette.text_secondary)))
        .into_any_element()
}

fn chevron(palette: &ThemePalette, expanded: bool) -> gpui::Div {
    div()
        .w(px(14.0))
        .flex_none()
        .font_family(ui::MONO_FAMILY)
        .text_size(px(tok::LABEL_MONO.0))
        .text_color(Hsla::from(palette.text_muted))
        .child(if expanded { "▾" } else { "▸" })
}

fn count_label(palette: &ThemePalette, n: u32) -> gpui::Div {
    ui::label_mono(
        palette,
        format!("{n} {}", if n == 1 { "RELAY" } else { "RELAYS" }),
    )
    .flex_none()
}

#[allow(clippy::too_many_arguments)]
fn country_row(
    app: &BurrowApp,
    palette: &ThemePalette,
    ix: usize,
    c: u32,
    relays: u32,
    expanded: bool,
    selected: bool,
    focused: bool,
    enabled: bool,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let country = &app.vm.relays[c as usize];
    let use_any = selected.then(|| {
        row_action(
            ElementId::NamedInteger("loc-use-country".into(), ix as u64),
            "USE ANY →",
            palette,
            enabled,
            true,
            move |this, w, cx| this.use_location(c, None, None, w, cx),
            cx,
        )
    });
    row_shell(
        ElementId::NamedInteger("loc-row".into(), ix as u64),
        palette,
        LOC_ROW_H,
        selected,
        focused,
    )
    .pl(px(space::SM))
    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
        this.list_select(Some(ix), true, w, cx);
        this.activate_location_row(ix, false, w, cx);
    }))
    .child(chevron(palette, expanded))
    .child(
        div()
            .min_w_0()
            .text_size(px(19.0))
            .line_height(px(24.0))
            .font_family(ui::DISPLAY_FAMILY)
            .text_color(Hsla::from(palette.text_primary))
            .child(SharedString::from(escape_untrusted_text(&country.name))),
    )
    .child(ui::label_mono(palette, country.code.to_uppercase()))
    .child(div().flex_1())
    .child(count_label(palette, relays))
    .children(use_any)
    .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn city_row(
    app: &BurrowApp,
    palette: &ThemePalette,
    ix: usize,
    c: u32,
    ci: u32,
    relays: u32,
    expanded: bool,
    selected: bool,
    focused: bool,
    enabled: bool,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let city = &app.vm.relays[c as usize].cities[ci as usize];
    let use_any = selected.then(|| {
        row_action(
            ElementId::NamedInteger("loc-use-city".into(), ix as u64),
            "USE ANY →",
            palette,
            enabled,
            true,
            move |this, w, cx| this.use_location(c, Some(ci), None, w, cx),
            cx,
        )
    });
    row_shell(
        ElementId::NamedInteger("loc-row".into(), ix as u64),
        palette,
        LOC_ROW_H,
        selected,
        focused,
    )
    .pl(px(space::SM + space::XL))
    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
        this.list_select(Some(ix), true, w, cx);
        this.activate_location_row(ix, false, w, cx);
    }))
    .child(chevron(palette, expanded))
    .child(
        div()
            .min_w_0()
            .text_size(px(tok::BODY_MD.0))
            .line_height(px(tok::BODY_MD.1))
            .text_color(Hsla::from(palette.text_primary))
            .child(SharedString::from(escape_untrusted_text(&city.name))),
    )
    .child(ui::label_mono(palette, city.code.to_uppercase()))
    .child(div().flex_1())
    .child(count_label(palette, relays))
    .children(use_any)
    .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn relay_row(
    app: &BurrowApp,
    palette: &ThemePalette,
    ix: usize,
    (c, ci, r): (u32, u32, u32),
    pinned_row: bool,
    pinned: bool,
    selected: bool,
    focused: bool,
    enabled: bool,
    current_host: &str,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let country = &app.vm.relays[c as usize];
    let city = &country.cities[ci as usize];
    let relay = &city.relays[r as usize];
    let is_current = !current_host.is_empty() && relay.hostname == current_host;
    let mut tags: Vec<&str> = Vec::with_capacity(3);
    if relay.owned {
        tags.push("OWNED");
    }
    if relay.daita {
        tags.push("DAITA");
    }
    if relay.quic {
        tags.push("QUIC");
    }
    let host_pin = relay.hostname.clone();
    let star_color = Hsla::from(if pinned {
        palette.accent_primary
    } else {
        palette.text_muted
    });
    let hover_star = Hsla::from(palette.text_primary);
    let star = div()
        .id(ElementId::NamedInteger("loc-pin".into(), ix as u64))
        .w(px(18.0))
        .flex_none()
        .text_size(px(14.0))
        .text_color(star_color)
        .cursor_pointer()
        .hover(move |s| s.text_color(hover_star))
        .child(if pinned { "★" } else { "☆" })
        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
            cx.stop_propagation();
            this.dispatch_action(AppAction::TogglePinRelay(host_pin.clone()), cx);
        }));

    let context = pinned_row.then(|| {
        ui::muted(
            palette,
            format!(
                "{} · {}",
                escape_untrusted_text(&country.name),
                escape_untrusted_text(&city.name)
            ),
        )
        .flex_none()
    });
    let provider = (!relay.provider.is_empty()).then(|| {
        ui::muted(palette, escape_untrusted_text(&relay.provider))
            .w(px(96.0))
            .flex_none()
            .text_color(Hsla::from(palette.text_muted))
    });
    let action: AnyElement = if is_current {
        ui::label_mono(palette, "● IN USE")
            .text_color(Hsla::from(palette.status_protected_fg))
            .font_weight(FontWeight::SEMIBOLD)
            .flex_none()
            .into_any_element()
    } else {
        row_action(
            ElementId::NamedInteger("loc-use".into(), ix as u64),
            "USE",
            palette,
            enabled,
            selected,
            move |this, w, cx| this.use_location(c, Some(ci), Some(r), w, cx),
            cx,
        )
        .into_any_element()
    };
    let indent = if pinned_row {
        space::SM
    } else {
        space::SM + space::XL * 2.0
    };
    row_shell(
        ElementId::NamedInteger("loc-row".into(), ix as u64),
        palette,
        LOC_ROW_H,
        selected,
        focused,
    )
    .pl(px(indent))
    .on_click(cx.listener(move |this, ev: &ClickEvent, w, cx| {
        this.list_select(Some(ix), true, w, cx);
        if ev.click_count() >= 2 {
            this.activate_location_row(ix, false, w, cx);
        }
    }))
    .child(star)
    .child(
        div()
            .flex_none()
            .min_w(px(150.0))
            .font_family(ui::MONO_FAMILY)
            .text_size(px(13.0))
            .line_height(px(18.0))
            .text_color(Hsla::from(palette.text_primary))
            .when(selected || is_current, |d| {
                d.font_weight(FontWeight::SEMIBOLD)
            })
            .child(SharedString::from(escape_untrusted_text(&relay.hostname))),
    )
    .children(context)
    .child(
        div()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .child(ui::label_mono(palette, tags.join(" · "))),
    )
    .children(provider)
    .child(
        div()
            .flex()
            .flex_row()
            .flex_none()
            .justify_end()
            .min_w(px(64.0))
            .child(action),
    )
    .into_any_element()
}
