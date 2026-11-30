//! Virtualized list models shared by the Locations and Tailnet screens.
//!
//! Both screens render through GPUI `uniform_list`, so only the visible rows
//! are laid out. The row models below are rebuilt only when their inputs
//! change (data revision, search text, filter chip, expand/collapse); every
//! other render reuses the cached rows. Rows are small `Copy` values that
//! index into the view-model, so no relay or peer data is cloned per frame.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use burrow_proto::v1;
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, ClickEvent, Context, Div, ElementId, Focusable, Hsla, InteractiveElement,
    KeyBinding, ParentElement, ScrollStrategy, SharedString, Stateful, StatefulInteractiveElement,
    Styled, UniformListScrollHandle, Window, actions, div, px,
};

use crate::commands::UiCommand;
use crate::forms::ExitPickerPurpose;
use crate::state::{AppAction, LocationFilter, PeerFilter, Screen, exit_node_id, target_mode};
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind, tok};
use crate::views::BurrowApp;

actions!(
    burrow_list,
    [
        ListPrev,
        ListNext,
        ListFirst,
        ListLast,
        ListActivate,
        ListActivateAlt,
        ListSecondary,
        ListExpand,
        ListCollapse,
        ListEscape
    ]
);

/// Key context of a focused list body.
pub const LIST_CONTEXT: &str = "BurrowList";
/// Key context wrapping the screen's search field (arrows / Enter reach the
/// list while typing).
pub const SEARCH_CONTEXT: &str = "BurrowSearch";

/// Uniform row heights (`uniform_list` measures one row and assumes the rest).
pub const LOC_ROW_H: f32 = 40.0;
pub const PEER_ROW_H: f32 = 44.0;

/// How long the "COPIED" marker stays on a peer row.
pub const COPIED_FOR: Duration = Duration::from_secs(2);

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys(key_bindings());
}

/// List key bindings (separate from [`bind_keys`] so tests can parse them).
pub fn key_bindings() -> Vec<KeyBinding> {
    // The search field's own `Input` context is its direct child context.
    let search = "BurrowSearch > Input";
    vec![
        KeyBinding::new("up", ListPrev, Some(LIST_CONTEXT)),
        KeyBinding::new("down", ListNext, Some(LIST_CONTEXT)),
        KeyBinding::new("home", ListFirst, Some(LIST_CONTEXT)),
        KeyBinding::new("end", ListLast, Some(LIST_CONTEXT)),
        KeyBinding::new("enter", ListActivate, Some(LIST_CONTEXT)),
        KeyBinding::new("shift-enter", ListActivateAlt, Some(LIST_CONTEXT)),
        KeyBinding::new("space", ListSecondary, Some(LIST_CONTEXT)),
        KeyBinding::new("right", ListExpand, Some(LIST_CONTEXT)),
        KeyBinding::new("left", ListCollapse, Some(LIST_CONTEXT)),
        KeyBinding::new("escape", ListEscape, Some(LIST_CONTEXT)),
        // Single-line inputs ignore up/down; send them to the list instead.
        KeyBinding::new("down", ListNext, Some(search)),
        KeyBinding::new("up", ListPrev, Some(search)),
        KeyBinding::new("enter", ListActivate, Some(search)),
    ]
}

// ---------------------------------------------------------------------------
// Locations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocHeading {
    Pinned,
    All,
}

/// One visible row of the Locations list. `c` / `ci` / `r` index into
/// `AppViewModel::relays` (country → city → relay).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocRow {
    Heading {
        kind: LocHeading,
        count: u32,
    },
    Country {
        c: u32,
        relays: u32,
        expanded: bool,
    },
    City {
        c: u32,
        ci: u32,
        relays: u32,
        expanded: bool,
    },
    Relay {
        c: u32,
        ci: u32,
        r: u32,
        /// Row in the pinned section (shows its country / city inline).
        pinned_row: bool,
        pinned: bool,
    },
}

impl LocRow {
    pub const fn selectable(self) -> bool {
        !matches!(self, LocRow::Heading { .. })
    }
}

/// Chip counts (active relays only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayCounts {
    pub all: u32,
    pub pinned: u32,
    pub owned: u32,
    pub daita: u32,
    pub quic: u32,
    pub countries: u32,
}

impl RelayCounts {
    pub const fn for_filter(&self, f: LocationFilter) -> u32 {
        match f {
            LocationFilter::All => self.all,
            LocationFilter::Pinned => self.pinned,
            LocationFilter::OwnedHardware => self.owned,
            LocationFilter::Daita => self.daita,
            LocationFilter::Quic => self.quic,
        }
    }
}

/// Active relay, flattened in display order with lowercase search keys.
#[derive(Debug, Clone)]
struct RelayEntry {
    c: u32,
    ci: u32,
    r: u32,
    host_lc: String,
    owned: bool,
    daita: bool,
    quic: bool,
    pinned: bool,
}

impl RelayEntry {
    fn passes(&self, f: LocationFilter) -> bool {
        match f {
            LocationFilter::All => true,
            LocationFilter::Pinned => self.pinned,
            LocationFilter::OwnedHardware => self.owned,
            LocationFilter::Daita => self.daita,
            LocationFilter::Quic => self.quic,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocQueryKey {
    query: String,
    filter: LocationFilter,
    expanded_rev: u64,
}

/// Search/filter index over the relay tree. Lowercased keys and sort order
/// are computed once per data revision; a keystroke only re-runs the
/// substring scan, and an unchanged render does nothing.
#[derive(Debug, Default)]
pub struct LocationIndex {
    data_rev: Option<u64>,
    entries: Vec<RelayEntry>,
    country_lc: Vec<String>,
    city_lc: Vec<Vec<String>>,
    by_host: HashMap<String, u32>,
    /// Pinned hostnames in pin order (entries indices).
    pinned_order: Vec<u32>,
    query_key: Option<LocQueryKey>,
    rows: Vec<LocRow>,
    pub counts: RelayCounts,
    /// Number of row rebuilds (tests / perf counters).
    pub builds: u64,
    /// Number of data re-indexes.
    pub reindexes: u64,
}

impl LocationIndex {
    pub fn rows(&self) -> &[LocRow] {
        &self.rows
    }

    /// Bring the rows up to date; returns whether they were rebuilt.
    #[allow(clippy::too_many_arguments)]
    pub fn sync(
        &mut self,
        data_rev: u64,
        countries: &[v1::RelayCountry],
        pinned: &[String],
        query: &str,
        filter: LocationFilter,
        expanded: &HashSet<String>,
        expanded_rev: u64,
    ) -> bool {
        let mut dirty = false;
        if self.data_rev != Some(data_rev) {
            self.reindex(countries, pinned);
            self.data_rev = Some(data_rev);
            dirty = true;
        }
        let q = query.trim().to_lowercase();
        let key = LocQueryKey {
            query: q,
            filter,
            expanded_rev,
        };
        if dirty || self.query_key.as_ref() != Some(&key) {
            self.build_rows(countries, &key, expanded);
            self.query_key = Some(key);
            dirty = true;
        }
        dirty
    }

    fn reindex(&mut self, countries: &[v1::RelayCountry], pinned: &[String]) {
        self.reindexes += 1;
        let pinned_set: HashSet<&str> = pinned.iter().map(String::as_str).collect();
        self.country_lc = countries
            .iter()
            .map(|c| format!("{} {}", c.name, c.code).to_lowercase())
            .collect();
        self.city_lc = countries
            .iter()
            .map(|c| {
                c.cities
                    .iter()
                    .map(|city| format!("{} {}", city.name, city.code).to_lowercase())
                    .collect()
            })
            .collect();

        let mut country_order: Vec<usize> = (0..countries.len()).collect();
        country_order.sort_by(|&a, &b| countries[a].name.cmp(&countries[b].name));
        self.entries.clear();
        let mut counts = RelayCounts::default();
        for c in country_order {
            let country = &countries[c];
            let mut city_order: Vec<usize> = (0..country.cities.len()).collect();
            city_order.sort_by(|&a, &b| country.cities[a].name.cmp(&country.cities[b].name));
            let mut any = false;
            for ci in city_order {
                let city = &country.cities[ci];
                let mut relay_order: Vec<usize> = (0..city.relays.len())
                    .filter(|&r| city.relays[r].active)
                    .collect();
                relay_order.sort_by(|&a, &b| city.relays[a].hostname.cmp(&city.relays[b].hostname));
                for r in relay_order {
                    let relay = &city.relays[r];
                    let is_pinned = pinned_set.contains(relay.hostname.as_str());
                    counts.all += 1;
                    counts.pinned += u32::from(is_pinned);
                    counts.owned += u32::from(relay.owned);
                    counts.daita += u32::from(relay.daita);
                    counts.quic += u32::from(relay.quic);
                    any = true;
                    self.entries.push(RelayEntry {
                        c: idx(c),
                        ci: idx(ci),
                        r: idx(r),
                        host_lc: relay.hostname.to_lowercase(),
                        owned: relay.owned,
                        daita: relay.daita,
                        quic: relay.quic,
                        pinned: is_pinned,
                    });
                }
            }
            counts.countries += u32::from(any);
        }
        self.counts = counts;
        self.by_host = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let (c, ci, r) = (e.c as usize, e.ci as usize, e.r as usize);
                (countries[c].cities[ci].relays[r].hostname.clone(), idx(i))
            })
            .collect();
        self.pinned_order = pinned
            .iter()
            .filter_map(|h| self.by_host.get(h).copied())
            .collect();
    }

    fn matches(&self, e: &RelayEntry, q: &str) -> bool {
        q.is_empty()
            || e.host_lc.contains(q)
            || self.country_lc[e.c as usize].contains(q)
            || self.city_lc[e.c as usize][e.ci as usize].contains(q)
    }

    fn build_rows(
        &mut self,
        countries: &[v1::RelayCountry],
        key: &LocQueryKey,
        expanded: &HashSet<String>,
    ) {
        self.builds += 1;
        let q = key.query.as_str();
        let filter = key.filter;
        let force_open = !q.is_empty() || filter != LocationFilter::All;
        let mut rows = Vec::with_capacity(self.rows.capacity().max(64));

        if filter != LocationFilter::Pinned {
            let pins: Vec<u32> = self
                .pinned_order
                .iter()
                .copied()
                .filter(|&i| {
                    let e = &self.entries[i as usize];
                    e.passes(filter) && self.matches(e, q)
                })
                .collect();
            if !pins.is_empty() {
                rows.push(LocRow::Heading {
                    kind: LocHeading::Pinned,
                    count: idx(pins.len()),
                });
                rows.extend(pins.into_iter().map(|i| {
                    let e = &self.entries[i as usize];
                    LocRow::Relay {
                        c: e.c,
                        ci: e.ci,
                        r: e.r,
                        pinned_row: true,
                        pinned: true,
                    }
                }));
            }
        }

        let matched: Vec<u32> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.passes(filter) && self.matches(e, q))
            .map(|(i, _)| idx(i))
            .collect();
        if matched.is_empty() {
            // Only pinned rows (if any) remain; a lone section heading with
            // nothing under it would read as broken.
            if rows.len() <= 1 {
                rows.clear();
            }
            self.rows = rows;
            return;
        }
        rows.push(LocRow::Heading {
            kind: LocHeading::All,
            count: idx(matched.len()),
        });

        let mut i = 0;
        while i < matched.len() {
            let c = self.entries[matched[i] as usize].c;
            let end = run_end(&matched, i, |e| self.entries[e as usize].c == c);
            let code = &countries[c as usize].code;
            let open = force_open || expanded.contains(code.as_str());
            rows.push(LocRow::Country {
                c,
                relays: idx(end - i),
                expanded: open,
            });
            if open {
                let mut j = i;
                while j < end {
                    let ci = self.entries[matched[j] as usize].ci;
                    let city_end =
                        run_end(&matched[..end], j, |e| self.entries[e as usize].ci == ci);
                    let city_open = force_open
                        || expanded.contains(&city_key(
                            code,
                            &countries[c as usize].cities[ci as usize].code,
                        ));
                    rows.push(LocRow::City {
                        c,
                        ci,
                        relays: idx(city_end - j),
                        expanded: city_open,
                    });
                    if city_open {
                        rows.extend(matched[j..city_end].iter().map(|&m| {
                            let e = &self.entries[m as usize];
                            LocRow::Relay {
                                c: e.c,
                                ci: e.ci,
                                r: e.r,
                                pinned_row: false,
                                pinned: e.pinned,
                            }
                        }));
                    }
                    j = city_end;
                }
            }
            i = end;
        }
        self.rows = rows;
    }
}

/// First index after `start` where `same` stops holding.
fn run_end(v: &[u32], start: usize, same: impl Fn(u32) -> bool) -> usize {
    let mut end = start + 1;
    while end < v.len() && same(v[end]) {
        end += 1;
    }
    end
}

fn idx(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

pub fn city_key(country: &str, city: &str) -> String {
    format!("{country}/{city}")
}

/// Locations screen list state (selection, expansion, scroll, cache).
#[derive(Debug, Default)]
pub struct LocationList {
    pub index: LocationIndex,
    pub expanded: HashSet<String>,
    expanded_rev: u64,
    pub selected: Option<usize>,
    pub scroll: UniformListScrollHandle,
}

impl LocationList {
    pub fn sync(&mut self, vm: &crate::state::AppViewModel) {
        let rebuilt = self.index.sync(
            vm.list_rev,
            &vm.relays,
            &vm.pinned_relays,
            &vm.search_query,
            vm.location_filter,
            &self.expanded,
            self.expanded_rev,
        );
        if rebuilt {
            let len = self.index.rows().len();
            self.selected = self.selected.filter(|&s| s < len);
        }
    }

    pub fn toggle(&mut self, key: String) {
        if !self.expanded.remove(&key) {
            self.expanded.insert(key);
        }
        self.expanded_rev += 1;
    }

    fn set_open(&mut self, key: String, open: bool) {
        let changed = if open {
            self.expanded.insert(key)
        } else {
            self.expanded.remove(&key)
        };
        if changed {
            self.expanded_rev += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Tailnet peers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCounts {
    pub all: u32,
    pub online: u32,
    pub exit_nodes: u32,
}

impl PeerCounts {
    pub const fn for_filter(&self, f: PeerFilter) -> u32 {
        match f {
            PeerFilter::All => self.all,
            PeerFilter::Online => self.online,
            PeerFilter::ExitNodes => self.exit_nodes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerQueryKey {
    query: String,
    filter: PeerFilter,
}

/// Search/filter index over tailnet peers (online first, then by name).
#[derive(Debug, Default)]
pub struct PeerIndex {
    data_rev: Option<u64>,
    order: Vec<u32>,
    hay: Vec<String>,
    query_key: Option<PeerQueryKey>,
    rows: Vec<u32>,
    pub counts: PeerCounts,
    pub builds: u64,
    pub reindexes: u64,
}

impl PeerIndex {
    /// Indices into `AppViewModel::tailnet_peers`, in display order.
    pub fn rows(&self) -> &[u32] {
        &self.rows
    }

    pub fn sync(
        &mut self,
        data_rev: u64,
        peers: &[v1::TailnetPeer],
        query: &str,
        filter: PeerFilter,
    ) -> bool {
        let mut dirty = false;
        if self.data_rev != Some(data_rev) {
            self.reindexes += 1;
            self.hay = peers
                .iter()
                .map(|p| {
                    format!(
                        "{} {} {} {}",
                        p.hostname,
                        p.dns_name,
                        p.os,
                        p.addresses.join(" ")
                    )
                    .to_lowercase()
                })
                .collect();
            let mut order: Vec<u32> = (0..peers.len()).map(idx).collect();
            order.sort_by(|&a, &b| {
                let (pa, pb) = (&peers[a as usize], &peers[b as usize]);
                pb.online
                    .cmp(&pa.online)
                    .then_with(|| pa.hostname.to_lowercase().cmp(&pb.hostname.to_lowercase()))
            });
            self.order = order;
            self.counts = PeerCounts {
                all: idx(peers.len()),
                online: idx(peers.iter().filter(|p| p.online).count()),
                exit_nodes: idx(peers.iter().filter(|p| p.exit_node_option).count()),
            };
            self.data_rev = Some(data_rev);
            dirty = true;
        }
        let key = PeerQueryKey {
            query: query.trim().to_lowercase(),
            filter,
        };
        if dirty || self.query_key.as_ref() != Some(&key) {
            self.builds += 1;
            let q = key.query.as_str();
            self.rows = self
                .order
                .iter()
                .copied()
                .filter(|&i| {
                    let p = &peers[i as usize];
                    let pass = match filter {
                        PeerFilter::All => true,
                        PeerFilter::Online => p.online,
                        PeerFilter::ExitNodes => p.exit_node_option,
                    };
                    pass && (q.is_empty() || self.hay[i as usize].contains(q))
                })
                .collect();
            self.query_key = Some(key);
            dirty = true;
        }
        dirty
    }
}

#[derive(Debug, Default)]
pub struct PeerList {
    pub index: PeerIndex,
    pub selected: Option<usize>,
    pub scroll: UniformListScrollHandle,
    /// Peer id whose IP was just copied, and when.
    pub copied: Option<(String, Instant)>,
}

impl PeerList {
    pub fn sync(&mut self, vm: &crate::state::AppViewModel) {
        if self.index.sync(
            vm.list_rev,
            &vm.tailnet_peers,
            &vm.search_query,
            vm.peer_filter,
        ) {
            let len = self.index.rows().len();
            self.selected = self.selected.filter(|&s| s < len);
        }
    }

    pub fn copied_recently(&self, id: &str) -> bool {
        self.copied
            .as_ref()
            .is_some_and(|(c, t)| c == id && t.elapsed() < COPIED_FOR)
    }
}

/// Per-screen list state owned by [`BurrowApp`].
#[derive(Debug, Default)]
pub struct Lists {
    pub locations: LocationList,
    pub peers: PeerList,
}

// ---------------------------------------------------------------------------
// Selection movement (pure)
// ---------------------------------------------------------------------------

/// Next selectable index from `cur` by `delta` (clamped, skipping
/// non-selectable rows). `None` selection starts at the first/last row.
pub fn step(
    len: usize,
    cur: Option<usize>,
    delta: isize,
    selectable: impl Fn(usize) -> bool,
) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let mut i = match cur {
        None if delta >= 0 => {
            return (0..len).find(|&i| selectable(i));
        }
        None => return (0..len).rev().find(|&i| selectable(i)),
        Some(c) => c.min(len - 1),
    };
    let dir = delta.signum();
    let mut remaining = delta.unsigned_abs();
    let mut last_ok = cur.filter(|&c| c < len && selectable(c));
    while remaining > 0 {
        let next = i as isize + dir;
        if next < 0 || next >= len as isize {
            break;
        }
        i = next as usize;
        if selectable(i) {
            last_ok = Some(i);
            remaining -= 1;
        }
    }
    last_ok.or_else(|| (0..len).find(|&i| selectable(i)))
}

// ---------------------------------------------------------------------------
// Keyboard / click handlers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub enum Move {
    By(isize),
    First,
    Last,
}

impl BurrowApp {
    /// Focus handle of the active screen's list body.
    pub fn list_focus(&self, window: &mut Window, cx: &mut App) -> Option<gpui::FocusHandle> {
        let id = match self.vm.active_screen {
            Screen::Locations => "loc-list",
            Screen::Tailnet => "peer-list",
            _ => return None,
        };
        Some(crate::ui::focus_handle_for(&id.into(), window, cx))
    }

    pub fn list_move(&mut self, m: Move, window: &mut Window, cx: &mut Context<'_, Self>) {
        let pick = |len: usize, cur: Option<usize>, sel: &dyn Fn(usize) -> bool| match m {
            Move::By(d) => step(len, cur, d, sel),
            Move::First => step(len, None, 1, sel),
            Move::Last => step(len, None, -1, sel),
        };
        let (cur, next) = match self.vm.active_screen {
            Screen::Locations => {
                let rows = self.lists.locations.index.rows();
                let cur = self.lists.locations.selected;
                (cur, pick(rows.len(), cur, &|i| rows[i].selectable()))
            }
            Screen::Tailnet => {
                let cur = self.lists.peers.selected;
                (
                    cur,
                    pick(self.lists.peers.index.rows().len(), cur, &|_| true),
                )
            }
            _ => return,
        };
        let down = match (m, cur, next) {
            (Move::First, ..) => false,
            (Move::Last, ..) => true,
            (_, Some(a), Some(b)) => b >= a,
            _ => true,
        };
        self.list_select(next, down, window, cx);
    }

    /// Select a row, keep it in view and move keyboard focus to the list.
    pub fn list_select(
        &mut self,
        ix: Option<usize>,
        scroll_down: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let strategy = if scroll_down {
            ScrollStrategy::Bottom
        } else {
            ScrollStrategy::Top
        };
        match self.vm.active_screen {
            Screen::Locations => {
                self.lists.locations.selected = ix;
                if let Some(i) = ix {
                    // Keep the section heading visible above the first row.
                    let target = if !scroll_down && i <= 1 { 0 } else { i };
                    self.lists.locations.scroll.scroll_to_item(target, strategy);
                }
            }
            Screen::Tailnet => {
                self.lists.peers.selected = ix;
                if let Some(i) = ix {
                    self.lists.peers.scroll.scroll_to_item(i, strategy);
                }
            }
            _ => return,
        }
        if ix.is_some()
            && let Some(h) = self.list_focus(window, cx)
        {
            window.focus(&h);
        }
        cx.notify();
    }

    /// Whether a key action should act on the list: true when the list body
    /// or the search field has focus (a focused row button handles its own
    /// Enter/Space as a click).
    fn list_owns_keys(&self, window: &mut Window, cx: &mut App) -> bool {
        let list = self.list_focus(window, cx);
        let search = self.inputs.search.read(cx).focus_handle(cx);
        list.is_some_and(|h| h.is_focused(window)) || search.is_focused(window)
    }

    pub fn list_activate(&mut self, alt: bool, window: &mut Window, cx: &mut Context<'_, Self>) {
        if !self.list_owns_keys(window, cx) {
            cx.propagate();
            return;
        }
        match self.vm.active_screen {
            Screen::Locations => {
                let Some(i) = self.lists.locations.selected else {
                    self.list_move(Move::First, window, cx);
                    return;
                };
                self.activate_location_row(i, alt, window, cx);
            }
            Screen::Tailnet => {
                let Some(i) = self.lists.peers.selected else {
                    self.list_move(Move::First, window, cx);
                    return;
                };
                if let Some(&p) = self.lists.peers.index.rows().get(i) {
                    self.copy_peer_ip(p as usize, cx);
                }
            }
            _ => cx.propagate(),
        }
    }

    pub fn activate_location_row(
        &mut self,
        i: usize,
        alt: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(&row) = self.lists.locations.index.rows().get(i) else {
            return;
        };
        match row {
            LocRow::Heading { .. } => {}
            LocRow::Country { c, .. } => {
                let code = self.vm.relays[c as usize].code.clone();
                if alt {
                    self.use_location(c, None, None, window, cx);
                } else {
                    self.lists.locations.toggle(code);
                    cx.notify();
                }
            }
            LocRow::City { c, ci, .. } => {
                if alt {
                    self.use_location(c, Some(ci), None, window, cx);
                } else {
                    let country = &self.vm.relays[c as usize];
                    let key = city_key(&country.code, &country.cities[ci as usize].code);
                    self.lists.locations.toggle(key);
                    cx.notify();
                }
            }
            LocRow::Relay { c, ci, r, .. } => self.use_location(c, Some(ci), Some(r), window, cx),
        }
    }

    pub fn use_location(
        &mut self,
        c: u32,
        ci: Option<u32>,
        r: Option<u32>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(country) = self.vm.relays.get(c as usize) else {
            return;
        };
        let city = ci.and_then(|ci| country.cities.get(ci as usize));
        let location = v1::RelayLocation {
            country_code: country.code.clone(),
            city_code: city.map(|c| c.code.clone()).unwrap_or_default(),
            hostname: r
                .and_then(|r| city.and_then(|c| c.relays.get(r as usize)))
                .map(|r| r.hostname.clone())
                .unwrap_or_default(),
        };
        self.send_command(UiCommand::SetLocation { location }, window, cx);
    }

    pub fn list_secondary(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if !self.list_owns_keys(window, cx) {
            cx.propagate();
            return;
        }
        match self.vm.active_screen {
            Screen::Locations => {
                let Some(i) = self.lists.locations.selected else {
                    return;
                };
                if let Some(LocRow::Relay { c, ci, r, .. }) =
                    self.lists.locations.index.rows().get(i).copied()
                {
                    let host = self.vm.relays[c as usize].cities[ci as usize].relays[r as usize]
                        .hostname
                        .clone();
                    self.dispatch_action(AppAction::TogglePinRelay(host), cx);
                }
            }
            Screen::Tailnet => {
                let Some(&p) = self
                    .lists
                    .peers
                    .selected
                    .and_then(|i| self.lists.peers.index.rows().get(i))
                else {
                    return;
                };
                self.use_peer_as_exit(p as usize, window, cx);
            }
            _ => cx.propagate(),
        }
    }

    /// Open the exit-node picker preselecting peer `p` (when allowed).
    pub fn use_peer_as_exit(&mut self, p: usize, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Some(peer) = self.vm.tailnet_peers.get(p) else {
            return;
        };
        let mode = target_mode(&self.vm.service_state);
        let current = exit_node_id(&self.vm.service_state) == Some(peer.id.as_str());
        if !peer.exit_node_option
            || !peer.online
            || current
            || mode == Some(burrow_core::mode::RoutingMode::C)
        {
            return;
        }
        let purpose = if mode == Some(burrow_core::mode::RoutingMode::D) {
            ExitPickerPurpose::ChangeInModeD
        } else {
            ExitPickerPurpose::EnterModeD
        };
        let id = peer.id.clone();
        self.open_exit_picker(purpose, Some(id), window, cx);
    }

    pub fn copy_peer_ip(&mut self, p: usize, cx: &mut Context<'_, Self>) {
        let Some(peer) = self.vm.tailnet_peers.get(p) else {
            return;
        };
        let Some(ip) = peer.addresses.first() else {
            return;
        };
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(ip.clone()));
        self.lists.peers.copied = Some((peer.id.clone(), Instant::now()));
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED_FOR).await;
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
        cx.notify();
    }

    pub fn list_expand(&mut self, open: bool, window: &mut Window, cx: &mut Context<'_, Self>) {
        if !self.vm.active_screen.eq(&Screen::Locations) {
            cx.propagate();
            return;
        }
        let Some(i) = self.lists.locations.selected else {
            return;
        };
        let rows = self.lists.locations.index.rows();
        let Some(&row) = rows.get(i) else {
            return;
        };
        let (key, expanded) = match row {
            LocRow::Country { c, expanded, .. } => {
                (self.vm.relays[c as usize].code.clone(), expanded)
            }
            LocRow::City {
                c, ci, expanded, ..
            } => {
                let country = &self.vm.relays[c as usize];
                (
                    city_key(&country.code, &country.cities[ci as usize].code),
                    expanded,
                )
            }
            LocRow::Relay { .. } | LocRow::Heading { .. } => {
                if !open {
                    // Left on a leaf selects its parent row.
                    let parent = (0..i)
                        .rev()
                        .find(|&j| matches!(rows[j], LocRow::City { .. } | LocRow::Country { .. }));
                    if parent.is_some() {
                        self.list_select(parent, false, window, cx);
                    }
                }
                return;
            }
        };
        if open && expanded {
            self.list_move(Move::By(1), window, cx);
        } else if !open && !expanded {
            let parent = matches!(row, LocRow::City { .. })
                .then(|| {
                    (0..i)
                        .rev()
                        .find(|&j| matches!(rows[j], LocRow::Country { .. }))
                })
                .flatten();
            if parent.is_some() {
                self.list_select(parent, false, window, cx);
            }
        } else {
            self.lists.locations.set_open(key, open);
            cx.notify();
        }
    }

    pub fn list_escape(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let list = match self.vm.active_screen {
            Screen::Locations => &mut self.lists.locations.selected,
            Screen::Tailnet => &mut self.lists.peers.selected,
            _ => {
                cx.propagate();
                return;
            }
        };
        if list.take().is_none() {
            self.inputs
                .search
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.restore_focus(window);
        cx.notify();
    }

    /// Reset search text and the active screen's filter chip.
    pub fn clear_list_filters(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.inputs
            .search
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.vm.search_query.clear();
        match self.vm.active_screen {
            Screen::Locations => self.vm.location_filter = LocationFilter::All,
            Screen::Tailnet => self.vm.peer_filter = PeerFilter::All,
            _ => {}
        }
        cx.notify();
    }
}

// ---------------------------------------------------------------------------
// Debug-only mock data (`BURROW_UI_MOCK=1`)
// ---------------------------------------------------------------------------

/// Populate relays and tailnet peers with synthetic data so the lists can be
/// reviewed without a running service. Never compiled into release logic
/// paths: callers gate on `cfg!(debug_assertions)`.
pub fn apply_mock(vm: &mut crate::state::AppViewModel) {
    vm.relays = mock_relays(28, 4, 9);
    vm.tailnet_peers = mock_peers(64);
    if vm.pinned_relays.is_empty() {
        vm.pinned_relays = vec!["se-got-wg-003".into(), "ch-zrh-wg-001".into()];
    }
    let tailnet = vm
        .service_state
        .tailnet
        .get_or_insert_with(v1::TailnetSummary::default);
    tailnet.tailnet_name = "burrow-lab.example".into();
    tailnet.self_hostname = "studio-desktop".into();
    tailnet.self_addresses = vec!["100.64.0.1".into(), "fd7a:115c:a1e0::1".into()];
    vm.list_rev += 1;
}

/// Country code, name, and (city code, city name) pairs.
type MockPlace = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const MOCK_PLACES: [MockPlace; 28] = [
    (
        "au",
        "Australia",
        &[("syd", "Sydney"), ("mel", "Melbourne"), ("per", "Perth")],
    ),
    ("at", "Austria", &[("vie", "Vienna")]),
    ("be", "Belgium", &[("bru", "Brussels")]),
    ("br", "Brazil", &[("sao", "Sao Paulo")]),
    (
        "ca",
        "Canada",
        &[
            ("tor", "Toronto"),
            ("van", "Vancouver"),
            ("mtr", "Montreal"),
        ],
    ),
    ("ch", "Switzerland", &[("zrh", "Zurich")]),
    ("cz", "Czechia", &[("prg", "Prague")]),
    (
        "de",
        "Germany",
        &[
            ("fra", "Frankfurt"),
            ("ber", "Berlin"),
            ("dus", "Dusseldorf"),
        ],
    ),
    ("dk", "Denmark", &[("cph", "Copenhagen")]),
    (
        "es",
        "Spain",
        &[("mad", "Madrid"), ("bcn", "Barcelona"), ("vlc", "Valencia")],
    ),
    ("fi", "Finland", &[("hel", "Helsinki")]),
    (
        "fr",
        "France",
        &[("par", "Paris"), ("mrs", "Marseille"), ("bod", "Bordeaux")],
    ),
    (
        "gb",
        "United Kingdom",
        &[("lon", "London"), ("man", "Manchester"), ("glw", "Glasgow")],
    ),
    ("hk", "Hong Kong", &[("hkg", "Hong Kong")]),
    ("ie", "Ireland", &[("dub", "Dublin")]),
    ("it", "Italy", &[("mil", "Milan"), ("pmo", "Palermo")]),
    ("jp", "Japan", &[("tyo", "Tokyo"), ("osa", "Osaka")]),
    ("nl", "Netherlands", &[("ams", "Amsterdam")]),
    ("no", "Norway", &[("osl", "Oslo"), ("svg", "Stavanger")]),
    ("nz", "New Zealand", &[("akl", "Auckland")]),
    ("pl", "Poland", &[("waw", "Warsaw")]),
    ("pt", "Portugal", &[("lis", "Lisbon")]),
    ("ro", "Romania", &[("buh", "Bucharest")]),
    ("rs", "Serbia", &[("beg", "Belgrade")]),
    (
        "se",
        "Sweden",
        &[
            ("got", "Gothenburg"),
            ("mma", "Malmo"),
            ("sto", "Stockholm"),
        ],
    ),
    ("sg", "Singapore", &[("sin", "Singapore")]),
    (
        "us",
        "United States",
        &[
            ("nyc", "New York"),
            ("chi", "Chicago"),
            ("lax", "Los Angeles"),
            ("sea", "Seattle"),
        ],
    ),
    ("za", "South Africa", &[("jnb", "Johannesburg")]),
];

/// `countries` countries (repeating the place table when larger), up to
/// `max_cities` cities each and 2..=`max_relays` relays per city.
pub fn mock_relays(
    countries: usize,
    max_cities: usize,
    max_relays: usize,
) -> Vec<v1::RelayCountry> {
    const PROVIDERS: [&str; 5] = ["DataPacket", "M247", "xtom", "Blix", "31173"];
    (0..countries)
        .map(|n| {
            let (code, name, cities) = MOCK_PLACES[n % MOCK_PLACES.len()];
            let lap = n / MOCK_PLACES.len();
            let (code, name) = if lap == 0 {
                (code.to_string(), name.to_string())
            } else {
                (format!("{code}{lap}"), format!("{name} {lap}"))
            };
            v1::RelayCountry {
                cities: cities
                    .iter()
                    .take(max_cities)
                    .enumerate()
                    .map(|(k, (ccode, cname))| v1::RelayCity {
                        code: (*ccode).to_string(),
                        name: (*cname).to_string(),
                        latitude: 0.0,
                        longitude: 0.0,
                        relays: (1..=2 + (n * 7 + k * 3) % max_relays.max(1))
                            .map(|r| {
                                let h = n * 31 + k * 7 + r;
                                v1::Relay {
                                    hostname: format!("{code}-{ccode}-wg-{r:03}"),
                                    active: h % 17 != 0,
                                    owned: h % 3 == 0,
                                    provider: PROVIDERS[h % PROVIDERS.len()].to_string(),
                                    daita: h % 4 != 1,
                                    quic: h % 5 == 0,
                                }
                            })
                            .collect(),
                    })
                    .collect(),
                code,
                name,
            }
        })
        .collect()
}

pub fn mock_peers(n: usize) -> Vec<v1::TailnetPeer> {
    const NAMES: [&str; 16] = [
        "atlas",
        "build-runner",
        "nas",
        "pixel-8",
        "studio-laptop",
        "garage-pi",
        "media",
        "ci-arm64",
        "kitchen-tablet",
        "edge-fra",
        "edge-sea",
        "backup",
        "printer-bridge",
        "lab-router",
        "dev-vm",
        "phone",
    ];
    const OS: [&str; 6] = ["linux", "windows", "macOS", "android", "iOS", "freebsd"];
    (0..n)
        .map(|i| {
            let base = NAMES[i % NAMES.len()];
            let hostname = if i < NAMES.len() {
                base.to_string()
            } else {
                format!("{base}-{}", i / NAMES.len() + 1)
            };
            v1::TailnetPeer {
                id: format!("n{i:04}"),
                dns_name: format!("{hostname}.burrow-lab.example."),
                addresses: vec![
                    format!("100.{}.{}.{}", 64 + i % 8, (i * 37) % 250, 2 + i % 250),
                    format!("fd7a:115c:a1e0::{:x}", 2 + i),
                ],
                online: i % 3 != 2,
                exit_node_option: base.starts_with("edge") || i % 11 == 0,
                is_exit_node: false,
                os: OS[i % OS.len()].to_string(),
                last_seen: None,
                tags: Vec::new(),
                hostname,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Shared row widgets (hairline rows, mono labels; no boxed cards)
// ---------------------------------------------------------------------------

/// Group name for row hover styling.
pub const ROW_GROUP: &str = "burrow-list-row";

/// Uniform-height hairline row. `selected` adds a fill and a leading marker
/// (accent while the list has keyboard focus).
pub fn row_shell(
    id: impl Into<ElementId>,
    palette: &ThemePalette,
    height: f32,
    selected: bool,
    list_focused: bool,
) -> Stateful<Div> {
    let marker = if list_focused {
        Hsla::from(palette.accent_primary)
    } else {
        Hsla::from(palette.border_strong)
    };
    let hover = Hsla::from(palette.bg_elevated);
    div()
        .id(id)
        .group(ROW_GROUP)
        .relative()
        .flex()
        .flex_row()
        .items_center()
        .flex_none()
        .w_full()
        .h(px(height))
        .pr(px(space::MD))
        .gap(px(space::MD))
        .border_b_1()
        .border_color(Hsla::from(palette.border_subtle))
        .cursor_pointer()
        .map(|d| {
            if selected {
                d.bg(Hsla::from(palette.bg_subtle)).child(
                    div()
                        .absolute()
                        .left(px(0.0))
                        .top(px(space::SM))
                        .bottom(px(space::SM))
                        .w(px(2.0))
                        .rounded(px(tok::R_PILL))
                        .bg(marker),
                )
            } else {
                d.hover(move |s| s.bg(hover))
            }
        })
}

/// Compact mono text action inside a row. Not a tab stop: the list's
/// keyboard bindings cover the same actions (see [`key_hints`]).
pub fn row_action(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: &ThemePalette,
    enabled: bool,
    emphasized: bool,
    on_click: impl Fn(&mut BurrowApp, &mut Window, &mut Context<'_, BurrowApp>) + 'static,
    cx: &mut Context<'_, BurrowApp>,
) -> Stateful<Div> {
    let fg = if !enabled {
        Hsla::from(palette.text_muted)
    } else if emphasized {
        Hsla::from(palette.text_primary)
    } else {
        Hsla::from(palette.text_secondary)
    };
    let border = if emphasized && enabled {
        Hsla::from(palette.border_strong)
    } else {
        Hsla::from(palette.border_subtle)
    };
    let (hover_fg, hover_border) = (
        Hsla::from(palette.text_primary),
        Hsla::from(palette.border_strong),
    );
    div()
        .id(id)
        .flex()
        .flex_none()
        .items_center()
        .h(px(24.0))
        .px(px(space::SM))
        .rounded(px(tok::R_XS))
        .border_1()
        .border_color(border)
        .font_family(ui::MONO_FAMILY)
        .text_size(px(tok::LABEL_MONO.0))
        .line_height(px(tok::LABEL_MONO.1))
        .text_color(fg)
        .whitespace_nowrap()
        .child(label.into())
        .map(|d| {
            if enabled {
                d.cursor_pointer()
                    .hover(move |s| s.text_color(hover_fg).border_color(hover_border))
                    .on_click(cx.listener(move |this, _: &ClickEvent, w, cx| {
                        cx.stop_propagation();
                        on_click(this, w, cx);
                    }))
            } else {
                d.cursor_not_allowed()
            }
        })
}

/// Filter chip: label plus a mono count.
#[allow(clippy::too_many_arguments)]
pub fn chip(
    id: impl Into<ElementId>,
    label: &'static str,
    count: u32,
    selected: bool,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
    on_click: impl Fn(&mut BurrowApp, &ClickEvent, &mut Window, &mut Context<'_, BurrowApp>) + 'static,
) -> Stateful<Div> {
    ui::button(
        id,
        label,
        palette,
        if selected {
            ButtonKind::Selected
        } else {
            ButtonKind::Ghost
        },
        true,
        window,
        cx,
        on_click,
    )
    .child(
        div()
            .font_family(ui::MONO_FAMILY)
            .text_size(px(tok::LABEL_MONO.0))
            .text_color(Hsla::from(if selected {
                palette.text_secondary
            } else {
                palette.text_muted
            }))
            .child(SharedString::from(count.to_string())),
    )
}

/// Intentional empty state: mono label, serif headline, one line of help
/// and an optional action, on the same left edge as the rows.
pub fn empty_state(
    palette: &ThemePalette,
    label: &'static str,
    title: impl Into<SharedString>,
    body: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .gap(px(space::MD))
        .pt(px(space::XL))
        .pb(px(space::XL))
        .child(ui::label_mono(palette, label))
        .child(ui::value_serif(palette, title))
        .child(div().max_w(px(560.0)).child(ui::muted(palette, body)))
        .children(action.map(|a| div().flex().flex_row().pt(px(space::SM)).child(a)))
}

/// Footer row of keyboard hints (mono micro-labels).
pub fn key_hints(palette: &ThemePalette, hints: &[(&'static str, &'static str)]) -> Div {
    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_x(px(space::LG))
        .gap_y(px(space::XS))
        .pt(px(space::SM));
    for (key, what) in hints {
        row = row.child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::XS + space::XXS))
                .child(ui::label_mono(palette, *key).text_color(Hsla::from(palette.text_secondary)))
                .child(ui::label_mono(palette, *what)),
        );
    }
    row
}

/// Wrapper for the screen's search field: arrows / Enter drive the list.
pub fn search_field(app: &BurrowApp, cx: &mut Context<'_, BurrowApp>) -> Div {
    div()
        .key_context(SEARCH_CONTEXT)
        .on_action(cx.listener(|this, _: &ListNext, w, cx| this.list_move(Move::By(1), w, cx)))
        .on_action(cx.listener(|this, _: &ListPrev, w, cx| this.list_move(Move::By(-1), w, cx)))
        .on_action(cx.listener(|this, _: &ListActivate, w, cx| this.list_activate(false, w, cx)))
        .flex_1()
        .min_w(px(200.0))
        .child(ui::TextInput::new(&app.inputs.search))
}

/// Attach the list key actions to a focusable list body.
pub fn with_list_actions(body: Stateful<Div>, cx: &mut Context<'_, BurrowApp>) -> Stateful<Div> {
    body.key_context(LIST_CONTEXT)
        .on_action(cx.listener(|this, _: &ListNext, w, cx| this.list_move(Move::By(1), w, cx)))
        .on_action(cx.listener(|this, _: &ListPrev, w, cx| this.list_move(Move::By(-1), w, cx)))
        .on_action(cx.listener(|this, _: &ListFirst, w, cx| this.list_move(Move::First, w, cx)))
        .on_action(cx.listener(|this, _: &ListLast, w, cx| this.list_move(Move::Last, w, cx)))
        .on_action(cx.listener(|this, _: &ListActivate, w, cx| this.list_activate(false, w, cx)))
        .on_action(cx.listener(|this, _: &ListActivateAlt, w, cx| this.list_activate(true, w, cx)))
        .on_action(cx.listener(|this, _: &ListSecondary, w, cx| this.list_secondary(w, cx)))
        .on_action(cx.listener(|this, _: &ListExpand, w, cx| this.list_expand(true, w, cx)))
        .on_action(cx.listener(|this, _: &ListCollapse, w, cx| this.list_expand(false, w, cx)))
        .on_action(cx.listener(|this, _: &ListEscape, w, cx| this.list_escape(w, cx)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thousand_relays() -> Vec<v1::RelayCountry> {
        // 112 countries × ≤4 cities × 2..=10 relays ≈ 1000+ relays.
        let r = mock_relays(112, 4, 9);
        let n: usize = r
            .iter()
            .flat_map(|c| &c.cities)
            .map(|c| c.relays.len())
            .sum();
        assert!(n >= 1000, "fixture has {n} relays");
        r
    }

    #[test]
    fn location_rows_are_cached_and_cheap_for_1000_relays() {
        let data = thousand_relays();
        let pinned = vec!["se-got-wg-003".to_string()];
        let none = HashSet::new();
        let mut ix = LocationIndex::default();

        let t = Instant::now();
        assert!(ix.sync(1, &data, &pinned, "", LocationFilter::All, &none, 0));
        // Collapsed by default: pinned heading + pinned row + heading + countries.
        assert_eq!(ix.rows().len(), 3 + 112);

        // Unchanged inputs never rebuild (this is the per-frame path).
        for _ in 0..1000 {
            assert!(!ix.sync(1, &data, &pinned, "", LocationFilter::All, &none, 0));
        }
        assert_eq!((ix.builds, ix.reindexes), (1, 1));

        // Each keystroke re-filters without re-indexing.
        for q in ["g", "go", "got", "gote", "goth"] {
            assert!(ix.sync(1, &data, &pinned, q, LocationFilter::All, &none, 0));
        }
        assert_eq!(ix.reindexes, 1);
        for f in LocationFilter::ALL {
            ix.sync(1, &data, &pinned, "", f, &none, 0);
        }
        let elapsed = t.elapsed();
        // Generous bound so slow debug CI does not flake; real cost is ~1 ms.
        assert!(elapsed < Duration::from_millis(250), "took {elapsed:?}");
    }

    #[test]
    fn search_matches_country_city_and_hostname() {
        let data = mock_relays(28, 4, 9);
        let none = HashSet::new();
        let mut ix = LocationIndex::default();
        let hosts = |ix: &LocationIndex| {
            ix.rows()
                .iter()
                .filter_map(|r| match *r {
                    LocRow::Relay { c, ci, r, .. } => Some(
                        data[c as usize].cities[ci as usize].relays[r as usize]
                            .hostname
                            .clone(),
                    ),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        // Country name.
        ix.sync(1, &data, &[], "sweden", LocationFilter::All, &none, 0);
        let h = hosts(&ix);
        assert!(!h.is_empty() && h.iter().all(|h| h.starts_with("se-")));
        // City name (search forces groups open).
        ix.sync(1, &data, &[], "gothenburg", LocationFilter::All, &none, 0);
        let h = hosts(&ix);
        assert!(!h.is_empty() && h.iter().all(|h| h.starts_with("se-got-")));
        // Hostname.
        ix.sync(
            1,
            &data,
            &[],
            "ch-zrh-wg-001",
            LocationFilter::All,
            &none,
            0,
        );
        assert_eq!(hosts(&ix), vec!["ch-zrh-wg-001".to_string()]);
        // No match → no rows at all (no orphan headings).
        ix.sync(1, &data, &[], "zzzz", LocationFilter::All, &none, 0);
        assert!(ix.rows().is_empty());
    }

    #[test]
    fn chips_filter_and_hierarchy_expands() {
        let data = mock_relays(28, 4, 9);
        let pinned = vec!["ch-zrh-wg-001".to_string()];
        let mut ix = LocationIndex::default();
        let mut exp = HashSet::new();
        ix.sync(1, &data, &pinned, "", LocationFilter::Daita, &exp, 0);
        for r in ix.rows() {
            if let LocRow::Relay { c, ci, r, .. } = *r {
                assert!(data[c as usize].cities[ci as usize].relays[r as usize].daita);
            }
        }
        assert_eq!(
            ix.rows()
                .iter()
                .filter(|r| matches!(
                    r,
                    LocRow::Relay {
                        pinned_row: false,
                        ..
                    }
                ))
                .count() as u32,
            ix.counts.daita
        );
        // Pinned chip lists only pinned relays, without a duplicate pinned section.
        ix.sync(1, &data, &pinned, "", LocationFilter::Pinned, &exp, 0);
        let relays: Vec<_> = ix
            .rows()
            .iter()
            .filter(|r| matches!(r, LocRow::Relay { .. }))
            .collect();
        assert_eq!(relays.len(), 1);
        assert!(!ix.rows().iter().any(|r| matches!(
            r,
            LocRow::Heading {
                kind: LocHeading::Pinned,
                ..
            }
        )));

        // Expanding a country shows its cities; expanding a city shows relays.
        ix.sync(1, &data, &pinned, "", LocationFilter::All, &exp, 0);
        assert!(!ix.rows().iter().any(|r| matches!(r, LocRow::City { .. })));
        exp.insert("se".into());
        ix.sync(1, &data, &pinned, "", LocationFilter::All, &exp, 1);
        assert_eq!(
            ix.rows()
                .iter()
                .filter(|r| matches!(r, LocRow::City { .. }))
                .count(),
            3
        );
        exp.insert(city_key("se", "got"));
        ix.sync(1, &data, &pinned, "", LocationFilter::All, &exp, 2);
        assert!(ix.rows().iter().any(|r| matches!(
            r,
            LocRow::Relay {
                pinned_row: false,
                ..
            }
        )));
    }

    #[test]
    fn peer_filtering_is_cached_and_cheap_for_1000_peers() {
        let peers = mock_peers(1000);
        let mut ix = PeerIndex::default();
        let t = Instant::now();
        assert!(ix.sync(1, &peers, "", PeerFilter::All));
        assert_eq!(ix.rows().len(), 1000);
        // Online peers sort first.
        assert!(peers[ix.rows()[0] as usize].online);
        for _ in 0..1000 {
            assert!(!ix.sync(1, &peers, "", PeerFilter::All));
        }
        assert!(ix.sync(1, &peers, "", PeerFilter::Online));
        assert!(ix.rows().iter().all(|&i| peers[i as usize].online));
        assert_eq!(ix.rows().len() as u32, ix.counts.online);
        ix.sync(1, &peers, "", PeerFilter::ExitNodes);
        assert!(
            ix.rows()
                .iter()
                .all(|&i| peers[i as usize].exit_node_option)
        );
        ix.sync(1, &peers, "100.64.", PeerFilter::All);
        assert!(!ix.rows().is_empty());
        ix.sync(1, &peers, "windows", PeerFilter::All);
        assert!(ix.rows().iter().all(|&i| peers[i as usize].os == "windows"));
        assert_eq!((ix.reindexes, ix.builds), (1, 5));
        let elapsed = t.elapsed();
        assert!(elapsed < Duration::from_millis(250), "took {elapsed:?}");
    }

    #[test]
    fn key_bindings_parse() {
        assert_eq!(key_bindings().len(), 13);
    }

    #[test]
    fn step_skips_headings_and_clamps() {
        let sel = |i: usize| i != 0 && i != 3;
        assert_eq!(step(6, None, 1, sel), Some(1));
        assert_eq!(step(6, None, -1, sel), Some(5));
        assert_eq!(step(6, Some(2), 1, sel), Some(4));
        assert_eq!(step(6, Some(4), -1, sel), Some(2));
        assert_eq!(step(6, Some(1), -1, sel), Some(1));
        assert_eq!(step(6, Some(5), 1, sel), Some(5));
        assert_eq!(step(0, None, 1, sel), None);
    }
}
