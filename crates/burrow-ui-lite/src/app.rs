//! The lite window: one GPUI view, four screens, no animation.
//!
//! Rendering is driven only by state changes and input: IPC updates and tray
//! clicks wake the UI thread through channels, and the only timers are
//! one-shot deadlines (status staleness, toast expiry) that re-render only
//! when what they guard actually changes. Closing the window drops it (and
//! its GPU surfaces); the model, IPC client and tray keep running.

use std::rc::Rc;
use std::time::{Duration, Instant};

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, AnyWindowHandle, App, Bounds, ClickEvent, ClipboardItem, Context, Div, ElementId,
    Entity, FocusHandle, FontWeight, InteractiveElement, IntoElement, KeyBinding, KeyDownEvent,
    ParentElement, Render, ScrollStrategy, SharedString, Size, Stateful,
    StatefulInteractiveElement, Styled, Subscription, Task, UniformListScrollHandle, Window,
    WindowAppearance, WindowBounds, WindowOptions, actions, div, px, rgb, rgba, uniform_list,
};

use burrow_proto::v1;
use burrow_ui::commands::{CommandGate, GateRejection, UiCommand};
use burrow_ui::ipc::{BACKGROUND_LIVENESS_PROBE, IpcServiceHandle, IpcUpdate};
use burrow_ui::state::{AppAction, AppViewModel, STALE_AFTER, Screen, ServiceHealth};
use burrow_ui::text::escape_untrusted_text;
use burrow_ui::tray::{TrayController, TrayMenuAction};
use burrow_ui::tray_model::TrayModel;

use crate::model::{
    self, Headline, LocationRow, PeerRow, Tab, ThemeChoice, Tone, leak_summary, mesh_self,
    mode_options, peer_rows, rule_rows, status_view,
};
use crate::prefs::LitePrefs;
use crate::theme::{Palette, size, text};

actions!(
    burrow_lite,
    [
        GoStatus,
        GoLocations,
        GoMesh,
        GoSettings,
        FocusSearch,
        Escape,
        FocusNext,
        FocusPrev,
        SelectUp,
        SelectDown,
        Choose,
    ]
);

const KEY_CONTEXT: &str = "LiteApp";
const SEARCH_CONTEXT: &str = "LiteSearch";
const TOAST_FOR: Duration = Duration::from_secs(4);
/// Staleness threshold while the window is closed and the liveness probe
/// runs at [`BACKGROUND_LIVENESS_PROBE`].
const BACKGROUND_STALE_AFTER: Duration = Duration::from_secs(25);

pub fn bind_keys(cx: &mut App) {
    let ctx = Some(KEY_CONTEXT);
    let search = Some(SEARCH_CONTEXT);
    cx.bind_keys([
        KeyBinding::new("ctrl-1", GoStatus, ctx),
        KeyBinding::new("ctrl-2", GoLocations, ctx),
        KeyBinding::new("ctrl-3", GoMesh, ctx),
        KeyBinding::new("ctrl-4", GoSettings, ctx),
        KeyBinding::new("ctrl-k", FocusSearch, ctx),
        KeyBinding::new("escape", Escape, ctx),
        KeyBinding::new("tab", FocusNext, ctx),
        KeyBinding::new("shift-tab", FocusPrev, ctx),
        KeyBinding::new("up", SelectUp, search),
        KeyBinding::new("down", SelectDown, search),
        KeyBinding::new("enter", Choose, search),
    ]);
}

/// Rows filtered for the current query, rebuilt only when inputs change.
struct RowCache<T> {
    key: Option<(u64, String, bool, String)>,
    rows: Rc<Vec<T>>,
}

impl<T> Default for RowCache<T> {
    fn default() -> Self {
        Self {
            key: None,
            rows: Rc::new(Vec::new()),
        }
    }
}

impl<T> RowCache<T> {
    fn get(
        &mut self,
        key: (u64, String, bool, String),
        build: impl FnOnce() -> Vec<T>,
    ) -> Rc<Vec<T>> {
        if self.key.as_ref() != Some(&key) {
            self.rows = Rc::new(build());
            self.key = Some(key);
        }
        Rc::clone(&self.rows)
    }
}

/// The lite app model + view.
pub struct LiteApp {
    vm: AppViewModel,
    ipc: IpcServiceHandle,
    tray: TrayController,
    last_tray: Option<TrayModel>,
    last_health: ServiceHealth,
    tab: Tab,
    location_query: String,
    peer_query: String,
    pinned_only: bool,
    /// Keyboard highlight in the active list.
    selected: usize,
    theme: ThemeChoice,
    last_prefs: LitePrefs,
    root_focus: FocusHandle,
    search_focus: FocusHandle,
    window: Option<AnyWindowHandle>,
    window_subs: Vec<Subscription>,
    stale_deadline: Option<Instant>,
    stale_task: Option<Task<()>>,
    toast_task: Option<Task<()>>,
    locations: RowCache<LocationRow>,
    peers: RowCache<PeerRow>,
    location_scroll: UniformListScrollHandle,
    peer_scroll: UniformListScrollHandle,
    /// `true` once the window has been shown once (later shows refresh).
    shown_before: bool,
    /// Synthetic state (`BURROW_LITE_MOCK`): IPC updates are discarded.
    mock: bool,
}

impl std::fmt::Debug for LiteApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiteApp")
            .field("tab", &self.tab)
            .field("visible", &self.window.is_some())
            .finish_non_exhaustive()
    }
}

impl LiteApp {
    pub fn new(
        mut ipc: IpcServiceHandle,
        mut tray: TrayController,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let prefs = LitePrefs::load();
        let mut vm = AppViewModel {
            pinned_relays: prefs.pinned(),
            ..Default::default()
        };
        let mock = cfg!(debug_assertions) && std::env::var_os("BURROW_LITE_MOCK").is_some();
        if mock {
            crate::mock::apply(&mut vm, Instant::now());
        }
        let tab = match std::env::var("BURROW_LITE_TAB").ok().as_deref() {
            Some("locations") => Tab::Locations,
            Some("mesh") => Tab::Mesh,
            Some("settings") => Tab::Settings,
            _ => Tab::Status,
        };
        let theme = match std::env::var("BURROW_LITE_THEME").ok().as_deref() {
            Some(t) => ThemeChoice::parse(t),
            None => prefs.theme(),
        };

        // Wake-ups come only from the IPC worker and the tray: no polling.
        if let Some(mut wake) = ipc.take_wakeup() {
            cx.spawn(async move |this, cx| {
                while wake.recv().await.is_some() {
                    while wake.try_recv().is_ok() {}
                    if this.update(cx, |app, cx| app.poll(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        if let Some(mut wake) = tray.take_wakeup() {
            cx.spawn(async move |this, cx| {
                while wake.recv().await.is_some() {
                    while wake.try_recv().is_ok() {}
                    if this.update(cx, |app, cx| app.poll(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }

        Self {
            vm,
            ipc,
            tray,
            last_tray: None,
            last_health: ServiceHealth::Connecting,
            tab,
            location_query: String::new(),
            peer_query: String::new(),
            pinned_only: false,
            selected: 0,
            theme,
            last_prefs: LitePrefs::new(theme, &prefs.pinned()),
            root_focus: cx.focus_handle(),
            search_focus: cx.focus_handle(),
            window: None,
            window_subs: Vec::new(),
            stale_deadline: None,
            stale_task: None,
            toast_task: None,
            locations: RowCache::default(),
            peers: RowCache::default(),
            location_scroll: UniformListScrollHandle::new(),
            peer_scroll: UniformListScrollHandle::new(),
            shown_before: false,
            mock,
        }
    }

    pub fn tray_available(&self) -> bool {
        self.tray.is_available()
    }

    /// Called when a window starts showing this view.
    fn attach(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.window = Some(window.window_handle());
        self.ipc.set_background(false);
        if !self.mock {
            self.vm.stale_after = STALE_AFTER;
        }
        if self.shown_before {
            // Peers / settings may be up to a background refresh old.
            let _ = self.ipc.send_command(UiCommand::RefreshAll);
        }
        self.shown_before = true;
        self.window_subs = vec![cx.observe_window_appearance(window, |_, _, cx| cx.notify())];
        window.focus(&self.root_focus);
        // Pending IPC updates are applied by the wake-up task right after
        // this; doing it here (tray icon + menu rebuild) would delay the
        // first frame.
        cx.notify();
    }

    /// Called when the window closes; the app stays in the tray.
    fn detach(&mut self, cx: &mut Context<'_, Self>) {
        self.window = None;
        self.window_subs.clear();
        self.ipc.set_background(true);
        if !self.mock {
            self.vm.stale_after = BACKGROUND_STALE_AFTER.max(BACKGROUND_LIVENESS_PROBE * 2);
        }
        self.poll(cx);
    }

    fn poll(&mut self, cx: &mut Context<'_, Self>) {
        let now = Instant::now();
        let mut changed = false;
        for update in self.ipc.drain_updates() {
            if self.mock {
                continue;
            }
            match update {
                // The liveness probe re-sends an identical `State`; only a
                // real change re-renders.
                IpcUpdate::State(_) => {
                    let before = (self.vm.service_state.clone(), self.vm.last_revision);
                    self.apply_update(update, now, cx);
                    changed |=
                        before.0 != self.vm.service_state || before.1 != self.vm.last_revision;
                }
                // Shown only through `display_health`, checked below.
                IpcUpdate::ConnectionStatus(_) => self.apply_update(update, now, cx),
                _ => {
                    self.apply_update(update, now, cx);
                    changed = true;
                }
            }
        }
        for action in self.tray.poll_actions() {
            changed = true;
            self.handle_tray(action, cx);
        }
        let health = model::display_health(&self.vm, now);
        if health != self.last_health {
            self.last_health = health;
            changed = true;
        }
        let tray_model = TrayModel::build(&self.vm, now);
        if self.last_tray.as_ref() != Some(&tray_model) {
            self.tray.sync(&tray_model);
            self.last_tray = Some(tray_model);
        }
        self.arm_stale_deadline(cx);
        self.save_prefs_if_changed(cx);
        if changed && self.window.is_some() {
            cx.notify();
        }
    }

    /// One-shot wake-up at the moment the shown status would turn stale.
    fn arm_stale_deadline(&mut self, cx: &mut Context<'_, Self>) {
        let deadline = match (&self.vm.ipc_status, self.vm.last_state_at) {
            (burrow_ui::state::IpcConnectionState::Connected, Some(t)) => {
                Some(t + self.vm.stale_after + Duration::from_millis(5))
            }
            _ => None,
        };
        if deadline == self.stale_deadline {
            return;
        }
        self.stale_deadline = deadline;
        self.stale_task = deadline.map(|d| {
            cx.spawn(async move |this, cx| {
                let wait = d.saturating_duration_since(Instant::now());
                cx.background_executor().timer(wait).await;
                let _ = this.update(cx, |app, cx| {
                    app.stale_deadline = None;
                    app.poll(cx);
                });
            })
        });
    }

    fn save_prefs_if_changed(&mut self, cx: &mut Context<'_, Self>) {
        let prefs = LitePrefs::new(self.theme, &self.vm.pinned_relays);
        if prefs != self.last_prefs {
            let to_save = prefs.clone();
            cx.background_executor()
                .spawn(async move {
                    if let Err(err) = to_save.save() {
                        tracing::warn!("could not save preferences: {err}");
                    }
                })
                .detach();
            self.last_prefs = prefs;
        }
    }

    fn apply_update(&mut self, update: IpcUpdate, now: Instant, cx: &mut Context<'_, Self>) {
        let vm = &mut self.vm;
        match update {
            IpcUpdate::ConnectionStatus(s) => vm.reduce_at(AppAction::SetIpcStatus(s), now),
            IpcUpdate::State(s) => vm.reduce_at(AppAction::ApplyServiceState(s), now),
            IpcUpdate::Event(e) => vm.reduce_at(AppAction::PushServiceEvent(e), now),
            IpcUpdate::Relays(r) => vm.reduce(AppAction::SetRelays(r)),
            IpcUpdate::TailnetStatus(s) => vm.reduce(AppAction::SetTailnetStatus(s)),
            IpcUpdate::TailnetAuthUrl(u) => vm.reduce(AppAction::SetTailnetAuthUrl(Some(u))),
            IpcUpdate::TailnetPeers(p) => vm.reduce(AppAction::SetTailnetPeers(p)),
            IpcUpdate::Settings(s) => vm.reduce(AppAction::SetSettings(s)),
            IpcUpdate::Profiles(p) => vm.reduce(AppAction::SetProfiles(p)),
            IpcUpdate::SplitRules(r) => vm.reduce(AppAction::SetSplitRules(r)),
            IpcUpdate::RuleFindings(f) => vm.reduce(AppAction::SetRuleFindings(f)),
            IpcUpdate::RuleSaved => self.toast("Rule saved", cx),
            IpcUpdate::PathInspection(p) => vm.reduce(AppAction::SetPathInspection(p)),
            IpcUpdate::LeakReport(r) => vm.reduce(AppAction::SetLeakReport(r)),
            // Diagnostics export lives in the full app.
            IpcUpdate::Diagnostics(_) => {}
            IpcUpdate::CommandOk(label) => self.toast(&format!("{label} · done"), cx),
            IpcUpdate::CommandError(err) => {
                vm.reduce(AppAction::SetError(Some(escape_untrusted_text(&err))));
            }
        }
    }

    fn toast(&mut self, text: &str, cx: &mut Context<'_, Self>) {
        self.vm.toast = Some(text.to_string());
        self.toast_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(TOAST_FOR).await;
            let _ = this.update(cx, |app, cx| {
                app.vm.toast = None;
                cx.notify();
            });
        }));
    }

    fn handle_tray(&mut self, action: TrayMenuAction, cx: &mut Context<'_, Self>) {
        match action {
            TrayMenuAction::ToggleConnection => {
                let cmd = self.vm.toggle_connection_command();
                self.send(cmd, cx);
                if self.vm.confirm_dialog.is_some() {
                    self.request_show(cx);
                }
            }
            TrayMenuAction::Open(screen) => {
                self.tab = match screen {
                    Screen::Locations => Tab::Locations,
                    Screen::Tailnet => Tab::Mesh,
                    Screen::Settings(_) => Tab::Settings,
                    _ => Tab::Status,
                };
                self.request_show(cx);
            }
            TrayMenuAction::SetMode(mode) => {
                self.send(
                    UiCommand::SetRoutingMode {
                        mode,
                        confirm_weaker: false,
                    },
                    cx,
                );
                if self.vm.confirm_dialog.is_some() {
                    self.request_show(cx);
                }
            }
            TrayMenuAction::Quit => cx.quit(),
        }
    }

    fn request_show(&mut self, cx: &mut Context<'_, Self>) {
        let this = cx.entity();
        cx.defer(move |cx| show_window(&this, cx));
    }

    /// The single command path: gate → IPC, confirmation dialog, or refusal.
    fn send(&mut self, cmd: UiCommand, cx: &mut Context<'_, Self>) {
        match CommandGate::prepare(cmd, &self.vm.gate_context_at(Instant::now())) {
            Ok(ready) => {
                self.vm.last_error = None;
                if let Err(err) = self.ipc.send_command(ready) {
                    self.vm.last_error = Some(err);
                }
            }
            Err(GateRejection::NeedsConfirmation(dialog)) => {
                self.vm.reduce(AppAction::OpenConfirmDialog(*dialog));
            }
            Err(GateRejection::Unavailable(reason)) => self.vm.last_error = Some(reason),
        }
        cx.notify();
    }

    fn confirm(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Some(dialog) = self.vm.confirm_dialog.take() else {
            return;
        };
        match CommandGate::prepare_confirmed(&dialog, &self.vm.gate_context_at(Instant::now())) {
            Ok(ready) => {
                if let Err(err) = self.ipc.send_command(ready) {
                    self.vm.last_error = Some(err);
                }
            }
            Err(GateRejection::Unavailable(reason)) => self.vm.last_error = Some(reason),
            Err(GateRejection::NeedsConfirmation(d)) => self.vm.confirm_dialog = Some(*d),
        }
        window.focus(&self.root_focus);
        cx.notify();
    }

    fn go(&mut self, tab: Tab, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.tab != tab {
            self.tab = tab;
            self.selected = 0;
        }
        window.focus(&self.root_focus);
        cx.notify();
    }

    fn query_mut(&mut self) -> &mut String {
        match self.tab {
            Tab::Mesh => &mut self.peer_query,
            _ => &mut self.location_query,
        }
    }

    fn on_escape(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.vm.confirm_dialog.is_some() {
            self.vm.reduce(AppAction::CancelConfirmDialog);
            window.focus(&self.root_focus);
        } else if self.search_focus.is_focused(window) {
            if self.query_mut().is_empty() {
                window.focus(&self.root_focus);
            } else {
                self.query_mut().clear();
                self.selected = 0;
            }
        } else if self.vm.last_error.is_some() {
            self.vm.last_error = None;
        } else if self.tray.is_available() {
            // Tray-first: Esc puts the window away.
            self.detach(cx);
            window.remove_window();
            return;
        }
        cx.notify();
    }

    fn on_search_key(
        &mut self,
        ev: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let k = &ev.keystroke;
        if k.modifiers.control || k.modifiers.alt || k.modifiers.platform {
            return;
        }
        let edited = if k.key == "backspace" {
            self.query_mut().pop().is_some()
        } else if let Some(ch) = k
            .key_char
            .as_deref()
            .filter(|c| !c.chars().any(char::is_control))
        {
            if self.query_mut().chars().count() < 64 {
                self.query_mut().push_str(ch);
            }
            true
        } else {
            false
        };
        if edited {
            self.selected = 0;
            cx.stop_propagation();
            cx.notify();
        }
    }

    fn list_len(&self) -> usize {
        match self.tab {
            Tab::Locations => self.locations.rows.len(),
            Tab::Mesh => self.peers.rows.len(),
            _ => 0,
        }
    }

    fn move_selection(&mut self, down: bool, cx: &mut Context<'_, Self>) {
        let len = self.list_len();
        if len == 0 {
            return;
        }
        self.selected = if down {
            (self.selected + 1).min(len - 1)
        } else {
            self.selected.saturating_sub(1)
        };
        let handle = match self.tab {
            Tab::Mesh => &self.peer_scroll,
            _ => &self.location_scroll,
        };
        handle.scroll_to_item(self.selected, ScrollStrategy::Center);
        cx.notify();
    }

    fn choose_selected(&mut self, cx: &mut Context<'_, Self>) {
        match self.tab {
            Tab::Locations => {
                if let Some(row) = self.locations.rows.get(self.selected).cloned() {
                    self.set_location(&row, cx);
                }
            }
            Tab::Mesh => {
                if let Some(ip) = self
                    .peers
                    .rows
                    .get(self.selected)
                    .and_then(|p| p.ip.clone())
                {
                    self.copy(&ip, cx);
                }
            }
            _ => {}
        }
    }

    fn set_location(&mut self, row: &LocationRow, cx: &mut Context<'_, Self>) {
        self.send(
            UiCommand::SetLocation {
                location: v1::RelayLocation {
                    country_code: row.country_code.clone(),
                    city_code: row.city_code.clone(),
                    hostname: row.host_key.clone(),
                },
            },
            cx,
        );
    }

    fn copy(&mut self, text: &str, cx: &mut Context<'_, Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text.to_string()));
        self.toast(&format!("Copied {text}"), cx);
        cx.notify();
    }
}

/// Open (or bring forward) the window for `app`.
pub fn show_window(app: &Entity<LiteApp>, cx: &mut App) {
    if let Some(handle) = app.read(cx).window {
        let _ = handle.update(cx, |_, window, _| window.activate_window());
        cx.activate(true);
        return;
    }
    let bounds = Bounds::centered(None, Size::new(px(size::WINDOW_W), px(size::WINDOW_H)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(Size::new(px(size::MIN_W), px(size::MIN_H))),
        app_id: Some("burrow-lite".into()),
        ..Default::default()
    };
    let entity = app.clone();
    let opened = cx.open_window(options, move |window, cx| {
        let on_close = entity.clone();
        window.on_window_should_close(cx, move |_, cx| {
            let tray = on_close.update(cx, |a, cx| {
                a.detach(cx);
                a.tray_available()
            });
            if !tray {
                cx.quit();
            }
            true
        });
        entity.update(cx, |a, cx| a.attach(window, cx));
        entity
    });
    if let Err(err) = opened {
        eprintln!("failed to open window: {err}");
        cx.quit();
    }
}

// ---------------------------------------------------------------- rendering

fn c(v: u32) -> gpui::Rgba {
    rgb(v)
}

fn text_style<E: Styled>(e: E, (size, line): (f32, f32)) -> E {
    e.text_size(px(size)).line_height(px(line))
}

fn muted(p: &Palette, s: impl Into<SharedString>) -> Div {
    text_style(div(), text::SMALL)
        .text_color(c(p.text_muted))
        .child(s.into())
}

fn section_label(p: &Palette, s: &'static str) -> Div {
    text_style(div(), text::SMALL)
        .text_color(c(p.text_muted))
        .font_weight(FontWeight::SEMIBOLD)
        .pt(px(12.))
        .pb(px(4.))
        .child(s)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonStyle {
    Primary,
    Secondary,
    Quiet,
}

fn button(
    p: &Palette,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    style: ButtonStyle,
    enabled: bool,
) -> Stateful<Div> {
    let (bg, fg, border) = match style {
        ButtonStyle::Primary => (p.accent, p.on_accent, p.accent),
        ButtonStyle::Secondary => (p.surface, p.text, p.border),
        ButtonStyle::Quiet => (p.surface, p.accent, p.surface),
    };
    let hover = p.hover;
    let ring = p.accent;
    let b = div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .h(px(size::CONTROL_H))
        .px(px(12.))
        .rounded(px(size::RADIUS))
        .border_1()
        .border_color(c(border))
        .bg(c(bg))
        .text_color(c(fg))
        .font_weight(FontWeight::MEDIUM)
        .whitespace_nowrap()
        .child(label.into());
    if enabled {
        b.tab_index(0)
            .cursor_pointer()
            .focus(move |s| s.border_color(c(ring)).border_2())
            .when(style != ButtonStyle::Primary, |b| {
                b.hover(move |s| s.bg(c(hover)))
            })
            .when(style == ButtonStyle::Primary, |b| {
                b.hover(|s| s.opacity(0.9))
            })
    } else {
        b.opacity(0.45)
    }
}

impl LiteApp {
    fn palette(&self, window: &Window) -> &'static Palette {
        let system_dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        Palette::for_dark(self.theme.is_dark(system_dark))
    }

    fn render_header(&self, p: &Palette, headline: Headline) -> Div {
        let tone = headline.tone();
        div()
            .flex()
            .items_center()
            .justify_between()
            .px(px(size::GUTTER))
            .h(px(40.))
            .child(
                text_style(div(), text::TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(burrow_ui::PRODUCT_NAME),
            )
            .child(
                text_style(div(), text::SMALL)
                    .flex()
                    .gap(px(6.))
                    .items_center()
                    .text_color(c(p.tone(tone)))
                    .child(tone.glyph())
                    .child(headline.title()),
            )
    }

    fn render_tabs(&self, p: &Palette, cx: &mut Context<'_, Self>) -> Div {
        let mut row = div()
            .flex()
            .h(px(size::TAB_H))
            .px(px(8.))
            .border_b_1()
            .border_color(c(p.border));
        for tab in Tab::ALL {
            let active = tab == self.tab;
            let (accent, hover, ring) = (p.accent, p.hover, p.accent);
            row = row.child(
                div()
                    .id(("tab", tab.shortcut() as usize))
                    .tab_index(0)
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .border_b_2()
                    .border_color(if active { c(accent) } else { rgba(0) })
                    .text_color(if active { c(p.text) } else { c(p.text_muted) })
                    .when(active, |d| d.font_weight(FontWeight::SEMIBOLD))
                    .hover(move |s| s.bg(c(hover)))
                    .focus(move |s| s.bg(c(hover)).text_color(c(ring)))
                    .child(tab.label())
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.go(tab, window, cx)
                    })),
            );
        }
        row
    }

    fn render_status(&mut self, p: &Palette, cx: &mut Context<'_, Self>) -> AnyElement {
        let v = status_view(&self.vm, Instant::now());
        let tone = v.headline.tone();
        let primary_style = if v.primary.stops {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Primary
        };
        let mut primary = button(
            p,
            "primary",
            v.primary.label,
            primary_style,
            v.primary.enabled,
        )
        .h(px(size::PRIMARY_H))
        .w_full();
        if v.primary.enabled {
            primary = primary.on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                let cmd = this.vm.toggle_connection_command();
                this.send(cmd, cx);
            }));
        }

        let card = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .p(px(size::GUTTER))
            .bg(c(p.surface))
            .border_1()
            .border_color(c(p.border))
            .rounded(px(size::RADIUS))
            .child(
                text_style(div(), text::HEADLINE)
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c(p.tone(tone)))
                    .child(text_style(div(), (18., 32.)).child(tone.glyph()))
                    .child(v.headline.title()),
            )
            .child(
                text_style(div(), text::BODY)
                    .text_color(c(p.text_muted))
                    .child(v.detail.clone()),
            )
            .child(div().pt(px(12.)).child(primary));

        let mut facts = div()
            .flex()
            .flex_col()
            .bg(c(p.surface))
            .border_1()
            .border_color(c(p.border))
            .rounded(px(size::RADIUS));
        for (i, f) in v.facts.iter().enumerate() {
            facts = facts.child(
                div()
                    .flex()
                    .gap(px(12.))
                    .px(px(size::GUTTER))
                    .py(px(10.))
                    .when(i > 0, |d| d.border_t_1().border_color(c(p.border)))
                    .child(
                        div()
                            .w(px(72.))
                            .flex_none()
                            .text_color(c(p.text_muted))
                            .child(f.label),
                    )
                    .child(div().flex_1().min_w_0().child(f.value.clone())),
            );
        }

        let mut col = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(size::GUTTER))
            .child(card)
            .child(facts);
        for (i, (t, msg)) in v.alerts.iter().enumerate() {
            col = col.child(alert_row(p, *t, msg.clone()).id(("alert", i)));
        }
        div()
            .id("status-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(col)
            .into_any_element()
    }

    fn render_search(
        &self,
        p: &Palette,
        placeholder: &'static str,
        window: &Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let focused = self.search_focus.is_focused(window);
        let query = match self.tab {
            Tab::Mesh => self.peer_query.clone(),
            _ => self.location_query.clone(),
        };
        let content = if query.is_empty() {
            div().text_color(c(p.text_muted)).child(placeholder)
        } else {
            div().child(query)
        };
        div()
            .id("search")
            .key_context(SEARCH_CONTEXT)
            .track_focus(&self.search_focus)
            .flex_1()
            .flex()
            .items_center()
            .h(px(size::CONTROL_H))
            .px(px(10.))
            .gap(px(1.))
            .bg(c(p.surface))
            .rounded(px(size::RADIUS))
            .border_1()
            .border_color(if focused { c(p.accent) } else { c(p.border) })
            .cursor_text()
            .on_key_down(cx.listener(Self::on_search_key))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                window.focus(&this.search_focus);
                cx.notify();
            }))
            // Static caret: the field never blinks (no animation timers).
            .when(focused, |d| {
                d.child(div().w(px(1.)).h(px(16.)).bg(c(p.accent)).flex_none())
            })
            .child(content.min_w_0().overflow_hidden().whitespace_nowrap())
            .into_any_element()
    }

    fn render_locations(
        &mut self,
        p: &'static Palette,
        window: &Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let current = self
            .vm
            .service_state
            .tunnel
            .as_ref()
            .map(|t| t.relay_hostname.clone())
            .unwrap_or_default();
        let key = (
            self.vm.list_rev,
            self.location_query.clone(),
            self.pinned_only,
            current,
        );
        let vm = &self.vm;
        let (q, pinned_only) = (self.location_query.clone(), self.pinned_only);
        let rows = self
            .locations
            .get(key, || model::location_rows(vm, &q, pinned_only));
        let count = rows.len();
        let selected = if self.search_focus.is_focused(window) {
            self.selected.min(count.saturating_sub(1))
        } else {
            usize::MAX
        };

        let pin_seg = segmented(
            p,
            [
                ("seg-all", "All", !self.pinned_only),
                ("seg-pinned", "Pinned", self.pinned_only),
            ],
            |i, this: &mut Self, cx| {
                this.pinned_only = i == 1;
                this.selected = 0;
                cx.notify();
            },
            cx,
        );

        let toolbar = div()
            .flex()
            .gap(px(size::GAP))
            .items_center()
            .px(px(size::GUTTER))
            .pt(px(12.))
            .child(self.render_search(p, "Search locations  (Ctrl+K)", window, cx))
            .child(pin_seg);

        let body = if count == 0 {
            empty_state(
                p,
                if self.vm.relays.is_empty() {
                    "No locations yet — the service has not sent its relay list."
                } else if self.pinned_only && self.location_query.is_empty() {
                    "No pinned locations. Pin one with ☆ in All."
                } else {
                    "No locations match your search."
                },
            )
            .into_any_element()
        } else {
            uniform_list(
                "locations",
                count,
                cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                    let rows = Rc::clone(&this.locations.rows);
                    range
                        .filter_map(|ix| rows.get(ix).map(|r| (ix, r.clone())))
                        .map(|(ix, row)| location_row(p, ix, &row, ix == selected, cx))
                        .collect::<Vec<_>>()
                }),
            )
            .track_scroll(self.location_scroll.clone())
            .w_full()
            .flex_1()
            .into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(toolbar)
            .child(
                muted(p, format!("{count} locations"))
                    .px(px(size::GUTTER))
                    .py(px(6.)),
            )
            .child(body)
            .into_any_element()
    }

    fn render_mesh(
        &mut self,
        p: &'static Palette,
        window: &Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let exit = burrow_ui::state::exit_node_id(&self.vm.service_state)
            .unwrap_or_default()
            .to_string();
        let key = (
            self.vm.list_rev,
            self.peer_query.clone(),
            false,
            exit.clone(),
        );
        let vm = &self.vm;
        let q = self.peer_query.clone();
        let rows = self.peers.get(key, || peer_rows(vm, &q));
        let count = rows.len();
        let online = rows.iter().filter(|r| r.online).count();
        let selected = if self.search_focus.is_focused(window) {
            self.selected.min(count.saturating_sub(1))
        } else {
            usize::MAX
        };
        let exit_allowed = burrow_ui::state::target_mode(&self.vm.service_state)
            == Some(burrow_core::mode::RoutingMode::D);

        let mut header = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .mx(px(size::GUTTER))
            .mt(px(12.))
            .p(px(12.))
            .bg(c(p.surface))
            .border_1()
            .border_color(c(p.border))
            .rounded(px(size::RADIUS));
        match mesh_self(&self.vm) {
            Some((name, ip)) => {
                let mut line = div()
                    .flex()
                    .items_center()
                    .gap(px(size::GAP))
                    .child(
                        div()
                            .text_color(c(p.text_muted))
                            .w(px(72.))
                            .child("This device"),
                    )
                    .child(div().flex_1().min_w_0().truncate().child(match &ip {
                        Some(ip) => format!("{name} · {ip}"),
                        None => name.clone(),
                    }));
                if let Some(ip) = ip {
                    line = line.child(
                        button(p, "copy-self", "Copy IP", ButtonStyle::Quiet, true)
                            .h(px(26.))
                            .on_click(
                                cx.listener(move |this, _: &ClickEvent, _, cx| this.copy(&ip, cx)),
                            ),
                    );
                }
                header = header.child(line);
            }
            None => {
                header = header.child(muted(p, format!("Mesh: {}", model::mesh_summary(&self.vm))));
            }
        }
        let exit_name =
            burrow_ui::state::exit_node_display(&self.vm.service_state, &self.vm.tailnet_peers);
        let mut exit_line = div()
            .flex()
            .items_center()
            .gap(px(size::GAP))
            .child(
                div()
                    .text_color(c(p.text_muted))
                    .w(px(72.))
                    .child("Exit node"),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(exit_name.clone().unwrap_or_else(|| "None".to_string())),
            );
        if exit_name.is_some() {
            exit_line = exit_line.child(
                button(p, "clear-exit", "Clear", ButtonStyle::Quiet, true)
                    .h(px(26.))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.send(
                            UiCommand::SetExitNode {
                                peer_id: String::new(),
                                allow_lan_access: false,
                            },
                            cx,
                        );
                    })),
            );
        }
        header = header.child(exit_line);

        let body = if count == 0 {
            empty_state(
                p,
                if self.vm.tailnet_peers.is_empty() {
                    "No peers yet — the mesh is off or has not reported."
                } else {
                    "No peers match your search."
                },
            )
            .into_any_element()
        } else {
            uniform_list(
                "peers",
                count,
                cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                    let rows = Rc::clone(&this.peers.rows);
                    range
                        .filter_map(|ix| rows.get(ix).map(|r| (ix, r.clone())))
                        .map(|(ix, row)| peer_row(p, ix, &row, ix == selected, exit_allowed, cx))
                        .collect::<Vec<_>>()
                }),
            )
            .track_scroll(self.peer_scroll.clone())
            .w_full()
            .flex_1()
            .into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(header)
            .child(
                div()
                    .flex()
                    .px(px(size::GUTTER))
                    .pt(px(12.))
                    .child(self.render_search(p, "Search peers  (Ctrl+K)", window, cx)),
            )
            .child(
                muted(p, format!("{count} peers · {online} online"))
                    .px(px(size::GUTTER))
                    .py(px(6.)),
            )
            .child(body)
            .into_any_element()
    }

    fn render_settings(&mut self, p: &'static Palette, cx: &mut Context<'_, Self>) -> AnyElement {
        let enabled = self.vm.health_at(Instant::now()).status_known();
        let mut col = div()
            .flex()
            .flex_col()
            .px(px(size::GUTTER))
            .pb(px(size::GUTTER));

        // Mode
        col = col.child(section_label(p, "Mode"));
        let mut modes = card(p);
        for (i, opt) in mode_options(&self.vm).into_iter().enumerate() {
            let mode = opt.mode;
            let hover = p.hover;
            let mut row = div()
                .id(("mode", i))
                .flex()
                .gap(px(10.))
                .px(px(12.))
                .py(px(10.))
                .when(i > 0, |d| d.border_t_1().border_color(c(p.border)))
                .child(
                    div()
                        .flex_none()
                        .text_color(if opt.current {
                            c(p.accent)
                        } else {
                            c(p.text_muted)
                        })
                        .child(if opt.current { "◉" } else { "○" }),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .flex()
                                .gap(px(6.))
                                .when(opt.current, |d| d.font_weight(FontWeight::SEMIBOLD))
                                .child(opt.title.clone())
                                .when(opt.weaker, |d| {
                                    d.child(div().text_color(c(p.warn)).child("▲ weaker"))
                                }),
                        )
                        .child(muted(p, opt.description)),
                );
            if enabled && !opt.current {
                let ring = p.accent;
                row = row
                    .tab_index(0)
                    .cursor_pointer()
                    .hover(move |s| s.bg(c(hover)))
                    .focus(move |s| s.border_l_2().border_color(c(ring)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.send(
                            UiCommand::SetRoutingMode {
                                mode,
                                confirm_weaker: false,
                            },
                            cx,
                        );
                    }));
            }
            modes = modes.child(row);
        }
        col = col.child(modes);

        // Lockdown
        col = col.child(section_label(p, "Lockdown"));
        let lockdown = self.vm.settings.as_ref().map(|s| s.lockdown_enabled);
        let mut ld =
            div()
                .flex()
                .items_center()
                .gap(px(size::GAP))
                .child(div().flex_1().min_w_0().child(match lockdown {
                    Some(true) => "On · traffic is blocked whenever the tunnel is down",
                    Some(false) => "Off · traffic flows unprotected while disconnected",
                    None => "Not reported",
                }));
        if let (Some(on), true) = (lockdown, enabled) {
            ld = ld.child(
                button(
                    p,
                    "lockdown",
                    if on { "Turn off" } else { "Turn on" },
                    ButtonStyle::Secondary,
                    true,
                )
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    let Some(mut settings) = this.vm.settings.clone() else {
                        return;
                    };
                    settings.lockdown_enabled = !on;
                    this.send(
                        UiCommand::UpdateSettings {
                            settings,
                            update_mask: vec!["lockdown_enabled".into()],
                            confirm_weaker: false,
                        },
                        cx,
                    );
                })),
            );
        }
        col = col.child(card(p).p(px(12.)).child(ld));

        // Split tunnel
        col = col.child(section_label(p, "Split tunnel"));
        let rules = rule_rows(&self.vm);
        let mut st = card(p);
        if rules.is_empty() {
            st = st.child(muted(p, "No rules. All apps use the VPN tunnel.").p(px(12.)));
        }
        for (i, r) in rules.into_iter().enumerate() {
            let id = r.id.clone();
            st = st.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(size::GAP))
                    .px(px(12.))
                    .py(px(8.))
                    .when(i > 0, |d| d.border_t_1().border_color(c(p.border)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .child(div().truncate().child(r.target.clone()))
                            .child(muted(
                                p,
                                if r.label.is_empty() {
                                    r.action.to_string()
                                } else {
                                    format!("{} · {}", r.action, r.label)
                                },
                            ))
                            .when(r.suspended, |d| {
                                d.child(text_style(div(), text::SMALL).text_color(c(p.warn)).child(
                                    "▲ Paused: app identity changed, traffic stays in the tunnel",
                                ))
                            }),
                    )
                    .when(enabled, |d| {
                        d.child(
                            button(p, ("rm-rule", i), "Remove", ButtonStyle::Quiet, true)
                                .h(px(26.))
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.send(
                                        UiCommand::DeleteSplitTunnelRule {
                                            rule_id: id.clone(),
                                        },
                                        cx,
                                    );
                                })),
                        )
                    }),
            );
        }
        col = col.child(st);

        // Leak check
        col = col.child(section_label(p, "Leak check"));
        let mut lc = div().flex().items_center().gap(px(size::GAP)).child(
            div().flex_1().child(match leak_summary(&self.vm) {
                Some((t, s)) => div()
                    .text_color(c(p.tone(t)))
                    .child(format!("{} {s}", t.glyph())),
                None => div().text_color(c(p.text_muted)).child("Not run yet"),
            }),
        );
        lc = lc.child(
            button(
                p,
                "leak",
                "Run check",
                ButtonStyle::Secondary,
                model::display_health(&self.vm, Instant::now()) == ServiceHealth::Live,
            )
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.send(UiCommand::RunLeakCheck, cx);
            })),
        );
        let mut leak = card(p).p(px(12.)).gap(px(6.)).child(lc);
        if let Some(r) = &self.vm.leak_report {
            for res in r.results.iter().filter(|x| !x.passed) {
                leak = leak.child(
                    text_style(div(), text::SMALL)
                        .text_color(c(p.danger))
                        .child(format!(
                            "■ {} — {}",
                            escape_untrusted_text(&res.check),
                            escape_untrusted_text(&res.detail)
                        )),
                );
            }
        }
        col = col.child(leak);

        // Appearance
        col = col.child(section_label(p, "Appearance"));
        let theme = self.theme;
        let seg = segmented(
            p,
            ThemeChoice::ALL.map(|t| {
                (
                    match t {
                        ThemeChoice::System => "theme-system",
                        ThemeChoice::Light => "theme-light",
                        ThemeChoice::Dark => "theme-dark",
                    },
                    t.label(),
                    t == theme,
                )
            }),
            |i, this: &mut Self, cx| {
                this.theme = ThemeChoice::ALL[i];
                this.save_prefs_if_changed(cx);
                cx.notify();
            },
            cx,
        );
        col = col.child(div().flex().child(seg));

        col = col.child(
            muted(
                p,
                format!(
                    "Service {} · {}",
                    self.ipc.endpoint().display(),
                    match model::display_health(&self.vm, Instant::now()) {
                        ServiceHealth::Live => "connected",
                        ServiceHealth::Stale => "not reporting",
                        ServiceHealth::Connecting => "connecting",
                        ServiceHealth::Offline => "offline",
                    }
                ),
            )
            .pt(px(16.)),
        );

        div()
            .id("settings-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(col)
            .into_any_element()
    }

    fn render_footer(&self, p: &Palette, cx: &mut Context<'_, Self>) -> Option<AnyElement> {
        if let Some(err) = &self.vm.last_error {
            return Some(
                div()
                    .id("error")
                    .flex()
                    .items_center()
                    .gap(px(size::GAP))
                    .px(px(size::GUTTER))
                    .py(px(8.))
                    .border_t_1()
                    .border_color(c(p.border))
                    .bg(c(p.surface))
                    .child(
                        text_style(div(), text::SMALL)
                            .flex_1()
                            .text_color(c(p.danger))
                            .child(format!("■ {err}")),
                    )
                    .child(
                        button(p, "dismiss", "Dismiss", ButtonStyle::Quiet, true)
                            .h(px(24.))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.vm.last_error = None;
                                cx.notify();
                            })),
                    )
                    .into_any_element(),
            );
        }
        self.vm.toast.as_ref().map(|t| {
            muted(p, t.clone())
                .px(px(size::GUTTER))
                .py(px(8.))
                .border_t_1()
                .border_color(c(p.border))
                .bg(c(p.surface))
                .into_any_element()
        })
    }

    fn render_dialog(&self, p: &Palette, cx: &mut Context<'_, Self>) -> Option<AnyElement> {
        let d = self.vm.confirm_dialog.as_ref()?;
        let ack = d.acknowledged;
        let box_ = div()
            .id("dialog")
            .occlude()
            .flex()
            .flex_col()
            .gap(px(10.))
            .m(px(size::GUTTER))
            .p(px(size::GUTTER))
            .bg(c(p.surface))
            .border_1()
            .border_color(c(p.border))
            .rounded(px(size::RADIUS))
            .child(
                text_style(div(), text::TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c(p.warn))
                    .child("▲ Confirm weaker protection"),
            )
            .child(div().child(d.body.clone()))
            .child(
                div()
                    .id("ack")
                    .tab_index(0)
                    .flex()
                    .gap(px(8.))
                    .cursor_pointer()
                    .focus({
                        let ring = p.accent;
                        move |s| s.text_color(c(ring))
                    })
                    .child(div().flex_none().text_color(c(p.accent)).child(if ack {
                        "☑"
                    } else {
                        "☐"
                    }))
                    .child(div().flex_1().child(d.checkbox_label.clone()))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.vm.reduce(AppAction::ToggleConfirmAcknowledged);
                        cx.notify();
                    })),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(size::GAP))
                    .pt(px(4.))
                    .child(
                        button(p, "cancel", "Cancel", ButtonStyle::Secondary, true).on_click(
                            cx.listener(|this, _: &ClickEvent, window, cx| {
                                this.vm.reduce(AppAction::CancelConfirmDialog);
                                window.focus(&this.root_focus);
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        button(p, "confirm", "Confirm", ButtonStyle::Primary, ack).when(ack, |b| {
                            b.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                this.confirm(window, cx)
                            }))
                        }),
                    ),
            );
        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(rgba(p.scrim))
                .child(box_)
                .into_any_element(),
        )
    }
}

/// A segmented control: one bordered group, the active item filled.
fn segmented<const N: usize>(
    p: &Palette,
    items: [(&'static str, &'static str, bool); N],
    on_pick: impl Fn(usize, &mut LiteApp, &mut Context<'_, LiteApp>) + Clone + 'static,
    cx: &mut Context<'_, LiteApp>,
) -> Div {
    let mut group = div()
        .flex()
        .flex_none()
        .h(px(size::CONTROL_H))
        .p(px(2.))
        .gap(px(2.))
        .rounded(px(size::RADIUS))
        .border_1()
        .border_color(c(p.border))
        .bg(c(p.bg));
    for (i, (id, label, on)) in items.into_iter().enumerate() {
        let (hover, ring) = (p.hover, p.accent);
        let pick = on_pick.clone();
        group = group.child(
            div()
                .id(id)
                .tab_index(0)
                .flex()
                .items_center()
                .px(px(10.))
                .rounded(px(size::RADIUS - 2.))
                .cursor_pointer()
                .map(|d| {
                    if on {
                        d.bg(c(p.surface))
                            .text_color(c(p.text))
                            .font_weight(FontWeight::SEMIBOLD)
                            .border_1()
                            .border_color(c(p.border))
                    } else {
                        d.text_color(c(p.text_muted)).hover(move |s| s.bg(c(hover)))
                    }
                })
                .focus(move |s| s.text_color(c(ring)))
                .child(label)
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| pick(i, this, cx))),
        );
    }
    group
}

fn card(p: &Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .bg(c(p.surface))
        .border_1()
        .border_color(c(p.border))
        .rounded(px(size::RADIUS))
}

fn alert_row(p: &Palette, tone: Tone, msg: String) -> Div {
    div()
        .flex()
        .gap(px(8.))
        .px(px(12.))
        .py(px(8.))
        .bg(c(p.surface))
        .border_l_2()
        .border_color(c(p.tone(tone)))
        .rounded(px(2.))
        .child(
            div()
                .flex_none()
                .text_color(c(p.tone(tone)))
                .child(tone.glyph()),
        )
        .child(div().flex_1().child(msg))
}

fn empty_state(p: &Palette, msg: &'static str) -> Div {
    div()
        .flex_1()
        .flex()
        .items_start()
        .justify_center()
        .pt(px(32.))
        .px(px(size::GUTTER))
        .text_color(c(p.text_muted))
        .child(msg)
}

fn list_row(p: &Palette, id: ElementId, selected: bool) -> Stateful<Div> {
    let hover = p.hover;
    div()
        .id(id)
        .relative()
        .w_full()
        .flex()
        .items_center()
        .gap(px(size::GAP))
        .h(px(size::ROW_H))
        .px(px(size::GUTTER))
        .border_b_1()
        .border_color(c(p.border))
        .bg(c(if selected { p.hover } else { p.surface }))
        .hover(move |s| s.bg(c(hover)))
        // Keyboard highlight: a left accent bar (not colour of the row alone).
        .when(selected, |d| {
            d.child(div().absolute().left_0().top_0().bottom_0().w(px(3.)).bg(c(p.accent)))
        })
}

fn location_row(
    p: &'static Palette,
    ix: usize,
    row: &LocationRow,
    selected: bool,
    cx: &mut Context<'_, LiteApp>,
) -> AnyElement {
    let pick = row.clone();
    let pin_key = row.host_key.clone();
    list_row(p, ("loc", ix).into(), selected)
        .cursor_pointer()
        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
            this.selected = ix;
            this.set_location(&pick, cx);
        }))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(div().truncate().child(row.title.clone()))
                .child(muted(p, row.hostname.clone()).truncate()),
        )
        .when(row.current, |d| {
            d.child(
                text_style(div(), text::SMALL)
                    .text_color(c(p.accent))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("✓ Current"),
            )
        })
        .child(
            div()
                .id(("pin", ix))
                .w(px(28.))
                .h(px(28.))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(size::RADIUS))
                .text_color(if row.pinned {
                    c(p.accent)
                } else {
                    c(p.text_muted)
                })
                .hover({
                    let h = p.border;
                    move |s| s.bg(c(h))
                })
                .child(if row.pinned { "★" } else { "☆" })
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    cx.stop_propagation();
                    this.vm.reduce(AppAction::TogglePinRelay(pin_key.clone()));
                    this.save_prefs_if_changed(cx);
                    cx.notify();
                })),
        )
        .into_any_element()
}

fn peer_row(
    p: &'static Palette,
    ix: usize,
    row: &PeerRow,
    selected: bool,
    exit_allowed: bool,
    cx: &mut Context<'_, LiteApp>,
) -> AnyElement {
    let mut r = list_row(p, ("peer", ix).into(), selected)
        .child(
            div()
                .flex_none()
                .text_color(if row.online {
                    c(p.good)
                } else {
                    c(p.text_muted)
                })
                .child(if row.online { "●" } else { "○" }),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(div().truncate().child(row.name.clone()))
                .child(
                    muted(
                        p,
                        match (&row.ip, row.online) {
                            (Some(ip), true) => ip.clone(),
                            (Some(ip), false) => format!("{ip} · offline"),
                            (None, _) => "no address".to_string(),
                        },
                    )
                    .truncate(),
                ),
        );
    if row.is_exit {
        r = r.child(
            text_style(div(), text::SMALL)
                .text_color(c(p.accent))
                .font_weight(FontWeight::SEMIBOLD)
                .child("Exit node"),
        );
    } else if exit_allowed && row.exit_option && row.online {
        let id = row.id.clone();
        r = r.child(
            button(p, ("use-exit", ix), "Use as exit", ButtonStyle::Quiet, true)
                .h(px(26.))
                .px(px(8.))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.send(
                        UiCommand::SetExitNode {
                            peer_id: id.clone(),
                            allow_lan_access: false,
                        },
                        cx,
                    );
                })),
        );
    }
    if let Some(ip) = row.ip.clone() {
        r = r.child(
            button(p, ("copy", ix), "Copy IP", ButtonStyle::Quiet, true)
                .h(px(26.))
                .px(px(8.))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.selected = ix;
                    this.copy(&ip, cx);
                })),
        );
    }
    r.into_any_element()
}

impl Render for LiteApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let p = self.palette(window);
        let headline = status_view(&self.vm, Instant::now()).headline;
        let screen = match self.tab {
            Tab::Status => self.render_status(p, cx),
            Tab::Locations => self.render_locations(p, window, cx),
            Tab::Mesh => self.render_mesh(p, window, cx),
            Tab::Settings => self.render_settings(p, cx),
        };
        let footer = self.render_footer(p, cx);
        let dialog = self.render_dialog(p, cx);
        text_style(div(), text::BODY)
            .id("root")
            .key_context(KEY_CONTEXT)
            .track_focus(&self.root_focus)
            .on_action(cx.listener(|this, _: &GoStatus, w, cx| this.go(Tab::Status, w, cx)))
            .on_action(cx.listener(|this, _: &GoLocations, w, cx| this.go(Tab::Locations, w, cx)))
            .on_action(cx.listener(|this, _: &GoMesh, w, cx| this.go(Tab::Mesh, w, cx)))
            .on_action(cx.listener(|this, _: &GoSettings, w, cx| this.go(Tab::Settings, w, cx)))
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                if !matches!(this.tab, Tab::Locations | Tab::Mesh) {
                    this.tab = Tab::Locations;
                    this.selected = 0;
                }
                window.focus(&this.search_focus);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Escape, w, cx| this.on_escape(w, cx)))
            .on_action(cx.listener(|_, _: &FocusNext, w, _| w.focus_next()))
            .on_action(cx.listener(|_, _: &FocusPrev, w, _| w.focus_prev()))
            .on_action(cx.listener(|this, _: &SelectUp, _, cx| this.move_selection(false, cx)))
            .on_action(cx.listener(|this, _: &SelectDown, _, cx| this.move_selection(true, cx)))
            .on_action(cx.listener(|this, _: &Choose, _, cx| this.choose_selected(cx)))
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(c(p.bg))
            .text_color(c(p.text))
            .child(self.render_header(p, headline))
            .child(self.render_tabs(p, cx))
            .child(screen)
            .children(footer)
            .children(dialog)
    }
}
