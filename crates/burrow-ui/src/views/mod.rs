//! GPUI application shell: top status bar, navigation rail, screen router,
//! modals, keyboard actions, IPC polling and tray synchronisation.

pub mod chrome;
pub mod home;
pub mod list;
pub mod locations;
pub mod modals;
pub mod onboarding;
pub mod settings;
pub mod shell;
pub mod tailnet;
pub mod widgets;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use burrow_core::mode::RoutingMode;
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, AppContext, Context, ElementId, Entity, FocusHandle, Focusable, Hsla,
    InteractiveElement, IntoElement, KeyBinding, ParentElement, Render, SharedString,
    StatefulInteractiveElement, Styled, Subscription, Window, actions, div, px,
};

use crate::commands::{CommandGate, GateRejection, UiCommand};
use crate::forms::{ExitPickerPurpose, ExitPickerState, ProfileFormState, RuleBuilderState};
use crate::ipc::{BACKGROUND_LIVENESS_PROBE, IpcServiceHandle, IpcUpdate};
use crate::prefs::UiPrefs;
use crate::state::{
    AlertAction, AppAction, AppViewModel, STALE_AFTER, Screen, ServiceHealth, SettingsTab,
    StatusTone, target_mode,
};
use crate::text::escape_untrusted_text;
use crate::theme::{DesignTokens, ResolvedTheme, ThemePalette};
use crate::tray::{TrayController, TrayMenuAction};
use crate::tray_model::{TrayModeAction, TrayModel};
use crate::ui::{self, ButtonKind, InputEvent, InputState};

actions!(
    burrow_ui,
    [
        NavHome,
        NavLocations,
        NavTailnet,
        NavSettingsGeneral,
        NavPathInspector,
        NavLeakPanel,
        ToggleConnection,
        FocusSearch,
        AddNew,
        Escape,
        ToggleShortcutsHelp
    ]
);

const KEY_CONTEXT: &str = "BurrowApp";

/// Housekeeping tick while the window is focused (IPC updates and tray
/// clicks do not wait for it).
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Housekeeping tick while the window is in the background, minimised or
/// closed to the tray: IPC updates and tray clicks still wake the UI at once.
const BACKGROUND_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Staleness threshold while IPC pacing is in the background: two slow
/// liveness probes plus slack.
const BACKGROUND_STALE_AFTER: Duration =
    Duration::from_secs(BACKGROUND_LIVENESS_PROBE.as_secs() * 2 + 5);

/// Global keyboard shortcuts (`screens.md` §2.4).
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-1", NavHome, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-2", NavLocations, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-3", NavTailnet, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-4", NavSettingsGeneral, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-5", NavPathInspector, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-l", NavLeakPanel, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-c", ToggleConnection, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-k", FocusSearch, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-n", AddNew, Some(KEY_CONTEXT)),
        KeyBinding::new("escape", Escape, Some(KEY_CONTEXT)),
        KeyBinding::new("f1", ToggleShortcutsHelp, Some(KEY_CONTEXT)),
    ]);
    list::bind_keys(cx);
}

/// Text inputs (gpui-component `InputState`), mirrored into the view-model
/// on every change.
pub struct Inputs {
    pub search: Entity<InputState>,
    pub profile_name: Entity<InputState>,
    pub profile_ssid: Entity<InputState>,
    pub rule_path: Entity<InputState>,
    pub rule_cidr: Entity<InputState>,
    pub rule_label: Entity<InputState>,
    pub inspect_ip: Entity<InputState>,
    pub inspect_path: Entity<InputState>,
}

impl std::fmt::Debug for Inputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inputs").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
enum InputField {
    Search,
    ProfileName,
    ProfileSsid,
    RulePath,
    RuleCidr,
    RuleLabel,
    InspectIp,
    InspectPath,
}

pub struct BurrowApp {
    pub vm: AppViewModel,
    pub tokens: DesignTokens,
    pub ipc: IpcServiceHandle,
    pub tray: TrayController,
    pub inputs: Inputs,
    /// Locations / Tailnet list state (selection, expansion, row cache).
    pub lists: list::Lists,
    focus_handle: FocusHandle,
    _subscriptions: Vec<Subscription>,
    /// Element to focus on the next render (modal initial focus).
    focus_request: Option<ElementId>,
    /// Focus to restore when the topmost modal closes.
    return_focus: Option<FocusHandle>,
    clear_rule_inputs: bool,
    last_health: ServiceHealth,
    last_tray: Option<TrayModel>,
    last_prefs: UiPrefs,
    last_theme: Option<ResolvedTheme>,
    toast_until: Option<Instant>,
    /// IPC background pacing is on (window inactive, minimised or closed to
    /// the tray); see [`BurrowApp::set_background_pacing`].
    background: bool,
    /// When the window last returned to the foreground.
    foreground_since: Option<Instant>,
}

impl std::fmt::Debug for BurrowApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BurrowApp")
            .field("active_screen", &self.vm.active_screen)
            .field("last_revision", &self.vm.last_revision)
            .finish_non_exhaustive()
    }
}

impl Focusable for BurrowApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

fn new_input(
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> Entity<InputState> {
    cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
}

impl BurrowApp {
    pub fn new(
        tokens: DesignTokens,
        ipc: IpcServiceHandle,
        tray: TrayController,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let inputs = Inputs {
            search: new_input("Filter (Ctrl+K)", window, cx),
            profile_name: new_input("Home", window, cx),
            profile_ssid: new_input("Exact Wi-Fi name (case-sensitive)", window, cx),
            rule_path: new_input(
                if cfg!(windows) {
                    r"C:\Program Files\App\app.exe"
                } else {
                    "/usr/bin/app"
                },
                window,
                cx,
            ),
            rule_cidr: new_input(
                "192.168.10.0/24 or 2001:db8::/48 or 203.0.113.7",
                window,
                cx,
            ),
            rule_label: new_input("Optional label (≤ 128 characters)", window, cx),
            inspect_ip: new_input("Destination IP, e.g. 203.0.113.7", window, cx),
            inspect_path: new_input("Optional program path", window, cx),
        };
        let mut subs = Vec::new();
        for (entity, field) in [
            (&inputs.search, InputField::Search),
            (&inputs.profile_name, InputField::ProfileName),
            (&inputs.profile_ssid, InputField::ProfileSsid),
            (&inputs.rule_path, InputField::RulePath),
            (&inputs.rule_cidr, InputField::RuleCidr),
            (&inputs.rule_label, InputField::RuleLabel),
            (&inputs.inspect_ip, InputField::InspectIp),
            (&inputs.inspect_path, InputField::InspectPath),
        ] {
            subs.push(cx.subscribe_in(
                entity,
                window,
                move |this, state, ev: &InputEvent, _window, cx| {
                    if matches!(ev, InputEvent::Change) {
                        let value = state.read(cx).value().to_string();
                        this.on_input(field, value);
                        cx.notify();
                    }
                },
            ));
        }

        let mut vm = AppViewModel::default();
        let prefs = UiPrefs::load();
        prefs.apply_to(&mut vm);
        if !vm.onboarding_complete {
            vm.active_screen = Screen::Onboarding;
        }
        // Debug builds only: start on a given screen / onboarding step for visual QA.
        if cfg!(debug_assertions) {
            if let Some(screen) = std::env::var("BURROW_UI_SCREEN")
                .ok()
                .and_then(|s| debug_start_screen(&s))
            {
                vm.active_screen = screen;
            }
            if let Some(step) = std::env::var("BURROW_UI_ONBOARDING_STEP")
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|s| (1..=4).contains(s))
            {
                vm.onboarding.step = step;
            }
            match std::env::var("BURROW_UI_THEME").as_deref() {
                Ok("light") => vm.theme_mode = crate::theme::ThemeMode::Light,
                Ok("dark") => vm.theme_mode = crate::theme::ThemeMode::Dark,
                Ok("system") => vm.theme_mode = crate::theme::ThemeMode::FollowOs,
                _ => {}
            }
            if std::env::var_os("BURROW_UI_SHORTCUTS").is_some() {
                vm.shortcuts_help_open = true;
            }
            // Synthetic relays / peers for reviewing the list screens.
            if std::env::var_os("BURROW_UI_MOCK").is_some() {
                list::apply_mock(&mut vm);
            }
        }

        // IPC updates wake the UI directly (no polling latency, no idle
        // wake-ups); a slow tick covers time-based state (status staleness,
        // toast expiry) and preference persistence, and backs off to
        // `BACKGROUND_POLL_INTERVAL` while the window is not active.
        let mut ipc = ipc;
        let mut tray = tray;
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
        if let Some(mut wake) = ipc.take_wakeup() {
            cx.spawn(async move |this, cx| {
                while wake.recv().await.is_some() {
                    // Coalesce bursts (snapshot fetches send many updates).
                    while wake.try_recv().is_ok() {}
                    if this.update(cx, |app, cx| app.poll(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        cx.spawn_in(window, async move |this, cx| {
            let mut delay = POLL_INTERVAL;
            loop {
                cx.background_executor().timer(delay).await;
                match this.update_in(cx, |app, window, cx| {
                    let active = window.is_window_active();
                    app.set_background_pacing(!active, Instant::now());
                    app.poll(cx);
                    active
                }) {
                    Ok(true) => delay = POLL_INTERVAL,
                    Ok(false) => delay = BACKGROUND_POLL_INTERVAL,
                    Err(_) => break,
                }
            }
        })
        .detach();

        // Normalised form, so loading never triggers a write by itself.
        let last_prefs = UiPrefs::from_vm(&vm);
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window);
        Self {
            vm,
            tokens,
            ipc,
            tray,
            inputs,
            lists: list::Lists::default(),
            focus_handle,
            _subscriptions: subs,
            focus_request: None,
            return_focus: None,
            clear_rule_inputs: false,
            last_health: ServiceHealth::Connecting,
            last_tray: None,
            last_prefs,
            last_theme: None,
            toast_until: None,
            background: false,
            foreground_since: None,
        }
    }

    fn on_input(&mut self, field: InputField, value: String) {
        let vm = &mut self.vm;
        match field {
            InputField::Search => vm.search_query = value,
            InputField::ProfileName => {
                if let Some(f) = &mut vm.profile_form {
                    f.name = value;
                    f.errors.name = None;
                }
            }
            InputField::ProfileSsid => {
                if let Some(f) = &mut vm.profile_form {
                    f.ssid = value;
                    f.errors.ssid = None;
                    f.weaker_ack = false;
                }
            }
            InputField::RulePath => {
                vm.rule_builder.path = value;
                vm.rule_builder.error = None;
            }
            InputField::RuleCidr => {
                vm.rule_builder.cidr = value;
                vm.rule_builder.error = None;
            }
            InputField::RuleLabel => vm.rule_builder.label = value,
            InputField::InspectIp => vm.inspect_ip_input = value,
            InputField::InspectPath => vm.inspect_exec_input = value,
        }
    }

    /// Slow the IPC liveness probe and tailnet refresh while the window is
    /// in the background (the state stream stays open, so real changes still
    /// arrive at once), widening the staleness threshold to match. Back in
    /// the foreground, the normal threshold returns once a fresh `State`
    /// arrived (or one background probe period passed), so a pending slow
    /// probe never flashes "stale".
    fn set_background_pacing(&mut self, background: bool, now: Instant) {
        if background != self.background {
            self.background = background;
            self.ipc.set_background(background);
            if background {
                self.vm.stale_after = BACKGROUND_STALE_AFTER;
                self.foreground_since = None;
            } else {
                self.foreground_since = Some(now);
            }
        }
        if let Some(since) = self.foreground_since {
            let fresh = self.vm.last_state_at.is_some_and(|t| t > since);
            if fresh || now.saturating_duration_since(since) >= BACKGROUND_LIVENESS_PROBE {
                self.vm.stale_after = STALE_AFTER;
                self.foreground_since = None;
            }
        }
    }

    fn poll(&mut self, cx: &mut Context<'_, Self>) {
        let now = Instant::now();
        let mut changed = false;

        for update in self.ipc.drain_updates() {
            // Only a real change re-renders:
            // * the liveness probe re-sends an identical `State` every
            //   couple of seconds;
            // * offline retries emit a new `ConnectionStatus` (attempt
            //   counter, next-retry delay) every few seconds, but nothing
            //   shown depends on those: a change of health is picked up by
            //   the `health_at` check below;
            // * a refetch of identical data leaves `data_rev` untouched.
            let state_before = matches!(update, IpcUpdate::State(_))
                .then(|| (self.vm.service_state.clone(), self.vm.last_revision));
            let renders = update_always_renders(&update);
            let data_rev = self.vm.data_rev;
            self.apply_update(update, now, cx);
            changed |= renders
                || data_rev != self.vm.data_rev
                || state_before.is_some_and(|(state, rev)| {
                    state != self.vm.service_state || rev != self.vm.last_revision
                });
        }

        for action in self.tray.poll_actions() {
            changed = true;
            self.handle_tray(action, cx);
        }

        let health = self.vm.health_at(now);
        if health != self.last_health {
            self.last_health = health;
            changed = true;
        }
        if self.toast_until.is_some_and(|t| now >= t) {
            self.toast_until = None;
            self.vm.toast = None;
            changed = true;
        }

        let tray_model = TrayModel::build(&self.vm, now);
        if self.last_tray.as_ref() != Some(&tray_model) {
            self.tray.sync(&tray_model);
            self.last_tray = Some(tray_model);
        }

        let prefs = UiPrefs::from_vm(&self.vm);
        if prefs != self.last_prefs {
            // Disk I/O off the UI thread; writes are at most one per poll.
            let to_save = prefs.clone();
            cx.background_executor()
                .spawn(async move {
                    if let Err(err) = to_save.save() {
                        tracing::warn!("could not save UI preferences: {err}");
                    }
                })
                .detach();
            self.last_prefs = prefs;
        }

        if changed {
            cx.notify();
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
            IpcUpdate::Profiles(p) => {
                vm.reduce(AppAction::SetProfiles(p));
            }
            IpcUpdate::SplitRules(r) => vm.reduce(AppAction::SetSplitRules(r)),
            IpcUpdate::RuleFindings(f) => vm.reduce(AppAction::SetRuleFindings(f)),
            IpcUpdate::RuleSaved => {
                vm.rule_builder = RuleBuilderState::default();
                self.clear_rule_inputs = true;
                self.toast("Rule saved · policy re-applied and re-verified", now);
            }
            IpcUpdate::PathInspection(p) => vm.reduce(AppAction::SetPathInspection(p)),
            IpcUpdate::LeakReport(r) => vm.reduce(AppAction::SetLeakReport(r)),
            IpcUpdate::DeviceShare(d) => vm.reduce(AppAction::SetDeviceShare(d)),
            IpcUpdate::Diagnostics(bundle) => self.save_diagnostics(bundle, cx),
            IpcUpdate::CommandOk(label) => {
                if label == "Save profile" {
                    self.vm.profile_form = None;
                } else if label == "Delete profile" {
                    self.vm.delete_profile = None;
                }
                self.toast(&format!("{label} · done"), now);
            }
            IpcUpdate::CommandError(err) => {
                vm.reduce(AppAction::SetError(Some(escape_untrusted_text(&err))));
            }
        }
    }

    fn toast(&mut self, text: &str, now: Instant) {
        self.vm.toast = Some(text.to_string());
        self.toast_until = Some(now + Duration::from_secs(4));
    }

    fn save_diagnostics(
        &mut self,
        bundle: burrow_proto::v1::DiagnosticsBundle,
        cx: &mut Context<'_, Self>,
    ) {
        self.vm.diagnostics.last_disclosed_categories = bundle.disclosed_categories.clone();
        self.vm.diagnostics.last_redactions = bundle.redactions;
        self.vm.diagnostics.last_bytes = bundle.content.len();
        let dir = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let rx = cx.prompt_for_new_path(&dir, Some("burrow-diagnostics.txt"));
        let content = bundle.content;
        cx.spawn(async move |this, cx| {
            let saved = match rx.await {
                Ok(Ok(Some(path))) => {
                    // Write on the background pool, not the UI thread.
                    let write = cx
                        .background_executor()
                        .spawn(async move { std::fs::write(&path, &content).map(|()| path) });
                    match write.await {
                        Ok(path) => Ok(Some(path.display().to_string())),
                        Err(e) => Err(format!("Could not save diagnostics: {e}")),
                    }
                }
                Ok(Ok(None)) => Ok(None),
                Ok(Err(e)) => Err(format!("Could not save diagnostics: {e}")),
                Err(_) => Ok(None),
            };
            let _ = this.update(cx, |app, cx| {
                match saved {
                    Ok(Some(p)) => app.vm.diagnostics.last_saved_path = Some(p),
                    Ok(None) => {}
                    Err(e) => app.vm.last_error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn handle_tray(&mut self, action: TrayMenuAction, cx: &mut Context<'_, Self>) {
        match action {
            TrayMenuAction::ToggleConnection => {
                let cmd = self.vm.toggle_connection_command();
                self.dispatch_command(cmd, None, cx);
            }
            TrayMenuAction::Open(screen) => {
                self.vm.reduce(AppAction::Navigate(screen));
                chrome::bring_to_front(cx);
            }
            TrayMenuAction::SetMode(mode) => {
                let item = self
                    .last_tray
                    .as_ref()
                    .and_then(|t| t.mode_items.iter().find(|i| i.mode == mode))
                    .map(|i| i.action);
                if let Some(TrayModeAction::Apply | TrayModeAction::OpenConfirm) = item {
                    self.dispatch_command(
                        UiCommand::SetRoutingMode {
                            mode,
                            confirm_weaker: false,
                        },
                        None,
                        cx,
                    );
                    chrome::bring_to_front(cx);
                }
            }
            TrayMenuAction::Quit => cx.quit(),
        }
    }

    pub fn dispatch_action(&mut self, action: AppAction, cx: &mut Context<'_, Self>) {
        self.vm.reduce(action);
        cx.notify();
    }

    /// The single command entry point: gate → IPC, dialog, or refusal.
    pub fn send_command(
        &mut self,
        cmd: UiCommand,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.dispatch_command(cmd, Some(window), cx);
    }

    fn dispatch_command(
        &mut self,
        cmd: UiCommand,
        window: Option<&mut Window>,
        cx: &mut Context<'_, Self>,
    ) {
        let now = Instant::now();
        let result = CommandGate::prepare(cmd, &self.vm.gate_context_at(now));
        match result {
            Ok(ready) => {
                self.vm.last_error = None;
                if let Err(err) = self.ipc.send_command(ready) {
                    self.vm.last_error = Some(err);
                }
            }
            Err(GateRejection::NeedsConfirmation(dialog)) => {
                if let Some(w) = window {
                    self.return_focus = w.focused(cx);
                }
                self.vm.reduce(AppAction::OpenConfirmDialog(*dialog));
                self.focus_request = Some("confirm-cancel".into());
            }
            Err(GateRejection::Unavailable(reason)) => {
                self.vm.last_error = Some(reason);
            }
        }
        cx.notify();
    }

    /// Confirm the open weaker-protection dialog.
    pub fn confirm_dialog(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Some(dialog) = self.vm.confirm_dialog.take() else {
            return;
        };
        match CommandGate::prepare_confirmed(&dialog, &self.vm.gate_context_at(Instant::now())) {
            Ok(ready) => {
                self.vm.last_error = None;
                if let Err(err) = self.ipc.send_command(ready) {
                    self.vm.last_error = Some(err);
                }
            }
            Err(GateRejection::Unavailable(reason)) => self.vm.last_error = Some(reason),
            Err(GateRejection::NeedsConfirmation(d)) => self.vm.confirm_dialog = Some(*d),
        }
        self.restore_focus(window);
        cx.notify();
    }

    pub fn open_modal_focus(&mut self, first: &'static str, window: &mut Window, cx: &App) {
        self.return_focus = window.focused(cx);
        self.focus_request = Some(first.into());
    }

    pub fn restore_focus(&mut self, window: &mut Window) {
        match self.return_focus.take() {
            Some(h) => window.focus(&h),
            None => window.focus(&self.focus_handle),
        }
    }

    pub fn close_modal(
        &mut self,
        action: AppAction,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.vm.reduce(action);
        self.restore_focus(window);
        cx.notify();
    }

    /// Run an alert-strip action.
    pub fn alert_action(
        &mut self,
        action: AlertAction,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        match action {
            AlertAction::InspectMode => {
                self.dispatch_action(
                    AppAction::Navigate(Screen::Settings(SettingsTab::General)),
                    cx,
                );
            }
            AlertAction::SwitchToModeA => self.send_command(
                UiCommand::SetRoutingMode {
                    mode: RoutingMode::A,
                    confirm_weaker: false,
                },
                window,
                cx,
            ),
            AlertAction::EditActiveProfile => {
                let id = self
                    .vm
                    .service_state
                    .active_profile
                    .as_ref()
                    .map(|p| p.profile_id.clone())
                    .unwrap_or_default();
                if let Some(p) = self.vm.profiles.iter().find(|p| p.id == id).cloned() {
                    self.vm.active_screen = Screen::Settings(SettingsTab::NetworkProfiles);
                    self.open_profile_form(ProfileFormState::edit(&p), window, cx);
                } else {
                    self.dispatch_action(
                        AppAction::Navigate(Screen::Settings(SettingsTab::NetworkProfiles)),
                        cx,
                    );
                }
            }
            AlertAction::ClearExitNode => self.send_command(
                UiCommand::SetExitNode {
                    peer_id: String::new(),
                    allow_lan_access: false,
                },
                window,
                cx,
            ),
            AlertAction::SwitchToModeD => {
                self.open_exit_picker(ExitPickerPurpose::EnterModeD, None, window, cx);
            }
            AlertAction::OpenSettingsGeneral => self.dispatch_action(
                AppAction::Navigate(Screen::Settings(SettingsTab::General)),
                cx,
            ),
        }
    }

    pub fn open_exit_picker(
        &mut self,
        purpose: ExitPickerPurpose,
        preselect: Option<String>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        self.open_modal_focus("exit-picker-cancel", window, cx);
        self.vm
            .reduce(AppAction::OpenExitPicker(ExitPickerState::new(
                purpose, preselect,
            )));
        cx.notify();
    }

    pub fn open_profile_form(
        &mut self,
        form: ProfileFormState,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let name = form.name.clone();
        let ssid = form.ssid.clone();
        self.inputs
            .profile_name
            .update(cx, |s, cx| s.set_value(name, window, cx));
        self.inputs
            .profile_ssid
            .update(cx, |s, cx| s.set_value(ssid, window, cx));
        self.return_focus = window.focused(cx);
        self.vm.reduce(AppAction::OpenProfileForm(form));
        self.inputs
            .profile_name
            .update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    pub fn edit_rule(
        &mut self,
        rule: &burrow_proto::v1::SplitTunnelRule,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let b = RuleBuilderState::edit(rule);
        let (path, cidr, label) = (b.path.clone(), b.cidr.clone(), b.label.clone());
        self.inputs
            .rule_path
            .update(cx, |s, cx| s.set_value(path, window, cx));
        self.inputs
            .rule_cidr
            .update(cx, |s, cx| s.set_value(cidr, window, cx));
        self.inputs
            .rule_label
            .update(cx, |s, cx| s.set_value(label, window, cx));
        self.vm.rule_builder = b;
        cx.notify();
    }

    fn navigate(&mut self, screen: Screen, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.vm.active_screen != screen {
            self.inputs
                .search
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.dispatch_action(AppAction::Navigate(screen), cx);
    }

    fn on_escape(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let had_modal = self.vm.modal_open();
        self.vm.reduce(AppAction::Escape);
        if had_modal {
            self.restore_focus(window);
        } else {
            self.inputs
                .search
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        cx.notify();
    }

    fn on_add_new(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        match self.vm.active_screen {
            Screen::Settings(SettingsTab::NetworkProfiles) => {
                self.open_profile_form(ProfileFormState::new_profile(None), window, cx);
            }
            Screen::Settings(SettingsTab::SplitTunnel) => {
                self.inputs
                    .rule_path
                    .update(cx, |s, cx| s.focus(window, cx));
            }
            _ => {}
        }
    }

    fn palette_and_theme(&self, window: &Window) -> (ThemePalette, ResolvedTheme) {
        let os_dark = matches!(
            window.appearance(),
            gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
        );
        let resolved = self.vm.theme_mode.resolve(os_dark);
        (*self.tokens.palette(resolved), resolved)
    }

    /// A static metal object `height_px` tall (width from its aspect).
    pub fn render_metal_object(
        &mut self,
        kind: crate::assets::MetalObjectKind,
        height_px: f32,
        opacity: f32,
        _window: &Window,
    ) -> AnyElement {
        let width_px = (height_px * kind.aspect()).round();
        gpui::img(kind.poster())
            .flex_none()
            .w(px(width_px))
            .h(px(height_px))
            .opacity(opacity)
            .into_any_element()
    }

    /// Height (logical px) at which `kind` stays crisp: `preferred`, capped
    /// so the poster's native pixel height maps to at least one texel per
    /// device pixel at the window's scale factor.
    pub fn crisp_metal_height(
        &self,
        _kind: crate::assets::MetalObjectKind,
        preferred: f32,
        window: &Window,
    ) -> f32 {
        let scale = window.scale_factor().max(1.0);
        preferred
            .min(crate::assets::METAL_POSTER_PX / scale)
            .round()
    }
}

impl Render for BurrowApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let _timer = crate::perf::RenderTimer::start();
        let (palette, resolved) = self.palette_and_theme(window);
        if self.last_theme != Some(resolved) {
            ui::sync_component_theme(&palette, resolved, cx);
            self.last_theme = Some(resolved);
        }
        if self.clear_rule_inputs {
            self.clear_rule_inputs = false;
            for e in [
                self.inputs.rule_path.clone(),
                self.inputs.rule_cidr.clone(),
                self.inputs.rule_label.clone(),
            ] {
                e.update(cx, |s, cx| s.set_value("", window, cx));
            }
        }

        let summary = self.vm.security_summary();
        let viewport = window.viewport_size();
        let narrow = viewport.width < px(1180.0);
        let is_onboarding = matches!(self.vm.active_screen, Screen::Onboarding);

        // Background is inert (no tab stops) while a modal is open.
        ui::set_background_inert(self.vm.modal_open());
        let main_view: AnyElement = match self.vm.active_screen {
            Screen::Onboarding => onboarding::render(self, &palette, window, cx),
            Screen::Home => home::render(self, &palette, &summary, window, cx),
            Screen::Locations => locations::render(self, &palette, window, cx),
            Screen::Tailnet => tailnet::render(self, &palette, &summary, window, cx),
            Screen::Settings(tab) => settings::render(self, tab, &palette, &summary, window, cx),
        };
        let top_bar =
            (!is_onboarding).then(|| self.render_top_bar(&palette, &summary, narrow, window, cx));
        let rail = (!is_onboarding).then(|| self.render_rail(&palette, window, cx));
        let feedback = self.render_feedback(&palette, window, cx);
        ui::set_background_inert(false);
        let modal = modals::render_topmost(self, &palette, window, cx);
        let modal_error = modal.as_ref().and(self.vm.last_error.clone()).map(|err| {
            div()
                .absolute()
                .top(px(16.0))
                .left(px(16.0))
                .right(px(16.0))
                .child(
                    ui::strip(&palette, StatusTone::Lockdown)
                        .child(SharedString::from(format!("■ {err}"))),
                )
        });

        if let Some(id) = self.focus_request.take() {
            let h = ui::focus_handle_for(&id, window, cx);
            window.focus(&h);
        }

        div()
            .id("burrow-root")
            .key_context(KEY_CONTEXT)
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &NavHome, w, cx| this.navigate(Screen::Home, w, cx)))
            .on_action(cx.listener(|this, _: &NavLocations, w, cx| {
                this.navigate(Screen::Locations, w, cx);
            }))
            .on_action(cx.listener(|this, _: &NavTailnet, w, cx| {
                this.navigate(Screen::Tailnet, w, cx);
            }))
            .on_action(cx.listener(|this, _: &NavSettingsGeneral, w, cx| {
                this.navigate(Screen::Settings(SettingsTab::General), w, cx);
            }))
            .on_action(cx.listener(|this, _: &NavPathInspector, w, cx| {
                this.navigate(Screen::Settings(SettingsTab::PathInspector), w, cx);
            }))
            .on_action(cx.listener(|this, _: &NavLeakPanel, w, cx| {
                this.navigate(Screen::Settings(SettingsTab::LeakPanel), w, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleConnection, w, cx| {
                let cmd = this.vm.toggle_connection_command();
                this.send_command(cmd, w, cx);
            }))
            .on_action(cx.listener(|this, _: &FocusSearch, w, cx| {
                if !this.vm.modal_open() {
                    this.inputs.search.update(cx, |s, cx| s.focus(w, cx));
                }
            }))
            .on_action(cx.listener(|this, _: &AddNew, w, cx| this.on_add_new(w, cx)))
            .on_action(cx.listener(|this, _: &Escape, w, cx| this.on_escape(w, cx)))
            .on_action(cx.listener(|this, _: &ToggleShortcutsHelp, w, cx| {
                this.open_modal_focus("close-shortcuts", w, cx);
                this.dispatch_action(AppAction::ToggleShortcutsHelp, cx);
            }))
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .overflow_hidden()
            .text_color(Hsla::from(palette.text_primary))
            .children(top_bar)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h_0()
                    .children(rail)
                    .child(
                        div()
                            .id("main-viewport")
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .when(!is_onboarding, |d| {
                                d.overflow_y_scroll().p(px(24.0)).gap(px(20.0))
                            })
                            .when(!is_onboarding, |d| d.child(feedback))
                            .child(main_view),
                    ),
            )
            .children(modal)
            .children(modal_error)
    }
}

impl BurrowApp {
    fn render_feedback(
        &mut self,
        palette: &ThemePalette,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let mut col = div().flex().flex_col().gap(px(ui::tok::SP_SM));
        if let Some(err) = self.vm.last_error.clone() {
            let dismiss = ui::button(
                "dismiss-error",
                "Dismiss",
                palette,
                ButtonKind::Ghost,
                true,
                window,
                cx,
                |this, _, _, cx| this.dispatch_action(AppAction::SetError(None), cx),
            );
            col = col.child(
                ui::strip(palette, StatusTone::Lockdown)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(SharedString::from(format!("■ {err}"))),
                    )
                    .child(dismiss),
            );
        }
        if let Some(t) = self.vm.toast.clone() {
            col = col.child(ui::strip_text(palette, StatusTone::Info, format!("ℹ {t}")));
        }
        col.into_any_element()
    }
}

fn debug_start_screen(name: &str) -> Option<Screen> {
    Some(match name {
        "onboarding" => Screen::Onboarding,
        "home" => Screen::Home,
        "locations" => Screen::Locations,
        "tailnet" => Screen::Tailnet,
        "general" => Screen::Settings(SettingsTab::General),
        "profiles" => Screen::Settings(SettingsTab::NetworkProfiles),
        "split" => Screen::Settings(SettingsTab::SplitTunnel),
        "inspector" => Screen::Settings(SettingsTab::PathInspector),
        "leak" => Screen::Settings(SettingsTab::LeakPanel),
        _ => return None,
    })
}

/// Helper used by several screens: the current target mode.
pub fn current_mode(app: &BurrowApp) -> Option<RoutingMode> {
    target_mode(&app.vm.service_state)
}

/// Whether an update must re-render regardless of the view-model's
/// `data_rev`. `State` and the idempotent data setters are decided by
/// comparison after applying; `ConnectionStatus` never renders on its own
/// (health transitions are detected separately).
fn update_always_renders(update: &IpcUpdate) -> bool {
    !matches!(
        update,
        IpcUpdate::State(_)
            | IpcUpdate::ConnectionStatus(_)
            | IpcUpdate::Relays(_)
            | IpcUpdate::TailnetStatus(_)
            | IpcUpdate::TailnetAuthUrl(_)
            | IpcUpdate::TailnetPeers(_)
            | IpcUpdate::Settings(_)
            | IpcUpdate::Profiles(_)
            | IpcUpdate::SplitRules(_)
            | IpcUpdate::RuleFindings(_)
            | IpcUpdate::PathInspection(_)
            | IpcUpdate::LeakReport(_)
            | IpcUpdate::DeviceShare(_)
    )
}
