//! Native tray icon + menu rendering [`TrayModel`] (`screens.md` Screen 6).
//!
//! Tray menus cannot host checkboxes or pickers, so weakening items (Mode B)
//! open the main window with `ConfirmWeakerDialog`, and Mode D stays
//! disabled until the service supports it. Degrades to "unavailable" when no
//! tray host exists (headless, CI).

use std::sync::mpsc;

use burrow_core::mode::RoutingMode;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use tokio::sync::mpsc as tokio_mpsc;

use crate::state::{Screen, SettingsTab, StatusTone};
use crate::tray_model::{TrayModeAction, TrayModel};

/// Actions triggered from the tray menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayMenuAction {
    ToggleConnection,
    Open(Screen),
    SetMode(RoutingMode),
    Quit,
}

struct Items {
    lockdown: MenuItem,
    alert: MenuItem,
    status: MenuItem,
    relay: MenuItem,
    toggle: MenuItem,
    location: MenuItem,
    mode: Submenu,
    mode_items: Vec<(RoutingMode, MenuItem)>,
    network: MenuItem,
    tailnet: MenuItem,
    split: MenuItem,
    open: MenuItem,
    quit: MenuItem,
}

pub struct TrayController {
    tray: Option<TrayIcon>,
    items: Items,
    rx: mpsc::Receiver<MenuEvent>,
    /// Signalled on every menu click so the UI drains [`Self::poll_actions`]
    /// immediately instead of on its (slow, backgrounded) housekeeping tick.
    wake: Option<tokio_mpsc::UnboundedReceiver<()>>,
    last_tone: Option<StatusTone>,
    last_tooltip: String,
}

impl std::fmt::Debug for TrayController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrayController")
            .field("available", &self.tray.is_some())
            .finish_non_exhaustive()
    }
}

impl TrayController {
    /// Create the tray icon and menu. Never panics when no tray host exists.
    pub fn try_new() -> Self {
        let unknown = "? STATUS UNKNOWN";
        let items = Items {
            lockdown: MenuItem::new("? LOCKDOWN: UNKNOWN", false, None),
            alert: MenuItem::new(unknown, false, None),
            status: MenuItem::new(unknown, false, None),
            relay: MenuItem::new("no relay", false, None),
            toggle: MenuItem::new("Connect", false, None),
            location: MenuItem::new("Location ›", true, None),
            mode: Submenu::new("Mode ›", true),
            mode_items: crate::state::MODE_ORDER
                .into_iter()
                .map(|m| (m, MenuItem::new(m.as_str(), false, None)))
                .collect(),
            network: MenuItem::new("Network ›", true, None),
            tailnet: MenuItem::new("Tailnet ›", true, None),
            split: MenuItem::new("Split tunnel ›", true, None),
            open: MenuItem::new("Open window", true, None),
            quit: MenuItem::new("Quit", true, None),
        };
        for (_, item) in &items.mode_items {
            let _ = items.mode.append(item);
        }

        let menu = Menu::new();
        let sep = PredefinedMenuItem::separator;
        let _ = menu.append_items(&[
            &items.lockdown,
            &items.alert,
            &sep(),
            &items.status,
            &items.relay,
            &items.toggle,
            &sep(),
            &items.location,
            &items.mode,
            &items.network,
            &items.tailnet,
            &items.split,
            &sep(),
            &items.open,
            &items.quit,
        ]);

        let (tx, rx) = mpsc::channel();
        let (wake_tx, wake_rx) = tokio_mpsc::unbounded_channel();
        MenuEvent::set_event_handler(Some(move |ev| {
            let _ = tx.send(ev);
            let _ = wake_tx.send(());
        }));

        let tray = badge_icon(StatusTone::Lockdown).and_then(|icon| {
            TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("? Status unknown")
                .with_icon(icon)
                .build()
                .map_err(|e| tracing::warn!("tray unavailable: {e}"))
                .ok()
        });

        Self {
            tray,
            items,
            rx,
            wake: Some(wake_rx),
            last_tone: None,
            last_tooltip: String::new(),
        }
    }

    /// Receiver signalled on every tray menu click (taken once by the UI).
    pub fn take_wakeup(&mut self) -> Option<tokio_mpsc::UnboundedReceiver<()>> {
        self.wake.take()
    }

    pub const fn is_available(&self) -> bool {
        self.tray.is_some()
    }

    /// Render the model into the native menu.
    pub fn sync(&mut self, m: &TrayModel) {
        let i = &self.items;
        i.lockdown.set_text(&m.lockdown);
        i.alert
            .set_text(m.alert.as_deref().unwrap_or("● No warnings"));
        i.status.set_text(&m.status);
        i.relay.set_text(&m.relay);
        i.toggle.set_text(m.connect_label);
        i.toggle.set_enabled(m.controls_enabled);
        i.location.set_text(&m.location);
        i.mode.set_text(&m.mode);
        for (mode, item) in &i.mode_items {
            if let Some(mi) = m.mode_items.iter().find(|x| x.mode == *mode) {
                item.set_text(&mi.label);
                item.set_enabled(matches!(
                    mi.action,
                    TrayModeAction::Apply | TrayModeAction::OpenConfirm
                ));
            }
        }
        i.network.set_text(&m.network);
        i.tailnet.set_text(&m.tailnet);
        i.split.set_text(
            m.split
                .as_deref()
                .unwrap_or("Split tunnel: no rules paused ›"),
        );

        if let Some(tray) = &self.tray {
            if self.last_tone != Some(m.tone) {
                if let Some(icon) = badge_icon(m.tone) {
                    let _ = tray.set_icon(Some(icon));
                }
                self.last_tone = Some(m.tone);
            }
            if self.last_tooltip != m.tooltip {
                let _ = tray.set_tooltip(Some(&m.tooltip));
                self.last_tooltip.clone_from(&m.tooltip);
            }
        }
    }

    /// Drain pending menu clicks.
    pub fn poll_actions(&self) -> Vec<TrayMenuAction> {
        let i = &self.items;
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            let id: &MenuId = &ev.id;
            let action = if id == i.toggle.id() {
                Some(TrayMenuAction::ToggleConnection)
            } else if id == i.open.id() {
                Some(TrayMenuAction::Open(Screen::Home))
            } else if id == i.location.id() {
                Some(TrayMenuAction::Open(Screen::Locations))
            } else if id == i.network.id() {
                Some(TrayMenuAction::Open(Screen::Settings(
                    SettingsTab::NetworkProfiles,
                )))
            } else if id == i.tailnet.id() {
                Some(TrayMenuAction::Open(Screen::Tailnet))
            } else if id == i.split.id() {
                Some(TrayMenuAction::Open(Screen::Settings(
                    SettingsTab::SplitTunnel,
                )))
            } else if id == i.quit.id() {
                Some(TrayMenuAction::Quit)
            } else {
                i.mode_items
                    .iter()
                    .find(|(_, item)| id == item.id())
                    .map(|(mode, _)| TrayMenuAction::SetMode(*mode))
            };
            out.extend(action);
        }
        out
    }
}

/// 16×16 badge whose *shape* differs per tone (not color alone): filled
/// disc = protected, triangle = weaker, square = blocked/unknown, ring =
/// neutral, diamond = info.
fn badge_icon(tone: StatusTone) -> Option<Icon> {
    let (r, g, b) = match tone {
        StatusTone::Protected => (34, 227, 232),
        StatusTone::Weaker => (247, 198, 84),
        StatusTone::Lockdown => (217, 56, 30),
        StatusTone::Info => (138, 168, 255),
        StatusTone::Neutral => (180, 186, 197),
    };
    const N: i32 = 16;
    let mut rgba = Vec::with_capacity((N * N * 4) as usize);
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (2 * x - (N - 1), 2 * y - (N - 1));
            let d2 = dx * dx + dy * dy;
            let inside = match tone {
                StatusTone::Protected => d2 <= 13 * 13,
                StatusTone::Neutral => (9 * 9..=13 * 13).contains(&d2),
                StatusTone::Lockdown => dx.abs() <= 11 && dy.abs() <= 11,
                StatusTone::Info => dx.abs() + dy.abs() <= 14,
                StatusTone::Weaker => {
                    // Upward triangle.
                    (2..=14).contains(&y) && (2 * (x - 8)).abs() <= (y - 1)
                }
            };
            if inside {
                rgba.extend_from_slice(&[r, g, b, 255]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    Icon::from_rgba(rgba, N as u32, N as u32).ok()
}
