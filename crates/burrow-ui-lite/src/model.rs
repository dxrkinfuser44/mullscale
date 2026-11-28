//! Pure presentation logic for the lite window.
//!
//! Everything a screen shows is derived here from the shared
//! [`AppViewModel`] (which is fed only by the service's `State`), so it is
//! unit-tested without a window. Security semantics (what counts as
//! protected, which commands need confirmation) come from `burrow-ui`'s
//! [`SecuritySummary`] and command gate; this module only words them.

use std::time::Instant;

use burrow_core::mode::RoutingMode;
use burrow_proto::v1;
use burrow_ui::state::{
    AppViewModel, IpcConnectionState, LocationFilter, MODE_ORDER, SecuritySummary, ServiceHealth,
    StatusTone, block_reason_label, exit_node_display, exit_node_id, filter_relays, phase_label,
    protection, rule_selector_text, target_mode,
};
use burrow_ui::text::escape_untrusted_text;

/// Top-level screens, in tab order (Ctrl+1..4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Status,
    Locations,
    Mesh,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Status, Tab::Locations, Tab::Mesh, Tab::Settings];

    pub const fn label(self) -> &'static str {
        match self {
            Tab::Status => "Status",
            Tab::Locations => "Locations",
            Tab::Mesh => "Mesh",
            Tab::Settings => "Settings",
        }
    }

    /// `Ctrl+<n>` shortcut digit.
    pub const fn shortcut(self) -> u8 {
        match self {
            Tab::Status => 1,
            Tab::Locations => 2,
            Tab::Mesh => 3,
            Tab::Settings => 4,
        }
    }
}

/// Colour role of a status. Colour is never the only signal: every tone is
/// paired with a glyph and words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Warn,
    Danger,
    Neutral,
}

impl Tone {
    pub const fn from_status(t: StatusTone) -> Self {
        match t {
            StatusTone::Protected => Tone::Good,
            StatusTone::Weaker => Tone::Warn,
            StatusTone::Lockdown => Tone::Danger,
            StatusTone::Info | StatusTone::Neutral => Tone::Neutral,
        }
    }

    pub const fn glyph(self) -> &'static str {
        match self {
            Tone::Good => "●",
            Tone::Warn => "▲",
            Tone::Danger => "■",
            Tone::Neutral => "○",
        }
    }
}

/// The one big state on the Status screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Headline {
    Protected,
    Weaker,
    Securing,
    Blocked,
    /// Disconnected, lockdown holding traffic.
    Paused,
    /// Disconnected with lockdown off: traffic is not protected.
    Unprotected,
    Unknown,
}

impl Headline {
    pub const fn title(self) -> &'static str {
        match self {
            Headline::Protected => "Protected",
            Headline::Weaker => "Weaker protection",
            Headline::Securing => "Securing…",
            Headline::Blocked => "Blocked",
            Headline::Paused => "Disconnected",
            Headline::Unprotected => "Unprotected",
            Headline::Unknown => "Status unknown",
        }
    }

    pub const fn tone(self) -> Tone {
        match self {
            Headline::Protected => Tone::Good,
            Headline::Weaker => Tone::Warn,
            Headline::Securing | Headline::Paused => Tone::Neutral,
            Headline::Blocked | Headline::Unprotected | Headline::Unknown => Tone::Danger,
        }
    }
}

/// Primary Connect / Disconnect button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryAction {
    pub label: &'static str,
    pub enabled: bool,
    /// `true` = the button stops the connection (secondary style).
    pub stops: bool,
}

/// One labelled fact row ("Exit", "Mesh", …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub label: &'static str,
    pub value: String,
}

/// Everything the Status screen renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusView {
    pub headline: Headline,
    pub detail: String,
    pub primary: PrimaryAction,
    pub facts: Vec<Fact>,
    /// Alerts in display order (most severe first).
    pub alerts: Vec<(Tone, String)>,
}

/// Lite mode names (short, for a 400 px window).
pub const fn mode_name(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::A => "Shielded mesh",
        RoutingMode::B => "Split mesh",
        RoutingMode::C => "Exit node via VPN",
        RoutingMode::D => "Mesh exit over VPN",
    }
}

/// One-line consequence for the mode list.
pub const fn mode_description(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::A => "Internet and mesh traffic both go through the VPN tunnel.",
        RoutingMode::B => {
            "Weaker: the mesh connects outside the VPN tunnel, so peers and relays can see your ISP address."
        }
        RoutingMode::C => {
            "This device becomes a mesh exit node; traffic it forwards leaves through the VPN tunnel."
        }
        RoutingMode::D => {
            "Internet leaves through a mesh exit node you pick; the VPN tunnel and lockdown stay on."
        }
    }
}

const ACRONYMS: [&str; 10] = [
    "VPN", "DNS", "IP", "ISP", "LAN", "IPC", "WFP", "DERP", "OS", "IPV6",
];

/// `"VPN DAEMON UNAVAILABLE"` → `"VPN daemon unavailable"`.
pub fn sentence_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, word) in s.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let bare = word.trim_matches(|c: char| !c.is_alphanumeric());
        if ACRONYMS.contains(&bare.to_ascii_uppercase().as_str()) {
            out.push_str(&word.to_uppercase());
        } else if i == 0 {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                out.extend(first.to_uppercase());
                out.push_str(&chars.as_str().to_lowercase());
            }
        } else {
            out.push_str(&word.to_lowercase());
        }
    }
    out
}

fn mode_line(mode: Option<RoutingMode>) -> String {
    match mode {
        Some(m) => format!("Mode {} · {}", m.as_str(), mode_name(m)),
        None => "Mode not reported".to_string(),
    }
}

/// Service liveness as the lite UI words it. A reconnect attempt after a
/// failure stays "offline" (instead of flipping between "connecting" and
/// "offline" on every retry), so an offline service causes no re-renders.
pub fn display_health(vm: &AppViewModel, now: Instant) -> ServiceHealth {
    match (vm.health_at(now), &vm.ipc_status) {
        (ServiceHealth::Connecting, IpcConnectionState::Connecting { attempt }) if *attempt > 1 => {
            ServiceHealth::Offline
        }
        (h, _) => h,
    }
}

/// Status screen model at `now`.
pub fn status_view(vm: &AppViewModel, now: Instant) -> StatusView {
    let summary = vm.security_summary_at(now);
    let state = &vm.service_state;
    let known = summary.health.status_known();
    let mode = target_mode(state);
    let exit_node = exit_node_display(state, &vm.tailnet_peers);

    let (headline, detail) = if !known {
        let why = match display_health(vm, now) {
            ServiceHealth::Connecting => "Connecting to the background service…",
            ServiceHealth::Stale => "The background service stopped reporting.",
            _ => "The background service is not running.",
        };
        (Headline::Unknown, why.to_string())
    } else {
        match protection(state) {
            Some(v1::ProtectionStatus::Protected) => {
                if summary.protection_badge.tone == StatusTone::Protected {
                    let mut d = mode_line(mode);
                    if mode == Some(RoutingMode::D)
                        && let Some(node) = &exit_node
                    {
                        d.push_str(&format!(" · exit ‹{node}›"));
                    }
                    (Headline::Protected, d)
                } else {
                    // e.g. Mode D without an exit node: never "Protected".
                    (
                        Headline::Blocked,
                        "Mode D has no exit node · the service should block internet traffic"
                            .to_string(),
                    )
                }
            }
            Some(v1::ProtectionStatus::ProtectedWeaker) => (Headline::Weaker, mode_line(mode)),
            Some(v1::ProtectionStatus::Transitioning) => (
                Headline::Securing,
                format!("{} · traffic held", sentence_case(phase_label(state.phase))),
            ),
            Some(v1::ProtectionStatus::Blocked) => (
                Headline::Blocked,
                format!(
                    "Fail-closed · {}",
                    sentence_case(block_reason_label(state.block_reason))
                ),
            ),
            Some(v1::ProtectionStatus::Disconnected) => {
                if state.lockdown_enabled {
                    (
                        Headline::Paused,
                        "Lockdown is blocking traffic until you connect.".to_string(),
                    )
                } else {
                    (
                        Headline::Unprotected,
                        "Lockdown is off · traffic is not protected.".to_string(),
                    )
                }
            }
            Some(v1::ProtectionStatus::Unspecified) | None => (
                Headline::Unknown,
                "The service did not report a protection status.".to_string(),
            ),
        }
    };

    let stops = vm.is_connected_or_active();
    let primary = PrimaryAction {
        label: if stops { "Disconnect" } else { "Connect" },
        enabled: summary.mutations_enabled(),
        stops,
    };

    let facts = vec![
        Fact {
            label: "Exit",
            value: exit_text(vm, mode, exit_node.as_deref()),
        },
        Fact {
            label: "Public IP",
            value: state
                .tunnel
                .as_ref()
                .filter(|_| known && mode != Some(RoutingMode::D))
                .map(|t| {
                    t.exit_ips
                        .iter()
                        .map(|ip| escape_untrusted_text(ip))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "—".to_string()),
        },
        Fact {
            label: "Mesh",
            value: mesh_summary(vm),
        },
        Fact {
            label: "Lockdown",
            value: if !known {
                "Unknown".to_string()
            } else if state.lockdown_enabled {
                "On".to_string()
            } else {
                "Off".to_string()
            },
        },
    ];

    StatusView {
        headline,
        detail,
        primary,
        facts,
        alerts: alerts(&summary, known),
    }
}

fn alerts(summary: &SecuritySummary, known: bool) -> Vec<(Tone, String)> {
    let mut out = Vec::new();
    if !known {
        out.push((
            Tone::Danger,
            "Controls are disabled until live status returns.".to_string(),
        ));
        return out;
    }
    if let Some(strip) = &summary.weaker_strip {
        let text = strip.trim_start_matches("▲ ").to_string();
        out.push((Tone::Warn, sentence_case_upper_prefix(&text)));
    }
    if let Some(m) = &summary.exit_node_mismatch {
        out.push((
            Tone::Warn,
            sentence_case_upper_prefix(m.trim_start_matches("▲ ")),
        ));
    }
    out
}

/// Sentence-case the leading all-caps part of a shared alert string, keeping
/// any untrusted quoted text after it verbatim.
fn sentence_case_upper_prefix(s: &str) -> String {
    let split = s.find(['"', '‹', '(']).unwrap_or(s.len());
    let (head, tail) = s.split_at(split);
    let head = sentence_case(head).replace("tailnet", "mesh");
    format!("{head}{tail}")
}

fn exit_text(vm: &AppViewModel, mode: Option<RoutingMode>, exit_node: Option<&str>) -> String {
    if mode == Some(RoutingMode::D) {
        return match exit_node {
            Some(n) => format!("Mesh node ‹{n}›"),
            None => "No mesh exit node selected".to_string(),
        };
    }
    let Some(tunnel) = vm.service_state.tunnel.as_ref() else {
        return "Not connected".to_string();
    };
    let host = escape_untrusted_text(&tunnel.relay_hostname);
    let place = tunnel
        .location
        .as_ref()
        .map(|l| place_name(&vm.relays, &l.country_code, &l.city_code))
        .filter(|p| !p.is_empty());
    match (place, host.is_empty()) {
        (Some(p), false) => format!("{p} · {host}"),
        (Some(p), true) => p,
        (None, false) => host,
        (None, true) => "Not connected".to_string(),
    }
}

/// "Gothenburg, Sweden" from codes, falling back to the upper-cased codes.
pub fn place_name(countries: &[v1::RelayCountry], country: &str, city: &str) -> String {
    let c = countries
        .iter()
        .find(|c| c.code.eq_ignore_ascii_case(country));
    let city_name = c
        .and_then(|c| c.cities.iter().find(|x| x.code.eq_ignore_ascii_case(city)))
        .map(|x| escape_untrusted_text(&x.name));
    let country_name = c
        .map(|c| escape_untrusted_text(&c.name))
        .unwrap_or_else(|| escape_untrusted_text(&country.to_uppercase()));
    match city_name {
        Some(city) => format!("{city}, {country_name}"),
        None if !city.is_empty() && !country.is_empty() => {
            format!(
                "{} · {country_name}",
                escape_untrusted_text(&city.to_uppercase())
            )
        }
        None => country_name,
    }
}

/// "On · 3 of 5 peers online" etc.
pub fn mesh_summary(vm: &AppViewModel) -> String {
    let state = &vm.service_state;
    if !state.mesh_integration_enabled {
        return "Off".to_string();
    }
    let Some(t) = state.tailnet.as_ref() else {
        return "Not reported".to_string();
    };
    use v1::TailnetBackendState as B;
    match B::try_from(t.backend_state).unwrap_or(B::Unspecified) {
        B::NeedsLogin | B::NeedsMachineAuth => "Sign-in needed".to_string(),
        B::Starting => "Starting…".to_string(),
        B::Stopped => "Stopped".to_string(),
        B::Running | B::Unspecified => {
            let total = vm.tailnet_peers.len();
            let online = if total > 0 {
                vm.tailnet_peers.iter().filter(|p| p.online).count()
            } else {
                t.peers_online as usize
            };
            if total > 0 {
                format!("On · {online} of {total} peers online")
            } else {
                format!("On · {online} peers online")
            }
        }
    }
}

/// A relay row for the Locations list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationRow {
    pub title: String,
    /// Escaped for display.
    pub hostname: String,
    /// Raw hostname as the service reported it (pin key, `SetLocation`).
    pub host_key: String,
    pub country_code: String,
    pub city_code: String,
    pub pinned: bool,
    pub current: bool,
}

/// Filtered relay rows (`query` matches country, city or hostname).
pub fn location_rows(vm: &AppViewModel, query: &str, pinned_only: bool) -> Vec<LocationRow> {
    let filter = if pinned_only {
        LocationFilter::Pinned
    } else {
        LocationFilter::All
    };
    let current = vm
        .service_state
        .tunnel
        .as_ref()
        .map(|t| t.relay_hostname.as_str())
        .unwrap_or("");
    filter_relays(&vm.relays, query, filter, &vm.pinned_relays)
        .into_iter()
        .map(|r| LocationRow {
            title: format!(
                "{}, {}",
                escape_untrusted_text(&r.city_name),
                escape_untrusted_text(&r.country_name)
            ),
            current: !current.is_empty() && r.hostname == current,
            hostname: escape_untrusted_text(&r.hostname),
            host_key: r.hostname,
            country_code: r.country_code,
            city_code: r.city_code,
            pinned: r.pinned,
        })
        .collect()
}

/// A mesh peer row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRow {
    pub id: String,
    pub name: String,
    /// First address (what "Copy IP" copies), already escaped.
    pub ip: Option<String>,
    pub online: bool,
    pub exit_option: bool,
    pub is_exit: bool,
    pub os: String,
}

/// Peers sorted: current exit node, then online, then by name.
pub fn peer_rows(vm: &AppViewModel, query: &str) -> Vec<PeerRow> {
    let q = query.trim().to_lowercase();
    let exit_id = exit_node_id(&vm.service_state);
    let mut rows: Vec<PeerRow> = vm
        .tailnet_peers
        .iter()
        .filter(|p| {
            q.is_empty()
                || p.hostname.to_lowercase().contains(&q)
                || p.dns_name.to_lowercase().contains(&q)
                || p.addresses.iter().any(|a| a.contains(&q))
        })
        .map(|p| PeerRow {
            id: p.id.clone(),
            name: escape_untrusted_text(&p.hostname),
            ip: p.addresses.first().map(|a| escape_untrusted_text(a)),
            online: p.online,
            exit_option: p.exit_node_option,
            is_exit: p.is_exit_node || exit_id == Some(p.id.as_str()),
            os: escape_untrusted_text(&p.os),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.is_exit
            .cmp(&a.is_exit)
            .then(b.online.cmp(&a.online))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    rows
}

/// This device on the mesh: (name, first address).
pub fn mesh_self(vm: &AppViewModel) -> Option<(String, Option<String>)> {
    let t = vm.service_state.tailnet.as_ref()?;
    if t.self_hostname.is_empty() && t.self_addresses.is_empty() {
        return None;
    }
    Some((
        escape_untrusted_text(&t.self_hostname),
        t.self_addresses.first().map(|a| escape_untrusted_text(a)),
    ))
}

/// One entry of the Settings mode list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeOption {
    pub mode: RoutingMode,
    pub title: String,
    pub description: &'static str,
    pub current: bool,
    pub weaker: bool,
}

pub fn mode_options(vm: &AppViewModel) -> Vec<ModeOption> {
    let current = target_mode(&vm.service_state);
    MODE_ORDER
        .into_iter()
        .map(|m| ModeOption {
            mode: m,
            title: format!("{} · {}", m.as_str(), mode_name(m)),
            description: mode_description(m),
            current: current == Some(m),
            weaker: m == RoutingMode::B,
        })
        .collect()
}

/// A split-tunnel rule row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub id: String,
    pub action: &'static str,
    pub target: String,
    pub label: String,
    pub suspended: bool,
}

pub fn rule_rows(vm: &AppViewModel) -> Vec<RuleRow> {
    vm.split_rules
        .iter()
        .map(|r| RuleRow {
            id: r.id.clone(),
            action: if r.action == v1::SplitTunnelAction::Include as i32 {
                "Always VPN"
            } else {
                "Bypass VPN"
            },
            target: rule_selector_text(r),
            label: escape_untrusted_text(&r.label),
            suspended: r.suspended,
        })
        .collect()
}

/// Leak check summary line, `None` before the first run.
pub fn leak_summary(vm: &AppViewModel) -> Option<(Tone, String)> {
    let r = vm.leak_report.as_ref()?;
    let failed = r.results.iter().filter(|x| !x.passed).count();
    Some(if r.passed {
        (Tone::Good, format!("Passed · {} checks", r.results.len()))
    } else {
        (
            Tone::Danger,
            format!("Failed · {failed} of {} checks", r.results.len()),
        )
    })
}

/// Theme preference stored by the lite UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeChoice {
    pub const ALL: [ThemeChoice; 3] = [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark];

    pub const fn label(self) -> &'static str {
        match self {
            ThemeChoice::System => "System",
            ThemeChoice::Light => "Light",
            ThemeChoice::Dark => "Dark",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "light" => ThemeChoice::Light,
            "dark" => ThemeChoice::Dark,
            _ => ThemeChoice::System,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            ThemeChoice::System => "system",
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
        }
    }

    pub const fn is_dark(self, system_dark: bool) -> bool {
        match self {
            ThemeChoice::System => system_dark,
            ThemeChoice::Light => false,
            ThemeChoice::Dark => true,
        }
    }
}

/// Every fixed user-visible string this crate defines, for the product-name
/// smoke test (dynamic text is built from these plus service data).
pub fn static_strings() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    v.extend(Tab::ALL.iter().map(|t| t.label()));
    for h in [
        Headline::Protected,
        Headline::Weaker,
        Headline::Securing,
        Headline::Blocked,
        Headline::Paused,
        Headline::Unprotected,
        Headline::Unknown,
    ] {
        v.push(h.title());
    }
    for m in MODE_ORDER {
        v.push(mode_name(m));
        v.push(mode_description(m));
    }
    v.extend(ThemeChoice::ALL.iter().map(|t| t.label()));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_ui::state::{AppAction, IpcConnectionState};

    fn live(state: v1::State) -> (AppViewModel, Instant) {
        let now = Instant::now();
        let mut vm = AppViewModel::default();
        vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
        vm.reduce_at(AppAction::ApplyServiceState(state), now);
        (vm, now)
    }

    fn state(prot: v1::ProtectionStatus, mode: v1::RoutingMode) -> v1::State {
        v1::State {
            revision: 1,
            protection: prot as i32,
            target_mode: mode as i32,
            lockdown_enabled: true,
            ..burrow_ui::state::default_offline_state()
        }
    }

    #[test]
    fn offline_is_unknown_and_disables_controls() {
        let vm = AppViewModel::default();
        let v = status_view(&vm, Instant::now());
        assert_eq!(v.headline, Headline::Unknown);
        assert_eq!(v.headline.tone(), Tone::Danger);
        assert!(!v.primary.enabled);
        assert_eq!(v.alerts.len(), 1);
    }

    #[test]
    fn retrying_offline_service_stays_offline() {
        let now = Instant::now();
        let mut vm = AppViewModel::default();
        assert_eq!(display_health(&vm, now), ServiceHealth::Connecting);
        vm.reduce_at(
            AppAction::SetIpcStatus(IpcConnectionState::Connecting { attempt: 3 }),
            now,
        );
        assert_eq!(display_health(&vm, now), ServiceHealth::Offline);
        assert_eq!(
            status_view(&vm, now).detail,
            "The background service is not running."
        );
    }

    #[test]
    fn protected_mode_a() {
        let (vm, now) = live(state(v1::ProtectionStatus::Protected, v1::RoutingMode::A));
        let v = status_view(&vm, now);
        assert_eq!(v.headline, Headline::Protected);
        assert_eq!(v.detail, "Mode A · Shielded mesh");
        assert_eq!(v.primary.label, "Disconnect");
        assert!(v.primary.enabled && v.primary.stops);
        assert!(v.alerts.is_empty());
    }

    #[test]
    fn mode_d_without_exit_node_is_never_protected() {
        let (vm, now) = live(state(v1::ProtectionStatus::Protected, v1::RoutingMode::D));
        let v = status_view(&vm, now);
        assert_eq!(v.headline, Headline::Blocked);
        assert_eq!(v.facts[0].value, "No mesh exit node selected");
    }

    #[test]
    fn weaker_mode_b_warns() {
        let (vm, now) = live(state(
            v1::ProtectionStatus::ProtectedWeaker,
            v1::RoutingMode::B,
        ));
        let v = status_view(&vm, now);
        assert_eq!(v.headline, Headline::Weaker);
        assert_eq!(v.headline.tone(), Tone::Warn);
        assert!(v.alerts.iter().any(|(t, _)| *t == Tone::Warn));
    }

    #[test]
    fn blocked_shows_reason_in_sentence_case() {
        let mut s = state(v1::ProtectionStatus::Blocked, v1::RoutingMode::A);
        s.block_reason = v1::BlockReason::MullvadDaemonUnavailable as i32;
        let (vm, now) = live(s);
        let v = status_view(&vm, now);
        assert_eq!(v.headline, Headline::Blocked);
        assert_eq!(v.detail, "Fail-closed · VPN daemon unavailable");
        assert_eq!(v.primary.label, "Disconnect");
    }

    #[test]
    fn disconnected_depends_on_lockdown() {
        let (vm, now) = live(state(
            v1::ProtectionStatus::Disconnected,
            v1::RoutingMode::A,
        ));
        let v = status_view(&vm, now);
        assert_eq!(v.headline, Headline::Paused);
        assert_eq!(v.primary.label, "Connect");

        let mut s = state(v1::ProtectionStatus::Disconnected, v1::RoutingMode::A);
        s.lockdown_enabled = false;
        let (vm, now) = live(s);
        let v = status_view(&vm, now);
        assert_eq!(v.headline, Headline::Unprotected);
        assert_eq!(v.headline.tone(), Tone::Danger);
    }

    #[test]
    fn stale_status_reverts_to_unknown() {
        let (vm, now) = live(state(v1::ProtectionStatus::Protected, v1::RoutingMode::A));
        let later = now + vm.stale_after + std::time::Duration::from_millis(1);
        let v = status_view(&vm, later);
        assert_eq!(v.headline, Headline::Unknown);
        assert!(!v.primary.enabled);
    }

    #[test]
    fn exit_line_uses_place_names() {
        let mut s = state(v1::ProtectionStatus::Protected, v1::RoutingMode::A);
        s.tunnel = Some(v1::TunnelState {
            relay_hostname: "se-got-wg-001".into(),
            location: Some(v1::RelayLocation {
                country_code: "se".into(),
                city_code: "got".into(),
                hostname: String::new(),
            }),
            ..Default::default()
        });
        let (mut vm, now) = live(s);
        vm.relays = vec![v1::RelayCountry {
            code: "se".into(),
            name: "Sweden".into(),
            cities: vec![v1::RelayCity {
                code: "got".into(),
                name: "Gothenburg".into(),
                ..Default::default()
            }],
        }];
        let v = status_view(&vm, now);
        assert_eq!(v.facts[0].value, "Gothenburg, Sweden · se-got-wg-001");
    }

    fn relays() -> Vec<v1::RelayCountry> {
        let relay = |h: &str| v1::Relay {
            hostname: h.into(),
            active: true,
            ..Default::default()
        };
        vec![
            v1::RelayCountry {
                code: "se".into(),
                name: "Sweden".into(),
                cities: vec![v1::RelayCity {
                    code: "got".into(),
                    name: "Gothenburg".into(),
                    relays: vec![relay("se-got-wg-001"), relay("se-got-wg-002")],
                    ..Default::default()
                }],
            },
            v1::RelayCountry {
                code: "ch".into(),
                name: "Switzerland".into(),
                cities: vec![v1::RelayCity {
                    code: "zrh".into(),
                    name: "Zurich".into(),
                    relays: vec![relay("ch-zrh-wg-001")],
                    ..Default::default()
                }],
            },
        ]
    }

    #[test]
    fn location_filtering() {
        let vm = AppViewModel {
            relays: relays(),
            pinned_relays: vec!["ch-zrh-wg-001".into()],
            ..Default::default()
        };
        assert_eq!(location_rows(&vm, "", false).len(), 3);
        let z = location_rows(&vm, "  ZUR ", false);
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].title, "Zurich, Switzerland");
        assert!(z[0].pinned);
        assert_eq!(location_rows(&vm, "wg-002", false).len(), 1);
        assert_eq!(location_rows(&vm, "", true).len(), 1);
        assert!(location_rows(&vm, "nowhere", false).is_empty());
    }

    #[test]
    fn peer_sorting_and_filter() {
        let peer = |id: &str, name: &str, online: bool| v1::TailnetPeer {
            id: id.into(),
            hostname: name.into(),
            addresses: vec![format!("100.64.0.{}", id.len())],
            online,
            ..Default::default()
        };
        let mut vm = AppViewModel {
            tailnet_peers: vec![
                peer("1", "zeta", true),
                peer("22", "alpha", false),
                peer("333", "beta", true),
            ],
            ..Default::default()
        };
        vm.tailnet_peers[1].is_exit_node = true;
        let names: Vec<_> = peer_rows(&vm, "").into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["alpha", "beta", "zeta"]);
        let rows = peer_rows(&vm, "ZET");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip.as_deref(), Some("100.64.0.1"));
    }

    #[test]
    fn untrusted_peer_names_are_escaped() {
        let vm = AppViewModel {
            tailnet_peers: vec![v1::TailnetPeer {
                id: "x".into(),
                hostname: "evil\u{202E}name".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!peer_rows(&vm, "")[0].name.contains('\u{202E}'));
    }

    #[test]
    fn mode_list_marks_current_and_weaker() {
        let (vm, _) = live(state(v1::ProtectionStatus::Protected, v1::RoutingMode::C));
        let opts = mode_options(&vm);
        assert_eq!(opts.len(), 4);
        assert!(
            opts.iter()
                .find(|o| o.mode == RoutingMode::C)
                .is_some_and(|o| o.current)
        );
        assert!(
            opts.iter()
                .filter(|o| o.weaker)
                .all(|o| o.mode == RoutingMode::B)
        );
        // Strongest first, weaker last.
        assert_eq!(opts[0].mode, RoutingMode::A);
        assert_eq!(opts[3].mode, RoutingMode::B);
    }

    #[test]
    fn sentence_case_keeps_acronyms() {
        assert_eq!(
            sentence_case("VPN DAEMON UNAVAILABLE"),
            "VPN daemon unavailable"
        );
        assert_eq!(sentence_case("LOCKDOWN CONFLICT"), "Lockdown conflict");
        assert_eq!(
            sentence_case("STARTING MESH DAEMON"),
            "Starting mesh daemon"
        );
    }

    #[test]
    fn mesh_summary_counts_peers() {
        let mut s = state(v1::ProtectionStatus::Protected, v1::RoutingMode::A);
        s.mesh_integration_enabled = true;
        s.tailnet = Some(v1::TailnetSummary {
            backend_state: v1::TailnetBackendState::Running as i32,
            ..Default::default()
        });
        let (mut vm, _) = live(s);
        vm.tailnet_peers = vec![
            v1::TailnetPeer {
                online: true,
                ..Default::default()
            },
            v1::TailnetPeer::default(),
        ];
        assert_eq!(mesh_summary(&vm), "On · 1 of 2 peers online");
        vm.service_state.mesh_integration_enabled = false;
        assert_eq!(mesh_summary(&vm), "Off");
    }

    #[test]
    fn theme_choice_round_trip() {
        for t in ThemeChoice::ALL {
            assert_eq!(ThemeChoice::parse(t.as_str()), t);
        }
        assert_eq!(ThemeChoice::parse("garbage"), ThemeChoice::System);
        assert!(ThemeChoice::System.is_dark(true));
        assert!(!ThemeChoice::Light.is_dark(true));
    }
}
