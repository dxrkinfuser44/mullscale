//! Pure view-models and reducers.
//!
//! Zero GPU or I/O dependencies: every security-relevant string, tone and
//! enablement decision shown by the GPUI views is computed here so it can be
//! unit-tested headlessly. All indicators derive from the service's `State`
//! (`screens.md` §2.2), never from optimistic local state.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use burrow_core::mode::RoutingMode;
use burrow_core::profile::ProtocolSettings;
use burrow_proto::convert::optional_routing_mode_from_proto;
use burrow_proto::v1;

use crate::commands::{ConfirmWeakerDialog, GateContext};
use crate::forms::{ExitPickerState, OnboardingState, ProfileFormState, RuleBuilderState};
use crate::text::escape_untrusted_text;
use crate::theme::ThemeMode;

pub use crate::commands::{CommandGate, GateRejection, UiCommand};

/// Canonical mode order for every mode list (`screens.md` §5.2).
pub const MODE_ORDER: [RoutingMode; 4] = [
    RoutingMode::A,
    RoutingMode::C,
    RoutingMode::D,
    RoutingMode::B,
];

/// Canonical UI name (`screens.md` §2.1, `modes.md`).
pub const fn ui_mode_name(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::A => "Shielded mesh",
        RoutingMode::B => "Split mesh",
        RoutingMode::C => "VPN-backed exit node",
        RoutingMode::D => "Tailnet exit over VPN",
    }
}

/// One-line consequence shown on `ModeCard`s (`screens.md` §5.2).
pub const fn ui_mode_description(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::A => {
            "Internet and mesh connections both go through the VPN tunnel. Nothing reaches your network outside the VPN tunnel."
        }
        RoutingMode::B => {
            "▲ The mesh connects outside the VPN tunnel. Your ISP IP is visible to tailnet peers, DERP relays and the mesh control plane. Other traffic stays in the VPN tunnel."
        }
        RoutingMode::C => {
            "This device becomes a tailnet exit node, and traffic it forwards exits via the VPN tunnel. Mesh connections stay inside the VPN tunnel by default."
        }
        RoutingMode::D => {
            "Internet goes through a tailnet exit node you choose. Mesh connections, the VPN tunnel and lockdown all stay on."
        }
    }
}

/// Maximum number of recent service events retained in memory.
pub const MAX_RECENT_EVENTS: usize = 64;
/// A connected stream with no `State` for longer than this is stale (§2.3 rule 5).
pub const STALE_AFTER: Duration = Duration::from_secs(5);

/// Top-level navigation screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    Onboarding,
    #[default]
    Home,
    Locations,
    Tailnet,
    Settings(SettingsTab),
}

/// Settings sub-navigation (5A..5E).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    General,
    NetworkProfiles,
    SplitTunnel,
    PathInspector,
    LeakPanel,
}

impl SettingsTab {
    pub const ALL: [SettingsTab; 5] = [
        SettingsTab::General,
        SettingsTab::NetworkProfiles,
        SettingsTab::SplitTunnel,
        SettingsTab::PathInspector,
        SettingsTab::LeakPanel,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            SettingsTab::General => "General",
            SettingsTab::NetworkProfiles => "Network Profiles",
            SettingsTab::SplitTunnel => "Split Tunnel",
            SettingsTab::PathInspector => "Path Inspector",
            SettingsTab::LeakPanel => "Leak Panel",
        }
    }
}

/// Semantic status tone mapped to `design-tokens.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTone {
    Protected,
    Weaker,
    Lockdown,
    Info,
    Neutral,
}

/// Status badge: glyph + text + tone, never color alone. `label` is the full
/// text (and accessible name); `short` is used at narrow widths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBadge {
    pub glyph: &'static str,
    pub label: String,
    pub short: String,
    pub tone: StatusTone,
}

impl StatusBadge {
    pub fn new(glyph: &'static str, label: impl Into<String>, tone: StatusTone) -> Self {
        let label = label.into();
        Self {
            glyph,
            short: label.clone(),
            label,
            tone,
        }
    }

    pub fn with_short(mut self, short: impl Into<String>) -> Self {
        self.short = short.into();
        self
    }

    pub fn text(&self) -> String {
        format!("{} {}", self.glyph, self.label)
    }

    pub fn short_text(&self) -> String {
        format!("{} {}", self.glyph, self.short)
    }
}

/// IPC transport status reported by the IPC worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcConnectionState {
    Connecting { attempt: u32 },
    Connected,
    Disconnected { reason: String, next_retry_ms: u64 },
}

impl Default for IpcConnectionState {
    fn default() -> Self {
        Self::Connecting { attempt: 0 }
    }
}

/// Liveness of the status shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceHealth {
    /// Connected and a `State` arrived within [`STALE_AFTER`].
    Live,
    /// Connected but no `State` within [`STALE_AFTER`].
    Stale,
    Connecting,
    Offline,
}

impl ServiceHealth {
    pub const fn status_known(self) -> bool {
        matches!(self, ServiceHealth::Live)
    }

    pub fn badge(self) -> StatusBadge {
        match self {
            ServiceHealth::Live => StatusBadge::new("●", "SERVICE OK", StatusTone::Protected),
            ServiceHealth::Stale => {
                StatusBadge::new("?", "SERVICE NOT REPORTING", StatusTone::Lockdown)
            }
            ServiceHealth::Connecting => StatusBadge::new("◐", "CONNECTING", StatusTone::Neutral),
            ServiceHealth::Offline => {
                StatusBadge::new("■", "SERVICE OFFLINE", StatusTone::Lockdown)
            }
        }
    }
}

/// Tailscale underlay path as far as the UI can tell (`screens.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshUnderlay {
    /// Inside the Mullvad tunnel.
    Shielded,
    /// Direct via the physical interface (B, or C with direct underlay).
    Direct,
    /// Mode C while transitioning/blocked: unknown until §C1 lands.
    Unknown,
}

impl MeshUnderlay {
    pub const fn label(self) -> &'static str {
        match self {
            MeshUnderlay::Shielded => "UNDERLAY VIA VPN TUNNEL",
            MeshUnderlay::Direct => "▲ UNDERLAY DIRECT",
            MeshUnderlay::Unknown => "UNDERLAY: CONFIRMED WHEN ACTIVE",
        }
    }

    pub const fn sentence(self) -> &'static str {
        match self {
            MeshUnderlay::Shielded => "via VPN tunnel",
            MeshUnderlay::Direct => "▲ direct via physical interface",
            MeshUnderlay::Unknown => "confirmed when active",
        }
    }
}

pub fn target_mode(state: &v1::State) -> Option<RoutingMode> {
    optional_routing_mode_from_proto(state.target_mode)
        .ok()
        .flatten()
}

/// Known protection status (`None` = unspecified / unknown value).
pub fn protection(state: &v1::State) -> Option<v1::ProtectionStatus> {
    match v1::ProtectionStatus::try_from(state.protection) {
        Ok(v1::ProtectionStatus::Unspecified) | Err(_) => None,
        Ok(p) => Some(p),
    }
}

/// The service is driving separately installed apps, so no copy may claim
/// that Burrow blocks, verifies or protects anything.
pub fn unmanaged(state: &v1::State) -> bool {
    protection(state) == Some(v1::ProtectionStatus::Unmanaged)
}

/// Underlay for the current target mode. Mode C relies on `protection`
/// until the contract reports the underlay (`deviations.md` §C1).
pub fn underlay(state: &v1::State) -> MeshUnderlay {
    // Burrow makes no claim about how separately installed apps route.
    if protection(state) == Some(v1::ProtectionStatus::Unmanaged) {
        return MeshUnderlay::Unknown;
    }
    match target_mode(state) {
        Some(RoutingMode::B) => MeshUnderlay::Direct,
        Some(RoutingMode::C) => match protection(state) {
            Some(v1::ProtectionStatus::Protected) => MeshUnderlay::Shielded,
            Some(v1::ProtectionStatus::ProtectedWeaker) => MeshUnderlay::Direct,
            _ => MeshUnderlay::Unknown,
        },
        _ => MeshUnderlay::Shielded,
    }
}

/// Exit node id in `State`, if any.
pub fn exit_node_id(state: &v1::State) -> Option<&str> {
    state
        .tailnet
        .as_ref()
        .map(|t| t.exit_node_id.trim())
        .filter(|s| !s.is_empty())
}

/// Display name (visible-escaped hostname, or id) of the current exit node.
pub fn exit_node_display(state: &v1::State, peers: &[v1::TailnetPeer]) -> Option<String> {
    let id = exit_node_id(state)?;
    Some(
        peers
            .iter()
            .find(|p| p.id == id)
            .map(|p| escape_untrusted_text(&p.hostname))
            .unwrap_or_else(|| escape_untrusted_text(id)),
    )
}

pub fn block_reason_label(raw: i32) -> &'static str {
    match v1::BlockReason::try_from(raw) {
        Ok(v1::BlockReason::PolicyApplyFailed) => "POLICY APPLY FAILED",
        Ok(v1::BlockReason::PolicyVerifyFailed) => "POLICY VERIFY FAILED",
        Ok(v1::BlockReason::HealthCheckFailed) => "HEALTH CHECK FAILED",
        Ok(v1::BlockReason::MullvadDaemonUnavailable) => "VPN DAEMON UNAVAILABLE",
        Ok(v1::BlockReason::TailscaledCrashLoop) => "MESH DAEMON CRASH LOOP",
        Ok(v1::BlockReason::LockdownConflict) => "LOCKDOWN CONFLICT",
        Ok(v1::BlockReason::ExitNodeUnavailable) => "EXIT NODE UNAVAILABLE",
        Ok(v1::BlockReason::ExternalVpnActive) => "INSTALLED VPN APP ACTIVE",
        Ok(v1::BlockReason::DeviceShareBlocked) => "SHARED DEVICE NEEDS ATTENTION",
        _ => "REASON NOT REPORTED",
    }
}

/// Notice code the service raises alongside `BLOCK_REASON_DEVICE_SHARE_BLOCKED`.
pub const DEVICE_SHARE_BLOCKED_NOTICE: &str = "device_share_blocked";

/// Fallback guidance when the device-share block carries no message.
pub const DEVICE_SHARE_BLOCKED_FALLBACK: &str =
    "The shared Mullvad device needs attention. Open Settings → Shared device."; // ui-names-provider: device-share policy wording

/// User-facing guidance for block reasons that need the user to act, or
/// `None` when the label alone says enough. Service-supplied text is escaped.
pub fn block_reason_guidance(
    state: &v1::State,
    device_share: Option<&v1::DeviceShareStatus>,
) -> Option<String> {
    match v1::BlockReason::try_from(state.block_reason) {
        Ok(v1::BlockReason::ExternalVpnActive) => {
            Some(burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT.to_string())
        }
        Ok(v1::BlockReason::DeviceShareBlocked) => {
            let notice = state
                .notices
                .iter()
                .find(|n| n.code == DEVICE_SHARE_BLOCKED_NOTICE)
                .map(|n| n.message.trim())
                .filter(|m| !m.is_empty());
            let status = device_share
                .map(|d| d.guidance.trim())
                .filter(|g| !g.is_empty());
            Some(
                notice
                    .or(status)
                    .map(escape_untrusted_text)
                    .unwrap_or_else(|| DEVICE_SHARE_BLOCKED_FALLBACK.to_string()),
            )
        }
        _ => None,
    }
}

/// Display label for a device-share state.
pub fn device_share_state_label(raw: i32) -> &'static str {
    match v1::DeviceShareState::try_from(raw) {
        Ok(v1::DeviceShareState::NotShared) => "NOT SHARED",
        Ok(v1::DeviceShareState::Healthy) => "HEALTHY",
        Ok(v1::DeviceShareState::NoVault) => "NO VAULT",
        Ok(v1::DeviceShareState::VaultUnavailable) => "VAULT UNAVAILABLE",
        Ok(v1::DeviceShareState::Stale) => "STALE",
        Ok(v1::DeviceShareState::WrongMachine) => "WRONG MACHINE",
        Ok(v1::DeviceShareState::Revoked) => "REVOKED",
        Ok(v1::DeviceShareState::Corrupt) => "CORRUPT",
        _ => "UNKNOWN",
    }
}

/// Tone for a device-share state.
pub fn device_share_tone(raw: i32) -> StatusTone {
    match v1::DeviceShareState::try_from(raw) {
        Ok(v1::DeviceShareState::Healthy) => StatusTone::Protected,
        Ok(v1::DeviceShareState::NoVault | v1::DeviceShareState::VaultUnavailable) => {
            StatusTone::Weaker
        }
        Ok(
            v1::DeviceShareState::Stale
            | v1::DeviceShareState::WrongMachine
            | v1::DeviceShareState::Revoked
            | v1::DeviceShareState::Corrupt,
        ) => StatusTone::Lockdown,
        _ => StatusTone::Neutral,
    }
}

pub fn phase_label(raw: i32) -> &'static str {
    match v1::OrchestratorPhase::try_from(raw) {
        Ok(v1::OrchestratorPhase::Stopped) => "STOPPED",
        Ok(v1::OrchestratorPhase::ConnectingTunnel) => "CONNECTING TUNNEL",
        Ok(v1::OrchestratorPhase::ApplyingPolicy) => "APPLYING POLICY",
        Ok(v1::OrchestratorPhase::VerifyingPolicy) => "VERIFYING POLICY",
        Ok(v1::OrchestratorPhase::StartingTailscaled) => "STARTING MESH DAEMON",
        Ok(v1::OrchestratorPhase::Active) => "ACTIVE",
        Ok(v1::OrchestratorPhase::Blocked) => "BLOCKED",
        _ => "PHASE UNKNOWN",
    }
}

/// Action offered by an alert strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertAction {
    InspectMode,
    SwitchToModeA,
    EditActiveProfile,
    ClearExitNode,
    SwitchToModeD,
    OpenSettingsGeneral,
}

impl AlertAction {
    pub const fn label(self) -> &'static str {
        match self {
            AlertAction::InspectMode => "Inspect Mode",
            AlertAction::SwitchToModeA => "Switch to Mode A",
            AlertAction::EditActiveProfile => "Edit profile",
            AlertAction::ClearExitNode => "Clear exit node",
            AlertAction::SwitchToModeD => "Switch to Mode D…",
            AlertAction::OpenSettingsGeneral => "Open Settings → General",
        }
    }
}

/// One line of the Home / tray alert strip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertLine {
    pub tone: StatusTone,
    pub text: String,
    pub actions: Vec<AlertAction>,
}

/// Everything the always-visible status surfaces need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySummary {
    pub health: ServiceHealth,
    pub mode: Option<RoutingMode>,
    pub protection_badge: StatusBadge,
    pub lockdown_badge: StatusBadge,
    /// Non-dismissible weaker-mode pill (top bar), `None` when not weaker.
    pub weaker_pill: Option<StatusBadge>,
    /// Weaker-mode strip text (Home, tray).
    pub weaker_strip: Option<String>,
    /// Mode D egress line (`status_info`, not weaker).
    pub egress_info: Option<String>,
    /// Exit node set outside Mode D.
    pub exit_node_mismatch: Option<String>,
    pub underlay: MeshUnderlay,
    pub fail_closed_blocked: bool,
    /// Ordered alert lines; lockdown-toned lines first.
    pub alerts: Vec<AlertLine>,
}

impl SecuritySummary {
    pub fn alert_tone(&self) -> Option<StatusTone> {
        if self.alerts.is_empty() {
            None
        } else if self.alerts.iter().any(|a| a.tone == StatusTone::Lockdown) {
            Some(StatusTone::Lockdown)
        } else {
            Some(StatusTone::Weaker)
        }
    }

    /// Whether mutating controls may be enabled.
    pub const fn mutations_enabled(&self) -> bool {
        self.health.status_known()
    }
}

/// Inputs to [`SecuritySummary::build`].
#[derive(Debug, Clone, Copy)]
pub struct SummaryInputs<'a> {
    pub state: &'a v1::State,
    pub health: ServiceHealth,
    pub peers: &'a [v1::TailnetPeer],
    pub profiles: &'a [v1::NetworkProfile],
    pub device_share: Option<&'a v1::DeviceShareStatus>,
}

impl SecuritySummary {
    pub fn build(i: SummaryInputs<'_>) -> Self {
        let state = i.state;
        let known = i.health.status_known();
        let mode = target_mode(state);
        let prot = if known { protection(state) } else { None };
        let mode_str = mode.map_or("?", RoutingMode::as_str);
        let exit_node = exit_node_display(state, i.peers);
        let underlay = underlay(state);
        let profile_weaker = state
            .active_profile
            .as_ref()
            .is_some_and(|p| p.weaker_mode_active);

        // ---- Protection pill (§2.2 table) ------------------------------
        let mut protection_badge = match prot {
            None => {
                let why = match i.health {
                    ServiceHealth::Stale => "SERVICE NOT REPORTING",
                    ServiceHealth::Live => "STATUS NOT REPORTED",
                    _ => "SERVICE OFFLINE",
                };
                StatusBadge::new("■", format!("STATUS UNKNOWN · {why}"), StatusTone::Lockdown)
                    .with_short("STATUS UNKNOWN")
            }
            Some(v1::ProtectionStatus::Protected) => match mode {
                Some(RoutingMode::C) => StatusBadge::new(
                    "●",
                    "PROTECTED · MODE C · EXIT NODE FOR TAILNET · VIA VPN TUNNEL",
                    StatusTone::Protected,
                )
                .with_short("PROTECTED · MODE C"),
                Some(RoutingMode::D) => match &exit_node {
                    Some(node) => StatusBadge::new(
                        "●",
                        format!("PROTECTED · MODE D · INTERNET VIA TAILNET EXIT ‹{node}›"),
                        StatusTone::Protected,
                    )
                    .with_short("PROTECTED · MODE D"),
                    // Never PROTECTED without an exit node (§2.2).
                    None => StatusBadge::new(
                        "▲",
                        "MODE D · NO EXIT NODE · EXPECTING SERVICE TO BLOCK",
                        StatusTone::Lockdown,
                    )
                    .with_short("MODE D · NO EXIT NODE"),
                },
                Some(m) => StatusBadge::new(
                    "●",
                    format!("PROTECTED · MODE {}", m.as_str()),
                    StatusTone::Protected,
                ),
                None => StatusBadge::new(
                    "■",
                    "STATUS UNKNOWN · MODE NOT REPORTED",
                    StatusTone::Lockdown,
                )
                .with_short("STATUS UNKNOWN"),
            },
            Some(v1::ProtectionStatus::ProtectedWeaker) => match mode {
                Some(RoutingMode::B) => StatusBadge::new(
                    "▲",
                    "WEAKER · MODE B · ISP IP VISIBLE TO TAILNET",
                    StatusTone::Weaker,
                )
                .with_short("WEAKER · MODE B"),
                Some(RoutingMode::C) => StatusBadge::new(
                    "▲",
                    "WEAKER · MODE C · DIRECT UNDERLAY · ISP IP VISIBLE TO TAILNET",
                    StatusTone::Weaker,
                )
                .with_short("WEAKER · MODE C"),
                // Never downgrade a weaker status the service reports.
                _ => StatusBadge::new("▲", format!("WEAKER · MODE {mode_str}"), StatusTone::Weaker),
            },
            Some(v1::ProtectionStatus::Transitioning) => StatusBadge::new(
                "◐",
                format!("SECURING · {} · TRAFFIC HELD", phase_label(state.phase)),
                StatusTone::Neutral,
            )
            .with_short("SECURING"),
            Some(v1::ProtectionStatus::Blocked) => StatusBadge::new(
                "■",
                format!(
                    "BLOCKED · FAIL-CLOSED · {}",
                    block_reason_label(state.block_reason)
                ),
                StatusTone::Lockdown,
            )
            .with_short("BLOCKED"),
            Some(v1::ProtectionStatus::Disconnected) => {
                if state.lockdown_enabled {
                    StatusBadge::new(
                        "○",
                        "DISCONNECTED · LOCKDOWN HOLDING TRAFFIC",
                        StatusTone::Neutral,
                    )
                    .with_short("DISCONNECTED")
                } else {
                    StatusBadge::new(
                        "⊘",
                        "DISCONNECTED · TRAFFIC NOT PROTECTED",
                        StatusTone::Lockdown,
                    )
                    .with_short("NOT PROTECTED")
                }
            }
            Some(v1::ProtectionStatus::Unmanaged) => {
                let kind = state.tunnel.as_ref().map_or(0, |t| t.kind);
                let (label, short) = match v1::TunnelStateKind::try_from(kind) {
                    Ok(v1::TunnelStateKind::Connected) => (
                        "STOCK APPS · VPN CONNECTED · NOT VERIFIED BY BURROW",
                        "VPN CONNECTED",
                    ),
                    Ok(v1::TunnelStateKind::Connecting) => {
                        ("STOCK APPS · VPN CONNECTING", "VPN CONNECTING")
                    }
                    Ok(v1::TunnelStateKind::Disconnected) => {
                        ("STOCK APPS · VPN DISCONNECTED", "VPN DISCONNECTED")
                    }
                    Ok(v1::TunnelStateKind::Disconnecting) => {
                        ("STOCK APPS · VPN DISCONNECTING", "VPN DISCONNECTING")
                    }
                    Ok(v1::TunnelStateKind::Error) => ("STOCK APPS · VPN ERROR", "VPN ERROR"),
                    _ => ("STOCK APPS · VPN STATE UNKNOWN", "VPN UNKNOWN"),
                };
                StatusBadge::new("▲", label, StatusTone::Weaker).with_short(short)
            }
            Some(v1::ProtectionStatus::Unspecified) => unreachable_unknown(),
        };
        if known
            && mode == Some(RoutingMode::D)
            && exit_node.is_none()
            && prot != Some(v1::ProtectionStatus::Protected)
        {
            protection_badge.label.push_str(" · NO EXIT NODE");
        }

        // ---- Lockdown pill: the setting only (§2.2) --------------------
        let lockdown_badge = if !known {
            StatusBadge::new("○", "LOCKDOWN: UNKNOWN", StatusTone::Neutral)
        } else if state.lockdown_enabled {
            StatusBadge::new("◆", "LOCKDOWN: ON", StatusTone::Protected)
        } else {
            StatusBadge::new(
                "◇",
                "LOCKDOWN: OFF — EXPLICITLY DISABLED",
                StatusTone::Weaker,
            )
            .with_short("LOCKDOWN: OFF")
        };

        // ---- Weaker mode (§2.3 rule 2) -------------------------------
        let is_weaker = prot == Some(v1::ProtectionStatus::ProtectedWeaker)
            || profile_weaker
            || mode == Some(RoutingMode::B);
        let stale_suffix = if known { "" } else { " · LAST REPORTED" };
        let (weaker_pill, weaker_strip) = if is_weaker {
            let what = match (mode, underlay) {
                (Some(RoutingMode::C), MeshUnderlay::Direct) => {
                    "MODE C · DIRECT UNDERLAY".to_string()
                }
                _ => format!("MODE {mode_str}"),
            };
            let profile_part = state
                .active_profile
                .as_ref()
                .filter(|p| p.source == v1::ProfileSource::NetworkProfile as i32)
                .map(|p| {
                    let ssid = i
                        .profiles
                        .iter()
                        .find(|sp| sp.id == p.profile_id)
                        .map(|sp| {
                            format!(" (SSID {} — unverified)", escape_untrusted_text(&sp.ssid))
                        })
                        .unwrap_or_else(|| " (unverified network name)".to_string());
                    format!(
                        " · from profile \"{}\"{ssid}",
                        escape_untrusted_text(&p.profile_name)
                    )
                })
                .unwrap_or_default();
            (
                Some(
                    StatusBadge::new(
                        "▲",
                        format!("WEAKER · {what}{stale_suffix}"),
                        StatusTone::Weaker,
                    )
                    .with_short(format!("WEAKER · MODE {mode_str}")),
                ),
                Some(format!(
                    "▲ WEAKER MODE ACTIVE: {what}{profile_part}{stale_suffix}"
                )),
            )
        } else {
            (None, None)
        };

        // ---- Mode D egress / exit-node mismatch -------------------------
        let egress_info = (mode == Some(RoutingMode::D)).then(|| match &exit_node {
            Some(node) => {
                format!("INTERNET EXITS VIA TAILNET NODE ‹{node}› · UNDERLAY INSIDE VPN TUNNEL")
            }
            None => "NO EXIT NODE SELECTED · SERVICE SHOULD BLOCK INTERNET TRAFFIC".to_string(),
        });
        let exit_node_mismatch = match (&exit_node, mode) {
            (Some(node), Some(m)) if m != RoutingMode::D => {
                Some(format!("▲ TAILNET EXIT NODE SET OUTSIDE MODE D (‹{node}›)"))
            }
            _ => None,
        };

        // ---- Alert strip (Home §Screen 2, tray) ------------------------
        let fail_closed_blocked = prot == Some(v1::ProtectionStatus::Blocked);
        let mut alerts = Vec::new();
        if !known {
            alerts.push(AlertLine {
                tone: StatusTone::Lockdown,
                text: format!(
                    "? {} — controls are disabled until live status returns.",
                    protection_badge.label
                ),
                actions: Vec::new(),
            });
        }
        if fail_closed_blocked {
            let mut actions = Vec::new();
            if state.block_reason == v1::BlockReason::LockdownConflict as i32
                || state.block_reason == v1::BlockReason::DeviceShareBlocked as i32
            {
                actions.push(AlertAction::OpenSettingsGeneral);
            }
            let text = match block_reason_guidance(state, i.device_share) {
                Some(g) => format!("■ {} — {g}", protection_badge.label),
                None => format!(
                    "■ {} — traffic stays blocked until policy is verified.",
                    protection_badge.label
                ),
            };
            alerts.push(AlertLine {
                tone: StatusTone::Lockdown,
                text,
                actions,
            });
        }
        if known && prot == Some(v1::ProtectionStatus::Disconnected) && !state.lockdown_enabled {
            alerts.push(AlertLine {
                tone: StatusTone::Lockdown,
                text: "⊘ DISCONNECTED WITH LOCKDOWN OFF — TRAFFIC IS NOT PROTECTED".to_string(),
                actions: Vec::new(),
            });
        }
        if let Some(strip) = &weaker_strip {
            let mut actions = vec![AlertAction::InspectMode, AlertAction::SwitchToModeA];
            if state.active_profile.as_ref().is_some_and(|p| {
                p.source == v1::ProfileSource::NetworkProfile as i32 && !p.profile_id.is_empty()
            }) {
                actions.push(AlertAction::EditActiveProfile);
            }
            alerts.push(AlertLine {
                tone: StatusTone::Weaker,
                text: strip.clone(),
                actions,
            });
        }
        if let Some(m) = &exit_node_mismatch {
            alerts.push(AlertLine {
                tone: StatusTone::Weaker,
                text: m.clone(),
                actions: vec![AlertAction::ClearExitNode, AlertAction::SwitchToModeD],
            });
        }

        Self {
            health: i.health,
            mode,
            protection_badge,
            lockdown_badge,
            weaker_pill,
            weaker_strip,
            egress_info,
            exit_node_mismatch,
            underlay,
            fail_closed_blocked,
            alerts,
        }
    }
}

fn unreachable_unknown() -> StatusBadge {
    StatusBadge::new("■", "STATUS UNKNOWN", StatusTone::Lockdown)
}

/// Network chip text (§5.6). The observed SSID is not in `State` yet
/// (`deviations.md` §C2), so only the resolution is shown.
pub fn network_chip(state: &v1::State) -> StatusBadge {
    let mode = target_mode(state).map_or("—", RoutingMode::as_str);
    match state.active_profile.as_ref().map(|p| {
        (
            v1::ProfileSource::try_from(p.source).unwrap_or(v1::ProfileSource::Unspecified),
            p,
        )
    }) {
        Some((v1::ProfileSource::NetworkProfile, p)) => StatusBadge::new(
            "◎",
            format!(
                "PROFILE \"{}\" · MODE {mode}",
                escape_untrusted_text(&p.profile_name)
            ),
            if p.weaker_mode_active {
                StatusTone::Weaker
            } else {
                StatusTone::Info
            },
        ),
        Some((v1::ProfileSource::Default, _)) => {
            StatusBadge::new("◎", "NETWORK · MODE A DEFAULT", StatusTone::Info)
        }
        Some((v1::ProfileSource::Manual, _)) => {
            StatusBadge::new("◆", format!("MANUAL · MODE {mode}"), StatusTone::Neutral)
        }
        _ => StatusBadge::new("○", "NETWORK · RESOLUTION UNKNOWN", StatusTone::Neutral),
    }
}

/// Current-network panel row (§5B.2), limited by `deviations.md` §C2.
pub fn current_network_row(state: &v1::State) -> (StatusBadge, bool) {
    let mode = target_mode(state).map_or("—", RoutingMode::as_str);
    match state.active_profile.as_ref() {
        Some(p) if p.source == v1::ProfileSource::NetworkProfile as i32 => (
            StatusBadge::new(
                if p.weaker_mode_active { "▲" } else { "●" },
                format!(
                    "Saved profile \"{}\" applied · MODE {mode}",
                    escape_untrusted_text(&p.profile_name)
                ),
                if p.weaker_mode_active {
                    StatusTone::Weaker
                } else {
                    StatusTone::Protected
                },
            ),
            true,
        ),
        Some(p) if p.source == v1::ProfileSource::Manual as i32 => (
            StatusBadge::new(
                "◆",
                format!("Mode set manually · MODE {mode}"),
                StatusTone::Neutral,
            ),
            false,
        ),
        Some(p) if p.source == v1::ProfileSource::Default as i32 => (
            StatusBadge::new(
                "●",
                "No saved profile applied → MODE A DEFAULT · strongest settings",
                StatusTone::Protected,
            ),
            false,
        ),
        _ => (
            StatusBadge::new("○", "Network resolution not reported", StatusTone::Neutral),
            false,
        ),
    }
}

/// Badge for a saved profile row (§5B.4).
pub fn profile_mode_badge(p: &v1::NetworkProfile) -> StatusBadge {
    let mode = optional_routing_mode_from_proto(p.mode).ok().flatten();
    if p.weaker_confirmed || mode.is_some_and(RoutingMode::is_weaker_than_default) {
        let name = mode.map_or("", |m| {
            if m == RoutingMode::B {
                " · SPLIT MESH"
            } else {
                ""
            }
        });
        return StatusBadge::new(
            "▲",
            format!(
                "WEAKER · MODE {}{name}",
                mode.map_or("—", RoutingMode::as_str)
            ),
            StatusTone::Weaker,
        );
    }
    match mode {
        Some(m) => StatusBadge::new(
            "●",
            format!("MODE {} · {}", m.as_str(), ui_mode_name(m).to_uppercase()),
            StatusTone::Protected,
        ),
        None => StatusBadge::new("○", "MODE NOT SET", StatusTone::Neutral),
    }
}

/// `WIREGUARD · OBFS AUTO · PQ ON · DAITA ON`.
pub fn protocol_summary(p: Option<&v1::ProtocolSettings>) -> String {
    let Some(p) = p else {
        return "PROTOCOL NOT REPORTED".to_string();
    };
    let obfs = match v1::Obfuscation::try_from(p.obfuscation) {
        Ok(v1::Obfuscation::Auto) => "AUTO",
        Ok(v1::Obfuscation::Off) => "OFF",
        Ok(v1::Obfuscation::Udp2tcp) => "UDP2TCP",
        Ok(v1::Obfuscation::Shadowsocks) => "SHADOWSOCKS",
        Ok(v1::Obfuscation::Quic) => "QUIC",
        _ => "?",
    };
    format!(
        "WIREGUARD · OBFS {obfs} · PQ {} · DAITA {}",
        if p.quantum_resistant { "ON" } else { "OFF" },
        if p.daita { "ON" } else { "OFF" }
    )
}

/// Whether protocol settings are below the strongest default (info only).
pub fn protocol_below_default(p: Option<&v1::ProtocolSettings>) -> bool {
    burrow_proto::convert::protocol_settings_from_proto(p)
        .map(|s| s != ProtocolSettings::STRONGEST)
        .unwrap_or(false)
}

/// Split-tunnel mode applicability banner (§5C.1).
pub fn split_tunnel_banner(state: &v1::State, peers: &[v1::TailnetPeer]) -> StatusBadge {
    if let Some(v1::ProtectionStatus::Transitioning | v1::ProtectionStatus::Blocked) =
        protection(state)
    {
        return StatusBadge::new(
            "■",
            "Policy not active — all traffic is blocked until verification passes.",
            StatusTone::Lockdown,
        );
    }
    match target_mode(state) {
        Some(RoutingMode::C) => StatusBadge::new(
            "ℹ",
            "Rules apply to this device's own traffic in MODE C. Protected components are never affected. Traffic this device forwards for tailnet peers exits via the VPN tunnel.",
            StatusTone::Info,
        ),
        Some(RoutingMode::D) => StatusBadge::new(
            "ℹ",
            format!(
                "MODE D — rules are not applied: internet traffic uses tailnet exit node ‹{}›, and mesh connections stay inside the VPN tunnel. Rules stay saved and take effect again when you leave D.",
                exit_node_display(state, peers).unwrap_or_else(|| "none selected".into())
            ),
            StatusTone::Info,
        ),
        Some(m) => StatusBadge::new(
            "ℹ",
            format!(
                "Rules apply in MODE {}. Protected components are never affected.",
                m.as_str()
            ),
            StatusTone::Info,
        ),
        None => StatusBadge::new("○", "Mode not reported.", StatusTone::Neutral),
    }
}

/// Identity badge for a rule row (§5C.5).
pub fn identity_badge(rule: &v1::SplitTunnelRule, cause: Option<&str>) -> StatusBadge {
    let has_path = rule
        .selector
        .as_ref()
        .is_some_and(|s| s.executable.is_some());
    let exclude = rule.action == v1::SplitTunnelAction::Exclude as i32;
    if rule.suspended {
        let text = match cause {
            Some("binary_replaced") => "PAUSED · FILE REPLACED — traffic tunneled",
            Some("process_image_mismatch") => {
                "PAUSED · DIFFERENT PROGRAM RAN FROM THIS PATH — traffic tunneled"
            }
            Some("path_missing") => "PAUSED · FILE MISSING — resumes only if the same file returns",
            _ => "PAUSED — traffic tunneled",
        };
        return StatusBadge::new("▲", text, StatusTone::Info);
    }
    match (has_path, exclude) {
        (true, true) => StatusBadge::new("●", "IDENTITY BOUND", StatusTone::Protected),
        (true, false) => {
            StatusBadge::new("○", "NOT BOUND — includes never pause", StatusTone::Neutral)
        }
        (false, _) => StatusBadge::new("—", "no program identity", StatusTone::Neutral),
    }
}

/// Selector text: `path`, `cidr` or `path AND cidr`.
pub fn rule_selector_text(rule: &v1::SplitTunnelRule) -> String {
    let sel = rule.selector.as_ref();
    let path = sel
        .and_then(|s| s.executable.as_ref())
        .map(|e| escape_untrusted_text(&e.path));
    let cidr = sel.and_then(|s| s.cidr.as_ref()).map(|c| c.cidr.clone());
    match (path, cidr) {
        (Some(p), Some(c)) => format!("{p} AND {c}"),
        (Some(p), None) => p,
        (None, Some(c)) => c,
        (None, None) => "—".to_string(),
    }
}

pub fn rule_action_badge(rule: &v1::SplitTunnelRule) -> StatusBadge {
    if rule.action == v1::SplitTunnelAction::Exclude as i32 {
        StatusBadge::new("→", "EXCLUDE", StatusTone::Weaker)
    } else {
        StatusBadge::new("●", "INCLUDE", StatusTone::Protected)
    }
}

/// Verdict badge for an `Egress` (§5C.6 / §5D).
pub fn egress_badge(raw: i32, mode: Option<RoutingMode>, exit_node: Option<&str>) -> StatusBadge {
    match v1::Egress::try_from(raw) {
        Ok(v1::Egress::MullvadTunnel) => StatusBadge::new("●", "TUNNELED", StatusTone::Protected),
        Ok(v1::Egress::Tailnet) if mode == Some(RoutingMode::D) => StatusBadge::new(
            "●",
            format!("TAILNET · EXIT NODE ‹{}›", exit_node.unwrap_or("none")),
            StatusTone::Info,
        ),
        Ok(v1::Egress::Tailnet) => StatusBadge::new("●", "TAILNET", StatusTone::Info),
        Ok(v1::Egress::Direct) => StatusBadge::new("▲", "DIRECT (BYPASS)", StatusTone::Weaker),
        Ok(v1::Egress::Blocked) => {
            StatusBadge::new("■", "BLOCKED (FAIL-CLOSED)", StatusTone::Lockdown)
        }
        _ => StatusBadge::new("○", "VERDICT NOT REPORTED", StatusTone::Neutral),
    }
}

/// Recent-event line (glyph + text) for Home.
pub fn event_line(ev: &v1::Event, profiles: &[v1::NetworkProfile]) -> Option<(StatusTone, String)> {
    use v1::event::Kind;
    match ev.kind.as_ref()? {
        Kind::ProtectionBlocked(b) => Some((
            StatusTone::Lockdown,
            format!(
                "■ Blocked: {}{}",
                block_reason_label(b.reason),
                if b.detail.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", escape_untrusted_text(&b.detail))
                }
            ),
        )),
        Kind::ProfileApplied(p) => {
            let mode = optional_routing_mode_from_proto(p.mode)
                .ok()
                .flatten()
                .map_or("?", RoutingMode::as_str);
            let weaker = p.profile.as_ref().is_some_and(|ap| ap.weaker_mode_active);
            let name = p
                .profile
                .as_ref()
                .map(|ap| escape_untrusted_text(&ap.profile_name))
                .filter(|n| !n.is_empty())
                .or_else(|| {
                    p.profile.as_ref().and_then(|ap| {
                        profiles
                            .iter()
                            .find(|sp| sp.id == ap.profile_id)
                            .map(|sp| escape_untrusted_text(&sp.name))
                    })
                })
                .unwrap_or_else(|| "default".into());
            Some((
                if weaker {
                    StatusTone::Weaker
                } else {
                    StatusTone::Info
                },
                format!(
                    "{} Profile \"{name}\" applied · MODE {mode}",
                    if weaker { "▲" } else { "✓" }
                ),
            ))
        }
        Kind::SplitTunnelRuleSuspended(s) => Some((
            StatusTone::Info,
            format!(
                "▲ Split-tunnel rule paused ({}): its traffic is now tunneled",
                escape_untrusted_text(&s.cause)
            ),
        )),
        Kind::Notice(n) => {
            let (tone, glyph) = match v1::Severity::try_from(n.severity) {
                Ok(v1::Severity::Error) => (StatusTone::Lockdown, "■"),
                Ok(v1::Severity::Warning) => (StatusTone::Weaker, "▲"),
                _ => (StatusTone::Info, "ℹ"),
            };
            Some((
                tone,
                format!("{glyph} {}", escape_untrusted_text(&n.message)),
            ))
        }
        Kind::StateChanged(_) => None,
    }
}

/// Filter for the Locations screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocationFilter {
    #[default]
    All,
    Pinned,
    OwnedHardware,
    Daita,
    Quic,
}

impl LocationFilter {
    pub const ALL: [LocationFilter; 5] = [
        LocationFilter::All,
        LocationFilter::Pinned,
        LocationFilter::OwnedHardware,
        LocationFilter::Daita,
        LocationFilter::Quic,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            LocationFilter::All => "All",
            LocationFilter::Pinned => "Pinned",
            LocationFilter::OwnedHardware => "Owned Hardware",
            LocationFilter::Daita => "DAITA",
            LocationFilter::Quic => "QUIC",
        }
    }

    pub fn matches(self, relay: &v1::Relay, pinned: &[String]) -> bool {
        match self {
            LocationFilter::All => true,
            LocationFilter::Pinned => pinned.iter().any(|h| h == &relay.hostname),
            LocationFilter::OwnedHardware => relay.owned,
            LocationFilter::Daita => relay.daita,
            LocationFilter::Quic => relay.quic,
        }
    }
}

/// Filter for Tailnet peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeerFilter {
    #[default]
    All,
    Online,
    ExitNodes,
}

/// Filter for split-tunnel rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleFilter {
    #[default]
    All,
    Exclude,
    Include,
    Suspended,
}

/// A relay row after search/filter, flattened for rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRow {
    pub country_code: String,
    pub country_name: String,
    pub city_code: String,
    pub city_name: String,
    pub hostname: String,
    pub pinned: bool,
    pub tags: Vec<&'static str>,
}

/// Search + filter relays (case-insensitive substring on country, city or
/// hostname).
pub fn filter_relays(
    countries: &[v1::RelayCountry],
    query: &str,
    filter: LocationFilter,
    pinned: &[String],
) -> Vec<RelayRow> {
    let q = query.trim().to_lowercase();
    let mut rows = Vec::new();
    for country in countries {
        for city in &country.cities {
            for relay in &city.relays {
                if !relay.active || !filter.matches(relay, pinned) {
                    continue;
                }
                let hay = format!(
                    "{} {} {} {} {}",
                    country.name, country.code, city.name, city.code, relay.hostname
                )
                .to_lowercase();
                if !q.is_empty() && !hay.contains(&q) {
                    continue;
                }
                let mut tags = Vec::new();
                if relay.owned {
                    tags.push("OWNED");
                }
                if relay.daita {
                    tags.push("DAITA");
                }
                if relay.quic {
                    tags.push("QUIC");
                }
                rows.push(RelayRow {
                    country_code: country.code.clone(),
                    country_name: country.name.clone(),
                    city_code: city.code.clone(),
                    city_name: city.name.clone(),
                    hostname: relay.hostname.clone(),
                    pinned: pinned.iter().any(|h| h == &relay.hostname),
                    tags,
                });
            }
        }
    }
    rows
}

/// Location note per mode (Screen 3).
pub fn location_note(mode: Option<RoutingMode>, exit_node: Option<&str>) -> String {
    match mode {
        Some(RoutingMode::C) => "Your internet traffic, and traffic this device forwards for tailnet peers, exits at this location.".to_string(),
        Some(RoutingMode::D) => format!(
            "This relay carries the mesh connections. Your internet traffic exits at tailnet node ‹{}›, not at this location.",
            exit_node.unwrap_or("none selected")
        ),
        _ => "Your internet traffic exits at this location.".to_string(),
    }
}

/// Diagnostics export disclosure options (Screen 5A). All off by default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiagnosticsExportState {
    pub include_ip_addresses: bool,
    pub include_ssids: bool,
    pub include_hostnames: bool,
    pub last_disclosed_categories: Vec<String>,
    pub last_redactions: u32,
    pub last_bytes: usize,
    pub last_saved_path: Option<String>,
}

/// Complete UI view-model.
#[derive(Debug, Clone)]
pub struct AppViewModel {
    pub last_revision: u64,
    pub service_state: v1::State,
    /// When the last `State` was applied (liveness).
    pub last_state_at: Option<Instant>,
    pub ipc_status: IpcConnectionState,
    /// Connected status older than this is shown as stale. Defaults to
    /// [`STALE_AFTER`]; a client that slows the liveness probe while hidden
    /// (`ipc::IpcServiceHandle::set_background`) widens it to match.
    pub stale_after: Duration,
    pub recent_events: VecDeque<v1::Event>,
    pub relays: Vec<v1::RelayCountry>,
    pub pinned_relays: Vec<String>,
    pub tailnet_status: Option<v1::TailnetStatus>,
    pub tailnet_peers: Vec<v1::TailnetPeer>,
    pub tailnet_auth_url: Option<String>,
    /// Bumped whenever relays, pinned relays or tailnet peers change, so
    /// list views rebuild their cached rows only then (`views::list`).
    pub list_rev: u64,
    /// Bumped whenever a data setter actually changed the view-model, so a
    /// refetch that returns identical data causes neither a render nor a
    /// list reindex.
    pub data_rev: u64,
    /// `None` until the service reports settings.
    pub settings: Option<v1::Settings>,
    pub profiles: Vec<v1::NetworkProfile>,
    pub split_rules: Vec<v1::SplitTunnelRule>,
    /// Latest suspension cause per rule id, from `SplitTunnelRuleSuspended`.
    pub suspension_causes: HashMap<String, String>,
    pub rule_findings: Vec<v1::RuleFinding>,
    pub path_inspection: Option<v1::PathInspection>,
    pub leak_report: Option<v1::LeakCheckReport>,
    /// Last `GetDeviceShareStatus` answer (device id is never displayed).
    pub device_share: Option<v1::DeviceShareStatus>,
    pub diagnostics: DiagnosticsExportState,
    pub active_screen: Screen,
    pub onboarding: OnboardingState,
    pub onboarding_complete: bool,
    pub search_query: String,
    pub location_filter: LocationFilter,
    pub peer_filter: PeerFilter,
    pub rule_filter: RuleFilter,
    pub rule_builder: RuleBuilderState,
    pub profile_form: Option<ProfileFormState>,
    pub delete_profile: Option<String>,
    pub review_rule: Option<String>,
    pub review_rule_ack: bool,
    pub exit_picker: Option<ExitPickerState>,
    pub inspect_ip_input: String,
    pub inspect_exec_input: String,
    pub theme_mode: ThemeMode,
    pub reduced_motion: bool,
    pub high_contrast_focus: bool,
    pub shortcuts_help_open: bool,
    pub confirm_dialog: Option<ConfirmWeakerDialog>,
    pub toast: Option<String>,
    pub last_error: Option<String>,
}

impl Default for AppViewModel {
    fn default() -> Self {
        Self {
            last_revision: 0,
            service_state: default_offline_state(),
            last_state_at: None,
            ipc_status: IpcConnectionState::default(),
            stale_after: STALE_AFTER,
            recent_events: VecDeque::with_capacity(MAX_RECENT_EVENTS),
            relays: Vec::new(),
            pinned_relays: Vec::new(),
            tailnet_status: None,
            tailnet_peers: Vec::new(),
            tailnet_auth_url: None,
            list_rev: 0,
            data_rev: 0,
            settings: None,
            profiles: Vec::new(),
            split_rules: Vec::new(),
            suspension_causes: HashMap::new(),
            rule_findings: Vec::new(),
            path_inspection: None,
            leak_report: None,
            device_share: None,
            diagnostics: DiagnosticsExportState::default(),
            active_screen: Screen::Home,
            onboarding: OnboardingState::default(),
            onboarding_complete: false,
            search_query: String::new(),
            location_filter: LocationFilter::All,
            peer_filter: PeerFilter::All,
            rule_filter: RuleFilter::All,
            rule_builder: RuleBuilderState::default(),
            profile_form: None,
            delete_profile: None,
            review_rule: None,
            review_rule_ack: false,
            exit_picker: None,
            inspect_ip_input: String::new(),
            inspect_exec_input: String::new(),
            theme_mode: ThemeMode::Dark,
            reduced_motion: false,
            high_contrast_focus: false,
            shortcuts_help_open: false,
            confirm_dialog: None,
            toast: None,
            last_error: None,
        }
    }
}

/// Placeholder state before the service reports: protection UNSPECIFIED, so
/// it renders as `STATUS UNKNOWN`, never as protected or disconnected.
pub fn default_offline_state() -> v1::State {
    v1::State {
        revision: 0,
        updated_at: None,
        target_mode: v1::RoutingMode::Unspecified as i32,
        phase: v1::OrchestratorPhase::Unspecified as i32,
        protection: v1::ProtectionStatus::Unspecified as i32,
        block_reason: v1::BlockReason::Unspecified as i32,
        tunnel: None,
        tailnet: None,
        mesh_integration_enabled: false,
        active_profile: None,
        lockdown_enabled: true,
        notices: Vec::new(),
        backend: None,
    }
}

/// Strongest defaults used only by tests and as a template; the UI never
/// sends a full `Settings` built from these without an `update_mask`.
pub fn default_settings() -> v1::Settings {
    v1::Settings {
        default_mode: v1::RoutingMode::A as i32,
        lockdown_enabled: true,
        auto_connect: false,
        mesh_integration_enabled: true,
        auto_apply_network_profiles: false,
        protocol: Some(ProtocolSettings::STRONGEST.into()),
        location: None,
        allow_lan: false,
        notifications_enabled: true,
        mesh_target: v1::MeshTarget::Burrow as i32,
    }
}

/// Pure reducer actions.
#[derive(Debug, Clone, PartialEq)]
pub enum AppAction {
    Navigate(Screen),
    ApplyServiceState(v1::State),
    PushServiceEvent(v1::Event),
    SetIpcStatus(IpcConnectionState),
    SetRelays(Vec<v1::RelayCountry>),
    TogglePinRelay(String),
    SetLocationFilter(LocationFilter),
    SetTailnetStatus(v1::TailnetStatus),
    SetTailnetAuthUrl(Option<String>),
    SetTailnetPeers(Vec<v1::TailnetPeer>),
    SetPeerFilter(PeerFilter),
    SetRuleFilter(RuleFilter),
    SetSettings(v1::Settings),
    SetProfiles(Vec<v1::NetworkProfile>),
    SetSplitRules(Vec<v1::SplitTunnelRule>),
    SetRuleFindings(Vec<v1::RuleFinding>),
    SetPathInspection(v1::PathInspection),
    SetLeakReport(v1::LeakCheckReport),
    SetSearchQuery(String),
    ToggleTheme,
    SetThemeMode(ThemeMode),
    ToggleReducedMotion,
    ToggleHighContrastFocus,
    ToggleShortcutsHelp,
    /// `Esc`: close the topmost modal (= Cancel), else clear the filter.
    Escape,
    OnboardingNext,
    OnboardingBack,
    OnboardingComplete,
    OpenConfirmDialog(ConfirmWeakerDialog),
    SetDeviceShare(v1::DeviceShareStatus),
    ToggleConfirmAcknowledged,
    CancelConfirmDialog,
    OpenExitPicker(ExitPickerState),
    SelectExitPeer(String),
    ToggleExitPickerLan,
    CloseExitPicker,
    OpenProfileForm(ProfileFormState),
    CloseProfileForm,
    AskDeleteProfile(String),
    CancelDeleteProfile,
    OpenRuleReview(String),
    ToggleRuleReviewAck,
    CloseRuleReview,
    SetToast(Option<String>),
    SetError(Option<String>),
}

impl AppViewModel {
    /// Liveness of the displayed status at `now`.
    pub fn health_at(&self, now: Instant) -> ServiceHealth {
        match self.ipc_status {
            IpcConnectionState::Connected => match self.last_state_at {
                Some(t) if now.saturating_duration_since(t) <= self.stale_after => {
                    ServiceHealth::Live
                }
                _ => ServiceHealth::Stale,
            },
            IpcConnectionState::Connecting { .. } => ServiceHealth::Connecting,
            IpcConnectionState::Disconnected { .. } => ServiceHealth::Offline,
        }
    }

    pub fn security_summary_at(&self, now: Instant) -> SecuritySummary {
        SecuritySummary::build(SummaryInputs {
            state: &self.service_state,
            health: self.health_at(now),
            peers: &self.tailnet_peers,
            profiles: &self.profiles,
            device_share: self.device_share.as_ref(),
        })
    }

    pub fn security_summary(&self) -> SecuritySummary {
        self.security_summary_at(Instant::now())
    }

    pub fn gate_context_at(&self, now: Instant) -> GateContext<'_> {
        GateContext {
            mutations_enabled: self.health_at(now).status_known(),
            target_mode: target_mode(&self.service_state),
            profiles: &self.profiles,
        }
    }

    pub fn suspended_rule_count(&self) -> usize {
        self.split_rules.iter().filter(|r| r.suspended).count()
    }

    /// Profiles with a weaker mode (B, or `weaker_confirmed`).
    pub fn weaker_profile_count(&self) -> usize {
        crate::commands::weaker_profile_names(&self.profiles).len()
    }

    pub fn mode_c_profile_count(&self) -> usize {
        self.profiles
            .iter()
            .filter(|p| p.mode == v1::RoutingMode::C as i32)
            .count()
    }

    /// Whether the primary action is "Disconnect" (known connected/securing/
    /// blocked state). Unknown status offers nothing (controls disabled).
    pub fn is_connected_or_active(&self) -> bool {
        if protection(&self.service_state) == Some(v1::ProtectionStatus::Unmanaged) {
            let kind = self.service_state.tunnel.as_ref().map_or(0, |t| t.kind);
            return matches!(
                v1::TunnelStateKind::try_from(kind),
                Ok(v1::TunnelStateKind::Connected | v1::TunnelStateKind::Connecting)
            );
        }
        matches!(
            protection(&self.service_state),
            Some(
                v1::ProtectionStatus::Protected
                    | v1::ProtectionStatus::ProtectedWeaker
                    | v1::ProtectionStatus::Transitioning
                    | v1::ProtectionStatus::Blocked
            )
        )
    }

    /// The connect/disconnect command for the primary button.
    pub fn toggle_connection_command(&self) -> UiCommand {
        if self.is_connected_or_active() {
            UiCommand::StopConnection
        } else {
            UiCommand::StartConnection {
                mode: None,
                confirm_weaker: false,
            }
        }
    }

    /// Apply an incoming `State` unless its revision is older than the last
    /// applied one. Returns whether it was applied.
    pub fn apply_service_state_at(&mut self, state: v1::State, now: Instant) -> bool {
        if state.revision < self.last_revision {
            return false;
        }
        self.last_revision = state.revision;
        self.service_state = state;
        self.last_state_at = Some(now);
        true
    }

    pub fn apply_service_state(&mut self, state: v1::State) -> bool {
        self.apply_service_state_at(state, Instant::now())
    }

    /// Selectable peers for the exit-node picker (only `exit_node_option`).
    pub fn exit_node_peers(&self) -> Vec<&v1::TailnetPeer> {
        self.tailnet_peers
            .iter()
            .filter(|p| p.exit_node_option)
            .collect()
    }

    pub fn reduce(&mut self, action: AppAction) {
        self.reduce_at(action, Instant::now());
    }

    pub fn reduce_at(&mut self, action: AppAction, now: Instant) {
        match action {
            AppAction::Navigate(screen) => {
                if self.active_screen != screen {
                    self.search_query.clear();
                }
                self.active_screen = screen;
            }
            AppAction::ApplyServiceState(state) => {
                self.apply_service_state_at(state, now);
            }
            AppAction::PushServiceEvent(ev) => {
                use v1::event::Kind;
                match &ev.kind {
                    Some(Kind::StateChanged(sc)) => {
                        if let Some(s) = sc.state.clone() {
                            self.apply_service_state_at(s, now);
                        }
                        return;
                    }
                    Some(Kind::SplitTunnelRuleSuspended(s)) => {
                        self.suspension_causes
                            .insert(s.rule_id.clone(), s.cause.clone());
                        if let Some(r) = self.split_rules.iter_mut().find(|r| r.id == s.rule_id) {
                            r.suspended = true;
                        }
                    }
                    _ => {}
                }
                if self.recent_events.len() >= MAX_RECENT_EVENTS {
                    self.recent_events.pop_back();
                }
                self.recent_events.push_front(ev);
            }
            AppAction::SetIpcStatus(status) => {
                // A (re)connected service may restart its revision counter.
                if status == IpcConnectionState::Connected
                    && self.ipc_status != IpcConnectionState::Connected
                {
                    self.last_revision = 0;
                    self.last_state_at = None;
                }
                self.ipc_status = status;
            }
            AppAction::SetRelays(relays) => {
                if self.relays != relays {
                    self.relays = relays;
                    self.list_rev += 1;
                    self.data_rev += 1;
                }
            }
            AppAction::TogglePinRelay(hostname) => {
                if let Some(pos) = self.pinned_relays.iter().position(|h| h == &hostname) {
                    self.pinned_relays.remove(pos);
                } else {
                    self.pinned_relays.push(hostname);
                }
                self.list_rev += 1;
            }
            AppAction::SetLocationFilter(f) => self.location_filter = f,
            AppAction::SetTailnetStatus(status) => {
                let url_changed = !status.auth_url.is_empty()
                    && self.tailnet_auth_url.as_deref() != Some(status.auth_url.as_str());
                if url_changed {
                    self.tailnet_auth_url = Some(status.auth_url.clone());
                }
                if url_changed || self.tailnet_status.as_ref() != Some(&status) {
                    self.tailnet_status = Some(status);
                    self.data_rev += 1;
                }
            }
            AppAction::SetTailnetAuthUrl(url) => {
                if self.tailnet_auth_url != url {
                    self.tailnet_auth_url = url;
                    self.data_rev += 1;
                }
            }
            AppAction::SetTailnetPeers(peers) => {
                if self.tailnet_peers != peers {
                    self.tailnet_peers = peers;
                    self.list_rev += 1;
                    self.data_rev += 1;
                }
            }
            AppAction::SetPeerFilter(f) => self.peer_filter = f,
            AppAction::SetRuleFilter(f) => self.rule_filter = f,
            AppAction::SetSettings(s) => {
                if self.settings.as_ref() != Some(&s) {
                    self.settings = Some(s);
                    self.data_rev += 1;
                }
            }
            AppAction::SetProfiles(p) => {
                if self.profiles != p {
                    self.profiles = p;
                    self.data_rev += 1;
                }
            }
            AppAction::SetSplitRules(r) => {
                let before = self.suspension_causes.len();
                self.suspension_causes
                    .retain(|id, _| r.iter().any(|rule| &rule.id == id && rule.suspended));
                if self.split_rules != r || self.suspension_causes.len() != before {
                    self.split_rules = r;
                    self.data_rev += 1;
                }
            }
            AppAction::SetRuleFindings(f) => {
                if self.rule_findings != f {
                    self.rule_findings = f;
                    self.data_rev += 1;
                }
            }
            AppAction::SetPathInspection(p) => {
                if self.path_inspection.as_ref() != Some(&p) {
                    self.path_inspection = Some(p);
                    self.data_rev += 1;
                }
            }
            AppAction::SetLeakReport(r) => {
                if self.leak_report.as_ref() != Some(&r) {
                    self.leak_report = Some(r);
                    self.data_rev += 1;
                }
            }
            AppAction::SetDeviceShare(d) => {
                if self.device_share.as_ref() != Some(&d) {
                    self.device_share = Some(d);
                    self.data_rev += 1;
                }
            }
            AppAction::SetSearchQuery(q) => self.search_query = q,
            AppAction::ToggleTheme => {
                self.theme_mode = match self.theme_mode {
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light | ThemeMode::FollowOs => ThemeMode::Dark,
                };
            }
            AppAction::SetThemeMode(m) => self.theme_mode = m,
            AppAction::ToggleReducedMotion => self.reduced_motion = !self.reduced_motion,
            AppAction::ToggleHighContrastFocus => {
                self.high_contrast_focus = !self.high_contrast_focus;
            }
            AppAction::ToggleShortcutsHelp => {
                self.shortcuts_help_open = !self.shortcuts_help_open;
            }
            AppAction::Escape => {
                // Topmost first; Esc is always Cancel, never Confirm.
                if self.confirm_dialog.is_some() {
                    self.confirm_dialog = None;
                } else if self.exit_picker.is_some() {
                    self.exit_picker = None;
                } else if self.delete_profile.is_some() {
                    self.delete_profile = None;
                } else if self.review_rule.is_some() {
                    self.review_rule = None;
                    self.review_rule_ack = false;
                } else if self.profile_form.is_some() {
                    self.profile_form = None;
                } else if self.shortcuts_help_open {
                    self.shortcuts_help_open = false;
                } else {
                    self.search_query.clear();
                }
            }
            AppAction::OnboardingNext => self.onboarding.next(),
            AppAction::OnboardingBack => self.onboarding.back(),
            AppAction::OnboardingComplete => {
                self.onboarding_complete = true;
                self.active_screen = Screen::Home;
            }
            AppAction::OpenConfirmDialog(mut dialog) => {
                dialog.acknowledged = false;
                self.confirm_dialog = Some(dialog);
            }
            AppAction::ToggleConfirmAcknowledged => {
                if let Some(d) = &mut self.confirm_dialog {
                    d.acknowledged = !d.acknowledged;
                }
            }
            AppAction::CancelConfirmDialog => self.confirm_dialog = None,
            AppAction::OpenExitPicker(p) => self.exit_picker = Some(p),
            AppAction::SelectExitPeer(id) => {
                if let Some(p) = &mut self.exit_picker {
                    let selectable = self
                        .tailnet_peers
                        .iter()
                        .any(|peer| peer.id == id && peer.exit_node_option && peer.online);
                    if selectable {
                        p.selected = Some(id);
                    }
                }
            }
            AppAction::ToggleExitPickerLan => {
                if let Some(p) = &mut self.exit_picker {
                    p.allow_lan_access = !p.allow_lan_access;
                }
            }
            AppAction::CloseExitPicker => self.exit_picker = None,
            AppAction::OpenProfileForm(f) => self.profile_form = Some(f),
            AppAction::CloseProfileForm => self.profile_form = None,
            AppAction::AskDeleteProfile(id) => self.delete_profile = Some(id),
            AppAction::CancelDeleteProfile => self.delete_profile = None,
            AppAction::OpenRuleReview(id) => {
                self.review_rule = Some(id);
                self.review_rule_ack = false;
            }
            AppAction::ToggleRuleReviewAck => self.review_rule_ack = !self.review_rule_ack,
            AppAction::CloseRuleReview => {
                self.review_rule = None;
                self.review_rule_ack = false;
            }
            AppAction::SetToast(t) => self.toast = t,
            AppAction::SetError(err) => self.last_error = err,
        }
    }

    /// Whether any modal is open (focus is trapped in it).
    pub const fn modal_open(&self) -> bool {
        self.confirm_dialog.is_some()
            || self.exit_picker.is_some()
            || self.delete_profile.is_some()
            || self.review_rule.is_some()
            || self.profile_form.is_some()
            || self.shortcuts_help_open
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live_vm(state: v1::State) -> (AppViewModel, Instant) {
        let now = Instant::now();
        let mut vm = AppViewModel::default();
        vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
        assert!(vm.apply_service_state_at(state, now));
        (vm, now)
    }

    fn state(mode: v1::RoutingMode, prot: v1::ProtectionStatus) -> v1::State {
        v1::State {
            revision: 1,
            target_mode: mode as i32,
            protection: prot as i32,
            phase: v1::OrchestratorPhase::Active as i32,
            lockdown_enabled: true,
            tailnet: Some(v1::TailnetSummary::default()),
            ..default_offline_state()
        }
    }

    #[test]
    fn identical_refetch_changes_nothing() {
        let mut vm = AppViewModel::default();
        let relays = vec![v1::RelayCountry {
            code: "se".into(),
            ..Default::default()
        }];
        let peers = vec![v1::TailnetPeer {
            id: "p1".into(),
            ..Default::default()
        }];
        vm.reduce(AppAction::SetRelays(relays.clone()));
        vm.reduce(AppAction::SetTailnetPeers(peers.clone()));
        vm.reduce(AppAction::SetTailnetStatus(v1::TailnetStatus {
            auth_url: "https://login.example/a".into(),
            ..Default::default()
        }));
        vm.reduce(AppAction::SetSettings(v1::Settings::default()));
        vm.reduce(AppAction::SetProfiles(Vec::new()));
        vm.reduce(AppAction::SetLeakReport(v1::LeakCheckReport::default()));
        let (list_rev, data_rev) = (vm.list_rev, vm.data_rev);
        assert!(data_rev > 0 && list_rev > 0);

        // Same data again: no revision moves, so nothing reindexes or renders.
        vm.reduce(AppAction::SetRelays(relays.clone()));
        vm.reduce(AppAction::SetTailnetPeers(peers.clone()));
        vm.reduce(AppAction::SetTailnetStatus(v1::TailnetStatus {
            auth_url: "https://login.example/a".into(),
            ..Default::default()
        }));
        vm.reduce(AppAction::SetTailnetAuthUrl(Some(
            "https://login.example/a".into(),
        )));
        vm.reduce(AppAction::SetSettings(v1::Settings::default()));
        vm.reduce(AppAction::SetProfiles(Vec::new()));
        vm.reduce(AppAction::SetSplitRules(Vec::new()));
        vm.reduce(AppAction::SetRuleFindings(Vec::new()));
        vm.reduce(AppAction::SetLeakReport(v1::LeakCheckReport::default()));
        assert_eq!((vm.list_rev, vm.data_rev), (list_rev, data_rev));
    }

    #[test]
    fn real_data_change_bumps_revisions() {
        let mut vm = AppViewModel::default();
        vm.reduce(AppAction::SetTailnetPeers(vec![v1::TailnetPeer {
            id: "p1".into(),
            ..Default::default()
        }]));
        let (l, d) = (vm.list_rev, vm.data_rev);
        vm.reduce(AppAction::SetTailnetPeers(vec![v1::TailnetPeer {
            id: "p2".into(),
            ..Default::default()
        }]));
        assert_eq!((vm.list_rev, vm.data_rev), (l + 1, d + 1));
        assert_eq!(vm.tailnet_peers[0].id, "p2");
        vm.reduce(AppAction::SetTailnetAuthUrl(None));
        assert_eq!(vm.data_rev, d + 1, "None over None is not a change");
        vm.reduce(AppAction::SetTailnetAuthUrl(Some(
            "https://x.example/".into(),
        )));
        assert_eq!(vm.data_rev, d + 2);
    }

    #[test]
    fn initial_state_is_status_unknown_never_protected() {
        let vm = AppViewModel::default();
        let s = vm.security_summary();
        assert_eq!(s.health, ServiceHealth::Connecting);
        assert!(s.protection_badge.label.starts_with("STATUS UNKNOWN"));
        assert_eq!(s.protection_badge.tone, StatusTone::Lockdown);
        assert!(!s.mutations_enabled());
        assert_eq!(s.lockdown_badge.label, "LOCKDOWN: UNKNOWN");
    }

    #[test]
    fn monotonic_revision_guard_and_reset_on_reconnect() {
        let (mut vm, now) = live_vm(v1::State {
            revision: 10,
            ..state(v1::RoutingMode::A, v1::ProtectionStatus::Protected)
        });
        let mut old = state(v1::RoutingMode::B, v1::ProtectionStatus::ProtectedWeaker);
        old.revision = 9;
        assert!(!vm.apply_service_state_at(old.clone(), now));
        assert_eq!(vm.last_revision, 10);

        // Service restarted: its counter starts over after reconnecting.
        vm.reduce_at(
            AppAction::SetIpcStatus(IpcConnectionState::Disconnected {
                reason: "x".into(),
                next_retry_ms: 250,
            }),
            now,
        );
        vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
        assert!(vm.apply_service_state_at(old, now));
    }

    #[test]
    fn stale_stream_or_offline_shows_unknown_and_disables_mutations() {
        let (vm, now) = live_vm(state(v1::RoutingMode::A, v1::ProtectionStatus::Protected));
        assert!(vm.security_summary_at(now).mutations_enabled());
        let later = now + STALE_AFTER + Duration::from_millis(1);
        let s = vm.security_summary_at(later);
        assert_eq!(s.health, ServiceHealth::Stale);
        assert!(s.protection_badge.label.contains("STATUS UNKNOWN"));
        assert!(!s.mutations_enabled());
        assert!(!vm.gate_context_at(later).mutations_enabled);
    }

    #[test]
    fn unspecified_protection_renders_unknown() {
        let (vm, now) = live_vm(state(v1::RoutingMode::A, v1::ProtectionStatus::Unspecified));
        let s = vm.security_summary_at(now);
        assert_eq!(s.protection_badge.glyph, "■");
        assert_eq!(s.protection_badge.tone, StatusTone::Lockdown);
    }

    #[test]
    fn lockdown_pill_shows_setting_not_block_state() {
        let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Blocked);
        st.block_reason = v1::BlockReason::PolicyVerifyFailed as i32;
        let (vm, now) = live_vm(st.clone());
        let s = vm.security_summary_at(now);
        assert_eq!(s.lockdown_badge.label, "LOCKDOWN: ON");
        assert!(s.fail_closed_blocked);
        assert_eq!(
            s.protection_badge.label,
            "BLOCKED · FAIL-CLOSED · POLICY VERIFY FAILED"
        );

        st.lockdown_enabled = false;
        st.protection = v1::ProtectionStatus::Disconnected as i32;
        let (vm, now) = live_vm(st);
        let s = vm.security_summary_at(now);
        assert_eq!(s.lockdown_badge.tone, StatusTone::Weaker);
        assert_eq!(s.lockdown_badge.glyph, "◇");
        assert_eq!(s.protection_badge.tone, StatusTone::Lockdown);
        assert!(s.alerts.iter().any(|a| a.text.contains("LOCKDOWN OFF")));
        assert!(s.weaker_pill.is_none(), "lockdown off is not a weaker mode");
    }

    #[test]
    fn mode_b_weaker_is_surfaced_even_while_transitioning_or_blocked() {
        for prot in [
            v1::ProtectionStatus::ProtectedWeaker,
            v1::ProtectionStatus::Transitioning,
            v1::ProtectionStatus::Blocked,
        ] {
            let (vm, now) = live_vm(state(v1::RoutingMode::B, prot));
            let s = vm.security_summary_at(now);
            assert!(s.weaker_pill.is_some(), "{prot:?}");
            let pill = s.weaker_pill.unwrap_or_else(unreachable_unknown);
            assert_eq!(pill.glyph, "▲");
            assert_eq!(pill.tone, StatusTone::Weaker);
            assert!(s.alerts.iter().any(|a| a.tone == StatusTone::Weaker));
        }
        let (vm, now) = live_vm(state(
            v1::RoutingMode::B,
            v1::ProtectionStatus::ProtectedWeaker,
        ));
        assert_eq!(
            vm.security_summary_at(now).protection_badge.label,
            "WEAKER · MODE B · ISP IP VISIBLE TO TAILNET"
        );
    }

    #[test]
    fn weaker_profile_banner_names_profile_and_ssid() {
        let mut st = state(v1::RoutingMode::B, v1::ProtectionStatus::ProtectedWeaker);
        st.active_profile = Some(v1::ActiveProfile {
            source: v1::ProfileSource::NetworkProfile as i32,
            profile_id: "cafe".into(),
            profile_name: "Café".into(),
            weaker_mode_active: true,
        });
        let (mut vm, now) = live_vm(st);
        vm.profiles = vec![v1::NetworkProfile {
            id: "cafe".into(),
            name: "Café".into(),
            ssid: "Café-Free ".into(),
            mode: v1::RoutingMode::B as i32,
            ..Default::default()
        }];
        let s = vm.security_summary_at(now);
        assert_eq!(
            s.weaker_strip.as_deref(),
            Some(
                "▲ WEAKER MODE ACTIVE: MODE B · from profile \"Café\" (SSID Café-Free␠ — unverified)"
            )
        );
        let line = s
            .alerts
            .iter()
            .find(|a| a.tone == StatusTone::Weaker)
            .map(|a| a.actions.clone())
            .unwrap_or_default();
        assert!(line.contains(&AlertAction::EditActiveProfile));
        assert!(line.contains(&AlertAction::SwitchToModeA));
    }

    #[test]
    fn mode_c_underlay_inferred_only_while_active() {
        let (vm, now) = live_vm(state(v1::RoutingMode::C, v1::ProtectionStatus::Protected));
        let s = vm.security_summary_at(now);
        assert_eq!(s.underlay, MeshUnderlay::Shielded);
        assert!(s.weaker_pill.is_none());
        assert!(s.protection_badge.label.contains("EXIT NODE FOR TAILNET"));

        let (vm, now) = live_vm(state(
            v1::RoutingMode::C,
            v1::ProtectionStatus::ProtectedWeaker,
        ));
        let s = vm.security_summary_at(now);
        assert_eq!(s.underlay, MeshUnderlay::Direct);
        assert!(
            s.weaker_pill
                .is_some_and(|p| p.label.contains("DIRECT UNDERLAY"))
        );

        for prot in [
            v1::ProtectionStatus::Transitioning,
            v1::ProtectionStatus::Blocked,
        ] {
            let (vm, now) = live_vm(state(v1::RoutingMode::C, prot));
            let s = vm.security_summary_at(now);
            assert_eq!(s.underlay, MeshUnderlay::Unknown);
            assert_ne!(s.underlay.label(), MeshUnderlay::Shielded.label());
        }
    }

    #[test]
    fn mode_d_without_exit_node_is_never_protected() {
        let (vm, now) = live_vm(state(v1::RoutingMode::D, v1::ProtectionStatus::Protected));
        let s = vm.security_summary_at(now);
        assert_ne!(s.protection_badge.tone, StatusTone::Protected);
        assert!(s.protection_badge.label.contains("NO EXIT NODE"));
        assert!(s.weaker_pill.is_none(), "D is not weaker");

        let mut st = state(v1::RoutingMode::D, v1::ProtectionStatus::Protected);
        if let Some(t) = &mut st.tailnet {
            t.exit_node_id = "nSyd".into();
        }
        let (mut vm, now) = live_vm(st);
        vm.tailnet_peers = vec![v1::TailnetPeer {
            id: "nSyd".into(),
            hostname: "syd-exit".into(),
            exit_node_option: true,
            online: true,
            ..Default::default()
        }];
        let s = vm.security_summary_at(now);
        assert_eq!(s.protection_badge.tone, StatusTone::Protected);
        assert!(s.protection_badge.label.contains("‹syd-exit›"));
        assert!(s.egress_info.is_some_and(|e| e.contains("syd-exit")));
        assert!(s.exit_node_mismatch.is_none());
    }

    #[test]
    fn exit_node_outside_d_is_a_mismatch_with_clear_and_switch_actions() {
        let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Protected);
        if let Some(t) = &mut st.tailnet {
            t.exit_node_id = "nX".into();
        }
        let (vm, now) = live_vm(st);
        let s = vm.security_summary_at(now);
        assert!(s.exit_node_mismatch.is_some());
        let mismatch = s
            .alerts
            .iter()
            .find(|a| a.text.contains("OUTSIDE MODE D"))
            .map(|a| a.actions.clone())
            .unwrap_or_default();
        assert_eq!(
            mismatch,
            vec![AlertAction::ClearExitNode, AlertAction::SwitchToModeD]
        );
    }

    #[test]
    fn external_vpn_block_shows_installed_app_guidance() {
        let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Blocked);
        st.block_reason = v1::BlockReason::ExternalVpnActive as i32;
        assert_eq!(
            block_reason_guidance(&st, None).as_deref(),
            Some(burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT)
        );
        let (vm, now) = live_vm(st);
        let s = vm.security_summary_at(now);
        assert!(s.alerts[0].text.contains("INSTALLED VPN APP ACTIVE"));
        assert!(s.alerts[0].text.contains("Disconnect it"));
    }

    #[test]
    fn device_share_block_prefers_notice_then_status_then_fallback() {
        let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Blocked);
        st.block_reason = v1::BlockReason::DeviceShareBlocked as i32;
        assert_eq!(
            block_reason_guidance(&st, None).as_deref(),
            Some(DEVICE_SHARE_BLOCKED_FALLBACK)
        );
        let ds = v1::DeviceShareStatus {
            guidance: "Status guidance".into(),
            ..Default::default()
        };
        assert_eq!(
            block_reason_guidance(&st, Some(&ds)).as_deref(),
            Some("Status guidance")
        );
        st.notices.push(v1::Notice {
            severity: v1::Severity::Error as i32,
            code: DEVICE_SHARE_BLOCKED_NOTICE.into(),
            message: "Notice guidance".into(),
        });
        assert_eq!(
            block_reason_guidance(&st, Some(&ds)).as_deref(),
            Some("Notice guidance")
        );
        let (vm, now) = live_vm(st);
        let s = vm.security_summary_at(now);
        assert_eq!(s.alerts[0].actions, vec![AlertAction::OpenSettingsGeneral]);
        assert!(s.alerts[0].text.contains("Notice guidance"));
    }

    #[test]
    fn other_block_reasons_have_no_extra_guidance() {
        let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Blocked);
        st.block_reason = v1::BlockReason::HealthCheckFailed as i32;
        assert!(block_reason_guidance(&st, None).is_none());
        assert_eq!(
            block_reason_label(v1::BlockReason::DeviceShareBlocked as i32),
            "SHARED DEVICE NEEDS ATTENTION"
        );
    }

    #[test]
    fn device_share_state_labels_and_tones() {
        let stale = v1::DeviceShareState::Stale as i32;
        assert_eq!(device_share_state_label(stale), "STALE");
        assert_eq!(device_share_tone(stale), StatusTone::Lockdown);
        let ok = v1::DeviceShareState::Healthy as i32;
        assert_eq!(device_share_tone(ok), StatusTone::Protected);
        assert_eq!(device_share_state_label(99), "UNKNOWN");
    }

    #[test]
    fn lockdown_conflict_offers_settings_not_lockdown_off() {
        let mut st = state(v1::RoutingMode::A, v1::ProtectionStatus::Blocked);
        st.block_reason = v1::BlockReason::LockdownConflict as i32;
        let (vm, now) = live_vm(st);
        let s = vm.security_summary_at(now);
        let a = &s.alerts[0];
        assert_eq!(a.actions, vec![AlertAction::OpenSettingsGeneral]);
        assert!(!a.text.to_lowercase().contains("turn lockdown off"));
    }

    #[test]
    fn escape_closes_topmost_modal_as_cancel() {
        let mut vm = AppViewModel {
            search_query: "se".into(),
            profile_form: Some(ProfileFormState::new_profile(None)),
            ..Default::default()
        };
        vm.exit_picker = Some(ExitPickerState::new(
            crate::forms::ExitPickerPurpose::EnterModeD,
            None,
        ));
        vm.reduce(AppAction::Escape);
        assert!(vm.exit_picker.is_none());
        assert!(vm.profile_form.is_some());
        vm.reduce(AppAction::Escape);
        assert!(vm.profile_form.is_none());
        vm.reduce(AppAction::Escape);
        assert!(vm.search_query.is_empty());
    }

    #[test]
    fn confirm_dialog_is_never_pre_acknowledged() {
        let mut vm = AppViewModel::default();
        let Err(GateRejection::NeedsConfirmation(mut d)) = CommandGate::prepare(
            UiCommand::SetRoutingMode {
                mode: RoutingMode::B,
                confirm_weaker: false,
            },
            &GateContext {
                mutations_enabled: true,
                target_mode: Some(RoutingMode::A),
                profiles: &[],
            },
        ) else {
            panic!("expected dialog");
        };
        d.acknowledged = true;
        vm.reduce(AppAction::OpenConfirmDialog(*d));
        assert!(vm.confirm_dialog.as_ref().is_some_and(|d| !d.acknowledged));
    }

    #[test]
    fn suspension_event_marks_rule_and_records_cause() {
        let mut vm = AppViewModel {
            ..Default::default()
        };
        vm.split_rules = vec![v1::SplitTunnelRule {
            id: "r1".into(),
            action: v1::SplitTunnelAction::Exclude as i32,
            selector: Some(v1::SplitTunnelSelector {
                executable: Some(v1::ExecutableSelector {
                    path: "/usr/bin/app".into(),
                    flavor: v1::PathFlavor::Unix as i32,
                }),
                cidr: None,
            }),
            ..Default::default()
        }];
        vm.reduce(AppAction::PushServiceEvent(v1::Event {
            sequence: 1,
            at: None,
            kind: Some(v1::event::Kind::SplitTunnelRuleSuspended(
                v1::SplitTunnelRuleSuspended {
                    rule_id: "r1".into(),
                    cause: "binary_replaced".into(),
                },
            )),
        }));
        assert_eq!(vm.suspended_rule_count(), 1);
        let b = identity_badge(
            &vm.split_rules[0],
            vm.suspension_causes.get("r1").map(String::as_str),
        );
        assert_eq!(b.label, "PAUSED · FILE REPLACED — traffic tunneled");
        assert_eq!(b.tone, StatusTone::Info);
    }

    #[test]
    fn relay_filter_and_search() {
        let countries = vec![v1::RelayCountry {
            code: "se".into(),
            name: "Sweden".into(),
            cities: vec![v1::RelayCity {
                code: "mma".into(),
                name: "Malmö".into(),
                relays: vec![
                    v1::Relay {
                        hostname: "se-mma-wg-001".into(),
                        active: true,
                        owned: true,
                        daita: true,
                        ..Default::default()
                    },
                    v1::Relay {
                        hostname: "se-mma-wg-002".into(),
                        active: true,
                        ..Default::default()
                    },
                    v1::Relay {
                        hostname: "se-mma-wg-003".into(),
                        active: false,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
        }];
        assert_eq!(
            filter_relays(&countries, "", LocationFilter::All, &[]).len(),
            2
        );
        assert_eq!(
            filter_relays(&countries, "SWE", LocationFilter::OwnedHardware, &[]).len(),
            1
        );
        let pinned = vec!["se-mma-wg-002".to_string()];
        let rows = filter_relays(&countries, "", LocationFilter::Pinned, &pinned);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].pinned);
    }

    #[test]
    fn mode_names_match_canonical_spec() {
        assert_eq!(ui_mode_name(RoutingMode::C), "VPN-backed exit node");
        assert_eq!(ui_mode_name(RoutingMode::D), "Tailnet exit over VPN");
        assert_eq!(
            MODE_ORDER,
            [
                RoutingMode::A,
                RoutingMode::C,
                RoutingMode::D,
                RoutingMode::B
            ]
        );
    }
}
