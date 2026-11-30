//! Pure form state for onboarding, network profiles, split-tunnel rules and
//! the exit-node picker. Validation happens here, before any RPC, using the
//! same `burrow-core` validators the service uses; the service re-validates.

use burrow_core::mode::RoutingMode;
use burrow_core::profile::{ProfileName, ProtocolSettings, SSID_MAX_BYTES, Ssid};
use burrow_core::split_tunnel::{
    ExecutablePath, PathFlavor, ProtectedComponents, RuleAction, RuleDraft, SplitTunnelRule,
};
use burrow_proto::convert::optional_routing_mode_from_proto;
use burrow_proto::v1;

use crate::commands::{REASON_C_DIRECT, REASON_D_ENTRY, REASON_D_PROFILE};
use crate::text::escape_untrusted_text;

/// Host path flavor for executable selectors.
pub const HOST_PATH_FLAVOR: PathFlavor = if cfg!(windows) {
    PathFlavor::Windows
} else {
    PathFlavor::Unix
};

/// Whether a choice can be made, and if not, why (the reason is part of the
/// control's accessible description).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    Available,
    Unavailable(&'static str),
}

impl Availability {
    pub const fn is_available(&self) -> bool {
        matches!(self, Availability::Available)
    }

    pub const fn reason(&self) -> Option<&'static str> {
        match self {
            Availability::Available => None,
            Availability::Unavailable(r) => Some(r),
        }
    }
}

/// Mode C underlay sub-choice. Only `Shielded` is selectable until
/// `deviations.md` §C1 lands.
pub const fn c_direct_underlay_availability() -> Availability {
    Availability::Unavailable(REASON_C_DIRECT)
}

// ---------------------------------------------------------------------------
// Onboarding (Screen 1)
// ---------------------------------------------------------------------------

/// Number of onboarding steps.
pub const ONBOARDING_STEPS: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingState {
    /// 1-based step.
    pub step: u8,
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self { step: 1 }
    }
}

impl OnboardingState {
    pub const fn title(&self) -> &'static str {
        match self.step {
            1 => "Shielded mesh, fail-closed by default.",
            2 => "Checking the Burrow service.",
            3 => "Choose your default mode.",
            _ => "Link your accounts.",
        }
    }

    pub fn next(&mut self) {
        if self.step < ONBOARDING_STEPS {
            self.step += 1;
        }
    }

    pub fn back(&mut self) {
        if self.step > 1 {
            self.step -= 1;
        }
    }

    pub const fn is_last(&self) -> bool {
        self.step >= ONBOARDING_STEPS
    }
}

// ---------------------------------------------------------------------------
// Network profile form (§5B.5)
// ---------------------------------------------------------------------------

/// What the inline weaker-mode gate shows (§5B.5 item 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakerGate {
    /// Selected mode is not weaker.
    None,
    /// Stored weaker profile, weaker setting unchanged: static warning only.
    StaticWarning,
    /// The server will require `confirmed_weaker`: unchecked checkbox, save
    /// disabled until checked.
    Checkbox,
}

/// Field-level validation errors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileFormErrors {
    pub name: Option<String>,
    pub ssid: Option<String>,
    pub mode: Option<String>,
    pub form: Option<String>,
}

impl ProfileFormErrors {
    pub const fn is_empty(&self) -> bool {
        self.name.is_none() && self.ssid.is_none() && self.mode.is_none() && self.form.is_none()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProfileFormState {
    /// `Some(id)` when editing.
    pub editing_id: Option<String>,
    pub stored_mode: Option<RoutingMode>,
    pub name: String,
    pub ssid: String,
    pub mode: RoutingMode,
    pub protocol: ProtocolSettings,
    pub auto_apply: bool,
    /// Weaker-mode acknowledgement; never pre-checked.
    pub weaker_ack: bool,
    pub errors: ProfileFormErrors,
}

impl ProfileFormState {
    /// New profile: Mode A, strongest settings, auto-apply on.
    pub fn new_profile(prefill_ssid: Option<&str>) -> Self {
        Self {
            editing_id: None,
            stored_mode: None,
            name: String::new(),
            ssid: prefill_ssid.unwrap_or_default().to_string(),
            mode: RoutingMode::A,
            protocol: ProtocolSettings::STRONGEST,
            auto_apply: true,
            weaker_ack: false,
            errors: ProfileFormErrors::default(),
        }
    }

    pub fn edit(p: &v1::NetworkProfile) -> Self {
        let mode = optional_routing_mode_from_proto(p.mode)
            .ok()
            .flatten()
            .unwrap_or(RoutingMode::A);
        let protocol = burrow_proto::convert::protocol_settings_from_proto(p.protocol.as_ref())
            .unwrap_or(ProtocolSettings::STRONGEST);
        Self {
            editing_id: Some(p.id.clone()),
            stored_mode: Some(mode),
            name: p.name.clone(),
            ssid: p.ssid.clone(),
            mode,
            protocol,
            auto_apply: p.auto_apply,
            weaker_ack: false,
            errors: ProfileFormErrors::default(),
        }
    }

    pub const fn ssid_bytes(&self) -> usize {
        self.ssid.len()
    }

    pub fn ssid_counter(&self) -> String {
        format!("{} / {SSID_MAX_BYTES} BYTES", self.ssid_bytes())
    }

    /// Availability of each mode card in this form.
    pub fn mode_availability(&self, mode: RoutingMode) -> Availability {
        if mode == RoutingMode::D && self.stored_mode != Some(RoutingMode::D) {
            Availability::Unavailable(REASON_D_PROFILE)
        } else {
            Availability::Available
        }
    }

    pub fn select_mode(&mut self, mode: RoutingMode) {
        if self.mode_availability(mode).is_available() && self.mode != mode {
            self.mode = mode;
            self.weaker_ack = false;
        }
    }

    pub fn weaker_gate(&self) -> WeakerGate {
        if !self.mode.is_weaker_than_default() {
            WeakerGate::None
        } else if self.stored_mode == Some(self.mode) {
            WeakerGate::StaticWarning
        } else {
            WeakerGate::Checkbox
        }
    }

    pub fn save_label(&self) -> &'static str {
        if self.weaker_gate() == WeakerGate::Checkbox {
            "Save weaker profile"
        } else {
            "Save"
        }
    }

    pub fn save_enabled(&self) -> bool {
        self.weaker_gate() != WeakerGate::Checkbox || self.weaker_ack
    }

    pub fn protocol_below_default(&self) -> bool {
        self.protocol != ProtocolSettings::STRONGEST
    }

    /// Validate locally and build the wire profile. Duplicate SSIDs are
    /// pre-checked against `existing` (the wire error is unstructured,
    /// `deviations.md` §C3).
    pub fn validate(
        &mut self,
        existing: &[v1::NetworkProfile],
    ) -> Result<v1::NetworkProfile, ProfileFormErrors> {
        let mut errors = ProfileFormErrors::default();
        let name = match ProfileName::new(&self.name) {
            Ok(n) => Some(n),
            Err(e) => {
                errors.name = Some(capitalise(&e.to_string()));
                None
            }
        };
        if self.ssid.is_empty() {
            errors.ssid = Some("Enter an SSID".to_string());
        } else if self.ssid.len() > SSID_MAX_BYTES {
            errors.ssid = Some(format!(
                "SSIDs are at most {SSID_MAX_BYTES} bytes (this is {})",
                self.ssid.len()
            ));
        } else if let Err(e) = Ssid::new(&self.ssid) {
            errors.ssid = Some(capitalise(&e.to_string()));
        } else if let Some(other) = existing
            .iter()
            .find(|p| p.ssid == self.ssid && Some(&p.id) != self.editing_id.as_ref())
        {
            errors.ssid = Some(format!(
                "Profile \"{}\" already uses this SSID",
                escape_untrusted_text(&other.name)
            ));
        }
        if let Some(reason) = self.mode_availability(self.mode).reason() {
            errors.mode = Some(reason.to_string());
        }
        if !self.save_enabled() {
            errors.form = Some("Check the weaker-mode acknowledgement to save.".to_string());
        }
        self.errors = errors.clone();
        let Some(name) = name else {
            return Err(errors);
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(v1::NetworkProfile {
            id: self.editing_id.clone().unwrap_or_default(),
            name: name.as_str().to_string(),
            ssid: self.ssid.clone(),
            mode: v1::RoutingMode::from(self.mode) as i32,
            protocol: Some(self.protocol.into()),
            auto_apply: self.auto_apply,
            confirmed_weaker: self.weaker_gate() == WeakerGate::Checkbox && self.weaker_ack,
            weaker_confirmed: false,
        })
    }

    /// Weaker-gate copy for Mode B (§5B.5).
    pub fn weaker_copy(&self) -> String {
        let ssid = escape_untrusted_text(&self.ssid);
        format!(
            "When a network named ‹{ssid}› is seen, the mesh daemon's traffic will bypass the VPN tunnel and your ISP-facing IP address will be visible to tailnet peers, DERP relays and the mesh control plane. Anyone can broadcast this name. Other traffic stays in the VPN tunnel and is blocked if the tunnel drops."
        )
    }

    pub fn weaker_checkbox_copy(&self) -> String {
        format!(
            "I understand that anyone broadcasting ‹{}› can switch this device to Mode B.",
            escape_untrusted_text(&self.ssid)
        )
    }

    pub fn mode_c_copy(&self) -> String {
        format!(
            "When a network named ‹{}› is seen, this device advertises itself as a mesh exit node and forwards tailnet peers' internet traffic through the VPN tunnel. Anyone can broadcast this name.",
            escape_untrusted_text(&self.ssid)
        )
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Split-tunnel rule builder (§5C.4)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleBuilderState {
    /// `Some(id)` when editing an existing rule.
    pub editing_id: Option<String>,
    /// No default selection.
    pub action: Option<RuleAction>,
    pub path: String,
    pub cidr: String,
    pub label: String,
    pub error: Option<String>,
}

/// Maximum split-tunnel rules (service limit, shown as `n / 512`).
pub const MAX_RULES: usize = 512;
/// Maximum label length.
pub const MAX_RULE_LABEL: usize = 128;

impl RuleBuilderState {
    pub fn edit(rule: &v1::SplitTunnelRule) -> Self {
        let sel = rule.selector.as_ref();
        Self {
            editing_id: Some(rule.id.clone()),
            action: match v1::SplitTunnelAction::try_from(rule.action) {
                Ok(v1::SplitTunnelAction::Exclude) => Some(RuleAction::Exclude),
                Ok(v1::SplitTunnelAction::Include) => Some(RuleAction::Include),
                _ => None,
            },
            path: sel
                .and_then(|s| s.executable.as_ref())
                .map(|e| e.path.clone())
                .unwrap_or_default(),
            cidr: sel
                .and_then(|s| s.cidr.as_ref())
                .map(|c| c.cidr.clone())
                .unwrap_or_default(),
            label: rule.label.clone(),
            error: None,
        }
    }

    pub fn has_path(&self) -> bool {
        !self.path.is_empty()
    }

    pub fn has_cidr(&self) -> bool {
        !self.cidr.is_empty()
    }

    pub fn can_submit(&self) -> bool {
        self.action.is_some() && (self.has_path() || self.has_cidr())
    }

    /// Canonical path preview (`Canonical: …`), or `None` if it does not parse.
    pub fn canonical_path_preview(&self) -> Option<String> {
        if !self.has_path() {
            return None;
        }
        ExecutablePath::parse(&self.path, HOST_PATH_FLAVOR)
            .ok()
            .map(|p| p.canonical().to_string())
    }

    /// Consequence preview (Exclude only, §5C.4 item 4).
    pub fn consequence_preview(&self) -> Option<String> {
        if self.action != Some(RuleAction::Exclude) || !(self.has_path() || self.has_cidr()) {
            return None;
        }
        let from = if self.has_path() {
            format!(" from ‹{}›", escape_untrusted_text(&self.path))
        } else {
            String::new()
        };
        let to = if self.has_cidr() {
            format!(" to ‹{}›", escape_untrusted_text(&self.cidr))
        } else {
            String::new()
        };
        Some(format!(
            "Traffic{from}{to} will bypass the VPN tunnel and reveal your real IP to those destinations."
        ))
    }

    /// Local parse with `burrow-core` (never rewrites input).
    pub fn validate(&mut self) -> Result<v1::SplitTunnelRule, String> {
        let result = (|| {
            let action = self
                .action
                .ok_or_else(|| "Choose Exclude or Include first.".to_string())?;
            if !self.has_path() && !self.has_cidr() {
                return Err("Enter a program path, an IP/CIDR, or both".to_string());
            }
            if self.label.chars().count() > MAX_RULE_LABEL {
                return Err(format!("Labels are at most {MAX_RULE_LABEL} characters"));
            }
            let draft = RuleDraft {
                action,
                executable: self
                    .has_path()
                    .then(|| (self.path.clone(), HOST_PATH_FLAVOR)),
                cidr: self.has_cidr().then(|| self.cidr.clone()),
                label: self.label.clone(),
            };
            let rule = SplitTunnelRule::validate(&draft, &ProtectedComponents::default())
                .map_err(|e| capitalise(&e.to_string()))?;
            Ok(burrow_proto::convert::rule_to_proto(&rule, false))
        })();
        self.error = result.as_ref().err().cloned();
        result
    }
}

// ---------------------------------------------------------------------------
// Exit-node picker (§5.7)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitPickerPurpose {
    /// Switch into Mode D with the chosen peer (atomic request needed, §C4).
    EnterModeD,
    /// Change the peer while already in Mode D.
    ChangeInModeD,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitPickerState {
    pub purpose: ExitPickerPurpose,
    /// No pre-selection unless the user picked a peer from Tailnet.
    pub selected: Option<String>,
    /// Default OFF.
    pub allow_lan_access: bool,
}

impl ExitPickerState {
    pub const fn new(purpose: ExitPickerPurpose, preselect: Option<String>) -> Self {
        Self {
            purpose,
            selected: preselect,
            allow_lan_access: false,
        }
    }

    pub const fn title(&self) -> &'static str {
        match self.purpose {
            ExitPickerPurpose::EnterModeD => "USE A TAILNET EXIT NODE",
            ExitPickerPurpose::ChangeInModeD => "CHANGE EXIT NODE",
        }
    }

    /// Confirm availability. Entering D is unavailable until the atomic
    /// request exists; it is never emulated as SetExitNode + SetRoutingMode.
    pub fn confirm_availability(&self, peers: &[v1::TailnetPeer]) -> Availability {
        if self.purpose == ExitPickerPurpose::EnterModeD {
            return Availability::Unavailable(REASON_D_ENTRY);
        }
        match &self.selected {
            None => Availability::Unavailable("Select an exit node."),
            Some(id) => match peers.iter().find(|p| &p.id == id) {
                Some(p) if p.exit_node_option && p.online => Availability::Available,
                Some(_) => Availability::Unavailable(
                    "This device is offline or no longer offers an exit node.",
                ),
                None => Availability::Unavailable("This device is no longer in your tailnet."),
            },
        }
    }

    pub fn confirm_label(&self, peers: &[v1::TailnetPeer]) -> String {
        let name = self
            .selected
            .as_ref()
            .and_then(|id| peers.iter().find(|p| &p.id == id))
            .map(|p| escape_untrusted_text(&p.hostname))
            .unwrap_or_else(|| "exit node".to_string());
        match self.purpose {
            ExitPickerPurpose::EnterModeD => format!("Use ‹{name}› and switch to Mode D"),
            ExitPickerPurpose::ChangeInModeD => format!("Use ‹{name}›"),
        }
    }

    pub fn trust_notice(&self, peers: &[v1::TailnetPeer]) -> String {
        let name = self
            .selected
            .as_ref()
            .and_then(|id| peers.iter().find(|p| &p.id == id))
            .map(|p| escape_untrusted_text(&p.hostname))
            .unwrap_or_else(|| "the selected device".to_string());
        format!(
            "Your internet traffic will exit from ‹{name}›. Whoever runs that device and its network can see which sites you visit, as with any exit. Your connection to ‹{name}› travels inside the VPN tunnel, and the tunnel and lockdown stay on. If ‹{name}› becomes unavailable, Burrow blocks internet traffic instead of sending it directly."
        )
    }

    /// The `SetExitNode` command for a peer change in D, if available.
    pub fn change_command(&self, peers: &[v1::TailnetPeer]) -> Option<crate::commands::UiCommand> {
        if !self.confirm_availability(peers).is_available() {
            return None;
        }
        self.selected
            .clone()
            .map(|peer_id| crate::commands::UiCommand::SetExitNode {
                peer_id,
                allow_lan_access: self.allow_lan_access,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(mode: v1::RoutingMode) -> v1::NetworkProfile {
        v1::NetworkProfile {
            id: "home".into(),
            name: "Home".into(),
            ssid: "HomeNet".into(),
            mode: mode as i32,
            protocol: Some(ProtocolSettings::STRONGEST.into()),
            auto_apply: true,
            confirmed_weaker: false,
            weaker_confirmed: mode == v1::RoutingMode::B,
        }
    }

    #[test]
    fn new_profile_defaults_to_mode_a_strongest_and_rejects_bad_ssids() {
        let mut f = ProfileFormState::new_profile(None);
        assert_eq!(f.mode, RoutingMode::A);
        assert!(f.auto_apply);
        f.name = "Cafe".into();
        let e = f.validate(&[]).expect_err("empty SSID");
        assert_eq!(e.ssid.as_deref(), Some("Enter an SSID"));

        f.ssid = "x".repeat(37);
        let e = f.validate(&[]).expect_err("long SSID");
        assert_eq!(
            e.ssid.as_deref(),
            Some("SSIDs are at most 32 bytes (this is 37)")
        );
        assert_eq!(f.ssid_counter(), "37 / 32 BYTES");

        f.ssid = "bad\u{7}".into();
        assert!(f.validate(&[]).is_err());

        f.ssid = "HomeNet".into();
        let e = f.validate(&[stored(v1::RoutingMode::A)]).expect_err("dup");
        assert_eq!(
            e.ssid.as_deref(),
            Some("Profile \"Home\" already uses this SSID")
        );

        f.ssid = "Cafe-Free".into();
        let p = f.validate(&[]).expect("valid");
        assert_eq!(p.mode, v1::RoutingMode::A as i32);
        assert!(!p.confirmed_weaker);
    }

    #[test]
    fn mode_b_requires_unchecked_checkbox_then_sends_confirmed_weaker() {
        let mut f = ProfileFormState::new_profile(Some("Cafe-Free"));
        f.name = "Cafe".into();
        f.select_mode(RoutingMode::B);
        assert_eq!(f.weaker_gate(), WeakerGate::Checkbox);
        assert!(!f.weaker_ack);
        assert!(!f.save_enabled());
        assert_eq!(f.save_label(), "Save weaker profile");
        assert!(f.validate(&[]).is_err());
        f.weaker_ack = true;
        assert!(f.validate(&[]).expect("valid").confirmed_weaker);
        // Changing mode resets the acknowledgement.
        f.select_mode(RoutingMode::A);
        f.select_mode(RoutingMode::B);
        assert!(!f.weaker_ack);
    }

    #[test]
    fn editing_stored_b_shows_static_warning_and_no_confirm_flag() {
        let mut f = ProfileFormState::edit(&stored(v1::RoutingMode::B));
        assert_eq!(f.weaker_gate(), WeakerGate::StaticWarning);
        assert!(f.save_enabled());
        let p = f.validate(&[stored(v1::RoutingMode::B)]).expect("valid");
        assert!(!p.confirmed_weaker);
    }

    #[test]
    fn mode_d_unavailable_for_new_profiles_but_kept_for_stored_d() {
        let mut f = ProfileFormState::new_profile(Some("x"));
        assert!(!f.mode_availability(RoutingMode::D).is_available());
        f.select_mode(RoutingMode::D);
        assert_eq!(f.mode, RoutingMode::A, "unavailable mode is not selected");

        let f = ProfileFormState::edit(&stored(v1::RoutingMode::D));
        assert!(f.mode_availability(RoutingMode::D).is_available());
        assert_eq!(f.weaker_gate(), WeakerGate::None);
    }

    #[test]
    fn rule_builder_has_no_default_action_and_validates_with_core() {
        let mut b = RuleBuilderState::default();
        assert!(b.action.is_none());
        b.cidr = "192.168.10.0/24".into();
        assert!(!b.can_submit());
        assert!(b.validate().is_err());
        b.action = Some(RuleAction::Exclude);
        assert!(b.can_submit());
        let rule = b.validate().expect("valid");
        assert!(!rule.id.is_empty());
        assert!(
            b.consequence_preview()
                .is_some_and(|s| s.contains("bypass the VPN tunnel"))
        );

        b.cidr = "0.0.0.0/0".into();
        assert!(b.validate().is_err(), "too broad");
        b.cidr = "not-a-cidr".into();
        assert!(b.validate().is_err());
        assert!(b.error.is_some());
    }

    #[test]
    fn rule_builder_rejects_protected_components() {
        let mut b = RuleBuilderState {
            action: Some(RuleAction::Exclude),
            path: if cfg!(windows) {
                r"C:\Program Files\Tailscale\tailscaled.exe".into()
            } else {
                "/usr/sbin/tailscaled".into()
            },
            ..Default::default()
        };
        let err = b.validate().expect_err("protected");
        assert!(err.to_lowercase().contains("protected"), "{err}");
    }

    #[test]
    fn exit_picker_never_enters_mode_d_and_changes_only_online_exit_peers() {
        let peers = vec![
            v1::TailnetPeer {
                id: "n1".into(),
                hostname: "syd".into(),
                online: true,
                exit_node_option: true,
                ..Default::default()
            },
            v1::TailnetPeer {
                id: "n2".into(),
                hostname: "off".into(),
                online: false,
                exit_node_option: true,
                ..Default::default()
            },
        ];
        let enter = ExitPickerState::new(ExitPickerPurpose::EnterModeD, Some("n1".into()));
        assert_eq!(
            enter.confirm_availability(&peers),
            Availability::Unavailable(REASON_D_ENTRY)
        );
        assert!(enter.change_command(&peers).is_none());

        let mut change = ExitPickerState::new(ExitPickerPurpose::ChangeInModeD, None);
        assert!(!change.allow_lan_access);
        assert!(change.change_command(&peers).is_none());
        change.selected = Some("n2".into());
        assert!(change.change_command(&peers).is_none());
        change.selected = Some("n1".into());
        assert_eq!(
            change.change_command(&peers),
            Some(crate::commands::UiCommand::SetExitNode {
                peer_id: "n1".into(),
                allow_lan_access: false
            })
        );
    }
}
