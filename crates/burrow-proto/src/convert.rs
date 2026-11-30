//! Conversions between `burrow.v1` wire types and `burrow-core` domain types.
//!
//! Inbound conversions (`*_from_proto`) are strict: `*_UNSPECIFIED`, unknown
//! enum values and missing required sub-messages are errors, never defaults.
//! The service maps [`ConvertError`] to `INVALID_ARGUMENT`. Domain-level
//! validation (SSID rules, path/CIDR rules, confirmation rules) still happens
//! in `burrow-core` on the resulting drafts.

use burrow_core::backend::{
    BackendCapabilities, BackendKind, ModeAvailability, TailnetFlavor, all_modes,
};
use burrow_core::mode::RoutingMode;
use burrow_core::orchestrator::{BlockReason, Phase, ProtectionStatus};
use burrow_core::profile::{
    NetworkProfile, NetworkProfileDraft, Obfuscation, ProtocolSettings, TunnelProtocol,
};
use burrow_core::split_tunnel::{
    Decision, Egress, Finding, PathFlavor, RuleAction, RuleDraft, Severity, SplitTunnelRule,
};

use crate::v1;

/// Wire-to-domain conversion failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConvertError {
    /// A required enum was `*_UNSPECIFIED`.
    #[error("{0} must be specified")]
    Unspecified(&'static str),
    /// An enum value unknown to this build.
    #[error("unknown {0} value {1}")]
    UnknownValue(&'static str, i32),
    /// A required sub-message was absent.
    #[error("missing required field {0}")]
    MissingField(&'static str),
}

fn enum_value<E: TryFrom<i32>>(field: &'static str, raw: i32) -> Result<E, ConvertError> {
    E::try_from(raw).map_err(|_| ConvertError::UnknownValue(field, raw))
}

// ---- RoutingMode -------------------------------------------------------------

/// Strict inbound routing mode.
pub fn routing_mode_from_proto(raw: i32) -> Result<RoutingMode, ConvertError> {
    match enum_value::<v1::RoutingMode>("routing_mode", raw)? {
        v1::RoutingMode::Unspecified => Err(ConvertError::Unspecified("routing_mode")),
        v1::RoutingMode::A => Ok(RoutingMode::A),
        v1::RoutingMode::B => Ok(RoutingMode::B),
        v1::RoutingMode::C => Ok(RoutingMode::C),
        v1::RoutingMode::D => Ok(RoutingMode::D),
    }
}

/// Inbound routing mode where UNSPECIFIED means "no change" (e.g.
/// `StartConnectionRequest.mode`). Unknown values are still errors.
pub fn optional_routing_mode_from_proto(raw: i32) -> Result<Option<RoutingMode>, ConvertError> {
    match enum_value::<v1::RoutingMode>("routing_mode", raw)? {
        v1::RoutingMode::Unspecified => Ok(None),
        _ => routing_mode_from_proto(raw).map(Some),
    }
}

impl From<RoutingMode> for v1::RoutingMode {
    fn from(m: RoutingMode) -> Self {
        match m {
            RoutingMode::A => v1::RoutingMode::A,
            RoutingMode::B => v1::RoutingMode::B,
            RoutingMode::C => v1::RoutingMode::C,
            RoutingMode::D => v1::RoutingMode::D,
        }
    }
}

// ---- Orchestrator state ------------------------------------------------------

impl From<Phase> for v1::OrchestratorPhase {
    fn from(p: Phase) -> Self {
        match p {
            Phase::Stopped => v1::OrchestratorPhase::Stopped,
            Phase::ConnectingTunnel => v1::OrchestratorPhase::ConnectingTunnel,
            Phase::ApplyingPolicy => v1::OrchestratorPhase::ApplyingPolicy,
            Phase::VerifyingPolicy => v1::OrchestratorPhase::VerifyingPolicy,
            Phase::StartingTailscaled => v1::OrchestratorPhase::StartingTailscaled,
            Phase::Active => v1::OrchestratorPhase::Active,
            Phase::Blocked(_) => v1::OrchestratorPhase::Blocked,
        }
    }
}

/// The block reason carried by a phase, as a wire enum (UNSPECIFIED when not
/// blocked).
pub fn block_reason_to_proto(p: Phase) -> v1::BlockReason {
    match p {
        Phase::Blocked(r) => r.into(),
        _ => v1::BlockReason::Unspecified,
    }
}

impl From<BlockReason> for v1::BlockReason {
    fn from(r: BlockReason) -> Self {
        match r {
            BlockReason::PolicyApplyFailed => v1::BlockReason::PolicyApplyFailed,
            BlockReason::PolicyVerifyFailed => v1::BlockReason::PolicyVerifyFailed,
            BlockReason::HealthCheckFailed => v1::BlockReason::HealthCheckFailed,
            BlockReason::MullvadDaemonUnavailable => v1::BlockReason::MullvadDaemonUnavailable,
            BlockReason::TailscaledCrashLoop => v1::BlockReason::TailscaledCrashLoop,
            BlockReason::LockdownConflict => v1::BlockReason::LockdownConflict,
            BlockReason::ExitNodeUnavailable => v1::BlockReason::ExitNodeUnavailable,
            BlockReason::ExternalVpnActive => v1::BlockReason::ExternalVpnActive,
            BlockReason::DeviceShareBlocked => v1::BlockReason::DeviceShareBlocked,
        }
    }
}

impl From<ProtectionStatus> for v1::ProtectionStatus {
    fn from(s: ProtectionStatus) -> Self {
        match s {
            ProtectionStatus::Protected => v1::ProtectionStatus::Protected,
            ProtectionStatus::ProtectedWeaker => v1::ProtectionStatus::ProtectedWeaker,
            ProtectionStatus::Transitioning => v1::ProtectionStatus::Transitioning,
            ProtectionStatus::Blocked => v1::ProtectionStatus::Blocked,
            ProtectionStatus::Disconnected => v1::ProtectionStatus::Disconnected,
        }
    }
}

// ---- Protocol settings ---------------------------------------------------------

/// Strict inbound protocol settings.
pub fn protocol_settings_from_proto(
    p: Option<&v1::ProtocolSettings>,
) -> Result<ProtocolSettings, ConvertError> {
    let p = p.ok_or(ConvertError::MissingField("protocol"))?;
    let protocol = match enum_value::<v1::TunnelProtocol>("tunnel_protocol", p.protocol)? {
        v1::TunnelProtocol::Unspecified => {
            return Err(ConvertError::Unspecified("tunnel_protocol"));
        }
        v1::TunnelProtocol::Wireguard => TunnelProtocol::WireGuard,
    };
    let obfuscation = match enum_value::<v1::Obfuscation>("obfuscation", p.obfuscation)? {
        v1::Obfuscation::Unspecified => return Err(ConvertError::Unspecified("obfuscation")),
        v1::Obfuscation::Auto => Obfuscation::Auto,
        v1::Obfuscation::Off => Obfuscation::Off,
        v1::Obfuscation::Udp2tcp => Obfuscation::Udp2Tcp,
        v1::Obfuscation::Shadowsocks => Obfuscation::Shadowsocks,
        v1::Obfuscation::Quic => Obfuscation::Quic,
    };
    Ok(ProtocolSettings {
        protocol,
        obfuscation,
        quantum_resistant: p.quantum_resistant,
        daita: p.daita,
    })
}

impl From<ProtocolSettings> for v1::ProtocolSettings {
    fn from(p: ProtocolSettings) -> Self {
        let protocol = match p.protocol {
            TunnelProtocol::WireGuard => v1::TunnelProtocol::Wireguard,
        };
        let obfuscation = match p.obfuscation {
            Obfuscation::Auto => v1::Obfuscation::Auto,
            Obfuscation::Off => v1::Obfuscation::Off,
            Obfuscation::Udp2Tcp => v1::Obfuscation::Udp2tcp,
            Obfuscation::Shadowsocks => v1::Obfuscation::Shadowsocks,
            Obfuscation::Quic => v1::Obfuscation::Quic,
        };
        v1::ProtocolSettings {
            protocol: protocol.into(),
            obfuscation: obfuscation.into(),
            quantum_resistant: p.quantum_resistant,
            daita: p.daita,
        }
    }
}

// ---- Network profiles ----------------------------------------------------------

/// Inbound profile → draft (validated afterwards by `NetworkProfile::create`
/// or `ProfileSet::update`). The wire `id` is ignored here; the service
/// assigns ids on create and takes the id from the request on update.
pub fn network_profile_draft_from_proto(
    p: &v1::NetworkProfile,
) -> Result<NetworkProfileDraft, ConvertError> {
    Ok(NetworkProfileDraft {
        name: p.name.clone(),
        ssid: p.ssid.clone(),
        mode: routing_mode_from_proto(p.mode)?,
        protocol: protocol_settings_from_proto(p.protocol.as_ref())?,
        auto_apply: p.auto_apply,
        confirmed_weaker: p.confirmed_weaker,
    })
}

/// Outbound profile. `confirmed_weaker` is always false (input only).
pub fn network_profile_to_proto(p: &NetworkProfile) -> v1::NetworkProfile {
    v1::NetworkProfile {
        id: p.id().as_str().to_owned(),
        name: p.name().as_str().to_owned(),
        ssid: p.ssid().as_str().to_owned(),
        mode: v1::RoutingMode::from(p.mode()).into(),
        protocol: Some(p.protocol().into()),
        auto_apply: p.auto_apply(),
        confirmed_weaker: false,
        weaker_confirmed: p.weaker_confirmed(),
    }
}

// ---- Split tunnel ----------------------------------------------------------------

/// Strict inbound path flavor.
pub fn path_flavor_from_proto(raw: i32) -> Result<PathFlavor, ConvertError> {
    match enum_value::<v1::PathFlavor>("path_flavor", raw)? {
        v1::PathFlavor::Unspecified => Err(ConvertError::Unspecified("path_flavor")),
        v1::PathFlavor::Unix => Ok(PathFlavor::Unix),
        v1::PathFlavor::Windows => Ok(PathFlavor::Windows),
    }
}

impl From<PathFlavor> for v1::PathFlavor {
    fn from(f: PathFlavor) -> Self {
        match f {
            PathFlavor::Unix => v1::PathFlavor::Unix,
            PathFlavor::Windows => v1::PathFlavor::Windows,
        }
    }
}

/// Strict inbound rule action.
pub fn rule_action_from_proto(raw: i32) -> Result<RuleAction, ConvertError> {
    match enum_value::<v1::SplitTunnelAction>("split_tunnel_action", raw)? {
        v1::SplitTunnelAction::Unspecified => Err(ConvertError::Unspecified("split_tunnel_action")),
        v1::SplitTunnelAction::Exclude => Ok(RuleAction::Exclude),
        v1::SplitTunnelAction::Include => Ok(RuleAction::Include),
    }
}

impl From<RuleAction> for v1::SplitTunnelAction {
    fn from(a: RuleAction) -> Self {
        match a {
            RuleAction::Exclude => v1::SplitTunnelAction::Exclude,
            RuleAction::Include => v1::SplitTunnelAction::Include,
        }
    }
}

/// Inbound rule → draft (validated afterwards by
/// `SplitTunnelRule::validate`). The wire `id` and `suspended` are ignored.
/// An empty `cidr`/`path` string inside a present sub-message is passed
/// through so that core validation rejects it explicitly.
pub fn rule_draft_from_proto(r: &v1::SplitTunnelRule) -> Result<RuleDraft, ConvertError> {
    let sel = r
        .selector
        .as_ref()
        .ok_or(ConvertError::MissingField("selector"))?;
    let executable = sel
        .executable
        .as_ref()
        .map(|e| path_flavor_from_proto(e.flavor).map(|f| (e.path.clone(), f)))
        .transpose()?;
    Ok(RuleDraft {
        action: rule_action_from_proto(r.action)?,
        executable,
        cidr: sel.cidr.as_ref().map(|c| c.cidr.clone()),
        label: r.label.clone(),
    })
}

/// Outbound rule.
pub fn rule_to_proto(r: &SplitTunnelRule, suspended: bool) -> v1::SplitTunnelRule {
    let sel = r.selector();
    v1::SplitTunnelRule {
        id: r.id().as_str().to_owned(),
        action: v1::SplitTunnelAction::from(r.action()).into(),
        selector: Some(v1::SplitTunnelSelector {
            executable: sel.executable().map(|e| v1::ExecutableSelector {
                path: e.display_path().to_owned(),
                flavor: v1::PathFlavor::from(e.flavor()).into(),
            }),
            cidr: sel.cidr().map(|c| v1::CidrSelector {
                cidr: c.to_string(),
            }),
        }),
        label: r.label().to_owned(),
        suspended,
    }
}

impl From<Severity> for v1::Severity {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Info => v1::Severity::Info,
            Severity::Warning => v1::Severity::Warning,
            Severity::Error => v1::Severity::Error,
        }
    }
}

/// Outbound analysis finding.
pub fn finding_to_proto(f: &Finding) -> v1::RuleFinding {
    v1::RuleFinding {
        severity: v1::Severity::from(f.severity()).into(),
        code: f.kind.code().to_owned(),
        rule_ids: f.rules.iter().map(|r| r.as_str().to_owned()).collect(),
        message: match f.kind {
            burrow_core::split_tunnel::FindingKind::Duplicate => "The same rule appears twice.",
            burrow_core::split_tunnel::FindingKind::Contradiction => {
                "The same selector is both included and excluded."
            }
            burrow_core::split_tunnel::FindingKind::ShadowedExclusion => {
                "This exclusion can never apply: an include rule covers all of it."
            }
            burrow_core::split_tunnel::FindingKind::PartialOverride => {
                "An include rule overrides part of this exclusion (include wins)."
            }
            burrow_core::split_tunnel::FindingKind::Redundant => {
                "One rule is entirely covered by another with the same action."
            }
            burrow_core::split_tunnel::FindingKind::TooManyRules => "Too many rules.",
        }
        .to_owned(),
    }
}

impl From<Egress> for v1::Egress {
    fn from(e: Egress) -> Self {
        match e {
            Egress::MullvadTunnel => v1::Egress::MullvadTunnel,
            Egress::Tailnet => v1::Egress::Tailnet,
            Egress::Direct => v1::Egress::Direct,
            Egress::Blocked => v1::Egress::Blocked,
        }
    }
}

/// Outbound path inspection.
pub fn decision_to_proto(d: &Decision, mode: RoutingMode) -> v1::PathInspection {
    v1::PathInspection {
        egress: v1::Egress::from(d.egress).into(),
        mode: v1::RoutingMode::from(mode).into(),
        matched_rule_id: d
            .matched_rule
            .as_ref()
            .map(|r| r.as_str().to_owned())
            .unwrap_or_default(),
        explanation: d.explanation.clone(),
    }
}

// ---- Backend info ------------------------------------------------------------

impl From<BackendKind> for v1::BackendKind {
    fn from(k: BackendKind) -> Self {
        match k {
            BackendKind::Owned => Self::Owned,
            BackendKind::Harness => Self::Harness,
        }
    }
}

impl From<TailnetFlavor> for v1::TailnetFlavor {
    fn from(f: TailnetFlavor) -> Self {
        match f {
            TailnetFlavor::Unknown => Self::Unspecified,
            TailnetFlavor::Kernel => Self::Kernel,
            TailnetFlavor::Userspace => Self::Userspace,
        }
    }
}

/// One mode's availability on the wire.
pub fn mode_availability_to_proto(
    mode: RoutingMode,
    a: ModeAvailability,
) -> v1::ModeAvailabilityEntry {
    let kind = match a {
        ModeAvailability::Available => v1::ModeAvailabilityKind::Available,
        ModeAvailability::AvailableWithCaveat(_) => v1::ModeAvailabilityKind::AvailableWithCaveat,
        ModeAvailability::Refused(_) => v1::ModeAvailabilityKind::Refused,
    };
    v1::ModeAvailabilityEntry {
        mode: v1::RoutingMode::from(mode).into(),
        availability: kind.into(),
        detail: a.detail().to_owned(),
    }
}

/// Backend description for `State.backend`. Versions are empty when unknown.
pub fn backend_info_to_proto(
    caps: &BackendCapabilities,
    vpn_version: &str,
    mesh_version: &str,
) -> v1::BackendInfo {
    v1::BackendInfo {
        kind: v1::BackendKind::from(caps.kind).into(),
        vpn_version: vpn_version.to_owned(),
        mesh_version: mesh_version.to_owned(),
        tailnet_flavor: v1::TailnetFlavor::from(caps.tailnet_flavor).into(),
        modes: all_modes(caps)
            .into_iter()
            .map(|(m, a)| mode_availability_to_proto(m, a))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use burrow_core::profile::ProfileId;
    use burrow_core::split_tunnel::ProtectedComponents;

    use super::*;

    #[test]
    fn backend_info_lists_every_mode() {
        use burrow_core::backend::Os;
        let caps = BackendCapabilities::owned(Os::Windows, TailnetFlavor::Userspace);
        let info = backend_info_to_proto(&caps, "2026.6", "");
        assert_eq!(info.kind(), v1::BackendKind::Owned);
        assert_eq!(info.tailnet_flavor(), v1::TailnetFlavor::Userspace);
        assert_eq!(info.modes.len(), 4);
        assert_eq!(info.modes[0].mode(), v1::RoutingMode::A);
        assert_eq!(
            info.modes[0].availability(),
            v1::ModeAvailabilityKind::Available
        );
        assert!(info.modes[0].detail.is_empty());
        assert_eq!(
            info.modes[1].availability(),
            v1::ModeAvailabilityKind::Refused
        );
        assert!(!info.modes[1].detail.is_empty());
    }

    #[test]
    fn routing_mode_round_trip_and_strictness() {
        for m in RoutingMode::ALL {
            let wire: i32 = v1::RoutingMode::from(m).into();
            assert_eq!(routing_mode_from_proto(wire), Ok(m));
            assert_eq!(optional_routing_mode_from_proto(wire), Ok(Some(m)));
        }
        assert_eq!(
            routing_mode_from_proto(0),
            Err(ConvertError::Unspecified("routing_mode"))
        );
        assert_eq!(optional_routing_mode_from_proto(0), Ok(None));
        assert_eq!(
            routing_mode_from_proto(42),
            Err(ConvertError::UnknownValue("routing_mode", 42))
        );
        assert!(optional_routing_mode_from_proto(-1).is_err());
    }

    #[test]
    fn protocol_round_trip_and_strictness() {
        let p = ProtocolSettings::STRONGEST;
        let wire = v1::ProtocolSettings::from(p);
        assert_eq!(protocol_settings_from_proto(Some(&wire)), Ok(p));
        assert_eq!(
            protocol_settings_from_proto(None),
            Err(ConvertError::MissingField("protocol"))
        );
        let mut bad = wire;
        bad.obfuscation = 0;
        assert_eq!(
            protocol_settings_from_proto(Some(&bad)),
            Err(ConvertError::Unspecified("obfuscation"))
        );
    }

    #[test]
    fn profile_confirmation_is_input_only() {
        let wire_in = v1::NetworkProfile {
            id: String::new(),
            name: "Home".into(),
            ssid: "Home".into(),
            mode: v1::RoutingMode::B.into(),
            protocol: Some(ProtocolSettings::STRONGEST.into()),
            auto_apply: true,
            confirmed_weaker: true,
            weaker_confirmed: false,
        };
        let draft = network_profile_draft_from_proto(&wire_in).unwrap();
        let p = NetworkProfile::create(ProfileId::new("home").unwrap(), &draft).unwrap();
        let wire_out = network_profile_to_proto(&p);
        assert!(!wire_out.confirmed_weaker);
        assert!(wire_out.weaker_confirmed);
        // Echoing the response back while retargeting the weaker profile must
        // not carry a confirmation.
        let mut echo = wire_out;
        echo.ssid = "Other".into();
        let d2 = network_profile_draft_from_proto(&echo).unwrap();
        assert!(p.update(&d2).is_err());
    }

    #[test]
    fn rule_round_trip() {
        let wire = v1::SplitTunnelRule {
            id: "ignored".into(),
            action: v1::SplitTunnelAction::Exclude.into(),
            selector: Some(v1::SplitTunnelSelector {
                executable: Some(v1::ExecutableSelector {
                    path: "c:/Apps/Game.exe".into(),
                    flavor: v1::PathFlavor::Windows.into(),
                }),
                cidr: Some(v1::CidrSelector {
                    cidr: "198.51.100.0/24".into(),
                }),
            }),
            label: "game".into(),
            suspended: true,
        };
        let draft = rule_draft_from_proto(&wire).unwrap();
        let rule = SplitTunnelRule::validate(&draft, &ProtectedComponents::default()).unwrap();
        let out = rule_to_proto(&rule, false);
        assert_eq!(out.id, rule.id().as_str());
        assert!(!out.suspended);
        let sel = out.selector.unwrap();
        assert_eq!(sel.executable.unwrap().path, r"C:\Apps\Game.exe");
        assert_eq!(sel.cidr.unwrap().cidr, "198.51.100.0/24");

        let mut missing = wire.clone();
        missing.selector = None;
        assert_eq!(
            rule_draft_from_proto(&missing),
            Err(ConvertError::MissingField("selector"))
        );
        let mut unspecified = wire;
        unspecified.action = 0;
        assert_eq!(
            rule_draft_from_proto(&unspecified),
            Err(ConvertError::Unspecified("split_tunnel_action"))
        );
    }

    #[test]
    fn phase_mapping() {
        assert_eq!(
            v1::OrchestratorPhase::from(Phase::Blocked(BlockReason::LockdownConflict)),
            v1::OrchestratorPhase::Blocked
        );
        assert_eq!(
            block_reason_to_proto(Phase::Blocked(BlockReason::LockdownConflict)),
            v1::BlockReason::LockdownConflict
        );
        assert_eq!(
            block_reason_to_proto(Phase::Active),
            v1::BlockReason::Unspecified
        );
    }
}
