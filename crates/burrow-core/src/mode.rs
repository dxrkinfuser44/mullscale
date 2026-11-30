//! Routing modes A–D.
//!
//! The normative description lives in `docs/design/modes.md`; this module is
//! its executable form. Every property the orchestrator, profile resolver and
//! split-tunnel evaluator rely on is a `const fn` here so the semantics live in
//! exactly one place.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// The four Burrow routing modes.
///
/// | Mode | Mullvad tunnel | Block when disconnected | tailscaled | tailscaled underlay |
/// |------|----------------|-------------------------|------------|---------------------|
/// | A    | connected      | enforced by mode        | running    | **through Mullvad** |
/// | B    | connected      | enforced by mode        | running    | direct (excluded)   |
/// | C    | connected      | enforced by mode        | running    | through Mullvad by default |
/// | D    | connected      | enforced by mode        | running    | **through Mullvad** |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RoutingMode {
    /// **Shielded mesh.** Mullvad connected with lockdown. All non-tailnet
    /// traffic *and* tailscaled's underlay (WireGuard/DERP/control) go through
    /// the Mullvad tunnel; the physical interface carries only Mullvad's
    /// WireGuard traffic to the relay. Tailnet traffic is permitted only via
    /// the tailnet interface.
    A,
    /// **Split mesh.** Mullvad connected with lockdown. tailscaled's underlay
    /// is excluded from the Mullvad tunnel (exits directly via the physical
    /// interface, exposing the ISP-facing address to peers/DERP/control).
    /// All other traffic uses Mullvad. Weaker than A.
    B,
    /// **Mullvad-backed exit node.** This device advertises itself as a
    /// Tailscale exit node. Forwarded internet traffic exits through Mullvad.
    /// Its own Tailscale underlay is shielded through Mullvad by default;
    /// selecting direct underlay is an explicit weaker setting.
    C,
    /// **Tailnet exit over Mullvad.** Internet traffic uses the selected
    /// Tailscale exit node, while tailscaled's own underlay remains inside the
    /// Mullvad tunnel. Mullvad lockdown stays enabled.
    D,
}

impl RoutingMode {
    /// All modes, strongest-first by protection rank.
    pub const ALL: [RoutingMode; 4] = [
        RoutingMode::A,
        RoutingMode::C,
        RoutingMode::D,
        RoutingMode::B,
    ];

    /// The default mode: used on first run, for unknown networks and whenever
    /// a profile cannot be resolved unambiguously.
    pub const DEFAULT: RoutingMode = RoutingMode::A;

    /// Whether this mode needs the Mullvad tunnel to be connected. All modes
    /// use it; Mode D tunnels Tailscale's underlay while routing internet
    /// traffic through a tailnet exit node.
    pub const fn requires_mullvad_tunnel(self) -> bool {
        true
    }

    /// Whether this mode runs tailscaled.
    pub const fn runs_tailscaled(self) -> bool {
        true
    }

    /// Whether tailscaled's underlay must be confined to the Mullvad tunnel
    /// (i.e. must never leave via the physical interface).
    pub const fn underlay_through_mullvad(self) -> bool {
        !matches!(self, RoutingMode::B)
    }

    /// Whether the mode is compatible with Mullvad lockdown being enabled.
    /// All modes use Mullvad's tunnel; Burrow never disables lockdown to
    /// enable a routing mode.
    pub const fn compatible_with_lockdown(self) -> bool {
        true
    }

    /// Whether the mode itself enforces Mullvad's block-when-not-connected
    /// firewall policy while active, independent of the global lockdown
    /// setting (which governs the Stopped state).
    pub const fn enforces_block_when_disconnected(self) -> bool {
        self.requires_mullvad_tunnel()
    }

    /// Protection rank: higher is stronger. Used only for "is this weaker
    /// than Mode A" decisions; it is not a total order on usefulness.
    ///
    /// A, C and D keep the Tailscale underlay inside Mullvad by default. B
    /// exposes the device's network address to Tailscale and is weaker.
    pub const fn protection_rank(self) -> u8 {
        match self {
            RoutingMode::A | RoutingMode::C | RoutingMode::D => 3,
            RoutingMode::B => 2,
        }
    }

    /// Whether this mode is weaker than the default (Mode A). Mode B is
    /// weaker by default. Mode C with direct underlay is also weaker and must
    /// be validated separately by the service.
    pub const fn is_weaker_than_default(self) -> bool {
        self.protection_rank() < RoutingMode::DEFAULT.protection_rank()
    }

    /// Single-letter code ("A".."D").
    pub const fn as_str(self) -> &'static str {
        match self {
            RoutingMode::A => "A",
            RoutingMode::B => "B",
            RoutingMode::C => "C",
            RoutingMode::D => "D",
        }
    }

    /// Short user-facing name.
    pub const fn display_name(self) -> &'static str {
        match self {
            RoutingMode::A => "Shielded mesh",
            RoutingMode::B => "Split mesh",
            RoutingMode::C => "Mullvad-backed exit node",
            RoutingMode::D => "Tailnet exit over Mullvad",
        }
    }
}

impl Default for RoutingMode {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error for an unrecognized mode string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown routing mode {0:?}; expected one of A, B, C, D")]
pub struct ParseModeError(pub String);

impl FromStr for RoutingMode {
    type Err = ParseModeError;

    /// Accepts exactly `A`, `B`, `C`, `D` (case-insensitive). No aliases, no
    /// trimming: ambiguous input is rejected.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "A" | "a" => Ok(RoutingMode::A),
            "B" | "b" => Ok(RoutingMode::B),
            "C" | "c" => Ok(RoutingMode::C),
            "D" | "d" => Ok(RoutingMode::D),
            other => Err(ParseModeError(other.to_owned())),
        }
    }
}

/// Reason a mode request is not allowed under the current settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ModeRequestError {
    /// A weaker-than-A mode was requested without explicit confirmation.
    #[error("mode {0} is weaker than Mode A and requires explicit confirmation")]
    WeakerModeNotConfirmed(RoutingMode),
    /// Mode D was requested without a selected tailnet exit node.
    #[error("mode {0} requires a selected tailnet exit node")]
    ExitNodeRequired(RoutingMode),
    /// Mode D was requested while Mullvad lockdown is enabled.
    #[error(
        "mode {0} cannot be used while Mullvad lockdown is enabled; disable lockdown explicitly in settings first"
    )]
    LockdownConflict(RoutingMode),
}

/// Checks that `mode` may be selected given the global lockdown setting and
/// whether the caller explicitly confirmed a weaker mode. All modes use
/// Mullvad's tunnel and preserve lockdown; a required tailnet exit-node
/// selection for Mode D is validated by the service.
pub fn check_mode_request(
    mode: RoutingMode,
    lockdown_enabled: bool,
    confirmed_weaker: bool,
) -> Result<(), ModeRequestError> {
    if mode.is_weaker_than_default() && !confirmed_weaker {
        return Err(ModeRequestError::WeakerModeNotConfirmed(mode));
    }
    if lockdown_enabled && !mode.compatible_with_lockdown() {
        return Err(ModeRequestError::LockdownConflict(mode));
    }
    Ok(())
}

/// Whether the full mode setting (mode plus Mode C underlay option) is
/// weaker than Mode A: Mode B always, Mode C only with direct underlay.
pub const fn setting_is_weaker(mode: RoutingMode, c_direct_underlay: bool) -> bool {
    mode.is_weaker_than_default() || (matches!(mode, RoutingMode::C) && c_direct_underlay)
}

/// Full selection check: [`check_mode_request`] plus the Mode C direct
/// underlay confirmation and the Mode D exit-node requirement.
pub fn check_mode_setting(
    mode: RoutingMode,
    c_direct_underlay: bool,
    exit_node_selected: bool,
    lockdown_enabled: bool,
    confirmed_weaker: bool,
) -> Result<(), ModeRequestError> {
    check_mode_request(mode, lockdown_enabled, confirmed_weaker)?;
    if setting_is_weaker(mode, c_direct_underlay) && !confirmed_weaker {
        return Err(ModeRequestError::WeakerModeNotConfirmed(mode));
    }
    if mode == RoutingMode::D && !exit_node_selected {
        return Err(ModeRequestError::ExitNodeRequired(mode));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_a() {
        assert_eq!(RoutingMode::default(), RoutingMode::A);
        assert!(!RoutingMode::A.is_weaker_than_default());
    }

    #[test]
    fn only_mode_b_is_weaker_by_default() {
        let weaker: Vec<_> = RoutingMode::ALL
            .into_iter()
            .filter(|m| m.is_weaker_than_default())
            .collect();
        assert_eq!(weaker, vec![RoutingMode::B]);
    }

    #[test]
    fn all_modes_except_b_confine_underlay_by_default() {
        for m in RoutingMode::ALL {
            assert_eq!(m.underlay_through_mullvad(), m != RoutingMode::B);
        }
    }

    #[test]
    fn mode_table_matches_docs() {
        use RoutingMode::*;
        assert!(A.requires_mullvad_tunnel() && A.runs_tailscaled());
        assert!(B.requires_mullvad_tunnel() && B.runs_tailscaled());
        assert!(C.requires_mullvad_tunnel() && C.runs_tailscaled());
        assert!(D.requires_mullvad_tunnel() && D.runs_tailscaled());
        assert!(A.compatible_with_lockdown());
        assert!(B.compatible_with_lockdown());
        assert!(C.compatible_with_lockdown());
        assert!(D.compatible_with_lockdown());
    }

    #[test]
    fn parse_is_strict() {
        assert_eq!("A".parse::<RoutingMode>(), Ok(RoutingMode::A));
        assert_eq!("d".parse::<RoutingMode>(), Ok(RoutingMode::D));
        for bad in ["", " A", "A ", "E", "mode-a", "AA", "1"] {
            assert!(bad.parse::<RoutingMode>().is_err(), "{bad:?}");
        }
        for m in RoutingMode::ALL {
            assert_eq!(m.to_string().parse::<RoutingMode>(), Ok(m));
        }
    }

    #[test]
    fn mode_request_checks() {
        use RoutingMode::*;
        assert_eq!(check_mode_request(A, true, false), Ok(()));
        assert_eq!(check_mode_request(C, true, false), Ok(()));
        assert_eq!(
            check_mode_request(B, true, false),
            Err(ModeRequestError::WeakerModeNotConfirmed(B))
        );
        assert_eq!(check_mode_request(B, true, true), Ok(()));
        assert_eq!(check_mode_request(D, true, false), Ok(()));
        // All modes preserve block-when-disconnected behavior.
        assert_eq!(check_mode_request(A, false, false), Ok(()));
    }
}
