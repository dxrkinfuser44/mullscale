//! Backend capabilities and per-mode availability.
//!
//! Pure input/output: the service describes what its backend can do in a
//! [`BackendCapabilities`], and [`mode_availability`] decides which routing
//! modes it may offer (`docs/design/integration-research.md` §7.1–7.3,
//! `docs/design/side-by-side.md` §4).

use crate::mode::RoutingMode;

/// Who runs the VPN daemon and tailscaled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// Burrow's own VPN daemon and tailnet daemon.
    Owned,
    /// Burrow drives separately installed VPN and mesh apps (harness).
    Harness,
}

/// The operating system the backend runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    /// Windows.
    Windows,
    /// Linux.
    Linux,
}

/// How Burrow's tailnet daemon attaches to the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailnetFlavor {
    /// Not applicable or not known.
    Unknown,
    /// A kernel (TUN/Wintun) interface.
    Kernel,
    /// Userspace networking with local proxies only.
    Userspace,
}

/// What the running backend can do. A plain value: no service types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Owned or harness.
    pub kind: BackendKind,
    /// Platform.
    pub os: Os,
    /// Tailnet daemon flavour.
    pub tailnet_flavor: TailnetFlavor,
    /// Mode C was asked to route the tailscaled underlay directly.
    pub c_direct_underlay: bool,
    /// Tailnet exit-node (Mode D) forwarding is wired in this build.
    pub exit_node: bool,
}

impl BackendCapabilities {
    /// Burrow's own daemons on `os` with the given tailnet flavour.
    pub const fn owned(os: Os, tailnet_flavor: TailnetFlavor) -> Self {
        Self {
            kind: BackendKind::Owned,
            os,
            tailnet_flavor,
            c_direct_underlay: false,
            exit_node: false,
        }
    }

    /// Installed third-party apps on `os`.
    pub const fn harness(os: Os) -> Self {
        Self {
            kind: BackendKind::Harness,
            os,
            tailnet_flavor: TailnetFlavor::Unknown,
            c_direct_underlay: false,
            exit_node: false,
        }
    }
}

/// Whether a mode can be offered on a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeAvailability {
    /// Offered with full protection.
    Available,
    /// Offered, with a limitation the user must be shown.
    AvailableWithCaveat(&'static str),
    /// Not offered; the reason is shown to the user.
    Refused(&'static str),
}

impl ModeAvailability {
    /// The refusal reason, if refused.
    pub const fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Refused(why) => Some(why),
            _ => None,
        }
    }

    /// The text shown next to the mode, if any.
    pub const fn detail(self) -> &'static str {
        match self {
            Self::Available => "",
            Self::AvailableWithCaveat(s) | Self::Refused(s) => s,
        }
    }
}

const HARNESS: &str = "Not available with the installed VPN and mesh apps: \
     requires Burrow's VPN daemon.";
const B_REFUSED: &str = "Mode B is not supported yet: the VPN daemon cannot route the \
     Tailscale underlay directly. Use Mode A.";
const C_DIRECT: &str = "Mode C with a direct underlay is not supported yet.";
const D_UNWIRED: &str = "Mode D (tailnet exit node) is not supported yet.";
const D_PROXY_ONLY: &str = "Proxy only: the tailnet runs in userspace while the installed \
     Tailscale app is present, so exit-node traffic is reachable only through Burrow's \
     local proxies.";

/// Decides whether `mode` can be offered on the backend described by `caps`.
pub const fn mode_availability(mode: RoutingMode, caps: &BackendCapabilities) -> ModeAvailability {
    use ModeAvailability::{Available, AvailableWithCaveat, Refused};
    if matches!(caps.kind, BackendKind::Harness) {
        return Refused(HARNESS);
    }
    match mode {
        RoutingMode::A => Available,
        RoutingMode::B => Refused(B_REFUSED),
        RoutingMode::C if caps.c_direct_underlay => Refused(C_DIRECT),
        RoutingMode::C => Available,
        RoutingMode::D if !caps.exit_node => Refused(D_UNWIRED),
        RoutingMode::D => match (caps.os, caps.tailnet_flavor) {
            (Os::Windows, TailnetFlavor::Userspace) => AvailableWithCaveat(D_PROXY_ONLY),
            _ => Available,
        },
    }
}

/// Availability of every mode, in order A–D.
pub fn all_modes(caps: &BackendCapabilities) -> [(RoutingMode, ModeAvailability); 4] {
    // Not `RoutingMode::ALL`: that is ordered by protection rank (A, C, D, B).
    [
        RoutingMode::A,
        RoutingMode::B,
        RoutingMode::C,
        RoutingMode::D,
    ]
    .map(|m| (m, mode_availability(m, caps)))
}

#[cfg(test)]
mod tests {
    use super::ModeAvailability::{Available, AvailableWithCaveat, Refused};
    use super::*;

    fn modes(caps: &BackendCapabilities) -> [ModeAvailability; 4] {
        all_modes(caps).map(|(_, a)| a)
    }

    #[test]
    fn windows_owned_kernel() {
        let mut caps = BackendCapabilities::owned(Os::Windows, TailnetFlavor::Kernel);
        let m = modes(&caps);
        assert_eq!(m[0], Available);
        assert!(matches!(m[1], Refused(_)));
        assert_eq!(m[2], Available);
        assert_eq!(m[3], Refused(D_UNWIRED));
        caps.exit_node = true;
        assert_eq!(mode_availability(RoutingMode::D, &caps), Available);
    }

    #[test]
    fn windows_owned_userspace() {
        let mut caps = BackendCapabilities::owned(Os::Windows, TailnetFlavor::Userspace);
        let m = modes(&caps);
        assert_eq!(m[0], Available);
        assert!(matches!(m[1], Refused(_)));
        assert_eq!(m[2], Available);
        assert!(matches!(m[3], Refused(_)));
        caps.exit_node = true;
        assert_eq!(
            mode_availability(RoutingMode::D, &caps),
            AvailableWithCaveat(D_PROXY_ONLY)
        );
    }

    #[test]
    fn direct_underlay_c_is_refused() {
        let mut caps = BackendCapabilities::owned(Os::Windows, TailnetFlavor::Kernel);
        caps.c_direct_underlay = true;
        assert_eq!(mode_availability(RoutingMode::C, &caps), Refused(C_DIRECT));
    }

    #[test]
    fn windows_harness_refuses_every_mesh_mode() {
        let mut caps = BackendCapabilities::harness(Os::Windows);
        caps.exit_node = true;
        for (_, a) in all_modes(&caps) {
            assert_eq!(a, Refused(HARNESS));
            assert!(a.refusal().is_some());
        }
    }

    #[test]
    fn linux_owned_matches_current_behaviour() {
        let caps = BackendCapabilities::owned(Os::Linux, TailnetFlavor::Kernel);
        assert_eq!(
            modes(&caps),
            [Available, Refused(B_REFUSED), Available, Refused(D_UNWIRED)]
        );
        let caps = BackendCapabilities {
            c_direct_underlay: true,
            ..caps
        };
        assert_eq!(mode_availability(RoutingMode::C, &caps), Refused(C_DIRECT));
    }
}
