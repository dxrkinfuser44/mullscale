//! IP/CIDR selectors.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use super::RuleError;

/// Shortest IPv4 prefix an exclusion may use (`/8`). Anything broader is
/// rejected as overbroad: an exclusion that large is far more likely a
/// mistake than intent, and it is never "repaired" by narrowing.
pub const MIN_EXCLUDE_PREFIX_V4: u8 = 8;
/// Shortest IPv6 prefix an exclusion may use (`/16`).
pub const MIN_EXCLUDE_PREFIX_V6: u8 = 16;

const MULLVAD_IN_TUNNEL_V4: &str = "10.64.0.0/10";
const MULLVAD_IN_TUNNEL_V6: &str = "fc00:bbbb:bbbb:bb01::/64";

/// Ranges an *exclusion* may never overlap, with the reason.
///
/// * Tailnet ranges are routed by Burrow itself per mode.
/// * Mullvad in-tunnel ranges carry the in-tunnel DNS resolver and gateway;
///   excluding them would leak DNS or break the tunnel.
/// * Loopback/unspecified/link-local/multicast/broadcast are governed by the
///   OS and the "allow LAN" setting, not by split tunnelling.
/// * IPv4-mapped IPv6 is an alias of IPv4 space and therefore ambiguous.
pub const RESERVED_FOR_EXCLUSION: &[(&str, &str)] = &[
    ("0.0.0.0/8", "unspecified/\"this network\""),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local (use the LAN setting)"),
    ("224.0.0.0/4", "multicast (use the LAN setting)"),
    ("255.255.255.255/32", "broadcast"),
    ("100.64.0.0/10", "tailnet (CGNAT) range managed by Burrow"),
    (MULLVAD_IN_TUNNEL_V4, "VPN in-tunnel gateway/DNS range"),
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    (
        "::ffff:0:0/96",
        "IPv4-mapped IPv6 (ambiguous alias of IPv4)",
    ),
    ("fe80::/10", "link-local (use the LAN setting)"),
    ("ff00::/8", "multicast (use the LAN setting)"),
    ("fd7a:115c:a1e0::/48", "tailnet ULA range managed by Burrow"),
    (MULLVAD_IN_TUNNEL_V6, "VPN in-tunnel IPv6 range"),
];

/// Tailnet address ranges (used by the path inspector).
pub const TAILNET_RANGES: &[&str] = &["100.64.0.0/10", "fd7a:115c:a1e0::/48"];

/// A validated, canonical IP network (host bits zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CidrSelector(IpNet);

impl CidrSelector {
    /// Parses `"a.b.c.d/len"`, `"x::/len"`, or a bare address (host route).
    ///
    /// Rejects whitespace, zone ids, leading-zero octets, non-zero host bits
    /// (the canonical form is reported in the error rather than silently
    /// applied) and IPv4-mapped IPv6 networks.
    pub fn parse(raw: &str) -> Result<Self, RuleError> {
        if raw.is_empty() {
            return Err(RuleError::EmptyCidr);
        }
        if raw.trim() != raw || raw.contains('%') {
            return Err(RuleError::MalformedCidr(raw.to_owned()));
        }
        let addr_part = raw.split_once('/').map_or(raw, |(a, _)| a);
        if addr_part.contains('.')
            && addr_part
                .split('.')
                .any(|o| o.len() > 1 && o.starts_with('0'))
        {
            // Leading zeros are octal in some parsers (inet_aton): ambiguous.
            return Err(RuleError::MalformedCidr(raw.to_owned()));
        }
        let net = if raw.contains('/') {
            IpNet::from_str(raw).map_err(|_| RuleError::MalformedCidr(raw.to_owned()))?
        } else {
            IpNet::from(
                IpAddr::from_str(raw).map_err(|_| RuleError::MalformedCidr(raw.to_owned()))?,
            )
        };
        // Reject "/08" style prefixes and other non-canonical spellings of the
        // prefix length by round-tripping the length.
        if let Some((_, len)) = raw.split_once('/')
            && len != net.prefix_len().to_string()
        {
            return Err(RuleError::MalformedCidr(raw.to_owned()));
        }
        if net.trunc() != net {
            return Err(RuleError::NonCanonicalCidr {
                given: raw.to_owned(),
                canonical: net.trunc().to_string(),
            });
        }
        if let IpNet::V6(v6) = net
            && v6.addr().to_ipv4_mapped().is_some()
        {
            return Err(RuleError::Ipv4MappedCidr(raw.to_owned()));
        }
        Ok(Self(net))
    }

    /// The network.
    pub fn net(&self) -> IpNet {
        self.0
    }

    /// Whether `addr` is inside this network.
    pub fn contains_addr(&self, addr: &IpAddr) -> bool {
        self.0.contains(addr)
    }

    /// Whether `other` is entirely inside this network.
    pub fn contains(&self, other: &CidrSelector) -> bool {
        self.0.contains(&other.0)
    }

    /// Whether the two networks share any address.
    pub fn overlaps(&self, other: &CidrSelector) -> bool {
        self.0.contains(&other.0) || other.0.contains(&self.0)
    }

    /// Checks the extra constraints on exclusions.
    pub fn check_exclusion(&self) -> Result<(), RuleError> {
        let min = match self.0 {
            IpNet::V4(_) => MIN_EXCLUDE_PREFIX_V4,
            IpNet::V6(_) => MIN_EXCLUDE_PREFIX_V6,
        };
        if self.0.prefix_len() < min {
            return Err(RuleError::OverbroadExclusion {
                cidr: self.0.to_string(),
                min_prefix: min,
            });
        }
        for (range, why) in RESERVED_FOR_EXCLUSION {
            let r = reserved(range);
            if r.contains(&self.0) || self.0.contains(&r) {
                return Err(RuleError::ReservedRange {
                    cidr: self.0.to_string(),
                    reserved: (*range).to_owned(),
                    reason: why,
                });
            }
        }
        Ok(())
    }
}

/// Parses a compile-time reserved range constant.
fn reserved(range: &str) -> IpNet {
    // The tables are compile-time constants covered by a unit test, so a
    // parse failure is impossible; the fallback (0.0.0.0/0, i.e. "all IPv4 is
    // reserved") is restrictive rather than permissive, and avoids a panic.
    IpNet::from_str(range).unwrap_or_default()
}

/// Whether `addr` is in a tailnet range.
pub fn is_tailnet_addr(addr: &IpAddr) -> bool {
    TAILNET_RANGES.iter().any(|r| reserved(r).contains(addr))
}

/// Whether `addr` is a Mullvad in-tunnel gateway or DNS resolver.
pub fn is_mullvad_in_tunnel_addr(addr: &IpAddr) -> bool {
    [MULLVAD_IN_TUNNEL_V4, MULLVAD_IN_TUNNEL_V6]
        .iter()
        .any(|r| reserved(r).contains(addr))
}

impl fmt::Display for CidrSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl TryFrom<String> for CidrSelector {
    type Error = RuleError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<CidrSelector> for String {
    fn from(c: CidrSelector) -> Self {
        c.0.to_string()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn reserved_table_parses() {
        for (r, _) in RESERVED_FOR_EXCLUSION {
            assert!(IpNet::from_str(r).is_ok(), "{r}");
            let net = IpNet::from_str(r).unwrap();
            assert_eq!(net.trunc(), net, "{r} must be canonical");
        }
        for r in TAILNET_RANGES {
            assert!(IpNet::from_str(r).is_ok(), "{r}");
        }
    }

    #[test]
    fn mullvad_in_tunnel_addresses_are_recognized() {
        assert!(is_mullvad_in_tunnel_addr(&"10.64.0.1".parse().unwrap()));
        assert!(is_mullvad_in_tunnel_addr(
            &"fc00:bbbb:bbbb:bb01::1".parse().unwrap()
        ));
        assert!(!is_mullvad_in_tunnel_addr(
            &"10.63.255.255".parse().unwrap()
        ));
    }

    #[test]
    fn parses_canonical() {
        assert_eq!(
            CidrSelector::parse("10.0.0.0/8").unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            CidrSelector::parse("192.0.2.7").unwrap().to_string(),
            "192.0.2.7/32"
        );
        assert_eq!(
            CidrSelector::parse("2001:db8::/32").unwrap().to_string(),
            "2001:db8::/32"
        );
        assert_eq!(
            CidrSelector::parse("2001:db8::1").unwrap().to_string(),
            "2001:db8::1/128"
        );
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            " 10.0.0.0/8",
            "10.0.0.0/8 ",
            "10.0.0.0/33",
            "10.0.0/8",
            "010.0.0.0/8",
            "10.0.0.0/08",
            "10.0.0.0/",
            "10.0.0.0/8/8",
            "fe80::1%eth0",
            "fe80::/10%1",
            "example.com",
            "*",
            "10.0.0.*",
            "0x0a000000/8",
        ] {
            assert!(
                matches!(
                    CidrSelector::parse(bad),
                    Err(RuleError::MalformedCidr(_) | RuleError::EmptyCidr)
                ),
                "{bad:?} -> {:?}",
                CidrSelector::parse(bad)
            );
        }
        assert_eq!(
            CidrSelector::parse("10.1.2.3/8"),
            Err(RuleError::NonCanonicalCidr {
                given: "10.1.2.3/8".into(),
                canonical: "10.0.0.0/8".into()
            })
        );
        assert!(matches!(
            CidrSelector::parse("::ffff:10.0.0.0/104"),
            Err(RuleError::Ipv4MappedCidr(_))
        ));
    }

    #[test]
    fn exclusion_constraints() {
        let ok = [
            "10.0.0.0/10",
            "10.128.0.0/9",
            "192.168.1.0/24",
            "2001:db8::/32",
            "203.0.113.9",
        ];
        for s in ok {
            assert_eq!(
                CidrSelector::parse(s).unwrap().check_exclusion(),
                Ok(()),
                "{s}"
            );
        }
        for s in [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "8.0.0.0/7",
            "::/0",
            "2000::/3",
            "2000::/15",
        ] {
            assert!(
                matches!(
                    CidrSelector::parse(s).unwrap().check_exclusion(),
                    Err(RuleError::OverbroadExclusion { .. })
                ),
                "{s}"
            );
        }
        for s in [
            "127.0.0.1",
            "100.100.100.100",
            "100.64.0.0/10",
            "100.0.0.0/8",
            "10.64.0.1",
            "169.254.1.0/24",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "fe80::/64",
            "fd7a:115c:a1e0::1",
            "fd7a::/16",
            "ff02::fb",
        ] {
            assert!(
                matches!(
                    CidrSelector::parse(s).unwrap().check_exclusion(),
                    Err(RuleError::ReservedRange { .. })
                ),
                "{s}"
            );
        }
        // 10.0.0.0/8 contains the VPN in-tunnel gateway/DNS range; excluding
        // it would leak in-tunnel DNS, so it is rejected (not narrowed).
        assert!(matches!(
            CidrSelector::parse("10.0.0.0/8").unwrap().check_exclusion(),
            Err(RuleError::ReservedRange { .. })
        ));
    }

    proptest! {
        /// Any accepted exclusion is canonical, at least the minimum prefix,
        /// and disjoint from every reserved range.
        #[test]
        fn accepted_exclusions_are_safe(a in any::<[u8; 4]>(), len in 0u8..=32) {
            let s = format!("{}.{}.{}.{}/{}", a[0], a[1], a[2], a[3], len);
            if let Ok(c) = CidrSelector::parse(&s) {
                prop_assert_eq!(c.net().trunc(), c.net());
                if c.check_exclusion().is_ok() {
                    prop_assert!(c.net().prefix_len() >= MIN_EXCLUDE_PREFIX_V4);
                    for (r, _) in RESERVED_FOR_EXCLUSION {
                        let r = IpNet::from_str(r).unwrap();
                        prop_assert!(!(r.contains(&c.net()) || c.net().contains(&r)));
                    }
                }
            }
        }

        #[test]
        fn accepted_v6_exclusions_are_safe(a in any::<u128>(), len in 0u8..=128) {
            let addr = std::net::Ipv6Addr::from(a);
            let s = format!("{addr}/{len}");
            if let Ok(c) = CidrSelector::parse(&s)
                && c.check_exclusion().is_ok() {
                    prop_assert!(c.net().prefix_len() >= MIN_EXCLUDE_PREFIX_V6);
                    for (r, _) in RESERVED_FOR_EXCLUSION {
                        let r = IpNet::from_str(r).unwrap();
                        prop_assert!(!(r.contains(&c.net()) || c.net().contains(&r)));
                    }
                }
        }
    }
}
