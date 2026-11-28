//! Policy compilation (mode → mesh-integration request) and verification
//! against live state.
//!
//! Verification never trusts a single source: the daemon's own report of
//! the stored/enforced mesh policy and tunnel state is combined with an
//! independent read of the kernel's policy-routing rules (and nftables
//! table presence). Any check that cannot be performed counts as failed.

use std::net::IpAddr;

use burrow_core::mode::RoutingMode;
use ipnet::IpNet;
use serde_json::Value;

use crate::mullvad::{BoxFut, MeshConfig, MeshStatus, TunnelInfo, TunnelKind};

/// Mesh policy priorities reserved by the patched daemon
/// (`talpid_types::net::mesh::MESH_RULE_PRIORITY_*`).
pub const PRIO_UNDERLAY: u64 = 5200;
/// Underlay-marked packets without a route are unreachable.
pub const PRIO_UNDERLAY_BLOCK: u64 = 5201;
/// Tailnet destinations look up the tailnet table.
pub const PRIO_TAILNET: u64 = 5202;
/// Tailnet destinations without a route are unreachable.
pub const PRIO_TAILNET_BLOCK: u64 = 5203;

/// tailscaled's default bypass/underlay socket mark.
pub const DEFAULT_UNDERLAY_FWMARK: u32 = 0x0008_0000;
/// Mask used with the underlay mark.
pub const DEFAULT_UNDERLAY_FWMASK: u32 = 0x00ff_0000;
/// tailscaled's routing table.
pub const DEFAULT_TAILNET_TABLE: u32 = 52;
/// MagicDNS resolver.
pub const TAILNET_DNS: &str = "100.100.100.100";
/// nftables table of the patched daemon.
pub const DAEMON_NFT_TABLE: &str = "burrow_vpnd";

/// Static inputs for compiling a mesh policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyParams {
    /// Tailnet interface.
    pub interface: String,
}

/// The mesh-integration request for `mode` (`None` = integration off).
pub fn mesh_config_for(mode: RoutingMode, params: &PolicyParams) -> Option<MeshConfig> {
    let underlay_via_tunnel = match mode {
        RoutingMode::A => true,
        RoutingMode::B => false,
        RoutingMode::C | RoutingMode::D => return None,
    };
    let nets: Vec<IpNet> = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let dns: Vec<IpAddr> = TAILNET_DNS.parse().into_iter().collect();
    Some(MeshConfig {
        interface_name: params.interface.clone(),
        tailnet_networks: nets,
        tailnet_dns_servers: dns,
        underlay_fwmark: DEFAULT_UNDERLAY_FWMARK,
        underlay_fwmask: DEFAULT_UNDERLAY_FWMASK,
        tailnet_route_table: DEFAULT_TAILNET_TABLE,
        underlay_via_tunnel,
    })
}

/// One verification check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Stable check name.
    pub name: &'static str,
    /// Outcome.
    pub passed: bool,
    /// Human-readable detail (no secrets; may name interfaces/tables).
    pub detail: String,
}

impl CheckResult {
    /// Passed check.
    pub fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            passed: true,
            detail: detail.into(),
        }
    }
    /// Failed check.
    pub fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            passed: false,
            detail: detail.into(),
        }
    }
}

/// Whether every check passed (an empty list is a failure).
pub fn all_passed(checks: &[CheckResult]) -> bool {
    !checks.is_empty() && checks.iter().all(|c| c.passed)
}

/// Daemon-reported checks for `mode`.
pub fn daemon_checks(
    mode: RoutingMode,
    expected: Option<&MeshConfig>,
    mesh: Result<&MeshStatus, String>,
    tunnel: Result<&TunnelInfo, String>,
    lockdown_mode: Result<bool, String>,
) -> Vec<CheckResult> {
    let mut out = Vec::new();
    match mesh {
        Err(e) => out.push(CheckResult::fail("daemon_mesh_policy", e)),
        Ok(st) => {
            if st.config.as_ref() != expected {
                out.push(CheckResult::fail(
                    "daemon_mesh_policy",
                    "daemon reports a mesh policy different from the requested one",
                ));
            } else if expected.is_some() && !st.enforced {
                out.push(CheckResult::fail(
                    "daemon_mesh_policy",
                    "daemon reports the mesh policy as not enforced",
                ));
            } else {
                out.push(CheckResult::pass(
                    "daemon_mesh_policy",
                    if expected.is_some() {
                        "mesh policy stored and enforced"
                    } else {
                        "mesh integration disabled"
                    },
                ));
            }
        }
    }
    match tunnel {
        Err(e) => out.push(CheckResult::fail("tunnel_state", e)),
        Ok(t) => {
            if t.blocking_failed {
                out.push(CheckResult::fail(
                    "tunnel_state",
                    "daemon failed to apply its blocking firewall",
                ));
            } else if mode.requires_mullvad_tunnel() && t.kind != TunnelKind::Connected {
                out.push(CheckResult::fail(
                    "tunnel_state",
                    format!("tunnel is {}, expected connected", t.kind),
                ));
            } else if !mode.requires_mullvad_tunnel() && t.kind != TunnelKind::Disconnected {
                out.push(CheckResult::fail(
                    "tunnel_state",
                    format!("tunnel is {}, expected disconnected", t.kind),
                ));
            } else {
                out.push(CheckResult::pass("tunnel_state", t.kind.to_string()));
            }
        }
    }
    if mode.enforces_block_when_disconnected() {
        match lockdown_mode {
            Ok(true) => out.push(CheckResult::pass(
                "block_when_disconnected",
                "daemon lockdown mode is on",
            )),
            Ok(false) => out.push(CheckResult::fail(
                "block_when_disconnected",
                "daemon lockdown mode is off",
            )),
            Err(e) => out.push(CheckResult::fail("block_when_disconnected", e)),
        }
    }
    out
}

/// Independent checks of live kernel state.
pub trait LiveVerifier: Send + Sync + 'static {
    /// Checks the live firewall/routing state for `mode` and the expected
    /// mesh policy.
    fn check(
        &self,
        mode: RoutingMode,
        expected: Option<MeshConfig>,
    ) -> BoxFut<'_, Vec<CheckResult>>;
}

// ---------------------------------------------------------------------------
// `ip -j rule show` parsing (portable, unit-tested)
// ---------------------------------------------------------------------------

/// One policy-routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRule {
    /// Priority.
    pub priority: u64,
    /// `(mark, mask)`.
    pub fwmark: Option<(u32, u32)>,
    /// Destination prefix.
    pub dst: Option<IpNet>,
    /// Lookup table (`main`, `local`, `default` or a number).
    pub table: Option<String>,
    /// Non-lookup action (`unreachable`, `prohibit`, `blackhole`).
    pub action: Option<String>,
}

fn parse_u32(s: &str) -> Option<u32> {
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Parses `ip -j rule show` output.
pub fn parse_ip_rules(json: &[u8]) -> Result<Vec<IpRule>, String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| "unparsable `ip -j rule` output")?;
    let arr = v.as_array().ok_or("`ip -j rule` output is not an array")?;
    let mut out = Vec::with_capacity(arr.len());
    for r in arr {
        let Some(priority) = r.get("priority").and_then(Value::as_u64) else {
            continue;
        };
        let fwmark = match r.get("fwmark").and_then(Value::as_str) {
            None => None,
            Some(s) => {
                let (m, k) = match s.split_once('/') {
                    Some((m, k)) => (parse_u32(m), parse_u32(k)),
                    None => (parse_u32(s), Some(u32::MAX)),
                };
                match (m, k) {
                    (Some(m), Some(k)) => Some((m, k)),
                    _ => return Err(format!("malformed fwmark at priority {priority}")),
                }
            }
        };
        let dst = match r.get("dst").and_then(Value::as_str) {
            None | Some("all") => None,
            Some(addr) => {
                let addr: IpAddr = addr
                    .parse()
                    .map_err(|_| format!("malformed dst at priority {priority}"))?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                let len = r
                    .get("dstlen")
                    .and_then(Value::as_u64)
                    .map_or(max, |l| l.min(255) as u8);
                Some(
                    IpNet::new(addr, len)
                        .map_err(|_| format!("malformed dstlen at priority {priority}"))?,
                )
            }
        };
        let table = r.get("table").and_then(Value::as_str).map(str::to_owned);
        let action = r
            .get("action")
            .or_else(|| r.get("type"))
            .and_then(Value::as_str)
            .filter(|a| matches!(*a, "unreachable" | "prohibit" | "blackhole"))
            .map(str::to_owned);
        out.push(IpRule {
            priority,
            fwmark,
            dst,
            table,
            action,
        });
    }
    Ok(out)
}

fn is_system_table(t: &str) -> bool {
    matches!(
        t,
        "main" | "local" | "default" | "254" | "255" | "253" | "0"
    )
}

/// Checks the mesh rules in `rules` (one address family) against `expected`.
pub fn check_mesh_rules(
    family: &'static str,
    rules: &[IpRule],
    expected: Option<&MeshConfig>,
    is_v6: bool,
) -> Vec<CheckResult> {
    let name = if is_v6 {
        "routing_rules_v6"
    } else {
        "routing_rules_v4"
    };
    let in_range: Vec<&IpRule> = rules
        .iter()
        .filter(|r| (PRIO_UNDERLAY..=PRIO_TAILNET_BLOCK).contains(&r.priority))
        .collect();
    let Some(cfg) = expected else {
        return vec![if in_range.is_empty() {
            CheckResult::pass(name, format!("{family}: no mesh rules installed"))
        } else {
            CheckResult::fail(
                name,
                format!("{family}: stale mesh routing rules are still installed"),
            )
        }];
    };
    let mut problems = Vec::new();
    let mark = Some((cfg.underlay_fwmark, cfg.underlay_fwmask));
    let tailnet_table = cfg.tailnet_route_table.to_string();
    if cfg.underlay_via_tunnel {
        let to_tunnel = in_range.iter().any(|r| {
            r.priority == PRIO_UNDERLAY
                && r.fwmark == mark
                && r.dst.is_none()
                && r.action.is_none()
                && r.table
                    .as_deref()
                    .is_some_and(|t| !is_system_table(t) && t != tailnet_table)
        });
        if !to_tunnel {
            problems.push("underlay-mark → tunnel-table rule missing");
        }
        let blocked = in_range
            .iter()
            .any(|r| r.priority == PRIO_UNDERLAY_BLOCK && r.fwmark == mark && r.action.is_some());
        if !blocked {
            problems.push("underlay-mark unreachable rule missing");
        }
    }
    for net in cfg
        .tailnet_networks
        .iter()
        .filter(|n| matches!(n, IpNet::V6(_)) == is_v6)
    {
        let lookup = in_range.iter().any(|r| {
            r.priority == PRIO_TAILNET
                && r.dst.as_ref() == Some(net)
                && r.table.as_deref() == Some(tailnet_table.as_str())
        });
        let block = in_range.iter().any(|r| {
            r.priority == PRIO_TAILNET_BLOCK && r.dst.as_ref() == Some(net) && r.action.is_some()
        });
        if !lookup {
            problems.push("tailnet → tailnet-table rule missing");
        }
        if !block {
            problems.push("tailnet unreachable rule missing");
        }
    }
    vec![if problems.is_empty() {
        CheckResult::pass(name, format!("{family}: mesh routing rules present"))
    } else {
        problems.dedup();
        CheckResult::fail(name, format!("{family}: {}", problems.join("; ")))
    }]
}

/// Whether `nft -j list tables` output contains `inet <name>`.
pub fn nft_has_table(json: &[u8], name: &str) -> Result<bool, String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| "unparsable `nft -j` output")?;
    let items = v
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or("`nft -j` output has no nftables array")?;
    Ok(items.iter().any(|i| {
        i.get("table").is_some_and(|t| {
            t.get("family").and_then(Value::as_str) == Some("inet")
                && t.get("name").and_then(Value::as_str) == Some(name)
        })
    }))
}

/// Linux live verifier: `ip -j rule show` (v4/v6) and `nft -j list tables`.
/// Read-only commands.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Default)]
pub struct SystemVerifier;

#[cfg(target_os = "linux")]
async fn capture(bin: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    let fut = tokio::process::Command::new(bin)
        .args(args)
        .env_clear()
        .env("PATH", crate::process::CHILD_PATH)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(std::time::Duration::from_secs(10), fut).await {
        Err(_) => Err(format!("{bin} timed out")),
        Ok(Err(e)) => Err(format!("{bin}: {}", e.kind())),
        Ok(Ok(o)) if !o.status.success() => Err(format!("{bin} exited with {}", o.status)),
        Ok(Ok(o)) => Ok(o.stdout),
    }
}

#[cfg(target_os = "linux")]
impl LiveVerifier for SystemVerifier {
    fn check(
        &self,
        mode: RoutingMode,
        expected: Option<MeshConfig>,
    ) -> BoxFut<'_, Vec<CheckResult>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for (fam, flag, v6) in [("IPv4", "-4", false), ("IPv6", "-6", true)] {
                match capture("ip", &["-j", flag, "rule", "show"])
                    .await
                    .and_then(|o| parse_ip_rules(&o))
                {
                    Ok(rules) => out.extend(check_mesh_rules(fam, &rules, expected.as_ref(), v6)),
                    Err(e) => out.push(CheckResult::fail(
                        if v6 {
                            "routing_rules_v6"
                        } else {
                            "routing_rules_v4"
                        },
                        e,
                    )),
                }
            }
            if mode.requires_mullvad_tunnel() {
                out.push(
                    match capture("nft", &["-j", "list", "tables"])
                        .await
                        .and_then(|o| nft_has_table(&o, DAEMON_NFT_TABLE))
                    {
                        Ok(true) => {
                            CheckResult::pass("firewall_table", "VPN daemon firewall present")
                        }
                        Ok(false) => CheckResult::fail(
                            "firewall_table",
                            "VPN daemon nftables table is missing",
                        ),
                        Err(e) => CheckResult::fail("firewall_table", e),
                    },
                );
            }
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> PolicyParams {
        PolicyParams {
            interface: "tailscale0".into(),
        }
    }

    const RULES_V4_A: &str = r#"[
      {"priority":0,"src":"all","table":"local"},
      {"priority":5200,"src":"all","fwmark":"0x80000/0xff0000","table":"1836018789"},
      {"priority":5201,"src":"all","fwmark":"0x80000/0xff0000","action":"unreachable"},
      {"priority":5202,"src":"all","dst":"100.64.0.0","dstlen":10,"table":"52"},
      {"priority":5203,"src":"all","dst":"100.64.0.0","dstlen":10,"action":"unreachable"},
      {"priority":5210,"src":"all","fwmark":"0x80000/0xff0000","table":"main"},
      {"priority":32766,"src":"all","table":"main"}
    ]"#;

    #[test]
    fn mesh_config_per_mode() {
        let a = mesh_config_for(RoutingMode::A, &params()).unwrap();
        assert!(a.underlay_via_tunnel);
        assert_eq!(a.tailnet_networks.len(), 2);
        let b = mesh_config_for(RoutingMode::B, &params()).unwrap();
        assert!(!b.underlay_via_tunnel);
        assert!(mesh_config_for(RoutingMode::C, &params()).is_none());
        assert!(mesh_config_for(RoutingMode::D, &params()).is_none());
    }

    #[test]
    fn mode_a_rules_pass() {
        let rules = parse_ip_rules(RULES_V4_A.as_bytes()).unwrap();
        let cfg = mesh_config_for(RoutingMode::A, &params());
        let r = check_mesh_rules("IPv4", &rules, cfg.as_ref(), false);
        assert!(all_passed(&r), "{r:?}");
    }

    #[test]
    fn mode_a_missing_underlay_rule_fails() {
        let mut v: Vec<Value> = serde_json::from_str(RULES_V4_A).unwrap();
        v.retain(|r| r["priority"] != 5200);
        let rules = parse_ip_rules(&serde_json::to_vec(&v).unwrap()).unwrap();
        let cfg = mesh_config_for(RoutingMode::A, &params());
        let r = check_mesh_rules("IPv4", &rules, cfg.as_ref(), false);
        assert!(!all_passed(&r));
        // Underlay pointed at main (= physical interface) must also fail.
        let mut v: Vec<Value> = serde_json::from_str(RULES_V4_A).unwrap();
        for r in &mut v {
            if r["priority"] == 5200 {
                r["table"] = "main".into();
            }
        }
        let rules = parse_ip_rules(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(!all_passed(&check_mesh_rules(
            "IPv4",
            &rules,
            cfg.as_ref(),
            false
        )));
    }

    #[test]
    fn stale_rules_fail_when_mesh_disabled() {
        let rules = parse_ip_rules(RULES_V4_A.as_bytes()).unwrap();
        assert!(!all_passed(&check_mesh_rules("IPv4", &rules, None, false)));
        let clean = parse_ip_rules(br#"[{"priority":0,"src":"all","table":"local"}]"#).unwrap();
        assert!(all_passed(&check_mesh_rules("IPv4", &clean, None, false)));
    }

    #[test]
    fn v6_rules() {
        let j = br#"[
          {"priority":5200,"src":"all","fwmark":"0x80000/0xff0000","table":"1836018789"},
          {"priority":5201,"src":"all","fwmark":"0x80000/0xff0000","type":"unreachable"},
          {"priority":5202,"src":"all","dst":"fd7a:115c:a1e0::","dstlen":48,"table":"52"},
          {"priority":5203,"src":"all","dst":"fd7a:115c:a1e0::","dstlen":48,"action":"unreachable"}
        ]"#;
        let rules = parse_ip_rules(j).unwrap();
        let cfg = mesh_config_for(RoutingMode::A, &params());
        assert!(all_passed(&check_mesh_rules(
            "IPv6",
            &rules,
            cfg.as_ref(),
            true
        )));
    }

    #[test]
    fn malformed_rule_output_fails() {
        assert!(parse_ip_rules(b"garbage").is_err());
        assert!(parse_ip_rules(br#"{"x":1}"#).is_err());
        assert!(parse_ip_rules(br#"[{"priority":5200,"fwmark":"0xZZ"}]"#).is_err());
    }

    #[test]
    fn nft_table_detection() {
        let j = br#"{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"burrow_vpnd","handle":1}}]}"#;
        assert_eq!(nft_has_table(j, DAEMON_NFT_TABLE), Ok(true));
        let j = br#"{"nftables":[{"table":{"family":"ip","name":"burrow_vpnd"}}]}"#;
        assert_eq!(nft_has_table(j, DAEMON_NFT_TABLE), Ok(false));
        assert!(nft_has_table(b"[]", DAEMON_NFT_TABLE).is_err());
    }

    #[test]
    fn daemon_checks_fail_closed() {
        let cfg = mesh_config_for(RoutingMode::A, &params());
        let mut tunnel = TunnelInfo::unknown();
        tunnel.kind = TunnelKind::Connected;
        let ok = MeshStatus {
            config: cfg.clone(),
            enforced: true,
        };
        let r = daemon_checks(RoutingMode::A, cfg.as_ref(), Ok(&ok), Ok(&tunnel), Ok(true));
        assert!(all_passed(&r), "{r:?}");
        let not_enforced = MeshStatus {
            config: cfg.clone(),
            enforced: false,
        };
        assert!(!all_passed(&daemon_checks(
            RoutingMode::A,
            cfg.as_ref(),
            Ok(&not_enforced),
            Ok(&tunnel),
            Ok(true)
        )));
        assert!(!all_passed(&daemon_checks(
            RoutingMode::A,
            cfg.as_ref(),
            Err("unsupported".into()),
            Ok(&tunnel),
            Ok(true)
        )));
        assert!(!all_passed(&daemon_checks(
            RoutingMode::A,
            cfg.as_ref(),
            Ok(&ok),
            Ok(&tunnel),
            Ok(false)
        )));
        let mut connecting = tunnel.clone();
        connecting.kind = TunnelKind::Connecting;
        assert!(!all_passed(&daemon_checks(
            RoutingMode::A,
            cfg.as_ref(),
            Ok(&ok),
            Ok(&connecting),
            Ok(true)
        )));
        assert!(!all_passed(&[]));
    }
}
