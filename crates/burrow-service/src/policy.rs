//! Policy compilation (mode → mesh-integration request) and verification
//! against live state.
//!
//! Verification never trusts a single source: the daemon's own report of
//! the stored/enforced mesh policy and tunnel state is combined with an
//! independent read of the kernel's policy-routing rules and of the
//! daemon's nftables chains. The rules must be exactly the expected ones:
//! extra, duplicate or shadowing entries fail. Any check that cannot be
//! performed counts as failed.

use std::net::IpAddr;

use burrow_core::mode::RoutingMode;
use ipnet::IpNet;
use serde_json::Value;

use crate::mullvad::{BoxFut, MeshConfig, MeshStatus, TunnelInfo, TunnelKind};
use crate::settings::MeshTarget;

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

/// WFP provider key of the patched VPN daemon (`burrow-vpnd`), as a `u128`
/// in `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` order. Source of truth:
/// `MullvadGuids::Provider()` in
/// `third_party/mullvadvpn-app/windows/winfw/src/winfw/mullvadguids.cpp`
/// (patch 0012 gives the fork its own GUIDs); a test keeps them in step.
pub const VPND_WFP_PROVIDER: u128 = 0x4d51_a57c_0461_4bd7_90bb_2581_3127_25a9;

/// WFP provider key of the stock Mullvad VPN app (upstream
/// `MullvadGuids::Provider()`, the value patch 0012 replaces). Filters under
/// it belong to the installed app; the Windows verifier refuses to use it.
pub const STOCK_MULLVAD_WFP_PROVIDER: u128 = 0x21e1_dab8_b9db_43c0_b343_eb93_65c7_bdd2;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{VPND_TUNNEL_ADAPTER, WindowsVerifier, adapter_check, wfp_check};
/// Priority of the daemon's `not fwmark .. lookup <tunnel table>` rule
/// (patch 0004 pins it).
pub const PRIO_TUNNEL: u64 = 32765;

/// Static inputs for compiling a mesh policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyParams {
    /// Tailnet interface.
    pub interface: String,
    /// Whose tailscaled the permits are for.
    pub target: MeshTarget,
}

/// How far the two-phase apply has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permits {
    /// Guard and routing only: no interface identity, so the daemon installs
    /// no permit. Used before tailscaled has created its interface and after
    /// it has been stopped.
    None,
    /// Permits on the interface tailscaled created (modes that have any).
    Interface,
}

/// Whether `mode` permits plaintext tailnet traffic once tailscaled runs.
/// Mode C forwarding and Mode D exit nodes are not wired yet, so they stay
/// guard-only.
pub const fn mode_has_permits(mode: RoutingMode) -> bool {
    matches!(mode, RoutingMode::A | RoutingMode::B)
}

/// Why the selected setting cannot be offered yet, if it cannot.
pub const fn unsupported_reason(
    mode: RoutingMode,
    c_direct_underlay: bool,
    target: MeshTarget,
) -> Option<&'static str> {
    if matches!(target, MeshTarget::Installed) {
        match mode {
            RoutingMode::C => {
                return Some(
                    "Mode C is not available with the installed Tailscale app as mesh target: advertising an exit node would change that app's settings, which Burrow never does. Use Mode A, or switch the mesh target to Burrow.",
                );
            }
            RoutingMode::D => {
                return Some(
                    "Mode D is not available with the installed Tailscale app as mesh target: selecting an exit node would change that app's settings, which Burrow never does. Use Mode A, or switch the mesh target to Burrow.",
                );
            }
            _ => {}
        }
    }
    match mode {
        RoutingMode::A => None,
        RoutingMode::B => Some(
            "Mode B is not supported yet: the VPN daemon cannot route the Tailscale underlay directly. Use Mode A.",
        ),
        RoutingMode::C if c_direct_underlay => {
            Some("Mode C with a direct underlay is not supported yet.")
        }
        RoutingMode::C => None,
        RoutingMode::D => Some("Mode D (tailnet exit node) is not supported yet."),
    }
}

/// The mesh-integration request for `mode`. Every mode that runs tailscaled
/// gets the guard; the underlay always stays inside the tunnel (the daemon
/// has no direct-underlay routing).
pub fn mesh_config_for(mode: RoutingMode, params: &PolicyParams, permits: Permits) -> MeshConfig {
    let interface_name = if permits == Permits::Interface && mode_has_permits(mode) {
        params.interface.clone()
    } else {
        String::new()
    };
    let nets: Vec<IpNet> = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let dns: Vec<IpAddr> = TAILNET_DNS.parse().into_iter().collect();
    MeshConfig {
        interface_name,
        tailnet_networks: nets,
        tailnet_dns_servers: dns,
        underlay_fwmark: DEFAULT_UNDERLAY_FWMARK,
        underlay_fwmask: DEFAULT_UNDERLAY_FWMASK,
        tailnet_route_table: DEFAULT_TAILNET_TABLE,
        underlay_via_tunnel: true,
        interface_luid: 0,
    }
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

    /// Interface index of network interface `name`, `None` if there is no
    /// such interface. An `Err` means "unknown" and must be treated as a
    /// failure.
    fn interface_index<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<Option<u32>, String>>;

    /// Windows LUID of network interface `name`, `None` if there is no such
    /// interface or the platform has no LUIDs. An `Err` means "unknown".
    fn interface_luid<'a>(&'a self, _name: &'a str) -> BoxFut<'a, Result<Option<u64>, String>> {
        Box::pin(async { Ok(None) })
    }
}

/// Installed-Tailscale target: the daemon-reported permit must be bound to
/// the LUID of the installed app's adapter as it is now (not merely to the
/// LUID Burrow asked for earlier).
pub fn permit_target_check(
    adapter: &str,
    reported: Result<Option<&MeshConfig>, String>,
    live_luid: Result<Option<u64>, String>,
) -> CheckResult {
    const NAME: &str = "mesh_permit_target";
    let reported = match reported {
        Err(e) => return CheckResult::fail(NAME, e),
        Ok(None) => return CheckResult::fail(NAME, "the VPN daemon reports no mesh policy"),
        Ok(Some(c)) => c,
    };
    match live_luid {
        Err(e) => CheckResult::fail(NAME, e),
        Ok(None) => CheckResult::fail(NAME, format!("no adapter named {adapter}")),
        Ok(Some(0)) => CheckResult::fail(NAME, format!("{adapter} has no LUID")),
        Ok(Some(live)) if reported.interface_name != adapter => CheckResult::fail(
            NAME,
            format!(
                "permits are for {:?}, not the installed adapter {adapter} ({live:#x})",
                reported.interface_name
            ),
        ),
        Ok(Some(live)) if reported.interface_luid != live => CheckResult::fail(
            NAME,
            format!(
                "permits target LUID {:#x}, the installed adapter {adapter} is {live:#x}",
                reported.interface_luid
            ),
        ),
        Ok(Some(live)) => CheckResult::pass(
            NAME,
            format!("permits target the installed adapter {adapter} ({live:#x})"),
        ),
    }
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
    /// The selector is inverted (`not`).
    pub invert: bool,
    /// Carries a selector or attribute not represented above (source,
    /// interface, ports, uid range, suppressor, goto, ...), so it can never
    /// equal an expected mesh rule.
    pub extra: bool,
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
        let obj = r.as_object().ok_or("`ip -j rule` entry is not an object")?;
        let priority = obj
            .get("priority")
            .and_then(Value::as_u64)
            .ok_or("`ip -j rule` entry without a priority")?;
        let text = |key: &str| match obj.get(key) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(format!("malformed {key} at priority {priority}")),
        };
        let mut extra = obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "priority"
                    | "not"
                    | "src"
                    | "dst"
                    | "dstlen"
                    | "fwmark"
                    | "fwmask"
                    | "table"
                    | "action"
                    | "type"
                    | "protocol"
            )
        });
        extra |= !matches!(text("src")?, None | Some("all"));
        // iproute2 prints `fwmark` and `fwmask` separately; `mark/mask` in
        // one string is accepted too.
        let fwmask = text("fwmask")?;
        let fwmark = match text("fwmark")? {
            None => {
                extra |= fwmask.is_some();
                None
            }
            Some(s) => {
                let (m, k) = match (s.split_once('/'), fwmask) {
                    (Some((m, k)), None) => (parse_u32(m), parse_u32(k)),
                    (None, Some(k)) => (parse_u32(s), parse_u32(k)),
                    (None, None) => (parse_u32(s), Some(u32::MAX)),
                    (Some(_), Some(_)) => (None, None),
                };
                match (m, k) {
                    (Some(m), Some(k)) => Some((m, k)),
                    _ => return Err(format!("malformed fwmark at priority {priority}")),
                }
            }
        };
        let dst = match text("dst")? {
            None | Some("all") => None,
            Some(addr) => {
                let addr: IpAddr = addr
                    .parse()
                    .map_err(|_| format!("malformed dst at priority {priority}"))?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                let len = obj
                    .get("dstlen")
                    .and_then(Value::as_u64)
                    .map_or(max, |l| l.min(255) as u8);
                Some(
                    IpNet::new(addr, len)
                        .map_err(|_| format!("malformed dstlen at priority {priority}"))?,
                )
            }
        };
        let table = text("table")?.map(str::to_owned);
        let action = match text("action")?.or(text("type")?) {
            None => None,
            Some(a @ ("unreachable" | "prohibit" | "blackhole")) => Some(a.to_owned()),
            Some(_) => {
                extra = true;
                None
            }
        };
        out.push(IpRule {
            priority,
            fwmark,
            dst,
            table,
            action,
            invert: obj.contains_key("not"),
            extra,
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

/// The tunnel routing table, read from the daemon's own
/// `not fwmark .. lookup <table>` rule.
pub fn tunnel_table(rules: &[IpRule]) -> Option<String> {
    rules
        .iter()
        .find(|r| {
            r.priority == PRIO_TUNNEL
                && r.invert
                && r.fwmark.is_some()
                && r.dst.is_none()
                && r.action.is_none()
                && !r.extra
        })
        .and_then(|r| r.table.clone())
        .filter(|t| !is_system_table(t))
}

/// One rule the mesh policy requires.
struct WantedRule {
    priority: u64,
    fwmark: Option<(u32, u32)>,
    dst: Option<IpNet>,
    /// `None`: an unreachable-style rule.
    table: Option<String>,
    missing: &'static str,
}

impl WantedRule {
    fn matches(&self, r: &IpRule) -> bool {
        !r.invert
            && !r.extra
            && r.priority == self.priority
            && r.fwmark == self.fwmark
            && r.dst == self.dst
            && match &self.table {
                Some(t) => r.action.is_none() && r.table.as_ref() == Some(t),
                None => r.action.is_some() && r.table.is_none(),
            }
    }
}

/// The kernel's own `from all lookup local` rule.
fn is_local_rule(r: &IpRule) -> bool {
    r.priority == 0
        && r.fwmark.is_none()
        && r.dst.is_none()
        && r.action.is_none()
        && !r.invert
        && !r.extra
        && matches!(r.table.as_deref(), Some("local" | "255"))
}

/// Checks the rules of one address family against `expected`. `tunnel` is the
/// table the daemon routes tunnel traffic through (see [`tunnel_table`]).
///
/// Rules are evaluated in priority order, so everything up to 5203 must be
/// exactly the local rule followed by the expected mesh rules, each once.
pub fn check_mesh_rules(
    family: &'static str,
    rules: &[IpRule],
    expected: Option<&MeshConfig>,
    is_v6: bool,
    tunnel: Option<&str>,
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
    let ahead: Vec<&IpRule> = rules
        .iter()
        .filter(|r| r.priority < PRIO_UNDERLAY)
        .collect();
    if ahead.len() > 1 || ahead.iter().any(|r| !is_local_rule(r)) {
        problems.push("unexpected rule ahead of the mesh rules");
    }
    let mark = Some((cfg.underlay_fwmark, cfg.underlay_fwmask));
    let tailnet_table = cfg.tailnet_route_table.to_string();
    let mut wanted = Vec::new();
    if cfg.underlay_via_tunnel {
        match tunnel.filter(|t| !is_system_table(t) && *t != tailnet_table) {
            Some(t) => wanted.push(WantedRule {
                priority: PRIO_UNDERLAY,
                fwmark: mark,
                dst: None,
                table: Some(t.to_owned()),
                missing: "underlay-mark → tunnel-table rule missing",
            }),
            None => problems.push("tunnel routing table unknown"),
        }
        wanted.push(WantedRule {
            priority: PRIO_UNDERLAY_BLOCK,
            fwmark: mark,
            dst: None,
            table: None,
            missing: "underlay-mark unreachable rule missing",
        });
    }
    for net in cfg
        .tailnet_networks
        .iter()
        .filter(|n| matches!(n, IpNet::V6(_)) == is_v6)
    {
        wanted.push(WantedRule {
            priority: PRIO_TAILNET,
            fwmark: None,
            dst: Some(*net),
            table: Some(tailnet_table.clone()),
            missing: "tailnet → tailnet-table rule missing",
        });
        wanted.push(WantedRule {
            priority: PRIO_TAILNET_BLOCK,
            fwmark: None,
            dst: Some(*net),
            table: None,
            missing: "tailnet unreachable rule missing",
        });
    }
    // Each installed rule may satisfy exactly one expectation.
    let mut unexpected = false;
    for rule in in_range {
        match wanted.iter().position(|w| w.matches(rule)) {
            Some(i) => {
                wanted.remove(i);
            }
            None => unexpected = true,
        }
    }
    problems.extend(wanted.iter().map(|w| w.missing));
    if unexpected {
        problems.push("unexpected or duplicate rule in the mesh priority range");
    }
    vec![if problems.is_empty() {
        CheckResult::pass(name, format!("{family}: mesh routing rules exact"))
    } else {
        problems.dedup();
        CheckResult::fail(name, format!("{family}: {}", problems.join("; ")))
    }]
}

// ---------------------------------------------------------------------------
// `nft -j list table` parsing (portable, unit-tested)
// ---------------------------------------------------------------------------

/// Which address of a packet a guard rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Src,
    Dst,
}

fn only_entry(v: &Value) -> Option<(&str, &Value)> {
    let o = v.as_object()?;
    if o.len() != 1 {
        return None;
    }
    o.iter().next().map(|(k, v)| (k.as_str(), v))
}

fn meta_key(left: &Value) -> Option<&str> {
    left.get("meta")?.get("key")?.as_str()
}

fn interface_keys(end: End) -> [&'static str; 2] {
    match end {
        End::Src => ["iif", "iifname"],
        End::Dst => ["oif", "oifname"],
    }
}

fn payload_end(v: &Value) -> Option<End> {
    let p = v.get("payload")?;
    if !matches!(p.get("protocol")?.as_str()?, "ip" | "ip6") {
        return None;
    }
    match p.get("field")?.as_str()? {
        "saddr" => Some(End::Src),
        "daddr" => Some(End::Dst),
        _ => None,
    }
}

/// `(end, network)` of an address match, in either rendering nft uses
/// (`{"prefix": ..}` or an explicit `&` mask).
fn address_match(left: &Value, right: &Value) -> Option<(End, IpNet)> {
    if let Some(end) = payload_end(left) {
        let p = right.get("prefix")?;
        let addr: IpAddr = p.get("addr")?.as_str()?.parse().ok()?;
        let len = u8::try_from(p.get("len")?.as_u64()?).ok()?;
        return Some((end, IpNet::new(addr, len).ok()?));
    }
    let and = left.get("&")?.as_array()?;
    let [payload, mask] = and.as_slice() else {
        return None;
    };
    let end = payload_end(payload)?;
    let mask: IpAddr = mask.as_str()?.parse().ok()?;
    let addr: IpAddr = right.as_str()?.parse().ok()?;
    let net = IpNet::with_netmask(addr, mask).ok()?;
    Some((end, net))
}

/// Parses a rule that does nothing but block one tailnet network, on every
/// interface except `exempt`. Anything narrower or broader is `None`.
fn parse_guard_rule(exprs: &[Value], exempt: Option<&str>) -> Option<(End, IpNet)> {
    let mut address = None;
    let mut exempted = None;
    let mut blocks = false;
    for e in exprs {
        if blocks {
            return None;
        }
        let (kind, body) = only_entry(e)?;
        match kind {
            "counter" => {}
            "drop" | "reject" => blocks = true,
            "match" => {
                let op = body.get("op")?.as_str()?;
                let left = body.get("left")?;
                let right = body.get("right")?;
                match meta_key(left) {
                    Some("nfproto") if op == "==" => {}
                    Some(key) if op == "!=" && exempted.is_none() => {
                        exempted = Some((key, right.as_str()?));
                    }
                    Some(_) => return None,
                    None if op == "==" && address.is_none() => {
                        address = Some(address_match(left, right)?);
                    }
                    None => return None,
                }
            }
            _ => return None,
        }
    }
    let (end, net) = address?;
    let exempt_ok = match (exempted, exempt) {
        (None, None) => true,
        (Some((key, name)), Some(want)) => interface_keys(end).contains(&key) && name == want,
        _ => false,
    };
    (blocks && exempt_ok).then_some((end, net))
}

/// `iif lo accept` / `oif lo accept`, the only rule allowed before the guard.
fn is_loopback_accept(exprs: &[Value]) -> bool {
    let mut lo = false;
    let mut accepts = false;
    for e in exprs {
        match only_entry(e) {
            Some(("counter", _)) => {}
            Some(("accept", _)) => accepts = true,
            Some(("match", m))
                if !lo
                    && m.get("op").and_then(Value::as_str) == Some("==")
                    && m.get("right").and_then(Value::as_str) == Some("lo")
                    && m.get("left")
                        .and_then(meta_key)
                        .is_some_and(|k| matches!(k, "iif" | "iifname" | "oif" | "oifname")) =>
            {
                lo = true;
            }
            _ => return false,
        }
    }
    lo && accepts
}

/// Checks `nft -j list table inet burrow_vpnd`: the three filter chains are
/// hooked with policy drop and, when a mesh policy is expected, begin with
/// its complete guard (only loopback may precede it), so no accept or jump can
/// shadow it.
pub fn check_firewall(json: &[u8], expected: Option<&MeshConfig>) -> Result<(), String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| "unparsable `nft -j` output")?;
    let items = v
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or("`nft -j` output has no nftables array")?;
    let ours = |o: &Value| {
        o.get("family").and_then(Value::as_str) == Some("inet")
            && o.get("table").and_then(Value::as_str) == Some(DAEMON_NFT_TABLE)
    };
    let field = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).map(str::to_owned);
    // A dormant table keeps its chains and rules but filters nothing. The
    // daemon sets no table flags, so any flag fails.
    if items.iter().filter_map(|i| i.get("table")).any(|t| {
        t.get("family").and_then(Value::as_str) == Some("inet")
            && t.get("name").and_then(Value::as_str) == Some(DAEMON_NFT_TABLE)
            && t.get("flags").is_some()
    }) {
        return Err("the firewall table is dormant or carries unexpected flags".into());
    }
    let chains: [(&str, &[End]); 3] = [
        ("input", &[End::Src]),
        ("output", &[End::Dst]),
        ("forward", &[End::Dst, End::Src]),
    ];
    let exempt = expected
        .map(|c| c.interface_name.as_str())
        .filter(|n| !n.is_empty());
    for (chain, ends) in chains {
        let base = items
            .iter()
            .filter_map(|i| i.get("chain"))
            .find(|c| ours(c) && field(c, "name").as_deref() == Some(chain))
            .ok_or_else(|| format!("chain {chain} is missing"))?;
        if field(base, "type").as_deref() != Some("filter")
            || field(base, "hook").as_deref() != Some(chain)
        {
            return Err(format!("chain {chain} is not hooked as a filter"));
        }
        if field(base, "policy").as_deref() != Some("drop") {
            return Err(format!("chain {chain} does not drop by default"));
        }
        let Some(cfg) = expected else {
            continue;
        };
        let mut wanted: Vec<(End, IpNet)> = cfg
            .tailnet_networks
            .iter()
            .flat_map(|net| ends.iter().map(|end| (*end, *net)))
            .collect();
        for rule in items
            .iter()
            .filter_map(|i| i.get("rule"))
            .filter(|r| ours(r) && field(r, "chain").as_deref() == Some(chain))
        {
            if wanted.is_empty() {
                break;
            }
            let exprs = rule
                .get("expr")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("unreadable rule in chain {chain}"))?;
            if is_loopback_accept(exprs) {
                continue;
            }
            match parse_guard_rule(exprs, exempt).and_then(|g| wanted.iter().position(|w| *w == g))
            {
                Some(i) => {
                    wanted.remove(i);
                }
                None => break,
            }
        }
        if !wanted.is_empty() {
            return Err(format!(
                "tailnet guard in chain {chain} is missing, altered or shadowed"
            ));
        }
    }
    Ok(())
}

/// Linux live verifier: `ip -j rule show` (v4/v6) and
/// `nft -j list table`. Read-only commands.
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

/// Reads `<sys_net>/<name>/ifindex`.
#[cfg(target_os = "linux")]
fn read_ifindex(sys_net: &std::path::Path, name: &str) -> Result<Option<u32>, String> {
    if !crate::config::valid_ifname(name) {
        return Err("invalid interface name".into());
    }
    // Without sysfs "not found" would wrongly mean "no such interface".
    if !sys_net.join("lo").exists() {
        return Err(format!("{} is not readable", sys_net.display()));
    }
    match std::fs::read_to_string(sys_net.join(name).join("ifindex")) {
        Ok(s) => s
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| format!("malformed ifindex of {name}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("ifindex of {name}: {}", e.kind())),
    }
}

#[cfg(target_os = "linux")]
impl LiveVerifier for SystemVerifier {
    fn interface_index<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<Option<u32>, String>> {
        Box::pin(async move { read_ifindex(std::path::Path::new("/sys/class/net"), name) })
    }

    fn check(
        &self,
        mode: RoutingMode,
        expected: Option<MeshConfig>,
    ) -> BoxFut<'_, Vec<CheckResult>> {
        Box::pin(async move {
            let mut out = Vec::new();
            // IPv4 first: its tunnel rule names the table for both families.
            let mut tunnel = None;
            for (fam, flag, v6) in [("IPv4", "-4", false), ("IPv6", "-6", true)] {
                match capture("ip", &["-j", flag, "rule", "show"])
                    .await
                    .and_then(|o| parse_ip_rules(&o))
                {
                    Ok(rules) => {
                        if !v6 {
                            tunnel = tunnel_table(&rules);
                        }
                        out.extend(check_mesh_rules(
                            fam,
                            &rules,
                            expected.as_ref(),
                            v6,
                            tunnel.as_deref(),
                        ));
                    }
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
                    match capture("nft", &["-j", "list", "table", "inet", DAEMON_NFT_TABLE])
                        .await
                        .and_then(|o| check_firewall(&o, expected.as_ref()))
                    {
                        Ok(()) => CheckResult::pass("firewall_table", "VPN daemon firewall intact"),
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

    /// Parses `MullvadGuids::Provider()` out of the fork's `mullvadguids.cpp`.
    fn provider_guid_in(cpp: &str) -> Option<u128> {
        let start = cpp.find("MullvadGuids::Provider()")?;
        let body = &cpp[start..];
        let body = &body[..body.find("return g;")?];
        let nums: Vec<u128> = body
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter_map(|t| t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")))
            .map(|h| u128::from_str_radix(h, 16).ok())
            .collect::<Option<_>>()?;
        let [d1, d2, d3, rest @ ..] = nums.as_slice() else {
            return None;
        };
        if rest.len() != 8 || *d1 > 0xffff_ffff || *d2 > 0xffff || *d3 > 0xffff {
            return None;
        }
        let mut v = (d1 << 96) | (d2 << 80) | (d3 << 64);
        for (i, b) in rest.iter().enumerate() {
            if *b > 0xff {
                return None;
            }
            v |= b << (56 - 8 * i);
        }
        Some(v)
    }

    #[test]
    fn wfp_provider_matches_the_fork() {
        const CPP: &str = include_str!(
            "../../../third_party/mullvadvpn-app/windows/winfw/src/winfw/mullvadguids.cpp"
        );
        assert_eq!(
            provider_guid_in(CPP),
            Some(VPND_WFP_PROVIDER),
            "update VPND_WFP_PROVIDER from mullvadguids.cpp"
        );
        let sample = "const GUID &MullvadGuids::Provider()
{
	static const GUID g =
	{
		0x01234567,
		0x89ab,
		0xcdef,
		{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef }
	};

	return g;
}";
        assert_eq!(
            provider_guid_in(sample),
            Some(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef)
        );
        assert_eq!(provider_guid_in("nothing here"), None);
        assert_ne!(VPND_WFP_PROVIDER, STOCK_MULLVAD_WFP_PROVIDER);
    }

    fn params() -> PolicyParams {
        PolicyParams {
            interface: "tailscale0".into(),
            target: MeshTarget::Burrow,
        }
    }

    const TUNNEL: Option<&str> = Some("1836018789");

    const RULES_V4_A: &str = r#"[
      {"priority":0,"src":"all","table":"local"},
      {"priority":5200,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"1836018789"},
      {"priority":5201,"src":"all","fwmark":"0x80000/0xff0000","action":"unreachable"},
      {"priority":5202,"src":"all","dst":"100.64.0.0","dstlen":10,"table":"52"},
      {"priority":5203,"src":"all","dst":"100.64.0.0","dstlen":10,"action":"unreachable"},
      {"priority":5210,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"main"},
      {"priority":32764,"src":"all","table":"main","suppress_prefixlen":0},
      {"priority":32765,"not":null,"src":"all","fwmark":"0x6d6f6c65","table":"1836018789"},
      {"priority":32766,"src":"all","table":"main"}
    ]"#;

    fn check_v4(v: &[Value]) -> Vec<CheckResult> {
        let rules = parse_ip_rules(&serde_json::to_vec(v).unwrap()).unwrap();
        let tunnel = tunnel_table(&rules);
        check_mesh_rules("IPv4", &rules, cfg_a().as_ref(), false, tunnel.as_deref())
    }

    fn base_rules() -> Vec<Value> {
        serde_json::from_str(RULES_V4_A).unwrap()
    }

    /// One fake rule per kind of mismatch; each must fail verification.
    #[test]
    fn altered_rule_lists_fail() {
        assert!(all_passed(&check_v4(&base_rules())));
        let json = |s: &str| serde_json::from_str::<Value>(s).unwrap();
        let added = [
            // shadowing rules ahead of the mesh range
            r#"{"priority":100,"src":"all","table":"main"}"#,
            r#"{"priority":0,"src":"all","table":"main"}"#,
            r#"{"priority":5199,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"main"}"#,
            // extra and duplicate rules inside the range
            r#"{"priority":5200,"src":"all","table":"main"}"#,
            r#"{"priority":5202,"src":"all","dst":"100.64.0.0","dstlen":10,"table":"52"}"#,
            r#"{"priority":5201,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","action":"unreachable"}"#,
        ];
        for rule in added {
            let mut v = base_rules();
            v.insert(1, json(rule));
            assert!(!all_passed(&check_v4(&v)), "{rule}");
        }
        // altered selectors, tables and actions on an expected rule
        let altered = [
            (5200, "src", r#""10.0.0.1""#),
            (5200, "iif", r#""eth0""#),
            (5200, "not", "null"),
            (5200, "table", r#""999""#),
            (5200, "fwmask", r#""0xffffffff""#),
            (5202, "table", r#""53""#),
            (5202, "dstlen", "11"),
            (5203, "action", r#""goto""#),
            (5201, "uid_start", "0"),
        ];
        for (priority, key, value) in altered {
            let mut v = base_rules();
            for r in &mut v {
                if r["priority"] == priority {
                    r[key] = json(value);
                }
            }
            assert!(!all_passed(&check_v4(&v)), "{priority} {key}={value}");
        }
        // without the daemon's tunnel rule the table cannot be confirmed
        let mut v = base_rules();
        v.retain(|r| r["priority"] != 32765);
        assert!(!all_passed(&check_v4(&v)));
        assert!(parse_ip_rules(br#"[{"src":"all","table":"main"}]"#).is_err());
    }

    fn cfg_a() -> Option<MeshConfig> {
        Some(mesh_config_for(
            RoutingMode::A,
            &params(),
            Permits::Interface,
        ))
    }

    #[test]
    fn mesh_config_per_mode() {
        for mode in RoutingMode::ALL {
            // Phase one never names an interface (no permits), but always
            // carries the guard networks and keeps the underlay shielded.
            let guard = mesh_config_for(mode, &params(), Permits::None);
            assert_eq!(guard.interface_name, "", "{mode}");
            assert_eq!(guard.tailnet_networks.len(), 2, "{mode}");
            assert!(guard.underlay_via_tunnel, "{mode}");
            let full = mesh_config_for(mode, &params(), Permits::Interface);
            assert_eq!(
                full.interface_name.is_empty(),
                !mode_has_permits(mode),
                "{mode}"
            );
            assert!(full.underlay_via_tunnel, "{mode}");
        }
        assert!(!mode_has_permits(RoutingMode::C));
        assert!(!mode_has_permits(RoutingMode::D));
    }

    #[test]
    fn unwired_settings_are_unsupported() {
        assert!(unsupported_reason(RoutingMode::A, false, MeshTarget::Burrow).is_none());
        assert!(unsupported_reason(RoutingMode::C, false, MeshTarget::Burrow).is_none());
        assert!(unsupported_reason(RoutingMode::B, false, MeshTarget::Burrow).is_some());
        assert!(unsupported_reason(RoutingMode::C, true, MeshTarget::Burrow).is_some());
        assert!(unsupported_reason(RoutingMode::D, false, MeshTarget::Burrow).is_some());
    }

    #[test]
    fn permit_target_must_be_the_live_installed_adapter() {
        let mut c = mesh_config_for(RoutingMode::A, &params(), Permits::Interface);
        c.interface_name = "Tailscale".into();
        c.interface_luid = 0x42;
        let ok = permit_target_check("Tailscale", Ok(Some(&c)), Ok(Some(0x42)));
        assert!(ok.passed, "{ok:?}");
        // Adapter re-created with a new LUID: the stored permit is stale.
        assert!(!permit_target_check("Tailscale", Ok(Some(&c)), Ok(Some(0x43))).passed);
        assert!(!permit_target_check("Tailscale", Ok(Some(&c)), Ok(None)).passed);
        assert!(!permit_target_check("Tailscale", Ok(Some(&c)), Ok(Some(0))).passed);
        assert!(!permit_target_check("Tailscale", Ok(Some(&c)), Err("x".into())).passed);
        assert!(!permit_target_check("Tailscale", Ok(None), Ok(Some(0x42))).passed);
        assert!(!permit_target_check("Tailscale", Err("x".into()), Ok(Some(0x42))).passed);
        let mut other = c.clone();
        other.interface_name = "BurrowTailnet".into();
        assert!(!permit_target_check("Tailscale", Ok(Some(&other)), Ok(Some(0x42))).passed);
    }

    #[test]
    fn installed_target_refuses_modes_that_change_its_prefs() {
        let t = MeshTarget::Installed;
        assert!(unsupported_reason(RoutingMode::A, false, t).is_none());
        for m in [RoutingMode::C, RoutingMode::D] {
            let why = unsupported_reason(m, false, t).expect("refused");
            assert!(why.contains("installed Tailscale"), "{why}");
        }
        assert!(unsupported_reason(RoutingMode::B, false, t).is_some());
    }

    #[test]
    fn mode_a_rules_pass() {
        let rules = parse_ip_rules(RULES_V4_A.as_bytes()).unwrap();
        let cfg = cfg_a();
        let r = check_mesh_rules("IPv4", &rules, cfg.as_ref(), false, TUNNEL);
        assert!(all_passed(&r), "{r:?}");
    }

    #[test]
    fn mode_a_missing_underlay_rule_fails() {
        let mut v: Vec<Value> = serde_json::from_str(RULES_V4_A).unwrap();
        v.retain(|r| r["priority"] != 5200);
        let rules = parse_ip_rules(&serde_json::to_vec(&v).unwrap()).unwrap();
        let cfg = cfg_a();
        let r = check_mesh_rules("IPv4", &rules, cfg.as_ref(), false, TUNNEL);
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
            false,
            TUNNEL
        )));
    }

    #[test]
    fn stale_rules_fail_when_mesh_disabled() {
        let rules = parse_ip_rules(RULES_V4_A.as_bytes()).unwrap();
        assert!(!all_passed(&check_mesh_rules(
            "IPv4", &rules, None, false, None
        )));
        let clean = parse_ip_rules(br#"[{"priority":0,"src":"all","table":"local"}]"#).unwrap();
        assert!(all_passed(&check_mesh_rules(
            "IPv4", &clean, None, false, None
        )));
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
        let cfg = cfg_a();
        assert!(all_passed(&check_mesh_rules(
            "IPv6",
            &rules,
            cfg.as_ref(),
            true,
            TUNNEL
        )));
    }

    #[test]
    fn malformed_rule_output_fails() {
        assert!(parse_ip_rules(b"garbage").is_err());
        assert!(parse_ip_rules(br#"{"x":1}"#).is_err());
        assert!(parse_ip_rules(br#"[{"priority":5200,"fwmark":"0xZZ"}]"#).is_err());
    }

    /// `nft -j` output in the shape the patched daemon's rules produce.
    fn nft_ruleset(exempt: Option<&str>) -> Vec<Value> {
        use serde_json::json;
        let chain = |name: &str| {
            json!({"chain": {"family": "inet", "table": DAEMON_NFT_TABLE, "name": name,
                "type": "filter", "hook": name, "prio": 0, "policy": "drop"}})
        };
        let rule = |chain: &str, expr: Vec<Value>| {
            json!({"rule": {"family": "inet", "table": DAEMON_NFT_TABLE, "chain": chain,
                "expr": expr}})
        };
        let lo = |chain: &str, key: &str| {
            rule(
                chain,
                vec![
                    json!({"match": {"op": "==", "left": {"meta": {"key": key}}, "right": "lo"}}),
                    json!({"accept": null}),
                ],
            )
        };
        let guard = |chain: &str, field: &str, proto: &str, addr: &str, len: u8| {
            let mut e = Vec::new();
            if let Some(name) = exempt {
                let key = if field == "saddr" { "iif" } else { "oif" };
                e.push(
                    json!({"match": {"op": "!=", "left": {"meta": {"key": key}}, "right": name}}),
                );
            }
            e.push(json!({"match": {"op": "==",
                "left": {"payload": {"protocol": proto, "field": field}},
                "right": {"prefix": {"addr": addr, "len": len}}}}));
            e.push(if field == "saddr" {
                json!({"drop": null})
            } else {
                json!({"reject": {"type": "icmpx", "expr": "admin-prohibited"}})
            });
            rule(chain, e)
        };
        let mut v = vec![
            json!({"metainfo": {"json_schema_version": 1}}),
            json!({"table": {"family": "inet", "name": DAEMON_NFT_TABLE}}),
            chain("input"),
            chain("output"),
            chain("forward"),
            lo("input", "iif"),
            lo("output", "oif"),
        ];
        for (proto, addr, len) in [("ip", "100.64.0.0", 10), ("ip6", "fd7a:115c:a1e0::", 48)] {
            v.push(guard("output", "daddr", proto, addr, len));
            v.push(guard("forward", "daddr", proto, addr, len));
            v.push(guard("input", "saddr", proto, addr, len));
            v.push(guard("forward", "saddr", proto, addr, len));
        }
        v.push(rule("output", vec![json!({"accept": null})]));
        v
    }

    fn firewall(v: &[Value], cfg: Option<&MeshConfig>) -> Result<(), String> {
        let doc = serde_json::json!({ "nftables": v });
        check_firewall(&serde_json::to_vec(&doc).unwrap(), cfg)
    }

    #[test]
    fn firewall_guard_and_chains() {
        let guard = mesh_config_for(RoutingMode::A, &params(), Permits::None);
        let full = cfg_a().unwrap();
        assert_eq!(firewall(&nft_ruleset(None), Some(&guard)), Ok(()));
        assert_eq!(
            firewall(&nft_ruleset(Some("tailscale0")), Some(&full)),
            Ok(())
        );
        assert_eq!(firewall(&nft_ruleset(None), None), Ok(()));
        // The exemption must be exactly the permitted interface.
        assert!(firewall(&nft_ruleset(Some("eth0")), Some(&full)).is_err());
        assert!(firewall(&nft_ruleset(Some("tailscale0")), Some(&guard)).is_err());
        assert!(firewall(&nft_ruleset(None), Some(&full)).is_err());
        assert!(firewall(&[], Some(&guard)).is_err());
        assert!(check_firewall(b"[]", None).is_err());
        assert!(check_firewall(b"junk", None).is_err());
    }

    #[test]
    fn altered_firewall_fails() {
        use serde_json::json;
        let guard = mesh_config_for(RoutingMode::A, &params(), Permits::None);
        let base = nft_ruleset(None);
        let fails = |v: Vec<Value>| assert!(firewall(&v, Some(&guard)).is_err(), "{v:?}");
        for (key, value) in [
            ("policy", "accept"),
            ("hook", "prerouting"),
            ("type", "nat"),
        ] {
            let mut v = base.clone();
            v[3]["chain"][key] = json!(value);
            fails(v);
        }
        // dormant table: everything present, nothing filtered
        let mut v = base.clone();
        v[1]["table"]["flags"] = json!("dormant");
        fails(v);
        // missing chain
        let mut v = base.clone();
        v.remove(4);
        fails(v);
        // shadowing accept, or a jump, ahead of the guard
        for verdict in [json!({"accept": null}), json!({"jump": {"target": "x"}})] {
            let mut v = base.clone();
            v.insert(
                7,
                json!({"rule": {"family": "inet", "table": DAEMON_NFT_TABLE,
                    "chain": "output", "expr": [verdict]}}),
            );
            fails(v);
        }
        // removed, narrowed and non-blocking guard rules
        let mut v = base.clone();
        v.remove(7);
        fails(v);
        let mut v = base.clone();
        v[7]["rule"]["expr"].as_array_mut().unwrap().insert(
            0,
            json!({"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 1000}}),
        );
        fails(v);
        let mut v = base.clone();
        v[7]["rule"]["expr"][1] = json!({"accept": null});
        fails(v);
        let mut v = base.clone();
        v[7]["rule"]["expr"][0]["match"]["right"]["prefix"]["len"] = json!(11);
        fails(v);
    }

    #[test]
    fn firewall_accepts_explicit_mask_rendering() {
        use serde_json::json;
        let guard = mesh_config_for(RoutingMode::A, &params(), Permits::None);
        let mut v = nft_ruleset(None);
        v[7]["rule"]["expr"][0] = json!({"match": {"op": "==",
            "left": {"&": [{"payload": {"protocol": "ip", "field": "daddr"}}, "255.192.0.0"]},
            "right": "100.64.0.0"}});
        assert_eq!(firewall(&v, Some(&guard)), Ok(()));
    }

    #[test]
    fn daemon_checks_fail_closed() {
        let cfg = cfg_a();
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
