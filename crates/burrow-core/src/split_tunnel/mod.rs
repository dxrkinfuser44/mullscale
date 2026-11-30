//! Split-tunnel rules: validation, canonical ids, conflict detection and
//! deterministic evaluation. Normative description:
//! `docs/design/split-tunnel.md`.
//!
//! # Semantics (summary)
//!
//! Evaluation of a flow `(executable?, destination)` in a mode that uses the
//! Mullvad tunnel (A/B/C), in strict order:
//!
//! 1. **Not active** → `Blocked` (fail closed while transitioning/blocked).
//! 2. **Tailnet destination** while tailscaled runs → `Tailnet`.
//! 3. **Protected component** (burrow-service, VPN daemon, tailscaled, ...)
//!    → never subject to user rules; system routing applies
//!    (tailscaled underlay: tunnel in A, direct in B).
//! 4. **Include** rule matches → `MullvadTunnel` (include always beats
//!    exclude, regardless of specificity).
//! 5. **Exclude** rule matches (and is not suspended) → `Direct`.
//! 6. Otherwise → `MullvadTunnel`.
//!
//! A rule matches when *every* selector it has matches (executable AND
//! CIDR). A flow with unknown origin only matches CIDR-only rules.

pub mod cidr;
pub mod identity;
pub mod path;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use cidr::CidrSelector;
pub use identity::{
    ExecutableIdentity, FileId, IdentityError, IdentityEvent, IdentityObservation, IdentityTracker,
    PolicyEffect, SuspendCause,
};
pub use path::{ExecutablePath, PathFlavor};

use crate::mode::RoutingMode;
use crate::text::is_invisible_or_control;

/// Maximum number of rules in a set.
pub const MAX_RULES: usize = 512;
/// Maximum label length in characters.
pub const LABEL_MAX_CHARS: usize = 128;

/// Rule validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// No selector given.
    #[error("a rule needs an executable and/or a CIDR selector")]
    EmptySelector,
    /// Empty path.
    #[error("executable path is empty")]
    EmptyPath,
    /// Path too long.
    #[error("executable path is too long")]
    PathTooLong,
    /// Relative or drive-relative path.
    #[error("executable path must be absolute")]
    PathNotAbsolute,
    /// Path denotes a directory/root.
    #[error("executable path must name a file")]
    PathNotAFile,
    /// `.` or `..` component.
    #[error("executable path must not contain '.' or '..' components")]
    PathTraversal,
    /// `//` or `\\` inside the path.
    #[error("executable path contains an empty component")]
    PathEmptyComponent,
    /// Glob/env-expansion metacharacters.
    #[error("executable path must not contain wildcards or expansion characters")]
    PathWildcardOrExpansion,
    /// Control/invisible chars, ADS, confusable separators.
    #[error("executable path contains invalid characters")]
    PathInvalidCharacters,
    /// 8.3 short names, trailing dots/spaces, `~` prefixes.
    #[error("executable path is an ambiguous alias (short name, trailing dot/space or '~')")]
    PathAmbiguousAlias,
    /// UNC/device/verbatim path.
    #[error("UNC, device and verbatim paths are not allowed")]
    PathUncOrDevice,
    /// Windows reserved device name.
    #[error("executable path uses a reserved device name")]
    PathReservedName,
    /// Not an `.exe` (Windows).
    #[error("executable path must name an .exe file")]
    PathNotExecutable,
    /// Empty CIDR.
    #[error("CIDR is empty")]
    EmptyCidr,
    /// Unparseable CIDR.
    #[error("malformed IP address/CIDR {0:?}")]
    MalformedCidr(String),
    /// Host bits set.
    #[error("CIDR {given} has host bits set; did you mean {canonical}?")]
    NonCanonicalCidr {
        /// Input.
        given: String,
        /// Canonical network.
        canonical: String,
    },
    /// IPv4-mapped IPv6.
    #[error("IPv4-mapped IPv6 network {0} is ambiguous; use the IPv4 form")]
    Ipv4MappedCidr(String),
    /// Exclusion prefix too short.
    #[error("exclusion {cidr} is overbroad; prefix must be at least /{min_prefix}")]
    OverbroadExclusion {
        /// Network.
        cidr: String,
        /// Minimum prefix length.
        min_prefix: u8,
    },
    /// Exclusion overlaps a reserved range.
    #[error("exclusion {cidr} overlaps reserved range {reserved} ({reason})")]
    ReservedRange {
        /// Network.
        cidr: String,
        /// Reserved range.
        reserved: String,
        /// Why it is reserved.
        reason: &'static str,
    },
    /// Selector names a protected component.
    #[error("{0} is a protected component and cannot be used in split-tunnel rules")]
    ProtectedComponent(String),
    /// Label invalid.
    #[error("label is too long or contains control/invisible characters")]
    InvalidLabel,
}

/// What a rule does with matching traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RuleAction {
    /// Bypass the Mullvad tunnel (exit directly).
    Exclude,
    /// Force through the Mullvad tunnel; wins over any exclusion.
    Include,
}

impl RuleAction {
    const fn tag(self) -> &'static str {
        match self {
            RuleAction::Exclude => "exclude",
            RuleAction::Include => "include",
        }
    }
}

/// Canonical, content-derived rule id: `st-` + 32 hex chars (first 128 bits
/// of SHA-256 over the canonical key). Equal rules always get equal ids;
/// differently-spelled but equivalent inputs (Windows case, `/` vs `\`,
/// bare address vs `/32`) canonicalize to the same id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(String);

impl RuleId {
    /// Derives the id from a canonical key.
    pub fn from_canonical_key(key: &str) -> Self {
        let digest = Sha256::digest(key.as_bytes());
        let mut s = String::with_capacity(35);
        s.push_str("st-");
        for b in &digest[..16] {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Self(s)
    }

    /// Parses an id received over IPC (format check only).
    pub fn parse(s: &str) -> Option<Self> {
        let hex = s.strip_prefix("st-")?;
        (hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(s.to_owned()))
    }

    /// The id text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Components that user rules may never reference. Matching is by file name
/// (case-insensitive, `.exe` stripped) on every platform *and* by exact
/// canonical path, so a copy or rename into another directory is also
/// refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedComponents {
    names: BTreeSet<String>,
    paths: BTreeSet<ExecutablePath>,
    #[serde(skip)]
    tailscaled_paths: BTreeSet<ExecutablePath>,
}

/// Default protected executable names (stems, lowercase).
pub const DEFAULT_PROTECTED_NAMES: &[&str] = &[
    // Burrow itself.
    "burrow-service",
    "burrow",
    "burrow-ui",
    // The patched VPN daemon and its helpers (upstream and Burrow-renamed).
    "mullvad-daemon",
    "mullvad",
    "mullvad-setup",
    "burrow-vpn-daemon",
    "burrow-daemon",
    // Tailnet daemon and CLI.
    "tailscaled",
    "tailscale",
    "tailscale-ipn",
];

impl Default for ProtectedComponents {
    fn default() -> Self {
        Self {
            names: DEFAULT_PROTECTED_NAMES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            paths: BTreeSet::new(),
            tailscaled_paths: BTreeSet::new(),
        }
    }
}

impl ProtectedComponents {
    /// Adds an installed path (e.g. the resolved tailscaled binary).
    pub fn with_path(mut self, path: ExecutablePath) -> Self {
        self.names.insert(path.protected_match_key());
        self.paths.insert(path);
        self
    }

    /// Adds the installed Tailscale daemon path so its mode-specific egress
    /// policy also applies when the binary has a nonstandard filename.
    pub fn with_tailscaled_path(mut self, path: ExecutablePath) -> Self {
        self.names.insert(path.protected_match_key());
        self.paths.insert(path.clone());
        self.tailscaled_paths.insert(path);
        self
    }

    /// Whether `path` is protected.
    pub fn is_protected(&self, path: &ExecutablePath) -> bool {
        self.paths.contains(path) || self.names.contains(&path.protected_match_key())
    }

    /// Whether `path` is the tailnet daemon (by name or registered path).
    pub fn is_tailscaled(&self, path: &ExecutablePath) -> bool {
        path.protected_match_key() == "tailscaled" || self.tailscaled_paths.contains(path)
    }
}

/// Unvalidated rule input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDraft {
    /// Action.
    pub action: RuleAction,
    /// Executable path and its flavor.
    pub executable: Option<(String, PathFlavor)>,
    /// IP/CIDR.
    pub cidr: Option<String>,
    /// Free-form label (not part of the identity).
    pub label: String,
}

/// Validated selector: at least one of the two is present.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Selector {
    executable: Option<ExecutablePath>,
    cidr: Option<CidrSelector>,
}

impl Selector {
    /// Executable selector.
    pub fn executable(&self) -> Option<&ExecutablePath> {
        self.executable.as_ref()
    }

    /// CIDR selector.
    pub fn cidr(&self) -> Option<&CidrSelector> {
        self.cidr.as_ref()
    }

    /// Whether every flow matched by `other` is matched by `self`.
    pub fn covers(&self, other: &Selector) -> bool {
        let exe_ok = match (&self.executable, &other.executable) {
            (None, _) => true,
            (Some(a), Some(b)) => a == b,
            (Some(_), None) => false,
        };
        let cidr_ok = match (&self.cidr, &other.cidr) {
            (None, _) => true,
            (Some(a), Some(b)) => a.contains(b),
            (Some(_), None) => false,
        };
        exe_ok && cidr_ok
    }

    /// Whether some flow is matched by both selectors.
    pub fn intersects(&self, other: &Selector) -> bool {
        let exe_ok = match (&self.executable, &other.executable) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        let cidr_ok = match (&self.cidr, &other.cidr) {
            (Some(a), Some(b)) => a.overlaps(b),
            _ => true,
        };
        exe_ok && cidr_ok
    }

    /// Whether the flow matches.
    pub fn matches(&self, flow: &Flow) -> bool {
        let exe_ok = match (&self.executable, &flow.executable) {
            (None, _) => true,
            (Some(a), Some(b)) => a == b,
            (Some(_), None) => false,
        };
        let cidr_ok = self
            .cidr
            .as_ref()
            .is_none_or(|c| c.contains_addr(&flow.destination));
        exe_ok && cidr_ok
    }

    fn canonical_key(&self) -> String {
        let exe = self.executable.as_ref().map_or_else(
            || "-".to_owned(),
            |p| {
                // Length-prefixed so no path content can forge separators.
                format!(
                    "{}:{}:{}",
                    p.flavor().tag(),
                    p.canonical().len(),
                    p.canonical()
                )
            },
        );
        let cidr = self
            .cidr
            .as_ref()
            .map_or_else(|| "-".to_owned(), |c| c.to_string());
        format!("exe={exe};cidr={cidr}")
    }
}

/// A validated split-tunnel rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnelRule {
    id: RuleId,
    action: RuleAction,
    selector: Selector,
    label: String,
}

impl SplitTunnelRule {
    /// Validates a draft.
    pub fn validate(draft: &RuleDraft, protected: &ProtectedComponents) -> Result<Self, RuleError> {
        let executable = draft
            .executable
            .as_ref()
            .map(|(p, f)| ExecutablePath::parse(p, *f))
            .transpose()?;
        let cidr = draft.cidr.as_deref().map(CidrSelector::parse).transpose()?;
        if executable.is_none() && cidr.is_none() {
            return Err(RuleError::EmptySelector);
        }
        if let Some(p) = &executable
            && protected.is_protected(p)
        {
            return Err(RuleError::ProtectedComponent(p.display_path().to_owned()));
        }
        if draft.action == RuleAction::Exclude
            && let Some(c) = &cidr
        {
            c.check_exclusion()?;
        }
        let label = draft.label.trim();
        if label.chars().count() > LABEL_MAX_CHARS || label.chars().any(is_invisible_or_control) {
            return Err(RuleError::InvalidLabel);
        }
        let selector = Selector { executable, cidr };
        let id = RuleId::from_canonical_key(&format!(
            "v1;{};{}",
            draft.action.tag(),
            selector.canonical_key()
        ));
        Ok(Self {
            id,
            action: draft.action,
            selector,
            label: label.to_owned(),
        })
    }

    /// Canonical id.
    pub fn id(&self) -> &RuleId {
        &self.id
    }
    /// Action.
    pub fn action(&self) -> RuleAction {
        self.action
    }
    /// Selector.
    pub fn selector(&self) -> &Selector {
        &self.selector
    }
    /// Label.
    pub fn label(&self) -> &str {
        &self.label
    }
    /// Whether the rule needs identity tracking (executable exclusions).
    pub fn needs_identity_binding(&self) -> bool {
        self.action == RuleAction::Exclude && self.selector.executable.is_some()
    }
}

/// Finding severity. Any `Error` makes a rule set invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    /// Informational.
    Info,
    /// Accepted but probably unintended.
    Warning,
    /// Rejected.
    Error,
}

/// Kind of finding produced by [`analyze`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingKind {
    /// Same canonical rule twice.
    Duplicate,
    /// Identical selector both included and excluded.
    Contradiction,
    /// An exclusion entirely covered by an include: it can never apply.
    ShadowedExclusion,
    /// An exclusion partially overlapped by an include (include wins there).
    PartialOverride,
    /// A rule entirely covered by another rule with the same action.
    Redundant,
    /// More than [`MAX_RULES`] rules.
    TooManyRules,
}

impl FindingKind {
    /// Severity of the kind.
    pub const fn severity(self) -> Severity {
        match self {
            FindingKind::Duplicate
            | FindingKind::Contradiction
            | FindingKind::ShadowedExclusion
            | FindingKind::TooManyRules => Severity::Error,
            FindingKind::Redundant => Severity::Warning,
            FindingKind::PartialOverride => Severity::Info,
        }
    }

    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            FindingKind::Duplicate => "duplicate",
            FindingKind::Contradiction => "contradiction",
            FindingKind::ShadowedExclusion => "shadowed_exclusion",
            FindingKind::PartialOverride => "partial_override",
            FindingKind::Redundant => "redundant",
            FindingKind::TooManyRules => "too_many_rules",
        }
    }
}

/// One analysis finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Finding {
    /// Kind.
    pub kind: FindingKind,
    /// Rules involved (sorted).
    pub rules: Vec<RuleId>,
}

impl Finding {
    /// Severity.
    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

/// Analyzes rules for duplicates, contradictions, shadowing and redundancy.
/// Output is sorted and independent of input order.
pub fn analyze(rules: &[SplitTunnelRule]) -> Vec<Finding> {
    let mut findings = BTreeSet::new();
    if rules.len() > MAX_RULES {
        findings.insert(Finding {
            kind: FindingKind::TooManyRules,
            rules: Vec::new(),
        });
    }
    let mut seen: BTreeMap<&RuleId, usize> = BTreeMap::new();
    for r in rules {
        *seen.entry(&r.id).or_default() += 1;
    }
    for (id, n) in &seen {
        if *n > 1 {
            findings.insert(Finding {
                kind: FindingKind::Duplicate,
                rules: vec![(*id).clone()],
            });
        }
    }
    let mut unique: Vec<&SplitTunnelRule> = Vec::new();
    for r in rules {
        if !unique.iter().any(|u| u.id == r.id) {
            unique.push(r);
        }
    }
    unique.sort_by(|a, b| a.id.cmp(&b.id));
    for (i, a) in unique.iter().enumerate() {
        for b in unique.iter().skip(i + 1) {
            let pair = |x: &RuleId, y: &RuleId| {
                let mut v = vec![x.clone(), y.clone()];
                v.sort();
                v
            };
            if a.action != b.action {
                let (inc, exc) = if a.action == RuleAction::Include {
                    (a, b)
                } else {
                    (b, a)
                };
                if inc.selector == exc.selector {
                    findings.insert(Finding {
                        kind: FindingKind::Contradiction,
                        rules: pair(&a.id, &b.id),
                    });
                } else if inc.selector.covers(&exc.selector) {
                    findings.insert(Finding {
                        kind: FindingKind::ShadowedExclusion,
                        rules: pair(&a.id, &b.id),
                    });
                } else if inc.selector.intersects(&exc.selector) {
                    findings.insert(Finding {
                        kind: FindingKind::PartialOverride,
                        rules: pair(&a.id, &b.id),
                    });
                }
            } else if a.selector.covers(&b.selector) || b.selector.covers(&a.selector) {
                findings.insert(Finding {
                    kind: FindingKind::Redundant,
                    rules: pair(&a.id, &b.id),
                });
            }
        }
    }
    findings.into_iter().collect()
}

/// A validated rule set: no `Error` findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    rules: BTreeMap<RuleId, SplitTunnelRule>,
    suspended: BTreeSet<RuleId>,
}

/// Rule-set rejection with all findings (errors and others).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("split-tunnel rule set rejected: {} error finding(s)", .findings.iter().filter(|f| f.severity() == Severity::Error).count())]
pub struct RuleSetRejected {
    /// All findings.
    pub findings: Vec<Finding>,
}

impl RuleSet {
    /// Builds a rule set, rejecting it if analysis reports any error.
    /// Returns the non-error findings on success.
    pub fn new(rules: Vec<SplitTunnelRule>) -> Result<(Self, Vec<Finding>), RuleSetRejected> {
        let findings = analyze(&rules);
        if findings.iter().any(|f| f.severity() == Severity::Error) {
            return Err(RuleSetRejected { findings });
        }
        let rules = rules.into_iter().map(|r| (r.id.clone(), r)).collect();
        Ok((
            Self {
                rules,
                suspended: BTreeSet::new(),
            },
            findings,
        ))
    }

    /// Returns a new set with `rule` added (validated as a whole).
    pub fn with_rule(
        &self,
        rule: SplitTunnelRule,
    ) -> Result<(Self, Vec<Finding>), RuleSetRejected> {
        let mut v: Vec<_> = self.rules.values().cloned().collect();
        v.push(rule);
        let (mut set, f) = Self::new(v)?;
        set.suspended = self.suspended.clone();
        Ok((set, f))
    }

    /// Returns a new set without `id`.
    pub fn without_rule(&self, id: &RuleId) -> Option<Self> {
        let mut next = self.clone();
        next.rules.remove(id)?;
        next.suspended.remove(id);
        Some(next)
    }

    /// Rules in id order.
    pub fn rules(&self) -> impl Iterator<Item = &SplitTunnelRule> {
        self.rules.values()
    }

    /// Looks up a rule.
    pub fn get(&self, id: &RuleId) -> Option<&SplitTunnelRule> {
        self.rules.get(id)
    }

    /// Number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Marks an exclusion suspended/resumed (from [`PolicyEffect`]s).
    /// Include rules cannot be suspended; returns whether anything changed.
    pub fn set_suspended(&mut self, id: &RuleId, suspended: bool) -> bool {
        match self.rules.get(id) {
            Some(r) if r.action == RuleAction::Exclude => {
                if suspended {
                    self.suspended.insert(id.clone())
                } else {
                    self.suspended.remove(id)
                }
            }
            _ => false,
        }
    }

    /// Whether a rule is suspended.
    pub fn is_suspended(&self, id: &RuleId) -> bool {
        self.suspended.contains(id)
    }

    /// Evaluates a flow; see the module docs for the order.
    pub fn evaluate(
        &self,
        flow: &Flow,
        ctx: &EvalContext,
        protected: &ProtectedComponents,
    ) -> Decision {
        let mut why = Vec::new();
        let mode = ctx.mode;
        if !ctx.active {
            why.push(format!(
                "Mode {mode} is not active (transitioning or blocked): traffic is blocked."
            ));
            return Decision::new(Egress::Blocked, None, why);
        }
        let default_egress = if mode == RoutingMode::D {
            Egress::Tailnet
        } else {
            Egress::MullvadTunnel
        };
        if mode.runs_tailscaled() && cidr::is_tailnet_addr(&flow.destination) {
            why.push(format!(
                "{} is a tailnet address: routed via the tailnet interface.",
                flow.destination
            ));
            return Decision::new(Egress::Tailnet, None, why);
        }
        if cidr::is_mullvad_in_tunnel_addr(&flow.destination) {
            why.push(format!(
                "{} is a Mullvad in-tunnel gateway or DNS resolver: split-tunnel rules cannot bypass the VPN tunnel.",
                flow.destination
            ));
            return Decision::new(Egress::MullvadTunnel, None, why);
        }
        if let Some(exe) = &flow.executable
            && protected.is_protected(exe)
        {
            why.push(format!(
                "{exe} is a protected component: split-tunnel rules never apply to it."
            ));
            let egress = if protected.is_tailscaled(exe) {
                match mode {
                    RoutingMode::A | RoutingMode::C | RoutingMode::D => {
                        why.push(format!(
                            "Mode {mode}: tailnet underlay is confined to the VPN tunnel."
                        ));
                        Egress::MullvadTunnel
                    }
                    RoutingMode::B => {
                        why.push(
                            "Mode B: tailnet underlay is excluded from the VPN tunnel by Burrow."
                                .into(),
                        );
                        Egress::Direct
                    }
                }
            } else {
                Egress::MullvadTunnel
            };
            return Decision::new(egress, None, why);
        }
        if mode == RoutingMode::D {
            why.push(format!(
                "Mode {mode} routes internet traffic through the selected tailnet exit node; split-tunnel rules do not apply."
            ));
            return Decision::new(Egress::Tailnet, None, why);
        }
        let matching: Vec<&SplitTunnelRule> = self
            .rules
            .values()
            .filter(|r| r.selector.matches(flow))
            .collect();
        if let Some(inc) = matching.iter().find(|r| r.action == RuleAction::Include) {
            why.push(format!(
                "Include rule {} matches: forced through the VPN tunnel (include wins over exclude).",
                inc.id
            ));
            return Decision::new(Egress::MullvadTunnel, Some(inc.id.clone()), why);
        }
        for r in matching.iter().filter(|r| r.action == RuleAction::Exclude) {
            if self.suspended.contains(&r.id) {
                why.push(format!(
                    "Exclude rule {} matches but is suspended (executable identity changed): ignored.",
                    r.id
                ));
                continue;
            }
            why.push(format!(
                "Exclude rule {} matches: bypasses the VPN tunnel.",
                r.id
            ));
            return Decision::new(Egress::Direct, Some(r.id.clone()), why);
        }
        why.push("No rule matches: default is the VPN tunnel.".into());
        Decision::new(default_egress, None, why)
    }
}

/// A flow to evaluate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    /// Originating executable, if known.
    pub executable: Option<ExecutablePath>,
    /// Destination address.
    pub destination: IpAddr,
}

/// Evaluation context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalContext {
    /// Active mode.
    pub mode: RoutingMode,
    /// Whether the orchestrator is `Active` (policy applied and verified).
    pub active: bool,
}

/// Where a flow goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Egress {
    /// Through the Mullvad tunnel.
    MullvadTunnel,
    /// Via the tailnet interface.
    Tailnet,
    /// Directly via the physical interface.
    Direct,
    /// Dropped.
    Blocked,
}

/// Result of [`RuleSet::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Egress.
    pub egress: Egress,
    /// Deciding rule.
    pub matched_rule: Option<RuleId>,
    /// Human-readable explanation in evaluation order.
    pub explanation: Vec<String>,
}

impl Decision {
    fn new(egress: Egress, matched_rule: Option<RuleId>, explanation: Vec<String>) -> Self {
        Self {
            egress,
            matched_rule,
            explanation,
        }
    }
}

#[cfg(test)]
mod tests;
