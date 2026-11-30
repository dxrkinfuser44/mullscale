//! Service-owned settings and the persisted forms of profiles and rules.
//!
//! Profiles and rules are re-validated with `burrow-core` on load (a state
//! file is input like any other); anything that fails validation is dropped
//! with a log line, never "repaired". Dropping a rule can only remove an
//! exclusion or inclusion — the default (tunnel) is the fail-closed outcome.

use burrow_core::profile::{ProfileSet, ProtocolSettings};
use burrow_core::split_tunnel::{ProtectedComponents, RuleDraft, RuleId, RuleSet, SplitTunnelRule};
use serde::{Deserialize, Serialize};

use crate::mullvad::RelayLocation;
use crate::persist::{Loaded, PROFILES_FILE, RULES_FILE, SETTINGS_FILE, Store};

/// Settings owned by burrow-service (the routing mode and lockdown live in
/// the orchestrator intent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServiceSettings {
    /// Connect automatically when the service starts.
    pub auto_connect: bool,
    /// Apply matching network profiles automatically.
    pub auto_apply_network_profiles: bool,
    /// Tunnel protocol settings (manual / default).
    pub protocol: ProtocolSettings,
    /// Relay location.
    pub location: Option<RelayLocation>,
    /// Allow LAN access.
    pub allow_lan: bool,
    /// Desktop notifications.
    pub notifications_enabled: bool,
    /// Which tailscaled the mesh permits are for. Read at service start.
    pub mesh_target: MeshTarget,
}

/// Which tailscaled Burrow's mesh integration serves
/// (`docs/design/side-by-side.md` §3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MeshTarget {
    /// Burrow's own tailscaled (burrow-tailnetd), supervised by the service.
    #[default]
    Burrow,
    /// The separately installed Tailscale app (Windows): Burrow starts no
    /// tailscaled, permits the installed app's adapter, and only observes
    /// the installed app read-only.
    Installed,
}

impl MeshTarget {
    /// Wire/CLI name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Burrow => "burrow",
            Self::Installed => "installed",
        }
    }
}

impl Default for ServiceSettings {
    fn default() -> Self {
        Self {
            auto_connect: false,
            auto_apply_network_profiles: false,
            protocol: ProtocolSettings::STRONGEST,
            location: None,
            allow_lan: false,
            notifications_enabled: true,
            mesh_target: MeshTarget::Burrow,
        }
    }
}

/// Persisted rules: drafts (re-validated on load) plus suspended ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesDoc {
    /// Format version.
    pub version: u32,
    /// Rule drafts.
    pub rules: Vec<RuleDraft>,
    /// Suspended rule ids.
    #[serde(default)]
    pub suspended: Vec<String>,
}

/// Draft form of a validated rule (for persistence).
pub fn rule_to_draft(r: &SplitTunnelRule) -> RuleDraft {
    let sel = r.selector();
    RuleDraft {
        action: r.action(),
        executable: sel
            .executable()
            .map(|e| (e.display_path().to_owned(), e.flavor())),
        cidr: sel.cidr().map(|c| c.to_string()),
        label: r.label().to_owned(),
    }
}

/// Persisted form of a rule set.
pub fn rules_doc(set: &RuleSet) -> RulesDoc {
    RulesDoc {
        version: 1,
        rules: set.rules().map(rule_to_draft).collect(),
        suspended: set
            .rules()
            .filter(|r| set.is_suspended(r.id()))
            .map(|r| r.id().as_str().to_owned())
            .collect(),
    }
}

/// Builds a rule set from a document, dropping invalid rules. If the set as
/// a whole is rejected (conflicts), it falls back to an empty set.
pub fn rules_from_doc(doc: &RulesDoc, protected: &ProtectedComponents) -> RuleSet {
    let mut rules = Vec::new();
    for (i, d) in doc.rules.iter().enumerate() {
        match SplitTunnelRule::validate(d, protected) {
            Ok(r) => rules.push(r),
            Err(e) => {
                tracing::warn!(index = i, error = %e, "dropping invalid persisted split-tunnel rule")
            }
        }
    }
    let mut set = match RuleSet::new(rules) {
        Ok((s, _)) => s,
        Err(e) => {
            tracing::error!(error = %e, "persisted split-tunnel rules conflict; starting with no rules");
            RuleSet::default()
        }
    };
    for id in doc.suspended.iter().filter_map(|s| RuleId::parse(s)) {
        set.set_suspended(&id, true);
    }
    set
}

/// Loads settings, falling back to defaults.
pub fn load_settings(store: &Store) -> ServiceSettings {
    match store.load::<ServiceSettings>(SETTINGS_FILE) {
        Loaded::Ok(s) => match s.protocol.validate() {
            Ok(()) => s,
            Err(_) => ServiceSettings::default(),
        },
        Loaded::Missing => ServiceSettings::default(),
        Loaded::Rejected(why) => {
            tracing::error!(%why, "ignoring persisted settings");
            ServiceSettings::default()
        }
    }
}

/// Loads and re-validates profiles.
pub fn load_profiles(store: &Store) -> ProfileSet {
    let loaded = match store.load::<ProfileSet>(PROFILES_FILE) {
        Loaded::Ok(p) => p,
        Loaded::Missing => return ProfileSet::new(),
        Loaded::Rejected(why) => {
            tracing::error!(%why, "ignoring persisted network profiles");
            return ProfileSet::new();
        }
    };
    let mut set = ProfileSet::new();
    for p in loaded.iter() {
        if let Err(e) = set.insert(p.clone()) {
            tracing::warn!(error = %e, "dropping invalid persisted network profile");
        }
    }
    set
}

/// Loads and re-validates rules.
pub fn load_rules(store: &Store, protected: &ProtectedComponents) -> RuleSet {
    match store.load::<RulesDoc>(RULES_FILE) {
        Loaded::Ok(doc) => rules_from_doc(&doc, protected),
        Loaded::Missing => RuleSet::default(),
        Loaded::Rejected(why) => {
            tracing::error!(%why, "ignoring persisted split-tunnel rules");
            RuleSet::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_core::split_tunnel::{PathFlavor, RuleAction};

    #[test]
    fn rules_round_trip_and_revalidate() {
        let protected = ProtectedComponents::default();
        let d1 = RuleDraft {
            action: RuleAction::Exclude,
            executable: Some(("/usr/bin/game".into(), PathFlavor::Unix)),
            cidr: None,
            label: "game".into(),
        };
        let d2 = RuleDraft {
            action: RuleAction::Include,
            executable: None,
            cidr: Some("198.51.100.0/24".into()),
            label: String::new(),
        };
        let r1 = SplitTunnelRule::validate(&d1, &protected).unwrap();
        let r2 = SplitTunnelRule::validate(&d2, &protected).unwrap();
        let (mut set, _) = RuleSet::new(vec![r1.clone(), r2]).unwrap();
        set.set_suspended(r1.id(), true);
        let doc = rules_doc(&set);
        let json = serde_json::to_string(&doc).unwrap();
        let back: RulesDoc = serde_json::from_str(&json).unwrap();
        let set2 = rules_from_doc(&back, &protected);
        assert_eq!(set2.len(), 2);
        assert!(set2.is_suspended(r1.id()));

        // A tampered document referencing a protected component is dropped.
        let mut bad = back;
        bad.rules.push(RuleDraft {
            action: RuleAction::Exclude,
            executable: Some(("/usr/sbin/tailscaled".into(), PathFlavor::Unix)),
            cidr: None,
            label: String::new(),
        });
        bad.rules.push(RuleDraft {
            action: RuleAction::Exclude,
            executable: None,
            cidr: Some("0.0.0.0/0".into()),
            label: String::new(),
        });
        assert_eq!(rules_from_doc(&bad, &protected).len(), 2);
    }

    #[test]
    fn settings_reject_unknown_fields() {
        assert!(serde_json::from_str::<ServiceSettings>(r#"{"lockdown":false}"#).is_err());
        let s: ServiceSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, ServiceSettings::default());
    }
}
