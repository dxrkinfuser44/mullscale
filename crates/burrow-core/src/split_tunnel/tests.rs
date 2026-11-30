use std::net::IpAddr;

use proptest::prelude::*;

use super::*;
use crate::mode::RoutingMode::{self, A, B, C, D};

fn prot() -> ProtectedComponents {
    ProtectedComponents::default()
}

fn draft(action: RuleAction, exe: Option<&str>, cidr: Option<&str>) -> RuleDraft {
    RuleDraft {
        action,
        executable: exe.map(|p| (p.to_owned(), PathFlavor::Unix)),
        cidr: cidr.map(str::to_owned),
        label: String::new(),
    }
}

fn rule(action: RuleAction, exe: Option<&str>, cidr: Option<&str>) -> SplitTunnelRule {
    SplitTunnelRule::validate(&draft(action, exe, cidr), &prot()).unwrap()
}

fn ex(exe: Option<&str>, cidr: Option<&str>) -> SplitTunnelRule {
    rule(RuleAction::Exclude, exe, cidr)
}

fn inc(exe: Option<&str>, cidr: Option<&str>) -> SplitTunnelRule {
    rule(RuleAction::Include, exe, cidr)
}

fn flow(exe: Option<&str>, dst: &str) -> Flow {
    Flow {
        executable: exe.map(|p| ExecutablePath::parse(p, PathFlavor::Unix).unwrap()),
        destination: dst.parse().unwrap(),
    }
}

fn active(mode: RoutingMode) -> EvalContext {
    EvalContext { mode, active: true }
}

#[test]
fn rejects_protected_components() {
    for (p, f) in [
        ("/usr/sbin/tailscaled", PathFlavor::Unix),
        ("/opt/copy/TailscaleD", PathFlavor::Unix),
        ("/usr/bin/burrow-service", PathFlavor::Unix),
        ("/opt/Burrow/burrow-vpn-daemon", PathFlavor::Unix),
        ("/usr/bin/mullvad-daemon", PathFlavor::Unix),
        (
            r"C:\Program Files\Tailscale\tailscaled.exe",
            PathFlavor::Windows,
        ),
        (r"C:\Temp\TAILSCALE-IPN.EXE", PathFlavor::Windows),
    ] {
        for action in [RuleAction::Exclude, RuleAction::Include] {
            let d = RuleDraft {
                action,
                executable: Some((p.into(), f)),
                cidr: None,
                label: String::new(),
            };
            assert!(
                matches!(
                    SplitTunnelRule::validate(&d, &prot()),
                    Err(RuleError::ProtectedComponent(_))
                ),
                "{p}"
            );
        }
    }
    // Registered install paths are protected even under another name.
    let custom = ExecutablePath::parse("/opt/vendor/meshd", PathFlavor::Unix).unwrap();
    let p = prot().with_path(custom);
    assert!(matches!(
        SplitTunnelRule::validate(
            &draft(RuleAction::Exclude, Some("/opt/vendor/meshd"), None),
            &p
        ),
        Err(RuleError::ProtectedComponent(_))
    ));
    assert!(matches!(
        SplitTunnelRule::validate(
            &draft(RuleAction::Exclude, Some("/usr/bin/meshd"), None),
            &p
        ),
        Err(RuleError::ProtectedComponent(_))
    ));
}

#[test]
fn selector_and_exclusion_validation() {
    assert_eq!(
        SplitTunnelRule::validate(&draft(RuleAction::Exclude, None, None), &prot()),
        Err(RuleError::EmptySelector)
    );
    assert!(matches!(
        SplitTunnelRule::validate(
            &draft(RuleAction::Exclude, None, Some("0.0.0.0/0")),
            &prot()
        ),
        Err(RuleError::OverbroadExclusion { .. })
    ));
    assert!(matches!(
        SplitTunnelRule::validate(
            &draft(RuleAction::Exclude, Some("/usr/bin/x"), Some("::/0")),
            &prot()
        ),
        Err(RuleError::OverbroadExclusion { .. })
    ));
    // Includes may be broad: they only ever narrow exclusions.
    assert!(
        SplitTunnelRule::validate(
            &draft(RuleAction::Include, None, Some("0.0.0.0/0")),
            &prot()
        )
        .is_ok()
    );
    assert!(matches!(
        SplitTunnelRule::validate(
            &draft(RuleAction::Exclude, Some("relative/x"), None),
            &prot()
        ),
        Err(RuleError::PathNotAbsolute)
    ));
    let mut d = draft(RuleAction::Exclude, Some("/usr/bin/x"), None);
    d.label = "bad\u{202E}label".into();
    assert_eq!(
        SplitTunnelRule::validate(&d, &prot()),
        Err(RuleError::InvalidLabel)
    );
    d.label = "x".repeat(LABEL_MAX_CHARS + 1);
    assert_eq!(
        SplitTunnelRule::validate(&d, &prot()),
        Err(RuleError::InvalidLabel)
    );
}

#[test]
fn draft_rejects_unknown_fields() {
    let json =
        r#"{"action":"Exclude","executable":null,"cidr":"192.0.2.0/24","label":"","priority":1}"#;
    assert!(serde_json::from_str::<RuleDraft>(json).is_err());
}

#[test]
fn canonical_ids() {
    let w = |p: &str| {
        SplitTunnelRule::validate(
            &RuleDraft {
                action: RuleAction::Exclude,
                executable: Some((p.into(), PathFlavor::Windows)),
                cidr: None,
                label: "ignored".into(),
            },
            &prot(),
        )
        .unwrap()
    };
    assert_eq!(w(r"C:\Apps\Game.exe").id(), w("c:/apps/GAME.EXE").id());
    assert_eq!(
        ex(None, Some("192.0.2.7")).id(),
        ex(None, Some("192.0.2.7/32")).id()
    );
    assert_ne!(
        ex(None, Some("192.0.2.7")).id(),
        inc(None, Some("192.0.2.7")).id()
    );
    assert_ne!(
        ex(Some("/usr/bin/a"), None).id(),
        ex(Some("/usr/bin/b"), None).id()
    );
    // Unix and Windows flavors never collide.
    let unix_id = ex(Some("/c/apps/game.exe"), None).id().clone();
    assert_ne!(&unix_id, w(r"C:\apps\game.exe").id());
    let id = ex(None, Some("192.0.2.0/24")).id().clone();
    assert!(RuleId::parse(id.as_str()).is_some());
    for bad in ["", "st-", "st-XYZ", "rule-1", &format!("{}0", id.as_str())] {
        assert!(RuleId::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn analysis_findings() {
    let exe_a = Some("/usr/bin/a");
    let lan = Some("192.168.0.0/16");
    let sub = Some("192.168.1.0/24");

    let f = analyze(&[ex(exe_a, None), ex(exe_a, None)]);
    assert_eq!(f[0].kind, FindingKind::Duplicate);

    let f = analyze(&[ex(exe_a, lan), inc(exe_a, lan)]);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, FindingKind::Contradiction);

    // Include covering an exclusion entirely: the exclusion is dead.
    let f = analyze(&[ex(None, sub), inc(None, lan)]);
    assert_eq!(f[0].kind, FindingKind::ShadowedExclusion);
    let f = analyze(&[ex(exe_a, sub), inc(exe_a, None)]);
    assert_eq!(f[0].kind, FindingKind::ShadowedExclusion);

    // Include carving a hole in an exclusion: fine, informational.
    let f = analyze(&[ex(None, lan), inc(None, sub)]);
    assert_eq!(f[0].kind, FindingKind::PartialOverride);
    assert_eq!(f[0].severity(), Severity::Info);

    let f = analyze(&[ex(None, lan), ex(None, sub)]);
    assert_eq!(f[0].kind, FindingKind::Redundant);
    assert_eq!(f[0].severity(), Severity::Warning);

    // Disjoint rules: no findings.
    assert!(
        analyze(&[
            ex(exe_a, None),
            ex(Some("/usr/bin/b"), lan),
            inc(Some("/opt/c/c"), Some("203.0.113.0/24"))
        ])
        .is_empty()
    );
    // An include on a destination overrides an app exclusion there.
    let f = analyze(&[ex(exe_a, None), inc(None, Some("203.0.113.0/24"))]);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, FindingKind::PartialOverride);
}

#[test]
fn rule_set_rejects_errors_and_keeps_warnings() {
    let lan = Some("192.168.0.0/16");
    let err = RuleSet::new(vec![ex(None, lan), inc(None, lan)]).unwrap_err();
    assert!(
        err.findings
            .iter()
            .any(|f| f.kind == FindingKind::Contradiction)
    );
    let (set, warnings) =
        RuleSet::new(vec![ex(None, lan), ex(None, Some("192.168.1.0/24"))]).unwrap();
    assert_eq!(set.len(), 2);
    assert_eq!(warnings.len(), 1);
    let too_many: Vec<_> = (0..=MAX_RULES)
        .map(|i| {
            ex(
                None,
                Some(&format!("198.{}.{}.0/24", 18 + i / 256, i % 256)),
            )
        })
        .collect();
    assert!(
        RuleSet::new(too_many)
            .unwrap_err()
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::TooManyRules)
    );
}

#[test]
fn evaluation_precedence() {
    let (mut set, _) = RuleSet::new(vec![
        ex(None, Some("192.168.0.0/16")),
        inc(None, Some("192.168.1.0/24")),
        ex(Some("/usr/bin/game"), None),
        ex(Some("/usr/bin/tool"), Some("203.0.113.0/24")),
    ])
    .unwrap();
    let p = prot();
    let ev = |set: &RuleSet, f: &Flow, m| set.evaluate(f, &active(m), &p).egress;

    // CIDR exclusion applies to any process (with or without known origin).
    assert_eq!(ev(&set, &flow(None, "192.168.5.5"), A), Egress::Direct);
    assert_eq!(
        ev(&set, &flow(Some("/usr/bin/x"), "192.168.5.5"), A),
        Egress::Direct
    );
    // Include beats the broader exclusion.
    assert_eq!(
        ev(&set, &flow(None, "192.168.1.5"), A),
        Egress::MullvadTunnel
    );
    // Executable exclusion.
    assert_eq!(
        ev(&set, &flow(Some("/usr/bin/game"), "198.51.100.1"), B),
        Egress::Direct
    );
    // ...but include on the destination still wins.
    assert_eq!(
        ev(&set, &flow(Some("/usr/bin/game"), "192.168.1.1"), A),
        Egress::MullvadTunnel
    );
    // Combined selector needs both.
    assert_eq!(
        ev(&set, &flow(Some("/usr/bin/tool"), "203.0.113.9"), A),
        Egress::Direct
    );
    assert_eq!(
        ev(&set, &flow(Some("/usr/bin/tool"), "198.51.100.1"), A),
        Egress::MullvadTunnel
    );
    assert_eq!(
        ev(&set, &flow(None, "203.0.113.9"), A),
        Egress::MullvadTunnel
    );
    // Default.
    assert_eq!(
        ev(&set, &flow(None, "198.51.100.1"), C),
        Egress::MullvadTunnel
    );
    // Tailnet destinations.
    assert_eq!(ev(&set, &flow(None, "100.101.102.103"), A), Egress::Tailnet);
    assert_eq!(ev(&set, &flow(None, "100.101.102.103"), C), Egress::Tailnet);
    // Mode D routes internet traffic through the selected tailnet exit node.
    assert_eq!(ev(&set, &flow(None, "198.51.100.1"), D), Egress::Tailnet);
    // Not active: blocked.
    let d = set.evaluate(
        &flow(None, "198.51.100.1"),
        &EvalContext {
            mode: A,
            active: false,
        },
        &p,
    );
    assert_eq!(d.egress, Egress::Blocked);

    // Suspended executable exclusion: tunneled.
    let game = ex(Some("/usr/bin/game"), None).id().clone();
    assert!(set.set_suspended(&game, true));
    let d = set.evaluate(&flow(Some("/usr/bin/game"), "198.51.100.1"), &active(A), &p);
    assert_eq!(d.egress, Egress::MullvadTunnel);
    assert!(d.explanation.iter().any(|l| l.contains("suspended")));
    // Include rules can never be suspended.
    let include = inc(None, Some("192.168.1.0/24")).id().clone();
    assert!(!set.set_suspended(&include, true));
}

#[test]
fn protected_components_ignore_rules() {
    let (set, _) = RuleSet::new(vec![ex(None, Some("198.51.100.0/24"))]).unwrap();
    let p = prot();
    let ts = flow(Some("/usr/sbin/tailscaled"), "198.51.100.10");
    let svc = flow(Some("/usr/bin/burrow-service"), "198.51.100.10");
    // Mode A: tailscaled underlay is confined to the tunnel even though a
    // CIDR exclusion covers the destination (e.g. a DERP server).
    assert_eq!(
        set.evaluate(&ts, &active(A), &p).egress,
        Egress::MullvadTunnel
    );
    assert_eq!(set.evaluate(&ts, &active(B), &p).egress, Egress::Direct);
    assert_eq!(
        set.evaluate(&ts, &active(C), &p).egress,
        Egress::MullvadTunnel
    );
    assert_eq!(
        set.evaluate(&ts, &active(D), &p).egress,
        Egress::MullvadTunnel
    );
    assert_eq!(
        set.evaluate(&svc, &active(A), &p).egress,
        Egress::MullvadTunnel
    );
    assert_eq!(set.evaluate(&svc, &active(A), &p).matched_rule, None);
}

#[test]
fn configured_tailscaled_path_keeps_mode_specific_underlay_policy() {
    let custom = ExecutablePath::parse("/opt/burrow/mesh-worker", PathFlavor::Unix).unwrap();
    let protected = prot().with_tailscaled_path(custom.clone());
    let (set, _) = RuleSet::new(Vec::new()).unwrap();

    assert!(protected.is_protected(&custom));
    assert!(protected.is_tailscaled(&custom));
    assert_eq!(
        set.evaluate(
            &Flow {
                executable: Some(custom),
                destination: "198.51.100.9".parse().unwrap(),
            },
            &active(B),
            &protected
        )
        .egress,
        Egress::Direct
    );
}

#[test]
fn serialized_data_cannot_register_a_tailscaled_path() {
    let custom = ExecutablePath::parse("/opt/burrow/mesh-worker", PathFlavor::Unix).unwrap();
    let protected: ProtectedComponents = serde_json::from_value(serde_json::json!({
        "names": [],
        "paths": [],
        "tailscaled_paths": [{
            "path": "/opt/burrow/mesh-worker",
            "flavor": "Unix"
        }]
    }))
    .unwrap();

    assert!(!protected.is_tailscaled(&custom));
}

#[test]
fn executable_exclusions_cannot_bypass_vpn_gateway_or_dns() {
    let (set, _) = RuleSet::new(vec![ex(Some("/usr/bin/game"), None)]).unwrap();
    for mode in [A, D] {
        for destination in ["10.64.0.1", "fc00:bbbb:bbbb:bb01::1"] {
            let decision = set.evaluate(
                &flow(Some("/usr/bin/game"), destination),
                &active(mode),
                &prot(),
            );
            assert_eq!(decision.egress, Egress::MullvadTunnel);
            assert_eq!(decision.matched_rule, None);
            assert!(decision.explanation[0].contains("in-tunnel"));
        }
    }
}

#[test]
fn rule_set_edits() {
    let (set, _) = RuleSet::new(vec![ex(None, Some("198.51.100.0/24"))]).unwrap();
    let r = inc(None, Some("198.51.100.0/24"));
    assert!(set.with_rule(r).is_err());
    let (set2, _) = set.with_rule(ex(Some("/usr/bin/a"), None)).unwrap();
    assert_eq!(set2.len(), 2);
    let id = ex(Some("/usr/bin/a"), None).id().clone();
    assert_eq!(set2.without_rule(&id).unwrap(), set);
    assert!(set.without_rule(&id).is_none());
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

const EXES: &[&str] = &["/usr/bin/a", "/usr/bin/b", "/opt/c/c"];
const NETS: &[&str] = &[
    "192.168.0.0/16",
    "192.168.1.0/24",
    "192.168.1.128/25",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8::/32",
    "2001:db8:1::/48",
];
const DSTS: &[&str] = &[
    "192.168.1.200",
    "192.168.2.1",
    "198.51.100.7",
    "203.0.113.1",
    "8.8.8.8",
    "2001:db8:1::1",
    "2001:db8:2::1",
    "100.100.1.1",
];
const FLOW_EXES: &[Option<&str>] = &[
    None,
    Some("/usr/bin/a"),
    Some("/usr/bin/b"),
    Some("/opt/c/c"),
    Some("/usr/bin/other"),
    Some("/usr/sbin/tailscaled"),
    Some("/usr/bin/burrow-service"),
];

fn rule_strategy() -> impl Strategy<Value = SplitTunnelRule> {
    (
        any::<bool>(),
        proptest::option::of(proptest::sample::select(EXES)),
        proptest::option::of(proptest::sample::select(NETS)),
    )
        .prop_filter("needs a selector", |(_, e, c)| e.is_some() || c.is_some())
        .prop_map(|(include, e, c)| {
            rule(
                if include {
                    RuleAction::Include
                } else {
                    RuleAction::Exclude
                },
                e,
                c,
            )
        })
}

fn flow_strategy() -> impl Strategy<Value = Flow> {
    (
        proptest::sample::select(FLOW_EXES),
        proptest::sample::select(DSTS),
    )
        .prop_map(|(e, d)| flow(e, d))
}

fn mode_strategy() -> impl Strategy<Value = RoutingMode> {
    prop_oneof![Just(A), Just(B), Just(C), Just(D)]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1_000, ..ProptestConfig::default() })]

    /// Analysis is independent of input order.
    #[test]
    fn analysis_is_order_independent(
        rules in proptest::collection::vec(rule_strategy(), 0..8),
        seed in any::<u64>(),
    ) {
        let mut shuffled = rules.clone();
        // Deterministic Fisher-Yates from the seed.
        let mut x = seed | 1;
        for i in (1..shuffled.len()).rev() {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let j = usize::try_from(x % (i as u64 + 1)).unwrap();
            shuffled.swap(i, j);
        }
        prop_assert_eq!(analyze(&rules), analyze(&shuffled));
    }

    /// Core safety properties of evaluation over every accepted rule set.
    #[test]
    fn evaluation_safety(
        rules in proptest::collection::vec(rule_strategy(), 0..8),
        flows in proptest::collection::vec(flow_strategy(), 1..8),
        mode in mode_strategy(),
        active_flag in any::<bool>(),
        suspend_mask in any::<u8>(),
    ) {
        let Ok((mut set, _)) = RuleSet::new(rules.clone()) else {
            // Rejected sets must contain an error finding.
            prop_assert!(analyze(&rules).iter().any(|f| f.severity() == Severity::Error));
            return Ok(());
        };
        let ids: Vec<RuleId> = set.rules().map(|r| r.id().clone()).collect();
        for (i, id) in ids.iter().enumerate() {
            if suspend_mask & (1 << (i % 8)) != 0 {
                set.set_suspended(id, true);
            }
        }
        let p = prot();
        let ctx = EvalContext { mode, active: active_flag };
        // Same rules inserted in reverse order evaluate identically.
        let mut rev = rules.clone();
        rev.reverse();
        let (mut set_rev, _) = RuleSet::new(rev).unwrap();
        for id in &ids {
            set_rev.set_suspended(id, set.is_suspended(id));
        }
        for f in &flows {
            let d = set.evaluate(f, &ctx, &p);
            prop_assert_eq!(&d, &set_rev.evaluate(f, &ctx, &p));
            prop_assert!(!d.explanation.is_empty());

            if !active_flag {
                prop_assert_eq!(d.egress, Egress::Blocked);
                continue;
            }
            let protected = f.executable.as_ref().is_some_and(|e| p.is_protected(e));
            if protected {
                prop_assert!(d.matched_rule.is_none());
                if mode == A {
                    prop_assert_ne!(d.egress, Egress::Direct);
                }
            }
            if let Some(id) = &d.matched_rule {
                let r = set.get(id).unwrap();
                prop_assert!(r.selector().matches(f));
                prop_assert!(!set.is_suspended(id));
                match d.egress {
                    Egress::Direct => prop_assert_eq!(r.action(), RuleAction::Exclude),
                    Egress::MullvadTunnel => prop_assert_eq!(r.action(), RuleAction::Include),
                    _ => prop_assert!(false, "rule decided {:?}", d.egress),
                }
            }
            if mode.requires_mullvad_tunnel() && !protected {
                let include_matches = set
                    .rules()
                    .any(|r| r.action() == RuleAction::Include && r.selector().matches(f));
                let live_exclude_matches = set.rules().any(|r| {
                    r.action() == RuleAction::Exclude
                        && !set.is_suspended(r.id())
                        && r.selector().matches(f)
                });
                if d.egress == Egress::Direct {
                    prop_assert!(live_exclude_matches && !include_matches);
                }
                if include_matches && d.egress != Egress::Tailnet {
                    prop_assert_eq!(d.egress, Egress::MullvadTunnel);
                }
            }
        }
    }

    /// Validation never panics on arbitrary input and accepted exclusions
    /// never contain an overbroad or reserved CIDR.
    #[test]
    fn validation_total(
        path in proptest::option::of("[/a-zA-Z0-9._~*$-]{0,24}"),
        cidr in proptest::option::of("[0-9a-f.:/]{0,20}"),
        windows in any::<bool>(),
        include in any::<bool>(),
    ) {
        let flavor = if windows { PathFlavor::Windows } else { PathFlavor::Unix };
        let d = RuleDraft {
            action: if include { RuleAction::Include } else { RuleAction::Exclude },
            executable: path.map(|p| (p, flavor)),
            cidr,
            label: String::new(),
        };
        if let Ok(r) = SplitTunnelRule::validate(&d, &prot()) {
            if r.action() == RuleAction::Exclude
                && let Some(c) = r.selector().cidr() {
                    prop_assert!(c.check_exclusion().is_ok());
                }
            if let Some(e) = r.selector().executable() {
                prop_assert!(!prot().is_protected(e));
            }
            prop_assert!(RuleId::parse(r.id().as_str()).is_some());
        }
    }
}

#[test]
fn evaluate_rejects_unspecified_like_addresses_via_default() {
    let (set, _) = RuleSet::new(vec![]).unwrap();
    let f = Flow {
        executable: None,
        destination: IpAddr::from([0, 0, 0, 0]),
    };
    assert_eq!(
        set.evaluate(&f, &active(A), &prot()).egress,
        Egress::MullvadTunnel
    );
}
