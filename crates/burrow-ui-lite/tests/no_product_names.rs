//! Smoke test: no upstream product names in user-visible text.
//!
//! Two layers: (1) every string literal in this crate's sources, and (2) the
//! text the view-model actually produces for a spread of service states
//! (including the shared tray model the lite app displays).

use std::path::Path;
use std::time::Instant;

use burrow_proto::v1;
use burrow_ui::state::{AppAction, AppViewModel, IpcConnectionState, default_offline_state};
use burrow_ui::tray_model::TrayModel;
use burrow_ui_lite::model;

const BANNED: [&str; 2] = ["mullvad", "tailscale"];

fn assert_clean(what: &str, text: &str) {
    let lower = text.to_lowercase();
    for word in BANNED {
        assert!(!lower.contains(word), "{what}: {text:?} contains {word:?}");
    }
}

/// String literals of a Rust source file (normal and raw strings; comments
/// and char literals skipped).
fn string_literals(src: &str) -> Vec<String> {
    let b: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '/' if b.get(i + 1) == Some(&'/') => {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            }
            '/' if b.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            'r' if matches!(b.get(i + 1), Some('"' | '#'))
                && (i == 0 || !(b[i - 1].is_alphanumeric() || b[i - 1] == '_')) =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&'"') {
                    i += 1;
                    continue;
                }
                j += 1;
                let start = j;
                loop {
                    if j >= b.len() {
                        break;
                    }
                    if b[j] == '"' && (0..hashes).all(|h| b.get(j + 1 + h) == Some(&'#')) {
                        break;
                    }
                    j += 1;
                }
                out.push(b[start..j.min(b.len())].iter().collect());
                i = j + 1 + hashes;
            }
            '"' => {
                let mut j = i + 1;
                let mut s = String::new();
                while j < b.len() && b[j] != '"' {
                    if b[j] == '\\' {
                        j += 1;
                    }
                    if let Some(ch) = b.get(j) {
                        s.push(*ch);
                    }
                    j += 1;
                }
                out.push(s);
                i = j + 1;
            }
            '\'' => {
                // Char literal ('x', '\n', '\u{..}') vs lifetime ('a).
                if b.get(i + 1) == Some(&'\\') {
                    let mut j = i + 2;
                    while j < b.len() && b[j] != '\'' {
                        j += 1;
                    }
                    i = j + 1;
                } else if b.get(i + 2) == Some(&'\'') {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out
}

#[test]
fn literal_scanner_works() {
    let lits = string_literals(
        "let a = \"one\"; // \"comment\"\n/* \"block\" */ let b = r#\"raw \"q\"\"#; let c = '\"'; fn f<'a>() { \"two\\\"x\" }",
    );
    assert_eq!(lits, ["one", "raw \"q\"", "two\"x"]);
}

#[test]
fn source_string_literals_have_no_product_names() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = 0;
    for entry in std::fs::read_dir(&src).expect("src dir") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|e| e == "rs") {
            files += 1;
            let text = std::fs::read_to_string(&path).expect("read source");
            for lit in string_literals(&text) {
                assert_clean(&path.display().to_string(), &lit);
            }
        }
    }
    assert!(files >= 5, "expected the crate's sources, found {files}");
}

#[test]
fn static_strings_have_no_product_names() {
    for s in model::static_strings() {
        assert_clean("static", s);
    }
}

fn vm_for(
    prot: v1::ProtectionStatus,
    mode: v1::RoutingMode,
    block: v1::BlockReason,
) -> AppViewModel {
    let now = Instant::now();
    let mut vm = AppViewModel::default();
    vm.reduce_at(AppAction::SetIpcStatus(IpcConnectionState::Connected), now);
    let state = v1::State {
        revision: 1,
        protection: prot as i32,
        target_mode: mode as i32,
        block_reason: block as i32,
        phase: v1::OrchestratorPhase::StartingTailscaled as i32,
        mesh_integration_enabled: true,
        tailnet: Some(v1::TailnetSummary {
            backend_state: v1::TailnetBackendState::NeedsLogin as i32,
            ..Default::default()
        }),
        ..default_offline_state()
    };
    vm.reduce_at(AppAction::ApplyServiceState(state), now);
    vm
}

#[test]
fn produced_text_has_no_product_names() {
    let prots = [
        v1::ProtectionStatus::Protected,
        v1::ProtectionStatus::ProtectedWeaker,
        v1::ProtectionStatus::Transitioning,
        v1::ProtectionStatus::Blocked,
        v1::ProtectionStatus::Disconnected,
        v1::ProtectionStatus::Unspecified,
    ];
    let modes = [
        v1::RoutingMode::A,
        v1::RoutingMode::B,
        v1::RoutingMode::C,
        v1::RoutingMode::D,
    ];
    let blocks = [
        v1::BlockReason::MullvadDaemonUnavailable,
        v1::BlockReason::TailscaledCrashLoop,
        v1::BlockReason::LockdownConflict,
    ];
    let mut checked = 0;
    for prot in prots {
        for mode in modes {
            for block in blocks {
                let vm = vm_for(prot, mode, block);
                let now = Instant::now();
                let v = model::status_view(&vm, now);
                assert_clean("headline", v.headline.title());
                assert_clean("detail", &v.detail);
                assert_clean("primary", v.primary.label);
                for f in &v.facts {
                    assert_clean(f.label, &f.value);
                }
                for (_, a) in &v.alerts {
                    assert_clean("alert", a);
                }
                for o in model::mode_options(&vm) {
                    assert_clean("mode", &o.title);
                    assert_clean("mode", o.description);
                }
                let tray = TrayModel::build(&vm, now);
                for s in [
                    &tray.tooltip,
                    &tray.lockdown,
                    &tray.status,
                    &tray.relay,
                    &tray.location,
                    &tray.mode,
                    &tray.network,
                    &tray.tailnet,
                ] {
                    assert_clean("tray", s);
                }
                for item in &tray.mode_items {
                    assert_clean("tray mode", &item.label);
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, prots.len() * modes.len() * blocks.len());
}
