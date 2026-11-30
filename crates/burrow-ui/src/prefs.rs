//! Local, unprivileged UI preferences (theme, accessibility overrides,
//! pinned relays, onboarding completion).
//!
//! Nothing security-relevant lives here: modes, lockdown, profiles and rules
//! are owned by `burrow-service`. The file holds no secrets.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::state::AppViewModel;
use crate::theme::ThemeMode;

/// Upper bound on pinned relays kept on disk.
pub const MAX_PINNED: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UiPrefs {
    pub onboarding_complete: bool,
    /// "dark" | "light" | "follow-os".
    pub theme: String,
    pub reduced_motion: bool,
    pub high_contrast_focus: bool,
    pub pinned_relays: Vec<String>,
}

impl UiPrefs {
    pub fn from_vm(vm: &AppViewModel) -> Self {
        Self {
            onboarding_complete: vm.onboarding_complete,
            theme: match vm.theme_mode {
                ThemeMode::Dark => "dark",
                ThemeMode::Light => "light",
                ThemeMode::FollowOs => "follow-os",
            }
            .to_string(),
            reduced_motion: vm.reduced_motion,
            high_contrast_focus: vm.high_contrast_focus,
            pinned_relays: vm.pinned_relays.iter().take(MAX_PINNED).cloned().collect(),
        }
    }

    pub fn apply_to(&self, vm: &mut AppViewModel) {
        vm.onboarding_complete = self.onboarding_complete;
        vm.theme_mode = match self.theme.as_str() {
            "light" => ThemeMode::Light,
            "follow-os" => ThemeMode::FollowOs,
            _ => ThemeMode::Dark,
        };
        vm.reduced_motion = self.reduced_motion;
        vm.high_contrast_focus = self.high_contrast_focus;
        vm.pinned_relays = self
            .pinned_relays
            .iter()
            .filter(|h| is_plausible_hostname(h))
            .take(MAX_PINNED)
            .cloned()
            .collect();
    }

    pub fn parse(text: &str) -> Option<Self> {
        toml::from_str(text).ok()
    }

    pub fn serialize(&self) -> Option<String> {
        toml::to_string(self).ok()
    }

    /// Per-user config path, or `None` if no home/config dir is known.
    pub fn path() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("Burrow").join("ui.toml"))
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|d| d.join("burrow").join("ui.toml"))
        }
    }

    /// Load, falling back to defaults on any error (missing or malformed).
    pub fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    /// Best-effort save; failures are reported, never fatal.
    pub fn save(&self) -> Result<(), String> {
        let path = Self::path().ok_or("no per-user config directory")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = self.serialize().ok_or("could not serialize preferences")?;
        std::fs::write(&path, text).map_err(|e| e.to_string())
    }
}

fn is_plausible_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_ignores_bad_hostnames() {
        let vm = AppViewModel {
            onboarding_complete: true,
            theme_mode: ThemeMode::FollowOs,
            pinned_relays: vec!["se-mma-wg-001".into()],
            ..Default::default()
        };
        let text = UiPrefs::from_vm(&vm).serialize().expect("serialize");
        let parsed = UiPrefs::parse(&text).expect("parse");
        let mut vm2 = AppViewModel::default();
        parsed.apply_to(&mut vm2);
        assert!(vm2.onboarding_complete);
        assert_eq!(vm2.theme_mode, ThemeMode::FollowOs);
        assert_eq!(vm2.pinned_relays, vec!["se-mma-wg-001".to_string()]);

        let evil = UiPrefs {
            pinned_relays: vec!["ok-1".into(), "bad\u{202E}".into()],
            ..Default::default()
        };
        let mut vm3 = AppViewModel::default();
        evil.apply_to(&mut vm3);
        assert_eq!(vm3.pinned_relays, vec!["ok-1".to_string()]);
    }

    #[test]
    fn malformed_prefs_fall_back_to_none() {
        assert!(UiPrefs::parse("theme = 3").is_none());
        assert!(UiPrefs::parse("unknown_key = true").is_none());
        assert_eq!(UiPrefs::parse(""), Some(UiPrefs::default()));
    }
}
