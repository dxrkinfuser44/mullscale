//! Lite UI preferences (theme, pinned relays) in their own file next to the
//! full UI's, so the two front-ends never overwrite each other's settings.
//! Nothing security-relevant lives here.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use burrow_ui::prefs::{MAX_PINNED, UiPrefs};

use crate::model::ThemeChoice;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LitePrefs {
    /// "system" | "light" | "dark".
    pub theme: String,
    pub pinned_relays: Vec<String>,
}

impl LitePrefs {
    pub fn new(theme: ThemeChoice, pinned: &[String]) -> Self {
        Self {
            theme: theme.as_str().to_string(),
            pinned_relays: pinned
                .iter()
                .filter(|h| is_plausible_hostname(h))
                .take(MAX_PINNED)
                .cloned()
                .collect(),
        }
    }

    pub fn theme(&self) -> ThemeChoice {
        ThemeChoice::parse(&self.theme)
    }

    pub fn pinned(&self) -> Vec<String> {
        Self::new(self.theme(), &self.pinned_relays).pinned_relays
    }

    pub fn parse(text: &str) -> Option<Self> {
        toml::from_str(text).ok()
    }

    pub fn path() -> Option<PathBuf> {
        UiPrefs::path().map(|p| p.with_file_name("ui-lite.toml"))
    }

    pub fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::path().ok_or("no per-user config directory")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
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
    fn round_trip_and_sanitise() {
        let p = LitePrefs::new(
            ThemeChoice::Dark,
            &["se-got-wg-001".into(), "bad\u{202E}".into()],
        );
        let text = toml::to_string(&p).expect("serialize");
        let back = LitePrefs::parse(&text).expect("parse");
        assert_eq!(back.theme(), ThemeChoice::Dark);
        assert_eq!(back.pinned(), vec!["se-got-wg-001".to_string()]);
        assert!(LitePrefs::parse("nope = 1").is_none());
        assert_eq!(
            LitePrefs::parse("").map(|p| p.theme()),
            Some(ThemeChoice::System)
        );
    }

    #[test]
    fn uses_its_own_file() {
        if let (Some(a), Some(b)) = (LitePrefs::path(), UiPrefs::path()) {
            assert_ne!(a, b);
            assert_eq!(a.parent(), b.parent());
        }
    }
}
