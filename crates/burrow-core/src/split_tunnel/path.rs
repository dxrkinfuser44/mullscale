//! Executable path selectors.
//!
//! Paths are validated against an explicit [`PathFlavor`] (never the host
//! OS) and must be absolute, normalized and unambiguous. Anything that could
//! alias another file or be expanded by a shell/OS is rejected rather than
//! interpreted.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::RuleError;
use crate::text::is_invisible_or_control;

/// Maximum accepted path length in bytes.
pub const PATH_MAX_BYTES: usize = 4096;

/// Path syntax family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PathFlavor {
    /// POSIX paths (Linux).
    Unix,
    /// Win32 drive-letter paths (Windows).
    Windows,
}

impl PathFlavor {
    /// Stable lowercase tag used in canonical keys.
    pub const fn tag(self) -> &'static str {
        match self {
            PathFlavor::Unix => "unix",
            PathFlavor::Windows => "windows",
        }
    }
}

/// A validated, canonical absolute executable path.
///
/// * Unix: case-sensitive, `/`-separated, canonical form equals the input.
/// * Windows: `X:\...` drive-letter paths only; `/` is normalized to `\`;
///   comparison and the canonical form are case-insensitive (lowercased);
///   only `.exe` files are accepted.
///
/// Equality, ordering and hashing use `(flavor, canonical)` only. The serde
/// form is re-validated on deserialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "RawExecutablePath", into = "RawExecutablePath")]
pub struct ExecutablePath {
    flavor: PathFlavor,
    /// Canonical comparison form.
    canonical: String,
    /// Normalized form preserving the user's case (Windows) for display.
    display: String,
}

impl PartialEq for ExecutablePath {
    fn eq(&self, other: &Self) -> bool {
        self.flavor == other.flavor && self.canonical == other.canonical
    }
}

impl Eq for ExecutablePath {}

impl std::hash::Hash for ExecutablePath {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.flavor.hash(state);
        self.canonical.hash(state);
    }
}

impl PartialOrd for ExecutablePath {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExecutablePath {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.flavor, &self.canonical).cmp(&(other.flavor, &other.canonical))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExecutablePath {
    path: String,
    flavor: PathFlavor,
}

impl TryFrom<RawExecutablePath> for ExecutablePath {
    type Error = RuleError;
    fn try_from(r: RawExecutablePath) -> Result<Self, Self::Error> {
        Self::parse(&r.path, r.flavor)
    }
}

impl From<ExecutablePath> for RawExecutablePath {
    fn from(p: ExecutablePath) -> Self {
        Self {
            path: p.display,
            flavor: p.flavor,
        }
    }
}

/// Characters that are glob/shell/env-expansion metacharacters on some
/// platform. Rejected so a selector can never mean "a pattern".
const META_CHARS: &[char] = &[
    '*', '?', '[', ']', '{', '}', '$', '%', '`', '<', '>', '|', '"',
];

const WINDOWS_RESERVED: &[&str] = &[
    "con",
    "prn",
    "aux",
    "nul",
    "conin$",
    "conout$",
    "com0",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "lpt0",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
    "com\u{b9}",
    "com\u{b2}",
    "com\u{b3}",
    "lpt\u{b9}",
    "lpt\u{b2}",
    "lpt\u{b3}",
];

impl ExecutablePath {
    /// Validates `raw` as an absolute executable path of `flavor`.
    pub fn parse(raw: &str, flavor: PathFlavor) -> Result<Self, RuleError> {
        if raw.is_empty() {
            return Err(RuleError::EmptyPath);
        }
        if raw.len() > PATH_MAX_BYTES {
            return Err(RuleError::PathTooLong);
        }
        if raw.chars().any(is_invisible_or_control) {
            return Err(RuleError::PathInvalidCharacters);
        }
        if flavor == PathFlavor::Windows && (raw.starts_with("\\\\") || raw.starts_with("//")) {
            // UNC, device and verbatim paths (checked before the wildcard check so
            // verbatim-prefix paths report the precise error).
            return Err(RuleError::PathUncOrDevice);
        }
        if raw.contains(META_CHARS) {
            return Err(RuleError::PathWildcardOrExpansion);
        }
        match flavor {
            PathFlavor::Unix => Self::parse_unix(raw),
            PathFlavor::Windows => Self::parse_windows(raw),
        }
    }

    fn parse_unix(raw: &str) -> Result<Self, RuleError> {
        let Some(rest) = raw.strip_prefix('/') else {
            return Err(RuleError::PathNotAbsolute);
        };
        if rest.is_empty() || rest.ends_with('/') {
            return Err(RuleError::PathNotAFile);
        }
        for comp in rest.split('/') {
            check_component_common(comp)?;
        }
        if raw.contains('\\') {
            // Legal in POSIX names but confusable with Windows separators.
            return Err(RuleError::PathInvalidCharacters);
        }
        Ok(Self {
            flavor: PathFlavor::Unix,
            canonical: raw.to_owned(),
            display: raw.to_owned(),
        })
    }

    fn parse_windows(raw: &str) -> Result<Self, RuleError> {
        let normalized = raw.replace('/', "\\");
        if normalized.starts_with("\\\\") {
            // UNC (\\server\share), device (\\.\) and verbatim (\\?\) paths.
            return Err(RuleError::PathUncOrDevice);
        }
        let bytes = normalized.as_bytes();
        let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if !has_drive {
            return Err(RuleError::PathNotAbsolute);
        }
        if bytes.get(2) != Some(&b'\\') {
            // "C:foo" is drive-relative.
            return Err(RuleError::PathNotAbsolute);
        }
        let rest = &normalized[3..];
        if rest.is_empty() || rest.ends_with('\\') {
            return Err(RuleError::PathNotAFile);
        }
        for comp in rest.split('\\') {
            check_component_common(comp)?;
            if comp.contains(':') {
                // Alternate data streams / second drive specifier.
                return Err(RuleError::PathInvalidCharacters);
            }
            if comp.ends_with('.') || comp.ends_with(' ') || comp.starts_with(' ') {
                // Win32 strips trailing dots/spaces, so these alias other names.
                return Err(RuleError::PathAmbiguousAlias);
            }
            if is_short_name(comp) {
                return Err(RuleError::PathAmbiguousAlias);
            }
            let lower = comp.to_lowercase();
            let stem = lower.split('.').next().unwrap_or("");
            if WINDOWS_RESERVED.contains(&stem) {
                return Err(RuleError::PathReservedName);
            }
        }
        let display = format!(
            "{}{}",
            normalized[..1].to_ascii_uppercase(),
            &normalized[1..]
        );
        let canonical = display.to_lowercase();
        if !canonical.ends_with(".exe") {
            return Err(RuleError::PathNotExecutable);
        }
        Ok(Self {
            flavor: PathFlavor::Windows,
            canonical,
            display,
        })
    }

    /// Path flavor.
    pub fn flavor(&self) -> PathFlavor {
        self.flavor
    }

    /// Canonical comparison form (lowercased on Windows).
    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    /// Normalized display form.
    pub fn display_path(&self) -> &str {
        &self.display
    }

    /// Final path component in canonical form.
    pub fn file_name(&self) -> &str {
        let sep = match self.flavor {
            PathFlavor::Unix => '/',
            PathFlavor::Windows => '\\',
        };
        self.canonical
            .rsplit(sep)
            .next()
            .unwrap_or(self.canonical.as_str())
    }

    /// Lowercased file name with a trailing `.exe` removed: used for the
    /// protected-component denylist, which is deliberately case-insensitive
    /// on every platform.
    pub fn protected_match_key(&self) -> String {
        let lower = self.file_name().to_lowercase();
        match lower.strip_suffix(".exe") {
            Some(stem) => stem.to_owned(),
            None => lower,
        }
    }
}

impl fmt::Display for ExecutablePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display)
    }
}

fn check_component_common(comp: &str) -> Result<(), RuleError> {
    if comp.is_empty() {
        return Err(RuleError::PathEmptyComponent);
    }
    if comp == "." || comp == ".." {
        return Err(RuleError::PathTraversal);
    }
    if comp.starts_with('~') {
        return Err(RuleError::PathAmbiguousAlias);
    }
    Ok(())
}

/// 8.3 short names such as `PROGRA~1` alias long names.
fn is_short_name(comp: &str) -> bool {
    let b = comp.as_bytes();
    b.windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn unix(s: &str) -> Result<ExecutablePath, RuleError> {
        ExecutablePath::parse(s, PathFlavor::Unix)
    }
    fn win(s: &str) -> Result<ExecutablePath, RuleError> {
        ExecutablePath::parse(s, PathFlavor::Windows)
    }

    #[test]
    fn unix_accepts_normal_paths() {
        let p = unix("/usr/bin/firefox").unwrap();
        assert_eq!(p.canonical(), "/usr/bin/firefox");
        assert_eq!(p.file_name(), "firefox");
        assert!(unix("/opt/My App/bin/app-1.2").is_ok());
        assert!(unix("/usr/bin/café").is_ok());
    }

    #[test]
    fn unix_rejects() {
        use RuleError::*;
        let cases = [
            ("", EmptyPath),
            ("usr/bin/x", PathNotAbsolute),
            ("./x", PathNotAbsolute),
            ("~/bin/x", PathNotAbsolute),
            ("/", PathNotAFile),
            ("/usr/bin/", PathNotAFile),
            ("/usr//bin/x", PathEmptyComponent),
            ("/usr/../bin/x", PathTraversal),
            ("/usr/./bin/x", PathTraversal),
            ("/usr/bin/*", PathWildcardOrExpansion),
            ("/usr/bin/fire?ox", PathWildcardOrExpansion),
            ("/usr/bin/[a]", PathWildcardOrExpansion),
            ("/home/$USER/x", PathWildcardOrExpansion),
            ("/usr/bin/x\0", PathInvalidCharacters),
            ("/usr/bin/x\n", PathInvalidCharacters),
            ("/usr/bin/x\u{200B}", PathInvalidCharacters),
            ("/usr/bin\\x", PathInvalidCharacters),
            ("/usr/~x/y", PathAmbiguousAlias),
        ];
        for (s, e) in cases {
            assert_eq!(unix(s), Err(e), "{s:?}");
        }
        assert_eq!(unix(&format!("/{}", "a".repeat(5000))), Err(PathTooLong));
    }

    #[test]
    fn windows_accepts_and_canonicalizes() {
        let p = win(r"c:/Program Files/Firefox/firefox.EXE").unwrap();
        assert_eq!(p.display_path(), r"C:\Program Files\Firefox\firefox.EXE");
        assert_eq!(p.canonical(), r"c:\program files\firefox\firefox.exe");
        assert_eq!(p.file_name(), "firefox.exe");
        assert_eq!(p.protected_match_key(), "firefox");
        // Case variants are the same executable on Windows...
        assert_eq!(
            win(r"C:\Program Files\Firefox\firefox.exe").unwrap(),
            win(r"c:\PROGRAM FILES\firefox\FIREFOX.exe").unwrap()
        );
        // ...but not on Unix.
        assert_ne!(unix("/usr/bin/X").unwrap(), unix("/usr/bin/x").unwrap());
    }

    #[test]
    fn windows_rejects() {
        use RuleError::*;
        let cases = [
            (r"\\server\share\x.exe", PathUncOrDevice),
            (r"\\?\C:\x.exe", PathUncOrDevice),
            (r"\\.\pipe\x.exe", PathUncOrDevice),
            ("//server/share/x.exe", PathUncOrDevice),
            (r"\Windows\x.exe", PathNotAbsolute),
            (r"C:x.exe", PathNotAbsolute),
            (r"x.exe", PathNotAbsolute),
            (r"C:\", PathNotAFile),
            (r"C:\dir\", PathNotAFile),
            (r"C:\a\..\x.exe", PathTraversal),
            (r"C:\a\\x.exe", PathEmptyComponent),
            (r"C:\a\x.exe:ads", PathInvalidCharacters),
            (r"C:\a.\x.exe", PathAmbiguousAlias),
            (r"C:\a \x.exe", PathAmbiguousAlias),
            (r"C:\x.exe.", PathAmbiguousAlias),
            (r"C:\PROGRA~1\x.exe", PathAmbiguousAlias),
            (r"C:\a\con.exe", PathReservedName),
            (r"C:\NUL\x.exe", PathReservedName),
            (r"C:\a\COM1.txt.exe", PathReservedName),
            (r"C:\a\x.bat", PathNotExecutable),
            (r"C:\a\x", PathNotExecutable),
            (r"C:\a\*.exe", PathWildcardOrExpansion),
            (r"%PROGRAMFILES%\x.exe", PathWildcardOrExpansion),
            (r"C:\a\x<.exe", PathWildcardOrExpansion),
        ];
        for (s, e) in cases {
            assert_eq!(win(s), Err(e), "{s:?}");
        }
    }

    proptest! {
        /// Parsing never panics, and accepted paths are absolute, contain no
        /// traversal/empty components, and are idempotent under re-parsing.
        #[test]
        fn parse_is_total_and_idempotent(s in "[/\\\\a-zA-Z0-9.~ :*?$%_-]{0,40}", windows in any::<bool>()) {
            let flavor = if windows { PathFlavor::Windows } else { PathFlavor::Unix };
            if let Ok(p) = ExecutablePath::parse(&s, flavor) {
                let sep = if windows { '\\' } else { '/' };
                let comps: Vec<&str> = p.canonical().split(sep).collect();
                prop_assert!(comps.len() >= 2);
                for c in &comps[1..] {
                    prop_assert!(!c.is_empty() && *c != "." && *c != "..");
                }
                let again = ExecutablePath::parse(p.display_path(), flavor).unwrap();
                prop_assert_eq!(again.canonical(), p.canonical());
            }
        }
    }
}
