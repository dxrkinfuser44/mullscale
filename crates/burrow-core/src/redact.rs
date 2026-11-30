//! Secret-redaction helpers for logs and diagnostics.
//!
//! Two layers:
//!
//! 1. **Types**: hold secrets in [`Secret<T>`]. Its `Debug`/`Display` print
//!    `[REDACTED]`, it implements no `Serialize`, and the value is reachable
//!    only through the explicit [`Secret::expose_secret`].
//! 2. **Text scrubbing**: [`Redactor`] removes secrets that slipped into free
//!    text (daemon error strings, LocalAPI payloads, log lines) before they
//!    are logged or exported, and reports which network/account metadata
//!    categories remain so the user can be told before export.
//!
//! Secret patterns are **always** redacted; IPs, SSIDs and hostnames are
//! masked unless the user opts in to including them. If the patterns cannot
//! be compiled the redactor fails closed and replaces the whole text.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Deserializer, Serialize};

pub use crate::text::{escape_terminal, escape_terminal_field};

/// Placeholder printed for secrets.
pub const REDACTED: &str = "[REDACTED]";

/// A secret value that cannot be printed or serialized by accident.
#[derive(Clone, Default)]
pub struct Secret<T>(T);

/// A secret string (account numbers, auth keys, tokens, private keys).
pub type SecretString = Secret<String>;

impl<T> Secret<T> {
    /// Wraps a secret.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Explicit access to the secret value. Call sites are the audit
    /// surface: keep them few and never pass the result to logging.
    pub fn expose_secret(&self) -> &T {
        &self.0
    }

    /// Consumes the wrapper.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Secret<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(d).map(Secret)
    }
}

/// Categories of metadata a diagnostics export can contain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DisclosureCategory {
    /// IP addresses.
    IpAddresses,
    /// Wi-Fi network names.
    Ssids,
    /// Tailnet device/host names.
    Hostnames,
}

impl DisclosureCategory {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            DisclosureCategory::IpAddresses => "ip_addresses",
            DisclosureCategory::Ssids => "ssids",
            DisclosureCategory::Hostnames => "hostnames",
        }
    }
}

/// Kinds of secret that are always removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecretKind {
    /// Tailscale-style auth/API/client keys (`tskey-...`).
    TailnetAuthKey,
    /// Prefixed hex keys (`privkey:`, `nodekey:`, `mkey:`, `discokey:`, `nlpriv:` ...).
    PrefixedKey,
    /// 16-digit VPN account numbers.
    AccountNumber,
    /// Base64 32-byte keys (WireGuard).
    WireGuardKey,
    /// Bearer tokens / Authorization headers.
    BearerToken,
    /// `password=...`, `"PrivateKey": "..."` and similar key/value secrets.
    KeyValueSecret,
}

struct Pattern {
    kind: SecretKind,
    re: Regex,
    /// Capture group holding the prefix to keep (0 = replace whole match).
    keep_group: usize,
}

const PATTERN_SOURCES: &[(SecretKind, &str, usize)] = &[
    (SecretKind::TailnetAuthKey, r"tskey-[A-Za-z0-9_-]+", 0),
    (
        SecretKind::PrefixedKey,
        r"\b((?:privkey|nodekey|mkey|discokey|nlpriv|nlpub|tlpub|chalpub):)[0-9a-fA-F]{32,}",
        1,
    ),
    (
        SecretKind::BearerToken,
        r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]+",
        1,
    ),
    (
        SecretKind::KeyValueSecret,
        r#"(?i)("[a-z0-9_-]*(?:key|token|secret|password|passwd|account)[a-z0-9_-]*"\s*:\s*)"(?:\\.|[^"\\])*""#,
        1,
    ),
    (
        SecretKind::KeyValueSecret,
        r#"(?i)(\b[a-z0-9_-]*(?:key|token|secret|password|passwd|account)[a-z0-9_-]*\s*[=:]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&]+)"#,
        1,
    ),
    (
        SecretKind::AccountNumber,
        r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b",
        0,
    ),
    (
        SecretKind::WireGuardKey,
        r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=",
        0,
    ),
];

static PATTERNS: LazyLock<Option<Vec<Pattern>>> = LazyLock::new(|| {
    PATTERN_SOURCES
        .iter()
        .map(|(kind, src, keep_group)| {
            Regex::new(src).ok().map(|re| Pattern {
                kind: *kind,
                re,
                keep_group: *keep_group,
            })
        })
        .collect()
});

static IP_PATTERN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    // IPv4 dotted quads and IPv6: full 8-group form, or any form containing
    // "::". (Requiring one of those keeps "12:34:56" timestamps intact.)
    Regex::new(
        r"(?x)
        # IPv4-embedded IPv6 must precede the hexadecimal alternatives, or
        # their final IPv4 hextet (e.g. `192`) is only partially replaced.
        (?:
            (?:[0-9A-Fa-f]{1,4}:){1,6}:
            |
            ::(?:[0-9A-Fa-f]{1,4}:){0,5}
        )
        (?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)
        (?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}
        |
        \b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b
        |
        (?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}
        |
        (?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?
        |
        ::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})
        ",
    )
    .ok()
});

/// What to include in clear text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionOptions {
    /// Keep IP addresses (otherwise replaced by `[IP]`).
    pub include_ip_addresses: bool,
    /// Keep SSIDs listed in `known_ssids` (otherwise `[SSID]`).
    pub include_ssids: bool,
    /// Keep hostnames listed in `known_hostnames` (otherwise `[HOST]`).
    pub include_hostnames: bool,
    /// SSIDs known to the service (from profiles and observations).
    pub known_ssids: Vec<String>,
    /// Hostnames known to the service (tailnet peers, self).
    pub known_hostnames: Vec<String>,
}

/// Result of redacting a text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redacted {
    /// Scrubbed text.
    pub text: String,
    /// Number of replacements made.
    pub redactions: usize,
    /// Secret kinds that were found (and removed).
    pub secrets_removed: BTreeSet<SecretKind>,
    /// Metadata categories still present in `text`.
    pub disclosed: BTreeSet<DisclosureCategory>,
}

/// Text scrubber. See the module docs.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    options: RedactionOptions,
}

impl Redactor {
    /// Creates a redactor.
    pub fn new(options: RedactionOptions) -> Self {
        Self { options }
    }

    /// A redactor for logs: secrets, IPs, SSIDs and hostnames all masked.
    pub fn for_logs() -> Self {
        Self::default()
    }

    /// Redacts `input`.
    pub fn redact(&self, input: &str) -> Redacted {
        let Some(patterns) = PATTERNS.as_ref() else {
            return Self::fail_closed();
        };
        let Some(ip_re) = IP_PATTERN.as_ref() else {
            return Self::fail_closed();
        };
        let mut text = input.to_owned();
        let Some((masked, literal_redactions, mut disclosed)) = self.mask_literal_metadata(&text)
        else {
            return Self::fail_closed();
        };
        text = masked;
        let mut redactions = literal_redactions;
        let mut secrets_removed = BTreeSet::new();
        for p in patterns {
            let mut n = 0usize;
            let replaced = p.re.replace_all(&text, |caps: &regex::Captures<'_>| {
                n += 1;
                let keep = if p.keep_group == 0 {
                    ""
                } else {
                    caps.get(p.keep_group).map_or("", |m| m.as_str())
                };
                format!("{keep}{REDACTED}")
            });
            if n > 0 {
                text = replaced.into_owned();
                redactions += n;
                secrets_removed.insert(p.kind);
            }
        }

        if self.options.include_ip_addresses {
            if ip_re.is_match(&text) {
                disclosed.insert(DisclosureCategory::IpAddresses);
            }
        } else {
            let mut n = 0usize;
            let replaced = ip_re.replace_all(&text, |_: &regex::Captures<'_>| {
                n += 1;
                "[IP]"
            });
            if n > 0 {
                text = replaced.into_owned();
                redactions += n;
            }
        }

        Redacted {
            text,
            redactions,
            secrets_removed,
            disclosed,
        }
    }

    fn fail_closed() -> Redacted {
        Redacted {
            text: format!("{REDACTED} (redaction unavailable)"),
            redactions: 1,
            secrets_removed: BTreeSet::new(),
            disclosed: BTreeSet::new(),
        }
    }

    fn mask_literal_metadata(
        &self,
        input: &str,
    ) -> Option<(String, usize, BTreeSet<DisclosureCategory>)> {
        let mut candidates = Vec::new();
        let mut disclosed = BTreeSet::new();
        for (items, include, tag, category, case_insensitive) in [
            (
                &self.options.known_ssids,
                self.options.include_ssids,
                "[SSID]",
                DisclosureCategory::Ssids,
                false,
            ),
            (
                &self.options.known_hostnames,
                self.options.include_hostnames,
                "[HOST]",
                DisclosureCategory::Hostnames,
                true,
            ),
        ] {
            for item in items.iter().filter(|item| !item.is_empty()) {
                let source = if case_insensitive {
                    format!("(?i:{})", regex::escape(item))
                } else {
                    regex::escape(item)
                };
                let matcher = RegexBuilder::new(&source).build().ok()?;
                let mut found = false;
                for matched in boundary_matches(&matcher, input) {
                    found = true;
                    if !include {
                        candidates.push((matched.start(), matched.end(), tag, category));
                    }
                }
                if found && include {
                    disclosed.insert(category);
                }
            }
        }
        candidates.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| right.1.cmp(&left.1)));

        let mut output = String::with_capacity(input.len());
        let mut cursor = 0;
        let mut redactions = 0;
        for (start, end, tag, _) in candidates {
            if start < cursor {
                continue;
            }
            output.push_str(&input[cursor..start]);
            output.push_str(tag);
            cursor = end;
            redactions += 1;
        }
        output.push_str(&input[cursor..]);
        Some((output, redactions, disclosed))
    }
}

/// Matches of `matcher` in `input` that are whole tokens: a match whose first
/// (last) character is alphanumeric must not touch an alphanumeric character
/// before (after) it. A peer named `a` or `fail` therefore masks the name
/// itself, not the letters inside `failed` or `available`. Names are still
/// masked next to punctuation (`laptop.tail.ts.net`, `se-got`), which errs on
/// the private side.
fn boundary_matches<'a>(
    matcher: &'a Regex,
    input: &'a str,
) -> impl Iterator<Item = regex::Match<'a>> + 'a {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at <= input.len() {
            let m = matcher.find_at(input, at)?;
            let before_ok = !m.as_str().chars().next().is_some_and(char::is_alphanumeric)
                || !input[..m.start()]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric);
            let after_ok = !m
                .as_str()
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
                || !input[m.end()..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric);
            if before_ok && after_ok {
                at = m.end().max(m.start() + 1);
                return Some(m);
            }
            // Retry just past this start so overlapping matches are seen.
            at = m.start() + input[m.start()..].chars().next().map_or(1, char::len_utf8);
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const WG_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    #[test]
    fn patterns_compile() {
        assert!(PATTERNS.is_some());
        assert!(IP_PATTERN.is_some());
    }

    #[test]
    fn secret_never_prints() {
        let s = SecretString::new("tskey-auth-abc123".into());
        assert_eq!(format!("{s}"), REDACTED);
        assert_eq!(format!("{s:?}"), REDACTED);
        assert_eq!(format!("{:?}", Some(&s)), format!("Some({REDACTED})"));
        assert_eq!(s.expose_secret(), "tskey-auth-abc123");
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Login {
            user: String,
            key: SecretString,
        }
        let l: Login = serde_json::from_str(r#"{"user":"u","key":"hunter2"}"#).unwrap();
        assert!(!format!("{l:?}").contains("hunter2"));
    }

    #[test]
    fn removes_secrets() {
        let r = Redactor::for_logs();
        let cases = [
            (
                "auth with tskey-auth-kAbC123CNTRL-xyzXYZ0123 failed",
                "tskey",
            ),
            ("account 1234567890123456 expired", "1234567890123456"),
            ("account 1234 5678 9012 3456 expired", "9012"),
            (&format!("PrivateKey = {WG_KEY}"), "yAnz5"),
            (&format!("peer {WG_KEY} handshake"), "yAnz5"),
            (
                "privkey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "0123456789abcdef",
            ),
            ("Authorization: Bearer eyJhbGciOi.payload.sig", "eyJhbGciOi"),
            (r#"{"AuthKey":"secret-value","Other":1}"#, "secret-value"),
            (r#"{"private_key": "abc def"}"#, "abc def"),
            ("password=hunter2&user=bob", "hunter2"),
            ("token: abc.def", "abc.def"),
            ("MULLVAD_ACCOUNT=9999888877776666", "9999888877776666"),
            (r#"{"auth-key":"ab\"cd"}"#, "ab"),
            (r#"{"x-auth-token":"s\"ecret"}"#, "ecret"),
        ];
        for (input, secret) in cases {
            let out = r.redact(input);
            assert!(!out.text.contains(secret), "{input:?} -> {:?}", out.text);
            assert!(out.redactions > 0);
            assert!(out.text.contains(REDACTED));
        }
    }

    #[test]
    fn keeps_structure_and_non_secrets() {
        let r = Redactor::for_logs();
        let out = r.redact("tunnel state: connected; relay se-got-wg-001; mode A");
        assert_eq!(
            out.text,
            "tunnel state: connected; relay se-got-wg-001; mode A"
        );
        assert_eq!(out.redactions, 0);
        let out = r.redact(r#"{"AuthKey":"x"}"#);
        assert_eq!(out.text, format!(r#"{{"AuthKey":{REDACTED}}}"#));
    }

    #[test]
    fn masks_metadata_unless_included() {
        let opts = RedactionOptions {
            known_ssids: vec!["Home Net".into()],
            known_hostnames: vec!["laptop.tail1234.ts.net".into(), "laptop".into()],
            ..RedactionOptions::default()
        };
        let text = "ssid Home Net, peer laptop.tail1234.ts.net at 100.101.1.2 and fd7a:115c:a1e0::1, gw 192.168.1.1";
        let out = Redactor::new(opts.clone()).redact(text);
        assert_eq!(
            out.text,
            "ssid [SSID], peer [HOST] at [IP] and [IP], gw [IP]"
        );
        assert!(out.disclosed.is_empty());

        let out = Redactor::new(RedactionOptions {
            include_ip_addresses: true,
            include_ssids: true,
            include_hostnames: true,
            ..opts
        })
        .redact(text);
        assert_eq!(out.text, text);
        assert_eq!(
            out.disclosed,
            [
                DisclosureCategory::IpAddresses,
                DisclosureCategory::Ssids,
                DisclosureCategory::Hostnames
            ]
            .into_iter()
            .collect()
        );
    }

    #[test]
    fn masks_ipv4_embedded_ipv6_without_leaking_suffixes() {
        let out = Redactor::for_logs()
            .redact("mapped ::ffff:192.168.1.1 and embedded 2001:db8::192.0.2.1");
        assert_eq!(out.text, "mapped [IP] and embedded [IP]");
    }

    #[test]
    fn literal_metadata_never_mutates_redaction_markers() {
        let out = Redactor::new(RedactionOptions {
            known_ssids: vec!["D".into(), "RED".into(), "SSID".into()],
            known_hostnames: vec!["host".into()],
            ..RedactionOptions::default()
        })
        .redact("D RED SSID HOST");
        assert_eq!(out.text, "[SSID] [SSID] [SSID] [HOST]");

        let out = Redactor::new(RedactionOptions {
            known_hostnames: vec!["laptop.tail1234.ts.net".into()],
            ..RedactionOptions::default()
        })
        .redact("LAPTOP.TAIL1234.TS.NET");
        assert_eq!(out.text, "[HOST]");
    }

    #[test]
    fn short_names_match_whole_tokens_only() {
        let out = Redactor::new(RedactionOptions {
            known_hostnames: vec!["a".into(), "fail".into(), "xa a".into()],
            known_ssids: vec!["Net".into()],
            ..RedactionOptions::default()
        })
        .redact("connection failed: peer a is available, fail! xa a, Network Net-5 (Net)");
        assert_eq!(
            out.text,
            "connection failed: peer [HOST] is available, [HOST]! [HOST], Network [SSID]-5 ([SSID])"
        );
    }

    proptest! {
        /// Embedded secrets are removed regardless of surrounding text and
        /// options.
        #[test]
        fn embedded_secrets_always_removed(
            prefix in "[a-zA-Z ,.:]{0,20}",
            suffix in "[a-zA-Z ,.:]{0,20}",
            key in "[A-Za-z0-9]{10,30}",
            digits in proptest::collection::vec(0u8..10, 16),
            include_all in any::<bool>(),
        ) {
            let account: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
            let auth = format!("tskey-auth-{key}");
            let text = format!("{prefix} {auth} {suffix} acct {account} end");
            let r = Redactor::new(RedactionOptions {
                include_ip_addresses: include_all,
                include_ssids: include_all,
                include_hostnames: include_all,
                ..RedactionOptions::default()
            });
            let out = r.redact(&text);
            prop_assert!(!out.text.contains(&auth));
            prop_assert!(!out.text.contains(&account));
        }

        /// Redaction never panics and is idempotent.
        #[test]
        fn idempotent(text in "\\PC{0,200}") {
            let r = Redactor::for_logs();
            let once = r.redact(&text);
            let twice = r.redact(&once.text);
            prop_assert_eq!(&twice.text, &once.text);
        }
    }
}
