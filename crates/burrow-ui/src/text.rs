//! Rendering helpers for untrusted text (`screens.md` §2.4 item 8).

/// Render untrusted text (SSIDs, labels, paths, peer names) so spoofed
/// look-alikes are distinguishable: control, bidi and invisible characters
/// become `⟨U+XXXX⟩`, and leading/trailing spaces become `␠`.
pub fn escape_untrusted_text(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let lead = chars.iter().take_while(|c| **c == ' ').count();
    let trail = if lead == chars.len() {
        0
    } else {
        chars.iter().rev().take_while(|c| **c == ' ').count()
    };
    let mut out = String::with_capacity(input.len());
    for (idx, ch) in chars.iter().enumerate() {
        let edge_space = *ch == ' ' && (idx < lead || idx >= chars.len() - trail);
        if edge_space {
            out.push('␠');
        } else if ch.is_control() || is_bidi_or_invisible(*ch) || is_blank_lookalike(*ch) {
            out.push_str(&format!("⟨U+{:04X}⟩", *ch as u32));
        } else {
            out.push(*ch);
        }
    }
    out
}

/// Characters that render like a space or like nothing (no-break and
/// typographic spaces, ideographic space, braille blank, object replacement)
/// but are not the ASCII space: shown as code points so two names that differ
/// only by such a character are distinguishable.
fn is_blank_lookalike(ch: char) -> bool {
    (ch.is_whitespace() && ch != ' ') || matches!(ch, '\u{2800}' | '\u{FFFC}')
}

const fn is_bidi_or_invisible(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFFB
            | 0xE0000..=0xE007F
    )
}

/// Host of a tailnet login URL, or `None` when the URL must not be opened.
///
/// Parsed rather than prefix-checked: the scheme must be `https`, the
/// authority must have no user info (`https://login.tailscale.com@evil/`),
/// no whitespace or control characters, and the host must be plain ASCII
/// (letters, digits, `-`, `.`; punycode is shown as is) so the host the user
/// reads is the host that is opened.
pub fn login_url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if port.is_some_and(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let valid = !host.is_empty()
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid.then(|| host.to_ascii_lowercase())
}

/// Truncate to `max` characters with an ellipsis (display only; the full
/// value stays in the accessible name / tooltip).
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_edge_spaces_bidi_and_controls() {
        assert_eq!(
            escape_untrusted_text(" Cafe\u{202E}WiFi "),
            "␠Cafe⟨U+202E⟩WiFi␠"
        );
        assert_eq!(escape_untrusted_text("  a b  "), "␠␠a b␠␠");
        assert_eq!(
            escape_untrusted_text("a\u{200B}b\tc"),
            "a⟨U+200B⟩b⟨U+0009⟩c"
        );
        assert_eq!(escape_untrusted_text("   "), "␠␠␠");
        assert_eq!(escape_untrusted_text("Café-Free"), "Café-Free");
        assert_eq!(
            escape_untrusted_text("a\u{a0}b\u{3000}c\u{2800}d\u{FFFC}e\u{2003}"),
            "a⟨U+00A0⟩b⟨U+3000⟩c⟨U+2800⟩d⟨U+FFFC⟩e⟨U+2003⟩"
        );
    }

    #[test]
    fn login_url_host_table() {
        for (url, host) in [
            (
                "https://login.tailscale.com/a/abc123",
                Some("login.tailscale.com"),
            ),
            (
                "https://Login.Example.com:8443/x?y#z",
                Some("login.example.com"),
            ),
            ("https://example.com", Some("example.com")),
            ("http://login.tailscale.com/a", None),
            ("https://login.tailscale.com@evil.example/a", None),
            ("https://user:pw@evil.example/", None),
            ("https://evil.example\\@login.tailscale.com/", None),
            ("https://exa mple.com/", None),
            ("https://example.com/\n", None),
            ("https://\u{0440}aypal.com/", None),
            ("https://[::1]/", None),
            ("https://example.com:/", None),
            ("https://example.com:80a/", None),
            ("https:///path", None),
            ("https://.example.com/", None),
            ("https://a..b/", None),
            ("javascript:alert(1)", None),
            ("", None),
        ] {
            assert_eq!(login_url_host(url).as_deref(), host, "{url:?}");
        }
    }

    #[test]
    fn truncates_with_ellipsis() {
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
        assert_eq!(truncate_chars("abc", 4), "abc");
    }
}
