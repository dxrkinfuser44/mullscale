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
        } else if ch.is_control() || is_bidi_or_invisible(*ch) {
            out.push_str(&format!("⟨U+{:04X}⟩", *ch as u32));
        } else {
            out.push(*ch);
        }
    }
    out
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
    }

    #[test]
    fn truncates_with_ellipsis() {
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
        assert_eq!(truncate_chars("abc", 4), "abc");
    }
}
