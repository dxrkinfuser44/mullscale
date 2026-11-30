//! Shared text-validation helpers.

/// Control characters plus Unicode format/invisible characters that allow
/// visually identical but distinct strings (zero-width, bidi overrides,
/// variation selectors, tags, fillers). Rejected in every user-visible or
/// matched identifier (SSIDs, names, paths, labels).
pub(crate) fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'                  // soft hyphen
            | '\u{034F}'                // combining grapheme joiner
            | '\u{061C}'                // arabic letter mark
            | '\u{115F}' | '\u{1160}'   // hangul fillers
            | '\u{17B4}' | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'   // mongolian variation selectors / vowel sep
            | '\u{200B}'..='\u{200F}'   // zero-width, LRM/RLM
            | '\u{2028}'..='\u{202E}'   // separators, bidi embedding/override
            | '\u{2060}'..='\u{206F}'   // word joiner, invisible operators, bidi isolates
            | '\u{3164}'                // hangul filler
            | '\u{FE00}'..='\u{FE0F}'   // variation selectors
            | '\u{FEFF}'                // BOM / ZWNBSP
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}' // tags
        )
}

/// Characters that render like a space or like nothing at all, other than the
/// ASCII space. Made visible when displayed, but **not** rejected: real
/// SSIDs may contain them and rejecting would change matching.
fn is_blank_lookalike(c: char) -> bool {
    (c.is_whitespace() && c != ' ') || matches!(c, '\u{2800}' | '\u{FFFC}')
}

fn escape_with(input: &str, keep: fn(char) -> bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if !keep(c) && (is_invisible_or_control(c) || is_blank_lookalike(c)) {
            // Writing to a String cannot fail.
            let _ = write!(out, "⟨U+{:04X}⟩", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Makes control, bidi, invisible and blank look-alike characters visible as
/// `⟨U+XXXX⟩` in a block of text bound for a terminal. Newlines and tabs are
/// kept: use [`escape_terminal_field`] for values from untrusted sources.
pub fn escape_terminal(input: &str) -> String {
    escape_with(input, |c| matches!(c, '\n' | '\t'))
}

/// [`escape_terminal`] for one value that must stay on its line: newlines and
/// tabs are escaped too.
pub fn escape_terminal_field(input: &str) -> String {
    escape_with(input, |_| false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_for_terminals() {
        for (input, block, field) in [
            ("se-got Café ☕", "se-got Café ☕", "se-got Café ☕"),
            ("a\u{1b}[2Jb", "a⟨U+001B⟩[2Jb", "a⟨U+001B⟩[2Jb"),
            ("a\rb\u{7}", "a⟨U+000D⟩b⟨U+0007⟩", "a⟨U+000D⟩b⟨U+0007⟩"),
            ("a\n\tb", "a\n\tb", "a⟨U+000A⟩⟨U+0009⟩b"),
            ("\u{9b}31m", "⟨U+009B⟩31m", "⟨U+009B⟩31m"),
            (
                "x\u{202E}y\u{200B}",
                "x⟨U+202E⟩y⟨U+200B⟩",
                "x⟨U+202E⟩y⟨U+200B⟩",
            ),
            (
                "a\u{a0}b\u{3000}\u{2800}\u{FFFC}",
                "a⟨U+00A0⟩b⟨U+3000⟩⟨U+2800⟩⟨U+FFFC⟩",
                "a⟨U+00A0⟩b⟨U+3000⟩⟨U+2800⟩⟨U+FFFC⟩",
            ),
            (
                "\u{2000}\u{200A}\u{202F}\u{205F}",
                "⟨U+2000⟩⟨U+200A⟩⟨U+202F⟩⟨U+205F⟩",
                "⟨U+2000⟩⟨U+200A⟩⟨U+202F⟩⟨U+205F⟩",
            ),
        ] {
            assert_eq!(escape_terminal(input), block, "{input:?}");
            assert_eq!(escape_terminal_field(input), field, "{input:?}");
        }
    }

    #[test]
    fn classifies() {
        for c in [
            '\0',
            '\n',
            '\u{7f}',
            '\u{200B}',
            '\u{202E}',
            '\u{FEFF}',
            '\u{E0041}',
        ] {
            assert!(is_invisible_or_control(c), "{c:?}");
        }
        for c in ['a', ' ', '\u{e9}', '\u{2615}', '-', '/'] {
            assert!(!is_invisible_or_control(c), "{c:?}");
        }
    }
}
