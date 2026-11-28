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

#[cfg(test)]
mod tests {
    use super::*;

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
