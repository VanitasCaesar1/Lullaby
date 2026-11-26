//! Input sanitization — strips HTML/XSS from user-provided strings.
//! Uses `ammonia` (a battle-tested HTML sanitizer) in strict mode (no tags allowed).

/// Strip all HTML tags and attributes, returning plain text only.
/// Uses ammonia with an empty tag set — strips tags but preserves plain text
/// (unlike `clean_text` which HTML-encodes everything including spaces).
pub fn clean(input: &str) -> String {
    ammonia::Builder::new()
        .tags(std::collections::HashSet::new())
        .clean(input)
        .to_string()
        .trim()
        .to_string()
}

/// Sanitize an optional string field.
pub fn clean_opt(input: &Option<String>) -> Option<String> {
    input.as_ref().and_then(|s| {
        let cleaned = clean(s);
        if cleaned.is_empty() {
            return None;
        }
        Some(cleaned)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_html_tags() {
        assert_eq!(clean("<b>hello</b>"), "hello");
    }

    #[test]
    fn strips_script_tags() {
        let input = "<script>alert('xss')</script>Normal text";
        let result = clean(input);
        assert!(!result.contains("<script>"));
        assert!(result.contains("Normal text"));
    }

    #[test]
    fn preserves_plain_text() {
        assert_eq!(clean("Dr. John Smith"), "Dr. John Smith");
    }

    #[test]
    fn trims_whitespace() {
        assert_eq!(clean("  hello  "), "hello");
    }

    #[test]
    fn handles_none() {
        assert_eq!(clean_opt(&None), None);
    }

    #[test]
    fn handles_empty_after_clean() {
        assert_eq!(clean_opt(&Some("   ".to_string())), None);
    }
}
