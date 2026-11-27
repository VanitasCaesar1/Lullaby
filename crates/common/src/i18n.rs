//! The languages of the hosted pages and the emails, and how a request picks one.
//!
//! Lullaby ships message catalogues for [`SUPPORTED`] (the web app's `web/src/i18n/*.ts`, the
//! emails' [`crate::email`] strings). A request's language is the first supported one of, in
//! order: the OpenID Connect `ui_locales` parameter (space-separated tags, best first), the
//! browser's `Accept-Language` (by quality), then the deployment's default (`[i18n]
//! default_locale`, `DEFAULT_LOCALE`), then English. A tag matches a supported language by its
//! primary subtag (`hi-IN` is `hi`); any other language is English.

/// Languages with a full catalogue: English and Hindi.
pub const SUPPORTED: &[&str] = &["en", "hi"];

/// The language every catalogue is checked against, and the last resort.
pub const FALLBACK: &str = "en";

/// Each supported language's own name, for a language picker.
pub const NATIVE_NAMES: &[(&str, &str)] = &[("en", "English"), ("hi", "हिन्दी")];

/// The supported language `tag` names, if any (`hi-IN` is `hi`; `*`, junk and other languages are none).
pub fn supported(tag: &str) -> Option<&'static str> {
    let primary = tag
        .trim()
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    SUPPORTED.iter().copied().find(|s| *s == primary)
}

/// `Accept-Language` as tags, best first (by `q`, then order; `q=0` and `*` dropped).
pub fn accept_language(header: &str) -> Vec<String> {
    let mut tags: Vec<(u16, usize, String)> = header
        .split(',')
        .take(32)
        .enumerate()
        .filter_map(|(i, part)| {
            let mut pieces = part.split(';');
            let tag = pieces.next()?.trim();
            if tag.is_empty() || tag == "*" || tag.len() > 35 {
                return None;
            }
            let mut q = 1000u16;
            for p in pieces {
                if let Some(v) = p.trim().strip_prefix("q=") {
                    q = v
                        .trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|q| (0.0..=1.0).contains(q))
                        .map(|q| (q * 1000.0).round() as u16)
                        .unwrap_or(0);
                }
            }
            (q > 0).then(|| (q, i, tag.to_string()))
        })
        .collect();
    tags.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    tags.into_iter().map(|(_, _, t)| t).collect()
}

/// The language of a request: `ui_locales`, then `Accept-Language`, then `default`, then English.
pub fn negotiate(
    ui_locales: Option<&str>,
    accept_language_header: Option<&str>,
    default: &str,
) -> &'static str {
    let from_ui = ui_locales
        .into_iter()
        .flat_map(|v| v.split_whitespace())
        .take(16)
        .find_map(supported);
    if let Some(l) = from_ui {
        return l;
    }
    let from_header = accept_language_header
        .map(accept_language)
        .unwrap_or_default()
        .iter()
        .find_map(|t| supported(t));
    from_header
        .or_else(|| supported(default))
        .unwrap_or(FALLBACK)
}

/// The page language for tags already in preference order (`ui_locales` first, then
/// `Accept-Language`): the first supported one, else `default`, else English.
pub fn pick(wanted: &[String], default: &str) -> &'static str {
    wanted
        .iter()
        .find_map(|t| supported(t))
        .or_else(|| supported(default))
        .unwrap_or(FALLBACK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_locales_wins_then_accept_language_then_the_default() {
        assert_eq!(negotiate(Some("hi"), Some("en"), "en"), "hi");
        assert_eq!(negotiate(Some("fr-CA hi-IN"), Some("en"), "en"), "hi");
        // Spanish is not offered: it falls through like any other language.
        assert_eq!(negotiate(Some("es-MX"), Some("es"), "en"), "en");
        assert_eq!(negotiate(Some("fr de"), Some("hi-IN,en;q=0.5"), "en"), "hi");
        assert_eq!(negotiate(None, Some("fr, es;q=0.8, hi;q=0.9"), "en"), "hi");
        assert_eq!(negotiate(None, Some("fr, de"), "es"), "en");
        assert_eq!(negotiate(None, None, "hi"), "hi");
        assert_eq!(negotiate(None, None, "xx"), "en");
        assert_eq!(negotiate(Some(""), Some(""), ""), "en");
    }

    #[test]
    fn accept_language_orders_by_quality_and_drops_zero_and_junk() {
        assert_eq!(
            accept_language("en;q=0.2, hi-IN, es;q=0.9, *;q=0.5, fr;q=0"),
            vec!["hi-IN", "es", "en"]
        );
        assert_eq!(accept_language("es;q=abc, en"), vec!["en"]);
        assert!(accept_language("").is_empty());
    }

    #[test]
    fn pick_takes_the_first_supported_tag_then_the_default() {
        let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pick(&w(&["fr", "es-MX", "hi"]), "en"), "hi");
        assert_eq!(pick(&w(&["fr"]), "hi"), "hi");
        assert_eq!(pick(&[], "xx"), "en");
    }

    #[test]
    fn a_tag_matches_by_its_primary_subtag() {
        assert_eq!(supported("es-419"), None);
        assert_eq!(supported("HI_in"), Some("hi"));
        assert_eq!(supported("eng"), None);
        assert_eq!(supported("*"), None);
        for (code, _) in NATIVE_NAMES {
            assert!(SUPPORTED.contains(code));
        }
        assert_eq!(NATIVE_NAMES.len(), SUPPORTED.len());
    }
}
