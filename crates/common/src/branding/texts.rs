//! The words of the hosted pages and the emails that an operator may change, by key.
//!
//! Every key has an English default (the words the pages and emails use when nothing is set) and a
//! fixed set of placeholders it may use. Overrides are stored per language (`{"en": {key: text}}`)
//! so more languages can be added without changing the shape; the hosted pages use the language
//! the browser asks for when it has overrides, over English. Texts are plain text: the pages and
//! emails escape them, and they may not hold markup, line breaks or unknown placeholders.

use std::collections::BTreeMap;

/// The language every default is written in, and the one used when no other matches.
pub const DEFAULT_LOCALE: &str = "en";

/// The longest text accepted for a key, in characters.
pub const MAX_TEXT_CHARS: usize = 300;
/// The most languages that may hold overrides.
pub const MAX_LOCALES: usize = 20;

/// Overrides per language, then per key.
pub type Texts = BTreeMap<String, BTreeMap<String, String>>;

/// One key the operator may change.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TextKey {
    pub key: String,
    /// The screen or email it belongs to, for grouping in the console.
    pub group: &'static str,
    /// What it is, in a few words.
    pub label: String,
    /// The English default; empty when the default is "nothing" (an optional line).
    pub default: String,
    /// The placeholders it may use, e.g. `{product}`.
    pub placeholders: &'static [&'static str],
}

const PRODUCT: &[&str] = &["{product}"];
const PRODUCT_APP: &[&str] = &["{product}", "{app}"];

/// The keys of the hosted pages: (key, group, label, default, placeholders).
const PAGE_KEYS: &[(&str, &str, &str, &str, &[&str])] = &[
    (
        "sign_in.title",
        "Sign in",
        "Heading",
        "Sign in",
        PRODUCT_APP,
    ),
    (
        "sign_in.subtitle",
        "Sign in",
        "Line under the heading (no app)",
        "",
        PRODUCT,
    ),
    (
        "sign_in.subtitle_app",
        "Sign in",
        "Line under the heading (signing in to an app)",
        "to continue to {app}",
        PRODUCT_APP,
    ),
    (
        "sign_in.submit",
        "Sign in",
        "Button",
        "Continue",
        PRODUCT_APP,
    ),
    (
        "sign_in.create_account",
        "Sign in",
        "Link to create an account",
        "Create account",
        PRODUCT_APP,
    ),
    (
        "sign_up.title",
        "Sign up",
        "Heading",
        "Create your account",
        PRODUCT_APP,
    ),
    (
        "sign_up.submit",
        "Sign up",
        "Button",
        "Create account",
        PRODUCT_APP,
    ),
    (
        "code.title_email",
        "Code",
        "Heading (email code)",
        "Verify your email",
        PRODUCT_APP,
    ),
    (
        "code.title_phone",
        "Code",
        "Heading (SMS code)",
        "Verify your phone",
        PRODUCT_APP,
    ),
    (
        "password.title",
        "Password",
        "Heading",
        "Welcome back",
        PRODUCT_APP,
    ),
    (
        "mfa.title",
        "Two-step verification",
        "Heading",
        "2-Step Verification",
        PRODUCT_APP,
    ),
    (
        "mfa.subtitle",
        "Two-step verification",
        "Line under the heading",
        "Enter the 6-digit code from your authenticator app",
        PRODUCT_APP,
    ),
    (
        "consent.subtitle",
        "Consent",
        "Line under the app's name",
        "wants to access your account",
        PRODUCT_APP,
    ),
    (
        "consent.allow",
        "Consent",
        "Allow button",
        "Allow",
        PRODUCT_APP,
    ),
    (
        "consent.deny",
        "Consent",
        "Deny button",
        "Deny",
        PRODUCT_APP,
    ),
    (
        "device.title",
        "Device sign-in",
        "Heading",
        "Sign in to your device",
        PRODUCT,
    ),
    (
        "device.subtitle",
        "Device sign-in",
        "Line under the heading",
        "Enter the code shown on your device",
        PRODUCT,
    ),
    ("footer.support", "Footer", "Support link", "Help", PRODUCT),
    (
        "footer.privacy",
        "Footer",
        "Privacy link",
        "Privacy",
        PRODUCT,
    ),
    ("footer.terms", "Footer", "Terms link", "Terms", PRODUCT),
];

/// The email-wide keys.
const EMAIL_KEYS: &[(&str, &str, &str, &[&str])] = &[(
    "email.footer",
    "Footer line of every email",
    "This email was sent by {product}",
    PRODUCT,
)];

/// Every key: the pages', then the emails' (`email.<kind>.subject` and `email.<kind>.intro` for
/// each email Lullaby sends, by its stable kind id), then the email-wide ones.
pub fn text_keys() -> Vec<TextKey> {
    let mut keys: Vec<TextKey> = PAGE_KEYS
        .iter()
        .map(|(key, group, label, default, placeholders)| TextKey {
            key: (*key).to_string(),
            group,
            label: (*label).to_string(),
            default: (*default).to_string(),
            placeholders,
        })
        .collect();
    for kind in crate::messaging::MESSAGE_KINDS
        .iter()
        .filter(|k| k.channel == crate::messaging::Channel::Email)
    {
        keys.push(TextKey {
            key: format!("email.{}.subject", kind.id),
            group: "Emails",
            label: format!("{}: subject", kind.name),
            default: crate::email::default_subject(kind.id)
                .unwrap_or_default()
                .to_string(),
            placeholders: PRODUCT,
        });
        keys.push(TextKey {
            key: format!("email.{}.intro", kind.id),
            group: "Emails",
            label: format!("{}: opening line", kind.name),
            default: String::new(),
            placeholders: PRODUCT,
        });
    }
    for (key, label, default, placeholders) in EMAIL_KEYS {
        keys.push(TextKey {
            key: (*key).to_string(),
            group: "Emails",
            label: (*label).to_string(),
            default: (*default).to_string(),
            placeholders,
        });
    }
    keys
}

/// Whether `tag` is a language tag Lullaby stores overrides under: `en`, `pt-BR`, `zh-Hant`.
pub fn is_locale(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let Some(lang) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    rest.len() <= 1
        && rest
            .iter()
            .all(|p| (2..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Every `{...}` in `text`.
fn placeholders_in(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let after = &rest[start..];
        match after.find('}') {
            Some(end) => {
                found.push(&after[..=end]);
                rest = &after[end + 1..];
            }
            None => {
                found.push(after);
                break;
            }
        }
    }
    found
}

/// Check every override: known language and key, short plain text, only the key's placeholders.
/// Each problem names the field as `texts.<locale>.<key>`.
pub fn check_texts(texts: &Texts) -> Vec<(String, String)> {
    let keys = text_keys();
    let mut problems = Vec::new();
    if texts.len() > MAX_LOCALES {
        problems.push((
            "texts".to_string(),
            format!("At most {MAX_LOCALES} languages"),
        ));
    }
    for (locale, entries) in texts {
        if !is_locale(locale) {
            problems.push((
                format!("texts.{locale}"),
                "Not a language tag (e.g. en, pt-BR)".to_string(),
            ));
            continue;
        }
        for (key, text) in entries {
            let field = format!("texts.{locale}.{key}");
            let Some(spec) = keys.iter().find(|k| &k.key == key) else {
                problems.push((field, "Unknown text key".to_string()));
                continue;
            };
            if text.chars().count() > MAX_TEXT_CHARS {
                problems.push((field, format!("At most {MAX_TEXT_CHARS} characters")));
                continue;
            }
            if text.chars().any(char::is_control) {
                problems.push((
                    field,
                    "Line breaks and control characters are not allowed".to_string(),
                ));
                continue;
            }
            if text.contains('<') || text.contains('>') {
                problems.push((field, "Markup is not allowed; texts are plain".to_string()));
                continue;
            }
            if let Some(bad) = placeholders_in(text)
                .into_iter()
                .find(|p| !spec.placeholders.contains(p))
            {
                problems.push((
                    field,
                    format!(
                        "Unknown placeholder {bad}; this text may use {}",
                        spec.placeholders.join(", ")
                    ),
                ));
            }
        }
    }
    problems
}

/// The overrides the pages use for a browser asking for `wanted` (best first): English
/// overrides, then those of the first wanted language that has any (its base language first, so
/// `pt-BR` also takes `pt`). Blank texts are left out (a blank override means "the default").
/// The overrides a page in `locale` uses. English (or a language Lullaby has no catalogue for,
/// asked for in `wanted`) layers as [`effective_texts`]; Hindi or Spanish uses only that
/// language's overrides, so an English override never shows on a translated page.
pub fn texts_for_locale(
    texts: &Texts,
    locale: &str,
    wanted: &[String],
) -> BTreeMap<String, String> {
    if locale == DEFAULT_LOCALE {
        return effective_texts(texts, wanted);
    }
    texts
        .get(locale)
        .map(|entries| {
            entries
                .iter()
                .filter(|(_, v)| !v.trim().is_empty())
                .map(|(k, v)| (k.clone(), v.trim().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn effective_texts(texts: &Texts, wanted: &[String]) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut layer = |locale: &str| {
        if let Some(entries) = texts.get(locale) {
            for (k, v) in entries {
                if !v.trim().is_empty() {
                    out.insert(k.clone(), v.trim().to_string());
                }
            }
        }
    };
    layer(DEFAULT_LOCALE);
    for tag in wanted {
        let base = tag.split('-').next().unwrap_or(tag);
        let has = |t: &str| texts.get(t).is_some_and(|e| !e.is_empty());
        if base != DEFAULT_LOCALE && has(base) {
            layer(base);
        }
        if tag != base && has(tag) {
            layer(tag);
        }
        if has(base) || has(tag) {
            break;
        }
    }
    out
}

/// The languages an `Accept-Language` header (or a `ui_locales` value, space separated) asks
/// for, best first, as tags [`is_locale`] accepts (`pt-br` becomes `pt-BR`). At most five.
pub fn wanted_locales(header: &str) -> Vec<String> {
    let mut tags: Vec<(String, f32)> = header
        .split([',', ' '])
        .filter_map(|part| {
            let mut bits = part.trim().split(';');
            let tag = bits.next()?.trim();
            if tag.is_empty() || tag == "*" {
                return None;
            }
            let q = bits
                .find_map(|b| b.trim().strip_prefix("q="))
                .and_then(|q| q.parse::<f32>().ok())
                .unwrap_or(1.0);
            let mut pieces = tag.split('-');
            let lang = pieces.next()?.to_ascii_lowercase();
            let region = pieces.next().map(|r| {
                if r.len() == 2 {
                    r.to_ascii_uppercase()
                } else {
                    r.to_string()
                }
            });
            let norm = match region {
                Some(r) => format!("{lang}-{r}"),
                None => lang,
            };
            is_locale(&norm).then_some((norm, q))
        })
        .collect();
    tags.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    tags.into_iter().map(|(t, _)| t).take(5).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(entries: &[(&str, &str, &str)]) -> Texts {
        let mut t = Texts::new();
        for (locale, key, text) in entries {
            t.entry((*locale).to_string())
                .or_default()
                .insert((*key).to_string(), (*text).to_string());
        }
        t
    }

    #[test]
    fn every_email_kind_has_a_subject_and_an_intro_key() {
        let keys = text_keys();
        for kind in ["email_code", "magic_link", "password_reset", "welcome"] {
            let subject = format!("email.{kind}.subject");
            let spec = keys.iter().find(|k| k.key == subject).unwrap();
            assert!(!spec.default.is_empty(), "{kind} has a default subject");
            assert!(keys.iter().any(|k| k.key == format!("email.{kind}.intro")));
        }
        assert!(keys
            .iter()
            .any(|k| k.key == "sign_in.title" && k.default == "Sign in"));
        let mut seen = std::collections::HashSet::new();
        assert!(
            keys.iter().all(|k| seen.insert(k.key.clone())),
            "keys are unique"
        );
    }

    #[test]
    fn good_overrides_pass_and_bad_ones_name_their_field() {
        let ok = texts(&[
            ("en", "sign_in.title", "Welcome to {product}"),
            ("pt-BR", "sign_in.subtitle_app", "para continuar em {app}"),
            ("en", "email.email_code.subject", "Your {product} code"),
        ]);
        assert!(check_texts(&ok).is_empty(), "{:?}", check_texts(&ok));

        let bad = texts(&[
            ("en", "sign_in.nope", "x"),
            ("en", "device.title", "Hi {app}"),
            ("en", "sign_in.title", "<b>Sign in</b>"),
            ("en", "sign_up.title", "Two\nlines"),
            ("english", "sign_in.title", "x"),
        ]);
        let fields: Vec<String> = check_texts(&bad).into_iter().map(|(f, _)| f).collect();
        assert_eq!(
            fields,
            vec![
                "texts.en.device.title",
                "texts.en.sign_in.nope",
                "texts.en.sign_in.title",
                "texts.en.sign_up.title",
                "texts.english",
            ]
        );
    }

    #[test]
    fn the_browsers_language_layers_over_english() {
        let t = texts(&[
            ("en", "sign_in.title", "Log in"),
            ("en", "sign_in.submit", "Next"),
            ("pt", "sign_in.title", "Entrar"),
            ("pt-BR", "sign_in.submit", "Avançar"),
        ]);
        let pt = effective_texts(&t, &wanted_locales("pt-br,pt;q=0.9,en;q=0.5"));
        assert_eq!(pt["sign_in.title"], "Entrar");
        assert_eq!(pt["sign_in.submit"], "Avançar");
        let fr = effective_texts(&t, &wanted_locales("fr-FR"));
        assert_eq!(fr["sign_in.title"], "Log in");
    }

    #[test]
    fn accept_language_is_read_by_quality() {
        assert_eq!(
            wanted_locales("en;q=0.2, de-de, fr;q=0.8, *"),
            vec!["de-DE", "fr", "en"]
        );
        assert!(wanted_locales("").is_empty());
    }
}
