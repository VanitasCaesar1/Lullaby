//! The check custom CSS passes before it is saved.
//!
//! Custom CSS is served by Lullaby as a stylesheet of its own origin (`/branding/custom.css`) and
//! only on the hosted sign-in pages, never on the console or the account pages. CSS cannot run
//! script in any browser Lullaby supports; what it can do is load things and leak what the page
//! holds (an attribute selector on a field's value paired with a background URL is a key logger).
//! So the stylesheet may load nothing from anywhere but Lullaby's own uploaded assets:
//!
//! - `url(...)` may name only an uploaded asset (`/branding/assets/<sha256>.<ext>`) or a fragment
//!   (`#id`, an SVG filter); `@import`, `image-set()`, `image()`, `cross-fade()` and `element()`
//!   are refused (they take bare strings as addresses);
//! - backslash escapes and comments cannot hide any of that: escapes are refused outright and
//!   comments are removed before the scan;
//! - `expression(`, `javascript:`, `vbscript:`, `behavior:` and `-moz-binding` (script in CSS in old
//!   engines) are refused, as are `<` (so the text can never close a `<style>` element) and
//!   `@charset`/`@namespace`;
//! - the page's Content-Security-Policy is the second wall: its `img-src` and `font-src` name only
//!   Lullaby and the origins of the brand's own image addresses.
//!
//! The check refuses rather than rewrites: what is saved is exactly what the operator typed.

/// The longest custom stylesheet accepted, in bytes.
pub const MAX_CSS_BYTES: usize = 32 * 1024;

/// Why a stylesheet was refused, in words the console shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssProblem(pub String);

const BANNED: &[(&str, &str)] = &[
    (
        "@import",
        "@import is not allowed: upload the file and use url() with its address",
    ),
    ("@charset", "@charset is not allowed"),
    ("@namespace", "@namespace is not allowed"),
    ("expression(", "expression() is not allowed"),
    ("javascript:", "javascript: addresses are not allowed"),
    ("vbscript:", "vbscript: addresses are not allowed"),
    ("behavior:", "behavior is not allowed"),
    ("behaviour:", "behavior is not allowed"),
    ("-moz-binding", "-moz-binding is not allowed"),
    (
        "image-set(",
        "image-set() is not allowed: use url() with an uploaded asset",
    ),
    (
        "image(",
        "image() is not allowed: use url() with an uploaded asset",
    ),
    ("cross-fade(", "cross-fade() is not allowed"),
    ("element(", "element() is not allowed"),
];

/// Whether `path` names an uploaded brand asset: `/branding/assets/<64 hex>.<ext>`.
pub fn is_asset_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/branding/assets/") else {
        return false;
    };
    let Some((hash, ext)) = rest.split_once('.') else {
        return false;
    };
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && super::ASSET_EXTENSIONS.contains(&ext)
}

/// `css` without its `/* ... */` comments. An unclosed comment is a problem.
fn strip_comments(css: &str) -> Result<String, CssProblem> {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("*/") else {
            return Err(CssProblem("A comment is not closed".to_string()));
        };
        out.push(' ');
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Check a custom stylesheet. `Ok` holds it unchanged.
pub fn check_css(css: &str) -> Result<(), CssProblem> {
    if css.len() > MAX_CSS_BYTES {
        return Err(CssProblem(format!(
            "Custom CSS is longer than {} KB",
            MAX_CSS_BYTES / 1024
        )));
    }
    if css.contains('\\') {
        return Err(CssProblem(
            "Backslash escapes are not allowed; type the character itself".to_string(),
        ));
    }
    if css.contains('<') {
        return Err(CssProblem("The character < is not allowed".to_string()));
    }
    if css
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(CssProblem("Control characters are not allowed".to_string()));
    }
    let plain = strip_comments(css)?;
    // Whitespace is removed for the keyword scan, so `url (` or `@ import` cannot slip by.
    let squashed: String = plain
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    for (needle, why) in BANNED {
        if squashed.contains(needle) {
            return Err(CssProblem((*why).to_string()));
        }
    }
    let mut rest = squashed.as_str();
    while let Some(at) = rest.find("url(") {
        let inner = &rest[at + 4..];
        let Some(end) = inner.find(')') else {
            return Err(CssProblem("A url( is not closed".to_string()));
        };
        let target = inner[..end].trim_matches(|c| c == '"' || c == '\'');
        if !(is_asset_path(target) || (target.starts_with('#') && target.len() > 1)) {
            return Err(CssProblem(
                "url() may only name an uploaded asset (/branding/assets/...) or a #fragment"
                    .to_string(),
            ));
        }
        rest = &inner[end + 1..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str =
        "/branding/assets/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.png";

    #[test]
    fn ordinary_styles_and_asset_urls_pass() {
        let css = format!(
            ".sf__card {{ border: 2px solid var(--primary-fill); }}\n\
             /* a comment */ [data-brand-part='panel'] {{ background: url(\"{ASSET}\") center/cover; }}\n\
             @media (max-width: 600px) {{ .sf__card {{ padding: 1rem; }} }}\n\
             svg {{ filter: url(#soft); }}"
        );
        assert_eq!(check_css(&css), Ok(()));
    }

    #[test]
    fn anything_that_loads_from_elsewhere_or_runs_script_is_refused() {
        for bad in [
            "@import url(https://evil.example/x.css);",
            "@IMPORT 'x.css';",
            "a { background: url(https://evil.example/a.png) }",
            "a { background: url( 'http://evil.example/a.png' ) }",
            "a { background: URL(//evil.example/a.png) }",
            "a { background: url(data:image/png;base64,AAAA) }",
            "a { background: u\\72l(https://evil.example) }",
            "a { background: image-set(\"https://evil.example/a.png\" 1x) }",
            "a { width: expression(alert(1)) }",
            "a { behavior: url(x.htc) }",
            "a { -moz-binding: url(x.xml#x) }",
            "</style><script>alert(1)</script>",
            "a { background: url(/branding/assets/abc.png) }",
            "a { background: url(/api/admin/users) }",
            "/* open comment",
            "a { background: url(",
            "a { b: c }\u{0}",
        ] {
            assert!(check_css(bad).is_err(), "{bad:?}");
        }
        assert!(check_css(&"a{}".repeat(MAX_CSS_BYTES)).is_err());
    }

    #[test]
    fn a_comment_cannot_hide_an_import() {
        assert!(check_css("@im/**/port 'x.css';").is_err());
        assert!(check_css("a { background: url/**/(https://evil.example) }").is_err());
    }

    #[test]
    fn asset_paths_are_exact() {
        assert!(is_asset_path(ASSET));
        assert!(!is_asset_path(&ASSET.replace(".png", ".exe")));
        assert!(!is_asset_path(&ASSET.replace("0123", "0G23")));
        assert!(!is_asset_path("/branding/assets/../../etc/passwd.png"));
    }
}
