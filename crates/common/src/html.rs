//! HTML the server writes itself (emails, the consent page, the head of the hosted pages): the
//! one escape every value goes through, and the check every address put in `href` or `src`
//! passes first.
//!
//! [`escape`] makes text safe in element content and in a quoted attribute (`"` or `'`).
//! [`safe_url`] decides whether an address may be a link or an image at all: escaping alone
//! does not stop `javascript:` or `data:` in an `href`.

/// `raw` with `&`, `<`, `>`, `"` and `'` replaced by character references: safe as element
/// content and inside a double- or single-quoted attribute value.
pub fn escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// The longest address accepted as a link or an image.
const URL_MAX_CHARS: usize = 2048;

/// Whether `raw` may go in an `href` or `src`: an absolute `https` URL, or any absolute URL on
/// `own_origin` (the deployment's public origin, which is plain `http` on a development
/// machine). Never with credentials, whitespace or control characters. `javascript:`, `data:`,
/// `http` elsewhere and relative addresses are refused. The caller still [`escape`]s it.
pub fn is_safe_url(raw: &str, own_origin: &str) -> bool {
    if raw.is_empty()
        || raw.len() > URL_MAX_CHARS
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    if url.scheme() == "https" {
        return true;
    }
    url::Url::parse(own_origin.trim())
        .ok()
        .filter(|own| matches!(own.scheme(), "http" | "https") && own.host_str().is_some())
        .is_some_and(|own| own.origin() == url.origin())
}

/// `raw` escaped for an `href` or `src` when [`is_safe_url`] allows it.
pub fn safe_url(raw: &str, own_origin: &str) -> Option<String> {
    is_safe_url(raw, own_origin).then(|| escape(raw))
}

/// [`safe_url`], or an uploaded brand asset's path (`/branding/assets/<hash>.<ext>`), which a
/// page served from the deployment's own origin loads as it is.
pub fn safe_page_url(raw: &str, own_origin: &str) -> Option<String> {
    if crate::branding::css::is_asset_path(raw) {
        return Some(escape(raw));
    }
    safe_url(raw, own_origin)
}

/// `raw` with every control character (CR and LF included) replaced by a space: a value that
/// goes into a mail header (subject, sender name) can never start another header.
pub fn header_text(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_replaces_the_five_characters_and_nothing_else() {
        assert_eq!(
            escape(r#"<a href="x" title='y'>Tom & Jerry</a>"#),
            "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;Tom &amp; Jerry&lt;/a&gt;"
        );
        assert_eq!(escape("Åsa Ñoño 名前 #0b1f4d"), "Åsa Ñoño 名前 #0b1f4d");
        assert_eq!(escape(""), "");
        // Escaping twice is visible, not lost: callers escape once.
        assert_eq!(escape("&amp;"), "&amp;amp;");
    }

    #[test]
    fn only_https_or_the_deployments_own_origin_is_a_safe_url() {
        let own = "http://localhost:3005";
        for ok in [
            "https://id.example.com/magic/abc",
            "https://cdn.example.com/logo.png?v=1#x",
            "http://localhost:3005/password/reset/tok",
        ] {
            assert!(is_safe_url(ok, own), "{ok}");
        }
        for bad in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            " javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox",
            "http://evil.example/x",
            "http://localhost:3006/x",
            "//evil.example/x",
            "/relative/path",
            "https://user:pass@example.com/",
            "https://exa mple.com/",
            "https://example.com/\r\nX: y",
            "\"><img src=x onerror=1>",
            "https://",
            "",
        ] {
            assert!(!is_safe_url(bad, own), "{bad:?}");
        }
        // A production deployment on https: only https.
        assert!(!is_safe_url(
            "http://id.example.com/x",
            "https://id.example.com"
        ));
        // A broken origin allows nothing beyond https.
        assert!(!is_safe_url("http://localhost/x", "not a url"));
        assert!(is_safe_url("https://a.example/x", "not a url"));
    }

    #[test]
    fn a_safe_url_is_escaped_for_an_attribute() {
        assert_eq!(
            safe_url("https://a.example/?a=1&b=\"2\"", "https://a.example").as_deref(),
            Some("https://a.example/?a=1&amp;b=&quot;2&quot;")
        );
    }

    #[test]
    fn page_urls_also_allow_uploaded_assets() {
        let asset = format!("/branding/assets/{}.png", "a".repeat(64));
        assert_eq!(
            safe_page_url(&asset, "https://id.example").as_deref(),
            Some(asset.as_str())
        );
        assert_eq!(
            safe_page_url("/branding/assets/../x.png", "https://id.example"),
            None
        );
        assert_eq!(
            safe_page_url("javascript:alert(1)", "https://id.example"),
            None
        );
    }

    #[test]
    fn header_text_has_no_line_breaks() {
        assert_eq!(
            header_text("Hi\r\nBcc: evil@example.com"),
            "Hi  Bcc: evil@example.com"
        );
        assert_eq!(header_text("\tAcme\n"), "Acme");
        assert_eq!(header_text("Plain subject"), "Plain subject");
    }
}
