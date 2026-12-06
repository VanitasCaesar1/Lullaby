//! The hosted pages' HTML (`static/index.html`), branded per request.
//!
//! Every navigation that lands on the single-page app gets `index.html` with the brand already in
//! it, so the first paint, link previews and clients that run no script see the right name and
//! look: the `<title>` (`Sign in · Acme`), the description, the theme colours, the icon, Open
//! Graph tags, the brand's colours and font as CSS variables (no flash of the default look), the
//! resolved brand as JSON for the app to read, and on the hosted sign-in pages the brand's custom
//! stylesheets. With `?client_id=` on a hosted sign-in page, the app's branding is used.
//!
//! The page's Content-Security-Policy is built with it: the inline scripts of the file by hash,
//! and the origins of the brand's own external images and stylesheets, nothing else.

use std::path::Path;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use lullaby_common::branding::texts::wanted_locales;
use lullaby_common::branding::{css, ColorScheme, Font, ResolvedBrand};
use sha2::{Digest, Sha256};

use crate::AppState;

/// Which part of the app a path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageKind {
    /// The admin console (`/dashboard`).
    Console,
    /// A person's account pages (`/account`).
    Account,
    /// Everything else: sign-in, sign-up, codes, consent, device, recovery, invitations.
    Hosted,
}

pub fn page_kind(path: &str) -> PageKind {
    let under = |p: &str| path == p || path.starts_with(&format!("{p}/"));
    if under("/dashboard") {
        PageKind::Console
    } else if under("/account") {
        PageKind::Account
    } else {
        PageKind::Hosted
    }
}

/// How a [`HOSTED_PAGES`] path is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMatch {
    /// The path itself.
    Exact,
    /// The path itself and everything under it (`/recover` and `/recover/x`).
    Prefix,
}

#[cfg(test)]
impl PathMatch {
    pub const fn as_str(self) -> &'static str {
        match self {
            PathMatch::Exact => "exact",
            PathMatch::Prefix => "prefix",
        }
    }
}

/// Every path of the app that has words before the brand's name in the tab title, with how it is
/// matched and the words. The one list of hosted page paths: `page_label` reads it, and
/// `contracts/hosted-pages.txt` is written from it (`contracts_tests.rs`). The web app's
/// `pageLabelOf` (`web/src/lib/document-title.ts`) is checked against that file, not against a
/// third list. Exact paths are tried before prefixes.
pub const HOSTED_PAGES: &[(&str, PathMatch, &str)] = &[
    ("/login", PathMatch::Exact, "Sign in"),
    ("/universal-login", PathMatch::Exact, "Sign in"),
    ("/register", PathMatch::Exact, "Sign in"),
    ("/signed-in", PathMatch::Exact, "Signed in"),
    ("/signed-out", PathMatch::Exact, "Signed out"),
    ("/device", PathMatch::Exact, "Sign in to a device"),
    ("/authorize/consent", PathMatch::Exact, "Allow access"),
    ("/reset-password", PathMatch::Exact, "Reset your password"),
    ("/verify-email", PathMatch::Exact, "Verify your email"),
    ("/email-change", PathMatch::Exact, "Confirm your email"),
    ("/password/reset", PathMatch::Prefix, "Reset your password"),
    ("/recover", PathMatch::Prefix, "Recover your account"),
    ("/email/verify", PathMatch::Prefix, "Verify your email"),
    ("/magic", PathMatch::Prefix, "Signing in"),
    ("/sign-in/sso", PathMatch::Prefix, "Single sign-on"),
    ("/sign-in/sso-confirm", PathMatch::Prefix, "Single sign-on"),
    ("/invite", PathMatch::Prefix, "Invitation"),
    ("/org-setup", PathMatch::Prefix, "Set up single sign-on"),
    ("/dashboard", PathMatch::Prefix, "Admin console"),
    ("/account", PathMatch::Prefix, "Your account"),
];

/// The words before the brand's name in the tab title, by path.
pub fn page_label(path: &str) -> Option<&'static str> {
    let under = |p: &str| path == p || path.starts_with(&format!("{p}/"));
    HOSTED_PAGES
        .iter()
        .find(|(p, how, _)| *how == PathMatch::Exact && path == *p)
        .or_else(|| {
            HOSTED_PAGES
                .iter()
                .find(|(p, how, _)| *how == PathMatch::Prefix && under(p))
        })
        .map(|(_, _, label)| *label)
}

/// `Label · Name`, or the name alone.
pub fn page_title(path: &str, brand: &ResolvedBrand) -> String {
    match page_label(path) {
        Some(label) => format!("{label} · {}", brand.display_name),
        None => brand.display_name.clone(),
    }
}

use lullaby_common::html::escape as escape_attr;

/// JSON safe inside a `<script>` element: no `<`, `>` or `&` survive as themselves.
fn script_json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v)
        .unwrap_or_else(|_| "null".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// `html` without every element that starts with `open` (up to the next `>`).
fn remove_tags(html: &str, open: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(at) = rest.find(open) {
        out.push_str(&rest[..at]);
        match rest[at..].find('>') {
            Some(end) => rest = &rest[at + end + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `html` without its `<title>...</title>`.
fn remove_title(html: &str) -> String {
    match (html.find("<title>"), html.find("</title>")) {
        (Some(a), Some(b)) if b > a => format!("{}{}", &html[..a], &html[b + "</title>".len()..]),
        _ => html.to_string(),
    }
}

fn mime_of(url: &str) -> Option<&'static str> {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    Some(match path.rsplit('.').next()? {
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "jpg" | "jpeg" => "image/jpeg",
        _ => return None,
    })
}

/// The CSS variables of a brand on the hosted sign-in frame (`selector`, `.sf`): its accent and grey scales light and
/// dark (`--b-accent-1…12`, `--b-accent-dark-1…12`, `--b-gray-*`, their alpha twins and the labels), its page colours
/// and its fonts (`--lx-font-sans` and `--lx-font-display`, and `--font-sans` for custom CSS). styles/tokens.css turns them into the frame's `--lx-*` tokens; lib/branding.ts sets the same ones
/// from the brand data (the console's preview). The console and the account pages get none of this: they always wear
/// Lullaby's own tokens.
pub fn frame_vars(b: &ResolvedBrand) -> String {
    let mut v = String::new();
    for (suffix, s) in [("", &b.scales.light), ("dark-", &b.scales.dark)] {
        for (hue, scale) in [("accent", &s.accent), ("gray", &s.gray)] {
            for (i, hex) in scale.solid.iter().enumerate() {
                v.push_str(&format!("--b-{hue}-{suffix}{}:{hex};", i + 1));
            }
            for (i, hex) in scale.alpha.iter().enumerate() {
                v.push_str(&format!("--b-{hue}-{suffix}a{}:{hex};", i + 1));
            }
        }
        let on = if suffix.is_empty() {
            "--b-on-solid"
        } else {
            "--b-on-solid-dark"
        };
        v.push_str(&format!("{on}:{};", s.on_solid));
    }
    if let Some(bg) = &b.colors.background {
        v.push_str(&format!("--brand-canvas:{bg};"));
    }
    if let Some(bg) = &b.colors.background_dark {
        v.push_str(&format!("--brand-canvas-dark:{bg};"));
    }
    if let Some(a) = &b.colors.accent {
        v.push_str(&format!("--brand-accent:{a};"));
    }
    // The text and title faces, written for the unbranded default too: the console's own display face is set on `:root`
    // once its chunk has loaded, and the frame must always say its own. `--font-sans` stays for custom CSS.
    v.push_str(&format!("--lx-font-sans:{};", b.font_stack));
    v.push_str(&format!("--lx-font-display:{};", b.font.display_stack()));
    v.push_str(&format!("--font-sans:{};", b.font_stack));
    v
}

/// The brand's stylesheet for a hosted page: its uploaded font, and its variables on the frame.
pub fn brand_css(b: &ResolvedBrand, selector: &str) -> String {
    let mut out = String::new();
    if b.font == Font::Custom {
        if let Some(url) = b
            .custom_font_url
            .as_deref()
            .filter(|u| css::is_asset_path(u))
        {
            let format = if url.ends_with(".woff2") {
                "woff2"
            } else {
                "woff"
            };
            out.push_str(&format!(
                "@font-face{{font-family:'Brand Font';src:url({url}) format('{format}');font-display:swap}}"
            ));
        }
    }
    out.push_str(&format!("{selector}{{{}}}", frame_vars(b)));
    out
}

/// The two faces of the unbranded hosted pages, as served from `web/public/fonts/` (the content hash is in the file
/// name, so the server caches them as immutable). A test reads the directory and fails when these drift from it.
const HOSTED_FONT_FILES: [&str; 2] = [
    "/fonts/instrument-sans-latin.2ee17598.woff2",
    "/fonts/fraunces-lullaby.c6337a6b.woff2",
];

/// What [`render`] needs besides the template.
pub struct PageInput<'a> {
    pub path: &'a str,
    /// The brand of the deployment (the console and account pages, and the `:root` colours).
    pub deployment: &'a ResolvedBrand,
    /// The page's brand (the app's on a hosted page with `client_id`, else the deployment's).
    pub page: &'a ResolvedBrand,
    /// The public origin of the hosted pages, for absolute Open Graph image addresses.
    pub base_url: &'a str,
}

/// The branded `index.html`.
pub fn render(template: &str, input: &PageInput<'_>) -> String {
    let kind = page_kind(input.path);
    let brand = if kind == PageKind::Hosted {
        input.page
    } else {
        input.deployment
    };
    let mut html = remove_title(template);
    for tag in [
        "<meta name=\"description\"",
        "<meta name=\"theme-color\"",
        "<link rel=\"icon\"",
        "<link rel=\"apple-touch-icon\"",
        "<meta property=\"og:",
    ] {
        html = remove_tags(&html, tag);
    }

    let title = escape_attr(&page_title(input.path, brand));
    let name = escape_attr(&brand.display_name);
    let product = escape_attr(&brand.product_name);
    let light_bg = brand.colors.background.as_deref().unwrap_or("#f8f6f1");
    let dark_bg = brand.colors.background_dark.as_deref().unwrap_or("#070b24");
    let mut head = format!(
        "<title>{title}</title>\n    \
         <meta name=\"description\" content=\"Sign in to {name} and manage your account.\" />\n    \
         <meta name=\"theme-color\" content=\"{light_bg}\" media=\"(prefers-color-scheme: light)\" />\n    \
         <meta name=\"theme-color\" content=\"{dark_bg}\" media=\"(prefers-color-scheme: dark)\" />\n    \
         <meta property=\"og:title\" content=\"{title}\" />\n    \
         <meta property=\"og:site_name\" content=\"{product}\" />\n"
    );
    // An icon that is not https or an uploaded asset (a `javascript:` or `data:` address saved
    // before the check, say) is left out.
    match brand
        .icon_url
        .as_deref()
        .and_then(|u| lullaby_common::html::safe_page_url(u, input.base_url))
    {
        Some(icon) => {
            match mime_of(&icon) {
                Some(t) => head.push_str(&format!(
                    "    <link rel=\"icon\" type=\"{t}\" href=\"{icon}\" />\n"
                )),
                None => head.push_str(&format!("    <link rel=\"icon\" href=\"{icon}\" />\n")),
            }
            head.push_str(&format!(
                "    <link rel=\"apple-touch-icon\" href=\"{icon}\" />\n"
            ));
        }
        None => head
            .push_str("    <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\" />\n"),
    }
    let base = input.base_url.trim_end_matches('/');
    if let Some(logo) = brand.logo_url.as_deref() {
        let absolute = if css::is_asset_path(logo) && !base.is_empty() {
            Some(format!("{base}{logo}"))
        } else if logo.starts_with("https://") {
            Some(logo.to_string())
        } else {
            None
        };
        if let Some(abs) = absolute.and_then(|a| lullaby_common::html::safe_url(&a, base)) {
            head.push_str(&format!(
                "    <meta property=\"og:image\" content=\"{abs}\" />\n"
            ));
        }
    }
    // The brand on the hosted frame only: the console and the account pages keep Lullaby's own look.
    if kind == PageKind::Hosted {
        // The text and title faces are what the frame draws first, so they load with the page rather than after the
        // stylesheet. Only when the brand keeps the default font: a brand with its own font never downloads them.
        if brand.font == Font::Default {
            for file in HOSTED_FONT_FILES {
                head.push_str(&format!(
                    "    <link rel=\"preload\" as=\"font\" type=\"font/woff2\" href=\"{file}\" crossorigin />\n"
                ));
            }
        }
        head.push_str(&format!(
            "    <style id=\"lullaby-brand\">{}</style>\n",
            brand_css(brand, ".sf")
        ));
    }
    let app = (kind == PageKind::Hosted
        && (input.page.client_id.is_some() || input.page.organization_id.is_some()))
    .then_some(input.page);
    head.push_str(&format!(
        "    <script type=\"application/json\" id=\"lullaby-brand-data\">{}</script>\n",
        script_json(&serde_json::json!({ "deployment": input.deployment, "app": app }))
    ));
    if kind == PageKind::Hosted {
        for href in &brand.custom_css_urls {
            head.push_str(&format!(
                "    <link rel=\"stylesheet\" href=\"{}\" data-brand-css referrerpolicy=\"no-referrer\" />\n",
                escape_attr(href)
            ));
        }
    }

    // The brand's own light or dark choice, on the hosted pages only (the console and the account
    // pages keep the person's own choice): the theme script reads it before first paint.
    if kind == PageKind::Hosted {
        let forced = match brand.color_scheme {
            ColorScheme::Light => Some("light"),
            ColorScheme::Dark => Some("dark"),
            ColorScheme::Auto => None,
        };
        if let Some(scheme) = forced {
            html = html.replacen("<html", &format!("<html data-brand-scheme=\"{scheme}\""), 1);
        }
    }

    match html.find("</head>") {
        Some(at) => format!("{}    {}{}", &html[..at], head.trim_start(), &html[at..]),
        None => format!("{head}{html}"),
    }
}

/// The base64 SHA-256 of every inline script `html` runs (not JSON data, not `src=` scripts).
pub fn inline_script_hashes(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find("<script") {
        let after = &rest[at..];
        let Some(open_end) = after.find('>') else {
            break;
        };
        let open = &after[..open_end];
        let body_start = open_end + 1;
        let Some(close) = after[body_start..].find("</script>") else {
            break;
        };
        let body = &after[body_start..body_start + close];
        let runs = !open.contains(" src=") && !open.contains("application/json");
        if runs && !body.is_empty() {
            let digest = Sha256::digest(body.as_bytes());
            out.push(format!(
                "'sha256-{}'",
                base64::engine::general_purpose::STANDARD.encode(digest)
            ));
        }
        rest = &after[body_start + close + "</script>".len()..];
    }
    out
}

/// The page's Content-Security-Policy: [`crate::security_headers::DEFAULT_CSP`] plus the file's
/// inline scripts by hash and the brand's external origins. The console may show any https image
/// (its branding editor previews addresses before they are saved).
pub fn page_csp(html: &str, kind: PageKind, brand: &ResolvedBrand) -> String {
    let mut script = vec![
        "'self'".to_string(),
        "https://challenges.cloudflare.com".to_string(),
    ];
    script.extend(inline_script_hashes(html));
    let mut style = vec!["'self'".to_string(), "'unsafe-inline'".to_string()];
    let mut img = vec![
        "'self'".to_string(),
        "data:".to_string(),
        "https://api.qrserver.com".to_string(),
    ];
    if kind == PageKind::Console {
        img.push("https:".to_string());
    } else {
        img.extend(brand.image_origins());
    }
    if kind == PageKind::Hosted {
        style.extend(brand.style_origins());
    }
    format!(
        "default-src 'self'; script-src {}; style-src {}; img-src {}; font-src 'self'; \
         connect-src 'self'; frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; \
         base-uri 'self'",
        script.join(" "),
        style.join(" "),
        img.join(" ")
    )
}

/// The `client_id` and `ui_locales` of a query string.
fn query_param(uri: &Uri, name: &str) -> Option<String> {
    let q = uri.query()?;
    q.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name)
            .then(|| {
                urlencoding::decode(&v.replace('+', " "))
                    .ok()
                    .map(|s| s.into_owned())
            })
            .flatten()
    })
}

/// The languages the request asks for, best first: `ui_locales`, then `Accept-Language`
/// (OpenID Connect: `ui_locales` is a preference, so a language it names that Lullaby lacks falls
/// through to the browser's).
pub fn wanted_of(uri: &Uri, headers: &HeaderMap) -> Vec<String> {
    let mut out = query_param(uri, "ui_locales")
        .map(|ui| wanted_locales(&ui))
        .unwrap_or_default();
    let header = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(wanted_locales)
        .unwrap_or_default();
    for tag in header {
        if !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

/// The organization a hosted page signs someone in for: the `organization` parameter (an id or a
/// slug, forwarded from `/authorize`), or the organization of the invitation an `/invite/<token>`
/// page opens. `None` when there is none or the token is unknown.
async fn page_organization(state: &AppState, uri: &Uri) -> Option<String> {
    if let Some(org) = query_param(uri, "organization").filter(|o| !o.trim().is_empty()) {
        return Some(org);
    }
    let token = uri.path().strip_prefix("/invite/")?;
    if token.is_empty() || token.len() > 256 || token.contains('/') {
        return None;
    }
    match state
        .storage
        .organizations()
        .pending_invitation_organization(token)
        .await
    {
        Ok(Some(org_id)) => Some(org_id.to_string()),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "Branding: the invitation's organization could not be read");
            None
        }
    }
}

/// The language a request's emails are written in: its `Accept-Language` (the hosted pages send
/// the language the person picked), else the deployment's default (`lullaby_common::i18n`).
pub fn request_locale(state: &AppState, headers: &HeaderMap) -> &'static str {
    lullaby_common::i18n::negotiate(
        None,
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        &state.config.branding.default_locale,
    )
}

/// Serve the branded `index.html` for `uri`. HEAD gets the headers only.
pub async fn serve(
    state: &AppState,
    index: &Path,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response {
    let Ok(template) = tokio::fs::read_to_string(index).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let path = uri.path();
    let kind = page_kind(path);
    let wanted = wanted_of(uri, headers);
    let client_id = (kind == PageKind::Hosted)
        .then(|| query_param(uri, "client_id"))
        .flatten();
    let organization = if kind == PageKind::Hosted {
        page_organization(state, uri).await
    } else {
        None
    };
    let deployment =
        crate::branding_runtime::resolve_with(state, &state.brand.deployment(), None, &wanted);
    let page = if client_id.is_some() || organization.is_some() {
        match crate::branding_runtime::resolve_for(
            state,
            client_id.as_deref(),
            organization.as_deref(),
            &wanted,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, "Branding: the app's or organization's brand could not be read; the deployment's is used");
                deployment.clone()
            }
        }
    } else {
        deployment.clone()
    };
    let html = render(
        &template,
        &PageInput {
            path,
            deployment: &deployment,
            page: &page,
            base_url: &state.config.email.base_url,
        },
    );
    let csp = page_csp(
        &html,
        kind,
        if kind == PageKind::Hosted {
            &page
        } else {
            &deployment
        },
    );
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(html)
    };
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::VARY,
        HeaderValue::from_static("Accept, Accept-Language"),
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::branding::{BrandLook, BrandSettings, BrandingConfig, Layout};
    use std::collections::BTreeMap;

    /// The console's full variable Fraunces (`shell-fonts.css`), committed beside the hosted faces.
    const CONSOLE_FONT_PREFIX: &str = "/fonts/fraunces-full.";

    const TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Lullaby</title>
    <meta name="description" content="Sign in and manage your account." />
    <meta name="theme-color" content="#f8f6f1" media="(prefers-color-scheme: light)" />
    <meta name="theme-color" content="#070b24" media="(prefers-color-scheme: dark)" />
    <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
    <script>
      (function () { document.documentElement.setAttribute('data-theme', 'light') })()
    </script>
    <script type="module" crossorigin src="/assets/index.js"></script>
  </head>
  <body><div id="root"></div></body>
</html>"##;

    fn acme() -> ResolvedBrand {
        let config = BrandingConfig {
            product_name: "Acme".into(),
            default_locale: "en".into(),
            look: BrandLook {
                primary_color: Some("#0b1f4d".into()),
                icon_url: Some("https://cdn.acme.example/icon.png".into()),
                logo_url: Some("https://cdn.acme.example/logo.svg".into()),
                layout: Some(Layout::Split),
                ..BrandLook::default()
            },
        };
        ResolvedBrand::resolve(&config, None, None, BTreeMap::new())
    }

    #[test]
    fn the_title_icon_and_colours_are_the_brands_before_any_script_runs() {
        let b = acme();
        let html = render(
            TEMPLATE,
            &PageInput {
                path: "/universal-login",
                deployment: &b,
                page: &b,
                base_url: "https://id.acme.example",
            },
        );
        assert!(html.contains("<title>Sign in · Acme</title>"), "{html}");
        // The title font's family name is the one place the word appears, in the font stack.
        assert!(
            !html.replace("Fraunces Lullaby", "").contains("Lullaby"),
            "{html}"
        );
        assert_eq!(html.matches("<title>").count(), 1);
        assert!(html.contains(
            r#"<link rel="icon" type="image/png" href="https://cdn.acme.example/icon.png" />"#
        ));
        assert!(!html.contains("/favicon.svg"));
        assert!(html.contains(
            r#"<meta property="og:image" content="https://cdn.acme.example/logo.svg" />"#
        ));
        assert!(html.contains("--b-accent-9:#0b1f4d;"), "{html}");
        assert!(html.contains("--b-on-solid:#ffffff;"), "{html}");
        assert!(html.contains(
            r#"<meta name="description" content="Sign in to Acme and manage your account." />"#
        ));
        assert_eq!(html.matches("theme-color").count(), 2);
        let data_at = html.find("lullaby-brand-data").unwrap();
        assert!(data_at < html.find("</head>").unwrap());
        assert!(html.contains(r#""layout":"split""#));
    }

    /// The frame always writes its own text and title faces, for the unbranded default too: once the console's chunk has
    /// loaded in a tab, `:root` carries the console's display face, and the frame must still say its own.
    #[test]
    fn the_frame_writes_its_own_faces_for_the_unbranded_default_and_a_brands_font() {
        use lullaby_common::branding::Font;
        let plain = ResolvedBrand::resolve(&BrandingConfig::default(), None, None, BTreeMap::new());
        let vars = frame_vars(&plain);
        assert!(
            vars.contains(&format!("--lx-font-sans:{};", Font::Default.stack())),
            "{vars}"
        );
        assert!(
            vars.contains(&format!(
                "--lx-font-display:{};",
                Font::Default.display_stack()
            )),
            "{vars}"
        );
        assert!(
            vars.contains(&format!("--font-sans:{};", Font::Default.stack())),
            "custom CSS keeps reading --font-sans: {vars}"
        );
        assert!(!vars.contains("Manrope"), "{vars}");

        let serif = BrandSettings {
            look: BrandLook {
                font: Some(Font::Serif),
                ..BrandLook::default()
            },
            ..Default::default()
        };
        let branded = ResolvedBrand::resolve(
            &BrandingConfig::default(),
            Some(&serif),
            None,
            BTreeMap::new(),
        );
        let vars = frame_vars(&branded);
        assert!(
            vars.contains(&format!("--lx-font-sans:{};", Font::Serif.stack())),
            "{vars}"
        );
        assert!(
            vars.contains(&format!("--lx-font-display:{};", Font::Serif.stack())),
            "a brand's font sets titles too: {vars}"
        );
    }

    fn preloads(html: &str) -> usize {
        html.matches(r#"<link rel="preload" as="font" type="font/woff2" href="/fonts/"#)
            .count()
    }

    fn with_font(font: Font) -> ResolvedBrand {
        let settings = BrandSettings {
            look: BrandLook {
                font: Some(font),
                ..BrandLook::default()
            },
            ..Default::default()
        };
        ResolvedBrand::resolve(
            &BrandingConfig::default(),
            Some(&settings),
            None,
            BTreeMap::new(),
        )
    }

    /// The unbranded hosted pages preload both faces; a brand with its own font (a choice, or an upload) loads neither,
    /// and the console and account pages never preload them.
    #[test]
    fn hosted_pages_preload_both_faces_only_for_the_default_font() {
        let render_at = |path: &str, b: &ResolvedBrand| {
            render(
                TEMPLATE,
                &PageInput {
                    path,
                    deployment: b,
                    page: b,
                    base_url: "https://id.acme.example",
                },
            )
        };
        let plain = ResolvedBrand::resolve(&BrandingConfig::default(), None, None, BTreeMap::new());
        let html = render_at("/universal-login", &plain);
        assert_eq!(preloads(&html), 2, "{html}");
        for file in HOSTED_FONT_FILES {
            assert!(
                html.contains(&format!(
                    r#"<link rel="preload" as="font" type="font/woff2" href="{file}" crossorigin />"#
                )),
                "{file}: {html}"
            );
        }
        assert!(
            html.find("rel=\"preload\"").unwrap() < html.find("lullaby-brand\"").unwrap(),
            "the preloads come before the brand's stylesheet: {html}"
        );
        // (`Custom` without an uploaded file resolves back to the default, so it is not a case here.)
        for font in [Font::System, Font::Serif, Font::Mono] {
            let html = render_at("/universal-login", &with_font(font));
            assert_eq!(preloads(&html), 0, "{font:?}: {html}");
        }
        for path in ["/dashboard", "/account"] {
            assert_eq!(preloads(&render_at(path, &plain)), 0, "{path}");
        }
    }

    /// The preloaded names are the committed files' names: a font cut again gets a new hash, and the constants follow.
    #[test]
    fn the_preloaded_files_are_the_committed_ones() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/public/fonts");
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| format!("/fonts/{}", e.unwrap().file_name().to_string_lossy()))
            .collect();
        names.sort();
        // The hosted faces, and the console's own full Fraunces beside them (loaded by the shell's chunk, never preloaded
        // here: a hosted page must not download it).
        let (console, hosted): (Vec<String>, Vec<String>) = names
            .into_iter()
            .partition(|n| n.starts_with(CONSOLE_FONT_PREFIX));
        let mut wanted: Vec<String> = HOSTED_FONT_FILES.iter().map(|f| f.to_string()).collect();
        wanted.sort();
        assert_eq!(
            hosted, wanted,
            "web/public/fonts holds exactly the hosted faces and the console's"
        );
        assert_eq!(
            console.len(),
            1,
            "web/public/fonts holds exactly one console Fraunces: {console:?}"
        );
        assert!(
            !HOSTED_FONT_FILES
                .iter()
                .any(|f| f.starts_with(CONSOLE_FONT_PREFIX)),
            "the console's Fraunces is never preloaded on a hosted page"
        );
    }

    #[test]
    fn the_console_and_account_pages_keep_the_deployment_brand() {
        let deployment = acme();
        let config = BrandingConfig::default();
        let app = lullaby_common::branding::AppLayer {
            metadata: lullaby_common::branding::AppMetadata {
                client_id: "notes".into(),
                name: "Notes".into(),
                ..Default::default()
            },
            settings: Some(BrandSettings {
                product_name: Some("Acme Notes".into()),
                look: BrandLook::default(),
                ..Default::default()
            }),
        };
        let page = ResolvedBrand::resolve(&config, None, Some(&app), BTreeMap::new());
        let input = |path| PageInput {
            path,
            deployment: &deployment,
            page: &page,
            base_url: "",
        };
        assert!(render(TEMPLATE, &input("/universal-login"))
            .contains("<title>Sign in · Acme Notes</title>"));
        assert!(render(TEMPLATE, &input("/dashboard/users"))
            .contains("<title>Admin console · Acme</title>"));
        assert!(render(TEMPLATE, &input("/account/profile"))
            .contains("<title>Your account · Acme</title>"));
        assert!(render(TEMPLATE, &input("/")).contains("<title>Acme Notes</title>"));
    }

    #[test]
    fn hostile_names_cannot_break_out_of_the_head() {
        let config = BrandingConfig {
            product_name: "</title><script>alert(1)</script>".into(),
            default_locale: "en".into(),
            look: BrandLook::default(),
        };
        let b = ResolvedBrand::resolve(&config, None, None, BTreeMap::new());
        let html = render(
            TEMPLATE,
            &PageInput {
                path: "/universal-login",
                deployment: &b,
                page: &b,
                base_url: "",
            },
        );
        assert!(!html.contains("<script>alert(1)"), "{html}");
        assert!(html.contains("&lt;/title&gt;&lt;script&gt;"));
        assert!(
            html.contains("\\u003c/title\\u003e"),
            "escaped in the JSON too"
        );
    }

    /// An icon or logo address that is not https (or an uploaded asset) never reaches the head,
    /// however it got into the brand.
    #[test]
    fn hostile_addresses_are_left_out_of_the_head() {
        let mut b = acme();
        b.icon_url = Some("javascript:alert(1)".into());
        b.logo_url = Some("https://x.example/\"><script>alert(1)</script>".into());
        let html = render(
            TEMPLATE,
            &PageInput {
                path: "/universal-login",
                deployment: &b,
                page: &b,
                base_url: "https://id.acme.example",
            },
        );
        let head = &html[..html.find("lullaby-brand-data").unwrap()];
        assert!(!head.contains("javascript:"), "{head}");
        assert!(!head.contains("<script>alert"), "{head}");
        // An https address with markup in it stays, escaped.
        assert!(
            head.contains(r#"content="https://x.example/&quot;&gt;&lt;script&gt;"#),
            "{head}"
        );
        assert!(head.contains(r#"href="/favicon.svg""#), "{head}");
    }

    #[test]
    fn the_csp_allows_the_inline_theme_script_by_hash_and_the_brands_origins_only() {
        let b = acme();
        let html = render(
            TEMPLATE,
            &PageInput {
                path: "/universal-login",
                deployment: &b,
                page: &b,
                base_url: "",
            },
        );
        let hashes = inline_script_hashes(&html);
        assert_eq!(
            hashes.len(),
            1,
            "the JSON data block and module script are not hashed"
        );
        let csp = page_csp(&html, PageKind::Hosted, &b);
        assert!(csp.contains(&hashes[0]));
        assert!(
            csp.contains("img-src 'self' data: https://api.qrserver.com https://cdn.acme.example;"),
            "{csp}"
        );
        assert!(!csp.contains("unsafe-eval"));
        assert!(
            !csp.contains("script-src 'self' https://challenges.cloudflare.com 'unsafe-inline'")
        );
        let console = page_csp(&html, PageKind::Console, &b);
        assert!(console.contains("img-src 'self' data: https://api.qrserver.com https:;"));
    }

    #[test]
    fn a_forced_scheme_marks_hosted_pages_only() {
        let config = BrandingConfig {
            product_name: "Acme".into(),
            default_locale: "en".into(),
            look: BrandLook {
                color_scheme: Some(ColorScheme::Dark),
                ..BrandLook::default()
            },
        };
        let b = ResolvedBrand::resolve(&config, None, None, BTreeMap::new());
        let input = |path| PageInput {
            path,
            deployment: &b,
            page: &b,
            base_url: "",
        };
        assert!(render(TEMPLATE, &input("/universal-login"))
            .contains(r#"<html data-brand-scheme="dark" lang="en">"#));
        assert!(!render(TEMPLATE, &input("/dashboard")).contains("data-brand-scheme"));
    }

    #[test]
    fn languages_come_from_ui_locales_then_accept_language() {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("de-DE,de;q=0.9"),
        );
        let uri: Uri = "/universal-login?client_id=x&ui_locales=pt-BR%20en"
            .parse()
            .unwrap();
        // ui_locales first, then the browser's languages it did not name.
        assert_eq!(wanted_of(&uri, &h), vec!["pt-BR", "en", "de-DE", "de"]);
        let uri: Uri = "/universal-login".parse().unwrap();
        assert_eq!(wanted_of(&uri, &h), vec!["de-DE", "de"]);
        assert_eq!(
            query_param(&"/x?client_id=a%2Fb".parse().unwrap(), "client_id").as_deref(),
            Some("a/b")
        );
    }
}
