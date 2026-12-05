//! Warnings for deprecated public names (`docs/designs/flows-and-contracts.md` §4.3), on the
//! surfaces the server has today. The entries come from `contracts/deprecations.toml`
//! ([`lullaby_common::deprecation`]), which has none yet, so nothing here fires until the first
//! deprecation lands; the tests use fixture entries.
//!
//! | Surface | What the server does | Where |
//! |---|---|---|
//! | HTTP operation (`openapi`, name `METHOD /path`) | `Deprecation: @<unix time of deprecated_on>` and `Link: <compatibility doc>; rel="deprecation"` on the response (RFC 9745); no `Sunset` | [`layer`] |
//! | Authorize parameter (`authorize-params`) | a log warning and a count, on `GET /authorize` | [`layer`] |
//! | CSS part, state, variant, page id, token (`css`, `tokens`) | listed with the other CSS warnings when custom CSS is saved or previewed; counted per app when the stylesheet is served | [`css_issues`], [`note_css_served`] |
//! | Config key, environment variable (`config`) | a warning at boot | [`warn_at_boot`] |
//!
//! Every use is counted in `lullaby_deprecated_use_total{surface,name,app}`. `name` is an entry of
//! `deprecations.toml`, so the labels are bounded by that file; `app` is a registered client id
//! for a stylesheet, `deployment` for the deployment's own, and `-` for everything else. The
//! counter has no series until something deprecated is used.
//!
//! The other surfaces of §4.3 (webhook events and payload fields, auth-client exports, text keys,
//! claims, headers) warn through the release notes and the schema's `deprecated` keyword, not here.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::{
    extract::{MatchedPath, Request, State},
    http::{header, HeaderValue},
    middleware::Next,
    response::Response,
};
use lullaby_common::branding::css::CssIssue;
use lullaby_common::deprecation::{Deprecation, Registry};

/// What `Link: <...>; rel="deprecation"` points at: the compatibility promise on the documentation site
/// (`site/content/docs/reference/compatibility.mdx`).
const COMPATIBILITY_DOC: &str =
    "https://vanitascaesar1.github.io/Lullaby/docs/reference/compatibility/";

/// The `app` label of a use that belongs to no app.
const NO_APP: &str = "-";

static USES: Mutex<BTreeMap<(String, String, String), u64>> = Mutex::new(BTreeMap::new());

fn count(d: &Deprecation, app: &str) {
    let mut uses = USES.lock().unwrap_or_else(|p| p.into_inner());
    *uses
        .entry((d.surface.clone(), d.name.clone(), app.to_string()))
        .or_insert(0) += 1;
}

/// `lullaby_deprecated_use_total` as Prometheus text; empty until something was counted.
pub(crate) fn render(out: &mut String) {
    let uses = USES.lock().unwrap_or_else(|p| p.into_inner());
    if uses.is_empty() {
        return;
    }
    out.push_str("# HELP lullaby_deprecated_use_total Uses of a deprecated public name, by surface, name and app\n");
    out.push_str("# TYPE lullaby_deprecated_use_total counter\n");
    for ((surface, name, app), n) in uses.iter() {
        out.push_str(&format!(
            "lullaby_deprecated_use_total{{surface=\"{}\",name=\"{}\",app=\"{}\"}} {n}\n",
            escape(surface),
            escape(name),
            escape(app)
        ));
    }
    out.push('\n');
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
pub(crate) fn uses_counted(surface: &str, name: &str, app: &str) -> u64 {
    let uses = USES.lock().unwrap_or_else(|p| p.into_inner());
    uses.get(&(surface.to_string(), name.to_string(), app.to_string()))
        .copied()
        .unwrap_or(0)
}

/// An axum path (`/clients/:id`) as the OpenAPI documents write it (`/clients/{id}`).
fn openapi_path(axum_path: &str) -> String {
    axum_path
        .split('/')
        .map(|seg| match seg.strip_prefix(':') {
            Some(param) => format!("{{{param}}}"),
            None => seg.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The parameter names of a query string.
fn query_names(query: &str) -> impl Iterator<Item = &str> {
    query
        .split('&')
        .filter_map(|pair| pair.split('=').next())
        .filter(|n| !n.is_empty())
}

/// The layer over the routes: the headers of a deprecated HTTP operation, and the log line and
/// count of a deprecated authorize parameter. It is left off the router while the registry is
/// empty ([`plan`]).
pub(crate) async fn layer(
    State(registry): State<Arc<Registry>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let matched = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string());
    if let Some(path) = &matched {
        if method == axum::http::Method::GET && (path == "/authorize" || path == "/oauth/authorize")
        {
            for name in request.uri().query().into_iter().flat_map(query_names) {
                if let Some(d) = registry.find("authorize-params", name) {
                    count(d, NO_APP);
                    tracing::warn!(
                        surface = %d.surface,
                        name = %d.name,
                        replacement = %d.replacement,
                        removed_in = %d.removed_in,
                        "Deprecated /authorize parameter used"
                    );
                }
            }
        }
    }
    let mut response = next.run(request).await;
    if let Some(path) = matched {
        let operation = format!("{method} {}", openapi_path(&path));
        if let Some(d) = registry.find("openapi", &operation) {
            count(d, NO_APP);
            set_headers(&mut response, d);
        }
    }
    response
}

/// `Deprecation` and `Link` (RFC 9745) for a deprecated operation. No `Sunset`: a self-hosted
/// deployment has no fixed shutdown date.
fn set_headers(response: &mut Response, d: &Deprecation) {
    let headers = response.headers_mut();
    if let Some(at) = d.deprecated_at() {
        if let Ok(v) = HeaderValue::from_str(&format!("@{at}")) {
            headers.insert("deprecation", v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&format!("<{COMPATIBILITY_DOC}>; rel=\"deprecation\"")) {
        headers.append(header::LINK, v);
    }
}

/// The registry to run the [`layer`] with, or `None` while it has no entry of a surface the layer
/// serves.
pub(crate) fn plan(registry: &'static Registry) -> Option<Arc<Registry>> {
    (registry.of_surface("openapi").next().is_some()
        || registry.of_surface("authorize-params").next().is_some())
    .then(|| Arc::new(registry.clone()))
}

/// The deprecated CSS names (`css`: `part:card-box`, `state:…`, `variant:…`, `page:…`; `tokens`:
/// `--lx-name`) that a stylesheet uses, with the line of the first use of each.
fn css_uses<'a>(registry: &'a Registry, css: &str) -> Vec<(&'a Deprecation, usize)> {
    let line_of = |at: usize| css[..at].matches('\n').count() + 1;
    let mut found: Vec<(&Deprecation, usize)> = Vec::new();
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if registry.of_surface("css").next().is_some() {
        for (at, _) in css.match_indices("data-lx-") {
            let rest = &css[at + "data-lx-".len()..];
            let kind_len = rest
                .find(|c: char| !c.is_ascii_lowercase())
                .unwrap_or(rest.len());
            let kind = &rest[..kind_len];
            if !matches!(kind, "part" | "state" | "variant" | "page") {
                continue;
            }
            let value = rest[kind_len..]
                .trim_start_matches(|c: char| c.is_whitespace() || "~|^$*=\"'".contains(c));
            let value = &value[..value.find(|c: char| !is_ident(c)).unwrap_or(value.len())];
            if value.is_empty() {
                continue;
            }
            if let Some(d) = registry.find("css", &format!("{kind}:{value}")) {
                if !found.iter().any(|(f, _)| std::ptr::eq(*f, d)) {
                    found.push((d, line_of(at)));
                }
            }
        }
    }
    for d in registry.of_surface("tokens") {
        let mut from = 0;
        while let Some(i) = css[from..].find(&d.name) {
            let at = from + i;
            let end = at + d.name.len();
            if !css[end..].starts_with(is_ident) {
                found.push((d, line_of(at)));
                break;
            }
            from = end;
        }
    }
    found
}

/// The warnings the console lists beside the other CSS warnings when custom CSS is saved or
/// previewed: one per deprecated name the stylesheet uses, with its replacement.
pub(crate) fn css_issues(registry: &Registry, css: &str) -> Vec<CssIssue> {
    css_uses(registry, css)
        .into_iter()
        .map(|(d, line)| CssIssue {
            line,
            found: d.name.clone(),
            message: format!(
                "{} is deprecated since {} and will be removed in {}: {}",
                d.name, d.deprecated_in, d.removed_in, d.reason
            ),
            replacement: Some(d.replacement.clone()),
        })
        .collect()
}

/// Count the deprecated names in a stylesheet that is being served, for `app` (a registered
/// client id, or `deployment`).
pub(crate) fn note_css_served(registry: &Registry, css: &str, app: &str) {
    for (d, _) in css_uses(registry, css) {
        count(d, app);
    }
}

/// Warn at boot about every deprecated config key in `config.toml` and every deprecated
/// environment variable that is set.
pub(crate) fn warn_at_boot(
    registry: &Registry,
    config_toml: &str,
    env: &dyn Fn(&str) -> Option<String>,
) {
    for d in registry.config_uses(config_toml, env) {
        count(d, NO_APP);
        tracing::warn!(
            surface = %d.surface,
            name = %d.name,
            replacement = %d.replacement,
            removed_in = %d.removed_in,
            "{}",
            d.message()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware, routing::get, Router};
    use tower::ServiceExt;

    /// Fixture entries: the real file has none.
    fn entry(surface: &str, name: &str, replacement: &str) -> Deprecation {
        Deprecation {
            surface: surface.into(),
            name: name.into(),
            replacement: replacement.into(),
            deprecated_in: "0.2.0".into(),
            deprecated_on: "2026-12-01".into(),
            removed_in: "0.3.0".into(),
            reason: "it was renamed".into(),
        }
    }

    fn registry() -> Registry {
        Registry::new(vec![
            entry("openapi", "GET /old/{id}", "GET /new/{id}"),
            entry("authorize-params", "old_hint", "login_hint"),
            entry("css", "part:card-box", "part:card"),
            entry("css", "state:busy", "state:loading"),
            entry("tokens", "--lx-old-gap", "--lx-gap"),
            entry("config", "telemetry.sign_in_counters", "none"),
        ])
    }

    fn app(registry: Registry) -> Router {
        Router::new()
            .route("/old/:id", get(|| async { "old" }))
            .route("/new/:id", get(|| async { "new" }))
            .route("/authorize", get(|| async { "authorize" }))
            .layer(middleware::from_fn_with_state(Arc::new(registry), layer))
    }

    async fn get_status_headers(app: &Router, uri: &str) -> axum::http::HeaderMap {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        response.headers().clone()
    }

    #[test]
    fn a_path_is_written_as_the_openapi_documents_write_it() {
        assert_eq!(openapi_path("/clients/:id/secret"), "/clients/{id}/secret");
        assert_eq!(openapi_path("/token"), "/token");
    }

    #[tokio::test]
    async fn a_deprecated_operation_answers_with_deprecation_and_link() {
        let app = app(registry());
        let before = uses_counted("openapi", "GET /old/{id}", NO_APP);
        let headers = get_status_headers(&app, "/old/7").await;
        // 2026-12-01T00:00:00Z
        assert_eq!(headers["deprecation"], "@1796083200");
        let link = headers["link"].to_str().unwrap();
        assert!(link.ends_with("/docs/reference/compatibility/>; rel=\"deprecation\""));
        assert!(link.starts_with("<https://"));
        assert!(headers.get("sunset").is_none());
        assert_eq!(uses_counted("openapi", "GET /old/{id}", NO_APP), before + 1);
        // The replacement and an operation with no entry carry nothing.
        let other = get_status_headers(&app, "/new/7").await;
        assert!(other.get("deprecation").is_none() && other.get("link").is_none());
    }

    #[tokio::test]
    async fn a_deprecated_authorize_parameter_is_counted() {
        let app = app(registry());
        let before = uses_counted("authorize-params", "old_hint", NO_APP);
        let headers = get_status_headers(&app, "/authorize?client_id=a&old_hint=x").await;
        assert!(
            headers.get("deprecation").is_none(),
            "a redirect has no header to read"
        );
        assert_eq!(
            uses_counted("authorize-params", "old_hint", NO_APP),
            before + 1
        );
        get_status_headers(&app, "/authorize?client_id=a&login_hint=x").await;
        assert_eq!(
            uses_counted("authorize-params", "old_hint", NO_APP),
            before + 1,
            "the new name is not a use"
        );
    }

    #[test]
    fn the_layer_is_left_off_while_nothing_it_serves_is_deprecated() {
        let none: &'static Registry = Box::leak(Box::new(Registry::default()));
        assert!(plan(none).is_none());
        let css_only: &'static Registry = Box::leak(Box::new(Registry::new(vec![entry(
            "css",
            "part:card-box",
            "part:card",
        )])));
        assert!(plan(css_only).is_none());
        let with_route: &'static Registry = Box::leak(Box::new(registry()));
        assert!(plan(with_route).is_some());
    }

    #[test]
    fn deprecated_css_names_are_listed_with_their_replacement_and_line() {
        let css = "a { color: red }\n[data-lx-part=\"card-box\"] { x: y }\n\
                   [data-lx-state~='busy'] .z { w: v }\n[data-lx-part=card] {}\n\
                   .q { gap: var(--lx-old-gap); margin: var(--lx-old-gap-wide) }";
        let issues = css_issues(&registry(), css);
        let found: Vec<(&str, usize, Option<&str>)> = issues
            .iter()
            .map(|i| (i.found.as_str(), i.line, i.replacement.as_deref()))
            .collect();
        assert_eq!(
            found,
            vec![
                ("part:card-box", 2, Some("part:card")),
                ("state:busy", 3, Some("state:loading")),
                ("--lx-old-gap", 5, Some("--lx-gap")),
            ]
        );
        assert!(issues[0].message.contains("0.3.0"));
        assert!(css_issues(&registry(), "[data-lx-part=\"card\"] {}").is_empty());
        assert!(css_issues(&Registry::default(), css).is_empty());
    }

    #[test]
    fn a_served_stylesheet_counts_per_app() {
        let css = "[data-lx-part=\"card-box\"] {}\n[data-lx-part=\"card-box\"] {}";
        let before = uses_counted("css", "part:card-box", "app_a");
        note_css_served(&registry(), css, "app_a");
        assert_eq!(
            uses_counted("css", "part:card-box", "app_a"),
            before + 1,
            "one use per stylesheet, however often the name is written"
        );
        assert_eq!(uses_counted("css", "part:card-box", "app_b"), 0);
    }

    #[test]
    fn boot_warns_for_a_deprecated_config_key_and_counts_it() {
        let none = |_: &str| None;
        let before = uses_counted("config", "telemetry.sign_in_counters", NO_APP);
        warn_at_boot(&registry(), "[telemetry]\nsign_in_counters = false", &none);
        assert_eq!(
            uses_counted("config", "telemetry.sign_in_counters", NO_APP),
            before + 1
        );
        warn_at_boot(&registry(), "[server]\nhost = \"x\"", &none);
        assert_eq!(
            uses_counted("config", "telemetry.sign_in_counters", NO_APP),
            before + 1
        );
    }

    #[test]
    fn the_counter_renders_only_once_something_was_counted() {
        count(&entry("css", "part:render-fixture", "x"), "app_r");
        let mut out = String::new();
        render(&mut out);
        assert!(out.contains("# TYPE lullaby_deprecated_use_total counter"));
        assert!(out.contains(
            "lullaby_deprecated_use_total{surface=\"css\",name=\"part:render-fixture\",app=\"app_r\"} 1"
        ));
    }
}
