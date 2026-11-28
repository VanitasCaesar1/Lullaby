use std::time::Duration;

use axum::{
    extract::{MatchedPath, Request},
    middleware::Next,
    response::Response,
};
use http::header::{HeaderName, HeaderValue};
use tower_http::classify::ServerErrorsFailureClass;
use tracing::Span;

/// Default Content-Security-Policy. `https://challenges.cloudflare.com` is allowed as a script
/// and frame source only, for the Cloudflare Turnstile widget on the hosted login (bot
/// protection); nothing else gains a third-party origin.
pub(crate) const DEFAULT_CSP: &str = "default-src 'self'; \
     script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data: https://api.qrserver.com; font-src 'self'; connect-src 'self'; \
     frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'self'";

/// Security headers middleware — adds CSP, HSTS, X-Frame-Options, etc.
/// Covers OWASP Secure Headers Project recommendations.
pub async fn security_headers_middleware(request: Request, next: Next) -> Response {
    // The setup-link portal's page and API never leak their address: the page's fragment holds the
    // link's token until the page scrubs it, and no page of the portal has a reason to be a
    // referrer. Every other response keeps the cross-origin default below.
    let path = request.uri().path();
    // The recovery "this was not me" page (`/recover/cancel?token=`) carries its token in the
    // address until the page scrubs it.
    let no_referrer = path == "/org-setup"
        || path.starts_with("/org-setup/")
        || path.starts_with("/setup/")
        || path == "/recover/cancel"
        || path.starts_with("/recovery/hold/")
        // The hosted sign-in page and the magic-link page carry the app's request (a login
        // hint) or the link's token in their address.
        || path == "/universal-login"
        || path.starts_with("/universal-login/")
        || path.starts_with("/magic/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    // Prevent clickjacking
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );

    // Prevent MIME type sniffing
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );

    // XSS protection (legacy browsers)
    headers.insert(
        HeaderName::from_static("x-xss-protection"),
        HeaderValue::from_static("1; mode=block"),
    );

    // Strict Transport Security — 1 year, include subdomains, preload eligible
    headers.insert(
        HeaderName::from_static("strict-transport-security"),
        HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
    );

    // Content Security Policy — restrictive default
    // form-action must allow redirects to registered OAuth client redirect_uris
    headers
        .entry(HeaderName::from_static("content-security-policy"))
        .or_insert(HeaderValue::from_static(DEFAULT_CSP));

    // Referrer Policy — don't leak URLs to third parties
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static(if no_referrer {
            "no-referrer"
        } else {
            "strict-origin-when-cross-origin"
        }),
    );

    // Permissions Policy — disable unnecessary browser features
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );

    // Prevent caching of auth responses, except one that deliberately says `public` (the JWKS:
    // verifiers poll it, and the keys in it change on a 30-minute schedule). No handler sets any
    // other value, and a `no-store` of its own is overwritten here as before.
    let cacheable = headers
        .get(HeaderName::from_static("cache-control"))
        .is_some_and(|v| v.as_bytes().starts_with(b"public"));
    if !cacheable {
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
        );
        headers.insert(
            HeaderName::from_static("pragma"),
            HeaderValue::from_static("no-cache"),
        );
    }

    response
}

const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Longest raw path recorded on a span when no route pattern matched.
const MAX_LOGGED_PATH_LEN: usize = 128;

/// The request id for this request: an incoming `x-request-id` is kept only if
/// it is a UUID (so callers cannot inject log-forging or oversized values),
/// otherwise a fresh v4 UUID is generated.
fn resolve_request_id(headers: &http::HeaderMap) -> String {
    headers
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| uuid::Uuid::parse_str(v).ok())
        .unwrap_or_else(uuid::Uuid::new_v4)
        .to_string()
}

/// Request ID middleware. Must be the outermost layer so the id exists before
/// the `http.request` span is created: it normalises `x-request-id` on the
/// request (so the span and handlers read the same value) and sets the same
/// value on every response.
pub async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let request_id = resolve_request_id(request.headers());
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        request.headers_mut().insert(REQUEST_ID_HEADER, val);
    }
    let mut response = next.run(request).await;
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, val);
    }
    response
}

/// Path safe to log: the route pattern (`/password/reset/:token`) when one
/// matched, else the raw path without query string, capped in length. Raw
/// paths of parameterised routes can contain tokens, so prefer the pattern.
pub fn loggable_path<B>(request: &http::Request<B>) -> String {
    match request.extensions().get::<MatchedPath>() {
        Some(matched) => matched.as_str().to_owned(),
        None => redact_token_paths(request.uri().path())
            .chars()
            .take(MAX_LOGGED_PATH_LEN)
            .collect(),
    }
}

/// Paths that carry a secret in their last segment (magic links, password
/// resets, email verification, account recovery, organization invitations) are served by the SPA
/// fallback, so no route pattern masks them. Replace the segment before it
/// reaches a log line.
fn redact_token_paths(path: &str) -> String {
    const TOKEN_PREFIXES: [&str; 5] = [
        "/magic/",
        "/password/reset/",
        "/email/verify/",
        "/account/recover/",
        "/invite/",
    ];
    for prefix in TOKEN_PREFIXES {
        if let Some(rest) = path.strip_prefix(prefix) {
            if !rest.is_empty() {
                return format!("{prefix}:token");
            }
        }
    }
    path.to_owned()
}

/// Span for `TraceLayer::make_span_with`. Carries only `method`, `path` (the
/// route pattern when one matched, else the raw path without query string) and
/// `request_id`. No headers, body, query string or client IP.
pub fn make_request_span<B>(request: &http::Request<B>) -> Span {
    let path = loggable_path(request);
    let request_id = request
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    tracing::info_span!(
        "http.request",
        method = %request.method(),
        path = %path,
        request_id = %request_id,
    )
}

/// `TraceLayer::on_response`: status and latency at info, 5xx at error.
pub fn log_response<B>(response: &http::Response<B>, latency: Duration, _span: &Span) {
    let status = response.status().as_u16();
    let latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
    if response.status().is_server_error() {
        tracing::error!(status, latency_ms, "request failed");
    } else {
        tracing::info!(status, latency_ms, "request finished");
    }
}

/// `TraceLayer::on_failure`: only transport/body errors. 5xx statuses are
/// already logged by `log_response`.
pub fn log_failure(class: ServerErrorsFailureClass, latency: Duration, _span: &Span) {
    if let ServerErrorsFailureClass::Error(message) = class {
        let latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
        tracing::error!(error = %message, latency_ms, "request errored");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn token_paths_are_redacted_before_logging() {
        assert_eq!(super::redact_token_paths("/magic/abc123"), "/magic/:token");
        assert_eq!(
            super::redact_token_paths("/password/reset/xyz"),
            "/password/reset/:token"
        );
        assert_eq!(
            super::redact_token_paths("/password/reset"),
            "/password/reset"
        );
        assert_eq!(
            super::redact_token_paths("/invite/tok_abc"),
            "/invite/:token"
        );
        assert_eq!(super::redact_token_paths("/invite/"), "/invite/");
        assert_eq!(super::redact_token_paths("/invitezz"), "/invitezz");
        assert_eq!(super::redact_token_paths("/login"), "/login");
    }

    use super::*;
    use axum::http::{Method, StatusCode};

    use crate::test_support::{request, send, test_app};

    fn directive<'a>(csp: &'a str, name: &str) -> Option<&'a str> {
        csp.split(';')
            .map(str::trim)
            .find(|d| d.split_whitespace().next() == Some(name))
    }

    /// The CSP allows the Turnstile script and frame origin and no other third-party script or
    /// frame source; everything else stays as restrictive as before.
    #[tokio::test(flavor = "multi_thread")]
    async fn csp_allows_turnstile_script_and_frame_only() {
        let app = test_app().await;
        let resp = request(&app, Method::GET, "/health").await;
        let csp = resp
            .headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .expect("csp header")
            .to_string();
        assert_eq!(
            csp.split_whitespace().collect::<Vec<_>>(),
            DEFAULT_CSP.split_whitespace().collect::<Vec<_>>()
        );
        assert_eq!(
            directive(&csp, "script-src"),
            Some("script-src 'self' https://challenges.cloudflare.com")
        );
        assert_eq!(
            directive(&csp, "frame-src"),
            Some("frame-src https://challenges.cloudflare.com")
        );
        assert_eq!(directive(&csp, "default-src"), Some("default-src 'self'"));
        assert_eq!(directive(&csp, "connect-src"), Some("connect-src 'self'"));
        assert_eq!(
            directive(&csp, "frame-ancestors"),
            Some("frame-ancestors 'none'")
        );
        assert!(!csp.contains("unsafe-eval"));
        assert!(!directive(&csp, "script-src")
            .unwrap_or("")
            .contains("unsafe-inline"));
        // Only the one extra origin appears in script-src and frame-src.
        assert_eq!(csp.matches("challenges.cloudflare.com").count(), 2);
    }

    #[test]
    fn non_uuid_request_id_is_replaced() {
        for bad in ["not-a-uuid", "x\ty", "", "1234", &"a".repeat(500)] {
            let mut headers = http::HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(bad) {
                headers.insert(REQUEST_ID_HEADER, v);
            }
            let id = resolve_request_id(&headers);
            assert_ne!(id, bad);
            assert!(uuid::Uuid::parse_str(&id).is_ok(), "{id}");
        }
    }

    #[test]
    fn uuid_request_id_is_kept() {
        let incoming = uuid::Uuid::new_v4().to_string();
        let mut headers = http::HeaderMap::new();
        headers.insert(
            REQUEST_ID_HEADER,
            HeaderValue::from_str(&incoming).expect("header"),
        );
        assert_eq!(resolve_request_id(&headers), incoming);
    }

    #[test]
    fn missing_request_id_is_generated() {
        let id = resolve_request_id(&http::HeaderMap::new());
        assert!(uuid::Uuid::parse_str(&id).is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn response_carries_generated_request_id() {
        let app = test_app().await;
        let resp = request(&app, Method::GET, "/health").await;
        assert_eq!(resp.status, StatusCode::OK);
        let id = resp
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .expect("x-request-id header");
        assert!(uuid::Uuid::parse_str(id).is_ok(), "{id}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn response_echoes_uuid_and_replaces_garbage() {
        let app = test_app().await;
        let mine = uuid::Uuid::new_v4().to_string();
        for (sent, kept) in [
            (mine.as_str(), true),
            ("evil id; injected=1", false),
            ("abc", false),
        ] {
            let req = axum::http::Request::builder()
                .uri("/health")
                .header("x-request-id", sent)
                .body(axum::body::Body::empty())
                .expect("request");
            let resp = send(&app, req).await;
            let got = resp
                .headers
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .expect("x-request-id header");
            assert_eq!(got == sent, kept, "sent {sent:?} got {got}");
            assert!(uuid::Uuid::parse_str(got).is_ok());
        }
    }

    #[derive(Clone)]
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut inner) = self.0.lock() {
                inner.extend_from_slice(buf);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Process-wide JSON log capture. A global subscriber (not a scoped one)
    /// so callsite interest is never cached as "disabled" by tests running in
    /// parallel; assertions filter by their own request id.
    fn captured_logs() -> &'static Capture {
        static CAPTURE: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();
        CAPTURE.get_or_init(|| {
            let capture = Capture(Default::default());
            let sink = capture.clone();
            let subscriber = tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_current_span(true)
                .with_writer(move || sink.clone())
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            capture
        })
    }

    /// The request log line carries the same request id as the response
    /// header, the route pattern (not the raw token path), status and
    /// latency, and nothing from the query string.
    #[tokio::test(flavor = "multi_thread")]
    async fn request_log_line_has_request_id_pattern_and_no_query() {
        let captured = captured_logs();
        let app = test_app().await;

        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/password/reset/secret-token-123?email=someone@example.com")
            .body(axum::body::Body::empty())
            .expect("request");
        let resp = send(&app, req).await;
        let header_id = resp
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .expect("x-request-id header")
            .to_owned();

        let out = String::from_utf8(captured.0.lock().expect("lock").clone()).expect("utf8");
        let line = out
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|v| {
                v["span"]["request_id"] == header_id.as_str()
                    && (v["message"] == "request finished" || v["message"] == "request failed")
            })
            .unwrap_or_else(|| panic!("no response log line for {header_id} in {out}"));
        assert_eq!(line["span"]["name"], "http.request");
        assert_eq!(line["span"]["method"], "POST");
        assert_eq!(line["span"]["path"], "/password/reset/:token");
        assert!(line["status"].is_number());
        assert!(line["latency_ms"].is_number());
        assert!(!out.contains("secret-token-123"), "{out}");
        assert!(!out.contains("someone@example.com"), "{out}");
    }
}
