//! Cookie helpers shared by every handler that reads or sets a cookie: the upstream OIDC and SSO
//! browser flows, and the console's browser session (`web_session.rs`).

use axum::{
    http::{header, HeaderMap, HeaderValue},
    response::Response,
};

use crate::error::ApiError;

/// The browser-session cookie. The `__Host-` prefix makes a browser refuse it unless it is
/// `Secure`, has `Path=/` and no `Domain`, so a sibling subdomain can neither plant nor
/// overwrite it.
pub const SESSION_COOKIE: &str = "__Host-lullaby_session";

/// The cookie of an enterprise SSO setup-link portal session (phase D). `__Host-` for the same
/// reason as [`SESSION_COOKIE`]; it is a different name so neither can authenticate the other's
/// routes, and no middleware but the portal's reads it.
pub const SETUP_COOKIE: &str = "__Host-lullaby_setup";

/// The value of the cookie `name` among the request's `Cookie` headers.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

/// `response` with one more `Set-Cookie` header.
pub fn with_cookie(mut response: Response, cookie: &str) -> Result<Response, ApiError> {
    let value = HeaderValue::from_str(cookie).map_err(ApiError::internal_from)?;
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(response)
}

/// The `Set-Cookie` value that stores the browser-session secret. Always `Secure` (`__Host-`
/// needs it), whatever the issuer's scheme; `Max-Age` is the time left to the session's absolute
/// deadline, so the browser drops the cookie when the server would refuse it anyway.
pub fn session_cookie(secret: &str, max_age_secs: i64) -> String {
    format!(
        "{SESSION_COOKIE}={secret}; Max-Age={}; Path=/; HttpOnly; Secure; SameSite=Strict",
        max_age_secs.max(0)
    )
}

/// The `Set-Cookie` value that deletes the browser-session cookie.
pub fn clear_session_cookie() -> String {
    session_cookie("", 0)
}

/// The `Set-Cookie` value that stores a portal session's secret: always `Secure`, `Max-Age` the
/// time left to the session's absolute deadline, `SameSite=Strict`.
pub fn setup_cookie(secret: &str, max_age_secs: i64) -> String {
    format!(
        "{SETUP_COOKIE}={secret}; Max-Age={}; Path=/; HttpOnly; Secure; SameSite=Strict",
        max_age_secs.max(0)
    )
}

/// The `Set-Cookie` value that deletes the portal-session cookie.
pub fn clear_setup_cookie() -> String {
    setup_cookie("", 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setup_cookie_is_the_session_cookie_under_its_own_name() {
        assert_eq!(
            setup_cookie("abc", 600),
            "__Host-lullaby_setup=abc; Max-Age=600; Path=/; HttpOnly; Secure; SameSite=Strict"
        );
        assert_ne!(SETUP_COOKIE, SESSION_COOKIE);
        assert!(clear_setup_cookie().starts_with("__Host-lullaby_setup=;"));
        assert!(clear_setup_cookie().contains("Max-Age=0"));
    }

    #[test]
    fn the_session_cookie_has_exactly_the_attributes_the_design_names() {
        let c = session_cookie("abc", 3600);
        assert_eq!(
            c,
            "__Host-lullaby_session=abc; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Strict"
        );
        assert!(!c.contains("Domain"));
        assert!(clear_session_cookie().contains("Max-Age=0"));
        assert!(session_cookie("x", -5).contains("Max-Age=0"));
    }

    #[test]
    fn cookie_value_finds_one_cookie_among_several_headers() {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("a=1; b=2"));
        h.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-lullaby_session=s3"),
        );
        assert_eq!(cookie_value(&h, "b").as_deref(), Some("2"));
        assert_eq!(cookie_value(&h, SESSION_COOKIE).as_deref(), Some("s3"));
        assert_eq!(cookie_value(&h, "c"), None);
    }
}
