//! Which redirect URIs a client may register, and how a requested one matches a registered one.
//!
//! The rules follow OAuth 2.1 (draft-ietf-oauth-v2-1 §2.3, §4.1.3), RFC 8252 (OAuth for native
//! apps) and RFC 7591 (dynamic registration):
//!
//! - every URI is absolute, at most [`MAX_REDIRECT_URI_LEN`] characters, without whitespace,
//!   control characters, a fragment, credentials or a wildcard;
//! - `javascript:`, `data:`, `file:` and the other schemes that can never deliver a code are
//!   refused outright;
//! - a web client (confidential and not native) uses `https`; `http` is accepted only for a
//!   loopback address, and only on a development deployment;
//! - a native or public client may also use `http` on a loopback address (`127.0.0.1`, `[::1]`
//!   or `localhost`, any port) and a private-use scheme named after a domain it owns, reversed
//!   (`com.example.app:/callback`, RFC 8252 §7.1);
//! - matching at the authorization endpoint is exact string comparison, with the one exception
//!   RFC 8252 §7.3 requires: a native or public client's loopback URI matches whatever port the
//!   app picked at run time ([`matches`]).

use url::{Host, Url};

/// The longest redirect URI a client may register.
pub const MAX_REDIRECT_URI_LEN: usize = 2048;

/// The most redirect URIs one client may register.
pub const MAX_REDIRECT_URIS: usize = 50;

/// What kind of application registers the URI, which decides the schemes it may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectClass {
    /// A server-side web app (a confidential client not marked native): https only.
    Web,
    /// An installed app or another public client: also loopback http and private-use schemes.
    Native,
}

/// Schemes that can never carry an authorization response, whoever registers them.
const FORBIDDEN_SCHEMES: &[&str] = &[
    "javascript",
    "vbscript",
    "data",
    "file",
    "blob",
    "filesystem",
    "about",
    "ftp",
    "ws",
    "wss",
    "mailto",
    "tel",
    "sms",
];

/// Why a redirect URI cannot be registered. The text completes a sentence starting with the URI
/// (or its position in the list).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedirectUriError {
    #[error("is empty")]
    Empty,
    #[error("is longer than {MAX_REDIRECT_URI_LEN} characters")]
    TooLong,
    #[error("has whitespace or control characters")]
    Whitespace,
    #[error("has a fragment (#)")]
    Fragment,
    #[error("has a wildcard (*); register every exact URI instead")]
    Wildcard,
    #[error("is not an absolute URI")]
    NotAbsolute,
    #[error("carries a user name or password")]
    Credentials,
    #[error("uses the {0}: scheme, which can never be a redirect URI")]
    ForbiddenScheme(String),
    #[error("has no host")]
    NoHost,
    #[error("must use https; http is accepted only for a loopback address (127.0.0.1, [::1], localhost) on a native or public client")]
    InsecureHttp,
    #[error("uses a private-use scheme, which only a native or public client may register")]
    PrivateSchemeOnWeb,
    #[error("uses a private-use scheme that is not a reversed domain name (for example com.example.app:/callback)")]
    SchemeNotReverseDomain,
}

/// Whether `uri` may be registered by a client of `class`. `development` also lets a web client
/// register http on a loopback address (a developer's machine); production never does.
pub fn validate(
    uri: &str,
    class: RedirectClass,
    development: bool,
) -> Result<(), RedirectUriError> {
    if uri.is_empty() {
        return Err(RedirectUriError::Empty);
    }
    if uri.len() > MAX_REDIRECT_URI_LEN {
        return Err(RedirectUriError::TooLong);
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RedirectUriError::Whitespace);
    }
    if uri.contains('#') {
        return Err(RedirectUriError::Fragment);
    }
    if uri.contains('*') {
        return Err(RedirectUriError::Wildcard);
    }
    let parsed = Url::parse(uri).map_err(|_| RedirectUriError::NotAbsolute)?;
    let scheme = parsed.scheme();
    if FORBIDDEN_SCHEMES.contains(&scheme) {
        return Err(RedirectUriError::ForbiddenScheme(scheme.to_string()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RedirectUriError::Credentials);
    }
    match scheme {
        "https" => {
            if parsed.host_str().is_none_or(str::is_empty) {
                return Err(RedirectUriError::NoHost);
            }
            Ok(())
        }
        "http" => {
            let loopback = parsed.host().is_some_and(|h| is_loopback(&h));
            let allowed = loopback && (class == RedirectClass::Native || development);
            if allowed {
                Ok(())
            } else {
                Err(RedirectUriError::InsecureHttp)
            }
        }
        private => {
            if class == RedirectClass::Web {
                return Err(RedirectUriError::PrivateSchemeOnWeb);
            }
            if !is_reverse_domain(private) {
                return Err(RedirectUriError::SchemeNotReverseDomain);
            }
            Ok(())
        }
    }
}

/// Every URI of a list, or the first problem with its position (`redirect_uris[2] has a
/// fragment (#)`). At most [`MAX_REDIRECT_URIS`].
pub fn validate_all(
    uris: &[String],
    class: RedirectClass,
    development: bool,
) -> Result<(), String> {
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(format!(
            "redirect_uris may hold at most {MAX_REDIRECT_URIS} URIs"
        ));
    }
    for (i, uri) in uris.iter().enumerate() {
        validate(uri, class, development).map_err(|e| format!("redirect_uris[{i}] {e}"))?;
    }
    Ok(())
}

/// Whether a `requested` redirect URI is the `registered` one. Exact string comparison, except
/// that a native or public client's `http` loopback URI matches any port (RFC 8252 §7.3: the app
/// listens on whatever port the system gives it). Nothing else of the URI may differ, and the
/// requested URI must already be in canonical form, so no normalisation can make two different
/// strings match.
pub fn matches(registered: &str, requested: &str, class: RedirectClass) -> bool {
    if registered == requested {
        return true;
    }
    if class != RedirectClass::Native {
        return false;
    }
    let (Ok(reg), Ok(req)) = (Url::parse(registered), Url::parse(requested)) else {
        return false;
    };
    if reg.scheme() != "http" || req.scheme() != "http" {
        return false;
    }
    if !reg.host().is_some_and(|h| is_loopback(&h)) {
        return false;
    }
    if req.as_str() != requested || req.fragment().is_some() {
        return false;
    }
    let mut same_port = req;
    if same_port.set_port(reg.port()).is_err() {
        return false;
    }
    same_port.as_str() == registered
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// `com.example.app`: two or more non-empty dot-separated labels (RFC 8252 §7.1).
fn is_reverse_domain(scheme: &str) -> bool {
    let labels: Vec<&str> = scheme.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|l| !l.is_empty())
}

#[cfg(test)]
mod tests {
    use super::RedirectClass::{Native, Web};
    use super::*;

    #[test]
    fn https_is_fine_for_everyone() {
        for class in [Web, Native] {
            for dev in [false, true] {
                assert_eq!(
                    validate("https://app.example.com/callback?x=1", class, dev),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn hostile_or_malformed_uris_are_refused_for_every_client() {
        let long = format!(
            "https://app.example.com/{}",
            "a".repeat(MAX_REDIRECT_URI_LEN)
        );
        let cases: Vec<(&str, RedirectUriError)> = vec![
            ("", RedirectUriError::Empty),
            (long.as_str(), RedirectUriError::TooLong),
            ("https://app.example.com/c b", RedirectUriError::Whitespace),
            ("https://app.example.com/c\nb", RedirectUriError::Whitespace),
            ("https://app.example.com/cb#x", RedirectUriError::Fragment),
            ("https://app.example.com/cb#", RedirectUriError::Fragment),
            ("https://*.example.com/cb", RedirectUriError::Wildcard),
            ("https://app.example.com/*", RedirectUriError::Wildcard),
            ("/callback", RedirectUriError::NotAbsolute),
            ("app.example.com/callback", RedirectUriError::NotAbsolute),
            (
                "https://user:pw@app.example.com/cb",
                RedirectUriError::Credentials,
            ),
            (
                "https://user@app.example.com/cb",
                RedirectUriError::Credentials,
            ),
            (
                "javascript:alert(1)",
                RedirectUriError::ForbiddenScheme("javascript".into()),
            ),
            (
                "JavaScript:alert(1)",
                RedirectUriError::ForbiddenScheme("javascript".into()),
            ),
            (
                "data:text/html,hi",
                RedirectUriError::ForbiddenScheme("data".into()),
            ),
            (
                "file:///etc/passwd",
                RedirectUriError::ForbiddenScheme("file".into()),
            ),
            (
                "vbscript:msgbox",
                RedirectUriError::ForbiddenScheme("vbscript".into()),
            ),
            ("http://app.example.com/cb", RedirectUriError::InsecureHttp),
            ("http://10.0.0.1/cb", RedirectUriError::InsecureHttp),
        ];
        for (uri, want) in cases {
            for class in [Web, Native] {
                for dev in [false, true] {
                    assert_eq!(
                        validate(uri, class, dev),
                        Err(want.clone()),
                        "{uri:?} {class:?} dev={dev}"
                    );
                }
            }
        }
    }

    #[test]
    fn loopback_http_is_for_native_clients_and_development() {
        for uri in [
            "http://127.0.0.1/cb",
            "http://127.0.0.1:51004/cb",
            "http://[::1]:8080/cb",
            "http://localhost:3000/api/auth/callback",
        ] {
            assert_eq!(validate(uri, Native, false), Ok(()), "{uri}");
            assert_eq!(validate(uri, Web, true), Ok(()), "{uri} on development");
            assert_eq!(
                validate(uri, Web, false),
                Err(RedirectUriError::InsecureHttp),
                "{uri} web on production"
            );
        }
        assert_eq!(
            validate("http://localhost.evil.example/cb", Native, true),
            Err(RedirectUriError::InsecureHttp)
        );
    }

    #[test]
    fn private_use_schemes_are_native_only_and_reverse_domain() {
        for uri in [
            "com.example.app:/oauth2redirect",
            "com.example.app://callback",
            "io.github.someone.tool:/cb",
        ] {
            assert_eq!(validate(uri, Native, false), Ok(()), "{uri}");
            assert_eq!(
                validate(uri, Web, true),
                Err(RedirectUriError::PrivateSchemeOnWeb),
                "{uri}"
            );
        }
        for uri in ["myapp://callback", "exp://192.168.1.2:8081", "com.:/cb"] {
            assert_eq!(
                validate(uri, Native, false),
                Err(RedirectUriError::SchemeNotReverseDomain),
                "{uri}"
            );
        }
    }

    #[test]
    fn a_list_names_the_position_and_has_a_limit() {
        let list = vec![
            "https://app.example.com/a".to_string(),
            "https://app.example.com/b#x".to_string(),
        ];
        let err = validate_all(&list, Web, false).unwrap_err();
        assert!(err.starts_with("redirect_uris[1] has a fragment"), "{err}");
        let many: Vec<String> = (0..=MAX_REDIRECT_URIS)
            .map(|i| format!("https://app.example.com/{i}"))
            .collect();
        assert!(validate_all(&many, Web, false)
            .unwrap_err()
            .contains("at most"));
        assert_eq!(validate_all(&many[..MAX_REDIRECT_URIS], Web, false), Ok(()));
    }

    #[test]
    fn matching_is_exact_with_no_prefix_or_case_tricks() {
        let reg = "https://app.example.com/callback";
        assert!(matches(reg, reg, Web));
        assert!(matches(reg, reg, Native));
        for req in [
            "https://app.example.com/callback/",
            "https://app.example.com/callback/evil",
            "https://app.example.com/callbackx",
            "https://app.example.com/callback?x=1",
            "https://app.example.com/Callback",
            "https://APP.example.com/callback",
            "https://app.example.com:443/callback",
            "https://app.example.com/callback#x",
            "https://app.example.com.evil.example/callback",
            "https://app.example.com/a/../callback",
            "http://app.example.com/callback",
        ] {
            assert!(!matches(reg, req, Web), "{req}");
            assert!(!matches(reg, req, Native), "{req}");
        }
    }

    #[test]
    fn a_native_loopback_uri_matches_any_port_and_nothing_else() {
        let reg = "http://127.0.0.1/callback";
        for req in [
            "http://127.0.0.1:51004/callback",
            "http://127.0.0.1/callback",
        ] {
            assert!(matches(reg, req, Native), "{req}");
        }
        assert!(matches(
            "http://[::1]:8080/cb",
            "http://[::1]:61234/cb",
            Native
        ));
        assert!(matches(
            "http://localhost:3000/cb",
            "http://localhost:4000/cb",
            Native
        ));
        for req in [
            "http://127.0.0.1:51004/callback/x",
            "http://127.0.0.1:51004/callbac",
            "http://127.0.0.1:51004/callback?x=1",
            "http://127.0.0.2:51004/callback",
            "http://localhost:51004/callback",
            "https://127.0.0.1:51004/callback",
            "http://127.0.0.1:51004/a/../callback",
            "http://user@127.0.0.1:51004/callback",
            // Not in canonical form (the default port is implied): refused rather than normalised.
            "http://127.0.0.1:80/callback",
        ] {
            assert!(!matches(reg, req, Native), "{req}");
        }
        assert!(
            !matches(reg, "http://127.0.0.1:51004/callback", Web),
            "a web client's loopback URI is exact"
        );
        assert!(
            !matches(
                "https://app.example.com/cb",
                "https://app.example.com:8443/cb",
                Native
            ),
            "only http loopback varies its port"
        );
    }
}
