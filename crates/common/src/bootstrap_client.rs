//! OAuth clients declared in configuration (`[[clients]]` in `config.toml`) and registered at
//! boot.
//!
//! Lullaby starts with no OAuth clients: the hosted sign-in and console pages sign in with no
//! client at all, and every application is created through the admin API or console. An operator
//! who wants an application to exist from the first boot (infrastructure as code, a fresh
//! environment, CI) declares it here instead:
//!
//! ```toml
//! [[clients]]
//! id = "my-web"
//! name = "My web app"
//! type = "confidential"
//! secret_env = "MY_WEB_CLIENT_SECRET"   # the secret itself lives only in that env var
//! redirect_uris = ["https://app.example.com/api/auth/callback"]
//! allowed_origins = ["https://app.example.com"]
//! scopes = ["openid", "profile", "email", "offline_access"]
//! first_party = true
//! # passwordless_sign_up = true                       # an email code may create the account
//! # post_logout_redirect_uris = ["https://app.example.com/"]
//! ```
//!
//! Boot validates every entry before it writes anything, then creates each missing client and
//! brings an existing one back to what the entry declares (see [`BootstrapClient`] for which
//! fields that is). A client removed from the configuration is not deleted.

use serde::Deserialize;
use std::collections::HashSet;

use crate::oauth::{is_reserved_client_id, ClientType, OAuthClient, DEFAULT_MAX_SESSIONS_PER_USER};
use crate::redirect_uri::{self, RedirectClass, MAX_REDIRECT_URIS};
use crate::{Error, Result};

/// The most live sessions a client may allow one person (the admin API's limit too).
pub const MAX_SESSIONS_PER_USER_LIMIT: i32 = 100;

/// The shortest client secret a configured confidential client may use, in bytes.
pub const MIN_CLIENT_SECRET_BYTES: usize = 32;

/// The longest client id a configured client may use.
const MAX_CLIENT_ID_LEN: usize = 128;

/// One `[[clients]]` entry.
///
/// The configuration owns the fields below: at every boot an existing client with this id gets
/// them back as declared, so an edit made in the console to one of them lasts until the next
/// restart. Every other column (branding, description, creation time, JWT template, consent) is
/// the console's and is never touched. Unknown keys are refused, which also refuses a literal
/// `secret = "..."`: a secret is only ever named through `secret_env`.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapClient {
    /// The client id: 1 to 128 of `A-Z a-z 0-9 . _ -`; never a reserved id (`m2m_…`, the
    /// organization M2M audience).
    pub id: String,
    /// Display name, shown on the consent screen and in the console.
    pub name: String,
    /// `public` (no secret: native apps, single-page apps) or `confidential` (a server holds
    /// the secret named by `secret_env`).
    #[serde(rename = "type")]
    pub client_type: ClientType,
    /// Exact redirect URIs, checked by [`crate::redirect_uri::validate`]: https for a
    /// confidential web client; a native or public client may also use loopback http and a
    /// reversed-domain private-use scheme. May be empty for a machine client that only uses the
    /// client-credentials grant.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Browser origins allowed to call the API directly (`scheme://host[:port]`).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Scopes the client may ask for.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// First-party clients skip the consent screen.
    #[serde(default)]
    pub first_party: bool,
    /// Sessions last as an installed app's instead of a browser's.
    #[serde(default)]
    pub native: bool,
    /// Issue a new refresh token on every refresh. Default `true`.
    #[serde(default = "default_true")]
    pub rotate_refresh_tokens: bool,
    /// Live sessions per person for this client, 1 to 100. Default 5.
    #[serde(default = "default_max_sessions")]
    pub max_sessions_per_user: i32,
    /// Require S256 PKCE on every authorization request. Default `true`.
    #[serde(default = "default_true")]
    pub require_pkce: bool,
    /// Access-token lifetime for this client, seconds (unset: the `[jwt]` default).
    #[serde(default)]
    pub access_token_ttl_secs: Option<i32>,
    /// Refresh-token idle lifetime, seconds (unset: the session class's).
    #[serde(default)]
    pub refresh_inactivity_ttl_secs: Option<i32>,
    /// Refresh-token absolute lifetime, seconds (unset: the session class's).
    #[serde(default)]
    pub refresh_absolute_ttl_secs: Option<i32>,
    /// The environment variable holding the client secret. Required for a confidential
    /// client, refused on a public one.
    #[serde(default)]
    pub secret_env: Option<String>,
    /// An email code sent for this client may create the account (no password). Default
    /// `false`.
    #[serde(default)]
    pub passwordless_sign_up: bool,
    /// Where `GET /oauth/end-session` may send the browser after signing out; checked like
    /// `redirect_uris`.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_sessions() -> i32 {
    DEFAULT_MAX_SESSIONS_PER_USER
}

fn invalid(id: &str, problem: impl std::fmt::Display) -> Error {
    Error::Config(format!("[[clients]] entry {id:?}: {problem}"))
}

impl BootstrapClient {
    /// The client this entry declares, its secret read from `env` and hashed with `hash` (the
    /// plaintext never leaves this function). Refuses an entry that is not valid.
    pub fn resolve(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        hash: &dyn Fn(&str) -> String,
        development: bool,
    ) -> Result<OAuthClient> {
        let id = self.id.as_str();
        validate_id(id)?;
        if self.name.trim().is_empty() {
            return Err(invalid(id, "name is empty"));
        }
        let class = if self.native || self.client_type == ClientType::Public {
            RedirectClass::Native
        } else {
            RedirectClass::Web
        };
        if self.redirect_uris.len() > MAX_REDIRECT_URIS {
            return Err(invalid(
                id,
                format!("at most {MAX_REDIRECT_URIS} redirect URIs"),
            ));
        }
        for uri in &self.redirect_uris {
            redirect_uri::validate(uri, class, development)
                .map_err(|p| invalid(id, format!("redirect URI {uri:?} {p}")))?;
        }
        if self.post_logout_redirect_uris.len() > MAX_REDIRECT_URIS {
            return Err(invalid(
                id,
                format!("at most {MAX_REDIRECT_URIS} post-logout redirect URIs"),
            ));
        }
        for uri in &self.post_logout_redirect_uris {
            redirect_uri::validate(uri, class, development)
                .map_err(|p| invalid(id, format!("post-logout redirect URI {uri:?} {p}")))?;
        }
        for origin in &self.allowed_origins {
            validate_origin(origin).map_err(|p| invalid(id, format!("origin {origin:?} {p}")))?;
        }
        for scope in &self.scopes {
            if scope.is_empty() || scope.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(invalid(
                    id,
                    format!("scope {scope:?} is empty or has whitespace"),
                ));
            }
        }
        if !(1..=MAX_SESSIONS_PER_USER_LIMIT).contains(&self.max_sessions_per_user) {
            return Err(invalid(id, "max_sessions_per_user must be 1 to 100"));
        }
        for (name, ttl) in [
            ("access_token_ttl_secs", self.access_token_ttl_secs),
            (
                "refresh_inactivity_ttl_secs",
                self.refresh_inactivity_ttl_secs,
            ),
            ("refresh_absolute_ttl_secs", self.refresh_absolute_ttl_secs),
        ] {
            if ttl.is_some_and(|t| t <= 0) {
                return Err(invalid(id, format!("{name} must be positive")));
            }
        }
        if let (Some(idle), Some(absolute)) = (
            self.refresh_inactivity_ttl_secs,
            self.refresh_absolute_ttl_secs,
        ) {
            if idle > absolute {
                return Err(invalid(
                    id,
                    "refresh_inactivity_ttl_secs is longer than refresh_absolute_ttl_secs",
                ));
            }
        }

        let mut client = OAuthClient::new(
            self.id.clone(),
            self.name.trim().to_string(),
            self.redirect_uris.clone(),
            self.scopes.clone(),
        )
        .with_origins(self.allowed_origins.clone())
        .with_max_sessions(self.max_sessions_per_user);
        client.first_party = self.first_party;
        client.native = self.native;
        client.rotate_refresh_tokens = self.rotate_refresh_tokens;
        client.require_pkce = self.require_pkce;
        client.access_token_ttl_secs = self.access_token_ttl_secs;
        client.refresh_inactivity_ttl_secs = self.refresh_inactivity_ttl_secs;
        client.refresh_absolute_ttl_secs = self.refresh_absolute_ttl_secs;
        client.passwordless_sign_up = self.passwordless_sign_up;
        client.post_logout_redirect_uris = self.post_logout_redirect_uris.clone();

        match (self.client_type, self.secret_env.as_deref()) {
            (ClientType::Public, None) => Ok(client),
            (ClientType::Public, Some(_)) => Err(invalid(
                id,
                "a public client has no secret: remove secret_env or make it confidential",
            )),
            (ClientType::Confidential, None) => Err(invalid(
                id,
                "a confidential client needs secret_env, the environment variable holding its secret",
            )),
            (ClientType::Confidential, Some(var)) => {
                let var = var.trim();
                if var.is_empty() {
                    return Err(invalid(id, "secret_env is empty"));
                }
                let secret = env(var).unwrap_or_default();
                if secret.trim().is_empty() {
                    return Err(invalid(id, format!("{var} is not set")));
                }
                if secret.len() < MIN_CLIENT_SECRET_BYTES {
                    return Err(invalid(
                        id,
                        format!(
                            "{var} is shorter than {MIN_CLIENT_SECRET_BYTES} bytes (e.g. \
                             `openssl rand -hex 32`)"
                        ),
                    ));
                }
                Ok(client.with_secret(hash(&secret)))
            }
        }
    }
}

/// Every entry resolved, or the first problem. Two entries with the same id are refused.
/// `development` lets a confidential web client use http on a loopback address
/// ([`crate::redirect_uri::validate`]).
pub fn resolve_all(
    entries: &[BootstrapClient],
    env: &dyn Fn(&str) -> Option<String>,
    hash: &dyn Fn(&str) -> String,
    development: bool,
) -> Result<Vec<OAuthClient>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if !seen.insert(entry.id.as_str()) {
            return Err(invalid(&entry.id, "the id is declared twice"));
        }
        out.push(entry.resolve(env, hash, development)?);
    }
    Ok(out)
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_CLIENT_ID_LEN {
        return Err(invalid(id, "id must be 1 to 128 characters"));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(invalid(
            id,
            "id may only hold A-Z, a-z, 0-9, '.', '_' and '-'",
        ));
    }
    if is_reserved_client_id(id) {
        return Err(invalid(id, "the id is reserved"));
    }
    Ok(())
}

fn validate_origin(origin: &str) -> std::result::Result<(), &'static str> {
    let parsed = url::Url::parse(origin).map_err(|_| "is not an origin")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("is not http or https");
    }
    // `scheme://host[:port]` exactly: no path, query, fragment or credentials.
    if parsed.origin().ascii_serialization() != origin {
        return Err("is not of the form scheme://host[:port]");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(secret: &str) -> String {
        format!("hashed:{}", secret.len())
    }

    fn parse(toml_text: &str) -> std::result::Result<Vec<BootstrapClient>, toml::de::Error> {
        #[derive(Deserialize)]
        struct Doc {
            #[serde(default)]
            clients: Vec<BootstrapClient>,
        }
        toml::from_str::<Doc>(toml_text).map(|d| d.clients)
    }

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn env_with_secret(k: &str) -> Option<String> {
        (k == "WEB_SECRET").then(|| SECRET.to_string())
    }

    #[test]
    fn a_full_entry_parses_and_resolves() {
        let clients = parse(
            r#"
            [[clients]]
            id = "my-web"
            name = "My web app"
            type = "confidential"
            secret_env = "WEB_SECRET"
            redirect_uris = ["https://app.example.com/api/auth/callback"]
            allowed_origins = ["https://app.example.com", "http://localhost:3000"]
            scopes = ["openid", "profile", "offline_access"]
            first_party = true
            native = false
            rotate_refresh_tokens = false
            max_sessions_per_user = 3
            require_pkce = false
            access_token_ttl_secs = 600
            refresh_inactivity_ttl_secs = 86400
            refresh_absolute_ttl_secs = 604800

            [[clients]]
            id = "my-app"
            name = "My app"
            type = "public"
            native = true
            redirect_uris = ["com.example.app://oauth2redirect"]
            passwordless_sign_up = true
            post_logout_redirect_uris = ["com.example.app:/signed-out"]
            "#,
        )
        .unwrap();
        let resolved = resolve_all(&clients, &env_with_secret, &hash, false).unwrap();

        let web = &resolved[0];
        assert_eq!(web.id, "my-web");
        assert_eq!(web.client_type, ClientType::Confidential);
        assert_eq!(web.secret_hash.as_deref(), Some("hashed:32"));
        assert!(web.first_party && !web.native && !web.rotate_refresh_tokens && !web.require_pkce);
        assert_eq!(web.max_sessions_per_user, 3);
        assert_eq!(web.allowed_origins.len(), 2);
        assert_eq!(web.access_token_ttl_secs, Some(600));
        assert_eq!(web.refresh_inactivity_ttl_secs, Some(86400));
        assert_eq!(web.refresh_absolute_ttl_secs, Some(604800));

        // Defaults: rotate, PKCE required, five sessions, not first-party, no TTL overrides.
        let app = &resolved[1];
        assert_eq!(app.client_type, ClientType::Public);
        assert!(app.secret_hash.is_none());
        assert!(app.native && app.rotate_refresh_tokens && app.require_pkce && !app.first_party);
        assert_eq!(app.max_sessions_per_user, DEFAULT_MAX_SESSIONS_PER_USER);
        assert!(app.scopes.is_empty() && app.allowed_origins.is_empty());
        assert_eq!(app.access_token_ttl_secs, None);
        assert!(app.passwordless_sign_up && !web.passwordless_sign_up);
        assert_eq!(
            app.post_logout_redirect_uris,
            ["com.example.app:/signed-out"]
        );
    }

    #[test]
    fn a_literal_secret_or_an_unknown_key_is_refused_at_parse() {
        let literal = r#"
            [[clients]]
            id = "x"
            name = "X"
            type = "confidential"
            secret = "hunter2hunter2hunter2hunter2hunter2"
        "#;
        assert!(parse(literal).is_err());
        let typo = "[[clients]]\nid = \"x\"\nname = \"X\"\ntype = \"public\"\nredirect_uri = []\n";
        assert!(parse(typo).is_err());
        let bad_type = "[[clients]]\nid = \"x\"\nname = \"X\"\ntype = \"secret\"\n";
        assert!(parse(bad_type).is_err());
        let no_type = "[[clients]]\nid = \"x\"\nname = \"X\"\n";
        assert!(parse(no_type).is_err());
    }

    fn public(id: &str) -> BootstrapClient {
        BootstrapClient {
            id: id.to_string(),
            name: "App".to_string(),
            client_type: ClientType::Public,
            redirect_uris: vec!["com.example.app://cb".to_string()],
            allowed_origins: Vec::new(),
            scopes: vec!["openid".to_string()],
            first_party: false,
            native: true,
            rotate_refresh_tokens: true,
            max_sessions_per_user: 5,
            require_pkce: true,
            access_token_ttl_secs: None,
            refresh_inactivity_ttl_secs: None,
            refresh_absolute_ttl_secs: None,
            secret_env: None,
            passwordless_sign_up: false,
            post_logout_redirect_uris: Vec::new(),
        }
    }

    fn refused(entry: BootstrapClient, env: &dyn Fn(&str) -> Option<String>) -> String {
        match entry.resolve(env, &hash, false) {
            Err(Error::Config(msg)) => msg,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn invalid_entries_are_refused() {
        let none = |_: &str| None;
        assert!(refused(public(""), &none).contains("1 to 128"));
        assert!(refused(public("has space"), &none).contains("may only hold"));
        assert!(refused(public("m2m_0123"), &none).contains("reserved"));
        assert!(refused(public(crate::oauth::ORG_M2M_AUDIENCE), &none).contains("reserved"));

        let mut e = public("a");
        e.name = "  ".into();
        assert!(refused(e, &none).contains("name"));

        for uri in [
            "not a uri",
            "/relative",
            "https://a.example/cb#frag",
            "https://",
        ] {
            let mut e = public("a");
            e.redirect_uris = vec![uri.into()];
            assert!(refused(e, &none).contains("redirect URI"), "{uri}");
        }
        for origin in [
            "https://a.example/",
            "https://a.example/path",
            "ftp://a.example",
            "a.example",
            "https://user@a.example",
        ] {
            let mut e = public("a");
            e.allowed_origins = vec![origin.into()];
            assert!(refused(e, &none).contains("origin"), "{origin}");
        }

        let mut e = public("a");
        e.post_logout_redirect_uris = vec!["https://a.example/out#x".into()];
        assert!(refused(e, &none).contains("post-logout redirect URI"));

        let mut e = public("a");
        e.scopes = vec!["open id".into()];
        assert!(refused(e, &none).contains("scope"));

        for max in [0, 101] {
            let mut e = public("a");
            e.max_sessions_per_user = max;
            assert!(refused(e, &none).contains("max_sessions_per_user"));
        }

        let mut e = public("a");
        e.access_token_ttl_secs = Some(0);
        assert!(refused(e, &none).contains("access_token_ttl_secs"));
        let mut e = public("a");
        e.refresh_inactivity_ttl_secs = Some(100);
        e.refresh_absolute_ttl_secs = Some(10);
        assert!(refused(e, &none).contains("longer than"));
    }

    #[test]
    fn a_web_client_redirect_follows_the_web_rules() {
        let none = |_: &str| None;
        let web = |uri: &str| {
            let mut e = public("w");
            e.client_type = ClientType::Confidential;
            e.native = false;
            e.secret_env = Some("WEB_SECRET".into());
            e.redirect_uris = vec![uri.into()];
            e
        };
        // A confidential web app: no private-use scheme, and loopback http only on development.
        let msg = match web("com.example.app:/cb").resolve(&env_with_secret, &hash, true) {
            Err(Error::Config(msg)) => msg,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert!(msg.contains("private-use scheme"), "{msg}");
        let loopback = web("http://localhost:3000/cb");
        assert!(loopback.resolve(&env_with_secret, &hash, true).is_ok());
        assert!(matches!(
            loopback.resolve(&env_with_secret, &hash, false),
            Err(Error::Config(m)) if m.contains("must use https")
        ));
        // A public app: loopback on production and a reversed-domain scheme, never a bare one.
        let mut e = public("p");
        e.native = false;
        e.redirect_uris = vec!["http://127.0.0.1/cb".into(), "com.example.app:/cb".into()];
        assert!(e.resolve(&none, &hash, false).is_ok());
        e.redirect_uris = vec!["myapp://cb".into()];
        assert!(refused(e, &none).contains("reversed domain"));
    }

    #[test]
    fn the_secret_comes_from_the_named_env_var_only() {
        let none = |_: &str| None;
        // Public with a secret, confidential without one.
        let mut e = public("a");
        e.secret_env = Some("WEB_SECRET".into());
        assert!(refused(e, &env_with_secret).contains("public client has no secret"));
        let mut e = public("a");
        e.client_type = ClientType::Confidential;
        assert!(refused(e, &env_with_secret).contains("needs secret_env"));

        // Named but unset, blank or short: refused, and the message names the variable, never
        // a value.
        let mut e = public("a");
        e.client_type = ClientType::Confidential;
        e.secret_env = Some("WEB_SECRET".into());
        assert!(refused(e.clone(), &none).contains("WEB_SECRET is not set"));
        let blank = |_: &str| Some("   ".to_string());
        assert!(refused(e.clone(), &blank).contains("WEB_SECRET is not set"));
        let short = |_: &str| Some("short-secret".to_string());
        let msg = refused(e.clone(), &short);
        assert!(msg.contains("shorter than 32") && !msg.contains("short-secret"));

        let client = e.resolve(&env_with_secret, &hash, false).unwrap();
        assert_eq!(client.client_type, ClientType::Confidential);
        assert_eq!(client.secret_hash.as_deref(), Some("hashed:32"));
    }

    #[test]
    fn a_duplicate_id_is_refused() {
        let none = |_: &str| None;
        let msg = match resolve_all(
            &[public("a"), public("b"), public("a")],
            &none,
            &hash,
            false,
        ) {
            Err(Error::Config(msg)) => msg,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert!(msg.contains("declared twice"));
        assert!(resolve_all(&[], &none, &hash, false).unwrap().is_empty());
    }
}
