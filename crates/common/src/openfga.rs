//! The optional OpenFGA mirror's configuration (`[openfga]` in `config.toml`).
//!
//! With the section absent, nothing is mirrored and the queue stays empty. With it present, the
//! server needs the `openfga` cargo feature (a build without it refuses to boot rather than
//! silently mirroring nothing). The mapping it writes is described in
//! `site/content/docs/operations/openfga.mdx`.
//!
//! ```toml
//! [openfga]
//! api_url = "http://openfga:8080"
//! store_id = "01J..."
//! model_id = "01J..."
//! token_env = "OPENFGA_API_TOKEN"  # optional; the token itself lives only in that env var
//! write = true                     # false: connection only, for a report-only check
//! reconcile_apply = false          # whether the daily reconcile queues the drift it finds
//!
//! [openfga.types]                  # optional; these are the defaults
//! user = "user"
//! organization = "organization"
//! role = "role"
//! ```

use serde::Deserialize;

use crate::{Error, Result};

/// The `[openfga]` section as written.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenFgaConfig {
    /// The OpenFGA HTTP API, e.g. `http://openfga:8080` (no trailing path).
    pub api_url: String,
    pub store_id: String,
    /// The authorization model the writes name; pinned, never "latest".
    pub model_id: String,
    /// The environment variable holding the API token (preshared key). Absent: no token is sent.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Whether Lullaby writes to the store. Off, the connection is only read, by the console's
    /// report-only check, and nothing is queued.
    #[serde(default)]
    pub write: bool,
    /// Whether the reconcile queues the keys it finds drifted. Converging a key also deletes the
    /// tuples Lullaby owns that its tables lack, so this is off until a report has been read.
    #[serde(default)]
    pub reconcile_apply: bool,
    /// The object type names the mirror writes.
    #[serde(default)]
    pub types: OpenFgaTypes,
}

/// The OpenFGA type names for Lullaby's concepts. The relations are fixed (see the docs page).
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OpenFgaTypes {
    /// An account: `<user>:<user id>`.
    pub user: String,
    /// An organization: `<organization>:<organization id>`.
    pub organization: String,
    /// A global role: `<role>:<role name>`.
    pub role: String,
}

impl Default for OpenFgaTypes {
    fn default() -> Self {
        Self {
            user: "user".into(),
            organization: "organization".into(),
            role: "role".into(),
        }
    }
}

/// The checked settings the server runs with: the token read from its variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFgaSettings {
    pub api_url: String,
    pub store_id: String,
    pub model_id: String,
    /// Empty sends no token.
    pub token: String,
    pub write: bool,
    pub reconcile_apply: bool,
    pub types: OpenFgaTypes,
}

/// OpenFGA's own rule for a type name: 1 to 254 characters, none of `:`, `#`, `@` or space.
fn valid_type_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 254
        && !name
            .chars()
            .any(|c| c == ':' || c == '#' || c == '@' || c.is_whitespace())
}

impl OpenFgaConfig {
    /// Check the section and read the token from `token_env` (through `lookup`, the environment
    /// in production). Every problem is a boot refusal.
    pub fn resolve_with(&self, lookup: impl Fn(&str) -> Option<String>) -> Result<OpenFgaSettings> {
        let bad = |msg: String| Err(Error::Config(format!("[openfga] {msg}")));
        let api_url = self.api_url.trim().trim_end_matches('/').to_string();
        if !(api_url.starts_with("http://") || api_url.starts_with("https://")) {
            return bad("api_url must be an http:// or https:// URL".into());
        }
        let store_id = self.store_id.trim().to_string();
        let model_id = self.model_id.trim().to_string();
        if store_id.is_empty() || model_id.is_empty() {
            return bad("store_id and model_id are required".into());
        }
        let types = &self.types;
        for (key, name) in [
            ("user", &types.user),
            ("organization", &types.organization),
            ("role", &types.role),
        ] {
            if !valid_type_name(name) {
                return bad(format!(
                    "types.{key} must be 1-254 characters with no ':', '#', '@' or space"
                ));
            }
        }
        if types.user == types.organization
            || types.user == types.role
            || types.organization == types.role
        {
            return bad("types.user, types.organization and types.role must differ".into());
        }
        let token = match self.token_env.as_deref().map(str::trim) {
            None => String::new(),
            Some("") => return bad("token_env is empty".into()),
            Some(var) => match lookup(var).map(|t| t.trim().to_string()) {
                Some(t) if !t.is_empty() => t,
                _ => return bad(format!("token_env names {var}, which is not set")),
            },
        };
        Ok(OpenFgaSettings {
            api_url,
            store_id,
            model_id,
            token,
            write: self.write,
            reconcile_apply: self.reconcile_apply,
            types: types.clone(),
        })
    }

    /// [`resolve_with`](Self::resolve_with) the process environment.
    pub fn resolve(&self) -> Result<OpenFgaSettings> {
        self.resolve_with(|k| std::env::var(k).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_text: &str) -> std::result::Result<OpenFgaConfig, toml::de::Error> {
        toml::from_str(toml_text)
    }

    const BASE: &str = r#"
        api_url = "http://fga.internal:8080/"
        store_id = "store"
        model_id = "model"
    "#;

    #[test]
    fn the_defaults_are_off_and_the_neutral_type_names() {
        let c = parse(BASE).unwrap();
        let s = c.resolve_with(|_| None).unwrap();
        assert!(!s.write && !s.reconcile_apply);
        assert_eq!(s.api_url, "http://fga.internal:8080");
        assert_eq!(s.token, "");
        assert_eq!(
            (
                s.types.user.as_str(),
                s.types.organization.as_str(),
                s.types.role.as_str()
            ),
            ("user", "organization", "role")
        );
    }

    #[test]
    fn the_token_comes_only_from_the_named_variable() {
        let c = parse(&format!("{BASE}\ntoken_env = \"FGA_TOKEN\"")).unwrap();
        let s = c
            .resolve_with(|k| (k == "FGA_TOKEN").then(|| "secret".to_string()))
            .unwrap();
        assert_eq!(s.token, "secret");
        assert!(c.resolve_with(|_| None).is_err(), "a named, unset variable");
        // A literal token is an unknown key.
        assert!(parse(&format!("{BASE}\ntoken = \"secret\"")).is_err());
    }

    #[test]
    fn type_names_can_be_changed_and_are_checked() {
        let c = parse(&format!(
            "{BASE}\n[types]\nuser = \"account\"\norganization = \"tenant\""
        ))
        .unwrap();
        let s = c.resolve_with(|_| None).unwrap();
        assert_eq!(s.types.user, "account");
        assert_eq!(s.types.organization, "tenant");
        assert_eq!(s.types.role, "role");
        for bad in ["a:b", "a#b", "a b", "", "user"] {
            let c = parse(&format!("{BASE}\n[types]\norganization = \"{bad}\"")).unwrap();
            assert!(c.resolve_with(|_| None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_missing_or_bad_connection_refuses() {
        for text in [
            "api_url = \"fga:8080\"\nstore_id = \"s\"\nmodel_id = \"m\"",
            "api_url = \"http://x\"\nstore_id = \" \"\nmodel_id = \"m\"",
            "api_url = \"http://x\"\nstore_id = \"s\"\nmodel_id = \"\"",
        ] {
            assert!(
                parse(text).unwrap().resolve_with(|_| None).is_err(),
                "{text}"
            );
        }
        assert!(
            parse("api_url = \"http://x\"").is_err(),
            "store and model required"
        );
    }
}
