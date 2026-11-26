//! OpenFGA global-role resolver.
//!
//! Treato ID's JWT carries `treato.global_roles` as a coarse hint for client
//! UIs (show/hide surfaces). The single source of truth for "who is a doctor /
//! creator / admin / ..." is OpenFGA (Zanzibar-style), populated + kept in sync
//! by backendgo. This module lets the token-issuance paths resolve a user's
//! *effective* platform roles from OpenFGA at mint time.
//!
//! Why BatchCheck (not Read / ListObjects / Expand):
//!   - `Read` returns only literally-stored tuples and does NOT evaluate the
//!     model, so the `admin = [user] or super_admin` cascade would be missed.
//!   - `ListObjects`/`ListUsers` answer the inverse shape (objects/users), and
//!     `Expand` is per-relation + tree-shaped (for debugging).
//!   - `BatchCheck` evaluates the model and resolves all role checks in ONE
//!     round-trip — the documented pattern for "which of these relations does
//!     this user hold on object Z" (OpenFGA docs, Relationship Queries).
//!
//! This is a HINT resolver: it FAILS OPEN to an empty role list on any error
//! (network, timeout, misconfig). A missing hint just means a client shows less
//! UI — the real authorization gate is backendgo calling OpenFGA Check per
//! request, which is independent of this. Do NOT use this resolver for a
//! security decision (see impersonate.rs, which stays authoritative).

use std::time::Duration;

/// The fixed set of platform-level roles we resolve for the JWT. These are the
/// static, development-time relations on `platform:treato` in the OpenFGA model
/// (the "relations as roles" pattern). `member` is intentionally excluded from
/// the JWT hint — it is true for every user and carries no UI signal — but the
/// model relations checked here are the meaningful ones.
const PLATFORM_ROLES: &[&str] = &[
    "doctor",
    "creator",
    "admin",
    "super_admin",
    "support",
    "compliance_officer",
];

const PLATFORM_OBJECT: &str = "platform:treato";

/// Resolves a user's effective global roles from OpenFGA via BatchCheck.
///
/// Construct once (at startup) and share via `Arc` — `reqwest::Client` is a
/// connection-pooling handle that is cheap to clone and safe to share.
#[derive(Clone)]
pub struct OpenFgaRoles {
    http: reqwest::Client,
    /// Base API URL, e.g. http://127.0.0.1:8090 (no trailing slash).
    api_url: String,
    store_id: String,
    /// Pinned authorization model id — never rely on the server "latest".
    model_id: String,
    /// Optional preshared API token (Bearer).
    api_token: Option<String>,
}

impl OpenFgaRoles {
    /// Build from environment, returning `None` (disabled) when
    /// `OPENFGA_API_URL` is unset — so the service boots and falls back to the
    /// legacy SQL role path with zero behaviour change.
    ///
    /// Required when enabled: `OPENFGA_API_URL`, `OPENFGA_STORE_ID`,
    /// `OPENFGA_MODEL_ID`. Optional: `OPENFGA_API_TOKEN`.
    pub fn from_env() -> Option<Self> {
        let api_url = std::env::var("OPENFGA_API_URL").ok()?;
        let api_url = api_url.trim().trim_end_matches('/').to_string();
        if api_url.is_empty() {
            return None;
        }

        let store_id = std::env::var("OPENFGA_STORE_ID").unwrap_or_default();
        let model_id = std::env::var("OPENFGA_MODEL_ID").unwrap_or_default();
        if store_id.trim().is_empty() || model_id.trim().is_empty() {
            tracing::warn!(
                "OPENFGA_API_URL is set but OPENFGA_STORE_ID/OPENFGA_MODEL_ID are missing — \
                 OpenFGA role resolution disabled (falling back to SQL roles)"
            );
            return None;
        }

        let api_token = std::env::var("OPENFGA_API_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| {
                tracing::error!("Failed to build OpenFGA HTTP client: {}", e);
                e
            })
            .ok()?;

        tracing::info!(
            api_url = %api_url,
            store_id = %store_id,
            model_id = %model_id,
            "OpenFGA role resolver initialized"
        );

        Some(Self {
            http,
            api_url,
            store_id: store_id.trim().to_string(),
            model_id: model_id.trim().to_string(),
            api_token,
        })
    }

    /// Resolve the effective global roles for a user. FAILS OPEN: returns an
    /// empty vec on any error (logged at warn). The returned roles are the
    /// subset of `PLATFORM_ROLES` that OpenFGA evaluates to `allowed`.
    /// A resolver pointed at a test server (`openfga_test_server`).
    #[cfg(test)]
    pub(crate) fn for_tests(server: &crate::openfga_test_server::TestFga) -> Self {
        Self {
            http: reqwest::Client::new(),
            api_url: server.base.clone(),
            store_id: server.store_id.clone(),
            model_id: server.model_id.clone(),
            api_token: Some(server.token.clone()),
        }
    }

    /// The connection this resolver reads with, for a report-only reconcile: URL, store, model
    /// and the optional bearer token.
    pub(crate) fn connection(&self) -> (String, String, String, Option<String>) {
        (
            self.api_url.clone(),
            self.store_id.clone(),
            self.model_id.clone(),
            self.api_token.clone(),
        )
    }

    pub async fn effective_global_roles(&self, user_id: uuid::Uuid) -> Vec<String> {
        match self.batch_check(user_id).await {
            Ok(roles) => roles,
            Err(e) => {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "OpenFGA role resolution failed — issuing token without role hint"
                );
                Vec::new()
            }
        }
    }

    async fn batch_check(&self, user_id: uuid::Uuid) -> Result<Vec<String>, String> {
        let user = format!("user:{}", user_id);

        // Build one check per platform role, correlated by the role name.
        let checks: Vec<serde_json::Value> = PLATFORM_ROLES
            .iter()
            .map(|role| {
                serde_json::json!({
                    "tuple_key": {
                        "user": user,
                        "relation": role,
                        "object": PLATFORM_OBJECT,
                    },
                    "correlation_id": *role,
                })
            })
            .collect();

        let body = serde_json::json!({
            "authorization_model_id": self.model_id,
            "checks": checks,
        });

        let url = format!("{}/stores/{}/batch-check", self.api_url, self.store_id);
        let mut req = self.http.post(&url).json(&body);
        if let Some(token) = &self.api_token {
            req = req.bearer_auth(token);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("request failed: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("OpenFGA returned status {}", resp.status()));
        }

        let parsed: BatchCheckResponse = resp
            .json()
            .await
            .map_err(|e| format!("failed to parse response: {}", e))?;

        // Keep roles whose check came back allowed, preserving PLATFORM_ROLES order.
        let mut roles = Vec::new();
        for role in PLATFORM_ROLES {
            if let Some(result) = parsed.result.get(*role) {
                if result.allowed {
                    roles.push((*role).to_string());
                }
            }
        }
        Ok(roles)
    }
}

#[derive(serde::Deserialize)]
struct BatchCheckResponse {
    #[serde(default)]
    result: std::collections::HashMap<String, BatchCheckSingleResult>,
}

#[derive(serde::Deserialize)]
struct BatchCheckSingleResult {
    #[serde(default)]
    allowed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_check_response_parses_and_filters_allowed() {
        // Mirrors a real OpenFGA /batch-check response: a super_admin resolves
        // admin + super_admin (cascade), doctor false.
        let json = r#"{
            "result": {
                "doctor": {"allowed": false},
                "creator": {"allowed": false},
                "admin": {"allowed": true},
                "super_admin": {"allowed": true},
                "support": {"allowed": false},
                "compliance_officer": {"allowed": false}
            }
        }"#;
        let parsed: BatchCheckResponse = serde_json::from_str(json).unwrap();

        // Reproduce the filtering logic (PLATFORM_ROLES order preserved).
        let mut roles = Vec::new();
        for role in PLATFORM_ROLES {
            if let Some(r) = parsed.result.get(*role) {
                if r.allowed {
                    roles.push((*role).to_string());
                }
            }
        }
        assert_eq!(roles, vec!["admin".to_string(), "super_admin".to_string()]);
    }

    #[test]
    fn batch_check_response_empty_result_yields_no_roles() {
        let parsed: BatchCheckResponse = serde_json::from_str(r#"{"result": {}}"#).unwrap();
        let mut roles = Vec::new();
        for role in PLATFORM_ROLES {
            if let Some(r) = parsed.result.get(*role) {
                if r.allowed {
                    roles.push((*role).to_string());
                }
            }
        }
        assert!(roles.is_empty());
    }

    #[test]
    fn batch_check_response_missing_allowed_defaults_false() {
        // A result object with no `allowed` field must default to false (deny).
        let parsed: BatchCheckResponse =
            serde_json::from_str(r#"{"result": {"doctor": {}}}"#).unwrap();
        assert!(!parsed.result.get("doctor").unwrap().allowed);
    }

    #[tokio::test]
    async fn roles_come_from_the_store_through_the_model_and_fail_open_to_none() {
        use crate::openfga_test_server::{test_openfga, FgaTuple};
        let Some(mut server) = test_openfga().await else {
            return;
        };
        let doctor = uuid::Uuid::new_v4();
        let chief = uuid::Uuid::new_v4();
        server
            .write(&[
                FgaTuple::new(&format!("user:{doctor}"), "doctor", PLATFORM_OBJECT),
                FgaTuple::new(&format!("user:{chief}"), "super_admin", PLATFORM_OBJECT),
            ])
            .await;
        let fga = OpenFgaRoles::for_tests(&server);
        assert_eq!(
            fga.effective_global_roles(doctor).await,
            vec!["doctor".to_string()]
        );
        // The model derives admin from super_admin.
        let chief_roles = fga.effective_global_roles(chief).await;
        assert!(
            chief_roles.contains(&"super_admin".to_string())
                && chief_roles.contains(&"admin".to_string()),
            "{chief_roles:?}"
        );
        assert!(fga
            .effective_global_roles(uuid::Uuid::new_v4())
            .await
            .is_empty());
        server.stop();
        assert!(fga.effective_global_roles(doctor).await.is_empty());
    }

    #[test]
    fn from_env_disabled_when_url_unset() {
        // Snapshot + clear the env var, then restore.
        let prev = std::env::var("OPENFGA_API_URL").ok();
        std::env::remove_var("OPENFGA_API_URL");
        assert!(OpenFgaRoles::from_env().is_none());
        if let Some(v) = prev {
            std::env::set_var("OPENFGA_API_URL", v);
        }
    }

    /// Live smoke test against a real OpenFGA instance. Skipped unless
    /// OPENFGA_API_URL/STORE_ID/MODEL_ID are set.
    ///
    /// Run against dev:
    ///   OPENFGA_API_URL=http://147.93.103.62:8092 \
    ///   OPENFGA_STORE_ID=01KT6MXPWDTT0T0J2WK3EFGWT7 \
    ///   OPENFGA_MODEL_ID=01KT6TQSN8415ZQXT8HQR7TRZK \
    ///   OPENFGA_API_TOKEN=<dev-token> \
    ///   cargo test -p treato-api openfga_roles::tests::smoke -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "needs the deployed dev OpenFGA: set OPENFGA_API_URL, OPENFGA_STORE_ID, OPENFGA_MODEL_ID and OPENFGA_API_TOKEN, then run with --ignored (see above)"]
    async fn smoke_effective_roles_for_known_user() {
        let Some(fga) = OpenFgaRoles::from_env() else {
            eprintln!("OPENFGA_* not set — skipping");
            return;
        };
        // A random user with no tuples must resolve to no roles (fail-safe path).
        let nobody = uuid::Uuid::new_v4();
        let roles = fga.effective_global_roles(nobody).await;
        assert!(
            roles.is_empty(),
            "unknown user should have no roles, got {:?}",
            roles
        );
        eprintln!("smoke ok: unknown user resolved {:?}", roles);
    }
}
