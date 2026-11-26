//! Upstream OIDC identity providers (`upstream_providers`, migration 030), the identities
//! linked to them (`social_accounts`) and the short-lived state of a redirect flow.
//!
//! # The client secret is not stored
//!
//! A row holds `client_secret_ref`, the NAME of an environment variable
//! (`UPSTREAM_SECRET_MICROSOFT`). The handler reads the value from the process environment
//! when it talks to the provider; the database, the admin API and every log never see it.
//! [`is_valid_secret_ref`] is the one place that decides which names are allowed, and the
//! table repeats the check, so a row cannot point the service at `DATABASE_URL` or a signing
//! key.
//!
//! # Flow state
//!
//! The authorize step parks `{csrf, nonce, pkce verifier, downstream client, redirect}` under a
//! random key and the callback takes it back out. It lives in `temp_data` (the same table the
//! passkey ceremonies use), so it works with or without the cache. [`take_state`] is one
//! `DELETE ... RETURNING`: of two callbacks racing on one state, exactly one gets it.
//!
//! [`take_state`]: UpstreamProviderStore::take_state

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// Environment variable names a `client_secret_ref` may name.
pub const SECRET_REF_PREFIX: &str = "UPSTREAM_SECRET_";

/// True when `name` is `UPSTREAM_SECRET_` followed by 1 to 64 of `A-Z`, `0-9`, `_`.
#[must_use]
pub fn is_valid_secret_ref(name: &str) -> bool {
    match name.strip_prefix(SECRET_REF_PREFIX) {
        Some(rest) => {
            (1..=64).contains(&rest.len())
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        }
        None => false,
    }
}

/// True when `id` is a valid provider id: lowercase letters, digits and `-`, starting with a
/// letter, at most 40 characters.
#[must_use]
pub fn is_valid_provider_id(id: &str) -> bool {
    id.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && id.len() <= 40
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UpstreamProvider {
    pub id: String,
    pub display_name: String,
    pub kind: String,
    pub issuer: String,
    pub client_id: String,
    /// Name of the environment variable holding the client secret; `None` for a public client.
    pub client_secret_ref: Option<String>,
    pub scopes: Vec<String>,
    pub use_pkce: bool,
    pub auto_link: bool,
    pub auto_onboarding: bool,
    pub trust_email: bool,
    pub allowed_domains: Option<Vec<String>>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl UpstreamProvider {
    /// The client secret, read from the environment variable `client_secret_ref` names.
    /// `None` when the provider has no ref, or the variable is unset or empty.
    #[must_use]
    pub fn client_secret(&self) -> Option<String> {
        let name = self.client_secret_ref.as_deref()?;
        if !is_valid_secret_ref(name) {
            return None;
        }
        std::env::var(name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }
}

/// A stored `(provider, sub)` link.
#[derive(Debug, Clone)]
pub struct UpstreamLink {
    pub id: Uuid,
    pub user_id: Uuid,
}

/// Profile fields cached on a link.
#[derive(Debug, Clone, Default)]
pub struct LinkProfile<'a> {
    pub email: Option<&'a str>,
    pub name: Option<&'a str>,
    pub avatar_url: Option<&'a str>,
    pub raw_claims: Option<&'a serde_json::Value>,
}

pub struct UpstreamProviderStore {
    pool: PgPool,
}

const COLUMNS: &str = "id, display_name, kind, issuer, client_id, client_secret_ref, scopes, \
     use_pkce, auto_link, auto_onboarding, trust_email, allowed_domains, enabled, created_at, \
     updated_at";

fn storage_err(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("{what}: {e}"))
}

impl UpstreamProviderStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Every provider, enabled or not, ordered by id.
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub async fn list(&self) -> Result<Vec<UpstreamProvider>> {
        sqlx::query_as::<_, UpstreamProvider>(&format!(
            "SELECT {COLUMNS} FROM upstream_providers ORDER BY id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("Failed to list upstream providers"))
    }

    /// One provider by id.
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub async fn get(&self, id: &str) -> Result<Option<UpstreamProvider>> {
        sqlx::query_as::<_, UpstreamProvider>(&format!(
            "SELECT {COLUMNS} FROM upstream_providers WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("Failed to load upstream provider"))
    }

    /// Insert or replace a provider; returns the stored row. `created_at` is kept on update.
    ///
    /// # Errors
    /// Returns an error if the write fails (including the table's format checks).
    pub async fn upsert(&self, p: &UpstreamProvider) -> Result<UpstreamProvider> {
        sqlx::query_as::<_, UpstreamProvider>(&format!(
            "INSERT INTO upstream_providers \
                 (id, display_name, kind, issuer, client_id, client_secret_ref, scopes, \
                  use_pkce, auto_link, auto_onboarding, trust_email, allowed_domains, enabled) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) \
             ON CONFLICT (id) DO UPDATE SET \
                 display_name = EXCLUDED.display_name, kind = EXCLUDED.kind, \
                 issuer = EXCLUDED.issuer, client_id = EXCLUDED.client_id, \
                 client_secret_ref = EXCLUDED.client_secret_ref, scopes = EXCLUDED.scopes, \
                 use_pkce = EXCLUDED.use_pkce, auto_link = EXCLUDED.auto_link, \
                 auto_onboarding = EXCLUDED.auto_onboarding, trust_email = EXCLUDED.trust_email, \
                 allowed_domains = EXCLUDED.allowed_domains, enabled = EXCLUDED.enabled, \
                 updated_at = NOW() \
             RETURNING {COLUMNS}"
        ))
        .bind(&p.id)
        .bind(&p.display_name)
        .bind(&p.kind)
        .bind(&p.issuer)
        .bind(&p.client_id)
        .bind(&p.client_secret_ref)
        .bind(&p.scopes)
        .bind(p.use_pkce)
        .bind(p.auto_link)
        .bind(p.auto_onboarding)
        .bind(p.trust_email)
        .bind(&p.allowed_domains)
        .bind(p.enabled)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("Failed to save upstream provider"))
    }

    /// Delete a provider. Linked identities stay in `social_accounts` (they work again if the
    /// provider is re-created). Returns whether a row was deleted.
    ///
    /// # Errors
    /// Returns an error if the delete fails.
    pub async fn delete(&self, id: &str) -> Result<bool> {
        let r = sqlx::query("DELETE FROM upstream_providers WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_err("Failed to delete upstream provider"))?;
        Ok(r.rows_affected() > 0)
    }

    // ------------------------------------------------------------------
    // Linked identities (`social_accounts`, provider as a plain string)
    // ------------------------------------------------------------------

    /// The link for `(provider, sub)`, the stable key.
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub async fn find_link(&self, provider: &str, sub: &str) -> Result<Option<UpstreamLink>> {
        let row: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT id, user_id FROM social_accounts \
             WHERE provider = $1 AND provider_user_id = $2",
        )
        .bind(provider)
        .bind(sub)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("Failed to load upstream link"))?;
        Ok(row.map(|(id, user_id)| UpstreamLink { id, user_id }))
    }

    /// Whether `user_id` already has any identity from `provider`.
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub async fn user_has_link(&self, user_id: Uuid, provider: &str) -> Result<bool> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM social_accounts WHERE user_id = $1 AND provider = $2 LIMIT 1",
        )
        .bind(user_id)
        .bind(provider)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("Failed to check upstream link"))?;
        Ok(row.is_some())
    }

    /// Link `(provider, sub)` to `user_id`. Returns `false` when the pair is already linked
    /// (a concurrent first sign-in won); nothing is overwritten.
    ///
    /// # Errors
    /// Returns an error if the insert fails for any other reason.
    pub async fn create_link(
        &self,
        user_id: Uuid,
        provider: &str,
        sub: &str,
        profile: &LinkProfile<'_>,
    ) -> Result<bool> {
        let empty = serde_json::json!({});
        let r = sqlx::query(
            "INSERT INTO social_accounts \
                 (id, user_id, provider, provider_user_id, email, name, avatar_url, raw_claims) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8) \
             ON CONFLICT (provider, provider_user_id) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(provider)
        .bind(sub)
        .bind(profile.email)
        .bind(profile.name)
        .bind(profile.avatar_url)
        .bind(profile.raw_claims.unwrap_or(&empty))
        .execute(&self.pool)
        .await
        .map_err(storage_err("Failed to create upstream link"))?;
        Ok(r.rows_affected() > 0)
    }

    /// Refresh the cached profile on a repeat sign-in. A field is only overwritten by a new
    /// value.
    ///
    /// # Errors
    /// Returns an error if the update fails.
    pub async fn touch_link(&self, link_id: Uuid, profile: &LinkProfile<'_>) -> Result<()> {
        sqlx::query(
            "UPDATE social_accounts SET \
                 email = COALESCE($2, email), name = COALESCE($3, name), \
                 avatar_url = COALESCE($4, avatar_url), raw_claims = COALESCE($5, raw_claims), \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(link_id)
        .bind(profile.email)
        .bind(profile.name)
        .bind(profile.avatar_url)
        .bind(profile.raw_claims)
        .execute(&self.pool)
        .await
        .map_err(storage_err("Failed to update upstream link"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Flow state (`temp_data`)
    // ------------------------------------------------------------------

    /// Park `value` under `key` for `ttl_secs`.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub async fn put_state(&self, key: &str, value: &str, ttl_secs: i64) -> Result<()> {
        let expires_at = Utc::now().timestamp() + ttl_secs.max(1);
        sqlx::query(
            "INSERT INTO temp_data (key, value, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (key) DO UPDATE SET value = $2, expires_at = $3",
        )
        .bind(key)
        .bind(value)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(storage_err("Failed to store upstream flow state"))?;
        Ok(())
    }

    /// Take the value under `key`, once: one `DELETE ... RETURNING`. `None` when the key is
    /// unknown, already taken or expired (an expired row is deleted all the same).
    ///
    /// # Errors
    /// Returns an error if the statement fails.
    pub async fn take_state(&self, key: &str) -> Result<Option<String>> {
        let row: Option<(String, i64)> =
            sqlx::query_as("DELETE FROM temp_data WHERE key = $1 RETURNING value, expires_at")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_err("Failed to take upstream flow state"))?;
        Ok(row.and_then(|(value, expires_at)| {
            (expires_at == 0 || Utc::now().timestamp() <= expires_at).then_some(value)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_refs_are_confined_to_the_prefix() {
        assert!(is_valid_secret_ref("UPSTREAM_SECRET_MICROSOFT"));
        assert!(is_valid_secret_ref("UPSTREAM_SECRET_GOOGLE_2"));
        for bad in [
            "",
            "UPSTREAM_SECRET_",
            "DATABASE_URL",
            "JWT_SECRET",
            "upstream_secret_microsoft",
            "UPSTREAM_SECRET_MICRO SOFT",
            "UPSTREAM_SECRET_a",
            "XUPSTREAM_SECRET_A",
        ] {
            assert!(!is_valid_secret_ref(bad), "{bad:?} must be refused");
        }
        assert!(!is_valid_secret_ref(&format!(
            "UPSTREAM_SECRET_{}",
            "A".repeat(65)
        )));
    }

    #[test]
    fn provider_ids_are_slugs() {
        assert!(is_valid_provider_id("microsoft"));
        assert!(is_valid_provider_id("google-oidc"));
        let too_long = "a".repeat(41);
        for bad in [
            "",
            "Microsoft",
            "-a",
            "1a",
            "a b",
            "a/b",
            "a_b",
            too_long.as_str(),
        ] {
            assert!(!is_valid_provider_id(bad), "{bad:?} must be refused");
        }
    }
}
