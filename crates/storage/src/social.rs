//! Storage for social login links (`social_accounts`).
//!
//! Accounts are keyed on `(provider, provider_user_id)` — the provider's stable
//! `sub` claim. See migration `015_social_accounts.sql`.

use lullaby_common::{Error, Result, SocialAccount, SocialProvider};
use sqlx::PgPool;
use uuid::Uuid;

/// The unique index over `(user_id, provider)` for Google and Apple (migration 041).
const USER_PROVIDER_INDEX: &str = "idx_social_accounts_user_provider";

/// What [`SocialStore::create`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateLink {
    /// The link was stored.
    Created,
    /// `(provider, sub)` is already linked to an account.
    IdentityTaken,
    /// The account already has an identity from this provider.
    ProviderAlreadyLinked,
}

pub struct SocialStore {
    pool: PgPool,
}

impl SocialStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Look up a linked account by provider + subject (the stable link key).
    ///
    /// # Errors
    /// Returns an error if the query fails or a stored provider value is unknown.
    pub async fn get_by_provider_sub(
        &self,
        provider: SocialProvider,
        sub: &str,
    ) -> Result<Option<SocialAccount>> {
        let row = sqlx::query_as::<_, SocialAccountRow>(
            "SELECT * FROM social_accounts WHERE provider = $1 AND provider_user_id = $2",
        )
        .bind(provider.as_str())
        .bind(sub)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to load social account: {}", e)))?;

        row.map(SocialAccountRow::into_account).transpose()
    }

    /// List the Google and Apple links for a user (account management / unlink). Links to
    /// upstream OIDC providers (migration 030) are not `SocialProvider`s and are left out.
    ///
    /// # Errors
    /// Returns an error if the query fails or a stored provider value is unknown.
    pub async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<SocialAccount>> {
        let rows = sqlx::query_as::<_, SocialAccountRow>(
            "SELECT * FROM social_accounts WHERE user_id = $1 \
                 AND provider IN ('google', 'apple') ORDER BY created_at",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list social accounts: {}", e)))?;

        rows.into_iter()
            .map(SocialAccountRow::into_account)
            .collect()
    }

    /// Create a new social link.
    ///
    /// # Errors
    /// Returns an error if the insert fails for a reason other than the two unique indexes,
    /// which are reported as [`CreateLink`] values.
    pub async fn create(&self, account: &SocialAccount) -> Result<CreateLink> {
        let inserted = sqlx::query(
            "INSERT INTO social_accounts \
                 (id, user_id, provider, provider_user_id, email, name, avatar_url, raw_claims, created_at, updated_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(account.id)
        .bind(account.user_id)
        .bind(account.provider.as_str())
        .bind(&account.provider_user_id)
        .bind(&account.email)
        .bind(&account.name)
        .bind(&account.avatar_url)
        .bind(&account.raw_claims)
        .bind(account.created_at)
        .bind(account.updated_at)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => Ok(CreateLink::Created),
            Err(e) => match e.as_database_error() {
                Some(d) if d.code().is_some_and(|c| c == "23505") => {
                    if d.constraint() == Some(USER_PROVIDER_INDEX) {
                        Ok(CreateLink::ProviderAlreadyLinked)
                    } else {
                        Ok(CreateLink::IdentityTaken)
                    }
                }
                _ => Err(Error::Storage(format!(
                    "Failed to create social account: {}",
                    e
                ))),
            },
        }
    }

    /// Persist a short-lived CSRF/state record for the web redirect flow.
    ///
    /// # Errors
    /// Returns an error if the insert fails.
    pub async fn save_state(&self, s: &lullaby_common::SocialLoginState) -> Result<()> {
        sqlx::query(
            "INSERT INTO social_login_states (id, provider, oauth_params, nonce, created_at, expires_at) \
                 VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(&s.id)
        .bind(s.provider.as_str())
        .bind(&s.oauth_params)
        .bind(&s.nonce)
        .bind(s.created_at)
        .bind(s.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to save social login state: {}", e)))?;
        Ok(())
    }

    /// Atomically fetch-and-delete a state record (one-time use). Returns `None`
    /// if the state is unknown or expired.
    ///
    /// # Errors
    /// Returns an error if the query fails or the stored provider is unknown.
    pub async fn consume_state(
        &self,
        id: &str,
    ) -> Result<Option<lullaby_common::SocialLoginState>> {
        let row = sqlx::query_as::<_, SocialStateRow>(
            "DELETE FROM social_login_states WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to consume social login state: {}", e)))?;

        match row {
            Some(r) => {
                if r.expires_at < chrono::Utc::now() {
                    return Ok(None);
                }
                Ok(Some(r.into_state()?))
            }
            None => Ok(None),
        }
    }

    /// Refresh cached profile fields on a repeat login. Only overwrites a field
    /// when a new value is provided (COALESCE).
    ///
    /// # Errors
    /// Returns an error if the update fails.
    pub async fn touch_profile(
        &self,
        id: Uuid,
        email: Option<&str>,
        name: Option<&str>,
        avatar_url: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE social_accounts SET \
                 email = COALESCE($2, email), \
                 name = COALESCE($3, name), \
                 avatar_url = COALESCE($4, avatar_url), \
                 updated_at = NOW() \
                 WHERE id = $1",
        )
        .bind(id)
        .bind(email)
        .bind(name)
        .bind(avatar_url)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update social account: {}", e)))?;
        Ok(())
    }

    /// Unlink a social provider from a user.
    ///
    /// # Errors
    /// Returns an error if the delete fails.
    ///
    /// Returns `Ok(true)` if a row was deleted, `Ok(false)` if nothing matched.
    pub async fn delete(&self, user_id: Uuid, provider: SocialProvider) -> Result<bool> {
        let result =
            sqlx::query("DELETE FROM social_accounts WHERE user_id = $1 AND provider = $2")
                .bind(user_id)
                .bind(provider.as_str())
                .execute(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to delete social account: {}", e)))?;
        Ok(result.rows_affected() > 0)
    }
}

#[derive(sqlx::FromRow)]
struct SocialAccountRow {
    id: Uuid,
    user_id: Uuid,
    provider: String,
    provider_user_id: String,
    email: Option<String>,
    name: Option<String>,
    avatar_url: Option<String>,
    raw_claims: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(sqlx::FromRow)]
struct SocialStateRow {
    id: String,
    provider: String,
    oauth_params: serde_json::Value,
    nonce: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
}

impl SocialStateRow {
    fn into_state(self) -> Result<lullaby_common::SocialLoginState> {
        let provider = self.provider.parse::<SocialProvider>().map_err(|()| {
            Error::Storage(format!("Unknown social provider in DB: {}", self.provider))
        })?;
        Ok(lullaby_common::SocialLoginState {
            id: self.id,
            provider,
            oauth_params: self.oauth_params,
            nonce: self.nonce,
            created_at: self.created_at,
            expires_at: self.expires_at,
        })
    }
}

impl SocialAccountRow {
    fn into_account(self) -> Result<SocialAccount> {
        let provider = self.provider.parse::<SocialProvider>().map_err(|()| {
            Error::Storage(format!("Unknown social provider in DB: {}", self.provider))
        })?;
        Ok(SocialAccount {
            id: self.id,
            user_id: self.user_id,
            provider,
            provider_user_id: self.provider_user_id,
            email: self.email,
            name: self.name,
            avatar_url: self.avatar_url,
            raw_claims: self.raw_claims,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}
