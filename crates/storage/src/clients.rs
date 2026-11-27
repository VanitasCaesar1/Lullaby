use lullaby_common::{ClientType, Error, OAuthClient, Result};
use sqlx::PgPool;

/// What [`ClientStore::apply_declared`] did with a client declared in configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredOutcome {
    /// The row was missing and was inserted.
    Inserted,
    /// The row existed and differed in a declared field; it now matches the declaration.
    Updated,
    /// The row already matched the declaration; nothing was written.
    Unchanged,
}

pub struct ClientStore {
    pool: PgPool,
}

impl ClientStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create or update an OAuth client
    pub async fn upsert(&self, client: &OAuthClient) -> Result<()> {
        // `m2m_` ids belong to organizations' machine apps and `lullaby-api` is the audience of
        // their tokens: no client of this table may take either.
        if lullaby_common::oauth::is_reserved_client_id(&client.id) {
            return Err(Error::Validation("That client id is reserved".to_string()));
        }
        sqlx::query(
            "INSERT INTO oauth_clients (id, secret_hash, name, redirect_uris, scopes, client_type, \
                 created_at, logo_url, description, privacy_policy_url, terms_url, first_party, allowed_origins, \
                 primary_color, background_color, accent_color, custom_css_url, favicon_url, login_message, \
                  max_sessions_per_user, require_pkce, rotate_refresh_tokens, access_token_ttl_secs, \
                  refresh_inactivity_ttl_secs, refresh_absolute_ttl_secs, native, passwordless_sign_up, \
                  post_logout_redirect_uris) \
                  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28) \
                 ON CONFLICT (id) DO UPDATE SET secret_hash=$2, name=$3, redirect_uris=$4, scopes=$5, \
                 client_type=$6, logo_url=$8, description=$9, privacy_policy_url=$10, terms_url=$11, \
                 first_party=$12, allowed_origins=$13, primary_color=$14, background_color=$15, \
                 accent_color=$16, custom_css_url=$17, favicon_url=$18, login_message=$19, \
                  max_sessions_per_user=$20, require_pkce=$21, rotate_refresh_tokens=$22, \
                  access_token_ttl_secs=$23, refresh_inactivity_ttl_secs=$24, refresh_absolute_ttl_secs=$25, \
                  native=$26, passwordless_sign_up=$27, post_logout_redirect_uris=$28",
        )
        .bind(&client.id)
        .bind(&client.secret_hash)
        .bind(&client.name)
        .bind(serde_json::to_value(&client.redirect_uris).unwrap_or_default())
        .bind(serde_json::to_value(&client.scopes).unwrap_or_default())
        .bind(match client.client_type {
            ClientType::Public => "public",
            ClientType::Confidential => "confidential",
        })
        .bind(client.created_at)
        .bind(&client.logo_url)
        .bind(&client.description)
        .bind(&client.privacy_policy_url)
        .bind(&client.terms_url)
        .bind(client.first_party)
        .bind(serde_json::to_value(&client.allowed_origins).unwrap_or_default())
        .bind(&client.primary_color)
        .bind(&client.background_color)
        .bind(&client.accent_color)
        .bind(&client.custom_css_url)
        .bind(&client.favicon_url)
        .bind(&client.login_message)
        .bind(client.max_sessions_per_user)
        .bind(client.require_pkce)
        .bind(client.rotate_refresh_tokens)
        .bind(client.access_token_ttl_secs)
        .bind(client.refresh_inactivity_ttl_secs)
        .bind(client.refresh_absolute_ttl_secs)
        .bind(client.native)
        .bind(client.passwordless_sign_up)
        .bind(serde_json::to_value(&client.post_logout_redirect_uris).unwrap_or_default())
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store client: {}", e)))?;
        tracing::info!(client_id = %client.id, name = %client.name, "OAuth client stored");
        Ok(())
    }

    /// Register a client declared in configuration (`[[clients]]`, boot).
    ///
    /// One statement: a missing row is inserted; an existing row gets the declared fields back
    /// (secret and type, name, redirect URIs, origins, scopes, first-party, native, refresh
    /// rotation, session cap, PKCE, the three token lifetimes, passwordless sign-up and the
    /// post-logout redirect URIs) only when one of them differs,
    /// so a second boot with the same configuration writes nothing. Every other column (branding,
    /// description, `created_at`) is left as it is. Concurrent boots of several instances are
    /// safe: the conflict is resolved by the database.
    pub async fn apply_declared(&self, client: &OAuthClient) -> Result<DeclaredOutcome> {
        if lullaby_common::oauth::is_reserved_client_id(&client.id) {
            return Err(Error::Validation("That client id is reserved".to_string()));
        }
        let to_json = |v: &Vec<String>| serde_json::to_value(v).unwrap_or_default();
        let inserted: Option<bool> = sqlx::query_scalar(
            "INSERT INTO oauth_clients AS c (id, secret_hash, client_type, name, redirect_uris, \
                 allowed_origins, scopes, first_party, native, rotate_refresh_tokens, \
                 max_sessions_per_user, require_pkce, access_token_ttl_secs, \
                 refresh_inactivity_ttl_secs, refresh_absolute_ttl_secs, passwordless_sign_up, \
                 post_logout_redirect_uris) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) \
             ON CONFLICT (id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, \
                 client_type = EXCLUDED.client_type, name = EXCLUDED.name, \
                 redirect_uris = EXCLUDED.redirect_uris, allowed_origins = EXCLUDED.allowed_origins, \
                 scopes = EXCLUDED.scopes, first_party = EXCLUDED.first_party, \
                 native = EXCLUDED.native, rotate_refresh_tokens = EXCLUDED.rotate_refresh_tokens, \
                 max_sessions_per_user = EXCLUDED.max_sessions_per_user, \
                 require_pkce = EXCLUDED.require_pkce, \
                 access_token_ttl_secs = EXCLUDED.access_token_ttl_secs, \
                 refresh_inactivity_ttl_secs = EXCLUDED.refresh_inactivity_ttl_secs, \
                 refresh_absolute_ttl_secs = EXCLUDED.refresh_absolute_ttl_secs, \
                 passwordless_sign_up = EXCLUDED.passwordless_sign_up, \
                 post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris \
             WHERE (c.secret_hash, c.client_type, c.name, c.redirect_uris, c.allowed_origins, \
                    c.scopes, c.first_party, c.native, c.rotate_refresh_tokens, \
                    c.max_sessions_per_user, c.require_pkce, c.access_token_ttl_secs, \
                    c.refresh_inactivity_ttl_secs, c.refresh_absolute_ttl_secs, \
                    c.passwordless_sign_up, c.post_logout_redirect_uris) \
                 IS DISTINCT FROM \
                   (EXCLUDED.secret_hash, EXCLUDED.client_type, EXCLUDED.name, \
                    EXCLUDED.redirect_uris, EXCLUDED.allowed_origins, EXCLUDED.scopes, \
                    EXCLUDED.first_party, EXCLUDED.native, EXCLUDED.rotate_refresh_tokens, \
                    EXCLUDED.max_sessions_per_user, EXCLUDED.require_pkce, \
                    EXCLUDED.access_token_ttl_secs, EXCLUDED.refresh_inactivity_ttl_secs, \
                    EXCLUDED.refresh_absolute_ttl_secs, EXCLUDED.passwordless_sign_up, \
                    EXCLUDED.post_logout_redirect_uris) \
             RETURNING (xmax = 0)",
        )
        .bind(&client.id)
        .bind(&client.secret_hash)
        .bind(match client.client_type {
            ClientType::Public => "public",
            ClientType::Confidential => "confidential",
        })
        .bind(&client.name)
        .bind(to_json(&client.redirect_uris))
        .bind(to_json(&client.allowed_origins))
        .bind(to_json(&client.scopes))
        .bind(client.first_party)
        .bind(client.native)
        .bind(client.rotate_refresh_tokens)
        .bind(client.max_sessions_per_user)
        .bind(client.require_pkce)
        .bind(client.access_token_ttl_secs)
        .bind(client.refresh_inactivity_ttl_secs)
        .bind(client.refresh_absolute_ttl_secs)
        .bind(client.passwordless_sign_up)
        .bind(to_json(&client.post_logout_redirect_uris))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to apply declared client: {e}")))?;
        Ok(match inserted {
            Some(true) => DeclaredOutcome::Inserted,
            Some(false) => DeclaredOutcome::Updated,
            None => DeclaredOutcome::Unchanged,
        })
    }

    /// Get client by ID
    pub async fn get(&self, client_id: &str) -> Result<Option<OAuthClient>> {
        let row = sqlx::query_as::<_, ClientRow>("SELECT * FROM oauth_clients WHERE id = $1")
            .bind(client_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get client: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// Delete a client
    pub async fn delete(&self, client_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM oauth_clients WHERE id = $1")
            .bind(client_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete client: {}", e)))?;
        tracing::info!(client_id = %client_id, "OAuth client deleted");
        Ok(())
    }

    /// List all clients
    pub async fn list(&self) -> Result<Vec<OAuthClient>> {
        let rows =
            sqlx::query_as::<_, ClientRow>("SELECT * FROM oauth_clients ORDER BY created_at")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to list clients: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }
}

#[derive(sqlx::FromRow)]
struct ClientRow {
    id: String,
    secret_hash: Option<String>,
    name: String,
    redirect_uris: serde_json::Value,
    scopes: serde_json::Value,
    client_type: String,
    created_at: chrono::DateTime<chrono::Utc>,
    logo_url: Option<String>,
    description: Option<String>,
    privacy_policy_url: Option<String>,
    terms_url: Option<String>,
    first_party: bool,
    allowed_origins: serde_json::Value,
    primary_color: Option<String>,
    background_color: Option<String>,
    accent_color: Option<String>,
    custom_css_url: Option<String>,
    favicon_url: Option<String>,
    login_message: Option<String>,
    max_sessions_per_user: Option<i32>,
    require_pkce: bool,
    rotate_refresh_tokens: bool,
    access_token_ttl_secs: Option<i32>,
    refresh_inactivity_ttl_secs: Option<i32>,
    refresh_absolute_ttl_secs: Option<i32>,
    native: bool,
    passwordless_sign_up: bool,
    post_logout_redirect_uris: serde_json::Value,
}

impl From<ClientRow> for OAuthClient {
    fn from(r: ClientRow) -> Self {
        OAuthClient {
            id: r.id,
            secret_hash: r.secret_hash,
            name: r.name,
            redirect_uris: serde_json::from_value(r.redirect_uris).unwrap_or_default(),
            scopes: serde_json::from_value(r.scopes).unwrap_or_default(),
            client_type: if r.client_type == "confidential" {
                ClientType::Confidential
            } else {
                ClientType::Public
            },
            created_at: r.created_at,
            logo_url: r.logo_url,
            description: r.description,
            privacy_policy_url: r.privacy_policy_url,
            terms_url: r.terms_url,
            first_party: r.first_party,
            allowed_origins: serde_json::from_value(r.allowed_origins).unwrap_or_default(),
            primary_color: r.primary_color,
            background_color: r.background_color,
            accent_color: r.accent_color,
            custom_css_url: r.custom_css_url,
            favicon_url: r.favicon_url,
            login_message: r.login_message,
            max_sessions_per_user: r
                .max_sessions_per_user
                .unwrap_or(lullaby_common::oauth::DEFAULT_MAX_SESSIONS_PER_USER),
            require_pkce: r.require_pkce,
            rotate_refresh_tokens: r.rotate_refresh_tokens,
            access_token_ttl_secs: r.access_token_ttl_secs,
            refresh_inactivity_ttl_secs: r.refresh_inactivity_ttl_secs,
            refresh_absolute_ttl_secs: r.refresh_absolute_ttl_secs,
            native: r.native,
            passwordless_sign_up: r.passwordless_sign_up,
            post_logout_redirect_uris: serde_json::from_value(r.post_logout_redirect_uris)
                .unwrap_or_default(),
        }
    }
}
