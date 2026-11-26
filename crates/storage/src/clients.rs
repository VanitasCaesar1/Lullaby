use sqlx::PgPool;
use treato_common::{ClientType, Error, OAuthClient, Result};

/// What [`ClientStore::ensure_default`] did with a built-in client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnsureOutcome {
    /// The row was missing and was inserted.
    Inserted,
    /// The row existed; code-defined entries were merged into it.
    Merged,
}

/// A redirect URI or origin that only makes sense on a developer's machine: `localhost`,
/// `127.0.0.1` or the Expo dev client (`exp://`).
pub fn is_dev_redirect(uri: &str) -> bool {
    let uri = uri.trim().to_ascii_lowercase();
    uri.starts_with("exp://")
        || ["http://localhost", "http://127.0.0.1"]
            .iter()
            .any(|prefix| {
                uri.strip_prefix(prefix)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/']))
            })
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
        // `m2m_` ids belong to organizations' machine apps and `treato-api` is the audience of
        // their tokens (Wave 4 item 3): no client of this table may take either.
        if treato_common::oauth::is_reserved_client_id(&client.id) {
            return Err(Error::Validation("That client id is reserved".to_string()));
        }
        sqlx::query(
            "INSERT INTO oauth_clients (id, secret_hash, name, redirect_uris, scopes, client_type, \
                 created_at, logo_url, description, privacy_policy_url, terms_url, first_party, allowed_origins, \
                 primary_color, background_color, accent_color, custom_css_url, favicon_url, login_message, \
                  max_sessions_per_user, require_pkce, rotate_refresh_tokens, access_token_ttl_secs, \
                  refresh_inactivity_ttl_secs, refresh_absolute_ttl_secs, native) \
                  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26) \
                 ON CONFLICT (id) DO UPDATE SET secret_hash=$2, name=$3, redirect_uris=$4, scopes=$5, \
                 client_type=$6, logo_url=$8, description=$9, privacy_policy_url=$10, terms_url=$11, \
                 first_party=$12, allowed_origins=$13, primary_color=$14, background_color=$15, \
                 accent_color=$16, custom_css_url=$17, favicon_url=$18, login_message=$19, \
                  max_sessions_per_user=$20, require_pkce=$21, rotate_refresh_tokens=$22, \
                  access_token_ttl_secs=$23, refresh_inactivity_ttl_secs=$24, refresh_absolute_ttl_secs=$25, \
                  native=$26",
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
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store client: {}", e)))?;
        tracing::info!(client_id = %client.id, name = %client.name, "OAuth client stored");
        Ok(())
    }

    /// Boot-time registration of a built-in client (C4 in
    /// `docs/audits/clients-db-auth-2026-10-26.md`).
    ///
    /// A missing row is inserted as given. An existing row keeps everything an admin may have
    /// edited; only this changes:
    /// - `redirect_uris`, `allowed_origins` and `scopes` gain the entries `client` lists that the
    ///   row lacks (nothing an admin added is removed);
    /// - without `keep_dev`, development redirects and origins ([`is_dev_redirect`]) are left out
    ///   of the insert and removed from the row, so production never accepts them;
    /// - `secret_hash` (and `client_type`) change only when `client` carries a secret, so a
    ///   rotated env secret takes effect and an unset env var never turns a confidential client
    ///   public.
    pub async fn ensure_default(
        &self,
        client: &OAuthClient,
        keep_dev: bool,
    ) -> Result<(EnsureOutcome, OAuthClient)> {
        let allowed = |uri: &String| keep_dev || !is_dev_redirect(uri);
        let mut wanted = client.clone();
        wanted.redirect_uris.retain(allowed);
        wanted.allowed_origins.retain(allowed);

        let storage_err = |e: sqlx::Error| Error::Storage(format!("Failed to ensure client: {e}"));
        let mut tx = self.pool.begin().await.map_err(storage_err)?;
        let existing: Option<(serde_json::Value, serde_json::Value, serde_json::Value)> =
            sqlx::query_as(
                "SELECT redirect_uris, allowed_origins, scopes FROM oauth_clients \
                 WHERE id = $1 FOR UPDATE",
            )
            .bind(&client.id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_err)?;

        let Some((redirects, origins, scopes)) = existing else {
            tx.commit().await.map_err(storage_err)?;
            self.upsert(&wanted).await?;
            return Ok((EnsureOutcome::Inserted, wanted));
        };

        let merge = |stored: serde_json::Value, add: &[String], filter: bool| -> Vec<String> {
            let mut out: Vec<String> = serde_json::from_value(stored).unwrap_or_default();
            if filter {
                out.retain(allowed);
            }
            for entry in add {
                if !out.contains(entry) {
                    out.push(entry.clone());
                }
            }
            out
        };
        let redirects = merge(redirects, &wanted.redirect_uris, true);
        let origins = merge(origins, &wanted.allowed_origins, true);
        let scopes = merge(scopes, &wanted.scopes, false);
        let to_json = |v: &Vec<String>| serde_json::to_value(v).unwrap_or_default();

        sqlx::query(
            "UPDATE oauth_clients SET redirect_uris = $2, allowed_origins = $3, scopes = $4, \
                 secret_hash = COALESCE($5, secret_hash), \
                 client_type = CASE WHEN $5::text IS NULL THEN client_type ELSE 'confidential' END \
             WHERE id = $1",
        )
        .bind(&client.id)
        .bind(to_json(&redirects))
        .bind(to_json(&origins))
        .bind(to_json(&scopes))
        .bind(&wanted.secret_hash)
        .execute(&mut *tx)
        .await
        .map_err(storage_err)?;
        tx.commit().await.map_err(storage_err)?;

        let stored = self
            .get(&client.id)
            .await?
            .ok_or_else(|| Error::Storage(format!("client {} vanished", client.id)))?;
        Ok((EnsureOutcome::Merged, stored))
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
                .unwrap_or(treato_common::oauth::DEFAULT_MAX_SESSIONS_PER_USER),
            require_pkce: r.require_pkce,
            rotate_refresh_tokens: r.rotate_refresh_tokens,
            access_token_ttl_secs: r.access_token_ttl_secs,
            refresh_inactivity_ttl_secs: r.refresh_inactivity_ttl_secs,
            refresh_absolute_ttl_secs: r.refresh_absolute_ttl_secs,
            native: r.native,
        }
    }
}
