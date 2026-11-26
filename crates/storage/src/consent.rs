use lullaby_common::{Error, Result, UserConsent};
use sqlx::PgPool;
use uuid::Uuid;

pub struct ConsentStore {
    pool: PgPool,
}

impl ConsentStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Get consent for a specific user + client pair
    pub async fn get(&self, user_id: Uuid, client_id: &str) -> Result<Option<UserConsent>> {
        let row = sqlx::query_as::<_, ConsentRow>(
            "SELECT * FROM user_consents WHERE user_id = $1 AND client_id = $2",
        )
        .bind(user_id)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get consent: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// Grant consent (create or update)
    pub async fn grant(&self, consent: &UserConsent) -> Result<()> {
        sqlx::query(
            "INSERT INTO user_consents (user_id, client_id, scopes, granted_at) \
             VALUES ($1,$2,$3,$4) \
             ON CONFLICT (user_id, client_id) DO UPDATE SET scopes=$3, granted_at=$4",
        )
        .bind(consent.user_id)
        .bind(&consent.client_id)
        .bind(serde_json::to_value(&consent.scopes).unwrap_or_default())
        .bind(consent.granted_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store consent: {}", e)))?;
        tracing::info!(
            user_id = %consent.user_id,
            client_id = %consent.client_id,
            scopes = ?consent.scopes,
            "User consent granted"
        );
        Ok(())
    }

    /// Revoke consent for a specific client
    pub async fn revoke(&self, user_id: Uuid, client_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM user_consents WHERE user_id = $1 AND client_id = $2")
            .bind(user_id)
            .bind(client_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to revoke consent: {}", e)))?;
        tracing::info!(user_id = %user_id, client_id = %client_id, "User consent revoked");
        Ok(())
    }

    /// List all consents for a user
    pub async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<UserConsent>> {
        let rows = sqlx::query_as::<_, ConsentRow>(
            "SELECT * FROM user_consents WHERE user_id = $1 ORDER BY granted_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list consents: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }
}

#[derive(sqlx::FromRow)]
struct ConsentRow {
    user_id: Uuid,
    client_id: String,
    scopes: serde_json::Value,
    granted_at: chrono::DateTime<chrono::Utc>,
}

impl From<ConsentRow> for UserConsent {
    fn from(r: ConsentRow) -> Self {
        UserConsent {
            user_id: r.user_id,
            client_id: r.client_id,
            scopes: serde_json::from_value(r.scopes).unwrap_or_default(),
            granted_at: r.granted_at,
        }
    }
}
