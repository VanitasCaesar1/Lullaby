use lullaby_common::{sha256_hex, DeviceCode, DeviceCodeStatus, Error, Result};
use sqlx::PgPool;

pub struct DeviceCodeStore {
    pool: PgPool,
}

/// `device_codes.device_code` is stored as the SHA-256 hash of the code (migration 104);
/// `user_code` stays readable (8 characters, shown on screen, 10 minutes).
///
/// A value from a client is hashed inside the store: [`Self::create`] takes a [`DeviceCode`] with
/// the raw `device_code` and [`Self::get_by_device_code`] takes the raw code. Every [`DeviceCode`]
/// read back carries the stored hash in `device_code`; hand that hash to the `*_by_hash` methods.
impl DeviceCodeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Store a device code
    pub async fn create(&self, code: &DeviceCode) -> Result<()> {
        sqlx::query(
            "INSERT INTO device_codes (device_code, user_code, client_id, scopes, \
             created_at, expires_at, interval_secs, status, user_id) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(sha256_hex(&code.device_code))
        .bind(&code.user_code)
        .bind(&code.client_id)
        .bind(serde_json::to_value(&code.scopes).unwrap_or_default())
        .bind(code.created_at)
        .bind(code.expires_at)
        .bind(code.interval as i32)
        .bind(status_to_str(code.status))
        .bind(code.user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store device code: {}", e)))?;
        tracing::debug!(
            client_id = %code.client_id,
            "Device code stored"
        );
        Ok(())
    }

    /// Get device code by the `device_code` the device presents (used by polling endpoint). The
    /// returned `device_code` is the stored hash.
    pub async fn get_by_device_code(&self, device_code: &str) -> Result<Option<DeviceCode>> {
        let row = sqlx::query_as::<_, DeviceCodeRow>(
            "SELECT device_code, user_code, client_id, scopes, created_at, expires_at, \
             interval_secs, status, user_id FROM device_codes WHERE device_code = $1",
        )
        .bind(sha256_hex(device_code))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get device code: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// Get device code by user_code (used by verification page). The returned `device_code` is
    /// the stored hash.
    pub async fn get_by_user_code(&self, user_code: &str) -> Result<Option<DeviceCode>> {
        // Codes are shown as `XXXX-XXXX`; users type them with or without the
        // dash and in any case, so compare the canonical form on both sides.
        let row = sqlx::query_as::<_, DeviceCodeRow>(
            "SELECT device_code, user_code, client_id, scopes, created_at, expires_at, \
             interval_secs, status, user_id FROM device_codes \
             WHERE REPLACE(UPPER(user_code), '-', '') = REPLACE(UPPER($1), '-', '')",
        )
        .bind(user_code)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user code: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// Update device code status (authorize or deny). `device_code_hash` is the stored hash, as
    /// read back in [`DeviceCode::device_code`].
    pub async fn update_by_hash(
        &self,
        device_code_hash: &str,
        status: DeviceCodeStatus,
        user_id: Option<uuid::Uuid>,
    ) -> Result<()> {
        sqlx::query("UPDATE device_codes SET status=$2, user_id=$3 WHERE device_code=$1")
            .bind(device_code_hash)
            .bind(status_to_str(status))
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to update device code: {}", e)))?;
        Ok(())
    }

    /// Delete device code. `device_code_hash` is the stored hash, as read back in
    /// [`DeviceCode::device_code`].
    pub async fn delete_by_hash(&self, device_code_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM device_codes WHERE device_code = $1")
            .bind(device_code_hash)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete device code: {}", e)))?;
        Ok(())
    }

    /// Delete expired device codes
    pub async fn cleanup_expired(&self) -> Result<usize> {
        let now = chrono::Utc::now();
        let result = sqlx::query("DELETE FROM device_codes WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup device codes: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }
}

fn status_to_str(s: DeviceCodeStatus) -> &'static str {
    match s {
        DeviceCodeStatus::Pending => "pending",
        DeviceCodeStatus::Authorized => "authorized",
        DeviceCodeStatus::Denied => "denied",
        DeviceCodeStatus::Expired => "expired",
    }
}

fn str_to_status(s: &str) -> DeviceCodeStatus {
    match s {
        "authorized" => DeviceCodeStatus::Authorized,
        "denied" => DeviceCodeStatus::Denied,
        "expired" => DeviceCodeStatus::Expired,
        _ => DeviceCodeStatus::Pending,
    }
}

#[derive(sqlx::FromRow)]
struct DeviceCodeRow {
    device_code: String,
    user_code: String,
    client_id: String,
    scopes: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    interval_secs: i32,
    status: String,
    user_id: Option<uuid::Uuid>,
}

impl From<DeviceCodeRow> for DeviceCode {
    fn from(r: DeviceCodeRow) -> Self {
        DeviceCode {
            device_code: r.device_code,
            user_code: r.user_code,
            client_id: r.client_id,
            scopes: serde_json::from_value(r.scopes).unwrap_or_default(),
            created_at: r.created_at,
            expires_at: r.expires_at,
            interval: r.interval_secs as u64,
            status: str_to_status(&r.status),
            user_id: r.user_id,
        }
    }
}
