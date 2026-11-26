//! Changes of an organization's IdP key (enterprise SSO design, Phase B, commit B4; migration 075).
//!
//! An approval that changes the connection's IdP key writes one row: the old key, the new one and
//! the version that made it live. Links under the old key stay where they are, dormant. The row is
//! open until one of three things closes it, each setting `carried_at`: an owner carries links over
//! (`carried = {"classes": [...], "copied": {...}}`, `carried_by` set), a later key change
//! supersedes it (`{"closed": "superseded"}`), or the connection is removed
//! (`{"closed": "removed"}`). At most one row per organization is open (a unique partial index).

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// One `sso_key_changes` row.
#[derive(Debug, Clone, PartialEq)]
pub struct SsoKeyChange {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub old_idp_key: String,
    pub new_idp_key: String,
    /// The `sso_config_version` the approval made live.
    pub version: i64,
    pub approved_by: Option<Uuid>,
    pub approved_at: DateTime<Utc>,
    pub carried_at: Option<DateTime<Utc>>,
    pub carried_by: Option<Uuid>,
    pub carried: Option<Value>,
}

impl SsoKeyChange {
    /// Links can still be carried over.
    pub fn is_open(&self) -> bool {
        self.carried_at.is_none()
    }

    /// The classes a carry-over copied, once one was done.
    pub fn carried_classes(&self) -> Option<&Value> {
        self.carried.as_ref().and_then(|c| c.get("classes"))
    }

    /// `superseded` or `removed` for a change closed without a carry-over.
    pub fn closed_reason(&self) -> Option<&str> {
        self.carried
            .as_ref()
            .and_then(|c| c.get("closed"))
            .and_then(Value::as_str)
    }
}

type ChangeRow = (
    Uuid,
    Uuid,
    String,
    String,
    i64,
    Option<Uuid>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<Uuid>,
    Option<Value>,
);

const COLUMNS: &str = "id, organization_id, old_idp_key, new_idp_key, version, approved_by, \
                       approved_at, carried_at, carried_by, carried";

fn change_of(row: ChangeRow) -> SsoKeyChange {
    let (
        id,
        organization_id,
        old_idp_key,
        new_idp_key,
        version,
        approved_by,
        approved_at,
        carried_at,
        carried_by,
        carried,
    ) = row;
    SsoKeyChange {
        id,
        organization_id,
        old_idp_key,
        new_idp_key,
        version,
        approved_by,
        approved_at,
        carried_at,
        carried_by,
        carried,
    }
}

fn storage_err(what: &str) -> impl FnOnce(sqlx::Error) -> Error + '_ {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

pub struct SsoKeyChangeStore {
    pool: PgPool,
}

impl SsoKeyChangeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The organization's latest key change, open or closed.
    pub async fn latest(&self, organization_id: Uuid) -> Result<Option<SsoKeyChange>> {
        let row: Option<ChangeRow> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM sso_key_changes WHERE organization_id = $1 \
              ORDER BY approved_at DESC, version DESC LIMIT 1"
        ))
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the SSO key change"))?;
        Ok(row.map(change_of))
    }

    /// Record a key change on the approval's transaction (`&mut tx`): the open change, if any, is
    /// closed as superseded first, so its links can no longer be carried.
    pub async fn record_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        old_idp_key: &str,
        new_idp_key: &str,
        version: i64,
        approved_by: Option<Uuid>,
    ) -> Result<SsoKeyChange> {
        close_open_in(conn, organization_id, "superseded").await?;
        let row: ChangeRow = sqlx::query_as(&format!(
            "INSERT INTO sso_key_changes \
                 (organization_id, old_idp_key, new_idp_key, version, approved_by) \
             VALUES ($1, $2, $3, $4, $5) RETURNING {COLUMNS}"
        ))
        .bind(organization_id)
        .bind(old_idp_key)
        .bind(new_idp_key)
        .bind(version)
        .bind(approved_by)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("record the SSO key change"))?;
        Ok(change_of(row))
    }

    /// Claim the open change for a carry-over, on the caller's transaction: it is closed by
    /// `carried_by` now. `None` when no change is open (a concurrent carry-over won).
    pub async fn claim_open_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        carried_by: Uuid,
    ) -> Result<Option<SsoKeyChange>> {
        let row: Option<ChangeRow> = sqlx::query_as(&format!(
            "UPDATE sso_key_changes SET carried_at = NOW(), carried_by = $2 \
              WHERE organization_id = $1 AND carried_at IS NULL RETURNING {COLUMNS}"
        ))
        .bind(organization_id)
        .bind(carried_by)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("claim the SSO key change"))?;
        Ok(row.map(change_of))
    }

    /// What a carry-over did, on the claim's transaction.
    pub async fn set_carried_in(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        carried: &Value,
    ) -> Result<()> {
        sqlx::query("UPDATE sso_key_changes SET carried = $2 WHERE id = $1")
            .bind(id)
            .bind(carried)
            .execute(&mut *conn)
            .await
            .map_err(storage_err("record the carry-over"))?;
        Ok(())
    }
}

/// Close the organization's open key change, if any, as `reason` (`superseded`, `removed`).
pub(crate) async fn close_open_in(
    conn: &mut PgConnection,
    organization_id: Uuid,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE sso_key_changes SET carried_at = NOW(), carried = $2 \
          WHERE organization_id = $1 AND carried_at IS NULL",
    )
    .bind(organization_id)
    .bind(json!({ "closed": reason }))
    .execute(&mut *conn)
    .await
    .map_err(storage_err("close the SSO key change"))?;
    Ok(())
}
