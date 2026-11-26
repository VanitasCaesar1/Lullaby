use chrono::{DateTime, Utc};
use lullaby_common::{AccountMerge, Error, Result};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Null the snapshot of every merge `user_id` took part in, as donor or as survivor, inside the
/// caller's transaction. The merge row stays as the audit trail. Returns the rows changed (a
/// snapshot that is already null is not counted, so a second call returns 0). Used by erasure.
pub(crate) async fn null_snapshots_for_user(
    tx: &mut Transaction<'static, Postgres>,
    user_id: Uuid,
) -> Result<u64> {
    let r = sqlx::query(
        "UPDATE account_merges SET donor_snapshot = NULL \
         WHERE (survivor_id = $1 OR donor_id = $1) AND donor_snapshot IS NOT NULL",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| Error::Storage(format!("null merge snapshots: {e}")))?;
    Ok(r.rows_affected())
}

pub struct MergeStore {
    pool: PgPool,
}

#[derive(sqlx::FromRow)]
struct MergeRow {
    id: Uuid,
    survivor_id: Uuid,
    donor_id: Uuid,
    initiated_by: String,
    admin_id: Option<Uuid>,
    credentials_moved: i32,
    records_migrated: serde_json::Value,
    /// NULL once the snapshot was pruned (migration 036, retention class `merge_snapshots`, or
    /// erasure of either account).
    donor_snapshot: Option<serde_json::Value>,
    status: String,
    rolled_back_at: Option<chrono::DateTime<chrono::Utc>>,
    rollback_reason: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl From<MergeRow> for AccountMerge {
    fn from(r: MergeRow) -> Self {
        Self {
            id: r.id,
            survivor_id: r.survivor_id,
            donor_id: r.donor_id,
            initiated_by: r.initiated_by,
            admin_id: r.admin_id,
            credentials_moved: r.credentials_moved,
            records_migrated: r.records_migrated,
            donor_snapshot: r.donor_snapshot.unwrap_or(serde_json::Value::Null),
            status: r.status,
            rolled_back_at: r.rolled_back_at,
            rollback_reason: r.rollback_reason,
            created_at: r.created_at,
        }
    }
}

impl MergeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a merge record.
    pub async fn create(&self, merge: &AccountMerge) -> Result<()> {
        sqlx::query(
            "INSERT INTO account_merges (id, survivor_id, donor_id, initiated_by, admin_id, credentials_moved, records_migrated, donor_snapshot, status, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
        )
        .bind(merge.id)
        .bind(merge.survivor_id)
        .bind(merge.donor_id)
        .bind(&merge.initiated_by)
        .bind(merge.admin_id)
        .bind(merge.credentials_moved)
        .bind(&merge.records_migrated)
        .bind(&merge.donor_snapshot)
        .bind(&merge.status)
        .bind(merge.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("create merge: {e}")))?;
        Ok(())
    }

    /// Mark a pending merge completed, with the number of credentials it moved. Only a `pending`
    /// merge changes.
    pub async fn mark_completed(&self, id: Uuid, credentials_moved: i32) -> Result<()> {
        sqlx::query(
            "UPDATE account_merges SET status = 'completed', credentials_moved = $2 \
              WHERE id = $1 AND status = 'pending'",
        )
        .bind(id)
        .bind(credentials_moved)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("complete merge: {e}")))?;
        Ok(())
    }

    /// Get a merge by ID.
    pub async fn get(&self, id: Uuid) -> Result<Option<AccountMerge>> {
        let row = sqlx::query_as::<_, MergeRow>("SELECT * FROM account_merges WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("get merge: {e}")))?;
        Ok(row.map(AccountMerge::from))
    }

    /// List merges for a survivor user.
    pub async fn list_by_survivor(&self, survivor_id: Uuid) -> Result<Vec<AccountMerge>> {
        let rows = sqlx::query_as::<_, MergeRow>(
            "SELECT * FROM account_merges WHERE survivor_id = $1 ORDER BY created_at DESC",
        )
        .bind(survivor_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("list merges: {e}")))?;
        Ok(rows.into_iter().map(AccountMerge::from).collect())
    }

    /// Create an identity redirect (old_id → new_id).
    pub async fn create_redirect(
        &self,
        old_id: Uuid,
        new_id: Uuid,
        expires_days: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO identity_redirects (old_id, new_id, created_at, expires_at)
                 VALUES ($1, $2, NOW(), NOW() + make_interval(days => $3))
                 ON CONFLICT (old_id) DO UPDATE SET new_id = $2, expires_at = NOW() + make_interval(days => $3)"
        )
        .bind(old_id)
        .bind(new_id)
        .bind(expires_days as i32)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("create redirect: {e}")))?;
        Ok(())
    }

    /// Resolve an identity redirect (follow old_id → new_id).
    pub async fn resolve_redirect(&self, old_id: Uuid) -> Result<Option<Uuid>> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT new_id FROM identity_redirects WHERE old_id = $1 AND expires_at > NOW()",
        )
        .bind(old_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("resolve redirect: {e}")))?;
        Ok(row.map(|r| r.0))
    }

    /// Snapshot a user's data before merge (for rollback).
    pub async fn snapshot_user(&self, user_id: Uuid) -> Result<serde_json::Value> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT row_to_json(u) FROM users u WHERE u.id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("snapshot user: {e}")))?;
        Ok(row.map(|r| r.0).unwrap_or(serde_json::json!({})))
    }

    /// Null the snapshot of every merge created before `cutoff` (retention class
    /// `merge_snapshots`). The merge rows stay. Returns how many snapshots were nulled; running
    /// it again returns 0.
    pub async fn null_snapshots_older_than(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query(
            "UPDATE account_merges SET donor_snapshot = NULL \
             WHERE donor_snapshot IS NOT NULL AND created_at < $1",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("prune merge snapshots: {e}")))?;
        Ok(r.rows_affected())
    }

    /// Deactivate the donor account after merge. An account that holds a console role
    /// (`read_only`, `support`, `admin` or `owner`) is never set to `merged`, whatever the caller
    /// checked earlier: that would retire the last active Owner without the console-owners lock.
    /// Returns `false`, writing nothing, for such an account.
    pub async fn deactivate_donor(&self, donor_id: Uuid) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET status = 'merged', updated_at = NOW() \
             WHERE id = $1 AND role = 'user'",
        )
        .bind(donor_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("deactivate donor: {e}")))?;
        Ok(done.rows_affected() > 0)
    }

    /// Enqueue a row in account_merge_outbox for backendgo's chat-stream
    /// service to process. backendgo polls the table every 30s and fans
    /// the merge out to every Stream pair channel the donor was a member
    /// of (member swap on Stream + DB row remap).
    ///
    /// Idempotent on (merge_id) — `ON CONFLICT DO NOTHING` is safe for
    /// retries from the merge handler. Failure to enqueue is treated as
    /// non-fatal in the caller — the merge itself is committed; an
    /// operator can re-enqueue manually if needed.
    pub async fn enqueue_outbox(
        &self,
        merge_id: Uuid,
        survivor_id: Uuid,
        donor_id: Uuid,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO account_merge_outbox (merge_id, survivor_id, donor_id) \
                 VALUES ($1, $2, $3) \
                 ON CONFLICT (merge_id) DO NOTHING",
        )
        .bind(merge_id)
        .bind(survivor_id)
        .bind(donor_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("enqueue merge outbox: {e}")))?;
        Ok(())
    }
}
