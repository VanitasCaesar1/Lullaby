//! The OpenFGA mirror's queue (migrations 047 and 117).
//!
//! Triggers on the organization, membership, member-role and global-role tables mark a key
//! dirty here in the same transaction as the change, while the mirror is on (`authz_mirror`,
//! set at every boot from the `[openfga]` configuration). The mirror's worker (cargo feature
//! `openfga`) claims due keys, recomputes what OpenFGA should hold for each from the tables
//! below, and writes the difference. This store is the queue, the switch and the reads that
//! compute the desired state; it knows nothing of OpenFGA.

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

fn db(e: sqlx::Error) -> Error {
    Error::Storage(format!("authz outbox: {e}"))
}

/// What a dirty key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirtyKey {
    /// One user's membership of one organization.
    Membership {
        organization_id: Uuid,
        user_id: Uuid,
    },
    /// An organization's own links (its parent).
    Organization { organization_id: Uuid },
    /// One user's global roles.
    GlobalRoles { user_id: Uuid },
}

impl DirtyKey {
    /// The stored kind and ids: `(kind, organization_id, user_id)`.
    fn parts(self) -> (&'static str, Option<Uuid>, Option<Uuid>) {
        match self {
            DirtyKey::Membership {
                organization_id,
                user_id,
            } => (kind::MEMBERSHIP, Some(organization_id), Some(user_id)),
            DirtyKey::Organization { organization_id } => {
                (kind::ORGANIZATION, Some(organization_id), None)
            }
            DirtyKey::GlobalRoles { user_id } => (kind::GLOBAL_ROLES, None, Some(user_id)),
        }
    }
}

/// The stored names of the key kinds (`authz_outbox.kind`, `authz_reconcile_drift.key_kind`).
pub mod kind {
    pub const MEMBERSHIP: &str = "membership";
    pub const ORGANIZATION: &str = "organization";
    pub const GLOBAL_ROLES: &str = "global_roles";
}

/// A claimed queue row.
#[derive(Debug, Clone)]
pub struct OutboxRow {
    pub id: i64,
    pub key: DirtyKey,
    /// Attempts including this one.
    pub attempts: i32,
}

#[derive(sqlx::FromRow)]
struct RawRow {
    id: i64,
    kind: String,
    organization_id: Option<Uuid>,
    user_id: Option<Uuid>,
    attempts: i32,
}

impl RawRow {
    fn into_row(self) -> Option<OutboxRow> {
        let key = match (self.kind.as_str(), self.organization_id, self.user_id) {
            (kind::MEMBERSHIP, Some(organization_id), Some(user_id)) => DirtyKey::Membership {
                organization_id,
                user_id,
            },
            (kind::ORGANIZATION, Some(organization_id), None) => {
                DirtyKey::Organization { organization_id }
            }
            (kind::GLOBAL_ROLES, None, Some(user_id)) => DirtyKey::GlobalRoles { user_id },
            _ => return None,
        };
        Some(OutboxRow {
            id: self.id,
            key,
            attempts: self.attempts,
        })
    }
}

/// A membership as the tables hold it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipState {
    /// `organizations.status`: only an `active` organization grants anything.
    pub org_status: String,
    /// `organization_members.role`: `owner`, `admin` or `member`.
    pub member_role: String,
    /// `organization_members.status`: only an `active` member holds anything.
    pub member_status: String,
}

/// An organization's own state for its links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgState {
    pub status: String,
    pub parent_id: Option<Uuid>,
}

/// What switching the mirror did (see [`AuthzOutboxStore::set_mirror`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MirrorSwitch {
    /// Whether the switch was in the other position before.
    pub changed: bool,
    /// Keys queued for a full fill (switching on).
    pub queued: u64,
    /// Queue rows removed (switching off).
    pub removed: u64,
}

/// Counts for health checks and the admin drift page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct OutboxCounts {
    pub pending: i64,
    pub processing: i64,
    pub failed: i64,
}

/// One failed queue row, for the console's retry list. Ids and the worker's error only.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, sqlx::FromRow)]
pub struct FailedOutboxRow {
    pub id: i64,
    /// `membership`, `organization` or `global_roles`.
    pub kind: String,
    pub organization_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub attempts: i32,
    pub last_error: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
}

/// The most failed rows the status lists; `OutboxCounts::failed` is the true total.
pub const FAILED_ROWS_CAP: i64 = 50;

/// The most drifted keys whose tuples one run stores; the run row keeps the true totals.
pub const DRIFT_DETAIL_KEY_CAP: usize = 500;

/// What a reconcile run did with the drift it found.
pub mod run_mode {
    /// Drifted keys were queued for the worker (every run before migration 109).
    pub const APPLY: &str = "apply";
    /// The writer's own run with `reconcile_apply` off: compared, nothing queued.
    pub const REPORT: &str = "report";
    /// An admin run that reads OpenFGA and writes and queues nothing.
    pub const DRY_RUN: &str = "dry_run";
}

/// One recorded reconcile.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReconcileRun {
    pub id: i64,
    /// `scheduled` or `admin`.
    pub trigger: String,
    /// `apply`, `report` or `dry_run` (see [`run_mode`]).
    pub mode: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub keys_checked: i64,
    pub keys_drifted: i64,
    /// Tuples the drifted keys would gain, over every drifted key.
    pub tuples_to_write: i64,
    /// Tuples the drifted keys would lose, over every drifted key.
    pub tuples_to_delete: i64,
    pub error: Option<String>,
}

/// What a relation would gain and lose across a run's drifted keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RelationCount {
    pub write: u64,
    pub delete: u64,
}

/// Whether a drifted tuple would be written to or deleted from OpenFGA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftAction {
    Write,
    Delete,
}

impl DriftAction {
    fn as_str(self) -> &'static str {
        match self {
            DriftAction::Write => "write",
            DriftAction::Delete => "delete",
        }
    }
}

/// One tuple a drifted key would write or delete (identifiers only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftTuple {
    pub action: DriftAction,
    pub relation: String,
    pub object: String,
    pub user: String,
}

/// A drifted key and the tuples bringing it in line would change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftKey {
    pub key: DirtyKey,
    pub tuples: Vec<DriftTuple>,
}

/// A finished reconcile to record, with its capped drift detail.
#[derive(Debug, Clone)]
pub struct NewReconcileRun {
    pub trigger: String,
    pub mode: &'static str,
    pub started_at: DateTime<Utc>,
    pub keys_checked: u64,
    pub keys_drifted: u64,
    pub tuples_to_write: u64,
    pub tuples_to_delete: u64,
    /// Label (`organization#owner`, `role#assignee`) to counts, over every drifted key.
    pub by_relation: std::collections::BTreeMap<String, RelationCount>,
    pub error: Option<String>,
    /// At most [`DRIFT_DETAIL_KEY_CAP`] keys; more are cut.
    pub detail: Vec<DriftKey>,
}

/// One stored drift tuple with the key it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DriftRecord {
    /// `membership`, `organization` or `global_roles`.
    pub key_kind: String,
    pub organization_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub action: String,
    pub relation: String,
    pub object: String,
    pub user: String,
}

/// A recorded run with its per-relation totals and stored detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileRunDetail {
    pub run: ReconcileRun,
    pub by_relation: std::collections::BTreeMap<String, RelationCount>,
    /// Stored tuples, at most the first [`DRIFT_DETAIL_KEY_CAP`] keys of the run.
    pub detail: Vec<DriftRecord>,
}

/// The reconcile record the admin page shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReconcileSummary {
    pub last: Option<ReconcileRun>,
    /// When the latest run that found drift or failed finished; `None` when no run ever did.
    pub last_unclean_at: Option<DateTime<Utc>>,
    /// When the earliest recorded run finished, so a reader can tell "clean since" from "no
    /// record yet".
    pub first_run_at: Option<DateTime<Utc>>,
}

type RunRow = (
    i64,
    String,
    String,
    DateTime<Utc>,
    DateTime<Utc>,
    i64,
    i64,
    i64,
    i64,
    Option<String>,
);

#[derive(Clone)]
pub struct AuthzOutboxStore {
    pool: PgPool,
}

/// Every key the tables know, as `(kind, organization_id, user_id)` rows.
const ALL_KEYS_SQL: &str = "SELECT 'membership' AS kind, organization_id, user_id \
         FROM organization_members \
     UNION ALL SELECT 'organization', id, NULL::uuid FROM organizations \
     UNION ALL SELECT DISTINCT 'global_roles', NULL::uuid, user_id FROM user_global_roles";

/// A row left in `processing` this long is taken again (its worker died).
const LEASE_SECS: i64 = 300;

impl AuthzOutboxStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether the mirror is on: the triggers queue keys only while it is.
    pub async fn mirror_enabled(&self) -> Result<bool> {
        let on: Option<bool> = sqlx::query_scalar("SELECT enabled FROM authz_mirror")
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        Ok(on.unwrap_or(false))
    }

    /// Turn the mirror on or off; every boot calls this with what the configuration says.
    /// Switching off empties the queue (nothing will read it, and switching on again refills it);
    /// switching on queues every key the tables know, so a store that was never filled, or
    /// missed changes while the mirror was off, is brought in line from scratch. Setting the
    /// position it already has changes nothing.
    pub async fn set_mirror(&self, enabled: bool) -> Result<MirrorSwitch> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let switch = Self::set_mirror_in(&mut tx, enabled).await?;
        tx.commit().await.map_err(db)?;
        Ok(switch)
    }

    /// [`set_mirror`](Self::set_mirror) inside the caller's transaction.
    pub async fn set_mirror_in(
        conn: &mut sqlx::PgConnection,
        enabled: bool,
    ) -> Result<MirrorSwitch> {
        let was: Option<bool> =
            sqlx::query_scalar("SELECT enabled FROM authz_mirror WHERE singleton FOR UPDATE")
                .fetch_optional(&mut *conn)
                .await
                .map_err(db)?;
        if was == Some(enabled) {
            return Ok(MirrorSwitch::default());
        }
        sqlx::query(
            "INSERT INTO authz_mirror (singleton, enabled, changed_at) VALUES (TRUE, $1, NOW()) \
             ON CONFLICT (singleton) DO UPDATE SET enabled = $1, changed_at = NOW()",
        )
        .bind(enabled)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
        let mut switch = MirrorSwitch {
            changed: true,
            ..MirrorSwitch::default()
        };
        if enabled {
            switch.queued = sqlx::query(&format!(
                "INSERT INTO authz_outbox (kind, organization_id, user_id) \
                 SELECT kind, organization_id, user_id FROM ({ALL_KEYS_SQL}) k \
                 ON CONFLICT (kind, \
                    COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid), \
                    COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)) \
                 WHERE status = 'pending' DO NOTHING"
            ))
            .execute(&mut *conn)
            .await
            .map_err(db)?
            .rows_affected();
        } else {
            switch.removed = sqlx::query("DELETE FROM authz_outbox")
                .execute(&mut *conn)
                .await
                .map_err(db)?
                .rows_affected();
        }
        Ok(switch)
    }

    /// Claim up to `limit` due rows: pending ones whose time has come, and processing ones
    /// whose lease ran out. Each claimed row is `processing` with one more attempt, so a
    /// change made from now on queues a fresh pending row.
    pub async fn claim_due(&self, limit: i64) -> Result<Vec<OutboxRow>> {
        let rows: Vec<RawRow> = sqlx::query_as(
            "UPDATE authz_outbox SET status = 'processing', attempts = attempts + 1, \
                 last_attempt_at = NOW() \
             WHERE id IN ( \
                 SELECT id FROM authz_outbox \
                 WHERE (status = 'pending' AND next_attempt_at <= NOW()) \
                    OR (status = 'processing' AND last_attempt_at < NOW() - make_interval(secs => $2)) \
                 ORDER BY id \
                 LIMIT $1 \
                 FOR UPDATE SKIP LOCKED) \
             RETURNING id, kind, organization_id, user_id, attempts",
        )
        .bind(limit)
        .bind(LEASE_SECS as f64)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows.into_iter().filter_map(RawRow::into_row).collect())
    }

    pub async fn mark_applied(&self, id: i64) -> Result<()> {
        sqlx::query(
            "UPDATE authz_outbox SET status = 'applied', applied_at = NOW(), last_error = NULL \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    /// Put a failed row back for `retry_at`, or close it when a newer pending row for the same
    /// key already exists (that row will compute the current state anyway).
    pub async fn mark_retry(&self, id: i64, error: &str, retry_at: DateTime<Utc>) -> Result<()> {
        let error: String = error.chars().take(500).collect();
        let moved = sqlx::query(
            "UPDATE authz_outbox o SET status = 'pending', next_attempt_at = $3, last_error = $2 \
             WHERE o.id = $1 AND NOT EXISTS ( \
                 SELECT 1 FROM authz_outbox p WHERE p.status = 'pending' AND p.kind = o.kind \
                   AND p.organization_id IS NOT DISTINCT FROM o.organization_id \
                   AND p.user_id IS NOT DISTINCT FROM o.user_id)",
        )
        .bind(id)
        .bind(&error)
        .bind(retry_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        if moved.rows_affected() == 0 {
            sqlx::query(
                "UPDATE authz_outbox SET status = 'applied', applied_at = NOW(), \
                     last_error = 'superseded by a newer change' WHERE id = $1",
            )
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        }
        Ok(())
    }

    /// Give up on a row; the reconcile job closes the gap.
    pub async fn mark_failed(&self, id: i64, error: &str) -> Result<()> {
        let error: String = error.chars().take(500).collect();
        sqlx::query("UPDATE authz_outbox SET status = 'failed', last_error = $2 WHERE id = $1")
            .bind(id)
            .bind(error)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(())
    }

    /// Queue a failed row again (admin retry). False when it is not failed.
    pub async fn requeue_failed(&self, id: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE authz_outbox o SET status = 'pending', attempts = 0, next_attempt_at = NOW() \
             WHERE o.id = $1 AND o.status = 'failed' AND NOT EXISTS ( \
                 SELECT 1 FROM authz_outbox p WHERE p.status = 'pending' AND p.kind = o.kind \
                   AND p.organization_id IS NOT DISTINCT FROM o.organization_id \
                   AND p.user_id IS NOT DISTINCT FROM o.user_id)",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(res.rows_affected() == 1)
    }

    /// Every key the tables know: each membership, each organization, each user with a
    /// global role.
    pub async fn all_keys_from_tables(&self) -> Result<Vec<DirtyKey>> {
        let rows: Vec<RawRow> = sqlx::query_as(&format!(
            "SELECT 0::BIGINT AS id, kind, organization_id, user_id, 0 AS attempts FROM ({ALL_KEYS_SQL}) k"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .filter_map(RawRow::into_row)
            .map(|r| r.key)
            .collect())
    }

    /// Keys with a pending or processing row: changes the worker has not applied yet.
    pub async fn open_keys(&self) -> Result<Vec<DirtyKey>> {
        let rows: Vec<RawRow> = sqlx::query_as(
            "SELECT DISTINCT 0::BIGINT AS id, kind, organization_id, user_id, 0 AS attempts \
             FROM authz_outbox WHERE status IN ('pending', 'processing')",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .filter_map(RawRow::into_row)
            .map(|r| r.key)
            .collect())
    }

    /// Store a finished run and the tuples of its first drifted keys; returns the run id.
    pub async fn record_reconcile(&self, run: &NewReconcileRun) -> Result<i64> {
        let to_i64 = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        let by_relation = serde_json::to_value(&run.by_relation)
            .map_err(|e| Error::Storage(format!("authz outbox: {e}")))?;
        let mut tx = self.pool.begin().await.map_err(db)?;
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO authz_reconcile_runs \
                 (trigger, mode, started_at, keys_checked, keys_drifted, tuples_to_write, \
                  tuples_to_delete, by_relation, error) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
        )
        .bind(&run.trigger)
        .bind(run.mode)
        .bind(run.started_at)
        .bind(to_i64(run.keys_checked))
        .bind(to_i64(run.keys_drifted))
        .bind(to_i64(run.tuples_to_write))
        .bind(to_i64(run.tuples_to_delete))
        .bind(by_relation)
        .bind(run.error.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let mut kinds: Vec<&str> = Vec::new();
        let mut orgs: Vec<Option<Uuid>> = Vec::new();
        let mut users: Vec<Option<Uuid>> = Vec::new();
        let mut actions: Vec<&str> = Vec::new();
        let mut relations: Vec<&str> = Vec::new();
        let mut objects: Vec<&str> = Vec::new();
        let mut tuple_users: Vec<&str> = Vec::new();
        for drift in run.detail.iter().take(DRIFT_DETAIL_KEY_CAP) {
            let (kind, org, user) = drift.key.parts();
            for t in &drift.tuples {
                kinds.push(kind);
                orgs.push(org);
                users.push(user);
                actions.push(t.action.as_str());
                relations.push(&t.relation);
                objects.push(&t.object);
                tuple_users.push(&t.user);
            }
        }
        if !kinds.is_empty() {
            sqlx::query(
                "INSERT INTO authz_reconcile_drift \
                     (run_id, key_kind, organization_id, user_id, action, relation, object, \
                      tuple_user) \
                 SELECT $1, * FROM UNNEST($2::text[], $3::uuid[], $4::uuid[], $5::text[], \
                      $6::text[], $7::text[], $8::text[])",
            )
            .bind(id)
            .bind(&kinds)
            .bind(&orgs)
            .bind(&users)
            .bind(&actions)
            .bind(&relations)
            .bind(&objects)
            .bind(&tuple_users)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        tx.commit().await.map_err(db)?;
        Ok(id)
    }

    const RUN_COLUMNS: &'static str = "id, trigger, mode, started_at, finished_at, keys_checked, \
         keys_drifted, tuples_to_write, tuples_to_delete, error";

    fn run_from(row: RunRow) -> ReconcileRun {
        ReconcileRun {
            id: row.0,
            trigger: row.1,
            mode: row.2,
            started_at: row.3,
            finished_at: row.4,
            keys_checked: row.5,
            keys_drifted: row.6,
            tuples_to_write: row.7,
            tuples_to_delete: row.8,
            error: row.9,
        }
    }

    /// One recorded run with its per-relation totals and stored tuples; `None` when it is not
    /// there (never recorded, or purged).
    pub async fn reconcile_run(&self, id: i64) -> Result<Option<ReconcileRunDetail>> {
        let row: Option<RunRow> = sqlx::query_as(&format!(
            "SELECT {} FROM authz_reconcile_runs WHERE id = $1",
            Self::RUN_COLUMNS
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let (by_relation,): (serde_json::Value,) =
            sqlx::query_as("SELECT by_relation FROM authz_reconcile_runs WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(db)?;
        let by_relation = serde_json::from_value(by_relation).unwrap_or_default();
        type DetailRow = (
            String,
            Option<Uuid>,
            Option<Uuid>,
            String,
            String,
            String,
            String,
        );
        let detail: Vec<DetailRow> = sqlx::query_as(
            "SELECT key_kind, organization_id, user_id, action, relation, object, tuple_user \
             FROM authz_reconcile_drift WHERE run_id = $1 ORDER BY id",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(Some(ReconcileRunDetail {
            run: Self::run_from(row),
            by_relation,
            detail: detail
                .into_iter()
                .map(
                    |(key_kind, organization_id, user_id, action, relation, object, user)| {
                        DriftRecord {
                            key_kind,
                            organization_id,
                            user_id,
                            action,
                            relation,
                            object,
                            user,
                        }
                    },
                )
                .collect(),
        }))
    }

    /// The id of the latest recorded run, if any.
    pub async fn latest_reconcile_run_id(&self) -> Result<Option<i64>> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM authz_reconcile_runs ORDER BY finished_at DESC, id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        Ok(row.map(|r| r.0))
    }

    pub async fn reconcile_summary(&self) -> Result<ReconcileSummary> {
        let last: Option<RunRow> = sqlx::query_as(&format!(
            "SELECT {} FROM authz_reconcile_runs ORDER BY finished_at DESC, id DESC LIMIT 1",
            Self::RUN_COLUMNS
        ))
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let (last_unclean_at, first_run_at): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) =
            sqlx::query_as(
                "SELECT MAX(finished_at) FILTER (WHERE keys_drifted > 0 OR error IS NOT NULL), \
                     MIN(finished_at) FROM authz_reconcile_runs",
            )
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        Ok(ReconcileSummary {
            last: last.map(Self::run_from),
            last_unclean_at,
            first_run_at,
        })
    }

    pub async fn purge_reconcile_runs(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        sqlx::query("DELETE FROM authz_reconcile_runs WHERE finished_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .map_err(db)
            .map(|r| r.rows_affected())
    }

    /// Mark these keys dirty (keys found in OpenFGA that the tables may no longer know).
    pub async fn enqueue_keys(&self, keys: &[DirtyKey]) -> Result<u64> {
        let mut added = 0;
        for key in keys {
            let (kind, org, user) = key.parts();
            added += sqlx::query(
                "INSERT INTO authz_outbox (kind, organization_id, user_id) VALUES ($1, $2, $3) \
                 ON CONFLICT (kind, \
                    COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid), \
                    COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)) \
                 WHERE status = 'pending' DO NOTHING",
            )
            .bind(kind)
            .bind(org)
            .bind(user)
            .execute(&self.pool)
            .await
            .map_err(db)?
            .rows_affected();
        }
        Ok(added)
    }

    /// Every row for one user's keys, newest first: `(id, kind, status)`. For support and tests.
    pub async fn rows_for_user(&self, user_id: Uuid) -> Result<Vec<(i64, String, String)>> {
        sqlx::query_as(
            "SELECT id, kind, status FROM authz_outbox WHERE user_id = $1 ORDER BY id DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)
    }

    /// The newest failed rows, at most [`FAILED_ROWS_CAP`].
    pub async fn failed_rows(&self) -> Result<Vec<FailedOutboxRow>> {
        sqlx::query_as::<_, FailedOutboxRow>(
            "SELECT id, kind, organization_id, user_id, attempts, last_error, last_attempt_at \
             FROM authz_outbox WHERE status = 'failed' ORDER BY id DESC LIMIT $1",
        )
        .bind(FAILED_ROWS_CAP)
        .fetch_all(&self.pool)
        .await
        .map_err(db)
    }

    pub async fn counts(&self) -> Result<OutboxCounts> {
        let (pending, processing, failed): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE status = 'pending'), \
                    COUNT(*) FILTER (WHERE status = 'processing'), \
                    COUNT(*) FILTER (WHERE status = 'failed') FROM authz_outbox",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db)?;
        Ok(OutboxCounts {
            pending,
            processing,
            failed,
        })
    }

    /// Drop applied rows older than `cutoff`. Returns how many went.
    pub async fn purge_applied(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let res =
            sqlx::query("DELETE FROM authz_outbox WHERE status = 'applied' AND applied_at < $1")
                .bind(cutoff)
                .execute(&self.pool)
                .await
                .map_err(db)?;
        Ok(res.rows_affected())
    }

    /// The membership now, or `None` when it or the organization is gone.
    pub async fn membership_state(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<MembershipState>> {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT o.status, m.role, m.status FROM organization_members m \
             JOIN organizations o ON o.id = m.organization_id \
             WHERE m.organization_id = $1 AND m.user_id = $2",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        Ok(
            row.map(|(org_status, member_role, member_status)| MembershipState {
                org_status,
                member_role,
                member_status,
            }),
        )
    }

    /// The organization now, or `None` when it is gone.
    pub async fn org_state(&self, organization_id: Uuid) -> Result<Option<OrgState>> {
        let row: Option<(String, Option<Uuid>)> =
            sqlx::query_as("SELECT status, parent_id FROM organizations WHERE id = $1")
                .bind(organization_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db)?;
        Ok(row.map(|(status, parent_id)| OrgState { status, parent_id }))
    }

    /// `users.authz_version`: bumped by the triggers with every membership or global-role change.
    /// 0 for an unknown user.
    pub async fn authz_version(&self, user_id: Uuid) -> Result<i64> {
        let v: Option<i64> = sqlx::query_scalar("SELECT authz_version FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        Ok(v.unwrap_or(0))
    }

    /// The global role names (`roles.name`) the user holds now.
    pub async fn global_role_names(&self, user_id: Uuid) -> Result<Vec<String>> {
        sqlx::query_scalar(
            "SELECT r.name FROM user_global_roles g JOIN roles r ON r.id = g.role_id \
             WHERE g.user_id = $1 ORDER BY r.name",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)
    }
}
