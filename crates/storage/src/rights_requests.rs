//! DPDP rights requests (migration 033): access, correction, erasure, grievance, nomination.
//!
//! Every request carries an SLA clock: `due_at` is `received_at` plus
//! [`RIGHTS_REQUEST_SLA_DAYS`] (90), the Rule 14 ceiling, computed by the database so both
//! timestamps come from one clock. The offset is in hours, so it is exactly 90 * 24 hours
//! whatever the session time zone does around a daylight-saving change. A request is open until it is fulfilled or rejected; a
//! closed request does not move again (`transition` is one conditional `UPDATE`, so two staff
//! members closing the same request cannot both win).

use chrono::{DateTime, Utc};
use lullaby_common::consent::{RightsKind, RightsRequest, RightsStatus, RIGHTS_REQUEST_SLA_DAYS};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

const COLUMNS: &str = "id, user_id, kind, status, received_at, due_at, fulfilled_at, details, \
    export_audit_id, handled_by, response";

/// A request to record.
#[derive(Debug, Clone)]
pub struct NewRightsRequest {
    pub user_id: Uuid,
    pub kind: RightsKind,
    pub details: serde_json::Value,
}

/// What `transition` did.
#[derive(Debug, Clone, PartialEq)]
pub enum TransitionOutcome {
    Updated(RightsRequest),
    /// No such request.
    NotFound,
    /// The request is already fulfilled or rejected and was left as it was.
    AlreadyClosed(RightsRequest),
}

pub struct RightsRequestStore {
    pool: PgPool,
}

impl RightsRequestStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Record a request: status `received`, due 90 days from now.
    pub async fn create(&self, new: &NewRightsRequest) -> Result<RightsRequest> {
        let row = sqlx::query_as::<_, Row>(&format!(
            "INSERT INTO rights_requests \
             (id, user_id, kind, status, received_at, due_at, details) \
             VALUES ($1, $2, $3, 'received', NOW(), NOW() + make_interval(hours => $4), $5) \
             RETURNING {COLUMNS}"
        ))
        .bind(Uuid::new_v4())
        .bind(new.user_id)
        .bind(new.kind.as_str())
        .bind(RIGHTS_REQUEST_SLA_DAYS * 24)
        .bind(&new.details)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to create rights request: {e}")))?;
        row.try_into()
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<RightsRequest>> {
        let row = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM rights_requests WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read rights request: {e}")))?;
        row.map(TryInto::try_into).transpose()
    }

    /// A user's requests, newest first.
    pub async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<RightsRequest>> {
        let rows = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM rights_requests WHERE user_id = $1 \
             ORDER BY received_at DESC, id"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list rights requests: {e}")))?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// How many requests of a user are still open (to bound what one account can queue).
    pub async fn count_open_for_user(&self, user_id: Uuid) -> Result<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM rights_requests \
             WHERE user_id = $1 AND status IN ('received', 'in_progress')",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count rights requests: {e}")))
    }

    /// Open requests, the one due first at the top.
    pub async fn list_open(&self, limit: i64) -> Result<Vec<RightsRequest>> {
        self.list(None, false, limit).await
    }

    /// Open requests past their due date, the most overdue first.
    pub async fn overdue(&self, limit: i64) -> Result<Vec<RightsRequest>> {
        self.list(None, true, limit).await
    }

    /// Requests for staff, ordered by due date. `status = None` means the open ones
    /// (received and in progress); `overdue_only` keeps only open requests past `due_at`.
    pub async fn list(
        &self,
        status: Option<RightsStatus>,
        overdue_only: bool,
        limit: i64,
    ) -> Result<Vec<RightsRequest>> {
        let rows = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM rights_requests \
             WHERE (CASE WHEN $1::text IS NULL THEN status IN ('received', 'in_progress') \
                         ELSE status = $1 END) \
               AND (NOT $2 OR (status IN ('received', 'in_progress') AND due_at < NOW())) \
             ORDER BY due_at, id LIMIT $3"
        ))
        .bind(status.map(RightsStatus::as_str))
        .bind(overdue_only)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list rights requests: {e}")))?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// Move an open request to `in_progress`, `fulfilled` or `rejected`. `fulfilled_at` is set only for `fulfilled`. Errors with
    /// `Error::Validation` when `status` is `received`.
    pub async fn transition(
        &self,
        id: Uuid,
        status: RightsStatus,
        handled_by: Uuid,
        response: Option<&str>,
    ) -> Result<TransitionOutcome> {
        if status == RightsStatus::Received {
            return Err(Error::Validation(
                "a request cannot move back to received".to_string(),
            ));
        }
        let updated = sqlx::query_as::<_, Row>(&format!(
            "UPDATE rights_requests SET status = $2, handled_by = $3, \
                 response = COALESCE($4, response), \
                 fulfilled_at = CASE WHEN $2 = 'fulfilled' THEN NOW() ELSE fulfilled_at END \
             WHERE id = $1 AND status IN ('received', 'in_progress') \
             RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(status.as_str())
        .bind(handled_by)
        .bind(response)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update rights request: {e}")))?;
        if let Some(row) = updated {
            return Ok(TransitionOutcome::Updated(row.try_into()?));
        }
        Ok(match self.get(id).await? {
            Some(existing) => TransitionOutcome::AlreadyClosed(existing),
            None => TransitionOutcome::NotFound,
        })
    }

    /// Attach the audit event of the data export that answered an access request. Returns
    /// false when the request does not exist.
    pub async fn attach_export(&self, id: Uuid, export_audit_id: Uuid) -> Result<bool> {
        let updated = sqlx::query("UPDATE rights_requests SET export_audit_id = $2 WHERE id = $1")
            .bind(id)
            .bind(export_audit_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to attach export: {e}")))?;
        Ok(updated.rows_affected() == 1)
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    user_id: Uuid,
    kind: String,
    status: String,
    received_at: DateTime<Utc>,
    due_at: DateTime<Utc>,
    fulfilled_at: Option<DateTime<Utc>>,
    details: serde_json::Value,
    export_audit_id: Option<Uuid>,
    handled_by: Option<Uuid>,
    response: Option<String>,
}

impl TryFrom<Row> for RightsRequest {
    type Error = Error;

    fn try_from(r: Row) -> Result<Self> {
        let kind = RightsKind::parse(&r.kind)
            .ok_or_else(|| Error::Storage("Unknown rights request kind".to_string()))?;
        let status = RightsStatus::parse(&r.status)
            .ok_or_else(|| Error::Storage("Unknown rights request status".to_string()))?;
        Ok(Self {
            id: r.id,
            user_id: r.user_id,
            kind,
            status,
            received_at: r.received_at,
            due_at: r.due_at,
            fulfilled_at: r.fulfilled_at,
            details: r.details,
            export_audit_id: r.export_audit_id,
            handled_by: r.handled_by,
            response: r.response,
        })
    }
}
