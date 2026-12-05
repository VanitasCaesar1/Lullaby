//! Incident records (`site/content/docs/operations/privacy.mdx`, "Incident register").
//!
//! One row per security incident or personal-data breach: the severity, the free-text title and
//! summary, and the clocks reporting duties are measured by (detected, contained, resolved,
//! reported to the security authority, reported to the data-protection regulator, affected
//! people notified). The
//! store only reads and writes rows; who may write them and what is audited is the admin
//! handler's job (`handlers::incidents_admin`).
//!
//! `update` changes only the fields it is given and never clears one: a wrong timestamp is
//! corrected by sending the right one. `detected_at` is fixed when the record is created.

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

/// The severities a row may hold (the `incidents` CHECK constraint lists the same).
pub const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// True when `severity` is one of [`SEVERITIES`].
pub fn is_valid_severity(severity: &str) -> bool {
    SEVERITIES.contains(&severity)
}

const COLUMNS: &str = "id, severity, title, detected_at, contained_at, resolved_at, \
    reported_authority_at, reported_regulator_at, users_notified_at, summary, \
    affected_user_count, evidence_audit_export_id, created_by, created_at, updated_at";

/// A row of `incidents`.
#[derive(Debug, Clone, PartialEq, Serialize, sqlx::FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub severity: String,
    pub title: String,
    pub detected_at: DateTime<Utc>,
    pub contained_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub reported_authority_at: Option<DateTime<Utc>>,
    pub reported_regulator_at: Option<DateTime<Utc>>,
    pub users_notified_at: Option<DateTime<Utc>>,
    pub summary: String,
    pub affected_user_count: Option<i32>,
    pub evidence_audit_export_id: Option<Uuid>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// An incident to record.
#[derive(Debug, Clone)]
pub struct NewIncident {
    pub severity: String,
    pub title: String,
    pub detected_at: DateTime<Utc>,
    pub summary: String,
    pub affected_user_count: Option<i32>,
    pub created_by: Uuid,
}

/// Fields to change; `None` leaves the stored value as it is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IncidentUpdate {
    pub severity: Option<String>,
    pub title: Option<String>,
    pub contained_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub reported_authority_at: Option<DateTime<Utc>>,
    pub reported_regulator_at: Option<DateTime<Utc>>,
    pub users_notified_at: Option<DateTime<Utc>>,
    pub summary: Option<String>,
    pub affected_user_count: Option<i32>,
    pub evidence_audit_export_id: Option<Uuid>,
}

impl IncidentUpdate {
    /// Names of the fields this update sets, for the audit event (names only, never values).
    pub fn field_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        let mut add = |present: bool, name: &'static str| {
            if present {
                names.push(name);
            }
        };
        add(self.severity.is_some(), "severity");
        add(self.title.is_some(), "title");
        add(self.contained_at.is_some(), "contained_at");
        add(self.resolved_at.is_some(), "resolved_at");
        add(
            self.reported_authority_at.is_some(),
            "reported_authority_at",
        );
        add(
            self.reported_regulator_at.is_some(),
            "reported_regulator_at",
        );
        add(self.users_notified_at.is_some(), "users_notified_at");
        add(self.summary.is_some(), "summary");
        add(self.affected_user_count.is_some(), "affected_user_count");
        add(
            self.evidence_audit_export_id.is_some(),
            "evidence_audit_export_id",
        );
        names
    }
}

pub struct IncidentStore {
    pool: PgPool,
}

impl IncidentStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Record an incident. Validates the severity; the handler validates the rest.
    pub async fn create(&self, new: &NewIncident) -> Result<Incident> {
        if !is_valid_severity(&new.severity) {
            return Err(Error::Validation("invalid severity".to_string()));
        }
        sqlx::query_as::<_, Incident>(&format!(
            "INSERT INTO incidents \
             (id, severity, title, detected_at, summary, affected_user_count, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING {COLUMNS}"
        ))
        .bind(Uuid::new_v4())
        .bind(&new.severity)
        .bind(&new.title)
        .bind(new.detected_at)
        .bind(&new.summary)
        .bind(new.affected_user_count)
        .bind(new.created_by)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to create incident: {e}")))
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<Incident>> {
        sqlx::query_as::<_, Incident>(&format!("SELECT {COLUMNS} FROM incidents WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to read incident: {e}")))
    }

    /// Change the given fields of an incident in one statement and bump `updated_at`. `None`
    /// when no such incident exists. Validates the severity.
    pub async fn update(&self, id: Uuid, update: &IncidentUpdate) -> Result<Option<Incident>> {
        if update
            .severity
            .as_deref()
            .is_some_and(|s| !is_valid_severity(s))
        {
            return Err(Error::Validation("invalid severity".to_string()));
        }
        sqlx::query_as::<_, Incident>(&format!(
            "UPDATE incidents SET \
                 severity = COALESCE($2, severity), \
                 title = COALESCE($3, title), \
                 contained_at = COALESCE($4, contained_at), \
                 resolved_at = COALESCE($5, resolved_at), \
                 reported_authority_at = COALESCE($6, reported_authority_at), \
                 reported_regulator_at = COALESCE($7, reported_regulator_at), \
                 users_notified_at = COALESCE($8, users_notified_at), \
                 summary = COALESCE($9, summary), \
                 affected_user_count = COALESCE($10, affected_user_count), \
                 evidence_audit_export_id = COALESCE($11, evidence_audit_export_id), \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(&update.severity)
        .bind(&update.title)
        .bind(update.contained_at)
        .bind(update.resolved_at)
        .bind(update.reported_authority_at)
        .bind(update.reported_regulator_at)
        .bind(update.users_notified_at)
        .bind(&update.summary)
        .bind(update.affected_user_count)
        .bind(update.evidence_audit_export_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update incident: {e}")))
    }

    /// Incidents, newest detection first. `open_only` keeps those with no `resolved_at`.
    pub async fn list(&self, open_only: bool, limit: i64, offset: i64) -> Result<Vec<Incident>> {
        sqlx::query_as::<_, Incident>(&format!(
            "SELECT {COLUMNS} FROM incidents \
             WHERE (NOT $1 OR resolved_at IS NULL) \
             ORDER BY detected_at DESC, id \
             LIMIT $2 OFFSET $3"
        ))
        .bind(open_only)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list incidents: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_match_the_check_constraint() {
        for s in ["low", "medium", "high", "critical"] {
            assert!(is_valid_severity(s), "{s}");
        }
        for s in ["", "Low", "sev1", "urgent"] {
            assert!(!is_valid_severity(s), "{s}");
        }
    }

    #[test]
    fn field_names_lists_only_what_is_set() {
        assert!(IncidentUpdate::default().field_names().is_empty());
        let update = IncidentUpdate {
            severity: Some("high".into()),
            contained_at: Some(Utc::now()),
            ..Default::default()
        };
        assert_eq!(update.field_names(), ["severity", "contained_at"]);
    }
}
