//! Incident register (`site/content/docs/operations/privacy.mdx`, "Incident register"). Three
//! routes under `/admin`, all behind the admin middleware; none is public.
//!
//! - `GET  /admin/incidents?open=true&limit=&offset=`: incidents, newest detection first
//!   (default 50, at most 200). `open=true` keeps those with no `resolved_at`.
//! - `POST /admin/incidents` `{severity, title, summary?, detected_at?, affected_user_count?}`:
//!   record an incident. `detected_at` defaults to now; send the real time when the incident is
//!   written up later, because both reporting clocks run from it. Answers 201.
//! - `PUT  /admin/incidents/:id`: change any of `severity`, `title`, `summary`,
//!   `affected_user_count`, `contained_at`, `resolved_at`, `reported_authority_at`,
//!   `reported_regulator_at`, `users_notified_at`, `evidence_audit_export_id`. Only the fields
//!   sent change and none can be cleared; `detected_at` cannot be changed. A clock earlier than
//!   `detected_at` or more than five minutes ahead is a 400. 404 for an unknown incident.
//!
//! Every response carries `authority_deadline` (detected + `[incidents] authority_report_hours`,
//! default 24) and `regulator_deadline` (detected + `[incidents] regulator_report_hours`, default
//! 72) with an `overdue` flag each. They apply only to an incident that must be reported to a
//! security authority, or to a personal-data breach the regulator must hear of; the register does
//! not decide that, the operator's incident process does.
//!
//! Create and update are audited as `Incident.Updated` (`metadata.op` is `created` or
//! `updated`, with the severity and the names of the fields changed; never the title or the
//! summary). The key fires no hook. `title` and `summary` are free text: the runbook forbids
//! personal data in them.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::config::IncidentsConfig;
use lullaby_storage::incidents::{is_valid_severity, SEVERITIES};
use lullaby_storage::{Incident, IncidentUpdate, NewIncident};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::consents::record_event;
use crate::error::{ApiError, ErrorCode};
use crate::sanitize;
use crate::AppState;

const MAX_TITLE_CHARS: usize = 200;
const MAX_SUMMARY_CHARS: usize = 8_000;
const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 200;
/// A clock may be this far ahead of the server before it is refused (clock skew between the
/// person writing the record and the server).
const FUTURE_SLACK_MINUTES: i64 = 5;

/// A reporting deadline and whether it has been missed.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Deadline {
    pub due_at: DateTime<Utc>,
    /// The report was made after `due_at`, or has not been made and `due_at` has passed.
    pub overdue: bool,
}

/// An incident as the admin sees it: the row plus the two deadlines.
#[derive(Debug, Serialize)]
pub struct IncidentView {
    #[serde(flatten)]
    pub incident: Incident,
    pub authority_deadline: Deadline,
    pub regulator_deadline: Deadline,
}

fn deadline(
    detected_at: DateTime<Utc>,
    hours: i64,
    reported_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Deadline {
    let due_at = detected_at + Duration::hours(hours);
    Deadline {
        due_at,
        overdue: reported_at.unwrap_or(now) > due_at,
    }
}

fn view(incident: Incident, clocks: &IncidentsConfig, now: DateTime<Utc>) -> IncidentView {
    IncidentView {
        authority_deadline: deadline(
            incident.detected_at,
            i64::from(clocks.authority_report_hours),
            incident.reported_authority_at,
            now,
        ),
        regulator_deadline: deadline(
            incident.detected_at,
            i64::from(clocks.regulator_report_hours),
            incident.reported_regulator_at,
            now,
        ),
        incident,
    }
}

fn check_severity(severity: &str) -> Result<(), ApiError> {
    if is_valid_severity(severity) {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::InvalidSeverity,
            format!("severity must be one of {}", SEVERITIES.join(", ")),
        ))
    }
}

fn clean_title(title: &str) -> Result<String, ApiError> {
    let title = sanitize::clean(title);
    if title.is_empty() || title.chars().count() > MAX_TITLE_CHARS {
        return Err(ApiError::from_code(
            ErrorCode::InvalidTitle,
            format!("title is required and at most {MAX_TITLE_CHARS} characters"),
        ));
    }
    Ok(title)
}

fn clean_summary(summary: &str) -> Result<String, ApiError> {
    let summary = sanitize::clean(summary);
    if summary.chars().count() > MAX_SUMMARY_CHARS {
        return Err(ApiError::from_code(
            ErrorCode::InvalidSummary,
            format!("summary is at most {MAX_SUMMARY_CHARS} characters"),
        ));
    }
    Ok(summary)
}

fn check_count(count: Option<i32>) -> Result<(), ApiError> {
    if count.is_some_and(|c| c < 0) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidAffectedUserCount,
            "affected_user_count cannot be negative",
        ));
    }
    Ok(())
}

/// A moment in the record may not be in the future beyond the slack.
fn check_not_future(
    name: &'static str,
    at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    if at > now + Duration::minutes(FUTURE_SLACK_MINUTES) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidTimestamp,
            format!("{name} is in the future"),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// GET /admin/incidents
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    pub open: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct IncidentsResponse {
    pub incidents: Vec<IncidentView>,
    pub limit: i64,
    pub offset: i64,
}

/// GET /admin/incidents
pub async fn list_incidents(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Json<IncidentsResponse>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let offset = query.offset.unwrap_or(0).max(0);
    let rows = state
        .storage
        .incidents()
        .list(query.open.unwrap_or(false), limit, offset)
        .await?;
    let now = Utc::now();
    Ok(Json(IncidentsResponse {
        incidents: rows
            .into_iter()
            .map(|i| view(i, &state.config.incidents, now))
            .collect(),
        limit,
        offset,
    }))
}

// ---------------------------------------------------------------------------------------------
// POST /admin/incidents
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIncidentRequest {
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub detected_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub affected_user_count: Option<i32>,
}

/// POST /admin/incidents
pub async fn create_incident(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<CreateIncidentRequest>,
) -> Result<(StatusCode, Json<IncidentView>), ApiError> {
    check_severity(&req.severity)?;
    let title = clean_title(&req.title)?;
    let summary = clean_summary(req.summary.as_deref().unwrap_or(""))?;
    check_count(req.affected_user_count)?;
    let now = Utc::now();
    let detected_at = req.detected_at.unwrap_or(now);
    check_not_future("detected_at", detected_at, now)?;

    let incident = state
        .storage
        .incidents()
        .create(&NewIncident {
            severity: req.severity,
            title,
            detected_at,
            summary,
            affected_user_count: req.affected_user_count,
            created_by: admin,
        })
        .await?;

    let event = AuditEvent::new(key::INCIDENT_UPDATED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("incident", incident.id))
        .metadata(json!({
            "op": "created",
            "severity": incident.severity,
            "detected_at": incident.detected_at,
        }));
    let event = super::console_audit::with_request(event, &headers);
    record_event(&state, event).await;
    Ok((
        StatusCode::CREATED,
        Json(view(incident, &state.config.incidents, now)),
    ))
}

// ---------------------------------------------------------------------------------------------
// PUT /admin/incidents/:id
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateIncidentRequest {
    pub severity: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub affected_user_count: Option<i32>,
    pub contained_at: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub reported_authority_at: Option<DateTime<Utc>>,
    pub reported_regulator_at: Option<DateTime<Utc>>,
    pub users_notified_at: Option<DateTime<Utc>>,
    pub evidence_audit_export_id: Option<Uuid>,
}

impl UpdateIncidentRequest {
    /// Validate and clean into the store's update, against the incident's `detected_at`.
    fn into_update(
        self,
        detected_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<IncidentUpdate, ApiError> {
        if let Some(severity) = &self.severity {
            check_severity(severity)?;
        }
        check_count(self.affected_user_count)?;
        for (name, at) in [
            ("contained_at", self.contained_at),
            ("resolved_at", self.resolved_at),
            ("reported_authority_at", self.reported_authority_at),
            ("reported_regulator_at", self.reported_regulator_at),
            ("users_notified_at", self.users_notified_at),
        ] {
            let Some(at) = at else { continue };
            if at < detected_at {
                return Err(ApiError::from_code(
                    ErrorCode::InvalidTimestamp,
                    format!("{name} cannot be earlier than detected_at"),
                ));
            }
            check_not_future(name, at, now)?;
        }
        Ok(IncidentUpdate {
            severity: self.severity,
            title: self.title.as_deref().map(clean_title).transpose()?,
            contained_at: self.contained_at,
            resolved_at: self.resolved_at,
            reported_authority_at: self.reported_authority_at,
            reported_regulator_at: self.reported_regulator_at,
            users_notified_at: self.users_notified_at,
            summary: self.summary.as_deref().map(clean_summary).transpose()?,
            affected_user_count: self.affected_user_count,
            evidence_audit_export_id: self.evidence_audit_export_id,
        })
    }
}

/// PUT /admin/incidents/:id
pub async fn update_incident(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateIncidentRequest>,
) -> Result<Json<IncidentView>, ApiError> {
    let store = state.storage.incidents();
    let existing = store
        .get(id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::IncidentNotFound, "Incident not found"))?;
    let now = Utc::now();
    let update = req.into_update(existing.detected_at, now)?;
    let fields = update.field_names();
    if fields.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::NothingToUpdate,
            "send at least one field to change",
        ));
    }
    let incident = store
        .update(id, &update)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::IncidentNotFound, "Incident not found"))?;

    let event = AuditEvent::new(key::INCIDENT_UPDATED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("incident", incident.id))
        .metadata(json!({
            "op": "updated",
            "severity": incident.severity,
            "fields": fields,
        }));
    let event = super::console_audit::with_request(event, &headers);
    record_event(&state, event).await;
    Ok(Json(view(incident, &state.config.incidents, now)))
}

#[cfg(test)]
mod tests {
    //! In-process tests. The 401 test and the pure tests run without a database; the others
    //! return at once when `LULLABY_TEST_DATABASE_URL` is unset. Incident rows are evidence and
    //! have no delete, so the tests leave theirs in the test database and look rows up by id.

    use axum::http::Method;
    use lullaby_common::UserRole;
    use lullaby_storage::audit::AuditEventFilter;
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    fn routes() -> Vec<(Method, String)> {
        let id = Uuid::new_v4();
        vec![
            (Method::GET, "/admin/incidents".to_string()),
            (Method::POST, "/admin/incidents".to_string()),
            (Method::PUT, format!("/admin/incidents/{id}")),
        ]
    }

    #[test]
    fn deadlines_follow_detection_and_the_report_time() {
        let detected = Utc::now() - Duration::hours(7);
        let now = Utc::now();
        // Not reported, 7 hours in: a 6-hour clock is overdue, a 72-hour one is not.
        let cert = deadline(detected, 6, None, now);
        assert_eq!(cert.due_at, detected + Duration::hours(6));
        assert!(cert.overdue);
        assert!(!deadline(detected, 72, None, now).overdue);
        // Reported in time stays on time however late we look; reported late stays late.
        let on_time = deadline(detected, 6, Some(detected + Duration::hours(5)), now);
        assert!(!on_time.overdue);
        let late = deadline(
            detected,
            6,
            Some(detected + Duration::hours(6) + Duration::minutes(1)),
            now,
        );
        assert!(late.overdue);
    }

    #[test]
    fn update_validation_rejects_bad_input_before_storage() {
        let now = Utc::now();
        let detected = now - Duration::hours(2);
        let build = |f: &dyn Fn(&mut UpdateIncidentRequest)| {
            let mut req = UpdateIncidentRequest {
                severity: None,
                title: None,
                summary: None,
                affected_user_count: None,
                contained_at: None,
                resolved_at: None,
                reported_authority_at: None,
                reported_regulator_at: None,
                users_notified_at: None,
                evidence_audit_export_id: None,
            };
            f(&mut req);
            req.into_update(detected, now)
        };
        assert!(build(&|r| r.severity = Some("urgent".into())).is_err());
        assert!(build(&|r| r.title = Some("   ".into())).is_err());
        assert!(build(&|r| r.affected_user_count = Some(-1)).is_err());
        assert!(build(&|r| r.contained_at = Some(detected - Duration::minutes(1))).is_err());
        assert!(build(&|r| r.resolved_at = Some(now + Duration::hours(1))).is_err());
        let ok = build(&|r| {
            r.title = Some("<b>Token</b> leak".into());
            r.contained_at = Some(detected + Duration::minutes(30));
        })
        .expect("valid update");
        assert_eq!(ok.title.as_deref(), Some("Token leak"));
        assert_eq!(ok.field_names(), ["title", "contained_at"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn incident_routes_need_a_bearer() {
        // Runs without a database: every route answers 401 before touching storage.
        let app = app_for(test_state().await).await;
        for (method, uri) in routes() {
            let res = request(&app, method.clone(), &uri).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            let res = authed(&app, method.clone(), &uri, "not-a-jwt", None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} bad token"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plain_accounts_get_403() {
        // DB-backed: the admin middleware reads the role from the database.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (plain, token) = user_with_token(&state, UserRole::User).await;
        let body = json!({"severity": "low", "title": "x"});
        for (method, uri) in routes() {
            let res = authed(&app, method.clone(), &uri, &token, Some(&body)).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
        let _ = state.storage.users().delete(plain.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_records_and_updates_an_incident_and_it_is_audited() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let detected = Utc::now() - Duration::hours(30);

        // Bad input is a 400 and nothing is stored.
        for body in [
            json!({"severity": "urgent", "title": "x"}),
            json!({"severity": "high", "title": "  "}),
            json!({"severity": "high", "title": "x", "affected_user_count": -3}),
            json!({"severity": "high", "title": "x", "detected_at": Utc::now() + Duration::days(1)}),
        ] {
            let res = authed(&app, Method::POST, "/admin/incidents", &token, Some(&body)).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{body}: {}",
                res.text()
            );
        }

        let res = authed(
            &app,
            Method::POST,
            "/admin/incidents",
            &token,
            Some(&json!({
                "severity": "high",
                "title": "Test: leaked refresh token in a log",
                "summary": "Found by log review.",
                "detected_at": detected,
                "affected_user_count": 12,
            })),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let created: Value = res.json();
        let id = created["id"].as_str().expect("id").to_string();
        assert_eq!(created["severity"], "high");
        assert_eq!(created["created_by"], admin.id.to_string());
        assert_eq!(created["affected_user_count"], 12);
        assert!(created["contained_at"].is_null());
        // 30 hours after detection and nothing reported: with the default clocks the authority
        // report (24 h) is overdue, the regulator report (72 h) is not.
        assert_eq!(created["authority_deadline"]["overdue"], true);
        assert_eq!(created["regulator_deadline"]["overdue"], false);

        // An update with no field, an unknown field and a clock before detection are refused.
        let uri = format!("/admin/incidents/{id}");
        for body in [
            json!({}),
            json!({"detected_at": Utc::now()}),
            json!({"contained_at": detected - Duration::hours(1)}),
            json!({"severity": "sev1"}),
        ] {
            let res = authed(&app, Method::PUT, &uri, &token, Some(&body)).await;
            assert!(
                res.status == StatusCode::BAD_REQUEST
                    || res.status == StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {} {}",
                res.status,
                res.text()
            );
        }
        let res = authed(
            &app,
            Method::PUT,
            &format!("/admin/incidents/{}", Uuid::new_v4()),
            &token,
            Some(&json!({"severity": "low"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        // A real update changes only what it names.
        let contained = detected + Duration::hours(3);
        let reported = detected + Duration::hours(5);
        let evidence = Uuid::new_v4();
        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(&json!({
                "contained_at": contained,
                "reported_authority_at": reported,
                "evidence_audit_export_id": evidence,
                "severity": "critical",
            })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let updated: Value = res.json();
        assert_eq!(updated["severity"], "critical");
        assert_eq!(updated["title"], created["title"]);
        assert_eq!(updated["summary"], "Found by log review.");
        assert_eq!(updated["affected_user_count"], 12);
        assert_eq!(updated["evidence_audit_export_id"], evidence.to_string());
        assert!(updated["resolved_at"].is_null());
        // Reported inside the clock: on time for good.
        assert_eq!(updated["authority_deadline"]["overdue"], false);

        // Listed, and open until resolved.
        let res = authed(
            &app,
            Method::GET,
            "/admin/incidents?open=true&limit=200",
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let listed: Value = res.json();
        assert!(listed["incidents"]
            .as_array()
            .expect("incidents")
            .iter()
            .any(|i| i["id"] == id.as_str()));
        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(&json!({"resolved_at": detected + Duration::hours(6)})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = authed(
            &app,
            Method::GET,
            "/admin/incidents?open=true&limit=200",
            &token,
            None,
        )
        .await;
        let open: Value = res.json();
        assert!(!open["incidents"]
            .as_array()
            .expect("incidents")
            .iter()
            .any(|i| i["id"] == id.as_str()));
        let res = authed(
            &app,
            Method::GET,
            "/admin/incidents?limit=200",
            &token,
            None,
        )
        .await;
        let all: Value = res.json();
        assert!(all["incidents"]
            .as_array()
            .expect("incidents")
            .iter()
            .any(|i| i["id"] == id.as_str()));

        // Both writes are audited under the one key, with field names and no free text.
        let events = state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(key::INCIDENT_UPDATED.to_string()),
                target_id: Some(id.clone()),
                limit: 10,
                ..Default::default()
            })
            .await
            .expect("events")
            .events;
        let ops: Vec<String> = events
            .iter()
            .filter_map(|e| e.metadata.as_ref()?["op"].as_str().map(str::to_string))
            .collect();
        assert!(ops.contains(&"created".to_string()), "{ops:?}");
        assert_eq!(ops.iter().filter(|o| *o == "updated").count(), 2, "{ops:?}");
        let text = serde_json::to_string(&events).expect("json");
        assert!(
            !text.contains("leaked refresh token"),
            "title leaked into the audit log"
        );
        assert!(
            !text.contains("Found by log review"),
            "summary leaked into the audit log"
        );

        let _ = state.storage.users().delete(admin.id).await;
    }
}
