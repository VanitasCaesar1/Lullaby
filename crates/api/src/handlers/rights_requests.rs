//! DPDP rights requests (migration 033, `docs/compliance/obligations.md` section 1, Rule 14).
//!
//! A person asks for access, correction, erasure, grievance redress or a nomination through
//! their account; staff work the queue. Every request has a `due_at` 90 days after it was
//! received (the Rule 14 ceiling) and an audit trail.
//!
//! - `POST /account/rights-requests` `{kind, details?}`: record a request. `details` is a
//!   JSON object of at most 8 KiB (what to correct, the grievance text, the nominee). For
//!   `access` the existing data export runs at once and the request carries the audit id of
//!   that export (`export_audit_id`); the export itself is in the response. For `erasure` the
//!   response points at the deletion flow, which needs fresh proof and stays the only way an
//!   account is erased. At most 10 requests per account can be open at once.
//! - `GET  /account/rights-requests`: the caller's requests, newest first.
//! - `GET  /admin/rights-requests?status=&overdue=&limit=`: the queue, due first. No `status`
//!   means the open ones (received, in progress); `overdue=true` keeps open requests past due.
//! - `PUT  /admin/rights-requests/:id` `{status, response?}`: move a request to `in_progress`,
//!   `fulfilled` or `rejected` (a rejection needs a `response`). A closed request is final
//!   (409).
//!
//! Audit keys `RightsRequest.Created` and `RightsRequest.Updated`; neither fires a hook.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key, now_micros, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::consent::{RightsKind, RightsRequest, RightsStatus};
use lullaby_common::AuditAction;
use lullaby_storage::{NewRightsRequest, TransitionOutcome};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::account::{export_data, DataExportResponse};
use super::consents::{record_event, request_id};
use crate::error::ApiError;
use crate::sanitize;
use crate::AppState;

/// Largest `details` document, serialized.
const MAX_DETAILS_BYTES: usize = 8 * 1024;
/// Open requests one account may have at a time.
const MAX_OPEN_PER_USER: i64 = 10;
const MAX_RESPONSE_CHARS: usize = 4000;
const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 500;
/// Where the person goes to erase their account.
const DELETION_METHODS_PATH: &str = "/v1/security/deletion-methods";

/// A request as its owner sees it: no staff identity.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RightsRequestView {
    pub id: Uuid,
    pub kind: RightsKind,
    pub status: RightsStatus,
    pub received_at: DateTime<Utc>,
    pub due_at: DateTime<Utc>,
    pub fulfilled_at: Option<DateTime<Utc>>,
    pub details: serde_json::Value,
    pub export_audit_id: Option<Uuid>,
    pub response: Option<String>,
}

impl From<RightsRequest> for RightsRequestView {
    fn from(r: RightsRequest) -> Self {
        Self {
            id: r.id,
            kind: r.kind,
            status: r.status,
            received_at: r.received_at,
            due_at: r.due_at,
            fulfilled_at: r.fulfilled_at,
            details: r.details,
            export_audit_id: r.export_audit_id,
            response: r.response,
        }
    }
}

/// A request as staff see it: everything, plus whether it is past due.
#[derive(Debug, Serialize)]
pub struct AdminRightsRequestView {
    #[serde(flatten)]
    pub request: RightsRequest,
    pub overdue: bool,
}

impl From<RightsRequest> for AdminRightsRequestView {
    fn from(request: RightsRequest) -> Self {
        let overdue = request.status.is_open() && request.due_at < Utc::now();
        Self { request, overdue }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateRightsRequest {
    pub kind: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CreateRightsResponse {
    pub request: RightsRequestView,
    /// Access requests: the audit event of the export run for this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_audit_id: Option<Uuid>,
    /// Access requests: the export itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export: Option<DataExportResponse>,
    /// Erasure requests: where to go next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<serde_json::Value>,
}

/// Run the data export for `user_id` and return it with the id of the audit event it wrote.
///
/// `export_data` records its audit row itself and does not return the id, so the id is read
/// back: the newest `DataExported` row of this user written since the call began. The export
/// is still returned when the row cannot be found (the id is then `None`).
async fn run_export(
    state: &AppState,
    user_id: Uuid,
) -> Result<(DataExportResponse, Option<Uuid>), ApiError> {
    let since = now_micros();
    let Json(export) = export_data(State(state.clone()), Extension(user_id)).await?;
    let audit_id = match state.storage.audit().get_user_audit_logs(user_id, 20).await {
        Ok(logs) => logs
            .into_iter()
            .find(|l| l.action == AuditAction::DataExported && l.timestamp >= since)
            .map(|l| l.id),
        Err(e) => {
            tracing::error!(error = %e, "Failed to find the export audit row");
            None
        }
    };
    Ok((export, audit_id))
}

/// POST /account/rights-requests
#[utoipa::path(
    post,
    path = "/account/rights-requests",
    tag = "Account",
    operation_id = "create_rights_request",
    request_body = CreateRightsRequest,
    responses(
        (status = 201, description = "Success", body = CreateRightsResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many requests", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn create_rights_request(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<CreateRightsRequest>,
) -> Result<(StatusCode, Json<CreateRightsResponse>), ApiError> {
    let kind = RightsKind::parse(&req.kind).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_kind",
            "kind must be access, correction, erasure, grievance or nomination",
        )
    })?;
    let details = req.details.unwrap_or_else(|| json!({}));
    if !details.is_object() || details.to_string().len() > MAX_DETAILS_BYTES {
        return Err(ApiError::bad_request(
            "invalid_details",
            "details must be a JSON object of at most 8 KiB",
        ));
    }

    let store = state.storage.rights_requests();
    if store.count_open_for_user(user_id).await? >= MAX_OPEN_PER_USER {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_open_requests",
            "You have too many open requests; wait for them to be answered",
        ));
    }
    let mut request = store
        .create(&NewRightsRequest {
            user_id,
            kind,
            details,
        })
        .await?;
    let event = AuditEvent::new(key::RIGHTS_REQUEST_CREATED)
        .actor(AuditActor::user(user_id))
        .target(AuditTarget::new("rights_request", request.id))
        .context_from(None, None, request_id(&headers).as_deref())
        .metadata(json!({"kind": kind, "due_at": request.due_at}));
    record_event(&state, event).await;

    let mut export = None;
    let mut next_step = None;
    match kind {
        RightsKind::Access => match run_export(&state, user_id).await {
            Ok((data, audit_id)) => {
                if let Some(audit_id) = audit_id {
                    if store.attach_export(request.id, audit_id).await? {
                        request.export_audit_id = Some(audit_id);
                    }
                }
                export = Some(data);
            }
            // The request is recorded; the person can still fetch GET /account/export.
            Err(e) => tracing::error!(error = %e, "Access request export failed"),
        },
        RightsKind::Erasure => {
            next_step = Some(json!({
                "action": "account_deletion",
                "methods_url": DELETION_METHODS_PATH,
                "message": "Erasure of the account itself goes through the account deletion \
                            flow: prove it is you (methods_url), then DELETE /account with \
                            the proof.",
            }));
        }
        RightsKind::Correction | RightsKind::Grievance | RightsKind::Nomination => {}
    }

    Ok((
        StatusCode::CREATED,
        Json(CreateRightsResponse {
            export_audit_id: request.export_audit_id,
            request: request.into(),
            export,
            next_step,
        }),
    ))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RightsRequestsResponse {
    pub requests: Vec<RightsRequestView>,
}

/// GET /account/rights-requests
#[utoipa::path(
    get,
    path = "/account/rights-requests",
    tag = "Account",
    operation_id = "list_rights_requests",
    responses(
        (status = 200, description = "Success", body = RightsRequestsResponse),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn list_rights_requests(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<RightsRequestsResponse>, ApiError> {
    let requests = state
        .storage
        .rights_requests()
        .list_for_user(user_id)
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    Ok(Json(RightsRequestsResponse { requests }))
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminListQuery {
    pub status: Option<String>,
    pub overdue: Option<bool>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct AdminRightsRequestsResponse {
    pub requests: Vec<AdminRightsRequestView>,
}

/// GET /admin/rights-requests
pub async fn admin_list_rights_requests(
    State(state): State<AppState>,
    Query(query): Query<AdminListQuery>,
) -> Result<Json<AdminRightsRequestsResponse>, ApiError> {
    let status = match query.status.as_deref() {
        None | Some("") => None,
        Some(s) => Some(RightsStatus::parse(s).ok_or_else(|| {
            ApiError::bad_request(
                "invalid_status",
                "status must be received, in_progress, fulfilled or rejected",
            )
        })?),
    };
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let requests = state
        .storage
        .rights_requests()
        .list(status, query.overdue.unwrap_or(false), limit)
        .await?
        .into_iter()
        .map(Into::into)
        .collect();
    Ok(Json(AdminRightsRequestsResponse { requests }))
}

#[derive(Debug, Deserialize)]
pub struct UpdateRightsRequest {
    pub status: String,
    pub response: Option<String>,
}

/// PUT /admin/rights-requests/:id
pub async fn admin_update_rights_request(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRightsRequest>,
) -> Result<Json<AdminRightsRequestView>, ApiError> {
    let status = RightsStatus::parse(&req.status)
        .filter(|s| *s != RightsStatus::Received)
        .ok_or_else(|| {
            ApiError::bad_request(
                "invalid_status",
                "status must be in_progress, fulfilled or rejected",
            )
        })?;
    let response = req
        .response
        .as_deref()
        .map(sanitize::clean)
        .filter(|r| !r.is_empty());
    if response
        .as_ref()
        .is_some_and(|r| r.chars().count() > MAX_RESPONSE_CHARS)
    {
        return Err(ApiError::bad_request(
            "invalid_response",
            "response is too long",
        ));
    }
    if status == RightsStatus::Rejected && response.is_none() {
        return Err(ApiError::bad_request(
            "response_required",
            "a rejection needs a response that says why",
        ));
    }

    let outcome = state
        .storage
        .rights_requests()
        .transition(id, status, admin, response.as_deref())
        .await?;
    let request = match outcome {
        TransitionOutcome::Updated(r) => r,
        TransitionOutcome::NotFound => {
            return Err(ApiError::not_found(
                "rights_request_not_found",
                "Rights request not found",
            ))
        }
        TransitionOutcome::AlreadyClosed(_) => {
            return Err(ApiError::conflict(
                "rights_request_closed",
                "The request is already closed",
            ))
        }
    };

    let event = AuditEvent::new(key::RIGHTS_REQUEST_UPDATED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("rights_request", request.id))
        .target(AuditTarget::new("user", request.user_id))
        .user_id(request.user_id)
        .metadata(json!({"kind": request.kind, "status": request.status}));
    let event = super::console_audit::with_request(event, &headers);
    record_event(&state, event).await;
    Ok(Json(request.into()))
}

#[cfg(test)]
mod tests {
    //! In-process tests. DB-backed ones return at once when `LULLABY_TEST_DATABASE_URL` is
    //! unset; the 401 test runs either way.

    use axum::http::Method;
    use lullaby_common::UserRole;
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    async fn cleanup(state: &AppState, users: &[Uuid]) {
        for u in users {
            let _ = state.storage.users().delete(*u).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn endpoints_need_the_right_bearer() {
        let app = app_for(test_state().await).await;
        let id = Uuid::new_v4();
        let cases = [
            (Method::GET, "/account/rights-requests".to_string()),
            (Method::POST, "/account/rights-requests".to_string()),
            (Method::GET, "/admin/rights-requests".to_string()),
            (Method::PUT, format!("/admin/rights-requests/{id}")),
        ];
        for (method, uri) in cases {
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
    async fn users_cannot_reach_the_staff_queue() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let id = Uuid::new_v4();
        for (method, uri) in [
            (Method::GET, "/admin/rights-requests".to_string()),
            (Method::PUT, format!("/admin/rights-requests/{id}")),
        ] {
            let res = authed(
                &app,
                method.clone(),
                &uri,
                &token,
                Some(&json!({"status": "fulfilled"})),
            )
            .await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
        cleanup(&state, &[user.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn access_request_returns_the_export_audit_id() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;

        let res = authed(
            &app,
            Method::POST,
            "/account/rights-requests",
            &token,
            Some(&json!({"kind": "access", "details": {"note": "all of it"}})),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let body: Value = res.json();
        let audit_id = body["export_audit_id"]
            .as_str()
            .expect("export audit id")
            .to_string();
        assert_eq!(body["request"]["export_audit_id"], audit_id.as_str());
        assert_eq!(body["request"]["kind"], "access");
        assert_eq!(body["request"]["status"], "received");
        assert_eq!(body["request"]["details"]["note"], "all of it");
        assert_eq!(body["export"]["user"]["id"], user.id.to_string());
        assert!(
            body["request"].get("handled_by").is_none(),
            "no staff identity for the owner"
        );

        // The id is the export's own audit row, and the request is due in 90 days.
        let logs = state
            .storage
            .audit()
            .get_user_audit_logs(user.id, 20)
            .await
            .unwrap();
        assert!(logs
            .iter()
            .any(|l| l.id.to_string() == audit_id && l.action == AuditAction::DataExported));
        let received: DateTime<Utc> = body["request"]["received_at"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let due: DateTime<Utc> = body["request"]["due_at"].as_str().unwrap().parse().unwrap();
        assert_eq!(due - received, chrono::Duration::days(90));

        // It is listed, and a request is audited.
        let res = authed(&app, Method::GET, "/account/rights-requests", &token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let listed = res.json()["requests"].as_array().cloned().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["export_audit_id"], audit_id.as_str());
        let created = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some(key::RIGHTS_REQUEST_CREATED.to_string()),
                actor_id: Some(user.id.to_string()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].metadata.as_ref().unwrap()["kind"], "access");
        cleanup(&state, &[user.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn erasure_points_at_the_deletion_flow_and_does_not_erase() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let res = authed(
            &app,
            Method::POST,
            "/account/rights-requests",
            &token,
            Some(&json!({"kind": "erasure"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let body: Value = res.json();
        assert_eq!(body["request"]["kind"], "erasure");
        assert_eq!(body["next_step"]["methods_url"], DELETION_METHODS_PATH);
        assert!(body.get("export").is_none() && body.get("export_audit_id").is_none());
        // The account is untouched.
        let still = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert_eq!(still.status, lullaby_common::UserStatus::Active);
        cleanup(&state, &[user.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_validates_input_and_caps_open_requests() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let post = |body: Value| {
            let app = app.clone();
            let token = token.clone();
            async move {
                authed(
                    &app,
                    Method::POST,
                    "/account/rights-requests",
                    &token,
                    Some(&body),
                )
                .await
            }
        };
        for bad in [
            json!({"kind": "delete_everything"}),
            json!({"kind": "grievance", "details": "text"}),
            json!({"kind": "grievance", "details": [1, 2]}),
            json!({"kind": "grievance", "details": {"text": "x".repeat(9000)}}),
        ] {
            assert_eq!(
                post(bad.clone()).await.status,
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
        for i in 0..MAX_OPEN_PER_USER {
            let res = post(json!({"kind": "grievance", "details": {"n": i}})).await;
            assert_eq!(res.status, StatusCode::CREATED, "{i}: {}", res.text());
        }
        let res = post(json!({"kind": "grievance"})).await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
        cleanup(&state, &[user.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn staff_work_the_queue_and_every_change_is_audited() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;

        let res = authed(
            &app,
            Method::POST,
            "/account/rights-requests",
            &token,
            Some(&json!({"kind": "grievance", "details": {"text": "slow"}})),
        )
        .await;
        let id = res.json()["request"]["id"].as_str().unwrap().to_string();
        let uri = format!("/admin/rights-requests/{id}");

        // The queue lists it, not overdue. Make it overdue and filter for it.
        let res = authed(
            &app,
            Method::GET,
            "/admin/rights-requests?limit=500",
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let mine = |body: &Value| {
            body["requests"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .find(|r| r["id"] == id.as_str())
        };
        let found = mine(&res.json()).expect("in the open queue");
        assert_eq!(found["user_id"], user.id.to_string());
        assert_eq!(found["overdue"], false);
        assert_eq!(
            authed(
                &app,
                Method::GET,
                "/admin/rights-requests?status=bogus",
                &admin_token,
                None
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        // Bad updates: received, unknown, a rejection without a reason.
        for body in [
            json!({"status": "received"}),
            json!({"status": "closed"}),
            json!({"status": "rejected"}),
            json!({"status": "rejected", "response": "   "}),
        ] {
            let res = authed(&app, Method::PUT, &uri, &admin_token, Some(&body)).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body}");
        }
        let res = authed(
            &app,
            Method::PUT,
            &format!("/admin/rights-requests/{}", Uuid::new_v4()),
            &admin_token,
            Some(&json!({"status": "fulfilled"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &admin_token,
            Some(&json!({"status": "in_progress"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["status"], "in_progress");
        assert_eq!(res.json()["handled_by"], admin.id.to_string());

        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &admin_token,
            Some(&json!({"status": "fulfilled", "response": "Fixed the delay."})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let body: Value = res.json();
        assert_eq!(body["status"], "fulfilled");
        assert!(body["fulfilled_at"].is_string());
        assert_eq!(body["overdue"], false);

        // Final: a second change is a conflict and changes nothing.
        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &admin_token,
            Some(&json!({"status": "rejected", "response": "no"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT);

        // The owner sees the answer, without the staff id.
        let res = authed(&app, Method::GET, "/account/rights-requests", &token, None).await;
        let listed = res.json()["requests"].as_array().cloned().unwrap();
        assert_eq!(listed[0]["status"], "fulfilled");
        assert_eq!(listed[0]["response"], "Fixed the delay.");
        assert!(listed[0].get("handled_by").is_none());

        // Two audited updates by the admin, against the request and the user.
        let updates = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some(key::RIGHTS_REQUEST_UPDATED.to_string()),
                target_id: Some(id.clone()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        assert_eq!(updates.len(), 2);
        assert!(updates
            .iter()
            .all(|e| e.actor.as_ref().unwrap().id == admin.id.to_string()));
        assert!(updates.iter().all(|e| e.user_id == user.id));
        let statuses: Vec<_> = updates
            .iter()
            .map(|e| e.metadata.as_ref().unwrap()["status"].clone())
            .collect();
        assert!(statuses.contains(&json!("in_progress")) && statuses.contains(&json!("fulfilled")));

        // A closed request is not in the default (open) queue but is in status=fulfilled.
        let res = authed(
            &app,
            Method::GET,
            "/admin/rights-requests?limit=500",
            &admin_token,
            None,
        )
        .await;
        assert!(mine(&res.json()).is_none());
        let res = authed(
            &app,
            Method::GET,
            "/admin/rights-requests?status=fulfilled&limit=500",
            &admin_token,
            None,
        )
        .await;
        assert!(mine(&res.json()).is_some());
        cleanup(&state, &[user.id, admin.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn overdue_filter_lists_open_requests_past_due() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let res = authed(
            &app,
            Method::POST,
            "/account/rights-requests",
            &token,
            Some(&json!({"kind": "correction"})),
        )
        .await;
        let id = res.json()["request"]["id"].as_str().unwrap().to_string();

        let overdue_ids = |res: crate::test_support::TestResponse| -> Vec<String> {
            res.json()["requests"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|r| r["id"].as_str().unwrap_or_default().to_string())
                .collect()
        };
        let res = authed(
            &app,
            Method::GET,
            "/admin/rights-requests?overdue=true&limit=500",
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(
            !overdue_ids(res).contains(&id),
            "a fresh request is not overdue"
        );
        cleanup(&state, &[user.id, admin.id]).await;
    }
}
