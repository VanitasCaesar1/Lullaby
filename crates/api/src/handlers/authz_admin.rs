//! The OpenFGA mirror for staff: how full the queue is, putting a failed key back after the
//! cause is fixed, and reconciles. Every route answers whether or not the mirror is configured;
//! the console hides its page when `configured` is false.
//!
//! - `GET  /admin/authz/outbox`: `{configured, writer_enabled, reconcile_apply, pending,
//!   processing, failed, reconcile, failed_rows}`. `configured`: an `[openfga]` section is set;
//!   `writer_enabled`: its `write` is on (the queue fills and the worker writes);
//!   `failed_rows` is the newest 50 failed rows (id, kind, ids, attempts, last_error);
//!   `reconcile` is `{last, last_unclean_at, first_run_at}` from `authz_reconcile_runs`.
//! - `POST /admin/authz/outbox/:id/retry`: a failed row goes back to pending (204), 404 when
//!   it is not failed or a newer pending row for the same key exists. Audited.
//! - `POST /admin/authz/reconcile`: start a reconcile now (202, `{"mode": ...}`); the result lands
//!   in `reconcile.last`. Body `{"dry_run": true}` (or none): with `dry_run` it reads OpenFGA
//!   with the configured connection, needs no writer, and never writes or queues anything
//!   (`mode` `dry_run`). Without it, the writer's own reconcile: 409 `writer_disabled` without
//!   `write = true`; it queues drifted keys only with `reconcile_apply = true` (`mode` `apply`,
//!   else `report`). 409 `openfga_not_configured` without an `[openfga]` section, and 409 while
//!   a reconcile this process started still runs. Step-up `AuthzRepair` either way. Audited.
//! - `GET /admin/authz/reconcile/runs/:id` (`latest` for the newest): one run's counts, what each
//!   relation would gain and lose over every drifted key (`groups`, e.g. `role#assignee`: would
//!   delete 37) and the stored tuples of the first 500 drifted keys (`detail`).

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
#[cfg(feature = "openfga")]
use std::sync::atomic::{AtomicBool, Ordering};

use lullaby_common::audit::{AuditActor, AuditEvent, AuditTarget};
use lullaby_storage::authz_outbox::{
    DriftRecord, FailedOutboxRow, ReconcileRun, ReconcileSummary, DRIFT_DETAIL_KEY_CAP,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

const AUDIT_REQUEUED: &str = "Admin.AuthzOutbox.Requeued";
#[cfg(feature = "openfga")]
const AUDIT_RECONCILE: &str = "Admin.AuthzReconcile.Requested";

/// One admin-started reconcile per process at a time.
#[cfg(feature = "openfga")]
static RECONCILE_RUNNING: AtomicBool = AtomicBool::new(false);

/// Clears `RECONCILE_RUNNING` when the run ends, however it ends.
#[cfg(feature = "openfga")]
struct RunningGuard;

#[cfg(feature = "openfga")]
impl Drop for RunningGuard {
    fn drop(&mut self) {
        RECONCILE_RUNNING.store(false, Ordering::Release);
    }
}

#[derive(Debug, Serialize)]
pub struct OutboxStatus {
    /// Whether this server has an OpenFGA mirror configured (`[openfga]`). False: nothing is
    /// mirrored and the rest of this status is empty.
    pub configured: bool,
    pub pending: i64,
    pub processing: i64,
    pub failed: i64,
    /// Whether this process writes to OpenFGA (`[openfga] write = true`).
    pub writer_enabled: bool,
    /// Whether the reconcile queues the drift it finds (`reconcile_apply = true`); off means
    /// every run only reports.
    pub reconcile_apply: bool,
    pub reconcile: ReconcileSummary,
    /// The newest failed rows (at most `FAILED_ROWS_CAP`; `failed` is the total), each one a
    /// candidate for the retry route.
    pub failed_rows: Vec<FailedOutboxRow>,
}

/// GET /admin/authz/outbox
pub async fn outbox_status(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<OutboxStatus>, ApiError> {
    let counts = state.storage.authz_outbox().counts().await?;
    let reconcile = state.storage.authz_outbox().reconcile_summary().await?;
    let failed_rows = state.storage.authz_outbox().failed_rows().await?;
    let settings = state.openfga.as_deref();
    Ok(Json(OutboxStatus {
        configured: settings.is_some(),
        pending: counts.pending,
        processing: counts.processing,
        failed: counts.failed,
        writer_enabled: settings.is_some_and(|s| s.write),
        reconcile_apply: settings.is_some_and(|s| s.write && s.reconcile_apply),
        reconcile,
        failed_rows,
    }))
}

/// POST /admin/authz/outbox/:id/retry
pub async fn retry_outbox_row(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    if !state.storage.authz_outbox().requeue_failed(id).await? {
        return Err(ApiError::from_code(
            ErrorCode::OutboxRowNotFailed,
            "No failed outbox row with that id",
        ));
    }
    let event = AuditEvent::new(AUDIT_REQUEUED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("authz_outbox", id));
    let event = super::console_audit::with_request(event, &headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, key = AUDIT_REQUEUED, "Failed to audit outbox requeue");
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconcileRequest {
    /// Read OpenFGA and report; write and queue nothing, whether or not the writer is on.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Serialize)]
pub struct ReconcileStarted {
    /// `dry_run`, `report` or `apply`.
    pub mode: &'static str,
}

/// POST /admin/authz/reconcile
pub async fn start_reconcile(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<ReconcileStarted>), ApiError> {
    let request: ReconcileRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ReconcileRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| {
            ApiError::from_code(
                ErrorCode::InvalidBody,
                "Body must be {\"dry_run\": true|false}",
            )
        })?
    };
    let Some(settings) = state.openfga.clone() else {
        return Err(ApiError::from_code(
            ErrorCode::OpenfgaNotConfigured,
            "OpenFGA is not configured on this server ([openfga])",
        ));
    };
    if !request.dry_run && !settings.write {
        return Err(ApiError::from_code(
            ErrorCode::WriterDisabled,
            "The OpenFGA mirror does not write ([openfga] write = false)",
        ));
    }
    start(&state, admin, &headers, &settings, request.dry_run).await
}

/// Start the reconcile in the background, one at a time per process.
#[cfg(feature = "openfga")]
async fn start(
    state: &AppState,
    admin: Uuid,
    headers: &HeaderMap,
    settings: &lullaby_common::openfga::OpenFgaSettings,
    dry_run: bool,
) -> Result<(StatusCode, Json<ReconcileStarted>), ApiError> {
    use crate::authz_sync::{run_reconcile, FgaWriter};
    let (fga, mode) = if dry_run {
        (FgaWriter::read_only(settings), "dry_run")
    } else {
        let fga = FgaWriter::new(settings);
        let mode = if fga.applies_reconcile() {
            "apply"
        } else {
            "report"
        };
        (fga, mode)
    };
    if RECONCILE_RUNNING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(ApiError::from_code(
            ErrorCode::ReconcileRunning,
            "A reconcile is already running",
        ));
    }
    let guard = RunningGuard;
    let event = AuditEvent::new(AUDIT_RECONCILE)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("authz_reconcile", mode));
    let event = super::console_audit::with_request(event, headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, key = AUDIT_RECONCILE, "Failed to audit reconcile request");
    }
    let storage = state.storage.clone();
    let apply = fga.applies_reconcile();
    tokio::spawn(async move {
        let _guard = guard;
        run_reconcile(&storage, &fga, "admin", apply).await;
    });
    Ok((StatusCode::ACCEPTED, Json(ReconcileStarted { mode })))
}

/// A build without the mirror never has settings (the boot refuses `[openfga]`); answer as if
/// it were not configured.
#[cfg(not(feature = "openfga"))]
async fn start(
    _state: &AppState,
    _admin: Uuid,
    _headers: &HeaderMap,
    _settings: &lullaby_common::openfga::OpenFgaSettings,
    _dry_run: bool,
) -> Result<(StatusCode, Json<ReconcileStarted>), ApiError> {
    Err(ApiError::from_code(
        ErrorCode::OpenfgaNotConfigured,
        "This build has no OpenFGA support (cargo feature `openfga`)",
    ))
}

/// What one relation would gain and lose across a run's drifted keys.
#[derive(Debug, Serialize)]
pub struct RelationGroup {
    /// `organization#owner`, `role#assignee`.
    pub relation: String,
    pub would_write: u64,
    pub would_delete: u64,
}

#[derive(Debug, Serialize)]
pub struct DriftDetail {
    /// Most drifted keys whose tuples are stored.
    pub key_cap: usize,
    /// Whether the run drifted on more keys than are stored; `groups` still count every key.
    pub truncated: bool,
    pub tuples: Vec<DriftRecord>,
}

#[derive(Debug, Serialize)]
pub struct ReconcileRunReport {
    pub run: ReconcileRun,
    /// Largest deletes first: what applying would remove.
    pub groups: Vec<RelationGroup>,
    pub detail: DriftDetail,
}

/// GET /admin/authz/reconcile/runs/:id (`latest` for the newest run)
pub async fn reconcile_run(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Path(id): Path<String>,
) -> Result<Json<ReconcileRunReport>, ApiError> {
    let store = state.storage.authz_outbox();
    let not_found =
        || ApiError::from_code(ErrorCode::ReconcileRunNotFound, "No such reconcile run");
    let id = if id == "latest" {
        store
            .latest_reconcile_run_id()
            .await?
            .ok_or_else(not_found)?
    } else {
        id.parse::<i64>().map_err(|_| not_found())?
    };
    let found = store.reconcile_run(id).await?.ok_or_else(not_found)?;
    let mut groups: Vec<RelationGroup> = found
        .by_relation
        .into_iter()
        .map(|(relation, c)| RelationGroup {
            relation,
            would_write: c.write,
            would_delete: c.delete,
        })
        .collect();
    groups.sort_by(|a, b| {
        b.would_delete
            .cmp(&a.would_delete)
            .then(b.would_write.cmp(&a.would_write))
            .then(a.relation.cmp(&b.relation))
    });
    let truncated =
        usize::try_from(found.run.keys_drifted).unwrap_or(usize::MAX) > DRIFT_DETAIL_KEY_CAP;
    Ok(Json(ReconcileRunReport {
        run: found.run,
        groups,
        detail: DriftDetail {
            key_cap: DRIFT_DETAIL_KEY_CAP,
            truncated,
            tuples: found.detail,
        },
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use lullaby_common::UserRole;

    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    /// Needs the test database. The test state has no `[openfga]`: the status says so, and a
    /// reconcile is refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn status_says_unconfigured_and_a_reconcile_needs_the_mirror() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;

        let res = authed(&app, Method::GET, "/admin/authz/outbox", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["configured"], false);
        assert_eq!(body["writer_enabled"], false);
        assert_eq!(body["reconcile_apply"], false);
        for k in ["last", "last_unclean_at", "first_run_at"] {
            assert!(body["reconcile"].get(k).is_some(), "reconcile.{k}: {body}");
        }
        assert!(body["failed_rows"].is_array(), "failed_rows: {body}");

        let res = authed(&app, Method::POST, "/admin/authz/reconcile", &token, None).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        assert_eq!(res.json()["error"], "openfga_not_configured");
        assert_eq!(
            res.json()["message"],
            "OpenFGA is not configured on this server ([openfga])"
        );

        // A failed row is listed with its error.
        let store = state.storage.authz_outbox();
        store
            .enqueue_keys(&[lullaby_storage::authz_outbox::DirtyKey::GlobalRoles {
                user_id: admin.id,
            }])
            .await
            .expect("enqueue");
        let rows = store.rows_for_user(admin.id).await.expect("rows");
        let id = rows.iter().map(|r| r.0).max().expect("a row for the user");
        store
            .mark_failed(id, "openfga unreachable")
            .await
            .expect("fail");
        let res = authed(&app, Method::GET, "/admin/authz/outbox", &token, None).await;
        let listed = res.json()["failed_rows"].clone();
        let row = listed
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == id))
            .unwrap_or_else(|| panic!("failed row {id} not listed: {listed}"));
        assert_eq!(row["kind"], "global_roles");
        assert_eq!(row["user_id"], admin.id.to_string());
        assert_eq!(row["last_error"], "openfga unreachable");

        let (person, person_token) = user_with_token(&state, UserRole::User).await;
        let res = authed(
            &app,
            Method::POST,
            "/admin/authz/reconcile",
            &person_token,
            None,
        )
        .await;
        assert!(res.status.is_client_error(), "{}", res.status);
        assert_ne!(res.status, StatusCode::CONFLICT);

        let _ = state.storage.users().delete(admin.id).await;
        let _ = state.storage.users().delete(person.id).await;
    }
}
