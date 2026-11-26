//! Retention schedule and erasure jobs (Phase 5, migration 034). Four routes under `/admin`,
//! all behind the admin middleware; none is public.
//!
//! - `GET  /admin/retention`: every policy (`data_class`, `retain_days`, `legal_basis`, `notes`,
//!   `updated_at`, `updated_by`, `minimum_days`) and the one-year floor.
//! - `PUT  /admin/retention/:class`: body `{retain_days, legal_basis?, notes?}`. 0 keeps the
//!   class forever. `audit_log` and `login_history` cannot be set to 1..364 days (400): DPDP
//!   Rules 2025 Rule 8(3). `legal_basis` and `notes` keep their stored value when omitted;
//!   `legal_basis` is required for a class with no row. Audited as `Retention.Updated`.
//! - `GET  /admin/erasure-jobs?status=pending|executed|cancelled&limit&offset`: jobs, newest
//!   first, with the proof of an executed one.
//! - `POST /admin/erasure-jobs/:id/cancel`: body `{reason?}`. 404 for an unknown job, 409 for
//!   one already executed or cancelled. Audited as `Retention.Erasure.Cancelled`.
//!
//! The retention worker (`run_retention_cycle`, started from `main`) also lives here: it reads
//! the schedule from the store, prunes each class, and runs the inactive-account erasure with
//! its 48-hour notice.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use treato_auth_core::EmailService;
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use treato_common::config::RetentionConfig;
use treato_common::EmailTemplate;
use treato_storage::erasure::{self, ErasureJob, ExecuteOutcome, JobStatus};
use treato_storage::retention::{
    self, class, RetentionPolicy, RetentionSchedule, MIN_LOG_RETENTION_DAYS,
};
use treato_storage::Storage;
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 200;
const MAX_REASON_LEN: usize = 200;

// ---------------------------------------------------------------------------------------------
// Admin endpoints
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct PolicyView {
    #[serde(flatten)]
    pub policy: RetentionPolicy,
    /// The smallest non-zero value this class accepts (Rule 8(3)); `null` when there is none.
    pub minimum_days: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct RetentionResponse {
    pub policies: Vec<PolicyView>,
    pub min_log_retention_days: u32,
}

fn view(policy: RetentionPolicy) -> PolicyView {
    let minimum_days = retention::is_guarded(&policy.data_class).then_some(MIN_LOG_RETENTION_DAYS);
    PolicyView {
        policy,
        minimum_days,
    }
}

/// GET /admin/retention
pub async fn list_retention(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<RetentionResponse>, ApiError> {
    let policies = state.storage.retention().get_all().await?;
    Ok(Json(RetentionResponse {
        policies: policies.into_iter().map(view).collect(),
        min_log_retention_days: MIN_LOG_RETENTION_DAYS,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SetRetentionRequest {
    pub retain_days: i64,
    #[serde(default)]
    pub legal_basis: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// PUT /admin/retention/:class
pub async fn set_retention(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(data_class): Path<String>,
    Json(req): Json<SetRetentionRequest>,
) -> Result<Json<PolicyView>, ApiError> {
    if !class::ALL.contains(&data_class.as_str()) {
        return Err(ApiError::not_found(
            "unknown_data_class",
            "No such data class",
        ));
    }
    let store = state.storage.retention();
    let before = store.get(&data_class).await?;
    let legal_basis = match (req.legal_basis.as_deref(), &before) {
        (Some(basis), _) => basis.to_string(),
        (None, Some(existing)) => existing.legal_basis.clone(),
        (None, None) => {
            return Err(ApiError::bad_request(
                "validation_failed",
                "legal_basis is required for a class with no policy yet",
            ))
        }
    };
    let notes = match (&req.notes, &before) {
        (Some(n), _) => Some(n.clone()),
        (None, Some(existing)) => existing.notes.clone(),
        (None, None) => None,
    };
    let policy = store
        .set(
            &data_class,
            req.retain_days,
            &legal_basis,
            notes.as_deref(),
            Some(admin),
        )
        .await?;

    let event = AuditEvent::new(key::RETENTION_UPDATED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("retention_policy", &data_class))
        .metadata(json!({
            "data_class": data_class,
            "before_days": before.as_ref().map(|b| b.retain_days),
            "after_days": policy.retain_days,
            "legal_basis": policy.legal_basis,
        }));
    let event = super::console_audit::with_request(event, &headers);
    record(&state.storage, &event).await;
    Ok(Json(view(policy)))
}

#[derive(Debug, Deserialize)]
pub struct ListJobsQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct JobView {
    #[serde(flatten)]
    pub job: ErasureJob,
    pub status: JobStatus,
}

#[derive(Debug, Serialize)]
pub struct JobsResponse {
    pub jobs: Vec<JobView>,
    pub limit: i64,
    pub offset: i64,
}

fn job_view(job: ErasureJob) -> JobView {
    let status = job.status();
    JobView { job, status }
}

/// GET /admin/erasure-jobs
pub async fn list_erasure_jobs(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(q): Query<ListJobsQuery>,
) -> Result<Json<JobsResponse>, ApiError> {
    let status = match q.status.as_deref() {
        None | Some("") => None,
        Some(s) => Some(JobStatus::parse(s).ok_or_else(|| {
            ApiError::bad_request(
                "validation_failed",
                "status must be pending, executed or cancelled",
            )
        })?),
    };
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let offset = q.offset.unwrap_or(0).max(0);
    let jobs = state.storage.erasure().list(status, limit, offset).await?;
    Ok(Json(JobsResponse {
        jobs: jobs.into_iter().map(job_view).collect(),
        limit,
        offset,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct CancelJobRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// POST /admin/erasure-jobs/:id/cancel
pub async fn cancel_erasure_job(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<CancelJobRequest>>,
) -> Result<Json<JobView>, ApiError> {
    let reason = body
        .and_then(|Json(b)| b.reason)
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty());
    if reason.as_ref().is_some_and(|r| r.len() > MAX_REASON_LEN) {
        return Err(ApiError::bad_request(
            "validation_failed",
            format!("reason is at most {MAX_REASON_LEN} characters"),
        ));
    }
    let store = state.storage.erasure();
    let existing = store
        .get(id)
        .await?
        .ok_or_else(|| ApiError::not_found("job_not_found", "No such erasure job"))?;
    if existing.status() != JobStatus::Pending {
        return Err(ApiError::conflict(
            "job_not_pending",
            "The erasure job is already executed or cancelled",
        ));
    }
    let reason = reason.unwrap_or_else(|| "admin".to_string());
    let job = store
        .cancel_job(id, &reason)
        .await?
        // Executed or cancelled between the read and the update.
        .ok_or_else(|| {
            ApiError::conflict(
                "job_not_pending",
                "The erasure job is already executed or cancelled",
            )
        })?;

    let event = AuditEvent::new(key::RETENTION_ERASURE_CANCELLED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("erasure_job", job.id))
        .target(AuditTarget::new("user", job.user_id))
        .metadata(json!({ "erasure_job_id": job.id, "reason": reason }));
    let event = super::console_audit::with_request(event, &headers);
    record(&state.storage, &event).await;
    Ok(Json(job_view(job)))
}

/// Cancel recorded by the auth middleware when the person was active.
pub async fn record_activity_cancel(storage: &Storage, user_id: Uuid, job_ids: &[Uuid]) {
    for job_id in job_ids {
        let event = AuditEvent::new(key::RETENTION_ERASURE_CANCELLED)
            .actor(AuditActor::user(user_id))
            .target(AuditTarget::new("erasure_job", job_id))
            .target(AuditTarget::new("user", user_id))
            .metadata(json!({ "erasure_job_id": job_id, "reason": "user_activity" }));
        record(storage, &event).await;
    }
}

async fn record(storage: &Storage, event: &AuditEvent) {
    if let Err(e) = storage.audit().record_event(event).await {
        tracing::error!(error = %e, key = %event.key, "Failed to write audit event");
    }
}

// ---------------------------------------------------------------------------------------------
// Retention worker
// ---------------------------------------------------------------------------------------------

/// Rows handled per erasure step and run; the rest wait for the next run.
const ERASURE_BATCH: i64 = 200;
/// A notice that cannot be sent for this long cancels its job (the address does not work).
const NOTICE_GIVE_UP_DAYS: i64 = 7;
const PRUNE_BATCH: i64 = 5_000;

/// What one worker run did, per class, for the log line at its end.
#[derive(Debug, Default)]
pub struct CycleReport {
    pub counts: Vec<(&'static str, u64)>,
}

impl CycleReport {
    fn add(&mut self, class: &'static str, n: u64) {
        if n > 0 {
            tracing::info!(class, deleted = n, "Retention: pruned class");
        }
        self.counts.push((class, n));
    }
}

/// One run of the retention worker. Reads the schedule from the store (the config is the
/// fallback), prunes every class and logs the count per class, then runs the inactive-account
/// erasure. A failing step is logged and the run goes on: one broken table must not stop the
/// others. Never logs an email address, phone number or name.
pub async fn run_retention_cycle(
    storage: &Storage,
    email: &EmailService,
    retention_config: &RetentionConfig,
    base_url: &str,
) -> CycleReport {
    let now = Utc::now();
    let mut report = CycleReport::default();
    let schedule = match storage.retention().schedule(retention_config).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "Retention: cannot read the schedule; run skipped");
            return report;
        }
    };

    // Short-lived state.
    if let Some(cutoff) = RetentionSchedule::cutoff(now, schedule.temp_data) {
        let n = step(
            "temp_data",
            storage.sessions().cleanup_expired_temp(cutoff.timestamp()),
        )
        .await;
        report.add(class::TEMP_DATA, n as u64);
    }
    if let Some(cutoff) = RetentionSchedule::cutoff(now, schedule.expired_sessions) {
        let n = step(
            "expired_sessions",
            storage
                .sessions()
                .cleanup_expired_sessions(cutoff.timestamp()),
        )
        .await;
        report.add(class::EXPIRED_SESSIONS, n as u64);
        // The IdP-session rows (single logout) have the expiry of the longest session a sign-in
        // can have made, so the same cutoff never removes one a live session still needs.
        let n = step(
            "sso_idp_sessions",
            storage.sso_idp_sessions().cleanup_expired(cutoff),
        )
        .await;
        report.add(class::EXPIRED_SESSIONS, n);
        let n = step("expired_tokens", storage.tokens().cleanup_expired(cutoff)).await;
        report.add("expired_tokens", n as u64);
    }

    // Logs: never below one year (the schedule already enforces it).
    if let Some(cutoff) = RetentionSchedule::cutoff(now, schedule.audit_log) {
        let n = step("audit_log", storage.audit().cleanup_old_audit_logs(cutoff)).await;
        report.add(class::AUDIT_LOG, n as u64);
    }
    if let Some(cutoff) = RetentionSchedule::cutoff(now, schedule.login_history) {
        let n = step(
            "login_history",
            storage.audit().cleanup_old_login_attempts(cutoff),
        )
        .await;
        report.add(class::LOGIN_HISTORY, n as u64);
    }

    if let Some(cutoff) = RetentionSchedule::cutoff(now, schedule.webhook_deliveries) {
        let mut pruned: u64 = 0;
        loop {
            match storage
                .webhooks()
                .prune_deliveries(cutoff, PRUNE_BATCH)
                .await
            {
                Ok(n) => {
                    pruned += n;
                    if n < PRUNE_BATCH as u64 {
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "Retention: failed to prune webhook deliveries");
                    break;
                }
            }
        }
        report.add(class::WEBHOOK_DELIVERIES, pruned);
    }

    if schedule.one_time_tokens > 0 {
        let n = step(
            "one_time_tokens",
            storage
                .retention()
                .purge_one_time_tokens(schedule.one_time_tokens),
        )
        .await;
        report.add(class::ONE_TIME_TOKENS, n);
    }

    // Expired by their own expiry time, not by a retention class.
    let n = step("auth_codes", storage.codes().cleanup_expired()).await;
    report.add("auth_codes", n as u64);
    let n = step("device_codes", storage.device_codes().cleanup_expired()).await;
    report.add("device_codes", n as u64);
    let n = step("verifications", storage.verification().cleanup_expired()).await;
    report.add("verifications", n as u64);
    // Claim tickets of placeholder identities, a day after they expired.
    let n = step(
        "identity_claim_tickets",
        storage.placeholders().cleanup_expired_tickets(),
    )
    .await;
    report.add("identity_claim_tickets", n);
    // Deletion OTP metadata is kept only through its 15-minute idempotency window.
    let n = step(
        "deletion_otp_challenges",
        storage.account_deletion().cleanup_expired_otp_challenges(),
    )
    .await;
    report.add("deletion_otp_challenges", n as u64);

    run_erasure(storage, email, &schedule, base_url, now, &mut report).await;

    tracing::info!(counts = ?report.counts, "Retention: run complete");
    report
}

/// Await a cleanup, log a failure, and count 0 for it.
async fn step<T>(
    name: &'static str,
    work: impl std::future::Future<Output = treato_common::Result<T>>,
) -> T
where
    T: Default,
{
    match work.await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!(step = name, error = %e, "Retention: step failed");
            T::default()
        }
    }
}

/// Notice, schedule and execute inactive-account erasures; prune old tombstones.
async fn run_erasure(
    storage: &Storage,
    email: &EmailService,
    schedule: &RetentionSchedule,
    base_url: &str,
    now: DateTime<Utc>,
    report: &mut CycleReport,
) {
    let store = storage.erasure();
    if schedule.inactive_accounts > 0 {
        if !email.is_enabled() {
            // Without email there is no notice, and without notice there is no erasure.
            tracing::warn!("Retention: email is not configured; inactive-account erasure skipped");
        } else {
            retry_unsent_notices(storage, email, base_url, now).await;
            let scheduled = schedule_inactive(storage, email, schedule, base_url, now).await;
            report.add("erasure_jobs_scheduled", scheduled);
            let executed = execute_due(storage, now).await;
            report.add("accounts_erased", executed);
        }
    }

    if let Some(cutoff) = RetentionSchedule::cutoff(now, schedule.deleted_account_tombstone) {
        match store.purge_tombstones(cutoff, ERASURE_BATCH).await {
            Ok((purged, blocked)) => {
                if blocked > 0 {
                    tracing::warn!(blocked, "Retention: tombstones still referenced; kept");
                }
                report.add(class::DELETED_ACCOUNT_TOMBSTONE, purged);
            }
            Err(e) => tracing::error!(error = %e, "Retention: failed to purge tombstones"),
        }
    }
}

/// Find inactive accounts, open a job for each and send the notice.
async fn schedule_inactive(
    storage: &Storage,
    email: &EmailService,
    schedule: &RetentionSchedule,
    base_url: &str,
    now: DateTime<Utc>,
) -> u64 {
    let Some(cutoff) = erasure::inactive_cutoff(now, schedule.inactive_accounts) else {
        return 0;
    };
    let store = storage.erasure();
    match store.count_unreachable(cutoff).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            unreachable = n,
            "Retention: inactive accounts with no verified email were not scheduled"
        ),
        Err(e) => tracing::error!(error = %e, "Retention: failed to count unreachable accounts"),
    }
    let candidates = match store.inactive_candidates(cutoff, ERASURE_BATCH).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "Retention: failed to list inactive accounts");
            return 0;
        }
    };
    let selection = erasure::select_inactive(&candidates, now, schedule.inactive_accounts);
    let mut scheduled = 0;
    for candidate in selection.notify {
        let job = match store.create_job(candidate.user_id, now).await {
            Ok(Some(job)) => job,
            Ok(None) => continue,
            Err(e) => {
                tracing::error!(error = %e, user_id = %candidate.user_id, "Retention: failed to open erasure job");
                continue;
            }
        };
        scheduled += 1;
        let event = AuditEvent::new(key::RETENTION_ERASURE_SCHEDULED)
            .actor(AuditActor::system("retention-worker"))
            .target(AuditTarget::new("erasure_job", job.id))
            .target(AuditTarget::new("user", job.user_id))
            .metadata(json!({
                "erasure_job_id": job.id,
                "scheduled_for": job.scheduled_for,
            }));
        record(storage, &event).await;
        send_notice(
            storage,
            email,
            base_url,
            &job,
            &candidate.email,
            candidate.name.as_deref(),
            job.scheduled_for,
            now,
        )
        .await;
    }
    scheduled
}

/// Jobs whose notice failed earlier: send again, or give up after a week.
async fn retry_unsent_notices(
    storage: &Storage,
    email: &EmailService,
    base_url: &str,
    now: DateTime<Utc>,
) {
    let store = storage.erasure();
    let jobs = match store.unnotified_jobs(ERASURE_BATCH).await {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "Retention: failed to list unsent notices");
            return;
        }
    };
    for job in jobs {
        let reason = if now - job.created_at > chrono::Duration::days(NOTICE_GIVE_UP_DAYS) {
            Some("notice_undeliverable")
        } else {
            None
        };
        let user = storage.users().get(job.user_id).await;
        let reachable = match &user {
            Ok(Some(u)) => u.email_verified && u.status == treato_common::UserStatus::Active,
            _ => false,
        };
        if reason.is_some() || (user.is_ok() && !reachable) {
            let reason = reason.unwrap_or("no_verified_email");
            if let Err(e) = store.cancel_job(job.id, reason).await {
                tracing::error!(error = %e, erasure_job_id = %job.id, "Retention: failed to cancel erasure job");
            }
            continue;
        }
        let Ok(Some(user)) = user else { continue };
        // The notice is sent now, so the earliest erasure is 48 hours from now.
        let earliest = job
            .scheduled_for
            .max(now + chrono::Duration::hours(erasure::NOTICE_HOURS));
        send_notice(
            storage,
            email,
            base_url,
            &job,
            &user.email,
            user.name.as_deref(),
            earliest,
            now,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_notice(
    storage: &Storage,
    email: &EmailService,
    base_url: &str,
    job: &ErasureJob,
    to: &str,
    name: Option<&str>,
    erased_on: DateTime<Utc>,
    now: DateTime<Utc>,
) {
    let template = EmailTemplate::ErasureNotice {
        user_name: name.map(str::to_string),
        scheduled_for: erased_on.format("%d %B %Y, %H:%M UTC").to_string(),
        cancel_hint: format!(
            "Sign in at {} or contact Treato support to keep your account.",
            base_url.trim_end_matches('/')
        ),
    };
    if let Err(e) = email.send(to, name, template).await {
        tracing::error!(error = %e, erasure_job_id = %job.id, "Retention: erasure notice not sent; will retry");
        return;
    }
    if let Err(e) = storage.erasure().mark_notified(job.id, now).await {
        tracing::error!(error = %e, erasure_job_id = %job.id, "Retention: failed to record the notice");
    }
}

/// Execute jobs whose notice period is over. Returns how many accounts were erased.
async fn execute_due(storage: &Storage, now: DateTime<Utc>) -> u64 {
    let store = storage.erasure();
    let jobs = match store.due_jobs(now, ERASURE_BATCH).await {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "Retention: failed to list due erasure jobs");
            return 0;
        }
    };
    let mut erased = 0;
    for job in jobs {
        match store.execute(job.id, now).await {
            Ok(ExecuteOutcome::Executed { proof }) => {
                erased += 1;
                let event = AuditEvent::new(key::USER_DELETED)
                    .actor(AuditActor::system("retention-worker"))
                    .target(AuditTarget::new("user", job.user_id))
                    .metadata(json!({
                        "reason": "inactivity",
                        "erasure_job_id": job.id,
                        "proof_hash": proof.get("hash"),
                    }));
                record(storage, &event).await;
            }
            Ok(ExecuteOutcome::Cancelled { reason }) => {
                tracing::info!(erasure_job_id = %job.id, reason, "Retention: erasure cancelled at execution");
                let event = AuditEvent::new(key::RETENTION_ERASURE_CANCELLED)
                    .actor(AuditActor::system("retention-worker"))
                    .target(AuditTarget::new("erasure_job", job.id))
                    .target(AuditTarget::new("user", job.user_id))
                    .metadata(json!({ "erasure_job_id": job.id, "reason": reason }));
                record(storage, &event).await;
            }
            Ok(ExecuteOutcome::NotDue | ExecuteOutcome::Finished) => {}
            Err(e) => {
                tracing::error!(error = %e, erasure_job_id = %job.id, "Retention: erasure failed; will retry")
            }
        }
    }
    erased
}

/// The retention steps of migrations 036, 043 and 087, run after each `run_retention_cycle`: null old
/// merge snapshots (`merge_snapshots`), delete closed invitations (`invitations`), old Health OTP
/// challenges (`otp_challenges`), expired idempotency keys (`idempotency_keys`), closed recovery
/// attempts (`recovery_attempts`) stale sign-in addresses (`known_ips`) and the contact addresses of ended setup links
/// (`setup_links`, scrubbed, the row kept). A class set to 0 is kept forever. A failing step is logged and
/// the next one still runs. Logs counts only, never the data.
pub async fn run_contact_data_retention(
    storage: &Storage,
    config: &treato_common::config::RetentionConfig,
) {
    use treato_storage::retention::class;
    let schedule = match storage.retention().schedule(config).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "Retention: cannot read the schedule; contact-data steps skipped");
            return;
        }
    };
    let now = chrono::Utc::now();
    let cutoff = |days| treato_storage::RetentionSchedule::cutoff(now, days);
    let report = |class: &str, result: treato_common::Result<u64>| match result {
        Ok(0) => {}
        Ok(n) => tracing::info!(class, deleted = n, "Retention: pruned class"),
        Err(e) => tracing::error!(class, error = %e, "Retention: step failed"),
    };
    if let Some(c) = cutoff(schedule.merge_snapshots) {
        report(
            class::MERGE_SNAPSHOTS,
            storage.merges().null_snapshots_older_than(c).await,
        );
    }
    if let Some(c) = cutoff(schedule.invitations) {
        report(
            class::INVITATIONS,
            storage.organizations().purge_closed_invitations(c).await,
        );
    }
    if let Some(c) = cutoff(schedule.otp_challenges) {
        report(
            class::OTP_CHALLENGES,
            storage.health().purge_otp_challenges(c).await,
        );
    }
    let retention = storage.retention();
    if let Some(c) = cutoff(schedule.idempotency_keys) {
        report(
            class::IDEMPOTENCY_KEYS,
            retention.purge_idempotency_keys(c).await,
        );
    }
    if let Some(c) = cutoff(schedule.recovery_attempts) {
        report(
            class::RECOVERY_ATTEMPTS,
            retention.purge_recovery_attempts(c).await,
        );
    }
    if let Some(c) = cutoff(schedule.known_ips) {
        report(class::KNOWN_IPS, retention.purge_known_ips(c).await);
    }
    if let Some(c) = cutoff(schedule.setup_links) {
        report(
            class::SETUP_LINKS,
            retention.purge_setup_link_contacts(c).await,
        );
    }
    if let Some(c) = cutoff(schedule.scim_deleted_resources) {
        report(
            class::SCIM_DELETED_RESOURCES,
            retention.purge_scim_deleted_resources(c).await,
        );
    }
    if let Some(c) = cutoff(schedule.scim_request_errors) {
        report(
            class::SCIM_REQUEST_ERRORS,
            retention.purge_scim_request_errors(c).await,
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Admin endpoint tests. The 401 test runs without a database; the others return at once
    //! when `TREATO_TEST_DATABASE_URL` is unset. Policies are one global table, so every test
    //! that changes one holds `POLICY_LOCK` and puts the value back before it releases it.

    use axum::http::{Method, StatusCode};
    use serde_json::json;
    use treato_common::UserRole;
    use uuid::Uuid;

    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    pub(crate) static POLICY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test(flavor = "multi_thread")]
    async fn routes_need_a_bearer() {
        let app = app_for(test_state().await).await;
        let job = Uuid::new_v4();
        for (method, uri) in [
            (Method::GET, "/admin/retention".to_string()),
            (Method::PUT, "/admin/retention/temp_data".to_string()),
            (Method::GET, "/admin/erasure-jobs".to_string()),
            (Method::POST, format!("/admin/erasure-jobs/{job}/cancel")),
        ] {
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
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (_plain, token) = user_with_token(&state, UserRole::User).await;
        let job = Uuid::new_v4();
        for (method, uri, body) in [
            (Method::GET, "/admin/retention".to_string(), None),
            (
                Method::PUT,
                "/admin/retention/temp_data".to_string(),
                Some(json!({ "retain_days": 2 })),
            ),
            (Method::GET, "/admin/erasure-jobs".to_string(), None),
            (
                Method::POST,
                format!("/admin/erasure-jobs/{job}/cancel"),
                None,
            ),
        ] {
            let res = authed(&app, method.clone(), &uri, &token, body.as_ref()).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_lists_seeded_policies_and_the_guard_returns_400() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _lock = POLICY_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;

        let res = authed(&app, Method::GET, "/admin/retention", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["min_log_retention_days"], 365);
        let policies = body["policies"].as_array().unwrap();
        let find = |c: &str| {
            policies
                .iter()
                .find(|p| p["data_class"] == c)
                .unwrap_or_else(|| panic!("class {c} missing"))
        };
        assert!(find("login_history")["retain_days"].as_i64().unwrap() >= 365);
        assert_eq!(find("audit_log")["minimum_days"], 365);
        assert!(find("temp_data")["minimum_days"].is_null());
        assert_eq!(
            find("inactive_accounts")["notes"],
            "48-hour notice before erasure"
        );

        // The guard: 364 is refused, nothing changes.
        let before = state
            .storage
            .retention()
            .get("audit_log")
            .await
            .unwrap()
            .unwrap();
        for class in ["audit_log", "login_history"] {
            let res = authed(
                &app,
                Method::PUT,
                &format!("/admin/retention/{class}"),
                &token,
                Some(&json!({ "retain_days": 364 })),
            )
            .await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{class}: {}",
                res.text()
            );
        }
        let after = state
            .storage
            .retention()
            .get("audit_log")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.retain_days, after.retain_days);

        // Unknown class, bad value and missing field.
        let res = authed(
            &app,
            Method::PUT,
            "/admin/retention/nonsense",
            &token,
            Some(&json!({ "retain_days": 5 })),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = authed(
            &app,
            Method::PUT,
            "/admin/retention/temp_data",
            &token,
            Some(&json!({ "retain_days": -3 })),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // A valid change: stored, attributed, audited; then put back.
        let original = state
            .storage
            .retention()
            .get("temp_data")
            .await
            .unwrap()
            .unwrap();
        let res = authed(
            &app,
            Method::PUT,
            "/admin/retention/temp_data",
            &token,
            Some(&json!({ "retain_days": 3, "notes": "test run" })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["retain_days"], 3);
        assert_eq!(body["updated_by"], json!(admin.id));
        assert_eq!(body["legal_basis"], json!(original.legal_basis));
        assert_eq!(body["notes"], "test run");

        let events = state
            .storage
            .audit()
            .list_events(&treato_storage::audit::AuditEventFilter {
                key_prefix: Some("Retention.".into()),
                actor_id: Some(admin.id.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        let event = events
            .iter()
            .find(|e| e.key == "Retention.Updated")
            .expect("update not audited");
        let meta = event.metadata.as_ref().unwrap();
        assert_eq!(meta["data_class"], "temp_data");
        assert_eq!(meta["after_days"], 3);

        state
            .storage
            .retention()
            .set(
                "temp_data",
                original.retain_days as i64,
                &original.legal_basis,
                original.notes.as_deref(),
                original.updated_by,
            )
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_authenticated_request_cancels_the_pending_erasure() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let erasure = state.storage.erasure();
        let job = erasure
            .create_job(user.id, chrono::Utc::now())
            .await
            .unwrap()
            .expect("job");
        assert!(
            state
                .storage
                .users()
                .get(user.id)
                .await
                .unwrap()
                .unwrap()
                .erasure_pending
        );

        let res = authed(&app, Method::GET, "/sessions", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let after = erasure.get(job.id).await.unwrap().unwrap();
        assert_eq!(after.cancelled_reason.as_deref(), Some("user_activity"));
        assert!(
            !state
                .storage
                .users()
                .get(user.id)
                .await
                .unwrap()
                .unwrap()
                .erasure_pending
        );
        let events = state
            .storage
            .audit()
            .list_events(&treato_storage::audit::AuditEventFilter {
                key_prefix: Some("Retention.Erasure".into()),
                actor_id: Some(user.id.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        assert!(
            events
                .iter()
                .any(|e| e.key == "Retention.Erasure.Cancelled"),
            "activity cancel not audited"
        );
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn erasure_jobs_list_and_cancel() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let (victim, _) = user_with_token(&state, UserRole::User).await;
        let erasure = state.storage.erasure();
        let job = erasure
            .create_job(victim.id, chrono::Utc::now())
            .await
            .unwrap()
            .expect("job");

        let res = authed(
            &app,
            Method::GET,
            "/admin/erasure-jobs?status=pending&limit=200",
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let jobs = res.json();
        let ours = jobs["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["id"] == json!(job.id));
        // The page is newest first and capped; ours was just created.
        assert_eq!(ours.map(|j| j["status"].clone()), Some(json!("pending")));

        let res = authed(
            &app,
            Method::GET,
            "/admin/erasure-jobs?status=bogus",
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        let uri = format!("/admin/erasure-jobs/{}/cancel", job.id);
        let res = authed(
            &app,
            Method::POST,
            &uri,
            &token,
            Some(&json!({ "reason": "patient called" })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["status"], "cancelled");
        assert_eq!(body["cancelled_reason"], "patient called");
        assert!(
            !state
                .storage
                .users()
                .get(victim.id)
                .await
                .unwrap()
                .unwrap()
                .erasure_pending
        );

        // Second cancel: 409. Unknown id: 404.
        let res = authed(&app, Method::POST, &uri, &token, None).await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        let res = authed(
            &app,
            Method::POST,
            &format!("/admin/erasure-jobs/{}/cancel", Uuid::new_v4()),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        let events = state
            .storage
            .audit()
            .list_events(&treato_storage::audit::AuditEventFilter {
                key_prefix: Some("Retention.Erasure".into()),
                actor_id: Some(admin.id.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        assert!(
            events
                .iter()
                .any(|e| e.key == "Retention.Erasure.Cancelled"),
            "cancel not audited"
        );
        let _ = state.storage.users().delete(victim.id).await;
        let _ = state.storage.users().delete(admin.id).await;
    }
}
