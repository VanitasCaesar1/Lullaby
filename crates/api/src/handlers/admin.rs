//! Admin handlers for user management and system monitoring

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::Utc;
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{AuditAction, AuditLog, ConsoleRole, UserRole, UserStatus};
use lullaby_storage::{GuardedWrite, UserFilter, UserSort};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Query of `GET /admin/users`. Empty values count as absent.
#[derive(Debug, Deserialize)]
pub struct ListUsersQuery {
    /// Page size: 50 by default, at most 100.
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    /// Search: email, name or phone (substring) or a user id.
    pub q: Option<String>,
    /// `active`, `suspended` or `deleted`.
    pub status: Option<String>,
    /// `user`, `admin` or `super_admin`.
    pub role: Option<String>,
    /// `enabled` or `disabled`: whether a TOTP app or a passkey is on.
    pub mfa: Option<String>,
    /// `created_at`, `last_login_at`, `email` or `name`, `-` in front for descending.
    pub sort: Option<String>,
}

/// Longest search term accepted.
const MAX_SEARCH_LEN: usize = 100;

fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

fn bad_filter(what: &'static str) -> ApiError {
    ApiError::from_code(ErrorCode::InvalidFilter, format!("Unknown {what}"))
}

impl ListUsersQuery {
    pub(super) fn filter(&self) -> Result<UserFilter, ApiError> {
        let q = non_empty(&self.q);
        if q.is_some_and(|q| q.chars().count() > MAX_SEARCH_LEN) {
            return Err(ApiError::from_code(
                ErrorCode::InvalidFilter,
                "Search term is too long",
            ));
        }
        let status = match non_empty(&self.status)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => None,
            Some("active") => Some(UserStatus::Active),
            Some("suspended") => Some(UserStatus::Suspended),
            Some("deleted") => Some(UserStatus::Deleted),
            Some("merged") => Some(UserStatus::Merged),
            Some(_) => return Err(bad_filter("status")),
        };
        let role = match non_empty(&self.role)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => None,
            Some(r) => Some(UserRole::parse_wire(r).ok_or_else(|| bad_filter("role"))?),
        };
        let two_factor = match non_empty(&self.mfa).map(str::to_ascii_lowercase).as_deref() {
            None => None,
            Some("enabled" | "true" | "on") => Some(true),
            Some("disabled" | "false" | "off") => Some(false),
            Some(_) => return Err(bad_filter("mfa filter")),
        };
        let sort = match non_empty(&self.sort) {
            None => UserSort::default(),
            Some(s) => UserSort::parse(s).ok_or_else(|| bad_filter("sort"))?,
        };
        Ok(UserFilter {
            q: q.map(str::to_string),
            status,
            role,
            two_factor,
            sort,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct UserListResponse {
    pub users: Vec<AdminUserView>,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Serialize)]
pub struct AdminUserView {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub phone: Option<String>,
    pub phone_verified: bool,
    pub status: String,
    pub role: String,
    pub created_at: String,
    pub last_login: Option<String>,
    pub has_2fa: bool,
    /// Failures on record in the lockout book.
    pub failed_login_attempts: u32,
    /// When the current lock ends; `None` before the first lock.
    pub locked_until: Option<String>,
    /// Whether the lock is in force now: the account is locked out of signing in.
    pub locked: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateStatusRequest {
    pub status: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateRoleRequest {
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct AdminActionResponse {
    pub message: String,
    pub user_id: String,
}

#[derive(Debug, Deserialize)]
pub struct AuditLogsQuery {
    pub user_id: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct AuditLogView {
    pub id: String,
    pub user_id: String,
    pub action: String,
    pub ip_address: String,
    pub details: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Serialize)]
pub struct AuditLogsResponse {
    pub logs: Vec<AuditLogView>,
}

#[derive(Debug, Serialize)]
pub struct SystemStatsResponse {
    pub total_users: usize,
    pub active_users: usize,
    pub suspended_users: usize,
    pub users_with_2fa: usize,
    pub verified_emails: usize,
    pub admins: usize,
}

/// The console's lock fields from the lockout book, the only one `/login` writes: the number of
/// failures on record, when the current lock ends (`None` before the first lock), and whether it
/// is in force now. Same names and types as when they came from the `users` columns.
fn lock_fields(lockout: Option<&lullaby_common::AccountLockout>) -> (u32, Option<String>, bool) {
    let Some(l) = lockout else {
        return (0, None, false);
    };
    let until = l
        .last_lockout_at
        .filter(|_| l.consecutive_lockouts > 0)
        .map(|at| (at + chrono::Duration::seconds(l.lockout_duration_secs() as i64)).to_rfc3339());
    (
        u32::try_from(l.total_failed_attempts).unwrap_or(0),
        until,
        l.is_locked(),
    )
}

pub(super) fn user_to_view(
    u: &lullaby_common::User,
    lockout: Option<&lullaby_common::AccountLockout>,
) -> AdminUserView {
    let (failed_login_attempts, locked_until, locked) = lock_fields(lockout);
    AdminUserView {
        id: u.id.to_string(),
        email: u.email.clone(),
        email_verified: u.email_verified,
        name: u.name.clone(),
        phone: u.phone.clone(),
        phone_verified: u.phone_verified,
        status: format!("{:?}", u.status).to_lowercase(),
        role: u.role.wire().to_string(),
        created_at: u.created_at.to_rfc3339(),
        last_login: u.last_login.map(|t| t.to_rfc3339()),
        has_2fa: u.has_2fa_enabled(),
        failed_login_attempts,
        locked_until,
        locked,
    }
}

/// GET /admin/users - Search, filter, sort and page through users
pub async fn list_users(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    Query(query): Query<ListUsersQuery>,
) -> Result<Json<UserListResponse>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let offset = query.offset.unwrap_or(0);
    let filter = query.filter()?;

    let (users, total) = state.storage.users().search(&filter, limit, offset).await?;

    let ids: Vec<Uuid> = users.iter().map(|u| u.id).collect();
    let lockouts = state.storage.lockout().locked_among(&ids).await?;
    let user_views: Vec<AdminUserView> = users
        .iter()
        .map(|u| user_to_view(u, lockouts.get(&u.id)))
        .collect();

    // The search term can be an email or a phone number: the audit row says that a search
    // happened, not what for.
    let audit = AuditLog::new(admin_id, AuditAction::AdminUserViewed).with_details(&format!(
        "Listed users (offset: {}, limit: {}, searched: {})",
        offset,
        limit,
        filter.q.is_some()
    ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(UserListResponse {
        users: user_views,
        total,
        limit,
        offset,
    }))
}

/// GET /admin/users/:id - Get user details, with why the account is suspended and its
/// invitation record when it has them.
pub async fn get_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<super::admin_users::UserDetail>, ApiError> {
    let user_uuid = Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user id"))?;

    let user = state
        .storage
        .users()
        .get(user_uuid)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    // The account viewed is a target id, never its email or name in the text.
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(admin_id, &headers, AuditAction::AdminUserViewed)
            .target(AuditTarget::new("user", user.id))
            .details("Admin viewed a user"),
    )
    .await;

    Ok(Json(super::admin_users::detail(&state, &user).await?))
}

/// PUT /admin/users/:id/status - Update user status (suspend/activate)
///
/// Suspending needs a step-up proof (`console_user_ban`); reactivating does not.
pub async fn update_user_status(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateStatusRequest>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if req.status.eq_ignore_ascii_case("suspended") {
        if let Err(e) = step_up
            .require(&state, super::console_guard::ConsolePurpose::UserBan)
            .await
        {
            return e.into_response();
        }
    }
    match apply_user_status(state, &headers, admin_id, user_id, req).await {
        Ok(done) => done.into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// Most accounts one `POST /admin/users/bulk-status` may change.
pub const MAX_BULK_STATUS_USERS: usize = 100;

/// Body of `POST /admin/users/bulk-status`.
#[derive(Debug, Deserialize)]
pub struct BulkStatusRequest {
    /// 1 to [`MAX_BULK_STATUS_USERS`] account ids; repeats count once.
    pub user_ids: Vec<Uuid>,
    /// `"suspended"` or `"active"`.
    pub status: String,
    /// Required for a suspension (at most 500 characters); kept on every account it suspends.
    pub reason: Option<String>,
}

/// One account's answer in [`BulkStatusResponse`].
#[derive(Debug, Serialize)]
pub struct BulkStatusResult {
    pub user_id: Uuid,
    /// `"updated"` or `"failed"`.
    pub outcome: &'static str,
    /// With `failed`: `not_found`, `own_account`, `super_admin_required`, `account_erased`,
    /// `last_owner` (the account is the last active Owner) or `internal_error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
}

/// Answer of `POST /admin/users/bulk-status`: one result per distinct id, in request order.
#[derive(Debug, Serialize)]
pub struct BulkStatusResponse {
    pub status: &'static str,
    pub updated: usize,
    pub failed: usize,
    pub results: Vec<BulkStatusResult>,
}

/// `POST /admin/users/bulk-status`: suspend or reactivate up to 100 accounts with one step-up
/// proof (`console_user_ban`, for a suspension only), so the console no longer sends N requests
/// that share one proof. The body is checked first (`400` for an unknown status, no ids, more
/// than 100, or a missing or long suspension reason), then the proof is spent once, then each
/// account goes through the same rule as the single route (`check_target`: not your own
/// account, not an erased one, and only a super admin changes another administrator) and the
/// same change, audited per account. One account's refusal does not stop the others.
pub async fn bulk_update_user_status(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    headers: axum::http::HeaderMap,
    Json(req): Json<BulkStatusRequest>,
) -> Result<Json<BulkStatusResponse>, ApiError> {
    let (new_status, label) = match req.status.to_ascii_lowercase().as_str() {
        "suspended" => (UserStatus::Suspended, "suspended"),
        "active" => (UserStatus::Active, "active"),
        _ => {
            return Err(ApiError::from_code(
                ErrorCode::InvalidStatus,
                "status must be \"suspended\" or \"active\"",
            ))
        }
    };
    let mut ids: Vec<Uuid> = Vec::with_capacity(req.user_ids.len());
    for id in req.user_ids {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::NoUsers,
            "Send at least one user id",
        ));
    }
    if ids.len() > MAX_BULK_STATUS_USERS {
        return Err(ApiError::from_code(
            ErrorCode::TooManyUsers,
            format!("At most {MAX_BULK_STATUS_USERS} users at a time"),
        ));
    }
    let reason = valid_status_reason(new_status, req.reason.as_deref()).map_err(|_| {
        ApiError::from_code(
            ErrorCode::InvalidReason,
            "A suspension needs a reason of at most 500 characters",
        )
    })?;
    if new_status == UserStatus::Suspended {
        step_up
            .require(&state, super::console_guard::ConsolePurpose::UserBan)
            .await?;
    }
    let admin = super::admin_users::acting_admin(&state, admin_id).await?;

    // First each id's own checks (it exists, `check_target`), then every id that passed in one
    // transaction under the last-owner lock, then, for the ones written, the reason, the audit
    // event and the end of their sessions.
    let mut errors: std::collections::HashMap<Uuid, &'static str> =
        std::collections::HashMap::new();
    let mut eligible: Vec<Uuid> = Vec::with_capacity(ids.len());
    for user_id in &ids {
        match state.storage.users().get(*user_id).await {
            Err(e) => {
                tracing::error!(user_id = %user_id, error = %e, "Bulk status: account lookup failed");
                errors.insert(*user_id, "internal_error");
            }
            Ok(None) => {
                errors.insert(*user_id, "not_found");
            }
            Ok(Some(target)) => match super::admin_users::check_target(&admin, &target, true) {
                Err(refusal) => {
                    errors.insert(*user_id, refusal.code());
                }
                Ok(()) => eligible.push(*user_id),
            },
        }
    }
    if !eligible.is_empty() {
        match state
            .storage
            .users()
            .set_status_guarded(&eligible, new_status)
            .await
        {
            Err(e) => {
                tracing::error!(error = %e, "Bulk status: the guarded write failed");
                for id in &eligible {
                    errors.insert(*id, "internal_error");
                }
            }
            Ok(outcomes) => {
                for (id, outcome) in outcomes {
                    match outcome {
                        GuardedWrite::Written => {
                            if finish_status_write(
                                &state, &headers, admin_id, id, new_status, reason,
                            )
                            .await
                            .is_err()
                            {
                                errors.insert(id, "internal_error");
                            }
                        }
                        GuardedWrite::LastOwner => {
                            errors.insert(id, "last_owner");
                        }
                        // Only a console-role change answers this; a status write never does.
                        GuardedWrite::NotFound | GuardedWrite::NotEligible(_) => {
                            errors.insert(id, "not_found");
                        }
                    }
                }
            }
        }
    }
    let results: Vec<BulkStatusResult> = ids
        .iter()
        .map(|user_id| {
            let error = errors.get(user_id).copied();
            BulkStatusResult {
                user_id: *user_id,
                outcome: if error.is_none() { "updated" } else { "failed" },
                error,
            }
        })
        .collect();
    let updated = results.iter().filter(|r| r.error.is_none()).count();
    tracing::info!(admin_id = %admin_id, status = label, updated, failed = results.len() - updated, "Bulk status change");
    Ok(Json(BulkStatusResponse {
        status: label,
        updated,
        failed: results.len() - updated,
        results,
    }))
}

async fn apply_user_status(
    state: AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    user_id: String,
    req: UpdateStatusRequest,
) -> Result<Json<AdminActionResponse>, ApiError> {
    let user_uuid = Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user id"))?;

    if user_uuid == admin_id {
        return Err(ApiError::from_code(
            ErrorCode::OwnAccount,
            "You cannot change your own status",
        ));
    }

    let user = state
        .storage
        .users()
        .get(user_uuid)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    let admin = state
        .storage
        .users()
        .get(admin_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::SessionUserNotFound,
                "The signed-in administrator no longer exists",
            )
        })?;

    // The same ceiling as the other user writes: only a super admin changes another
    // administrator (an Admin can no longer suspend an Admin), and an erased account is not
    // reactivated.
    super::admin_users::check_target(&admin, &user, true)?;

    let new_status = match req.status.to_lowercase().as_str() {
        "active" => UserStatus::Active,
        "suspended" => UserStatus::Suspended,
        _ => {
            return Err(ApiError::from_code(
                ErrorCode::InvalidStatus,
                "status must be \"suspended\" or \"active\"",
            ))
        }
    };

    let reason = valid_status_reason(new_status, req.reason.as_deref())?;
    store_user_status(&state, headers, admin_id, user, new_status, reason).await?;

    Ok(Json(AdminActionResponse {
        message: format!("User status updated to {:?}", new_status),
        user_id: user_uuid.to_string(),
    }))
}

/// The suspension reason a status change keeps: required for a suspension, at
/// most `MAX_REASON_CHARS`, trimmed; `None` for a reactivation without one.
fn valid_status_reason(
    new_status: UserStatus,
    raw: Option<&str>,
) -> Result<Option<&str>, ApiError> {
    let reason = raw.map(str::trim).filter(|r| !r.is_empty());
    if new_status == UserStatus::Suspended {
        let r = reason.ok_or_else(|| {
            ApiError::from_code(ErrorCode::InvalidReason, "A suspension needs a reason")
        })?;
        if r.chars().count() > super::admin_users::MAX_REASON_CHARS {
            return Err(ApiError::from_code(
                ErrorCode::InvalidReason,
                "A suspension needs a reason of at most 500 characters",
            ));
        }
    }
    Ok(reason)
}

/// `409 last_owner`: the write would leave the console with no active Owner (design A.5).
pub(super) fn last_owner() -> ApiError {
    ApiError::from_code(
        ErrorCode::LastOwner,
        "The last active owner of the console cannot be demoted or suspended",
    )
}

/// Set one account's status: the row (under the last-owner rule, so the last active Owner is
/// refused), then, for the account that was written, the suspension reason (kept with who set it
/// and when, shown on the user's page until reactivation), the audit event and, for a
/// suspension, the end of every session and stored token. The caller has already decided the
/// admin may do it and validated `reason` ([`valid_status_reason`]).
async fn store_user_status(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    user: lullaby_common::User,
    new_status: UserStatus,
    reason: Option<&str>,
) -> Result<(), ApiError> {
    if new_status == UserStatus::Suspended && reason.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::InvalidReason,
            "A suspension needs a reason",
        ));
    }
    let outcome = state
        .storage
        .users()
        .set_status_guarded(&[user.id], new_status)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %user.id, error = %e, "Writing the status failed");
            ApiError::internal()
        })?
        .into_iter()
        .next()
        .map(|(_, outcome)| outcome);
    match outcome {
        Some(GuardedWrite::Written) => {}
        Some(GuardedWrite::LastOwner) => return Err(last_owner()),
        Some(GuardedWrite::NotFound | GuardedWrite::NotEligible(_)) | None => {
            return Err(ApiError::from_code(
                ErrorCode::UserNotFound,
                "User not found",
            ))
        }
    }
    finish_status_write(state, headers, admin_id, user.id, new_status, reason)
        .await
        .map_err(|status| match status {
            StatusCode::BAD_REQUEST => {
                ApiError::from_code(ErrorCode::InvalidReason, "A suspension needs a reason")
            }
            _ => ApiError::internal(),
        })?;
    Ok(())
}

/// What follows a committed status write: the suspension reason (or its removal), the audit event
/// and, for a suspension, the end of the account's sessions and tokens. A failure is a `500` and
/// repeating the call is safe.
pub(super) async fn finish_status_write(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    user_uuid: Uuid,
    new_status: UserStatus,
    reason: Option<&str>,
) -> Result<(), StatusCode> {
    // The status is already committed. A reason that cannot be stored must not stop the audit
    // event and the end of the account's sessions and tokens: those still run, and the call then
    // answers 500 so the administrator repeats it.
    let mut reason_failed = false;
    if new_status == UserStatus::Suspended {
        let reason = reason.ok_or(StatusCode::BAD_REQUEST)?;
        if let Err(e) = state
            .storage
            .user_admin()
            .set_suspension(user_uuid, reason, admin_id)
            .await
        {
            tracing::error!(user_id = %user_uuid, error = %e, "Storing the suspension reason failed");
            reason_failed = true;
        }
    }

    let action = if new_status == UserStatus::Suspended {
        AuditAction::AccountSuspended
    } else {
        AuditAction::AccountReactivated
    };

    if new_status == UserStatus::Active {
        if let Err(e) = state.storage.user_admin().clear_suspension(user_uuid).await {
            tracing::error!(user_id = %user_uuid, error = %e, "Clearing the suspension reason failed");
        }
    }

    let details = format!(
        "User status changed to {:?}. Reason: {}",
        new_status,
        reason.unwrap_or("Not specified")
    );
    super::console_audit::record(
        state,
        super::console_audit::admin_event(admin_id, headers, action)
            .target(AuditTarget::new("user", user_uuid))
            .details(&details),
    )
    .await;

    tracing::info!(
        admin_id = %admin_id,
        user_id = %user_uuid,
        new_status = ?new_status,
        "User status updated by admin"
    );

    // A suspended account must lose what it already holds: every session (so session-bound
    // access tokens and refresh tokens stop working) and every stored OAuth token. The
    // middleware refuses a suspended user's token anyway; this ends the grants themselves,
    // and a failure is a 500 so the administrator repeats a call that is safe to repeat.
    if new_status == UserStatus::Suspended {
        revoke_all_grants(state, headers, admin_id, user_uuid).await?;
    }
    if reason_failed {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(())
}

/// Delete every session of `user_id`, revoke every stored token, and record one
/// `Session.Revoked` event naming the administrator.
async fn revoke_all_grants(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    user_id: Uuid,
) -> Result<(), StatusCode> {
    let fail = |step: &str, e: lullaby_common::Error| {
        tracing::error!(user_id = %user_id, step, error = %e, "Revoking a suspended account's grants failed");
        StatusCode::INTERNAL_SERVER_ERROR
    };
    // The shared core (`grants.rs`), in one transaction so a failure midway leaves nothing half done.
    let mut tx = state.storage.begin().await.map_err(|e| fail("begin", e))?;
    let revoked = super::grants::revoke_all_grants_in(state, &mut tx, user_id)
        .await
        .map_err(|e| fail("revoke grants", e))?;
    tx.commit()
        .await
        .map_err(|e| fail("commit", lullaby_common::Error::Storage(e.to_string())))?;
    let revoked_tokens = revoked.tokens_revoked;
    tracing::info!(
        user_id = %user_id,
        tokens_revoked = revoked_tokens,
        "Revoked a suspended account's stored tokens"
    );

    let event = AuditEvent::new(key::SESSION_REVOKED)
        .actor(AuditActor::admin(admin_id))
        .target(AuditTarget::new("user", user_id))
        .user_id(user_id)
        .metadata(serde_json::json!({
            "reason": "account_suspended",
            "tokens_revoked": revoked_tokens,
        }));
    super::console_audit::record(state, super::console_audit::with_request(event, headers)).await;
    Ok(())
}

/// The answer of `PUT /admin/users/:id/role`: the old `{message, user_id}` and the target's role
/// as `UserRole::wire` writes it (`superadmin` for the Owner).
#[derive(Debug, Serialize)]
pub struct RoleChangeResponse {
    pub message: String,
    pub user_id: String,
    pub role: &'static str,
}

/// Why `user` cannot hold a console role (`400 not_eligible`), or `None`. Only an active,
/// verified, adult account with a real address that no organization manages may join the console
/// team; demoting to `user` is never refused.
async fn console_role_ineligibility(
    state: &AppState,
    user: &lullaby_common::User,
) -> Result<Option<&'static str>, ApiError> {
    let managed = state
        .storage
        .users()
        .managed_by_org(user.id)
        .await?
        .is_some();
    Ok(lullaby_storage::console_role_ineligibility(
        &user.email,
        user.status,
        user.email_verified,
        user.is_minor,
        user.erasure_pending,
        managed,
    ))
}

/// PUT /admin/users/:id/role - Change a console role (Owner; step-up `console_role_change`).
///
/// Takes `user`, `read_only`, `support`, `admin` and `owner` (`super_admin` and `superadmin`
/// too), else `400 invalid_role`. Refuses your own account (`403 own_account`), an account that
/// cannot hold a console role (`400 not_eligible`) and the demotion of the last active Owner
/// (`409 last_owner`, decided under the console-owners lock). Records `Admin.User.ConsoleRoleChanged`
/// with the two roles by name, and tells the person by e-mail. Writes no platform role, no seat
/// and no claim: a console role is `users.role` and nothing else.
pub async fn update_user_role(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateRoleRequest>,
) -> Result<Json<RoleChangeResponse>, ApiError> {
    let user_uuid = Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user id"))?;

    if user_uuid == admin_id {
        return Err(ApiError::from_code(
            ErrorCode::OwnAccount,
            "You cannot change your own role",
        ));
    }

    let admin = super::admin_users::acting_admin(&state, admin_id).await?;
    if admin.console_role() != Some(ConsoleRole::Owner) {
        return Err(ApiError::from_code(
            ErrorCode::SuperAdminRequired,
            "Only an owner can change roles",
        ));
    }

    let new_role = UserRole::parse_wire(&req.role).ok_or_else(|| {
        ApiError::from_code(
            ErrorCode::InvalidRole,
            "role must be user, read_only, support, admin or owner",
        )
    })?;

    let user = state
        .storage
        .users()
        .get(user_uuid)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    if new_role != UserRole::User {
        if let Some(why) = console_role_ineligibility(&state, &user).await? {
            return Err(ApiError::from_code(ErrorCode::NotEligible, why));
        }
    }

    let change = state
        .storage
        .users()
        .change_console_role(user_uuid, new_role)
        .await?;
    let old_role = match change.outcome {
        GuardedWrite::Written => change.from.unwrap_or(user.role),
        GuardedWrite::LastOwner => return Err(last_owner()),
        // Decided again under the row lock: the account changed after the check above.
        GuardedWrite::NotEligible(why) => {
            return Err(ApiError::from_code(ErrorCode::NotEligible, why))
        }
        GuardedWrite::NotFound => {
            return Err(ApiError::from_code(
                ErrorCode::UserNotFound,
                "User not found",
            ))
        }
    };

    if old_role != new_role {
        // Role names, never an address: `from` and `to` are the wire strings.
        let event = AuditEvent::new(key::ADMIN_USER_CONSOLE_ROLE_CHANGED)
            .actor(AuditActor::admin(admin_id))
            .target(AuditTarget::new("user", user_uuid))
            .user_id(user_uuid)
            .metadata(serde_json::json!({ "from": old_role.wire(), "to": new_role.wire() }));
        super::consents::record_event(&state, super::console_audit::with_request(event, &headers))
            .await;

        // The person is told of every change, even a second one within the hour.
        let request_id = super::consents::request_id(&headers);
        super::security_alert::raise_account(
            &state,
            request_id.as_deref(),
            super::security_alert::AlertKind::ConsoleRoleChanged,
            user_uuid,
            true,
        )
        .await;
    }

    tracing::info!(
        admin_id = %admin_id,
        user_id = %user_uuid,
        old_role = old_role.wire(),
        new_role = new_role.wire(),
        "Console role changed by an owner"
    );

    Ok(Json(RoleChangeResponse {
        message: format!("User role updated to {:?}", new_role),
        user_id: user_uuid.to_string(),
        role: new_role.wire(),
    }))
}

#[derive(Debug, Deserialize)]
pub struct SetMinorRequest {
    pub is_minor: bool,
    /// The parent or guardian account. Only with `is_minor: true`.
    pub guardian_user_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct SetMinorResponse {
    pub user_id: Uuid,
    pub is_minor: bool,
    pub guardian_user_id: Option<Uuid>,
}

/// PUT /admin/users/:id/minor - flag an account as a minor's and link the
/// guardian who consents for it. A minor cannot grant a consent until a guardian is linked
/// (`POST /account/consents` answers 422). The guardian must be another, active adult account.
pub async fn set_user_minor(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    Path(user_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(req): Json<SetMinorRequest>,
) -> Result<Json<SetMinorResponse>, ApiError> {
    if !req.is_minor && req.guardian_user_id.is_some() {
        return Err(ApiError::from_code(
            ErrorCode::GuardianWithoutMinor,
            "guardian_user_id only goes with is_minor: true",
        ));
    }
    if let Some(guardian_id) = req.guardian_user_id {
        if guardian_id == user_id {
            return Err(ApiError::from_code(
                ErrorCode::InvalidGuardian,
                "A user cannot be their own guardian",
            ));
        }
        let guardian = state.storage.users().get(guardian_id).await?;
        match guardian {
            Some(g) if g.status == UserStatus::Active && !g.is_minor => {}
            _ => {
                return Err(ApiError::from_code(
                    ErrorCode::InvalidGuardian,
                    "The guardian must be an active adult account",
                ))
            }
        }
    }

    let found = state
        .storage
        .privacy_consents()
        .set_minor(user_id, req.is_minor, req.guardian_user_id)
        .await?;
    if !found {
        return Err(ApiError::from_code(
            ErrorCode::UserNotFound,
            "User not found",
        ));
    }

    let event = AuditEvent::new(key::USER_MINOR_UPDATED)
        .actor(AuditActor::admin(admin_id))
        .target(AuditTarget::new("user", user_id))
        .user_id(user_id)
        .metadata(serde_json::json!({
            "is_minor": req.is_minor,
            "guardian_user_id": req.guardian_user_id,
        }));
    let event = super::console_audit::with_request(event, &headers);
    super::consents::record_event(&state, event).await;

    Ok(Json(SetMinorResponse {
        user_id,
        is_minor: req.is_minor,
        guardian_user_id: req.guardian_user_id,
    }))
}

/// GET /admin/audit - View audit logs
pub async fn get_audit_logs(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    Query(query): Query<AuditLogsQuery>,
) -> Result<Json<AuditLogsResponse>, ApiError> {
    let limit = query.limit.unwrap_or(100).min(500);

    let logs = if let Some(user_id_str) = query.user_id {
        let user_uuid = Uuid::parse_str(&user_id_str)
            .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user id"))?;
        state
            .storage
            .audit()
            .get_user_audit_logs(user_uuid, limit)
            .await
            .map_err(|_| ApiError::internal())?
    } else {
        state
            .storage
            .audit()
            .get_user_audit_logs(admin_id, limit)
            .await
            .map_err(|_| ApiError::internal())?
    };

    let log_views: Vec<AuditLogView> = logs
        .into_iter()
        .map(|l| AuditLogView {
            id: l.id.to_string(),
            user_id: l.user_id.to_string(),
            action: format!("{:?}", l.action),
            ip_address: l.ip_address,
            details: l.details,
            timestamp: l.timestamp.to_rfc3339(),
        })
        .collect();

    Ok(Json(AuditLogsResponse { logs: log_views }))
}

/// GET /admin/stats - System statistics, counted over every user in the database
pub async fn get_stats(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
) -> Result<Json<SystemStatsResponse>, ApiError> {
    let stats = state.storage.users().stats().await?;
    Ok(Json(SystemStatsResponse {
        total_users: stats.total,
        active_users: stats.active,
        suspended_users: stats.suspended,
        users_with_2fa: stats.with_2fa,
        verified_emails: stats.verified_emails,
        admins: stats.admins,
    }))
}

/// DELETE /admin/users/:id - Delete user (super_admin only)
pub async fn delete_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<AdminActionResponse>, ApiError> {
    let user_uuid = Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user id"))?;

    if user_uuid == admin_id {
        return Err(ApiError::from_code(
            ErrorCode::OwnAccount,
            "You cannot delete your own account here",
        ));
    }

    let admin = state
        .storage
        .users()
        .get(admin_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::SessionUserNotFound,
                "The signed-in administrator no longer exists",
            )
        })?;

    if admin.console_role() != Some(ConsoleRole::Owner) {
        return Err(ApiError::from_code(
            ErrorCode::OwnerRequired,
            "Only an owner can delete a user",
        ));
    }

    let user = state
        .storage
        .users()
        .get(user_uuid)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

    if user.console_role() == Some(ConsoleRole::Owner) {
        return Err(ApiError::from_code(
            ErrorCode::OwnerRequired,
            "An owner account cannot be deleted",
        ));
    }

    let _ = state
        .storage
        .sessions()
        .delete_all_for_user(user_uuid)
        .await;
    let _ = state
        .storage
        .verification()
        .delete_user_verifications(user_uuid)
        .await;
    let _ = state
        .storage
        .verification()
        .invalidate_user_resets(user_uuid)
        .await;

    state
        .storage
        .users()
        .delete(user_uuid)
        .await
        .map_err(|_| ApiError::internal())?;

    super::console_audit::record(
        &state,
        super::console_audit::admin_event(admin_id, &headers, AuditAction::AccountDeleted)
            .target(AuditTarget::new("user", user_uuid))
            .details("Admin deleted a user"),
    )
    .await;

    tracing::warn!(
        admin_id = %admin_id,
        user_id = %user_uuid,
        "User deleted by admin"
    );

    Ok(Json(AdminActionResponse {
        message: "User deleted".to_string(),
        user_id: user_uuid.to_string(),
    }))
}

/// POST /admin/users/:id/unlock - Unlock a locked account
///
/// The target goes through `check_target` (design A.3): an account with any console role is
/// unlocked only by an Owner (`403 super_admin_required`), and an erased account is `409
/// account_erased`. Without that, opening this route to Support would let Support unlock an
/// Owner or an Admin.
pub async fn unlock_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<AdminActionResponse>, ApiError> {
    let user_uuid = Uuid::parse_str(&user_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid user id"))?;

    let mut user = super::admin_users::authorize(&state, admin_id, user_uuid, false).await?;

    // The lockout book is the one `/login` writes; the legacy columns are cleared too so an old
    // value cannot linger.
    user.locked_until = None;
    user.failed_login_attempts = 0;
    user.updated_at = Utc::now();

    state
        .storage
        .lockout()
        .reset(user_uuid)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %user_uuid, error = %e, "Clearing the lockout failed");
            ApiError::internal()
        })?;
    state.storage.users().update(&user).await?;

    super::console_audit::record(
        &state,
        super::console_audit::admin_event(admin_id, &headers, AuditAction::AccountReactivated)
            .target(AuditTarget::new("user", user_uuid))
            .details("Admin unlocked a user"),
    )
    .await;

    tracing::info!(
        admin_id = %admin_id,
        user_id = %user_uuid,
        "User account unlocked by admin"
    );

    Ok(Json(AdminActionResponse {
        message: "User account unlocked".to_string(),
        user_id: user_uuid.to_string(),
    }))
}
