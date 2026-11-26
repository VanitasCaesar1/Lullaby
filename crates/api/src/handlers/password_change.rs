//! The first sign-in of an account an administrator created with a starting password
//! (`users.must_reset_password`, set by `POST /admin/users` with `password`).
//!
//! `POST /login` with that right password issues no tokens. It answers `200` with
//! `{"password_change_required": true, "password_change_token": "<token>"}`, the same shape the
//! MFA challenge uses. The token is random (32 bytes), lives 5 minutes, is kept only as its
//! SHA-256 under `password_change:` in the temp store, and is spent with one atomic
//! `DELETE ... RETURNING` (`consume_temp`), so of two concurrent uses exactly one sets the
//! password.
//!
//! `POST /login/password-change` `{password_change_token, new_password}` checks the new
//! password (policy, known breach, not the starting one) before it spends the token, so a
//! refused password can be retried with the same token. It then sets the password, clears
//! `must_reset_password`, ends every session and answers `200 {"message": ...}`. No tokens: the
//! person signs in with the new password, and MFA applies as on any sign-in.
//!
//! **After a breach** (`sign_in_breach`): the same token and the same `POST /login/password-change`,
//! with the scope `breach` stored beside the user id (`<user_id>:breach`). It is issued by
//! [`challenge_for_breach`] only, which `/login/mfa` and `/login/mfa/passkey/finish` call after the
//! second factor is proven, so a holder of the password alone can never obtain one; it is not the
//! `must_reset_password` flag on the user, which would make every later sign-in offer the step
//! before MFA. The route accepts a token when `must_reset_password` is set *or* its scope is
//! `breach`.
//!
//! Every other way to set a password (reset link, phone-code reset, `PUT /password`, the first
//! phone password, account recovery) clears `must_reset_password` too.

use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use treato_auth_core::{JwtService, PasswordService};
use treato_common::{AuditAction, AuditLog, User, UserStatus};
use uuid::Uuid;

use super::login::LoginResponse;
use super::register::ErrorResponse;
use crate::error::ApiError;
use crate::AppState;

const PREFIX: &str = "password_change:";
/// Five minutes, as an MFA challenge.
pub(crate) const TOKEN_TTL_SECS: u64 = 300;
/// A real token is 43 characters.
const MAX_TOKEN_LEN: usize = 200;

pub(crate) const INVALID_TOKEN: &str = "invalid_password_change_token";

fn key(token: &str) -> String {
    format!("{PREFIX}{}", JwtService::hash_refresh_token(token))
}

/// What a change token lets its holder do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The starting password of a console-created account (`users.must_reset_password`).
    StartingPassword,
    /// A correct password found in a breach, issued after the second factor.
    Breach,
}

impl Scope {
    /// The stored value: the user id, with `:breach` for a breach token.
    fn stored(self, user_id: Uuid) -> String {
        match self {
            Scope::StartingPassword => user_id.to_string(),
            Scope::Breach => format!("{user_id}:breach"),
        }
    }

    fn parse(stored: &str) -> Option<(Uuid, Scope)> {
        match stored.split_once(':') {
            None => Uuid::parse_str(stored)
                .ok()
                .map(|id| (id, Scope::StartingPassword)),
            Some((id, "breach")) => Uuid::parse_str(id).ok().map(|id| (id, Scope::Breach)),
            Some(_) => None,
        }
    }
}

/// Store a change token for `user` and build the `/login` answer that carries it.
pub(crate) async fn challenge(
    state: &AppState,
    user: &User,
) -> Result<LoginResponse, (StatusCode, Json<ErrorResponse>)> {
    issue(state, user, Scope::StartingPassword).await
}

/// [`challenge`] for a correct password found in a breach. Call it only once the second factor is
/// proven (`/login/mfa`, `/login/mfa/passkey/finish`): the token lets its holder set a new
/// password and end every session.
pub(crate) async fn challenge_for_breach(
    state: &AppState,
    user: &User,
) -> Result<LoginResponse, (StatusCode, Json<ErrorResponse>)> {
    issue(state, user, Scope::Breach).await
}

async fn issue(
    state: &AppState,
    user: &User,
    scope: Scope,
) -> Result<LoginResponse, (StatusCode, Json<ErrorResponse>)> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token = URL_SAFE_NO_PAD.encode(bytes);
    state
        .storage
        .sessions()
        .store_temp(&key(&token), &scope.stored(user.id), TOKEN_TTL_SECS)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to store a password change token");
            super::sign_in_experience::plain_error(ApiError::unavailable(
                "service_unavailable",
                "Service temporarily unavailable. Try again shortly.",
            ))
        })?;
    tracing::info!(user_id = %user.id, scope = ?scope, "Password change token issued");
    Ok(LoginResponse {
        password_change_required: Some(true),
        password_change_token: Some(token),
        ..Default::default()
    })
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PasswordChangeRequest {
    pub password_change_token: String,
    pub new_password: String,
}

fn invalid_token() -> ApiError {
    ApiError::bad_request(
        INVALID_TOKEN,
        "This link to set your password has expired. Sign in again.",
    )
}

/// `POST /login/password-change`: set the password a starting password is owed.
///
/// `200 {"message"}` (and `warnings` when the password is in a known breach, as elsewhere);
/// `400 {"error"}` for an unknown, spent or expired token, a password the policy refuses or the
/// starting password itself.
#[utoipa::path(
    post,
    path = "/login/password-change",
    tag = "Sign in",
    operation_id = "complete_password_change",
    request_body = PasswordChangeRequest,
    responses(
        (status = 200, description = "Password changed", body = crate::openapi::MessageResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn complete_password_change(
    State(state): State<AppState>,
    Json(req): Json<PasswordChangeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = req.password_change_token.trim();
    if token.is_empty() || token.len() > MAX_TOKEN_LEN {
        return Err(invalid_token());
    }
    let key = key(token);
    let sessions = state.storage.sessions();
    let (user_id, scope) = sessions
        .get_temp(&key)
        .await
        .map_err(ApiError::internal_from)?
        .and_then(|v| Scope::parse(&v))
        .ok_or_else(invalid_token)?;
    // A starting-password token needs the flag still set; a breach token (issued only after the
    // second factor) is good for an active account whatever the flag says.
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .filter(|u| {
            u.status == UserStatus::Active && (scope == Scope::Breach || u.must_reset_password)
        })
        .ok_or_else(invalid_token)?;

    // The new password, checked before the token is spent.
    let policy = super::sign_in_experience::password_policy(&state).await;
    if let Err(violations) = policy.validate(&req.new_password) {
        return Err(ApiError::bad_request(
            "password_policy",
            violations.join("; "),
        ));
    }
    let breach_warning = super::check_breach(&state, &req.new_password).await?;
    if PasswordService::verify_async(req.new_password.clone(), user.password_hash.clone())
        .await
        .unwrap_or(false)
    {
        return Err(ApiError::bad_request(
            "password_reused",
            match scope {
                Scope::StartingPassword => "Choose a new password, not the one you were given",
                Scope::Breach => "Choose a new password, not the one you signed in with",
            },
        ));
    }

    // Spend the token: one atomic delete; a concurrent use that got here first wins.
    if sessions
        .consume_temp(&key)
        .await
        .map_err(ApiError::internal_from)?
        .is_none()
    {
        return Err(invalid_token());
    }

    let new_hash = PasswordService::hash_async(req.new_password.clone())
        .await
        .map_err(ApiError::internal_from)?;
    user.password_history.insert(0, user.password_hash.clone());
    user.password_history
        .truncate(policy.password_history_count.max(1));
    user.must_reset_password = false;
    let now = Utc::now();
    user.updated_at = now;
    state
        .storage
        .users()
        .update_and_set_password(&user, &new_hash, Some(&user.password_history), Some(now))
        .await?;
    // The secret changed: the lockout book starts over (D5)
    super::login::reset_lockout(&state, user.id).await;

    if let Err(e) = state.storage.sessions().delete_all_for_user(user.id).await {
        tracing::error!(user_id = %user.id, error = %e, "Could not end sessions after the starting password was changed");
    }
    let audit = AuditLog::new(user.id, AuditAction::PasswordChanged).with_details(match scope {
        Scope::StartingPassword => "starting password changed at first sign-in",
        Scope::Breach => "password changed after it was found in a breach at sign-in",
    });
    if let Err(e) = state.storage.audit().record_audit(&audit).await {
        tracing::error!(user_id = %user.id, error = %e, "Failed to audit the password change");
    }
    tracing::info!(user_id = %user.id, "Starting password changed");

    let mut body = serde_json::json!({
        "message": "Password changed. Sign in with your new password."
    });
    let warnings = super::warnings(breach_warning);
    if !warnings.is_empty() {
        body["warnings"] = serde_json::json!(warnings);
    }
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    //! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

    use axum::http::{Method, StatusCode};
    use serde_json::{json, Value};
    use treato_common::{UserRole, UserStatus};

    use crate::middleware::suspension_tests::{make_user, session_token};
    use crate::test_support::{app_for, request_json, test_database_url, test_state, TestResponse};

    const START: &str = "Start-Passw0rd-given!";
    const CHOSEN: &str = "Chosen-Passw0rd-mine!";

    async fn login(app: &axum::Router, email: &str, password: &str) -> TestResponse {
        request_json(
            app,
            Method::POST,
            "/login",
            &json!({ "email": email, "password": password }),
        )
        .await
    }

    async fn change(app: &axum::Router, token: &str, password: &str) -> TestResponse {
        request_json(
            app,
            Method::POST,
            "/login/password-change",
            &json!({ "password_change_token": token, "new_password": password }),
        )
        .await
    }

    /// The whole first sign-in of a console-created account: the starting password gets a
    /// change token and no tokens; the token sets a new password once; the person then signs in
    /// normally, and the starting password no longer works.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_console_created_account_changes_its_starting_password_then_signs_in() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (admin_token, _) = session_token(&state, &admin).await;
        let email = format!("starting-{}@example.invalid", uuid::Uuid::new_v4());
        let created = crate::handlers::admin_status_tests::call(
            &app,
            Method::POST,
            "/admin/users",
            &admin_token,
            None,
            Some(json!({ "email": email, "password": START, "email_verified": true })),
        )
        .await;
        assert!(created.status.is_success(), "{}", created.text());
        let user = state
            .storage
            .users()
            .get_by_email(&email)
            .await
            .unwrap()
            .unwrap();
        assert!(user.must_reset_password);

        let res = login(&app, &email, START).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body: Value = res.json();
        assert_eq!(body["password_change_required"], true);
        assert!(body.get("access_token").is_none() && body.get("refresh_token").is_none());
        let token = body["password_change_token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 43);

        let res = change(&app, "not-a-token", CHOSEN).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        // A refused password keeps the token usable.
        let res = change(&app, &token, START).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        let res = change(&app, &token, CHOSEN).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = change(&app, &token, "Another-Passw0rd-x!").await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "single use");

        let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(!stored.must_reset_password);
        let res = login(&app, &email, START).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        let res = login(&app, &email, CHOSEN).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(res.json()["access_token"].is_string(), "{}", res.text());

        for id in [admin.id, user.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    /// Two uses of one change token at once: exactly one sets the password.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_token_is_spent_exactly_once_under_concurrency() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let hash = treato_auth_core::PasswordService::hash(START).unwrap();
        let mut user = treato_common::User::new(
            format!("race-{}@example.invalid", uuid::Uuid::new_v4()),
            hash,
        );
        user.email_verified = true;
        user.must_reset_password = true;
        state.storage.users().create(&user).await.unwrap();
        let answer = super::challenge(&state, &user).await.unwrap();
        let token = answer.password_change_token.unwrap();

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let run = |password: &'static str| {
            let app = app.clone();
            let token = token.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                change(&app, &token, password).await.status
            })
        };
        let (a, b) = tokio::join!(run(CHOSEN), run("Other-Passw0rd-race!"));
        let statuses = [a.unwrap(), b.unwrap()];
        assert_eq!(
            statuses.iter().filter(|s| **s == StatusCode::OK).count(),
            1,
            "{statuses:?}"
        );
        assert!(statuses.contains(&StatusCode::BAD_REQUEST), "{statuses:?}");
        let _ = state.storage.users().delete(user.id).await;
    }
}
