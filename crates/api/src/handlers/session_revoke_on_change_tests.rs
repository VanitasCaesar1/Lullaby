//! Credential changes end the account's other sessions and keep the caller's.
//!
//! `PUT /password` and `POST /account/email/change/:token` revoke every other session of the
//! user; the session the caller's token is bound to survives. `PUT /password` also caps wrong
//! current-password tries (5 per user per 15 minutes) and refuses to run without a cache. The
//! email-change link is single use under concurrency and belongs to the account that asked.
//! DB-backed: every test returns at once when `LULLABY_TEST_DATABASE_URL` is unset; the
//! password tests also need Redis (`LULLABY_TEST_REDIS_URL` or a `redis-server` binary).

use axum::{http::Method, http::StatusCode, Router};
use chrono::Utc;
use lullaby_common::{Credential, CredentialType, User, UserRole, UserStatus};
use lullaby_core::PasswordService;
use serde_json::json;
use uuid::Uuid;

use crate::middleware::suspension_tests::{call, make_user, session_token};
use crate::test_support::{
    app_for, test_database_url, test_redis, test_state, test_state_with_cache, TestRedis,
};
use crate::AppState;

const OLD_PASSWORD: &str = "Old-Passw0rd!x7";
const NEW_PASSWORD: &str = "Brand-New-Passw0rd!x9";

struct Env {
    state: AppState,
    app: Router,
    user: User,
    /// The caller: bearer token and the session it is bound to.
    caller_token: String,
    caller_sid: Uuid,
    /// Another device of the same user.
    other_sid: Uuid,
    _redis: Option<TestRedis>,
}

/// `None` (skip) without a database or, when `with_cache`, without Redis.
async fn env(with_cache: bool) -> Option<Env> {
    test_database_url()?;
    let (state, redis) = if with_cache {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return None;
        };
        (
            test_state_with_cache(redis.cache.clone(), |_| {}).await,
            Some(redis),
        )
    } else {
        (test_state().await, None)
    };
    let app = app_for(state.clone()).await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
    user.password_hash = PasswordService::hash_async(OLD_PASSWORD.to_string())
        .await
        .expect("hash");
    state.storage.users().update(&user).await.expect("update");
    state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();
    let (caller_token, caller_sid) = session_token(&state, &user).await;
    let (_, other_sid) = session_token(&state, &user).await;
    Some(Env {
        state,
        app,
        user,
        caller_token,
        caller_sid,
        other_sid,
        _redis: redis,
    })
}

async fn cleanup(env: &Env) {
    let _ = env.state.storage.users().delete(env.user.id).await;
}

async fn revoked(env: &Env, sid: Uuid) -> bool {
    env.state
        .storage
        .sessions()
        .get(sid)
        .await
        .expect("get session")
        .expect("session exists")
        .is_revoked
}

async fn change_password(env: &Env, current: &str) -> crate::test_support::TestResponse {
    call(
        &env.app,
        Method::PUT,
        "/password",
        &env.caller_token,
        Some(json!({"current_password": current, "new_password": NEW_PASSWORD})),
    )
    .await
}

async fn stored_hash(env: &Env) -> String {
    env.state
        .storage
        .users()
        .get(env.user.id)
        .await
        .expect("get")
        .expect("user exists")
        .password_hash
}

// ---- PUT /password ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn password_change_revokes_other_sessions_and_keeps_the_callers() {
    let Some(env) = env(true).await else { return };

    let res = change_password(&env, OLD_PASSWORD).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    assert!(revoked(&env, env.other_sid).await, "other session survived");
    assert!(
        !revoked(&env, env.caller_sid).await,
        "caller was signed out"
    );
    let still_in = call(&env.app, Method::GET, "/profile", &env.caller_token, None).await;
    assert_eq!(still_in.status, StatusCode::OK, "{}", still_in.text());

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_stores_the_hash_the_history_and_the_change_time() {
    let Some(env) = env(true).await else { return };
    let old_hash = stored_hash(&env).await;

    let res = change_password(&env, OLD_PASSWORD).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let stored = env
        .state
        .storage
        .users()
        .get(env.user.id)
        .await
        .expect("get")
        .expect("user exists");
    assert_ne!(stored.password_hash, old_hash);
    assert!(PasswordService::verify(NEW_PASSWORD, &stored.password_hash).unwrap());
    assert_eq!(stored.password_history.first(), Some(&old_hash));
    assert!(
        stored
            .password_changed_at
            .is_some_and(|at| at > env.user.password_changed_at.unwrap_or(at)),
        "the change time did not move"
    );
    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_current_password_is_capped_at_five_tries() {
    let Some(env) = env(true).await else { return };
    let before = stored_hash(&env).await;

    for _ in 0..5 {
        let res = change_password(&env, "wrong-Password-1!").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    // The sixth try is refused even with the right password.
    let capped = change_password(&env, OLD_PASSWORD).await;
    assert_eq!(capped.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        capped.json()["error"],
        "Too many attempts. Try again later."
    );
    assert_eq!(stored_hash(&env).await, before, "password must not change");
    assert!(!revoked(&env, env.other_sid).await);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_correct_password_resets_the_attempt_budget() {
    let Some(env) = env(true).await else { return };

    for _ in 0..4 {
        let res = change_password(&env, "wrong-Password-1!").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let ok = change_password(&env, OLD_PASSWORD).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());

    // The budget is fresh again: five more wrong tries answer 401, not 429.
    for _ in 0..5 {
        let res = change_password(&env, "wrong-Password-1!").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_change_fails_closed_without_a_cache() {
    let Some(env) = env(false).await else { return };
    let before = stored_hash(&env).await;

    let res = change_password(&env, OLD_PASSWORD).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert_eq!(stored_hash(&env).await, before);
    assert!(!revoked(&env, env.other_sid).await);

    cleanup(&env).await;
}

// ---- POST /account/email/change/:token ---------------------------------------------------

/// Store an email-change request the way `request_email_change` does and return its token.
async fn pending_change(env: &Env, new_email: &str) -> String {
    let token = format!("tok{}", Uuid::new_v4().simple());
    let data = json!({
        "user_id": env.user.id,
        "old_email": env.user.email,
        "new_email": new_email,
        "created_at": Utc::now().timestamp(),
    });
    env.state
        .storage
        .sessions()
        .store_temp(&format!("email_change:{token}"), &data.to_string(), 3600)
        .await
        .expect("store");
    token
}

async fn confirm(env: &Env, bearer: &str, token: &str) -> crate::test_support::TestResponse {
    call(
        &env.app,
        Method::POST,
        &format!("/account/email/change/{token}"),
        bearer,
        None,
    )
    .await
}

fn new_address() -> String {
    format!("changed-{}@example.invalid", Uuid::new_v4())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_change_revokes_other_sessions_and_updates_the_credential_row() {
    let Some(env) = env(false).await else { return };
    let now = Utc::now();
    let old_cred = Credential {
        id: Uuid::new_v4(),
        user_id: env.user.id,
        credential_type: CredentialType::Email,
        identifier: env.user.email.clone(),
        identifier_normalized: env.user.email.to_lowercase(),
        is_verified: true,
        verified_at: Some(now),
        is_primary: true,
        metadata: json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    };
    env.state
        .storage
        .credentials()
        .create(&old_cred)
        .await
        .expect("credential");
    let new_email = new_address();
    let token = pending_change(&env, &new_email).await;

    let res = confirm(&env, &env.caller_token, &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let user = env
        .state
        .storage
        .users()
        .get(env.user.id)
        .await
        .expect("get")
        .expect("user");
    assert_eq!(user.email, new_email);
    assert!(user.email_verified);

    assert!(revoked(&env, env.other_sid).await, "other session survived");
    assert!(
        !revoked(&env, env.caller_sid).await,
        "caller was signed out"
    );

    let emails: Vec<_> = env
        .state
        .storage
        .credentials()
        .list_by_user(env.user.id)
        .await
        .expect("list")
        .into_iter()
        .filter(|c| c.credential_type == CredentialType::Email)
        .collect();
    assert_eq!(emails.len(), 1, "only the new address stays active");
    assert_eq!(emails[0].identifier_normalized, new_email.to_lowercase());
    assert!(emails[0].is_verified && emails[0].is_primary);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_email_change_link_works_once_even_when_opened_twice_at_once() {
    let Some(env) = env(false).await else { return };
    let token = pending_change(&env, &new_address()).await;

    let (a, b) = tokio::join!(
        confirm(&env, &env.caller_token, &token),
        confirm(&env, &env.caller_token, &token),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::BAD_REQUEST],
        "{} / {}",
        a.text(),
        b.text()
    );

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_accounts_bearer_cannot_confirm_or_burn_the_link() {
    let Some(env) = env(false).await else { return };
    let stranger = make_user(&env.state, UserStatus::Active, UserRole::User).await;
    let (stranger_token, _) = session_token(&env.state, &stranger).await;
    let new_email = new_address();
    let token = pending_change(&env, &new_email).await;

    let res = confirm(&env, &stranger_token, &token).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // The owner's link still works, and nobody's address moved before that.
    let unchanged = env
        .state
        .storage
        .users()
        .get(env.user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.email, env.user.email);
    let ok = confirm(&env, &env.caller_token, &token).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());

    let _ = env.state.storage.users().delete(stranger.id).await;
    cleanup(&env).await;
}
