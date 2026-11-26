//! Review fixes on the step-up lane (3 Nov 2026, second round). DB-backed: each test returns at
//! once without `TREATO_TEST_DATABASE_URL`.
//!
//! - `factor_enrol` is spent through the always-on, method-checked proof (not the console guard).
//! - The proof-attempt counter is atomic: a burst of guesses is counted exactly.
//! - Smaller fixes: `factor_proof_required` is coded; `DELETE /2fa/totp` takes no body.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Duration;
use serde_json::{json, Value};
use treato_auth_core::TotpService;
use treato_common::step_up::FACTOR_ONLY_STEP_UP_PURPOSES;
use treato_common::{User, UserRole, UserStatus};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::factor_change_tests::mint_by;
use super::factor_enrol_tests::with_passkey;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, send, test_database_url, test_state, test_state_with, TestResponse,
};
use crate::AppState;

const PROOF_TTL: i64 = 300;

async fn totp_user(state: &AppState) -> User {
    let mut user = make_user(state, UserStatus::Active, UserRole::User).await;
    let secret = TotpService::generate_secret().unwrap();
    user.totp_secret = Some(secret.clone());
    user.totp_enabled = true;
    state.storage.users().update(&user).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(user.id, Some(&secret), true, &[])
        .await
        .unwrap();
    user
}

struct Fixture {
    state: AppState,
    app: Router,
}

async fn fixture() -> Option<Fixture> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    Some(Fixture { state, app })
}

async fn post_json(
    app: &Router,
    uri: &str,
    token: &str,
    proof: Option<&str>,
    body: Value,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    send(app, builder.body(Body::from(body.to_string())).unwrap()).await
}

/// `403 step_up_required`; passkey registration also names the purpose, `POST /2fa/totp/setup`
/// keeps its plain `{"error"}` shape.
fn enrol_refused(res: &TestResponse, uri: &str) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()["error"] == "step_up_required"
        && (uri == "/2fa/totp/setup" || res.json()["purpose"] == "factor_enrol")
}

/// `factor_enrol` is spent through the always-on proof check (so the console switch does not
/// turn it off) and only a proof a passkey or the app made counts.
#[tokio::test(flavor = "multi_thread")]
async fn factor_enrol_is_always_on_and_only_a_passkey_or_app_proof_counts() {
    if test_database_url().is_none() {
        return;
    }
    for console_guard in [false, true] {
        let state = test_state_with(|c| c.security.console_step_up_required = console_guard).await;
        let app = app_for(state.clone()).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        with_passkey(&state, &user).await;
        let (token, session) = session_token(&state, &user).await;
        for uri in ["/2fa/passkey/register/start", "/2fa/totp/setup"] {
            let res = post_json(&app, uri, &token, None, json!({})).await;
            assert!(
                enrol_refused(&res, uri),
                "guard {console_guard} {uri} without a proof: {} {}",
                res.status,
                res.text()
            );
            for method in [Some("otp"), None] {
                let weak = mint_by(
                    &state,
                    &user,
                    session,
                    "factor_enrol",
                    method,
                    Duration::seconds(PROOF_TTL),
                )
                .await;
                let res = post_json(&app, uri, &token, Some(&weak), json!({})).await;
                assert!(
                    enrol_refused(&res, uri),
                    "guard {console_guard} {uri} proof by {method:?}: {} {}",
                    res.status,
                    res.text()
                );
            }
            let proof = mint_by(
                &state,
                &user,
                session,
                "factor_enrol",
                Some("passkey"),
                Duration::seconds(PROOF_TTL),
            )
            .await;
            let res = post_json(&app, uri, &token, Some(&proof), json!({})).await;
            assert_eq!(
                res.status,
                StatusCode::OK,
                "guard {console_guard} {uri} with a passkey proof: {}",
                res.text()
            );
        }
        let _ = state.storage.users().delete(user.id).await;
    }
}

/// Thirty guesses at once stop at the cap: the counter is one atomic statement, not a read then
/// a write.
#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_attempts_is_counted_exactly() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let key = format!("burst:{}", Uuid::new_v4());
    let mut tasks = Vec::new();
    for _ in 0..30 {
        let state = state.clone();
        let key = key.clone();
        tasks.push(tokio::spawn(async move {
            state
                .storage
                .audit()
                .check_email_rate_limit(&key, 300, 10)
                .await
                .unwrap()
        }));
    }
    let mut allowed = 0;
    let mut counts = Vec::new();
    for task in tasks {
        let (ok, count) = task.await.unwrap();
        allowed += usize::from(ok);
        counts.push(count);
    }
    counts.sort_unstable();
    assert_eq!(allowed, 10, "exactly ten of thirty are allowed");
    // The window keeps the newest ten stamps, so the count stops at eleven: the ten allowed
    // attempts were each counted once, and every refusal reads "over the cap".
    let mut want: Vec<u32> = (1..=11).collect();
    want.extend(std::iter::repeat_n(11, 19));
    assert_eq!(counts, want, "every allowed attempt counted once");
    state
        .storage
        .audit()
        .reset_email_rate_limit(&key)
        .await
        .unwrap();
}

/// Parallel wrong codes at `DELETE /2fa/totp` reach the check at most ten times in the window.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_authenticator_guesses_are_capped_at_ten() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = totp_user(&f.state).await;
    let (token, _) = session_token(&f.state, &user).await;
    let mut tasks = Vec::new();
    for _ in 0..30 {
        let app = f.app.clone();
        let token = token.clone();
        tasks.push(tokio::spawn(async move {
            let request = Request::builder()
                .method(Method::DELETE)
                .uri("/2fa/totp")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": "000000" }).to_string()))
                .unwrap();
            send(&app, request).await.status
        }));
    }
    let mut checked = 0;
    let mut capped = 0;
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::UNAUTHORIZED => checked += 1,
            StatusCode::TOO_MANY_REQUESTS => capped += 1,
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(checked, 10, "at most ten guesses are checked");
    assert_eq!(capped, 20);
    assert!(
        f.state
            .storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap()
            .totp_enabled
    );
    let _ = f.state.storage.users().delete(user.id).await;
}

/// A code to the phone or inbox for a factor-change purpose is `400` with the code
/// `factor_proof_required` in the body, which a client can match.
#[tokio::test(flavor = "multi_thread")]
async fn factor_proof_required_is_a_coded_error() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = totp_user(&f.state).await;
    let (token, _) = session_token(&f.state, &user).await;
    for purpose in FACTOR_ONLY_STEP_UP_PURPOSES {
        let res = post_json(
            &f.app,
            "/account/step-up",
            &token,
            None,
            json!({ "purpose": purpose, "method": "otp", "request_id": "x", "otp": "123456" }),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{purpose}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "factor_proof_required", "{purpose}");
        assert!(res.json()["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()));
    }
    let _ = f.state.storage.users().delete(user.id).await;
}

/// A proof is the whole request: `DELETE /2fa/totp` with no body at all reaches the proof check.
#[tokio::test(flavor = "multi_thread")]
async fn switching_the_app_off_with_a_proof_needs_no_body() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = totp_user(&f.state).await;
    let (token, session) = session_token(&f.state, &user).await;
    let delete = |proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::DELETE)
            .uri("/2fa/totp")
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(proof) = proof {
            builder = builder.header(STEP_UP_HEADER, proof);
        }
        builder.body(Body::empty()).unwrap()
    };
    // No body, no proof: the refusal that names the purpose, not a body-parse error.
    let res = send(&f.app, delete(None)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["purpose"], "mfa_change");
    let proof = mint_by(
        &f.state,
        &user,
        session,
        "mfa_change",
        Some("totp"),
        Duration::seconds(PROOF_TTL),
    )
    .await;
    let res = send(&f.app, delete(Some(proof))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = f.state.storage.users().delete(user.id).await;
}
