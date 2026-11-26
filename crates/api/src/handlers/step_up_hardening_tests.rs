//! Review fixes on the step-up lane (3 Nov 2026, second round). DB-backed: each test returns at
//! once without `TREATO_TEST_DATABASE_URL`.
//!
//! - Health's hosted passkey enrolment on an account that already has a passkey or the app needs
//!   a `factor_enrol` proof made by one of them, at the start and again at the finish.
//! - `factor_enrol` is spent through the always-on, method-checked proof (not the console guard),
//!   and Health's hosted step-up never writes a proof of a factor-only purpose.
//! - The proof-attempt counter is atomic: a burst of guesses is counted exactly.
//! - Smaller fixes: `factor_proof_required` is coded; `DELETE /2fa/totp` takes no body.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_auth_core::TotpService;
use treato_common::mobile_auth::{
    HealthSecurityTransaction, FACTOR_ONLY_STEP_UP_PURPOSES, HEALTH_CLIENT_ID,
};
use treato_common::{AuthorizationCode, User, UserRole, UserStatus};
use uuid::Uuid;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use super::console_guard::STEP_UP_HEADER;
use super::factor_change_tests::mint_by;
use super::factor_enrol_tests::with_passkey;
use super::health_sso_tests::{request_health_exchange, with_health_client, HEALTH_REDIRECT};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, request_json, send, test_database_url, test_state, test_state_with, TestResponse,
    TEST_ORIGIN,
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

/// A Health session made the way the app makes it (a code exchanged at `/token`), signed in by an
/// SMS code: what someone holding the person's SIM has. Returns its access token and session id.
async fn health_session(state: &AppState, app: &Router, user: &User) -> (String, Uuid) {
    let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
    let now = Utc::now();
    let code = super::health_otp::opaque("ac_");
    state
        .storage
        .codes()
        .create(&AuthorizationCode {
            code: code.clone(),
            client_id: HEALTH_CLIENT_ID.into(),
            user_id: user.id,
            redirect_uri: HEALTH_REDIRECT.into(),
            scopes: vec!["health.session".into(), "offline_access".into()],
            code_challenge: Some(challenge),
            code_challenge_method: Some("S256".into()),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::seconds(120),
            used: false,
            authentication_method: Some("sms".into()),
            assurance_level: Some("baseline".into()),
            security_transaction_id: None,
            amr: vec!["sms".into()],
            acr: None,
            auth_time: Some(now),
            sso_org_id: None,
        })
        .await
        .unwrap();
    let res = request_health_exchange(app, &code, &verifier).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    (
        body["access_token"].as_str().unwrap().to_string(),
        Uuid::parse_str(body["session_id"].as_str().unwrap()).unwrap(),
    )
}

async fn health_post(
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
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", super::health_otp::opaque("idem_"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    send(app, builder.body(Body::from(body.to_string())).unwrap()).await
}

fn enrol_body() -> Value {
    json!({
        "client_id": HEALTH_CLIENT_ID,
        "redirect_uri": HEALTH_REDIRECT,
        "code_challenge": crate::handlers::sso_binding_tests::pkce().1,
        "code_challenge_method": "S256",
        "state": format!("state{}", Uuid::new_v4().simple()),
    })
}

async fn start_enrolment(app: &Router, token: &str, proof: Option<&str>) -> TestResponse {
    health_post(
        app,
        "/v1/security/passkey-enrollments",
        token,
        proof,
        enrol_body(),
    )
    .await
}

/// Health's refusal: `403 {"error": {"code": "step_up_required", "purpose": "factor_enrol"}}`.
fn health_refused(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()["error"]["code"] == "step_up_required"
        && res.json()["error"]["purpose"] == "factor_enrol"
}

struct Fixture {
    state: AppState,
    app: Router,
}

async fn fixture() -> Option<Fixture> {
    test_database_url()?;
    let state = test_state().await;
    with_health_client(&state).await;
    let app = app_for(state.clone()).await;
    Some(Fixture { state, app })
}

/// SIM-swap: a Health session signed in by SMS (no second step when the only factor is a
/// passkey) must not add its own passkey to an account that has a passkey or the app. Only a
/// proof made by one of those factors lets it.
#[tokio::test(flavor = "multi_thread")]
async fn health_passkey_enrolment_on_an_account_with_a_factor_needs_a_factor_proof() {
    let Some(f) = fixture().await else {
        return;
    };
    for kind in ["passkey", "totp"] {
        let user = if kind == "passkey" {
            let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
            with_passkey(&f.state, &user).await;
            user
        } else {
            totp_user(&f.state).await
        };
        let (token, session) = health_session(&f.state, &f.app, &user).await;

        let res = start_enrolment(&f.app, &token, None).await;
        assert!(health_refused(&res), "{kind} bearer alone: {}", res.text());

        // A code to the phone or inbox, or a proof written without a method, is not a factor.
        for method in [Some("otp"), None] {
            let weak = mint_by(
                &f.state,
                &user,
                session,
                "factor_enrol",
                method,
                Duration::seconds(PROOF_TTL),
            )
            .await;
            let res = start_enrolment(&f.app, &token, Some(&weak)).await;
            assert!(
                health_refused(&res),
                "{kind} proof by {method:?}: {}",
                res.text()
            );
        }
        // Another purpose's proof does not do either.
        let other = mint_by(
            &f.state,
            &user,
            session,
            "mfa_change",
            Some("passkey"),
            Duration::seconds(PROOF_TTL),
        )
        .await;
        let res = start_enrolment(&f.app, &token, Some(&other)).await;
        assert!(health_refused(&res), "{kind} wrong purpose: {}", res.text());

        let proof = mint_by(
            &f.state,
            &user,
            session,
            "factor_enrol",
            Some(kind),
            Duration::seconds(PROOF_TTL),
        )
        .await;
        let res = start_enrolment(&f.app, &token, Some(&proof)).await;
        assert_eq!(res.status, StatusCode::CREATED, "{kind}: {}", res.text());
        // Spent once.
        let res = start_enrolment(&f.app, &token, Some(&proof)).await;
        assert!(health_refused(&res), "{kind} replay: {}", res.text());
        let _ = f.state.storage.users().delete(user.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn health_first_factor_needs_no_proof() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (token, _) = health_session(&f.state, &f.app, &user).await;
    let res = start_enrolment(&f.app, &token, None).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let _ = f.state.storage.users().delete(user.id).await;
}

/// The soft authenticator's answer to the challenge a started enrolment holds.
async fn answer_enrolment(state: &AppState, transaction_id: &str) -> Value {
    let transaction = state
        .storage
        .health()
        .get_security_transaction(transaction_id)
        .await
        .unwrap()
        .unwrap();
    let challenge = transaction.webauthn_state.unwrap()["challenge"].clone();
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let created = authenticator
        .do_registration(
            webauthn_rs::prelude::Url::parse(TEST_ORIGIN).unwrap(),
            serde_json::from_value(challenge).unwrap(),
        )
        .unwrap();
    serde_json::to_value(&created).unwrap()
}

async fn finish_enrolment(app: &Router, transaction_id: &str, credential: Value) -> TestResponse {
    request_json(
        app,
        Method::POST,
        "/passkeys/enroll/finish",
        &json!({ "transaction_id": transaction_id, "credential": credential }),
    )
    .await
}

async fn passkey_count(state: &AppState, user: &User) -> usize {
    state
        .storage
        .passkeys()
        .count_for_user(user.id)
        .await
        .unwrap()
}

/// An enrolment started when the account had no factor must not finish once a factor exists: two
/// transactions started together would otherwise add a factor beside the one that was just
/// added.
#[tokio::test(flavor = "multi_thread")]
async fn health_hosted_finish_refuses_a_factor_that_appeared_after_the_start() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (token, _) = health_session(&f.state, &f.app, &user).await;
    let res = start_enrolment(&f.app, &token, None).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let transaction_id = res.json()["transaction_id"].as_str().unwrap().to_string();
    let credential = answer_enrolment(&f.state, &transaction_id).await;

    // A passkey arrives some other way before the page finishes.
    with_passkey(&f.state, &user).await;
    assert_eq!(passkey_count(&f.state, &user).await, 1);

    let res = finish_enrolment(&f.app, &transaction_id, credential).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(
        res.json()["error"]["code"],
        "existing_factor_sign_in_required"
    );
    assert_eq!(passkey_count(&f.state, &user).await, 1, "nothing was added");
    let _ = f.state.storage.users().delete(user.id).await;
}

/// The same enrolment, started with a factor-made proof on an account that has a passkey,
/// finishes: the proof spent at the start is what the finish relies on.
#[tokio::test(flavor = "multi_thread")]
async fn health_hosted_finish_adds_a_passkey_that_was_started_with_a_proof() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    with_passkey(&f.state, &user).await;
    let (token, session) = health_session(&f.state, &f.app, &user).await;
    let proof = mint_by(
        &f.state,
        &user,
        session,
        "factor_enrol",
        Some("passkey"),
        Duration::seconds(PROOF_TTL),
    )
    .await;
    let res = start_enrolment(&f.app, &token, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let transaction_id = res.json()["transaction_id"].as_str().unwrap().to_string();
    let credential = answer_enrolment(&f.state, &transaction_id).await;
    let res = finish_enrolment(&f.app, &transaction_id, credential).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(passkey_count(&f.state, &user).await, 2);
    let _ = f.state.storage.users().delete(user.id).await;
}

/// A transaction written without the proof (a start that predates this rule, or one planted)
/// does not finish on an account that has a factor.
#[tokio::test(flavor = "multi_thread")]
async fn health_hosted_finish_refuses_a_transaction_that_never_had_a_proof() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    with_passkey(&f.state, &user).await;
    let (_, session) = health_session(&f.state, &f.app, &user).await;
    let existing = super::passkey::load_stored_passkeys(&f.state, user.id)
        .await
        .unwrap();
    let (options, registration_state) = f
        .state
        .webauthn
        .start_registration(&user.id.to_string(), &user.email, "Test", &existing)
        .unwrap();
    let now = Utc::now();
    let transaction = HealthSecurityTransaction {
        id: super::health_otp::opaque("pke_"),
        kind: "passkey_enrollment".into(),
        user_id: user.id,
        session_id: session,
        purpose: None,
        redirect_uri: HEALTH_REDIRECT.into(),
        code_challenge: "a".repeat(43),
        state: "b".repeat(22),
        start_idempotency_key: super::health_otp::opaque("idem_"),
        webauthn_state: Some(json!({
            "challenge": options,
            "registration_state": registration_state,
        })),
        completion_code_hash: None,
        completion_idempotency_key: None,
        completion_response: None,
        completed_at: None,
        expires_at: now + Duration::minutes(5),
        created_at: now,
    };
    f.state
        .storage
        .health()
        .reserve_security_transaction(&transaction)
        .await
        .unwrap();
    let credential = answer_enrolment(&f.state, &transaction.id).await;
    let res = finish_enrolment(&f.app, &transaction.id, credential).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(passkey_count(&f.state, &user).await, 1);
    let _ = f.state.storage.users().delete(user.id).await;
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

/// Health's hosted step-up page writes proofs with no method, so it must not write one for a
/// purpose a passkey or the app has to vouch for. Its own purposes still start.
#[tokio::test(flavor = "multi_thread")]
async fn health_hosted_step_up_refuses_factor_only_purposes() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (token, _) = health_session(&f.state, &f.app, &user).await;
    let body = |purpose: &str| {
        json!({
            "purpose": purpose,
            "redirect_uri": HEALTH_REDIRECT,
            "code_challenge": crate::handlers::sso_binding_tests::pkce().1,
            "code_challenge_method": "S256",
            "state": format!("state{}", Uuid::new_v4().simple()),
        })
    };
    let mut refused_purposes: Vec<&str> = FACTOR_ONLY_STEP_UP_PURPOSES.to_vec();
    refused_purposes.push("factor_enrol");
    for purpose in refused_purposes {
        let res = health_post(&f.app, "/v1/security/step-up", &token, None, body(purpose)).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{purpose}: {}",
            res.text()
        );
        assert_eq!(
            res.json()["error"]["code"],
            "factor_proof_required",
            "{purpose}"
        );
    }
    let res = health_post(
        &f.app,
        "/v1/security/step-up",
        &token,
        None,
        body("revoke_other_sessions"),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let _ = f.state.storage.users().delete(user.id).await;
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

/// `start_enrolment` with an idempotency key the caller chooses, and one body for every call.
async fn start_enrolment_keyed(
    app: &Router,
    token: &str,
    proof: Option<&str>,
    key: &str,
    body: &Value,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/v1/security/passkey-enrollments")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", key);
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    send(app, builder.body(Body::from(body.to_string())).unwrap()).await
}

/// N6a: a start retried with the same idempotency key (a lost response) finds its transaction
/// before it spends a proof: the retry answers the same transaction, and a second proof sent with
/// it is not spent, so it still serves another enrolment.
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_health_enrolment_start_does_not_spend_another_proof() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    with_passkey(&f.state, &user).await;
    let (token, session) = health_session(&f.state, &f.app, &user).await;
    let proof = |purpose_method: &'static str| {
        mint_by(
            &f.state,
            &user,
            session,
            "factor_enrol",
            Some(purpose_method),
            Duration::seconds(PROOF_TTL),
        )
    };
    let body = enrol_body();
    let key = super::health_otp::opaque("idem_");

    let first = proof("passkey").await;
    let res = start_enrolment_keyed(&f.app, &token, Some(&first), &key, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let transaction_id = res.json()["transaction_id"].clone();

    // The response was lost; the retry holds a proof that is spent already (or none at all).
    let res = start_enrolment_keyed(&f.app, &token, Some(&first), &key, &body).await;
    assert_eq!(
        res.status,
        StatusCode::CREATED,
        "spent proof: {}",
        res.text()
    );
    assert_eq!(res.json()["transaction_id"], transaction_id);
    let res = start_enrolment_keyed(&f.app, &token, None, &key, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "no proof: {}", res.text());
    assert_eq!(res.json()["transaction_id"], transaction_id);

    // A fresh proof sent with the retry is not spent by it.
    let second = proof("passkey").await;
    let res = start_enrolment_keyed(&f.app, &token, Some(&second), &key, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["transaction_id"], transaction_id);
    let other_key = super::health_otp::opaque("idem_");
    let res = start_enrolment_keyed(&f.app, &token, Some(&second), &other_key, &enrol_body()).await;
    assert_eq!(
        res.status,
        StatusCode::CREATED,
        "the proof the retry carried is still good: {}",
        res.text()
    );
    assert_ne!(res.json()["transaction_id"], transaction_id);

    // Someone else's key is not a replay: another account does not get this transaction.
    let stranger = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (stranger_token, _) = health_session(&f.state, &f.app, &stranger).await;
    let res = start_enrolment_keyed(&f.app, &stranger_token, None, &key, &body).await;
    assert_ne!(res.status, StatusCode::CREATED, "{}", res.text());
    assert!(
        !res.text().contains(transaction_id.as_str().unwrap()),
        "{}",
        res.text()
    );
    for id in [user.id, stranger.id] {
        let _ = f.state.storage.users().delete(id).await;
    }
}

/// N6b: the hosted finish is single-use per started transaction (so per proof): a second finish
/// of the same transaction, even with another valid credential, adds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_hosted_enrolment_finish_adds_one_passkey_per_proof() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    with_passkey(&f.state, &user).await;
    let (token, session) = health_session(&f.state, &f.app, &user).await;
    let proof = mint_by(
        &f.state,
        &user,
        session,
        "factor_enrol",
        Some("passkey"),
        Duration::seconds(PROOF_TTL),
    )
    .await;
    let res = start_enrolment(&f.app, &token, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let transaction_id = res.json()["transaction_id"].as_str().unwrap().to_string();
    let first = answer_enrolment(&f.state, &transaction_id).await;
    let second = answer_enrolment(&f.state, &transaction_id).await;

    let res = finish_enrolment(&f.app, &transaction_id, first).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(passkey_count(&f.state, &user).await, 2);
    let res = finish_enrolment(&f.app, &transaction_id, second).await;
    assert_ne!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        passkey_count(&f.state, &user).await,
        2,
        "one proof, one passkey"
    );
    let _ = f.state.storage.users().delete(user.id).await;
}

/// The same finish, raced: two credentials at once add exactly one passkey.
#[tokio::test(flavor = "multi_thread")]
async fn two_hosted_finishes_at_once_add_one_passkey() {
    let Some(f) = fixture().await else {
        return;
    };
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    with_passkey(&f.state, &user).await;
    let (token, session) = health_session(&f.state, &f.app, &user).await;
    let proof = mint_by(
        &f.state,
        &user,
        session,
        "factor_enrol",
        Some("passkey"),
        Duration::seconds(PROOF_TTL),
    )
    .await;
    let res = start_enrolment(&f.app, &token, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let transaction_id = res.json()["transaction_id"].as_str().unwrap().to_string();
    let mut calls = Vec::new();
    for _ in 0..4 {
        let credential = answer_enrolment(&f.state, &transaction_id).await;
        let app = f.app.clone();
        let id = transaction_id.clone();
        calls.push(tokio::spawn(async move {
            finish_enrolment(&app, &id, credential).await.status
        }));
    }
    let mut ok = 0;
    for call in calls {
        if call.await.unwrap() == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 1, "exactly one finish wins");
    assert_eq!(passkey_count(&f.state, &user).await, 2);
    let _ = f.state.storage.users().delete(user.id).await;
}
