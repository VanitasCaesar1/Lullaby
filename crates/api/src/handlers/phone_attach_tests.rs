//! Phone attach: re-auth on both steps, no number probing, old credential detached, failures
//! fatal.
//!
//! DB-backed: every test returns at once when `TREATO_TEST_DATABASE_URL` is unset. The SMS
//! provider is not reachable from tests, so the OTP-success step is exercised through
//! `commit_attach` and everything before it through the HTTP routes.

use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use treato_auth_core::PasswordService;
use treato_common::{AuditAction, Credential, CredentialType, User};
use uuid::Uuid;

use super::phone_attach::{commit_attach, PHONE_UNUSABLE};
use super::reauth::{REAUTH_FAILED, REAUTH_REQUIRED};
use super::sign_in_experience::tests::authed;
use crate::handlers::reauth::{
    send_reauth_otp,
    test_helpers::{mail_state, MailStub},
};
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{
    app_for, test_database_url, test_redis, test_state, test_state_with_cache, TestRedis,
};
use crate::AppState;
use axum::{extract::State, Extension};
use treato_common::factor::{AttachProof, PhoneAttachment};

const PASSWORD: &str = "Current-Password-4711!";

/// How the phones these tests attach were proved.
fn attachment() -> PhoneAttachment {
    PhoneAttachment {
        amr: vec!["password".into()],
        sso_org_id: None,
        proof: AttachProof::Password,
        via_factor: None,
    }
}

fn unique_phone() -> String {
    format!("+9197{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

/// A stored user. `password`: set or not; `phone`: `Some((number, verified))`.
async fn make_user(state: &AppState, password: Option<&str>, phone: Option<(&str, bool)>) -> User {
    let hash = match password {
        Some(p) => PasswordService::hash_async(p.to_string()).await.unwrap(),
        None => String::new(),
    };
    let mut user = User::new(format!("attach-{}@example.invalid", Uuid::new_v4()), hash);
    user.phone = phone.map(|(p, _)| p.to_string());
    user.phone_verified = phone.is_some_and(|(_, v)| v);
    state.storage.users().create(&user).await.unwrap();
    user
}

fn phone_credential(user_id: Uuid, phone: &str) -> Credential {
    let now = chrono::Utc::now();
    Credential {
        id: Uuid::new_v4(),
        user_id,
        credential_type: CredentialType::Phone,
        identifier: phone.to_string(),
        identifier_normalized: phone.to_string(),
        is_verified: true,
        verified_at: Some(now),
        is_primary: true,
        metadata: json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    }
}

/// Live cache (the send cap needs one) and SMS "enabled" so `send` reaches the collision check;
/// a collision returns before anything is sent.
async fn sms_enabled_state(redis: &TestRedis) -> AppState {
    test_state_with_cache(redis.cache.clone(), |c| {
        c.sms.enabled = true;
        c.sms.customer_id = "test-customer".into();
        c.sms.password = "test-password".into();
    })
    .await
}

async fn post(
    app: &axum::Router,
    uri: &str,
    token: &str,
    body: serde_json::Value,
) -> crate::test_support::TestResponse {
    authed(app, Method::POST, uri, token, Some(&body)).await
}

async fn cleanup(state: &AppState, users: &[&User]) {
    for u in users {
        state.storage.users().delete(u.id).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn both_steps_demand_the_password_of_a_password_account() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let old = unique_phone();
    let user = make_user(&state, Some(PASSWORD), Some((&old, true))).await;
    let (token, _) = session_token(&state, &user).await;
    let new = unique_phone();

    for uri in ["/phone/attach/send", "/phone/attach/verify"] {
        let body = json!({ "phone": new, "code": "123456" });
        let res = post(&app, uri, &token, body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}: {}", res.text());
        assert_eq!(res.json()["error"], REAUTH_REQUIRED, "{uri}");

        let body = json!({ "phone": new, "code": "123456", "password": "not-the-password" });
        let res = post(&app, uri, &token, body).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{uri}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], REAUTH_FAILED, "{uri}");
    }

    // The right password gets past the proof (SMS is not configured in tests: 503, not 4xx).
    let body = json!({ "phone": new, "password": PASSWORD });
    let res = post(&app, "/phone/attach/send", &token, body).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    cleanup(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passwordless_account_with_a_phone_needs_an_otp_and_without_one_a_phone_needs_nothing() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let new = unique_phone();

    // Passwordless with a verified phone: a bearer token alone is refused.
    let old = unique_phone();
    let with_phone = make_user(&state, None, Some((&old, true))).await;
    let (token, _) = session_token(&state, &with_phone).await;
    let res = post(&app, "/phone/attach/send", &token, json!({ "phone": new })).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], REAUTH_REQUIRED);

    // Passwordless with an unverified phone and no verified email: nothing to prove with, so
    // no proof is asked (this fails later, at the SMS step, not at the proof).
    let unverified = make_user(&state, None, Some((&unique_phone(), false))).await;
    let (token, _) = session_token(&state, &unverified).await;
    let res = post(&app, "/phone/attach/send", &token, json!({ "phone": new })).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );

    // No password and no phone (a social account): may attach its first phone without proof.
    let bare = make_user(&state, None, None).await;
    let (token, _) = session_token(&state, &bare).await;
    let res = post(&app, "/phone/attach/send", &token, json!({ "phone": new })).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    cleanup(&state, &[&with_phone, &unverified, &bare]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_number_owned_elsewhere_gets_the_fixed_400_not_a_409() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (TREATO_TEST_REDIS_URL or redis-server)");
        return;
    };
    let state = sms_enabled_state(&redis).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, Some(PASSWORD), None).await;
    let (token, _) = session_token(&state, &user).await;

    // Owner 1: verified phone credential. Owner 2: legacy users.phone column only.
    let by_credential = unique_phone();
    let owner1 = make_user(&state, None, None).await;
    state
        .storage
        .credentials()
        .create(&phone_credential(owner1.id, &by_credential))
        .await
        .unwrap();
    let by_column = unique_phone();
    let owner2 = make_user(&state, None, Some((&by_column, true))).await;

    for taken in [&by_credential, &by_column] {
        for uri in ["/phone/attach/send", "/phone/attach/verify"] {
            let body = json!({ "phone": taken, "code": "123456", "password": PASSWORD });
            let res = post(&app, uri, &token, body).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}: {}", res.text());
            assert_eq!(res.json()["error"], PHONE_UNUSABLE, "{uri}");
        }
    }
    cleanup(&state, &[&user, &owner1, &owner2]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn attaching_a_new_phone_detaches_the_old_one_and_is_audited() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let old = unique_phone();
    let new = unique_phone();
    let user = make_user(&state, Some(PASSWORD), Some((&old, true))).await;
    state
        .storage
        .credentials()
        .create(&phone_credential(user.id, &old))
        .await
        .unwrap();

    commit_attach(&state, &HeaderMap::new(), user.clone(), &new, &attachment())
        .await
        .unwrap();

    let after = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(after.phone.as_deref(), Some(new.as_str()));
    assert!(after.phone_verified);

    let active: Vec<String> = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.credential_type == CredentialType::Phone)
        .map(|c| c.identifier_normalized)
        .collect();
    assert_eq!(active, vec![new.clone()], "only the new phone signs in");
    // The old number no longer resolves to a credential.
    assert!(state
        .storage
        .credentials()
        .find_by_identifier(CredentialType::Phone, &old)
        .await
        .unwrap()
        .is_none());

    let logs = state
        .storage
        .audit()
        .get_user_audit_logs(user.id, 20)
        .await
        .unwrap();
    let entry = logs
        .iter()
        .find(|l| l.action == AuditAction::PhoneChanged)
        .expect("a change record");
    assert_eq!(entry.details.as_deref(), Some("phone changed"));
    assert!(!entry.details.as_deref().unwrap_or("").contains(&new));
    cleanup(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_users_update_is_an_error_and_leaves_no_credential_behind() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let taken = unique_phone();
    // users.phone is unique: the other account's row makes the update fail.
    let owner = make_user(&state, None, Some((&taken, true))).await;
    let user = make_user(&state, Some(PASSWORD), None).await;

    let err = commit_attach(
        &state,
        &HeaderMap::new(),
        user.clone(),
        &taken,
        &attachment(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let phone_credentials = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.credential_type == CredentialType::Phone)
        .count();
    assert_eq!(phone_credentials, 0, "the new credential was rolled back");
    let after = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert!(after.phone.is_none());
    cleanup(&state, &[&owner, &user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_account_with_nothing_to_prove_with_attaches_without_proof() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let new = unique_phone();
    let body = json!({ "phone": new, "code": "123456" });

    // No password, no phone, but a verified email: proof required.
    let mut with_email = User::new(
        format!("attach-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    with_email.email_verified = true;
    state.storage.users().create(&with_email).await.unwrap();
    let (token, _) = session_token(&state, &with_email).await;
    let res = post(&app, "/phone/attach/verify", &token, body.clone()).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], REAUTH_REQUIRED);

    // Same account without a verified email: nothing to prove with, so the proof is skipped and
    // the request fails at the OTP step instead.
    let bare = make_user(&state, None, None).await;
    let (token, _) = session_token(&state, &bare).await;
    let res = post(&app, "/phone/attach/verify", &token, body.clone()).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_ne!(res.json()["error"], REAUTH_REQUIRED);

    // A verified phone credential row is a phone even though users.phone is empty.
    let credential_only = make_user(&state, None, None).await;
    state
        .storage
        .credentials()
        .create(&phone_credential(credential_only.id, &unique_phone()))
        .await
        .unwrap();
    let (token, _) = session_token(&state, &credential_only).await;
    for uri in ["/phone/attach/send", "/phone/attach/verify"] {
        let res = post(&app, uri, &token, body.clone()).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}: {}", res.text());
        assert_eq!(res.json()["error"], REAUTH_REQUIRED, "{uri}");
    }
    cleanup(&state, &[&with_email, &bare, &credential_only]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_email_proof_at_send_covers_verify() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (TREATO_TEST_REDIS_URL or redis-server)");
        return;
    };
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;

    // Passwordless, verified email, an unverified phone on file: changing a number, proof by
    // email.
    let mut user = User::new(
        format!("attach-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.email_verified = true;
    user.phone = Some(unique_phone());
    user.phone_verified = false;
    state.storage.users().create(&user).await.unwrap();
    let (token, _) = session_token(&state, &user).await;
    let new = unique_phone();

    let sent = send_reauth_otp(State(state.clone()), Extension(user.id))
        .await
        .unwrap()
        .0;
    assert!(!sent.request_id.is_empty());
    let code = stub.last_code().expect("code mailed");

    // `send` takes the proof (and then stops at SMS, which tests do not configure).
    let body = json!({ "phone": new, "request_id": sent.request_id, "otp": code });
    let res = post(&app, "/phone/attach/send", &token, body).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );

    // `verify` for that number needs no second code: it gets past the proof and stops at the
    // missing SMS code. Another number is not covered.
    let body = json!({ "phone": new, "code": "123456" });
    let res = post(&app, "/phone/attach/verify", &token, body).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_ne!(res.json()["error"], REAUTH_REQUIRED);
    let body = json!({ "phone": unique_phone(), "code": "123456" });
    let res = post(&app, "/phone/attach/verify", &token, body).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], REAUTH_REQUIRED);

    // The code itself was spent at `send`.
    let again = json!({ "phone": new, "request_id": sent.request_id, "otp": code });
    let res = post(&app, "/phone/attach/send", &token, again).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    cleanup(&state, &[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn send_is_capped_per_user_and_fails_closed_without_a_cache() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (TREATO_TEST_REDIS_URL or redis-server)");
        return;
    };
    let state = sms_enabled_state(&redis).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, Some(PASSWORD), None).await;
    let (token, _) = session_token(&state, &user).await;
    // Numbers owned elsewhere answer 400 after the cap is counted, so nothing is sent.
    let taken = unique_phone();
    let owner = make_user(&state, None, Some((&taken, true))).await;

    for n in 1..=5 {
        let res = post(
            &app,
            "/phone/attach/send",
            &token,
            json!({ "phone": taken }),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "call {n}: {}",
            res.text()
        );
    }
    let res = post(
        &app,
        "/phone/attach/send",
        &token,
        json!({ "phone": taken }),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());

    // No cache: the cap cannot be counted, so the request is refused.
    let no_cache = test_state_with_cache(
        treato_storage::CacheStore::connect(&treato_common::CacheConfig {
            enabled: false,
            ..Default::default()
        })
        .await,
        |c| {
            c.sms.enabled = true;
            c.sms.customer_id = "test-customer".into();
            c.sms.password = "test-password".into();
        },
    )
    .await;
    let app = app_for(no_cache).await;
    let res = post(
        &app,
        "/phone/attach/send",
        &token,
        json!({ "phone": taken }),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    cleanup(&state, &[&user, &owner]).await;
}

/// A phone this creates keeps how it was proved (the password, here, in a session signed in by an
/// authenticator app); one the account already had as an unproven credential (`add_credential`)
/// is verified by the attach and keeps its own record, so attaching cannot launder it.
#[tokio::test(flavor = "multi_thread")]
async fn an_attached_phone_keeps_its_proof_and_an_existing_credential_keeps_its_own() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let user = make_user(&state, Some(PASSWORD), None).await;
    let proved = PhoneAttachment {
        amr: vec!["password".into(), "totp".into()],
        sso_org_id: None,
        proof: AttachProof::Password,
        via_factor: Some("totp".into()),
    };
    let first = unique_phone();
    commit_attach(&state, &HeaderMap::new(), user.clone(), &first, &proved)
        .await
        .unwrap();
    let rows = state
        .storage
        .credentials()
        .phone_provenance(user.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].is_verified);
    assert_eq!(rows[0].attachment.as_ref(), Some(&proved));

    // An unproven credential the account added, then attached with a password proof.
    let added = unique_phone();
    let unproven = PhoneAttachment {
        amr: vec!["email_otp".into()],
        sso_org_id: None,
        proof: AttachProof::None,
        via_factor: None,
    };
    let mut credential = phone_credential(user.id, &added);
    credential.is_verified = false;
    credential.verified_at = None;
    state
        .storage
        .credentials()
        .create_phone(&credential, &unproven)
        .await
        .unwrap();
    commit_attach(&state, &HeaderMap::new(), user.clone(), &added, &proved)
        .await
        .unwrap();
    let rows = state
        .storage
        .credentials()
        .phone_provenance(user.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "the old phone was detached");
    assert!(rows[0].is_verified);
    assert_eq!(rows[0].attachment.as_ref(), Some(&unproven));
    cleanup(&state, &[&user]).await;
}
