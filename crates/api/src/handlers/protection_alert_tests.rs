//! The Wave 6 account alerts, raised where the protection signals and the lockout book trip
//! (row 6.14): a lockout, failures from several addresses, a sign-in that follows them.
//!
//! DB-backed, and Redis where the signal is a counter: each returns at once without
//! `LULLABY_TEST_DATABASE_URL` (or a Redis), and fails under `LULLABY_REQUIRE_DB=1` /
//! `LULLABY_REQUIRE_REDIS=1`. The mail provider is a local stub of Resend.

use std::time::Duration;

use axum::http::{Method, StatusCode};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::User;
use lullaby_core::PasswordService;
use lullaby_storage::audit::AuditEventFilter;
use serde_json::json;
use uuid::Uuid;

use super::security_alert_tests::{mail_config, mail_stub};
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_state_with, test_state_with_cache,
};
use crate::AppState;

const PASSWORD: &str = "Correct-Horse-Battery-4711!";
/// The client address the tests sign in from: it must never reach an alert.
const CLIENT_IP_PREFIX: &str = "203.0.113.";

fn client_ip() -> String {
    format!(
        "{CLIENT_IP_PREFIX}{}",
        (Uuid::new_v4().as_u128() % 250) as u8 + 1
    )
}

async fn password_user(state: &AppState, phone_only: bool) -> User {
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = if phone_only {
        let mut u = User::new_with_phone(format!(
            "+9194{:08}",
            Uuid::new_v4().as_u128() % 100_000_000
        ));
        u.password_hash = hash;
        u.phone_verified = true;
        u
    } else {
        let mut u = User::new(
            format!("alert-{}@example.invalid", Uuid::new_v4().simple()),
            hash,
        );
        u.email_verified = true;
        u
    };
    user.status = lullaby_common::UserStatus::Active;
    state.storage.users().create(&user).await.unwrap();
    user
}

async fn wrong_password(app: &axum::Router, user: &User, phone_only: bool) -> StatusCode {
    let (path, body) = if phone_only {
        (
            "/login/phone",
            json!({"phone": user.phone, "password": "Wrong-Passw0rd-nope!"}),
        )
    } else {
        (
            "/login",
            json!({"email": user.email, "password": "Wrong-Passw0rd-nope!"}),
        )
    };
    request_json_with(
        app,
        Method::POST,
        path,
        &body,
        &[("x-real-ip", client_ip().as_str())],
    )
    .await
    .status
}

async fn events(state: &AppState, user: &User, key: &str) -> Vec<StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some(key.to_string()),
            target_id: Some(user.id.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

#[tokio::test(flavor = "multi_thread")]
async fn locking_an_account_raises_account_locked_and_emails_the_holder() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(mail_config(base)).await;
    let app = app_for(state.clone()).await;
    let user = password_user(&state, false).await;
    let max = state.config.security.max_login_attempts;

    for n in 1..max {
        assert_eq!(
            wrong_password(&app, &user, false).await,
            StatusCode::UNAUTHORIZED,
            "{n}"
        );
    }
    assert!(events(&state, &user, "Security.Account.Locked")
        .await
        .is_empty());
    // The failure that starts the lock raises the alert.
    wrong_password(&app, &user, false).await;
    let raised = events(&state, &user, "Security.Account.Locked").await;
    assert_eq!(raised.len(), 1);
    assert_eq!(
        raised[0].metadata.as_ref().unwrap()["alert"],
        "account_locked"
    );
    assert_eq!(mail.wait_for(&user.email, 1).await, 1);

    // Nothing the holder is sent or the hook carries names an address of the client.
    let sent = mail.to(&user.email)[0].to_string();
    assert!(!sent.contains(CLIENT_IP_PREFIX), "{sent}");
    let stored = serde_json::to_string(&raised[0]).unwrap();
    assert!(!stored.contains(CLIENT_IP_PREFIX), "{stored}");
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_only_account_raises_the_event_and_sends_no_email() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(mail_config(base)).await;
    let app = app_for(state.clone()).await;
    let user = password_user(&state, true).await;
    for _ in 0..state.config.security.max_login_attempts {
        wrong_password(&app, &user, true).await;
    }
    assert_eq!(
        events(&state, &user, "Security.Account.Locked").await.len(),
        1
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        mail.sent.lock().unwrap().is_empty(),
        "no address, no e-mail"
    );
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failures_from_four_addresses_alert_once_and_a_sign_in_after_them_alerts_again() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = crate::test_support::test_redis().await else {
        return;
    };
    let (base, mail) = mail_stub().await;
    let state = test_state_with_cache(redis.cache.clone(), mail_config(base)).await;
    let app = app_for(state.clone()).await;
    let user = password_user(&state, false).await;

    // Three distinct addresses: below the soft level of S2.
    for host in 0..3u8 {
        wrong_password_from(&app, &user, &format!("198.51.100.{}", 10 + host)).await;
    }
    assert!(events(&state, &user, "Security.Account.AttackSuspected")
        .await
        .is_empty());
    // The fourth reaches it: one event and one e-mail, and a fifth address adds neither.
    wrong_password_from(&app, &user, "198.51.100.13").await;
    assert_eq!(
        events(&state, &user, "Security.Account.AttackSuspected")
            .await
            .len(),
        1
    );
    assert_eq!(mail.wait_for(&user.email, 1).await, 1);
    wrong_password_from(&app, &user, "198.51.100.14").await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        events(&state, &user, "Security.Account.AttackSuspected")
            .await
            .len(),
        1
    );

    // The password is then guessed: a sign-in that follows the failures is its own alert (the
    // lockout it did not trigger: five failures from five addresses lock too, so clear it).
    state.storage.lockout().reset(user.id).await.unwrap();
    let res = request_json_with(
        &app,
        Method::POST,
        "/login",
        &json!({"email": user.email, "password": PASSWORD}),
        &[("x-real-ip", "198.51.100.15")],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        events(&state, &user, "Security.Account.SignInAfterFailures")
            .await
            .len(),
        1
    );
    let _ = state.storage.users().delete(user.id).await;
}

async fn wrong_password_from(app: &axum::Router, user: &User, ip: &str) {
    let res = request_json_with(
        app,
        Method::POST,
        "/login",
        &json!({"email": user.email, "password": "Wrong-Passw0rd-nope!"}),
        &[("x-real-ip", ip)],
    )
    .await;
    assert!(res.status == StatusCode::UNAUTHORIZED || res.status == StatusCode::FORBIDDEN);
}
