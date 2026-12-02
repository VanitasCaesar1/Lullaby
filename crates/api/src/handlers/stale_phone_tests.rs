//! A phone number unused for a long time (`super::stale_phone`), in process.
//!
//! DB-backed: returns at once when `LULLABY_TEST_DATABASE_URL` is unset. One test, because it
//! changes the shared sign-in experience row and puts it back; the logins it makes are its own and
//! other tests' fresh logins are never stale.

use chrono::{Duration, Utc};
use lullaby_common::{Credential, CredentialType, User};
use uuid::Uuid;

use super::mfa_policy::SignInOutcome;
use super::org_sign_in::SignInError;
use super::otp::{sign_in_proven, OtpVerifyRequest};
use crate::error::ErrorCode;
use crate::test_support::{test_database_url, test_state_with};
use crate::AppState;

fn unique_phone() -> String {
    format!("+9197{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

/// A phone login on the legacy column, with a verified email, made `age_days` ago and never
/// signed in since.
async fn legacy_login(state: &AppState, age_days: i64) -> User {
    let mut user = User::new_with_phone(unique_phone());
    user.email = format!("stale-{}@example.invalid", Uuid::new_v4().simple());
    user.email_verified = true;
    user.created_at = Utc::now() - Duration::days(age_days);
    state.storage.users().create(&user).await.unwrap();
    user
}

/// A phone-only login whose phone credential was verified `age_days` ago.
async fn credential_login(state: &AppState, age_days: i64) -> User {
    let phone = unique_phone();
    let mut user = User::new_with_phone(phone.clone());
    let then = Utc::now() - Duration::days(age_days);
    user.created_at = then;
    state.storage.users().create(&user).await.unwrap();
    let cred = Credential {
        id: Uuid::new_v4(),
        user_id: user.id,
        credential_type: CredentialType::Phone,
        identifier: phone.clone(),
        identifier_normalized: phone,
        is_verified: true,
        verified_at: Some(then),
        is_primary: true,
        metadata: serde_json::json!({}),
        created_at: then,
        updated_at: then,
        detached_at: None,
    };
    state.storage.credentials().create(&cred).await.unwrap();
    user
}

async fn sign_in(state: &AppState, user: &User) -> Result<(), SignInError> {
    let phone = user.phone.clone().unwrap();
    let req = OtpVerifyRequest {
        identifier: phone.clone(),
        code: Some("123456".to_string()),
        client_id: None,
        app_source: None,
    };
    let outcome = sign_in_proven(state, &axum::http::HeaderMap::new(), &req, &phone).await?;
    assert!(
        matches!(outcome.0, SignInOutcome::Tokens(_)),
        "signed in with tokens"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_number_is_refused_and_a_fresh_one_signs_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let store = state.storage.sign_in_experience();
    let original = store.get().await.unwrap();

    let old = legacy_login(&state, 400).await;
    let fresh = legacy_login(&state, 3).await;
    let old_phone_only = credential_login(&state, 400).await;

    // Off: an old login signs in as before.
    let mut off = original.clone();
    off.stale_phone_days = None;
    store.update(&off, None).await.unwrap();
    sign_in(&state, &old).await.expect("rule off: signs in");

    // On at 180 days. The sign-in above marked `old` used, so a new old login is needed.
    let old = legacy_login(&state, 400).await;
    let mut on = original.clone();
    on.stale_phone_days = Some(180);
    store.update(&on, None).await.unwrap();

    let outcome = sign_in(&state, &old).await;
    store.update(&original, None).await.unwrap();

    match outcome {
        Err(SignInError::Api(refusal)) => {
            assert_eq!(refusal.error_code(), ErrorCode::PhoneSignInStale);
            assert_eq!(
                refusal.field("email_hint"),
                Some(&serde_json::json!("s***@example.invalid"))
            );
        }
        Err(other) => panic!("expected the stale refusal, got {other:?}"),
        Ok(()) => panic!("a stale number signed in"),
    }
    // The refusal changed nothing: the login is still unused.
    let after = state.storage.users().get(old.id).await.unwrap().unwrap();
    assert_eq!(after.last_login, None);

    store.update(&on, None).await.unwrap();
    // A login made 3 days ago signs in.
    let fresh_outcome = sign_in(&state, &fresh).await;
    // A phone-only login whose credential was verified 400 days ago, with no session since: refused
    // without a hint.
    let phone_only_outcome = sign_in(&state, &old_phone_only).await;
    store.update(&original, None).await.unwrap();

    fresh_outcome.expect("a fresh number signs in");
    match phone_only_outcome {
        Err(SignInError::Api(refusal)) => {
            assert_eq!(refusal.error_code(), ErrorCode::PhoneSignInStale);
            assert_eq!(refusal.field("email_hint"), None);
        }
        Err(other) => panic!("expected the stale refusal, got {other:?}"),
        Ok(()) => panic!("a stale phone-only number signed in"),
    }

    for user in [&old, &fresh, &old_phone_only] {
        state.storage.users().delete(user.id).await.unwrap();
    }
}
