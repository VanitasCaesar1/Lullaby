//! A sign-in code lands in the account that proved the identifier, never in one that only typed
//! it (security audit 30 Oct 2026, `proven_identifier`). Each test is an attack that worked
//! before the fix: the squatter's account was found, its row marked verified, and the code holder
//! signed into it.
//!
//! DB-backed: every test returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::http::HeaderMap;
use chrono::{Duration, Utc};
use treato_common::{Credential, CredentialType, Session, User};
use uuid::Uuid;

use super::proven_identifier::{settle_proven, ClaimAnswer};
use crate::test_support::{test_database_url, test_state};
use crate::AppState;

fn phone_number() -> String {
    format!("+9196{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

fn email_address() -> String {
    format!("victim-{}@example.com", Uuid::new_v4().simple())
}

fn credential(user_id: Uuid, kind: CredentialType, identifier: &str, verified: bool) -> Credential {
    let now = Utc::now();
    Credential {
        id: Uuid::new_v4(),
        user_id,
        credential_type: kind,
        identifier: identifier.to_string(),
        identifier_normalized: identifier.to_string(),
        is_verified: verified,
        verified_at: verified.then_some(now),
        is_primary: false,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    }
}

/// An account with a proven email address of its own: the attacker of most tests.
async fn proven_account(state: &AppState) -> User {
    let mut user = User::new(email_address(), String::new());
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    user
}

/// What `POST /register` made before it closed: an address nobody proved, and a password.
async fn squatted_account(state: &AppState, email: &str) -> User {
    let hash = treato_auth_core::PasswordService::hash("squatter-Pass-8812").unwrap();
    let user = User::new(email.to_string(), hash);
    state.storage.users().create(&user).await.unwrap();
    user
}

fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        crate::client_ip::CLIENT_IP_HEADER,
        crate::test_http::own_ip().parse().unwrap(),
    );
    headers
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_code_never_signs_into_an_account_that_only_claimed_the_number() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    // The attacker adds the victim's number to their own account (`POST /credentials`) and never
    // proves it.
    let attacker = proven_account(&state).await;
    let phone = phone_number();
    state
        .storage
        .credentials()
        .create(&credential(
            attacker.id,
            CredentialType::Phone,
            &phone,
            false,
        ))
        .await
        .unwrap();

    // The victim signs in with a code sent to that number, by both phone routes.
    let (user, is_new) = super::otp::resolve_or_create_user(&state, &phone, &phone, &headers())
        .await
        .unwrap();
    assert_ne!(
        user.id, attacker.id,
        "the code signed into the attacker's account"
    );
    assert!(is_new);
    let (again, _) = super::phone::resolve_phone_user(&state, &headers(), &phone)
        .await
        .unwrap();
    assert_eq!(again.id, user.id);

    // The attacker's claim is gone; the victim's row is the verified one.
    let attackers_rows = state
        .storage
        .credentials()
        .list_by_user(attacker.id)
        .await
        .unwrap();
    assert!(attackers_rows
        .iter()
        .all(|c| c.identifier_normalized != phone));
    let owner = state
        .storage
        .credentials()
        .find_verified(CredentialType::Phone, &phone)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.user_id, user.id);
    assert_eq!(
        settled_ops(&state, attacker.id).await,
        vec!["released".to_string()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_owner_wins_over_an_unproven_duplicate() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let email = email_address();
    let owner = proven_account(&state).await;
    let attacker = proven_account(&state).await;
    let credentials = state.storage.credentials();
    // The attacker's unproven row first, so an unordered lookup could return it.
    credentials
        .create(&credential(
            attacker.id,
            CredentialType::Email,
            &email,
            false,
        ))
        .await
        .unwrap();
    credentials
        .create(&credential(owner.id, CredentialType::Email, &email, true))
        .await
        .unwrap();

    settle_proven(
        &state,
        &headers(),
        CredentialType::Email,
        &email,
        &email,
        ClaimAnswer::Unasked,
    )
    .await
    .unwrap();

    let found = credentials
        .find_by_identifier(CredentialType::Email, &email)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.user_id, owner.id);
    assert!(credentials
        .list_by_user(attacker.id)
        .await
        .unwrap()
        .iter()
        .all(|c| c.identifier_normalized != email));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_email_code_takes_over_a_squatted_account_only_after_stripping_the_squatter() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let email = email_address();
    let squatted = squatted_account(&state, &email).await;
    let session = Session::new(
        squatted.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::days(1),
    );
    state.storage.sessions().create(&session).await.unwrap();

    // The real owner of the address signs in with a code: nobody proved anything about this
    // account before, so the code holder gets it, without the squatter's way back in.
    settle_proven(
        &state,
        &headers(),
        CredentialType::Email,
        &email,
        &email,
        ClaimAnswer::Unasked,
    )
    .await
    .unwrap();

    let after = state
        .storage
        .users()
        .get(squatted.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!after.has_password(), "the squatter's password survived");
    assert!(!after.totp_enabled);
    let session = state
        .storage
        .sessions()
        .get(session.id)
        .await
        .unwrap()
        .unwrap();
    assert!(session.is_revoked, "the squatter's session survived");
    assert_eq!(
        settled_ops(&state, squatted.id).await,
        vec!["taken_over".to_string()]
    );
    assert_eq!(
        state
            .storage
            .users()
            .get_by_email(&email)
            .await
            .unwrap()
            .unwrap()
            .id,
        squatted.id
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_email_code_never_enters_an_account_that_proved_a_different_phone() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let email = email_address();
    // The attacker proved their own phone and typed the victim's address as the account email.
    let mut attacker = squatted_account(&state, &email).await;
    attacker.phone = Some(phone_number());
    attacker.phone_verified = true;
    state.storage.users().update(&attacker).await.unwrap();

    settle_proven(
        &state,
        &headers(),
        CredentialType::Email,
        &email,
        &email,
        ClaimAnswer::Unasked,
    )
    .await
    .unwrap();

    // The address is detached from the attacker's account, which keeps what it proved.
    assert!(state
        .storage
        .users()
        .get_by_email(&email)
        .await
        .unwrap()
        .is_none());
    let after = state
        .storage
        .users()
        .get(attacker.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.email.ends_with("@unclaimed.invalid"));
    assert!(!after.email_verified);
    assert!(after.phone_verified);
    assert_eq!(
        settled_ops(&state, attacker.id).await,
        vec!["detached".to_string()]
    );
}

/// The ops of `Identifier.UnprovenClaim.Settled` events about `user_id`, oldest first.
async fn settled_ops(state: &AppState, user_id: Uuid) -> Vec<String> {
    let page = state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            key_prefix: Some(treato_common::audit::key::IDENTIFIER_UNPROVEN_CLAIM_SETTLED.into()),
            target_id: Some(user_id.to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut ops: Vec<String> = page
        .events
        .iter()
        .rev()
        .filter_map(|e| e.metadata.as_ref()?.get("op")?.as_str().map(String::from))
        .collect();
    ops.dedup();
    ops
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_finds_the_owners_verified_row_before_an_older_unproven_one() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let email = email_address();
    let owner = proven_account(&state).await;
    let attacker = proven_account(&state).await;
    let credentials = state.storage.credentials();
    // The squatter's row is older, so creation order alone would return it.
    credentials
        .create(&credential(
            attacker.id,
            CredentialType::Email,
            &email,
            false,
        ))
        .await
        .unwrap();
    credentials
        .create(&credential(owner.id, CredentialType::Email, &email, true))
        .await
        .unwrap();
    for _ in 0..5 {
        let found = credentials
            .find_by_identifier(CredentialType::Email, &email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            found.user_id, owner.id,
            "an existence check or sign-in got the squatter"
        );
    }
}
