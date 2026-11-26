//! DB-backed tests for the SSO login state: `consume_sso_state` takes a state exactly once
//! (migration 038 added `request_id`).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::{Duration, Utc};
use lullaby_common::{Organization, SsoLoginState};
use lullaby_storage::Storage;
use tokio::sync::Barrier;
use uuid::Uuid;

async fn connect(url: &str) -> Storage {
    Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap()
}

fn state(org: Uuid, expires_in: Duration) -> SsoLoginState {
    SsoLoginState {
        id: format!("test-{}", Uuid::new_v4().simple()),
        organization_id: org,
        redirect_uri: Some("https://app.example.test/cb".into()),
        client_id: Some("client".into()),
        pkce_verifier: None,
        nonce: None,
        request_id: Some("id-abc".into()),
        browser_token_hash: Some("ab".repeat(32)),
        flow_id: Some("flow_ABCdef-0123456789".into()),
        reauth_session_id: None,
        reauth_purpose: None,
        test_target: None,
        test_version: None,
        test_actor_id: None,
        test_setup_link_id: None,
        created_at: Utc::now(),
        expires_at: Utc::now() + expires_in,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_is_consumed_once_with_its_request_id() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let store = storage.organizations();
    let org = Organization::new(
        "S".into(),
        format!("sso-state-{}", Uuid::new_v4()),
        Uuid::new_v4(),
    );
    store.create_organization(&org).await.unwrap();

    let live = state(org.id, Duration::minutes(10));
    store.save_sso_state(&live).await.unwrap();
    let got = store
        .consume_sso_state(&live.id)
        .await
        .unwrap()
        .expect("first take");
    assert_eq!(got.request_id.as_deref(), Some("id-abc"));
    assert_eq!(got.browser_token_hash, Some("ab".repeat(32)));
    assert_eq!(got.organization_id, org.id);
    // Migration 066: the hosted page's flow id comes back with the state.
    assert_eq!(got.flow_id.as_deref(), Some("flow_ABCdef-0123456789"));
    assert!(store.consume_sso_state(&live.id).await.unwrap().is_none());
    assert!(store.get_sso_state(&live.id).await.unwrap().is_none());

    // An expired state is not handed out.
    let old = state(org.id, Duration::minutes(-1));
    store.save_sso_state(&old).await.unwrap();
    assert!(store.consume_sso_state(&old.id).await.unwrap().is_none());
    assert!(store
        .consume_sso_state("no-such-state")
        .await
        .unwrap()
        .is_none());

    store.delete_organization(org.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_callers_racing_on_one_state_get_it_once() {
    let Some(url) = test_url() else { return };
    let storage = Arc::new(connect(&url).await);
    let org = Organization::new(
        "R".into(),
        format!("sso-race-{}", Uuid::new_v4()),
        Uuid::new_v4(),
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let live = state(org.id, Duration::minutes(10));
    storage.organizations().save_sso_state(&live).await.unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier, id) = (Arc::clone(&storage), Arc::clone(&barrier), live.id.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .organizations()
                .consume_sso_state(&id)
                .await
                .unwrap()
        }));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await.unwrap().is_some() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one caller takes the state");
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

/// A login state started for a re-authentication (migration 069) keeps the session that asked and
/// the purpose, through save and consume.
#[tokio::test(flavor = "multi_thread")]
async fn a_reauth_state_keeps_its_session_and_purpose() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let store = storage.organizations();
    let org = Organization::new(
        "S".into(),
        format!("sso-reauth-{}", Uuid::new_v4()),
        Uuid::new_v4(),
    );
    store.create_organization(&org).await.unwrap();

    let session = Uuid::new_v4();
    let mut reauth = state(org.id, Duration::minutes(10));
    reauth.reauth_session_id = Some(session);
    reauth.reauth_purpose = Some("emergency_access".into());
    store.save_sso_state(&reauth).await.unwrap();
    let read = store.get_sso_state(&reauth.id).await.unwrap().unwrap();
    assert_eq!(read.reauth_session_id, Some(session));
    let got = store.consume_sso_state(&reauth.id).await.unwrap().unwrap();
    assert_eq!(
        (got.reauth_session_id, got.reauth_purpose.as_deref()),
        (Some(session), Some("emergency_access"))
    );
    // A sign-in state has neither.
    let plain = state(org.id, Duration::minutes(10));
    store.save_sso_state(&plain).await.unwrap();
    let got = store.consume_sso_state(&plain.id).await.unwrap().unwrap();
    assert_eq!((got.reauth_session_id, got.reauth_purpose), (None, None));
    store.delete_organization(org.id).await.unwrap();
}
