//! DB-backed tests for the results of SSO test sign-ins (enterprise SSO design, Phase B, commit B2,
//! migration 072): the 20 newest results of an organization are kept, the list is newest first,
//! "tested" is a verified result of a version, and a login state keeps what it tests through save
//! and consume.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::{Organization, SsoLoginState};
use lullaby_storage::{NewSsoTestResult, Storage};
use serde_json::json;
use uuid::Uuid;

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap(),
    )
}

async fn org(storage: &Storage) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Tests {tag}"),
        format!("tests-{tag}"),
        Uuid::new_v4(),
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

fn result(org: &Organization, target: &str, version: i64, verified: bool) -> NewSsoTestResult {
    NewSsoTestResult {
        organization_id: org.id,
        target: target.into(),
        version,
        actor_id: Some(Uuid::new_v4()),
        setup_link_id: None,
        verified,
        reason: (!verified).then(|| "verification_failed".to_string()),
        idp_mfa: verified.then_some(false),
        result: json!({ "verdict": "would_sign_in", "n": version }),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_twenty_newest_results_are_kept_and_listed_newest_first() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let store = storage.sso_tests();
    for n in 1..=23 {
        store.insert(&result(&org, "draft", n, true)).await.unwrap();
    }
    let all = store.list(org.id, 100).await.unwrap();
    assert_eq!(all.len(), 20, "pruned on insert");
    let versions: Vec<i64> = all.iter().map(|r| r.version).collect();
    assert_eq!(versions, (4..=23).rev().collect::<Vec<_>>());
    assert_eq!(store.list(org.id, 10).await.unwrap().len(), 10);

    // Another organization's results are not touched by this one's pruning.
    let other = self::org(&storage).await;
    store
        .insert(&result(&other, "live", 1, false))
        .await
        .unwrap();
    store.insert(&result(&org, "live", 99, true)).await.unwrap();
    assert_eq!(store.list(other.id, 100).await.unwrap().len(), 1);
    let first = &store.list(org.id, 1).await.unwrap()[0];
    assert_eq!((first.target.as_str(), first.version), ("live", 99));
    assert_eq!(first.status, "verified");
    let failed = &store.list(other.id, 1).await.unwrap()[0];
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.reason.as_deref(), Some("verification_failed"));

    let _ = storage.organizations().delete_organization(org.id).await;
    let _ = storage.organizations().delete_organization(other.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_is_tested_by_a_verified_result_of_that_version_only() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let store = storage.sso_tests();
    assert_eq!(store.last_verified_at(org.id, 5).await.unwrap(), None);
    store
        .insert(&result(&org, "draft", 5, false))
        .await
        .unwrap();
    store.insert(&result(&org, "draft", 4, true)).await.unwrap();
    assert_eq!(
        store.last_verified_at(org.id, 5).await.unwrap(),
        None,
        "a failed result and another version do not count"
    );
    store.insert(&result(&org, "draft", 5, true)).await.unwrap();
    let at = store.last_verified_at(org.id, 5).await.unwrap().unwrap();
    assert!(Utc::now() - at < Duration::minutes(1));
    // A result of the draft that became the live version counts for the live version.
    store.insert(&result(&org, "live", 5, true)).await.unwrap();
    assert!(store.last_verified_at(org.id, 5).await.unwrap().is_some());
    let _ = storage.organizations().delete_organization(org.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_state_keeps_what_it_tests_through_save_and_consume() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let store = storage.organizations();
    let actor = Uuid::new_v4();
    let now = Utc::now();
    let base = |id: &str| SsoLoginState {
        id: id.to_string(),
        organization_id: org.id,
        redirect_uri: Some("/dashboard/organizations".into()),
        client_id: None,
        pkce_verifier: None,
        nonce: None,
        request_id: None,
        browser_token_hash: None,
        flow_id: None,
        reauth_session_id: None,
        reauth_purpose: None,
        test_target: None,
        test_version: None,
        test_actor_id: None,
        test_setup_link_id: None,
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    let tag = Uuid::new_v4().simple().to_string();
    let mut test = base(&format!("test-{tag}"));
    test.test_target = Some("draft".into());
    test.test_version = Some(7);
    test.test_actor_id = Some(actor);
    store.save_sso_state(&test).await.unwrap();
    let read = store.get_sso_state(&test.id).await.unwrap().unwrap();
    assert_eq!(read.test_target.as_deref(), Some("draft"));
    let got = store.consume_sso_state(&test.id).await.unwrap().unwrap();
    assert_eq!(
        (
            got.test_target.as_deref(),
            got.test_version,
            got.test_actor_id
        ),
        (Some("draft"), Some(7), Some(actor))
    );
    // A sign-in state tests nothing.
    let plain = base(&format!("plain-{tag}"));
    store.save_sso_state(&plain).await.unwrap();
    let got = store.consume_sso_state(&plain.id).await.unwrap().unwrap();
    assert_eq!(
        (got.test_target, got.test_version, got.test_actor_id),
        (None, None, None)
    );
    // The database refuses a target it does not know.
    let mut bad = base(&format!("bad-{tag}"));
    bad.test_target = Some("both".into());
    assert!(store.save_sso_state(&bad).await.is_err());
    let _ = store.delete_organization(org.id).await;
}

/// Phase D, D7 (migration 086): a result and a login state remember the link that started the
/// test, with no user id, and the portal lists only its own link's results.
#[tokio::test(flavor = "multi_thread")]
async fn a_links_tests_are_its_own_and_hold_no_user_id() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let tests = storage.sso_tests();
    let (link, other) = (Uuid::new_v4(), Uuid::new_v4());
    let mut mine = result(&org, "draft", 3, true);
    mine.actor_id = None;
    mine.setup_link_id = Some(link);
    let mine_id = tests.insert(&mine).await.unwrap();
    let mut theirs = result(&org, "draft", 3, true);
    theirs.actor_id = None;
    theirs.setup_link_id = Some(other);
    tests.insert(&theirs).await.unwrap();
    tests
        .insert(&result(&org, "draft", 3, false))
        .await
        .unwrap(); // an owner's

    let got = tests.list_for_link(org.id, link, 10).await.unwrap();
    assert_eq!(got.iter().map(|r| r.id).collect::<Vec<_>>(), vec![mine_id]);
    assert_eq!((got[0].actor_id, got[0].setup_link_id), (None, Some(link)));
    assert_eq!(
        tests.list(org.id, 10).await.unwrap().len(),
        3,
        "owners still see every result"
    );

    // The login state keeps the link and no user.
    let now = Utc::now();
    let id = format!("link-{}", Uuid::new_v4().simple());
    let state = SsoLoginState {
        id: id.clone(),
        organization_id: org.id,
        redirect_uri: Some("/org-setup/test".into()),
        client_id: None,
        pkce_verifier: None,
        nonce: None,
        request_id: None,
        browser_token_hash: None,
        flow_id: None,
        reauth_session_id: None,
        reauth_purpose: None,
        test_target: Some("draft".into()),
        test_version: Some(3),
        test_actor_id: None,
        test_setup_link_id: Some(link),
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    storage
        .organizations()
        .save_sso_state(&state)
        .await
        .unwrap();
    let read = storage
        .organizations()
        .consume_sso_state(&id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (read.test_actor_id, read.test_setup_link_id),
        (None, Some(link))
    );
    let _ = storage.organizations().delete_organization(org.id).await;
}
