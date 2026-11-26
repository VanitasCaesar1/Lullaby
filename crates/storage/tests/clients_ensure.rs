//! DB-backed tests for `ClientStore::ensure_default`, the boot-time registration of built-in
//! clients (C4 in docs/audits/clients-db-auth-2026-10-26.md).
//!
//! Runs only when `TREATO_TEST_DATABASE_URL` points at a database whose name starts with
//! `treato_test_`; otherwise each DB test is a no-op. Every test uses its own client id.

mod support;

use support::test_url;
use treato_common::{ClientType, OAuthClient};
use treato_storage::{is_dev_redirect, EnsureOutcome, Storage};
use uuid::Uuid;

async fn connect(url: &str) -> Storage {
    Storage::connect(url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap()
}

/// A built-in BFF client as `register_default_clients` builds it.
fn bff(id: &str, secret_hash: Option<&str>) -> OAuthClient {
    let mut c = OAuthClient::new(
        id.to_string(),
        "Test BFF".to_string(),
        vec![
            "http://localhost:3100/api/auth/callback".to_string(),
            "https://app.example.invalid/api/auth/callback".to_string(),
        ],
        vec!["openid".to_string(), "profile".to_string()],
    )
    .as_first_party()
    .with_origins(vec![
        "https://app.example.invalid".to_string(),
        "http://localhost:3100".to_string(),
    ]);
    if let Some(hash) = secret_hash {
        c = c.with_secret(hash.to_string());
    }
    c
}

fn new_id() -> String {
    format!("test-ensure-{}", Uuid::new_v4())
}

#[test]
fn dev_redirects_are_localhost_loopback_and_expo_only() {
    for dev in [
        "http://localhost",
        "http://localhost:3100/api/auth/callback",
        "http://127.0.0.1:8080",
        "exp://localhost:8081/callback",
        "EXP://192.168.1.4:8081",
    ] {
        assert!(is_dev_redirect(dev), "{dev} should be a dev redirect");
    }
    for prod in [
        "https://treatoapp.com/api/auth/callback",
        "http://localhost.evil.example/cb",
        "https://localhost/cb",
        "treato://callback",
        "com.treatoapp.health.dev://oauth2redirect",
    ] {
        assert!(
            !is_dev_redirect(prod),
            "{prod} should not be a dev redirect"
        );
    }
}

#[tokio::test]
async fn missing_client_is_inserted_without_dev_redirects_in_production() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();

    let (outcome, stored) = storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-1")), false)
        .await
        .unwrap();
    assert_eq!(outcome, EnsureOutcome::Inserted);
    assert_eq!(
        stored.redirect_uris,
        vec!["https://app.example.invalid/api/auth/callback"]
    );
    assert_eq!(stored.allowed_origins, vec!["https://app.example.invalid"]);
    let row = storage.clients().get(&id).await.unwrap().unwrap();
    assert_eq!(row.redirect_uris, stored.redirect_uris);
    assert_eq!(row.client_type, ClientType::Confidential);

    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test]
async fn dashboard_edits_survive_a_restart() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();
    storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-1")), true)
        .await
        .unwrap();

    // An admin renames the client, adds a redirect and a scope in the dashboard.
    let mut edited = storage.clients().get(&id).await.unwrap().unwrap();
    edited.name = "Renamed by admin".to_string();
    edited
        .redirect_uris
        .push("https://preview.example.invalid/api/auth/callback".to_string());
    edited.scopes.push("email".to_string());
    edited.login_message = Some("Welcome".to_string());
    storage.clients().upsert(&edited).await.unwrap();

    // Next boot.
    let (outcome, stored) = storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-1")), true)
        .await
        .unwrap();
    assert_eq!(outcome, EnsureOutcome::Merged);
    assert_eq!(stored.name, "Renamed by admin");
    assert_eq!(stored.login_message.as_deref(), Some("Welcome"));
    assert!(stored
        .redirect_uris
        .contains(&"https://preview.example.invalid/api/auth/callback".to_string()));
    assert!(stored.scopes.contains(&"email".to_string()));
    assert!(stored.scopes.contains(&"openid".to_string()));

    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test]
async fn unset_secret_never_turns_a_confidential_client_public() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();
    storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-1")), true)
        .await
        .unwrap();

    // A deploy where OAUTH_SECRET_* is missing.
    let (_, stored) = storage
        .clients()
        .ensure_default(&bff(&id, None), true)
        .await
        .unwrap();
    assert_eq!(stored.secret_hash.as_deref(), Some("hash-1"));
    assert_eq!(stored.client_type, ClientType::Confidential);

    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test]
async fn rotated_secret_replaces_the_stored_one() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();
    storage
        .clients()
        .ensure_default(&bff(&id, None), true)
        .await
        .unwrap();
    assert!(storage
        .clients()
        .get(&id)
        .await
        .unwrap()
        .unwrap()
        .secret_hash
        .is_none());

    let (_, stored) = storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-2")), true)
        .await
        .unwrap();
    assert_eq!(stored.secret_hash.as_deref(), Some("hash-2"));
    assert_eq!(stored.client_type, ClientType::Confidential);

    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test]
async fn production_boot_removes_dev_redirects_from_an_existing_row() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();
    // Registered the old way, localhost included.
    storage
        .clients()
        .upsert(&bff(&id, Some("hash-1")))
        .await
        .unwrap();

    let (_, stored) = storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-1")), false)
        .await
        .unwrap();
    assert!(stored.redirect_uris.iter().all(|u| !is_dev_redirect(u)));
    assert!(stored.allowed_origins.iter().all(|u| !is_dev_redirect(u)));
    assert_eq!(
        stored.redirect_uris,
        vec!["https://app.example.invalid/api/auth/callback"]
    );

    // A dev deploy (REGISTER_DEV_REDIRECTS=true) adds them back.
    let (_, stored) = storage
        .clients()
        .ensure_default(&bff(&id, Some("hash-1")), true)
        .await
        .unwrap();
    assert!(stored
        .redirect_uris
        .contains(&"http://localhost:3100/api/auth/callback".to_string()));

    storage.clients().delete(&id).await.unwrap();
}
