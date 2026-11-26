//! DB-backed tests for `ClientStore::apply_declared`, the boot-time registration of the clients
//! declared in configuration (`[[clients]]`).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each DB test is a no-op. Every test uses its own client id.

mod support;

use lullaby_common::{ClientType, OAuthClient};
use lullaby_storage::{DeclaredOutcome, Storage};
use support::test_url;
use uuid::Uuid;

async fn connect(url: &str) -> Storage {
    Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap()
}

fn declared(id: &str, secret_hash: Option<&str>) -> OAuthClient {
    let mut c = OAuthClient::new(
        id.to_string(),
        "Declared web".to_string(),
        vec!["https://app.example.invalid/api/auth/callback".to_string()],
        vec!["openid".to_string(), "profile".to_string()],
    )
    .as_first_party()
    .without_refresh_rotation()
    .with_max_sessions(3)
    .with_origins(vec!["https://app.example.invalid".to_string()]);
    c.require_pkce = true;
    c.access_token_ttl_secs = Some(600);
    if let Some(hash) = secret_hash {
        c = c.with_secret(hash.to_string());
    }
    c
}

fn new_id() -> String {
    format!("test-declared-{}", Uuid::new_v4())
}

#[tokio::test]
async fn a_missing_client_is_inserted_and_a_second_apply_writes_nothing() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();
    let client = declared(&id, Some("hash-1"));

    let clients = storage.clients();
    assert_eq!(
        clients.apply_declared(&client).await.unwrap(),
        DeclaredOutcome::Inserted
    );
    assert_eq!(
        clients.apply_declared(&client).await.unwrap(),
        DeclaredOutcome::Unchanged
    );

    let stored = clients.get(&id).await.unwrap().unwrap();
    assert_eq!(stored.name, "Declared web");
    assert_eq!(stored.client_type, ClientType::Confidential);
    assert_eq!(stored.secret_hash.as_deref(), Some("hash-1"));
    assert_eq!(stored.redirect_uris, client.redirect_uris);
    assert_eq!(stored.allowed_origins, client.allowed_origins);
    assert_eq!(stored.scopes, client.scopes);
    assert!(stored.first_party && stored.require_pkce && !stored.rotate_refresh_tokens);
    assert_eq!(stored.max_sessions_per_user, 3);
    assert_eq!(stored.access_token_ttl_secs, Some(600));

    clients.delete(&id).await.unwrap();
}

/// The configuration owns the declared fields: a console edit to one of them is reverted at the
/// next boot, and a redirect URI dropped from the configuration stops being accepted. Branding
/// and the creation time are the console's and survive.
#[tokio::test]
async fn an_existing_client_gets_the_declared_fields_back_and_keeps_the_rest() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = new_id();
    let clients = storage.clients();
    clients
        .apply_declared(&declared(&id, Some("hash-1")))
        .await
        .unwrap();
    let created_at = clients.get(&id).await.unwrap().unwrap().created_at;

    // A console edit: extra redirect, a logo, a different cap.
    let mut edited = clients.get(&id).await.unwrap().unwrap();
    edited
        .redirect_uris
        .push("https://evil.example.invalid/cb".to_string());
    edited.logo_url = Some("https://app.example.invalid/logo.png".to_string());
    edited.max_sessions_per_user = 50;
    clients.upsert(&edited).await.unwrap();

    // The next boot, with a rotated secret.
    assert_eq!(
        clients
            .apply_declared(&declared(&id, Some("hash-2")))
            .await
            .unwrap(),
        DeclaredOutcome::Updated
    );
    let stored = clients.get(&id).await.unwrap().unwrap();
    assert_eq!(
        stored.redirect_uris,
        vec!["https://app.example.invalid/api/auth/callback"]
    );
    assert_eq!(stored.max_sessions_per_user, 3);
    assert_eq!(stored.secret_hash.as_deref(), Some("hash-2"));
    assert_eq!(
        stored.logo_url.as_deref(),
        Some("https://app.example.invalid/logo.png")
    );
    assert_eq!(stored.created_at, created_at);

    // Declared public now: the stored secret goes with it.
    assert_eq!(
        clients.apply_declared(&declared(&id, None)).await.unwrap(),
        DeclaredOutcome::Updated
    );
    let stored = clients.get(&id).await.unwrap().unwrap();
    assert_eq!(stored.client_type, ClientType::Public);
    assert!(stored.secret_hash.is_none());

    clients.delete(&id).await.unwrap();
}

#[tokio::test]
async fn a_reserved_id_is_refused() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let id = format!("m2m_{}", Uuid::new_v4().simple());
    assert!(storage
        .clients()
        .apply_declared(&declared(&id, None))
        .await
        .is_err());
    assert!(storage.clients().get(&id).await.unwrap().is_none());
}
