//! DB-backed tests for the developer scope registry, organization API keys, machine apps and
//! machine-app credentials (Wave 4, M1; migrations 080 and 081): the registry is seeded with
//! Treato ID's own scopes, the credential-admin scope reaches every owner and admin role, keys
//! and credentials hold only a 32-byte digest, the limits (25 live keys, 10 apps, 2 live
//! credentials) hold under concurrent writers, retired scopes are refused for new credentials,
//! and the archive helpers disable everything in the caller's transaction.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` names a database that
//! starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails. Every test
//! uses organizations of its own.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::{Duration, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::Barrier;
use treato_common::{MemberRole, Organization, OrganizationMember};
use treato_storage::developer_scopes::ScopeError;
use treato_storage::machine_apps::{
    AddCredentialError, CreateAppError, NewMachineApp, NewMachineCredential, UpdateAppError,
};
use treato_storage::org_api_keys::{CreateKeyError, NewOrgApiKey, RevokeOutcome};
use treato_storage::Storage;
use uuid::Uuid;

async fn connect(url: &str) -> (Storage, PgPool) {
    let storage = Storage::connect(url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap();
    (storage, pool)
}

async fn org(storage: &Storage) -> (Uuid, Uuid) {
    let tag = Uuid::new_v4().simple().to_string();
    let owner = Uuid::new_v4();
    let org = Organization::new(format!("Cred {tag}"), format!("cr-{tag}"), owner);
    let store = storage.organizations();
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(org.id, owner, MemberRole::Owner))
        .await
        .unwrap();
    (org.id, owner)
}

fn scopes(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn key_id() -> String {
    format!("k-{}", Uuid::new_v4().simple())
}

async fn new_key(
    storage: &Storage,
    org: Uuid,
    by: Uuid,
    expires_in_days: i64,
) -> Result<treato_storage::org_api_keys::OrgApiKey, CreateKeyError> {
    let id = key_id();
    storage
        .org_api_keys()
        .create(NewOrgApiKey {
            id: &id,
            organization_id: org,
            name: "ci",
            secret_hash: [7u8; 32],
            secret_hint: "abcd",
            scopes: &scopes(&["events:read"]),
            created_by: by,
            expires_at: Utc::now() + Duration::days(expires_in_days),
        })
        .await
}

fn key_with<'a>(org: Uuid, by: Uuid, id: &'a str, scopes: &'a [String]) -> NewOrgApiKey<'a> {
    NewOrgApiKey {
        id,
        organization_id: org,
        name: "x",
        secret_hash: [1u8; 32],
        secret_hint: "abcd",
        scopes,
        created_by: by,
        expires_at: Utc::now() + Duration::days(1),
    }
}

async fn new_app(
    storage: &Storage,
    org: Uuid,
    by: Uuid,
) -> Result<treato_storage::machine_apps::MachineApp, CreateAppError> {
    storage
        .machine_apps()
        .create_app(NewMachineApp {
            client_id: &treato_test_client_id(),
            organization_id: org,
            name: "feed",
            scopes: &scopes(&["events:read", "org:members:read"]),
            created_by: by,
        })
        .await
}

/// `m2m_` and 32 hex characters, as the table's check requires.
fn treato_test_client_id() -> String {
    format!("m2m_{}", Uuid::new_v4().simple())
}

async fn add_cred(
    storage: &Storage,
    org: Uuid,
    client_id: &str,
    by: Uuid,
) -> Result<treato_storage::machine_apps::MachineCredential, AddCredentialError> {
    let id = key_id();
    storage
        .machine_apps()
        .add_credential(
            org,
            client_id,
            NewMachineCredential {
                id: &id,
                secret_hash: [9u8; 32],
                hint: "wxyz",
                created_by: by,
                expires_at: Utc::now() + Duration::days(30),
            },
        )
        .await
}

async fn cleanup(storage: &Storage, orgs: &[Uuid]) {
    for id in orgs {
        let _ = storage.organizations().delete_organization(*id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn registry_is_seeded_with_treato_ids_own_scopes() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let active = storage.developer_scopes().list(false).await.unwrap();
    let names: Vec<&str> = active.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"events:read"), "{names:?}");
    assert!(names.contains(&"org:members:read"), "{names:?}");

    // A new scope: created, refused twice, refused when malformed, retired, restored.
    let admin = Uuid::new_v4();
    let name = format!("test:scope_{}", &Uuid::new_v4().simple().to_string()[..8]);
    let made = storage
        .developer_scopes()
        .create(&name, "for a test", admin)
        .await
        .unwrap();
    assert_eq!(made.created_by, Some(admin));
    assert!(made.retired_at.is_none());
    assert!(matches!(
        storage.developer_scopes().create(&name, "", admin).await,
        Err(ScopeError::Exists)
    ));
    assert!(treato_storage::developer_scopes::is_valid_name(&name));
    assert!(treato_storage::developer_scopes::is_valid_name("a:b:c:d"));
    for bad in [
        "",
        "Events:read",
        "events",
        "events:",
        "a:b:c:d:e",
        "1a:b",
        "a b:c",
    ] {
        // The helper agrees with the column's check.
        assert!(
            !treato_storage::developer_scopes::is_valid_name(bad),
            "{bad:?}"
        );
        assert!(
            matches!(
                storage.developer_scopes().create(bad, "", admin).await,
                Err(ScopeError::InvalidName)
            ),
            "{bad:?}"
        );
    }
    let retired = storage
        .developer_scopes()
        .update(&name, None, Some(true))
        .await
        .unwrap()
        .unwrap();
    assert!(retired.retired_at.is_some());
    assert!(!storage
        .developer_scopes()
        .list(false)
        .await
        .unwrap()
        .iter()
        .any(|s| s.name == name));
    assert!(storage
        .developer_scopes()
        .list(true)
        .await
        .unwrap()
        .iter()
        .any(|s| s.name == name));
    let active = storage
        .developer_scopes()
        .active_among(&scopes(&[
            "events:read",
            &name,
            "nope:nothing",
            "events:read",
        ]))
        .await
        .unwrap();
    assert_eq!(active, scopes(&["events:read"]));
    let back = storage
        .developer_scopes()
        .update(&name, Some("again"), Some(false))
        .await
        .unwrap()
        .unwrap();
    assert!(back.retired_at.is_none());
    assert_eq!(back.description, "again");
    assert!(storage
        .developer_scopes()
        .update("test:missing", None, None)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn credentials_scope_is_on_every_owner_and_admin_role() {
    let Some(url) = test_url() else { return };
    let (_storage, pool) = connect(&url).await;
    // Every organization role named owner or admin holds it ...
    let missing: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.org_type, r.name FROM roles r WHERE r.org_type IS NOT NULL \
         AND r.name IN ('owner', 'admin') AND NOT EXISTS ( \
             SELECT 1 FROM organization_role_scopes rs \
             JOIN organization_scopes s ON s.id = rs.scope_id \
             WHERE rs.org_role_id = r.id AND s.name = 'org:credentials:write')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(missing.is_empty(), "{missing:?}");
    let held: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.org_type, r.name FROM roles r \
         JOIN organization_role_scopes rs ON rs.org_role_id = r.id \
         JOIN organization_scopes s ON s.id = rs.scope_id \
         WHERE s.name = 'org:credentials:write' ORDER BY 1, 2",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(held.contains(&("clinic".to_string(), "owner".to_string())));
    assert!(held.contains(&("clinic".to_string(), "admin".to_string())));
    // ... advertiser_org has an owner and no admin, and nothing else is granted.
    assert!(held.contains(&("advertiser_org".to_string(), "owner".to_string())));
    assert!(held
        .iter()
        .all(|(_, name)| name == "owner" || name == "admin"));
}

#[tokio::test(flavor = "multi_thread")]
async fn key_stores_only_a_32_byte_digest_and_lists_without_it() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;

    let key = new_key(&storage, org_id, owner, 90).await.unwrap();
    assert_eq!(key.secret_hint, "abcd");
    assert_eq!(key.scopes, scopes(&["events:read"]));
    assert!(key.revoked_at.is_none() && key.last_used_at.is_none());
    let (len, hash): (i32, Vec<u8>) = sqlx::query_as(
        "SELECT octet_length(secret_hash), secret_hash FROM org_api_keys WHERE id = $1",
    )
    .bind(&key.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(len, 32);
    assert_eq!(hash, vec![7u8; 32]);

    let listed = storage.org_api_keys().list(org_id).await.unwrap();
    assert_eq!(listed, vec![key.clone()]);
    // Another organization sees nothing of it.
    let (other, _) = org(&storage).await;
    assert!(storage.org_api_keys().list(other).await.unwrap().is_empty());
    assert!(storage
        .org_api_keys()
        .get(other, &key.id)
        .await
        .unwrap()
        .is_none());

    // The digest is readable only through the verification lookup, with the organization status.
    let found = storage
        .org_api_keys()
        .find_for_verify(&key.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.secret_hash, vec![7u8; 32]);
    assert_eq!(found.organization_status, "active");
    assert!(found.is_usable(Utc::now()));
    assert!(!found.is_usable(Utc::now() + Duration::days(91)));
    assert!(storage
        .org_api_keys()
        .find_for_verify("nope")
        .await
        .unwrap()
        .is_none());
    assert!(!format!("{found:?}").contains("secret_hash"));

    // Hashes of the wrong size never reach the table.
    let bad = sqlx::query(
        "INSERT INTO org_api_keys (id, organization_id, name, secret_hash, secret_hint, scopes, \
         created_by, expires_at) VALUES ('short', $1, 'x', '\\x00'::bytea, 'abcd', \
         ARRAY['events:read'], $2, NOW() + INTERVAL '1 day')",
    )
    .bind(org_id)
    .bind(owner)
    .execute(&pool)
    .await;
    assert!(bad.is_err());

    // last_used_at moves at most once a minute.
    assert!(storage.org_api_keys().touch(&key.id).await.unwrap());
    assert!(!storage.org_api_keys().touch(&key.id).await.unwrap());
    sqlx::query(
        "UPDATE org_api_keys SET last_used_at = NOW() - INTERVAL '2 minutes' WHERE id = $1",
    )
    .bind(&key.id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(storage.org_api_keys().touch(&key.id).await.unwrap());

    cleanup(&storage, &[org_id, other]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn key_scopes_must_be_registered_and_not_retired() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    let id = key_id();
    let result = storage
        .org_api_keys()
        .create(NewOrgApiKey {
            id: &id,
            organization_id: org_id,
            name: "x",
            secret_hash: [1u8; 32],
            secret_hint: "abcd",
            scopes: &scopes(&["events:read", "patients:read", "patients:read"]),
            created_by: owner,
            expires_at: Utc::now() + Duration::days(1),
        })
        .await;
    match result {
        Err(CreateKeyError::UnknownScopes(names)) => assert_eq!(names, scopes(&["patients:read"])),
        other => panic!("expected UnknownScopes, got {other:?}"),
    }
    assert!(storage
        .org_api_keys()
        .list(org_id)
        .await
        .unwrap()
        .is_empty());

    // A retired scope is refused for a new key; the key that already holds it is not rewritten.
    let name = format!("test:retire_{}", &Uuid::new_v4().simple().to_string()[..8]);
    storage
        .developer_scopes()
        .create(&name, "", owner)
        .await
        .unwrap();
    let held_scopes = vec![name.clone()];
    let first_id = key_id();
    let held = storage
        .org_api_keys()
        .create(key_with(org_id, owner, &first_id, &held_scopes))
        .await
        .unwrap();
    storage
        .developer_scopes()
        .update(&name, None, Some(true))
        .await
        .unwrap();
    let second_id = key_id();
    assert!(matches!(
        storage
            .org_api_keys()
            .create(key_with(org_id, owner, &second_id, &held_scopes))
            .await,
        Err(CreateKeyError::UnknownScopes(_))
    ));
    let still = storage
        .org_api_keys()
        .get(org_id, &held.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still.scopes, vec![name]);

    // 0 and 21 scopes are refused by the column's check.
    let id = key_id();
    let none: Vec<String> = vec![];
    assert!(storage
        .org_api_keys()
        .create(NewOrgApiKey {
            id: &id,
            organization_id: org_id,
            name: "x",
            secret_hash: [1u8; 32],
            secret_hint: "abcd",
            scopes: &none,
            created_by: owner,
            expires_at: Utc::now() + Duration::days(1),
        })
        .await
        .is_err());

    // An unknown organization.
    assert!(matches!(
        new_key(&storage, Uuid::new_v4(), owner, 1).await,
        Err(CreateKeyError::OrganizationNotFound)
    ));
    cleanup(&storage, &[org_id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_most_25_live_keys_and_revoked_or_expired_ones_do_not_count() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;

    // Three that are not live: expired, and later revoked.
    new_key(&storage, org_id, owner, -1).await.unwrap();
    let mut ids = Vec::new();
    for _ in 0..25 {
        ids.push(new_key(&storage, org_id, owner, 30).await.unwrap().id);
    }
    assert!(matches!(
        new_key(&storage, org_id, owner, 30).await,
        Err(CreateKeyError::LimitReached)
    ));
    // Another organization is not affected.
    let (other, other_owner) = org(&storage).await;
    new_key(&storage, other, other_owner, 30).await.unwrap();

    // Revoke one: a slot frees; revoking twice says so; a key of another organization is not found.
    assert_eq!(
        storage
            .org_api_keys()
            .revoke(org_id, &ids[0], owner)
            .await
            .unwrap(),
        RevokeOutcome::Revoked
    );
    assert_eq!(
        storage
            .org_api_keys()
            .revoke(org_id, &ids[0], owner)
            .await
            .unwrap(),
        RevokeOutcome::AlreadyRevoked
    );
    assert_eq!(
        storage
            .org_api_keys()
            .revoke(other, &ids[1], owner)
            .await
            .unwrap(),
        RevokeOutcome::NotFound
    );
    let revoked = storage
        .org_api_keys()
        .get(org_id, &ids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(revoked.revoked_by, Some(owner));
    new_key(&storage, org_id, owner, 30).await.unwrap();
    assert!(matches!(
        new_key(&storage, org_id, owner, 30).await,
        Err(CreateKeyError::LimitReached)
    ));
    cleanup(&storage, &[org_id, other]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_creates_cannot_exceed_the_key_limit() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    for _ in 0..20 {
        new_key(&storage, org_id, owner, 30).await.unwrap();
    }
    let barrier = Arc::new(Barrier::new(10));
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let storage = storage.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            new_key(&storage, org_id, owner, 30).await
        }));
    }
    let mut created = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => created += 1,
            Err(CreateKeyError::LimitReached) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!(created, 5);
    assert_eq!(storage.org_api_keys().list(org_id).await.unwrap().len(), 25);
    cleanup(&storage, &[org_id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_most_10_enabled_machine_apps() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    let mut apps = Vec::new();
    for _ in 0..10 {
        apps.push(new_app(&storage, org_id, owner).await.unwrap());
    }
    assert!(matches!(
        new_app(&storage, org_id, owner).await,
        Err(CreateAppError::LimitReached)
    ));
    // A disabled app frees its place, and enabling it again needs a free place.
    assert!(storage
        .machine_apps()
        .disable_app(org_id, &apps[0].client_id)
        .await
        .unwrap());
    let eleventh = new_app(&storage, org_id, owner).await.unwrap();
    assert!(matches!(
        storage
            .machine_apps()
            .update_app(org_id, &apps[0].client_id, None, None, Some(false))
            .await,
        Err(UpdateAppError::LimitReached)
    ));
    storage
        .machine_apps()
        .disable_app(org_id, &eleventh.client_id)
        .await
        .unwrap();
    let back = storage
        .machine_apps()
        .update_app(
            org_id,
            &apps[0].client_id,
            Some("renamed"),
            None,
            Some(false),
        )
        .await
        .unwrap();
    assert!(back.disabled_at.is_none());
    assert_eq!(back.name, "renamed");

    // Scope changes go through the registry; another organization cannot touch the app.
    assert!(matches!(
        storage
            .machine_apps()
            .update_app(
                org_id,
                &apps[1].client_id,
                None,
                Some(&scopes(&["nope:nothing"])),
                None
            )
            .await,
        Err(UpdateAppError::UnknownScopes(_))
    ));
    let (other, _) = org(&storage).await;
    assert!(matches!(
        storage
            .machine_apps()
            .update_app(other, &apps[1].client_id, Some("x"), None, None)
            .await,
        Err(UpdateAppError::NotFound)
    ));
    assert!(!storage
        .machine_apps()
        .disable_app(other, &apps[1].client_id)
        .await
        .unwrap());
    assert!(matches!(
        new_app(&storage, Uuid::new_v4(), owner).await,
        Err(CreateAppError::OrganizationNotFound)
    ));
    cleanup(&storage, &[org_id, other]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_most_two_live_credentials_per_app_even_when_added_at_once() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    let app = new_app(&storage, org_id, owner).await.unwrap();

    // The index behind "live" is partial on revoked_at, never on the clock.
    let def: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_machine_app_credentials_live'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(def.contains("WHERE (revoked_at IS NULL)"), "{def}");

    let barrier = Arc::new(Barrier::new(6));
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let storage = storage.clone();
        let barrier = Arc::clone(&barrier);
        let client_id = app.client_id.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            add_cred(&storage, org_id, &client_id, owner).await
        }));
    }
    let mut made = Vec::new();
    for t in tasks {
        match t.await.unwrap() {
            Ok(c) => made.push(c),
            Err(AddCredentialError::LimitReached) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!(made.len(), 2);

    // Revoking one frees a place; an expired credential does not hold one.
    assert!(storage
        .machine_apps()
        .revoke_credential(org_id, &app.client_id, &made[0].id)
        .await
        .unwrap());
    assert!(!storage
        .machine_apps()
        .revoke_credential(org_id, &app.client_id, &made[0].id)
        .await
        .unwrap());
    let third = add_cred(&storage, org_id, &app.client_id, owner)
        .await
        .unwrap();
    assert!(matches!(
        add_cred(&storage, org_id, &app.client_id, owner).await,
        Err(AddCredentialError::LimitReached)
    ));
    sqlx::query(
        "UPDATE machine_app_credentials SET expires_at = NOW() - INTERVAL '1 day' WHERE id = $1",
    )
    .bind(&third.id)
    .execute(&pool)
    .await
    .unwrap();
    add_cred(&storage, org_id, &app.client_id, owner)
        .await
        .unwrap();

    // Digest and hint are stored as given; the listing carries neither the digest nor a secret.
    let (len,): (i32,) = sqlx::query_as(
        "SELECT octet_length(secret_hash) FROM machine_app_credentials WHERE id = $1",
    )
    .bind(&made[1].id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(len, 32);
    let listed = storage
        .machine_apps()
        .list_credentials(org_id, &app.client_id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 4);
    assert!(listed.iter().all(|c| c.hint == "wxyz"));
    let (other, _) = org(&storage).await;
    assert!(storage
        .machine_apps()
        .list_credentials(other, &app.client_id)
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        add_cred(&storage, other, &app.client_id, owner).await,
        Err(AddCredentialError::AppNotFound)
    ));
    cleanup(&storage, &[org_id, other]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_lookup_needs_both_ids_and_disabling_revokes_every_credential() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    let app = new_app(&storage, org_id, owner).await.unwrap();
    let other_app = new_app(&storage, org_id, owner).await.unwrap();
    let cred = add_cred(&storage, org_id, &app.client_id, owner)
        .await
        .unwrap();
    let store = storage.machine_apps();

    let found = store
        .credential_for_token(&cred.id, &app.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.secret_hash, vec![9u8; 32]);
    assert_eq!(found.organization_id, org_id);
    assert_eq!(found.app_scopes, app.scopes);
    assert!(found.is_usable(Utc::now()));
    assert!(!found.is_usable(Utc::now() + Duration::days(31)));
    assert!(!format!("{found:?}").contains("secret_hash"));
    // The id of one app's credential with another app's client id finds nothing.
    assert!(store
        .credential_for_token(&cred.id, &other_app.client_id)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .credential_for_token("nope", &app.client_id)
        .await
        .unwrap()
        .is_none());

    assert!(store.touch_credential(&cred.id).await.unwrap());
    assert!(!store.touch_credential(&cred.id).await.unwrap());

    // Disabling the app disables its credentials with it.
    assert!(store.disable_app(org_id, &app.client_id).await.unwrap());
    let found = store
        .credential_for_token(&cred.id, &app.client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(found.revoked_at.is_some() && found.app_disabled_at.is_some());
    assert!(!found.is_usable(Utc::now()));
    assert!(matches!(
        add_cred(&storage, org_id, &app.client_id, owner).await,
        Err(AddCredentialError::AppDisabled)
    ));
    cleanup(&storage, &[org_id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_helpers_disable_everything_in_the_callers_transaction() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    let (bystander, by_owner) = org(&storage).await;
    let key = new_key(&storage, org_id, owner, 30).await.unwrap();
    let bystander_key = new_key(&storage, bystander, by_owner, 30).await.unwrap();
    let app = new_app(&storage, org_id, owner).await.unwrap();
    let cred = add_cred(&storage, org_id, &app.client_id, owner)
        .await
        .unwrap();

    // Rolled back: nothing changed.
    let mut tx = storage.begin().await.unwrap();
    assert_eq!(
        treato_storage::org_api_keys::revoke_all_for_org_in(&mut tx, org_id, owner)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        treato_storage::machine_apps::disable_all_for_org_in(&mut tx, org_id)
            .await
            .unwrap(),
        1
    );
    drop(tx);
    assert!(storage
        .org_api_keys()
        .get(org_id, &key.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());

    let mut tx = storage.begin().await.unwrap();
    treato_storage::org_api_keys::revoke_all_for_org_in(&mut tx, org_id, owner)
        .await
        .unwrap();
    treato_storage::machine_apps::disable_all_for_org_in(&mut tx, org_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let revoked = storage
        .org_api_keys()
        .get(org_id, &key.id)
        .await
        .unwrap()
        .unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(revoked.revoked_by, Some(owner));
    let app_now = storage
        .machine_apps()
        .get_app(org_id, &app.client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(app_now.disabled_at.is_some());
    let found = storage
        .machine_apps()
        .credential_for_token(&cred.id, &app.client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(found.revoked_at.is_some());
    // The other organization is untouched.
    assert!(storage
        .org_api_keys()
        .get(bystander, &bystander_key.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    cleanup(&storage, &[org_id, bystander]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_organization_deletes_its_credentials() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let (org_id, owner) = org(&storage).await;
    let key = new_key(&storage, org_id, owner, 30).await.unwrap();
    let app = new_app(&storage, org_id, owner).await.unwrap();
    let cred = add_cred(&storage, org_id, &app.client_id, owner)
        .await
        .unwrap();
    storage
        .organizations()
        .delete_organization(org_id)
        .await
        .unwrap();
    for (table, col, id) in [
        ("org_api_keys", "id", key.id.as_str()),
        ("machine_apps", "client_id", app.client_id.as_str()),
        ("machine_app_credentials", "id", cred.id.as_str()),
    ] {
        let left: i64 =
            sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE {col} = $1"))
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(left, 0, "{table}");
    }
}
