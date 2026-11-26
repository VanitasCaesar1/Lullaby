//! DB-backed tests for the `passkeys` table and `PasskeyStore`, and for the
//! migration 024 backfill from `users.webauthn_credentials`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name
//! starts with `lullaby_test_`; otherwise each test is a no-op.

mod support;

use chrono::{DateTime, Duration, Utc};
use lullaby_storage::{NewPasskey, Storage};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

// Serialized by webauthn-rs 0.5 (`serde_json::to_string(&Passkey)`); the same
// strings are parsed as real `Passkey` values by the unit tests in
// `crates/api/src/handlers/passkey.rs`. A's credential id is bytes 1..=16; B's
// is 17 bytes starting fb ef be ff fe fd (base64url with '-' and '_' and padding).
const PASSKEY_A: &str = r#"{"cred":{"cred_id":"AQIDBAUGBwgJCgsMDQ4PEA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","y":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"preferred","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;
const PASSKEY_B: &str = r#"{"cred":{"cred_id":"----__79EBESExQVFhcYGfo","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A","y":"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4A"}}},"counter":7,"transports":["internal","hybrid"],"user_verified":true,"backup_eligible":true,"backup_state":true,"registration_policy":"required","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;
const CRED_ID_A: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const CRED_ID_B: [u8; 17] = [
    0xfb, 0xef, 0xbe, 0xff, 0xfe, 0xfd, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    0xfa,
];

async fn connect(url: &str) -> (Storage, PgPool) {
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap();
    (storage, pool)
}

async fn insert_user(pool: &PgPool, webauthn_credentials: &Value) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,email,status,webauthn_credentials) VALUES($1,$2,'active',$3)",
    )
    .bind(user_id)
    .bind(format!("passkeys-{user_id}@example.invalid"))
    .bind(webauthn_credentials)
    .execute(pool)
    .await
    .unwrap();
    user_id
}

async fn delete_user(pool: &PgPool, user_id: Uuid) {
    let _ = sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user_id)
        .execute(pool)
        .await;
}

fn new_passkey(passkey_json: &str, credential_id: &[u8], name: &str, age_secs: i64) -> NewPasskey {
    let passkey: Value = serde_json::from_str(passkey_json).unwrap();
    NewPasskey {
        id: Uuid::new_v4(),
        credential_id: credential_id.to_vec(),
        name: name.to_string(),
        user_verified: passkey["cred"]["user_verified"].as_bool().unwrap(),
        backup_eligible: passkey["cred"]["backup_eligible"].as_bool().unwrap(),
        backup_state: passkey["cred"]["backup_state"].as_bool().unwrap(),
        transports: Some(json!(["internal"])),
        passkey,
        aaguid: Some(vec![9; 16]),
        platform: Some("ios".to_string()),
        created_at: Utc::now() - Duration::seconds(age_secs),
        enrolment: Default::default(),
    }
}

/// A credential id no other test row uses, so reruns and other tests do not collide.
fn unique_credential_id() -> Vec<u8> {
    Uuid::new_v4().as_bytes().to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passkey_store_round_trip_and_cascade() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.passkeys();

    let user_id = insert_user(&pool, &json!([])).await;
    let other_user = insert_user(&pool, &json!([])).await;
    assert_eq!(store.count_for_user(user_id).await.unwrap(), 0);
    assert!(store.list_for_user(user_id).await.unwrap().is_empty());

    let cred_a = unique_credential_id();
    let cred_b = unique_credential_id();
    let first = new_passkey(PASSKEY_A, &cred_a, "Laptop", 120);
    let second = new_passkey(PASSKEY_B, &cred_b, "Phone", 60);
    assert!(store.insert(user_id, &first).await.unwrap());
    assert!(store.insert(user_id, &second).await.unwrap());
    // Same credential id again, for the same or another user, stores nothing.
    assert!(!store.insert(user_id, &first).await.unwrap());
    assert!(!store
        .insert(other_user, &new_passkey(PASSKEY_A, &cred_a, "Copy", 0))
        .await
        .unwrap());

    // list: oldest first, columns round-trip.
    let rows = store.list_for_user(user_id).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, first.id);
    assert_eq!(rows[1].id, second.id);
    assert_eq!(rows[0].name, "Laptop");
    assert_eq!(rows[0].user_id, user_id);
    assert_eq!(rows[0].credential_id, cred_a);
    assert_eq!(rows[0].passkey, first.passkey);
    assert_eq!(rows[0].aaguid, Some(vec![9; 16]));
    assert!(rows[0].user_verified && !rows[0].backup_eligible && !rows[0].backup_state);
    assert!(rows[1].backup_eligible && rows[1].backup_state);
    assert_eq!(rows[0].transports, Some(json!(["internal"])));
    assert_eq!(rows[0].platform.as_deref(), Some("ios"));
    assert_eq!(rows[0].last_used_at, None);
    assert_eq!(store.count_for_user(user_id).await.unwrap(), 2);
    assert_eq!(store.count_for_user(other_user).await.unwrap(), 0);

    // get by credential id
    let found = store.get_by_credential_id(&cred_b).await.unwrap().unwrap();
    assert_eq!(found.id, second.id);
    assert_eq!(found.user_id, user_id);
    assert!(store
        .get_by_credential_id(&unique_credential_id())
        .await
        .unwrap()
        .is_none());

    // User loads see the passkeys through the table (has_passkeys / counts).
    let user = storage.users().get(user_id).await.unwrap().unwrap();
    assert!(user.has_passkeys());
    assert_eq!(user.webauthn_credentials.len(), 2);
    assert_eq!(user.webauthn_credentials[0].id, first.id.to_string());
    assert_eq!(user.webauthn_credentials[0].name, "Laptop");
    let no_passkeys = storage.users().get(other_user).await.unwrap().unwrap();
    assert!(!no_passkeys.has_passkeys());

    // update_after_auth: counter and backup state persist, last_used_at is set.
    let mut advanced = first.passkey.clone();
    advanced["cred"]["counter"] = json!(5);
    advanced["cred"]["backup_state"] = json!(true);
    advanced["cred"]["backup_eligible"] = json!(true);
    let used_at: DateTime<Utc> = Utc::now();
    assert!(store
        .update_after_auth(first.id, &advanced, true, true, used_at)
        .await
        .unwrap());
    let after = store.get_by_credential_id(&cred_a).await.unwrap().unwrap();
    assert_eq!(after.passkey["cred"]["counter"], json!(5));
    assert!(after.backup_eligible && after.backup_state);
    let stored_used = after.last_used_at.unwrap();
    assert!((stored_used - used_at).num_milliseconds().abs() < 5);
    // A stale write with a lower counter does not roll the counter back.
    let mut stale = first.passkey.clone();
    stale["cred"]["counter"] = json!(2);
    assert!(store
        .update_after_auth(first.id, &stale, true, true, Utc::now())
        .await
        .unwrap());
    let still = store.get_by_credential_id(&cred_a).await.unwrap().unwrap();
    assert_eq!(still.passkey["cred"]["counter"], json!(5));
    // Unknown id.
    assert!(!store
        .update_after_auth(Uuid::new_v4(), &advanced, false, false, Utc::now())
        .await
        .unwrap());

    // rename / delete are scoped to the owner.
    assert!(!store
        .rename(other_user, first.id, "Hijacked")
        .await
        .unwrap());
    assert!(store
        .rename(user_id, first.id, "Work laptop")
        .await
        .unwrap());
    assert!(!store.delete(other_user, first.id).await.unwrap());
    let renamed = store.list_for_user(user_id).await.unwrap();
    assert_eq!(renamed[0].name, "Work laptop");
    assert!(store.delete(user_id, first.id).await.unwrap());
    assert!(!store.delete(user_id, first.id).await.unwrap());
    assert_eq!(store.count_for_user(user_id).await.unwrap(), 1);

    // Deleting the user removes the remaining passkey (ON DELETE CASCADE).
    storage.users().delete(user_id).await.unwrap();
    assert_eq!(store.count_for_user(user_id).await.unwrap(), 0);
    assert!(store.get_by_credential_id(&cred_b).await.unwrap().is_none());

    delete_user(&pool, other_user).await;
    pool.close().await;
}

/// The backfill block of migration 024, as shipped.
fn backfill_sql() -> &'static str {
    let sql = include_str!("../../../migrations/024_passkeys_table.sql");
    let start = sql
        .find("-- backfill:start")
        .expect("backfill start marker");
    let end = sql.find("-- backfill:end").expect("backfill end marker");
    &sql[start..end]
}

fn legacy_element(id: Uuid, name: &str, passkey_json: &str, last_used: Option<&str>) -> Value {
    let passkey: Value = serde_json::from_str(passkey_json).unwrap();
    // `credential_data` is the JSON text of a StoredPasskey, as the old handlers wrote it.
    let stored = json!({
        "id": id.to_string(),
        "name": name,
        "credential": passkey,
        "created_at": 1_759_312_800,
        "last_used_at": null,
    });
    json!({
        "id": id.to_string(),
        "name": name,
        "credential_data": stored.to_string(),
        "created_at": "2026-10-01T10:00:00Z",
        "last_used": last_used,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_022_backfills_passkeys_from_webauthn_credentials() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;

    let id_a = Uuid::new_v4();
    let id_b = Uuid::new_v4();
    let array = json!([
        legacy_element(id_a, "Laptop", PASSKEY_A, None),
        legacy_element(id_b, "Phone", PASSKEY_B, Some("2026-10-02T11:30:00Z")),
        // Skipped, not fatal: credential_data that is not a StoredPasskey.
        {"id": Uuid::new_v4().to_string(), "name": "Broken", "credential_data": "not json",
         "created_at": "2026-10-01T10:00:00Z", "last_used": null},
    ]);
    let user_id = insert_user(&pool, &array).await;
    let before = storage.passkeys().count_for_user(user_id).await.unwrap();
    assert_eq!(before, 0);

    sqlx::raw_sql(backfill_sql()).execute(&pool).await.unwrap();

    let rows = storage.passkeys().list_for_user(user_id).await.unwrap();
    assert_eq!(rows.len(), 2, "two valid elements, the broken one skipped");
    let a = rows.iter().find(|r| r.id == id_a).expect("row for A");
    let b = rows.iter().find(|r| r.id == id_b).expect("row for B");
    assert_eq!(a.credential_id, CRED_ID_A.to_vec());
    assert_eq!(b.credential_id, CRED_ID_B.to_vec());
    assert_eq!(a.name, "Laptop");
    assert_eq!(b.name, "Phone");
    let passkey_a: Value = serde_json::from_str(PASSKEY_A).unwrap();
    let passkey_b: Value = serde_json::from_str(PASSKEY_B).unwrap();
    assert_eq!(a.passkey, passkey_a);
    assert_eq!(b.passkey, passkey_b);
    assert!(a.user_verified && !a.backup_eligible && !a.backup_state);
    assert!(b.user_verified && b.backup_eligible && b.backup_state);
    assert_eq!(a.transports, None);
    assert_eq!(b.transports, Some(json!(["internal", "hybrid"])));
    assert_eq!(a.created_at.to_rfc3339(), "2026-10-01T10:00:00+00:00");
    assert_eq!(a.last_used_at, None);
    assert_eq!(
        b.last_used_at.map(|t| t.to_rfc3339()).as_deref(),
        Some("2026-10-02T11:30:00+00:00")
    );
    assert_eq!(a.aaguid, None);
    assert_eq!(a.platform, None);

    // Idempotent: running it again adds nothing.
    sqlx::raw_sql(backfill_sql()).execute(&pool).await.unwrap();
    assert_eq!(storage.passkeys().count_for_user(user_id).await.unwrap(), 2);

    delete_user(&pool, user_id).await;
    pool.close().await;
}
