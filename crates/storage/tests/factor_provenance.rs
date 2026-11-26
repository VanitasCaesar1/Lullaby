//! Migration 067 and the stores that write it (enterprise SSO design §A.9, commit A11): how a
//! passkey, the authenticator app and a phone were enrolled, the session's `auth_factor_ref`, and
//! `organizations.enterprise_started_at`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*` database; otherwise each
//! test is a no-op.

mod support;

use chrono::Utc;
use lullaby_common::factor::{AttachProof, EnrolmentRecord, PhoneAttachment};
use lullaby_common::{Credential, CredentialType, OidcConfig, Organization, SsoConfig};
use lullaby_storage::{NewPasskey, Storage};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

const PASSKEY: &str = r#"{"cred":{"cred_id":"AQIDBAUGBwgJCgsMDQ4PEA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","y":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"preferred","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;

async fn connect(url: &str) -> (Storage, PgPool) {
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

async fn insert_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(id)
        .bind(format!("provenance-{id}@example.invalid"))
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn delete_user(pool: &PgPool, id: Uuid) {
    let _ = sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await;
}

fn new_passkey(record: EnrolmentRecord) -> NewPasskey {
    NewPasskey {
        id: Uuid::new_v4(),
        credential_id: Uuid::new_v4().as_bytes().to_vec(),
        name: "Key".into(),
        passkey: serde_json::from_str::<Value>(PASSKEY).unwrap(),
        aaguid: None,
        user_verified: true,
        backup_eligible: false,
        backup_state: false,
        transports: Some(json!(["internal"])),
        platform: None,
        created_at: Utc::now(),
        enrolment: record,
    }
}

fn phone(user_id: Uuid, verified: bool) -> Credential {
    let now = Utc::now();
    let number = format!("+9199{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    Credential {
        id: Uuid::new_v4(),
        user_id,
        credential_type: CredentialType::Phone,
        identifier: number.clone(),
        identifier_normalized: number,
        is_verified: verified,
        verified_at: verified.then_some(now),
        is_primary: true,
        metadata: json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    }
}

fn oidc() -> SsoConfig {
    SsoConfig::Oidc(OidcConfig {
        issuer: "https://idp.example.invalid".to_string(),
        client_id: "x".to_string(),
        client_secret: "not-a-secret".to_string(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".to_string()],
        claim_mapping: Default::default(),
        idp_enforces_mfa: false,
    })
}

/// A passkey keeps what its enrolment recorded, and a passkey inserted with no record reads back
/// as unknown (NULL, no token flag), which anchors only before an enterprise start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_keeps_how_it_was_enrolled() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = insert_user(&pool).await;
    let org = Uuid::new_v4();
    let recorded = new_passkey(EnrolmentRecord {
        amr: Some(vec!["email_otp".into()]),
        sso_org_id: Some(org),
        via_factor: Some("totp".into()),
        via_enrol_token: true,
    });
    let bare = new_passkey(EnrolmentRecord::default());
    assert!(storage.passkeys().insert(user, &recorded).await.unwrap());
    assert!(storage.passkeys().insert(user, &bare).await.unwrap());

    let rows = storage.passkeys().provenance_for_user(user).await.unwrap();
    let got = |id| rows.iter().find(|r| r.id == id).unwrap();
    let r = got(recorded.id);
    assert_eq!(r.record.amr, Some(vec!["email_otp".to_string()]));
    assert_eq!(r.record.sso_org_id, Some(org));
    assert_eq!(r.record.via_factor.as_deref(), Some("totp"));
    assert!(r.record.via_enrol_token);
    assert_eq!(
        r.credential_id_hex,
        recorded
            .credential_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(got(bare.id).record, EnrolmentRecord::default());

    // The sign-in path reads the binding from the row.
    let listed = storage.passkeys().list_for_user(user).await.unwrap();
    let binding = |id| {
        listed
            .iter()
            .find(|r| r.id == id)
            .unwrap()
            .enrolled_sso_org_id
    };
    assert_eq!(binding(recorded.id), Some(org));
    assert_eq!(binding(bare.id), None);
    delete_user(&pool, user).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_authenticator_app_keeps_how_it_was_enrolled() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = insert_user(&pool).await;

    let before = storage
        .users()
        .totp_provenance(user)
        .await
        .unwrap()
        .expect("the user exists");
    assert!(!before.enabled);
    assert_eq!(before.enrolled_at, None);
    assert_eq!(before.record, EnrolmentRecord::default());

    let org = Uuid::new_v4();
    storage
        .users()
        .record_totp_enrolment(
            user,
            &EnrolmentRecord {
                amr: Some(vec!["password".into()]),
                sso_org_id: Some(org),
                via_factor: Some("passkey:ab".into()),
                via_enrol_token: false,
            },
        )
        .await
        .unwrap();
    let after = storage
        .users()
        .totp_provenance(user)
        .await
        .unwrap()
        .unwrap();
    assert!(after.enrolled_at.is_some());
    assert_eq!(after.record.amr, Some(vec!["password".to_string()]));
    assert_eq!(after.record.sso_org_id, Some(org));
    assert_eq!(after.record.via_factor.as_deref(), Some("passkey:ab"));
    assert!(!after.record.via_enrol_token);
    assert!(storage
        .users()
        .totp_provenance(Uuid::new_v4())
        .await
        .unwrap()
        .is_none());
    delete_user(&pool, user).await;
}

/// A phone created with its attachment keeps it; `create` records no proof (NULL, which never
/// anchors); a detached phone is not listed. Verifying a phone later by a code sign-in marks it
/// verified and leaves every `attached_*` column alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_keeps_how_it_was_attached_and_verifying_it_changes_nothing() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = insert_user(&pool).await;
    let org = Uuid::new_v4();
    let store = storage.credentials();

    let attached = PhoneAttachment {
        amr: vec!["password".into(), "totp".into()],
        sso_org_id: Some(org),
        proof: AttachProof::None,
        via_factor: Some("totp".into()),
    };
    let added = phone(user, false);
    store.create_phone(&added, &attached).await.unwrap();
    let unrecorded = phone(user, true);
    store.create(&unrecorded).await.unwrap();
    let gone = phone(user, true);
    store.create_phone(&gone, &attached).await.unwrap();
    store.detach(gone.id).await.unwrap();

    let rows = store.phone_provenance(user).await.unwrap();
    assert_eq!(rows.len(), 2, "the detached phone is not listed");
    let row = |id| rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(row(added.id).attachment.as_ref(), Some(&attached));
    assert!(!row(added.id).is_verified);
    assert_eq!(row(unrecorded.id).attachment, None);

    // The sign-in that verifies a phone added with no proof does not give it one.
    store.verify(added.id).await.unwrap();
    let rows = store.phone_provenance(user).await.unwrap();
    let verified = rows.iter().find(|r| r.id == added.id).unwrap();
    assert!(verified.is_verified && verified.verified_at.is_some());
    assert_eq!(verified.attachment.as_ref(), Some(&attached));
    delete_user(&pool, user).await;
}

/// A phone the console sets is recorded with the proof `none` (nobody proved it); an email
/// credential has no proof at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_sets_a_phone_with_the_proof_none_and_an_email_with_none_at_all() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = insert_user(&pool).await;
    let number = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    storage
        .user_admin()
        .add_contact_credential(user, lullaby_storage::Contact::Phone, &number, true)
        .await
        .unwrap();
    storage
        .user_admin()
        .add_contact_credential(
            user,
            lullaby_storage::Contact::Email,
            &format!("c-{user}@example.invalid"),
            true,
        )
        .await
        .unwrap();
    let rows = storage.credentials().phone_provenance(user).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].attachment.as_ref().unwrap().proof,
        AttachProof::None
    );
    let email_proof: Option<String> = sqlx::query_scalar(
        "SELECT attached_proof FROM user_credentials \
         WHERE user_id = $1 AND credential_type = 'email'",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(email_proof, None);
    delete_user(&pool, user).await;
}

/// The start is set once, by the statement that first saves an SSO configuration; saving without
/// one leaves it unset, and removing the configuration later keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_enterprise_start_is_set_once_by_the_first_sso_save() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let store = storage.organizations();
    let tag = Uuid::new_v4().simple().to_string();

    // Created with no configuration.
    let mut org = Organization::new(format!("Ent {tag}"), format!("ent-{tag}"), Uuid::new_v4());
    store.create_organization(&org).await.unwrap();
    assert_eq!(store.enterprise_started_at(org.id).await.unwrap(), None);
    org.name = format!("Renamed {tag}");
    store.update_organization(&org).await.unwrap();
    assert_eq!(
        store.enterprise_started_at(org.id).await.unwrap(),
        None,
        "a save with no SSO configuration does not start it"
    );

    // First configuration.
    let before = Utc::now() - chrono::Duration::seconds(5);
    org.sso_config = Some(oidc());
    store.update_organization(&org).await.unwrap();
    let started = store
        .enterprise_started_at(org.id)
        .await
        .unwrap()
        .expect("started");
    assert!(started > before && started < Utc::now() + chrono::Duration::seconds(5));

    // A second save and a removal keep the first moment.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    org.name = format!("Again {tag}");
    store.update_organization(&org).await.unwrap();
    org.sso_config = None;
    store.update_organization(&org).await.unwrap();
    assert_eq!(
        store.enterprise_started_at(org.id).await.unwrap(),
        Some(started)
    );

    // Created with a configuration.
    let mut with = Organization::new(format!("Ent2 {tag}"), format!("ent2-{tag}"), Uuid::new_v4());
    with.sso_config = Some(oidc());
    store.create_organization(&with).await.unwrap();
    assert!(store
        .enterprise_started_at(with.id)
        .await
        .unwrap()
        .is_some());

    assert_eq!(
        store.enterprise_started_at(Uuid::new_v4()).await.unwrap(),
        None
    );
    store.delete_organization(org.id).await.unwrap();
    store.delete_organization(with.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_migration_time_is_readable() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let installed = storage
        .organizations()
        .factor_provenance_installed_on()
        .await
        .unwrap()
        .expect("migration 067 is applied");
    assert!(installed <= Utc::now());
}
