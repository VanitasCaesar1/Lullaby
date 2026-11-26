//! DB-backed tests for the account lookup and the `_in` store variants the SSO sign-in commit
//! uses (enterprise SSO design §A.3, §A.4; commit A3).
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` points at a database
//! whose name starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails.
//! Every row uses a fresh `@example.invalid` address and is deleted at the end.

mod support;

use std::sync::Arc;

use chrono::{Duration, Utc};
use treato_common::{
    AuthorizationCode, Credential, CredentialType, MemberRole, Organization, OrganizationMember,
    SecretBox, Session, User, UserStatus,
};
use treato_storage::{AccountMatch, Storage};
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
            .await
            .unwrap()
            .with_secret_box(Arc::new(SecretBox::parse(T1).unwrap())),
    )
}

fn address(tag: &str) -> String {
    format!("{tag}-{}@example.invalid", Uuid::new_v4().simple())
}

fn email_credential(user_id: Uuid, address: &str, verified: bool) -> Credential {
    let now = Utc::now();
    Credential {
        id: Uuid::new_v4(),
        user_id,
        credential_type: CredentialType::Email,
        identifier: address.to_string(),
        identifier_normalized: address.to_lowercase(),
        is_verified: verified,
        verified_at: verified.then_some(now),
        is_primary: false,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    }
}

async fn user(storage: &Storage, email: &str, verified: bool, status: UserStatus) -> User {
    let mut user = User::new(email.to_string(), String::new());
    user.email_verified = verified;
    user.status = status;
    storage.users().create(&user).await.unwrap();
    user
}

async fn delete_users(storage: &Storage, ids: &[Uuid]) {
    for id in ids {
        storage.users().delete(*id).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_finds_legacy_and_credential_accounts_with_their_sources_and_status() {
    let Some(storage) = storage().await else {
        return;
    };
    let creds = storage.credentials();
    let target = address("lookup");

    // A: known only by the legacy `users.email` (stored in mixed case), verified there.
    let legacy = user(&storage, &target.to_uppercase(), true, UserStatus::Active).await;
    // B: its own `users.email` is another address; an unverified credential holds the target.
    let by_credential = user(&storage, &address("b"), false, UserStatus::Suspended).await;
    creds
        .create(&email_credential(by_credential.id, &target, false))
        .await
        .unwrap();
    // C: a detached credential does not count.
    let detached = user(&storage, &address("c"), true, UserStatus::Active).await;
    let mut gone = email_credential(detached.id, &target, true);
    gone.detached_at = Some(Utc::now());
    creds.create(&gone).await.unwrap();
    creds.detach(gone.id).await.unwrap();
    // D: a deleted account does not count.
    let deleted = user(&storage, &address("d"), true, UserStatus::Deleted).await;
    creds
        .create(&email_credential(deleted.id, &target, true))
        .await
        .unwrap();

    let mut want = vec![
        AccountMatch {
            user_id: legacy.id,
            status: UserStatus::Active,
            verified: true,
            via_credential: false,
            via_legacy_email: true,
        },
        AccountMatch {
            user_id: by_credential.id,
            status: UserStatus::Suspended,
            verified: false,
            via_credential: true,
            via_legacy_email: false,
        },
    ];
    want.sort_by_key(|m| m.user_id);
    assert_eq!(creds.find_accounts_by_email(&target).await.unwrap(), want);

    // E: both sources on one account give one row with both flags; either verified source
    // makes it verified.
    let both_address = address("e");
    let both = user(&storage, &both_address, false, UserStatus::Active).await;
    creds
        .create(&email_credential(both.id, &both_address, true))
        .await
        .unwrap();
    assert_eq!(
        creds.find_accounts_by_email(&both_address).await.unwrap(),
        vec![AccountMatch {
            user_id: both.id,
            status: UserStatus::Active,
            verified: true,
            via_credential: true,
            via_legacy_email: true,
        }]
    );
    assert!(creds
        .find_accounts_by_email(&address("nobody"))
        .await
        .unwrap()
        .is_empty());

    delete_users(
        &storage,
        &[
            legacy.id,
            by_credential.id,
            detached.id,
            deleted.id,
            both.id,
        ],
    )
    .await;
}

/// The `_in` variants write on the caller's transaction: nothing is visible after a rollback,
/// everything after a commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_in_variants_commit_or_roll_back_with_the_callers_transaction() {
    let Some(storage) = storage().await else {
        return;
    };
    let owner = user(&storage, &address("owner"), true, UserStatus::Active).await;
    let org = Organization::new(
        "Lookup test".into(),
        format!("lookup-{}", Uuid::new_v4().simple()),
        owner.id,
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();

    for commit in [false, true] {
        let person = User::new(address("in"), String::new());
        let credential = email_credential(person.id, &person.email, false);
        let session = Session::new(
            person.id,
            Uuid::new_v4().to_string(),
            Utc::now() + Duration::hours(1),
        );
        let member = OrganizationMember::new(org.id, person.id, MemberRole::Member);
        let now = Utc::now();
        let code = AuthorizationCode {
            code: format!("in-{}", Uuid::new_v4()),
            client_id: "treato-test-in".into(),
            user_id: person.id,
            redirect_uri: "https://app.example.invalid/cb".into(),
            scopes: vec!["openid".into()],
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(2),
            used: false,
            authentication_method: None,
            assurance_level: None,
            security_transaction_id: None,
            amr: Vec::new(),
            acr: None,
            auth_time: None,
            sso_org_id: None,
        };

        let mut tx = storage.begin().await.unwrap();
        storage.users().create_in(&mut tx, &person).await.unwrap();
        storage
            .credentials()
            .create_in(&mut tx, &credential)
            .await
            .unwrap();
        storage
            .sessions()
            .create_in(&mut tx, &session)
            .await
            .unwrap();
        storage
            .organizations()
            .add_member_in(&mut tx, &member)
            .await
            .unwrap();
        let mut updated = member.clone();
        updated.last_sso_login = Some(now);
        storage
            .organizations()
            .update_member_in(&mut tx, &updated)
            .await
            .unwrap();
        storage.codes().create_in(&mut tx, &code).await.unwrap();
        let rotated = storage
            .sessions()
            .rotate_refresh_in(&mut tx, session.id, "new-hash-in")
            .await
            .unwrap()
            .expect("live session rotates");
        assert_eq!(rotated.refresh_token_hash, "new-hash-in");
        if commit {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }

        let user_row = storage.users().get(person.id).await.unwrap();
        let session_row = storage.sessions().get(session.id).await.unwrap();
        let member_row = storage
            .organizations()
            .get_member(org.id, person.id)
            .await
            .unwrap();
        let code_row = storage.codes().get(&code.code).await.unwrap();
        let found = storage
            .credentials()
            .find_accounts_by_email(&person.email)
            .await
            .unwrap();
        assert_eq!(user_row.is_some(), commit, "user, commit={commit}");
        assert_eq!(session_row.is_some(), commit, "session, commit={commit}");
        assert_eq!(member_row.is_some(), commit, "member, commit={commit}");
        assert_eq!(code_row.is_some(), commit, "code, commit={commit}");
        assert_eq!(
            found.len(),
            usize::from(commit),
            "credential, commit={commit}"
        );
        if commit {
            assert_eq!(
                session_row.unwrap().refresh_token_hash,
                "new-hash-in",
                "the rotation committed with the rest"
            );
            assert!(member_row.unwrap().last_sso_login.is_some());
            storage.codes().delete(&code.code).await.unwrap();
            storage.users().delete(person.id).await.unwrap();
        }
    }

    // A revoked session does not rotate.
    let mut revoked = Session::new(
        owner.id,
        Uuid::new_v4().to_string(),
        Utc::now() + Duration::hours(1),
    );
    revoked.is_revoked = true;
    storage.sessions().create(&revoked).await.unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .sessions()
        .rotate_refresh_in(&mut tx, revoked.id, "never")
        .await
        .unwrap()
        .is_none());
    tx.rollback().await.unwrap();

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    delete_users(&storage, &[owner.id]).await;
}
