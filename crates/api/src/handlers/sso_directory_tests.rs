//! E4: the sign-in that links without a proof when a directory created the account, and the
//! pending link a proof later settles. DB-backed: each test returns at once without
//! `LULLABY_TEST_DATABASE_URL`.

use lullaby_common::{SsoIdentity, SsoProviderType, UserStatus};
use lullaby_storage::{Initiated, LinkedVia};
use serde_json::json;
use uuid::Uuid;

use super::sso_approval_tests::{fx_with, Fx};
use super::sso_domain_approval_tests::add_domain;
use super::sso_flow::{resolve, sign_in, Attempt, Decision, LinkKey, Outcome};
use crate::test_support::{test_database_url, test_state_with};

async fn fx_scim() -> Option<Fx> {
    test_database_url()?;
    Some(fx_with(test_state_with(|c| c.security.scim_enabled = true).await).await)
}

fn attempt(email: &str, verified: bool) -> Attempt {
    Attempt {
        identity: SsoIdentity {
            provider_type: SsoProviderType::Oidc,
            external_id: "sub".into(),
            email: email.into(),
            name: Some("Asha".into()),
            groups: Vec::new(),
            raw_attributes: json!({}),
        },
        key: LinkKey {
            idp_key: "oidc|https://idp.example.test|client-1".into(),
            subject: format!("sub-{}", Uuid::new_v4().simple()),
            name_id_format: None,
        },
        email_verified: verified,
        idp_mfa: false,
        initiated: Initiated::Sp,
        flow_id: None,
        idp_session_hash: None,
    }
}

struct Setup {
    domain: String,
    email: String,
    account: Uuid,
    scim_user: Uuid,
    directory: Uuid,
}

/// An approved domain, a directory, a managed account made as a SCIM create makes it (unverified
/// address) and the `created` directory user that holds it.
async fn created_account(fx: &Fx) -> Setup {
    let (_, domain) = add_domain(fx, "dir", true, true).await;
    let email = format!("asha-{}@{domain}", Uuid::new_v4().simple());
    let storage = &fx.state.storage;
    let mut tx = storage.begin().await.unwrap();
    let directory = storage
        .scim()
        .create_directory_in(&mut tx, fx.org.id, None)
        .await
        .unwrap();
    let account = super::managed_account::create_in(&fx.state, &mut tx, fx.org.id, &email, None)
        .await
        .unwrap();
    let resource = json!({"userName": email});
    let row = storage
        .scim()
        .insert_user_in(
            &mut tx,
            &lullaby_storage::scim::NewScimUser {
                directory_id: directory.id,
                user_id: Some(account.id),
                user_name: &email,
                external_id: None,
                work_email: Some(&email),
                active: true,
                display_name: None,
                link_state: "created",
                resource: &resource,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Setup {
        domain,
        email,
        account: account.id,
        scim_user: row.id,
        directory: directory.id,
    }
}

async fn link_state(fx: &Fx, s: &Setup) -> String {
    fx.state
        .storage
        .scim()
        .user(s.directory, s.scim_user)
        .await
        .unwrap()
        .unwrap()
        .link_state
}

async fn cleanup(fx: &Fx) {
    let _ = fx
        .state
        .storage
        .organizations()
        .delete_organization(fx.org.id)
        .await;
    for id in &fx.users {
        let _ = fx.state.storage.users().delete(*id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_created_account_links_verifies_and_signs_in_in_one_transaction() {
    let Some(fx) = fx_scim().await else { return };
    let s = created_account(&fx).await;
    let org = fx
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let out = sign_in(&fx.state, &org, attempt(&s.email, true)).await;
    let Ok(Outcome::SignedIn(signed)) = out else {
        panic!("expected a sign-in, got {:?}", out.err().map(|e| e.0));
    };
    assert_eq!(signed.user.id, s.account);
    // The address and its credential are now verified.
    let account = fx
        .state
        .storage
        .users()
        .get(s.account)
        .await
        .unwrap()
        .unwrap();
    assert!(account.email_verified);
    let found = fx
        .state
        .storage
        .credentials()
        .find_accounts_by_email(&s.email)
        .await
        .unwrap();
    assert!(found.len() == 1 && found[0].verified && found[0].via_credential);
    // The link is a directory link, the directory user is linked and queued once, the seat exists.
    let links = fx
        .state
        .storage
        .sso_links()
        .list_for_user(s.account, Some(fx.org.id))
        .await
        .unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].linked_via, LinkedVia::Directory);
    assert_eq!(link_state(&fx, &s).await, "linked");
    assert_eq!(
        fx.state
            .storage
            .scim()
            .pending_count(s.directory)
            .await
            .unwrap(),
        1
    );
    assert!(fx
        .state
        .storage
        .organizations()
        .get_member(fx.org.id, s.account)
        .await
        .unwrap()
        .is_some());
    // A second sign-in with the same subject is an ordinary linked sign-in.
    let mut again = attempt(&s.email, true);
    again.key = LinkKey {
        subject: links_subject(&fx, s.account).await,
        ..again.key
    };
    assert!(matches!(
        sign_in(&fx.state, &org, again).await,
        Ok(Outcome::SignedIn(_))
    ));
    cleanup(&fx).await;
}

async fn links_subject(fx: &Fx, user: Uuid) -> String {
    sqlx::query_scalar("SELECT subject FROM sso_links WHERE user_id = $1 AND organization_id = $2")
        .bind(user)
        .bind(fx.org.id)
        .fetch_one(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idp_that_does_not_verify_the_address_links_nothing() {
    let Some(fx) = fx_scim().await else { return };
    let s = created_account(&fx).await;
    let org = fx
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    match sign_in(&fx.state, &org, attempt(&s.email, false)).await {
        Err((reason, _)) => assert_eq!(reason, "email_unverified"),
        Ok(_) => panic!("signed in"),
    }
    assert!(
        !fx.state
            .storage
            .users()
            .get(s.account)
            .await
            .unwrap()
            .unwrap()
            .email_verified
    );
    assert_eq!(link_state(&fx, &s).await, "created");
    cleanup(&fx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_another_account_verified_in_the_meantime_is_a_conflict_and_links_nothing() {
    let Some(fx) = fx_scim().await else { return };
    let s = created_account(&fx).await;
    let org = fx
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let a = attempt(&s.email, true);
    // Read what the sign-in needs, then another account verifies the address before the commit.
    let resolution = resolve(&fx.state, &org, &a).await.unwrap();
    assert!(matches!(
        super::sso_flow::decide(&org, &resolution),
        Decision::LinkWithoutProof { .. }
    ));
    let mut rival = lullaby_common::User::new(
        format!("rival-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    rival.status = UserStatus::Active;
    fx.state.storage.users().create(&rival).await.unwrap();
    sqlx::query("INSERT INTO user_credentials (id, user_id, credential_type, identifier, identifier_normalized, is_verified, is_primary) VALUES ($1, $2, 'email', $3, $3, TRUE, FALSE)")
        .bind(Uuid::new_v4()).bind(rival.id).bind(&s.email)
        .execute(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap()).await.unwrap();
    let err = super::sso_flow::commit(
        &fx.state,
        &org,
        &resolution,
        Decision::LinkWithoutProof { user_id: s.account },
        &a,
    )
    .await
    .err()
    .expect("refused");
    assert_eq!(err.code(), "sso_link_ambiguous");
    assert_eq!(link_state(&fx, &s).await, "conflict");
    let row = fx
        .state
        .storage
        .scim()
        .user(s.directory, s.scim_user)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.user_id, None,
        "the directory user lets go of the account"
    );
    assert!(fx
        .state
        .storage
        .sso_links()
        .list_for_user(s.account, Some(fx.org.id))
        .await
        .unwrap()
        .is_empty());
    assert!(
        !fx.state
            .storage
            .users()
            .get(s.account)
            .await
            .unwrap()
            .unwrap()
            .email_verified
    );
    let _ = fx.state.storage.users().delete(rival.id).await;
    cleanup(&fx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_the_flag_off_the_directory_is_not_consulted() {
    if test_database_url().is_none() {
        return;
    }
    let fx = fx_with(crate::test_support::test_state().await).await;
    let s = created_account(&fx).await;
    let org = fx
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let resolution = resolve(&fx.state, &org, &attempt(&s.email, true))
        .await
        .unwrap();
    assert!(resolution.directory.is_none());
    // The managed account's address is unverified, so without the directory it is refused.
    match sign_in(&fx.state, &org, attempt(&s.email, true)).await {
        Err((_, e)) => assert_eq!(e.code(), "sso_link_unverified"),
        Ok(_) => panic!("signed in"),
    }
    let _ = s.domain;
    cleanup(&fx).await;
}
