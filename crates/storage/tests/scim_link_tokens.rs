//! DB-backed tests for the SCIM tokens a setup link makes (enterprise SSO phase D, D8, migration
//! 097): the token names the link that made it, a link revokes only its own tokens, and one link
//! can make only a few tokens in all.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::time::Duration;

use lullaby_common::Organization;
use lullaby_storage::scim::{CreateTokenError, ScimDirectory, LINK_TOKEN_CAP};
use lullaby_storage::setup_links::{IssuedByPower, NewSetupLink, SetupLink};
use lullaby_storage::Storage;
use uuid::Uuid;

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap(),
    )
}

async fn directory(storage: &Storage) -> (Organization, ScimDirectory) {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Link {tag}"), format!("link-{tag}"), Uuid::new_v4());
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let mut tx = storage.begin().await.unwrap();
    let d = storage
        .scim()
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (org, d)
}

fn hash() -> String {
    format!("h{}", Uuid::new_v4().simple())
}

/// A live setup link of the organization (a link that replaces the active one revokes it).
async fn live_link(storage: &Storage, org: &Organization) -> SetupLink {
    let h = hash();
    let mut tx = storage.begin().await.unwrap();
    let link = storage
        .setup_links()
        .issue_in(
            &mut tx,
            &NewSetupLink {
                organization_id: org.id,
                token_hash: &h,
                contact_email: "it@vendor.example.invalid",
                intents: vec!["scim".into()],
                issued_by: Uuid::new_v4(),
                power: IssuedByPower::Owner,
                days: 7,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    tx.commit().await.unwrap();
    link
}

async fn link_token(
    storage: &Storage,
    d: &ScimDirectory,
    link: Uuid,
) -> Result<lullaby_storage::scim::ScimToken, CreateTokenError> {
    let mut tx = storage.begin().await.unwrap();
    let r = storage
        .scim()
        .create_link_token_in(&mut tx, d.id, &hash(), Some("idp"), link)
        .await;
    tx.commit().await.unwrap();
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_a_link_makes_names_the_link_and_no_user() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, d) = directory(&storage).await;
    let link = live_link(&storage, &org).await.id;
    let made = link_token(&storage, &d, link).await.unwrap();
    assert_eq!(made.via_setup_link, Some(link));
    assert_eq!(made.created_by, None);
    // An owner's token (the old call) names no link.
    let mut tx = storage.begin().await.unwrap();
    let owners = storage
        .scim()
        .create_token_in(&mut tx, d.id, &hash(), None, Some(Uuid::new_v4()))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(owners.via_setup_link, None);
    let listed = storage.scim().tokens(d.id).await.unwrap();
    assert_eq!(
        listed
            .iter()
            .filter(|t| t.via_setup_link == Some(link))
            .count(),
        1
    );
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_revokes_only_the_tokens_it_made() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, d) = directory(&storage).await;
    let link = live_link(&storage, &org).await.id;
    let other = Uuid::new_v4();
    let mine = link_token(&storage, &d, link).await.unwrap();
    let mut tx = storage.begin().await.unwrap();
    let owners = storage
        .scim()
        .create_token_in(&mut tx, d.id, &hash(), None, Some(Uuid::new_v4()))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let revoke = |token: Uuid, by: Uuid| {
        let storage = storage.clone();
        async move {
            let mut tx = storage.begin().await.unwrap();
            let r = storage
                .scim()
                .revoke_link_token_in(&mut tx, d.id, token, by)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            r
        }
    };
    // An owner's token and another link's token are not found, and stay live.
    assert!(revoke(owners.id, link).await.is_none());
    assert!(revoke(mine.id, other).await.is_none());
    let live = |tokens: Vec<lullaby_storage::scim::ScimToken>| {
        tokens.iter().filter(|t| t.revoked_at.is_none()).count()
    };
    assert_eq!(live(storage.scim().tokens(d.id).await.unwrap()), 2);
    // Its own goes, once.
    assert!(revoke(mine.id, link).await.is_some());
    assert!(revoke(mine.id, link).await.is_none());
    assert_eq!(live(storage.scim().tokens(d.id).await.unwrap()), 1);
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn one_link_makes_at_most_a_few_tokens_even_when_it_revokes_them() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, d) = directory(&storage).await;
    let link = live_link(&storage, &org).await.id;
    for _ in 0..LINK_TOKEN_CAP {
        let made = link_token(&storage, &d, link).await.unwrap();
        let mut tx = storage.begin().await.unwrap();
        storage
            .scim()
            .revoke_link_token_in(&mut tx, d.id, made.id, link)
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
    }
    let err = link_token(&storage, &d, link).await.unwrap_err();
    assert!(matches!(err, CreateTokenError::LinkLimit), "{err:?}");
    // The next link (the owner issues one, which replaces this one) is not held back by it.
    let next = live_link(&storage, &org).await.id;
    link_token(&storage, &d, next).await.unwrap();
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

/// How long a test waits to be sure a statement is parked behind a held lock.
const BLOCKED: Duration = Duration::from_millis(500);

/// A mint that lands after the link was finished or revoked is refused, even when it was already
/// waiting: the mint takes the link's row lock and re-checks that the link is live. Deterministic
/// with a held lock (an uncommitted revoke) instead of a race.
#[tokio::test(flavor = "multi_thread")]
async fn a_mint_waiting_behind_a_finish_or_a_revoke_is_refused() {
    let Some(storage) = storage().await else {
        return;
    };
    for (reason, completed) in [("completed", true), ("revoked", false)] {
        let (org, d) = directory(&storage).await;
        let link = live_link(&storage, &org).await.id;
        // Finish (or the owner's revoke) holds the link row, uncommitted.
        let mut finishing = storage.begin().await.unwrap();
        sqlx::query(
            "UPDATE setup_links SET revoked_at = NOW(), revoked_reason = $2, \
                    completed_at = CASE WHEN $3 THEN NOW() END WHERE id = $1",
        )
        .bind(link)
        .bind(reason)
        .bind(completed)
        .execute(&mut *finishing)
        .await
        .unwrap();
        let (s2, d2) = (storage.clone(), d.clone());
        let mint = tokio::spawn(async move { link_token(&s2, &d2, link).await });
        tokio::time::sleep(BLOCKED).await;
        assert!(
            !mint.is_finished(),
            "{reason}: the mint waits for the link row"
        );
        finishing.commit().await.unwrap();
        let err = mint.await.unwrap().unwrap_err();
        assert!(
            matches!(err, CreateTokenError::LinkNotLive),
            "{reason}: {err:?}"
        );
        assert!(storage.scim().tokens(d.id).await.unwrap().is_empty());
        storage
            .organizations()
            .delete_organization(org.id)
            .await
            .unwrap();
    }
}

/// The other order: a mint that holds the link row first makes Finish wait for it, so Finish's
/// summary (read after it) counts the token.
#[tokio::test(flavor = "multi_thread")]
async fn finish_waits_for_a_mint_in_flight_and_then_sees_its_token() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, d) = directory(&storage).await;
    let link = live_link(&storage, &org).await.id;
    let mut minting = storage.begin().await.unwrap();
    storage
        .scim()
        .create_link_token_in(&mut minting, d.id, &hash(), None, link)
        .await
        .unwrap();
    let s2 = storage.clone();
    let finish = tokio::spawn(async move { s2.setup_links().complete(link).await });
    tokio::time::sleep(BLOCKED).await;
    assert!(!finish.is_finished(), "Finish waits for the mint's lock");
    minting.commit().await.unwrap();
    assert!(finish.await.unwrap().unwrap().is_some());
    let made = storage.scim().tokens(d.id).await.unwrap();
    assert_eq!(made.len(), 1);
    assert_eq!(made[0].via_setup_link, Some(link));
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

/// A link of another organization cannot mint for this organization's directory.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_of_another_organization_cannot_mint() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, d) = directory(&storage).await;
    let (other_org, _) = directory(&storage).await;
    let foreign = live_link(&storage, &other_org).await.id;
    let err = link_token(&storage, &d, foreign).await.unwrap_err();
    assert!(matches!(err, CreateTokenError::LinkNotLive), "{err:?}");
    for o in [org, other_org] {
        storage
            .organizations()
            .delete_organization(o.id)
            .await
            .unwrap();
    }
}
