//! DB-backed tests for the IdP-session store (enterprise SSO phase C, C7; migration 089).
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a `lullaby_test_*`
//! database; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::config::DatabaseConfig;
use lullaby_common::{Organization, Session, User};
use lullaby_storage::Storage;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

async fn storage(url: &str) -> Storage {
    Storage::connect(url, &DatabaseConfig::default())
        .await
        .unwrap()
}

async fn org(store: &Storage) -> Uuid {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Org {tag}"), format!("idps-{tag}"), Uuid::new_v4());
    store
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org.id
}

async fn user(store: &Storage) -> Uuid {
    let user = User::new(
        format!("idps-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    store.users().create(&user).await.unwrap();
    user.id
}

async fn session(store: &Storage, user: Uuid, org: Option<Uuid>) -> Uuid {
    let mut s = Session::new(
        user,
        format!("h-{}", Uuid::new_v4()),
        Utc::now() + Duration::days(30),
    );
    s.sso_org_id = org;
    store.sessions().create(&s).await.unwrap();
    s.id
}

async fn revoked(store: &Storage, id: Uuid) -> bool {
    store.sessions().get(id).await.unwrap().unwrap().is_revoked
}

#[tokio::test(flavor = "multi_thread")]
async fn upsert_keeps_one_row_and_the_later_expiry() {
    let Some(url) = test_url() else { return };
    let store = storage(&url).await;
    let (o, u) = (org(&store).await, user(&store).await);
    let rows = store.sso_idp_sessions();
    let expiry = |days| Utc::now() + Duration::days(days);
    for days in [91, 95, 80] {
        let mut tx = store.begin().await.unwrap();
        rows.upsert_in(&mut tx, o, u, "h1", expiry(days))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(rows.count_for_org(o).await.unwrap(), 1);
    let pool = PgPool::connect(&url).await.unwrap();
    let kept: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM sso_idp_sessions WHERE organization_id = $1")
            .bind(o)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        (kept - Utc::now()).num_days() >= 94,
        "the later expiry stays"
    );
    store.organizations().delete_organization(o).await.unwrap();
    store.users().delete(u).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn end_in_revokes_only_the_bound_sessions_of_that_organization() {
    let Some(url) = test_url() else { return };
    let store = storage(&url).await;
    let (a, b) = (org(&store).await, org(&store).await);
    let (u, other_user) = (user(&store).await, user(&store).await);
    let rows = store.sso_idp_sessions();
    let mut tx = store.begin().await.unwrap();
    for (org, user) in [(a, u), (b, u), (a, other_user)] {
        rows.upsert_in(
            &mut tx,
            org,
            user,
            "same-hash",
            Utc::now() + Duration::days(91),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let (in_a, in_b, unbound, others) = (
        session(&store, u, Some(a)).await,
        session(&store, u, Some(b)).await,
        session(&store, u, None).await,
        session(&store, other_user, Some(a)).await,
    );
    let mut tx = store.begin().await.unwrap();
    let ended = rows.end_in(&mut tx, a, "same-hash").await.unwrap();
    tx.commit().await.unwrap();
    // Both people with that hash at organization A end (the hash names an identity per org, and
    // here two users carry it); organization B's rows and sessions, and the unbound one, stay.
    assert_eq!(ended.sessions, 2);
    assert_eq!(ended.users.len(), 2);
    assert!(revoked(&store, in_a).await && revoked(&store, others).await);
    assert!(!revoked(&store, in_b).await && !revoked(&store, unbound).await);
    assert_eq!(rows.count_for_org(a).await.unwrap(), 0);
    assert_eq!(rows.count_for_org(b).await.unwrap(), 1);
    // Nothing named: nothing ended.
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        rows.end_in(&mut tx, a, "no-such-hash").await.unwrap(),
        Default::default()
    );
    tx.commit().await.unwrap();
    for o in [a, b] {
        store.organizations().delete_organization(o).await.unwrap();
    }
    for x in [u, other_user] {
        store.users().delete(x).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_deletes_only_rows_past_the_cutoff() {
    let Some(url) = test_url() else { return };
    let store = storage(&url).await;
    let (o, u) = (org(&store).await, user(&store).await);
    let rows = store.sso_idp_sessions();
    let mut tx = store.begin().await.unwrap();
    rows.upsert_in(&mut tx, o, u, "old", Utc::now() - Duration::days(5))
        .await
        .unwrap();
    rows.upsert_in(&mut tx, o, u, "live", Utc::now() + Duration::days(5))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        rows.cleanup_expired(Utc::now() - Duration::days(1))
            .await
            .unwrap()
            >= 1
    );
    assert_eq!(rows.count_for_org(o).await.unwrap(), 1);
    store.organizations().delete_organization(o).await.unwrap();
    store.users().delete(u).await.unwrap();
}
