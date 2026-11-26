//! DB-backed tests for the SSO handoff (enterprise SSO design §A.1, migration 066; commit A8):
//! a handoff is taken exactly once, an expired one is not handed out, and it goes with its
//! session.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::sync::Arc;

use chrono::{Duration, Utc};
use lullaby_common::{Session, User};
use lullaby_storage::{Initiated, SsoHandoff, Storage};
use tokio::sync::Barrier;
use uuid::Uuid;

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap(),
    )
}

/// The database server's clock. `consume_in` compares `expires_at` with the server's `NOW()`,
/// so expiry times are built from it: this machine's clock can differ from the server's by
/// seconds, and a handoff meant to be a second past its expiry must not depend on that.
async fn db_now(storage: &Storage) -> chrono::DateTime<Utc> {
    let mut tx = storage.begin().await.unwrap();
    let now: chrono::DateTime<Utc> = sqlx::query_scalar("SELECT NOW()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    now
}

/// A user with one session, and a handoff for it that expires `expires_in` after the
/// database's current time.
async fn handoff(storage: &Storage, expires_in: Duration) -> (User, SsoHandoff) {
    let user = User::new(
        format!("handoff-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    let session = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    );
    let handoff = SsoHandoff {
        handoff_hash: format!("h-{}", Uuid::new_v4().simple()),
        browser_hash: "ab".repeat(32),
        session_id: session.id,
        initiated: Initiated::Sp,
        flow_id: Some("flow_ABCdef-0123456789".into()),
        expires_at: db_now(storage).await + expires_in,
    };
    let mut tx = storage.begin().await.unwrap();
    storage
        .sessions()
        .create_in(&mut tx, &session)
        .await
        .unwrap();
    storage
        .sso_handoffs()
        .insert_in(&mut tx, &handoff)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (user, handoff)
}

async fn consume(storage: &Storage, hash: &str) -> Option<SsoHandoff> {
    let mut tx = storage.begin().await.unwrap();
    let got = storage
        .sso_handoffs()
        .consume_in(&mut tx, hash)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    got
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handoff_is_taken_once_with_what_it_was_made_with() {
    let Some(storage) = storage().await else {
        return;
    };
    let (user, made) = handoff(&storage, Duration::seconds(60)).await;

    let got = consume(&storage, &made.handoff_hash)
        .await
        .expect("first take");
    assert_eq!(got.session_id, made.session_id);
    assert_eq!(got.browser_hash, made.browser_hash);
    assert_eq!(got.initiated, Initiated::Sp);
    assert_eq!(got.flow_id, made.flow_id);
    assert!(consume(&storage, &made.handoff_hash).await.is_none());
    assert!(storage
        .sso_handoffs()
        .get(&made.handoff_hash)
        .await
        .unwrap()
        .is_none());
    assert!(consume(&storage, "no-such-handoff").await.is_none());

    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_handoff_is_not_handed_out() {
    let Some(storage) = storage().await else {
        return;
    };
    let (user, made) = handoff(&storage, Duration::seconds(-1)).await;
    assert!(consume(&storage, &made.handoff_hash).await.is_none());
    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_callers_racing_on_one_handoff_get_it_once() {
    let Some(storage) = storage().await else {
        return;
    };
    let storage = Arc::new(storage);
    let (user, made) = handoff(&storage, Duration::seconds(60)).await;

    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier, hash) = (
            Arc::clone(&storage),
            Arc::clone(&barrier),
            made.handoff_hash.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            consume(&storage, &hash).await
        }));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await.unwrap().is_some() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one caller takes the handoff");
    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_session_deletes_its_handoff() {
    let Some(storage) = storage().await else {
        return;
    };
    let (user, made) = handoff(&storage, Duration::seconds(60)).await;
    storage.sessions().delete(made.session_id).await.unwrap();
    assert!(storage
        .sso_handoffs()
        .get(&made.handoff_hash)
        .await
        .unwrap()
        .is_none());
    storage.users().delete(user.id).await.unwrap();
}
