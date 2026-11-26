//! DB-backed tests for the OpenFGA mirror's queue (migrations 047 and 117): one pending row per
//! key, the retry states, and the switch that keeps the queue empty while the mirror is off.
//!
//! The test database's switch stays on (as the migration leaves it, since no server boot sets
//! it), so the triggers keep queueing for the other tests. The switch tests flip it only inside a
//! transaction they roll back: other tests never see it off.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use lullaby_common::{MemberRole, Organization, OrganizationMember};
use lullaby_storage::authz_outbox::AuthzOutboxStore;
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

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

fn org(tag: &str) -> Organization {
    let id = Uuid::new_v4().simple().to_string();
    Organization::new(
        format!("Outbox {tag} {id}"),
        format!("ob-{tag}-{}", &id[..12]),
        Uuid::new_v4(),
    )
}

async fn version(conn: &mut sqlx::PgConnection, user: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT authz_version FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(conn)
        .await
}

async fn queued(conn: &mut sqlx::PgConnection, org: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM authz_outbox WHERE organization_id = $1")
        .bind(org)
        .fetch_one(conn)
        .await
}

async fn cleanup(pool: &PgPool, ids: &[Uuid]) {
    let _ = sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(ids)
        .execute(pool)
        .await;
}

/// A membership change queues one pending row; repeated changes before the worker runs do not
/// add more; a failed row goes back once, and is closed when a newer pending row for its key
/// exists; claiming hands out processing rows with one more attempt.
#[tokio::test(flavor = "multi_thread")]
async fn the_queue_moves_rows_through_their_states() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.authz_outbox();
    let orgs = storage.organizations();
    let o = org("queue");
    orgs.create_organization(&o).await.unwrap();
    let user = Uuid::new_v4();
    orgs.add_member(&OrganizationMember::new(o.id, user, MemberRole::Member))
        .await
        .unwrap();
    let mut changed = orgs.get_member(o.id, user).await.unwrap().unwrap();
    changed.role = MemberRole::Admin;
    orgs.update_member(&changed).await.unwrap();

    let rows = store.rows_for_user(user).await.unwrap();
    let memberships: Vec<_> = rows.iter().filter(|r| r.1 == "membership").collect();
    assert_eq!(memberships.len(), 1, "{rows:?}");
    assert_eq!(memberships[0].2, "pending");
    let id = memberships[0].0;

    store.mark_failed(id, "boom").await.unwrap();
    assert!(store.requeue_failed(id).await.unwrap());
    assert!(
        !store.requeue_failed(id).await.unwrap(),
        "only a failed row goes back"
    );

    // A failed row whose key already has a newer pending row is closed, not requeued.
    store.mark_failed(id, "boom").await.unwrap();
    changed.role = MemberRole::Member;
    orgs.update_member(&changed).await.unwrap();
    assert!(!store.requeue_failed(id).await.unwrap());
    store
        .mark_retry(id, "boom", chrono::Utc::now())
        .await
        .unwrap();
    let statuses: Vec<String> = store
        .rows_for_user(user)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.1 == "membership")
        .map(|r| r.2)
        .collect();
    assert!(
        statuses.iter().any(|s| s == "pending") && statuses.iter().any(|s| s == "applied"),
        "{statuses:?}"
    );

    for row in store.claim_due(1).await.unwrap() {
        assert!(row.attempts >= 1);
    }
    cleanup(&pool, &[o.id]).await;
}

/// Off, the triggers queue nothing and switching off empties the queue, while `authz_version`
/// still moves (tokens carry it whether or not anything is mirrored). Switching on queues every
/// key the tables know. All of it inside a transaction that is rolled back.
#[tokio::test(flavor = "multi_thread")]
async fn off_the_queue_stays_empty_and_switching_on_queues_every_key() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    assert!(
        storage.authz_outbox().mirror_enabled().await.unwrap(),
        "the test database keeps the switch on"
    );
    let o = org("switch");
    storage
        .organizations()
        .create_organization(&o)
        .await
        .unwrap();
    let account = lullaby_common::User::new(
        format!("switch-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    storage.users().create(&account).await.unwrap();
    let user = account.id;
    // Creating the organization queued its key while the switch was on.
    assert!(
        queued(&mut pool.acquire().await.unwrap(), o.id)
            .await
            .unwrap()
            >= 1
    );
    let mut tx = pool.begin().await.unwrap();
    let off = AuthzOutboxStore::set_mirror_in(&mut tx, false)
        .await
        .unwrap();
    assert!(off.changed && off.removed >= 1, "{off:?}");
    // Other tests may queue rows of their own meanwhile (they see the switch on); this test's
    // row is gone.
    assert_eq!(
        queued(&mut tx, o.id).await.unwrap(),
        0,
        "switching off empties the queue"
    );
    let before = version(&mut tx, user).await.unwrap();
    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role, status) \
         VALUES ($1, $2, 'member', 'active')",
    )
    .bind(o.id)
    .bind(user)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(o.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        queued(&mut tx, o.id).await.unwrap(),
        0,
        "off, nothing is queued"
    );
    assert!(
        version(&mut tx, user).await.unwrap() > before,
        "authz_version moves"
    );
    // Setting the position it has is a no-op.
    assert!(
        !AuthzOutboxStore::set_mirror_in(&mut tx, false)
            .await
            .unwrap()
            .changed
    );

    let on = AuthzOutboxStore::set_mirror_in(&mut tx, true)
        .await
        .unwrap();
    assert!(on.changed && on.queued >= 2, "{on:?}");
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM authz_outbox WHERE organization_id = $1 AND status = 'pending' \
         ORDER BY kind",
    )
    .bind(o.id)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(kinds, ["membership", "organization"]);
    tx.rollback().await.unwrap();

    assert!(storage.authz_outbox().mirror_enabled().await.unwrap());
    cleanup(&pool, &[o.id]).await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await;
}
