//! DB-backed tests for the recompute queue: a claim takes 100 due rows
//! of authoritative directories once, a lease that ran out is taken again, a retry never trips the
//! one-pending-row index, and the daily pass puts a failed person back once.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{Duration, Utc};
use lullaby_common::Organization;
use lullaby_storage::scim::{NewScimUser, ScimDirectory};
use lullaby_storage::Storage;
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::Barrier;
use uuid::Uuid;

struct Env {
    storage: Storage,
    raw: PgPool,
    // Claims and the daily pass act on the whole queue, not one directory: the tests of this file
    // run one at a time so one's claim never takes another's rows.
    _one_at_a_time: tokio::sync::MutexGuard<'static, ()>,
}

static QUEUE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn env() -> Option<Env> {
    let url = support::test_url()?;
    let guard = QUEUE.lock().await;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let raw = PgPool::connect(&url).await.unwrap();
    Some(Env {
        storage,
        raw,
        _one_at_a_time: guard,
    })
}

async fn directory(env: &Env, state: &str) -> (Organization, ScimDirectory) {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Queue {tag}"),
        format!("queue-{tag}"),
        Uuid::new_v4(),
    );
    env.storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let mut tx = env.storage.begin().await.unwrap();
    let dir = env
        .storage
        .scim()
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE scim_directories SET state = $2, resume_state = CASE WHEN $2 = 'paused' THEN 'observing' END WHERE id = $1")
        .bind(dir.id).bind(state).execute(&env.raw).await.unwrap();
    (org, dir)
}

async fn people(env: &Env, dir: &ScimDirectory, n: usize) -> Vec<Uuid> {
    let mut ids = Vec::new();
    let mut tx = env.storage.begin().await.unwrap();
    for i in 0..n {
        let name = format!("u{i}-{}", Uuid::new_v4().simple());
        let resource = json!({"userName": name});
        let u = env
            .storage
            .scim()
            .insert_user_in(
                &mut tx,
                &NewScimUser {
                    directory_id: dir.id,
                    user_id: None,
                    user_name: &name,
                    external_id: None,
                    work_email: None,
                    active: true,
                    display_name: None,
                    link_state: "unlinked",
                    resource: &resource,
                },
            )
            .await
            .unwrap();
        env.storage
            .scim()
            .enqueue_in(&mut tx, dir.id, u.id)
            .await
            .unwrap();
        ids.push(u.id);
    }
    tx.commit().await.unwrap();
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_takes_a_hundred_due_rows_once_and_two_workers_never_share_a_row() {
    let Some(env) = env().await else { return };
    let (org, dir) = directory(&env, "authoritative").await;
    people(&env, &dir, 130).await;
    let now = Utc::now() + Duration::seconds(1);
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier, dir_id) = (env.storage.clone(), barrier.clone(), dir.id);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .scim()
                .claim_due(now, 100, Some(dir_id))
                .await
                .unwrap()
        }));
    }
    let mut seen = BTreeSet::new();
    let mut total = 0;
    for t in tasks {
        for row in t.await.unwrap() {
            total += 1;
            assert!(seen.insert(row.id), "row {} taken twice", row.id);
            assert_eq!(row.attempts, 1);
        }
    }
    assert_eq!(total, 130, "100 + 30 across the two workers, never more");
    // Nothing is due any more.
    assert!(env
        .storage
        .scim()
        .claim_due(now, 100, Some(dir.id))
        .await
        .unwrap()
        .is_empty());
    env.storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn observing_and_paused_directories_rows_wait_and_run_on_resume() {
    let Some(env) = env().await else { return };
    let (org_a, observing) = directory(&env, "observing").await;
    let (org_b, paused) = directory(&env, "paused").await;
    people(&env, &observing, 2).await;
    people(&env, &paused, 2).await;
    let now = Utc::now() + Duration::seconds(1);
    let claimed = env.storage.scim().claim_due(now, 100, None).await.unwrap();
    assert!(claimed
        .iter()
        .all(|r| r.directory_id != observing.id && r.directory_id != paused.id));
    // The rows are unchanged: still pending, no attempt counted.
    let (pending, attempts): (i64, i64) = sqlx::query_as("SELECT COUNT(*) FILTER (WHERE status = 'pending'), COALESCE(SUM(attempts), 0)::bigint FROM scim_recompute_queue WHERE directory_id = ANY($1)")
        .bind([observing.id, paused.id]).fetch_one(&env.raw).await.unwrap();
    assert_eq!((pending, attempts), (4, 0));
    // Resume: the paused directory becomes authoritative and its rows run.
    sqlx::query(
        "UPDATE scim_directories SET state = 'authoritative', resume_state = NULL WHERE id = $1",
    )
    .bind(paused.id)
    .execute(&env.raw)
    .await
    .unwrap();
    let claimed = env.storage.scim().claim_due(now, 100, None).await.unwrap();
    assert_eq!(
        claimed
            .iter()
            .filter(|r| r.directory_id == paused.id)
            .count(),
        2
    );
    assert!(claimed.iter().all(|r| r.directory_id != observing.id));
    for o in [&org_a, &org_b] {
        env.storage
            .organizations()
            .delete_organization(o.id)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_not_yet_due_waits_and_an_expired_lease_is_taken_again() {
    let Some(env) = env().await else { return };
    let (org, dir) = directory(&env, "authoritative").await;
    let ids = people(&env, &dir, 1).await;
    let scim = env.storage.scim();
    let now = Utc::now();
    sqlx::query("UPDATE scim_recompute_queue SET next_attempt_at = $2 WHERE scim_user_id = $1")
        .bind(ids[0])
        .bind(now + Duration::minutes(5))
        .execute(&env.raw)
        .await
        .unwrap();
    assert!(
        scim.claim_due(now, 100, Some(dir.id))
            .await
            .unwrap()
            .is_empty(),
        "not due yet"
    );
    let first = scim
        .claim_due(now + Duration::minutes(6), 100, Some(dir.id))
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    // Inside the 300 s lease nobody else takes it; after it, it is taken again with another attempt.
    assert!(scim
        .claim_due(
            now + Duration::minutes(6) + Duration::seconds(100),
            100,
            Some(dir.id)
        )
        .await
        .unwrap()
        .is_empty());
    let again = scim
        .claim_due(
            now + Duration::minutes(6) + Duration::seconds(301),
            100,
            Some(dir.id),
        )
        .await
        .unwrap();
    assert_eq!(
        (again.len(), again[0].id, again[0].attempts),
        (1, first[0].id, 2)
    );
    env.storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retry_of_a_superseded_row_is_closed_and_never_blocked_by_the_pending_index() {
    let Some(env) = env().await else { return };
    let (org, dir) = directory(&env, "authoritative").await;
    let ids = people(&env, &dir, 1).await;
    let scim = env.storage.scim();
    let now = Utc::now() + Duration::seconds(1);
    let claimed = scim.claim_due(now, 100, Some(dir.id)).await.unwrap();
    // A change during the run queued a fresh pending row.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(scim.enqueue_in(&mut tx, dir.id, ids[0]).await.unwrap());
    tx.commit().await.unwrap();
    // The failed claimed row cannot become pending too: it is closed as superseded.
    scim.mark_retry(claimed[0].id, "boom", now + Duration::minutes(1))
        .await
        .unwrap();
    let (status, note): (String, Option<String>) =
        sqlx::query_as("SELECT status, last_error FROM scim_recompute_queue WHERE id = $1")
            .bind(claimed[0].id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), note.as_deref()),
        ("done", Some("superseded by a newer change"))
    );
    assert_eq!(scim.pending_count(dir.id).await.unwrap(), 1);

    // With no newer row the retry goes back to pending for its time.
    let again = scim
        .claim_due(now + Duration::seconds(1), 100, Some(dir.id))
        .await
        .unwrap();
    scim.mark_retry(again[0].id, "boom", now + Duration::minutes(1))
        .await
        .unwrap();
    let next: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT next_attempt_at FROM scim_recompute_queue WHERE id = $1")
            .bind(again[0].id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert!((next - (now + Duration::minutes(1))).num_seconds().abs() <= 1);
    env.storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_daily_pass_puts_a_failed_person_back_once() {
    let Some(env) = env().await else { return };
    let (org, dir) = directory(&env, "authoritative").await;
    let ids = people(&env, &dir, 2).await;
    let scim = env.storage.scim();
    let claimed = scim
        .claim_due(Utc::now() + Duration::seconds(1), 100, Some(dir.id))
        .await
        .unwrap();
    for row in &claimed {
        scim.mark_failed(row.id, "gave up").await.unwrap();
    }
    assert_eq!(scim.failed_count(dir.id).await.unwrap(), 2);
    // The pass is deployment-wide: failed rows other tests left in the shared database are
    // requeued too, so count this directory's own.
    assert!(scim.requeue_failed().await.unwrap() >= 2);
    assert_eq!(scim.failed_count(dir.id).await.unwrap(), 0);
    assert_eq!(scim.pending_count(dir.id).await.unwrap(), 2);
    scim.requeue_failed().await.unwrap();
    assert_eq!(
        scim.pending_count(dir.id).await.unwrap(),
        2,
        "once: a second pass adds nothing for this directory"
    );
    let _ = ids;
    // enqueue_all_in coalesces with what is pending.
    let mut tx = env.storage.begin().await.unwrap();
    assert_eq!(scim.enqueue_all_in(&mut tx, dir.id).await.unwrap(), 0);
    tx.commit().await.unwrap();
    env.storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}
