//! DB-backed tests for migration 028 and the hooks v2 store: which audit events enqueue
//! deliveries for which subscriptions, payload PII gating, the retry schedule, the
//! `FOR UPDATE SKIP LOCKED` claim, leases, replay and keyset pagination of deliveries.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise every test is a no-op.
//!
//! Subscriptions are global, so these tests run one at a time (`SERIAL`) and every hook they
//! create carries `DESCRIPTION`; each test deletes leftovers of earlier runs first. Deliveries
//! of other tests' audit events can land on an "all events" hook, so assertions look at
//! deliveries by `audit_id` or by webhook, never at global counts.

mod support;

use std::sync::{Arc, Mutex};
use support::test_url;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::webhook::{HookEvent, RETRY_DELAYS_SECS};
use lullaby_common::{AuditAction, AuditLog, Error};
use lullaby_storage::webhooks::{
    AttemptOutcome, ClaimedDelivery, DeliveryState, HookDispatcher, NewWebhook, WebhookStore,
};
use lullaby_storage::{NoopHookDispatcher, Storage};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

const DESCRIPTION: &str = "hooks-v2-test";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn connect(url: &str) -> (Storage, PgPool) {
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(url)
        .await
        .unwrap();
    sqlx::query("DELETE FROM webhooks WHERE description = $1")
        .bind(DESCRIPTION)
        .execute(&pool)
        .await
        .unwrap();
    (storage, pool)
}

async fn hook(storage: &Storage, events: &[HookEvent], include_pii: bool, enabled: bool) -> Uuid {
    let id = Uuid::new_v4();
    storage
        .webhooks()
        .create_hook(&NewWebhook {
            id,
            url: "https://hooks.example.invalid/lullaby",
            secret: "whsec_dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtMDEyMzQ1",
            events,
            include_pii,
            enabled,
            description: Some(DESCRIPTION),
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap();
    id
}

async fn cleanup(pool: &PgPool, hooks: &[Uuid]) {
    for id in hooks {
        sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
}

/// Deliveries of `hook` fired by the audit row `audit_id`: (event_type, payload).
async fn queued(pool: &PgPool, hook: Uuid, audit_id: Uuid) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT event_type, payload FROM webhook_deliveries WHERE webhook_id = $1 AND audit_id = $2")
        .bind(hook)
        .bind(audit_id)
        .fetch_all(pool)
        .await
        .unwrap()
}

fn admin_event(k: &str) -> AuditEvent {
    AuditEvent::new(k)
        .actor(AuditActor::admin(Uuid::new_v4()))
        .target(AuditTarget::new("user", Uuid::new_v4()))
}

fn failed(status: Option<i32>, body: &str) -> AttemptOutcome {
    AttemptOutcome::Failed {
        status_code: status,
        response_body: Some(body.to_string()),
        error: "receiver answered 500".to_string(),
    }
}

async fn row(pool: &PgPool, id: Uuid) -> DeliveryRow {
    sqlx::query_as(
        "SELECT status, attempts, status_code, response_body, last_error, next_attempt_at, \
         delivered_at, replay_of, audit_id, event_type, payload FROM webhook_deliveries WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[derive(sqlx::FromRow)]
struct DeliveryRow {
    status: String,
    attempts: i32,
    status_code: Option<i32>,
    response_body: Option<String>,
    last_error: Option<String>,
    next_attempt_at: Option<DateTime<Utc>>,
    delivered_at: Option<DateTime<Utc>>,
    replay_of: Option<Uuid>,
    audit_id: Option<Uuid>,
    event_type: String,
    payload: Value,
}

async fn make_due(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE webhook_deliveries SET next_attempt_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

async fn claim(store: &WebhookStore, hook: Uuid) -> ClaimedDelivery {
    let mut claims = store.claim_due(10, Some(hook)).await.unwrap();
    assert_eq!(claims.len(), 1, "exactly one due delivery");
    claims.remove(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_subscribed_events_are_queued() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;

    let all = hook(&storage, &[], false, true).await;
    let created = hook(&storage, &[HookEvent::UserCreated], false, true).await;
    let deleted = hook(&storage, &[HookEvent::UserDeleted], false, true).await;
    let both = hook(
        &storage,
        &[HookEvent::UserDeleted, HookEvent::UserCreated],
        false,
        true,
    )
    .await;
    let disabled = hook(&storage, &[], false, false).await;
    let hooks = [all, created, deleted, both, disabled];

    let ev = admin_event(key::USER_CREATED);
    storage.audit().record_event(&ev).await.unwrap();
    let counts: Vec<usize> = {
        let mut v = Vec::new();
        for h in hooks {
            v.push(queued(&pool, h, ev.id).await.len());
        }
        v
    };
    assert_eq!(
        counts,
        [1, 1, 0, 1, 0],
        "all, created, deleted, both, disabled"
    );
    let q = queued(&pool, all, ev.id).await;
    assert_eq!(q[0].0, "User.Created");
    assert_eq!(q[0].1["event"], "User.Created");
    assert_eq!(q[0].1["audit_id"], ev.id.to_string());

    // A key that fires no hook queues nothing.
    let token = admin_event(key::TOKEN_ISSUED);
    storage.audit().record_event(&token).await.unwrap();
    // A legacy failed sign-in is the PostSignIn key with result = error: no hook.
    let failed_login = AuditLog::new(Uuid::new_v4(), AuditAction::LoginFailed);
    let failed_id = failed_login.id;
    storage.audit().record_audit(&failed_login).await.unwrap();
    // A successful one fires PostSignIn.
    let login = AuditLog::new(Uuid::new_v4(), AuditAction::Login);
    let login_id = login.id;
    storage.audit().record_audit(&login).await.unwrap();
    assert!(queued(&pool, all, token.id).await.is_empty());
    assert!(queued(&pool, all, failed_id).await.is_empty());
    let q = queued(&pool, all, login_id).await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, "PostSignIn");
    assert!(queued(&pool, created, login_id).await.is_empty());

    // Exception events fire on error results.
    let lockout = admin_event(key::IDENTIFIER_LOCKOUT).error("locked");
    storage.audit().record_event(&lockout).await.unwrap();
    assert_eq!(
        queued(&pool, all, lockout.id).await[0].0,
        "Identifier.Lockout"
    );

    // Updating the subscription changes what is queued next.
    storage
        .webhooks()
        .update_hook(
            deleted,
            &lullaby_storage::webhooks::WebhookUpdate {
                events: Some(vec![HookEvent::UserCreated]),
                enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    let ev2 = admin_event(key::USER_CREATED);
    storage.audit().record_event(&ev2).await.unwrap();
    assert_eq!(queued(&pool, deleted, ev2.id).await.len(), 1);

    cleanup(&pool, &hooks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_pii_follows_the_hook_setting() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let plain = hook(&storage, &[HookEvent::UserDataUpdated], false, true).await;
    let pii = hook(&storage, &[HookEvent::UserDataUpdated], true, true).await;

    let ev = AuditEvent::new(key::USER_PROFILE_UPDATED)
        .actor(AuditActor::admin(Uuid::new_v4()).named("Dr Asha Rao"))
        .target(AuditTarget::new("user", Uuid::new_v4()).named("Ravi Kumar"))
        .context_from(Some("203.0.113.9"), Some("Mozilla/5.0"), Some("req-9"))
        .details("changed email from ravi@example.invalid")
        .metadata(json!({"fields": ["name"], "email": "ravi@example.invalid", "count": 2}));
    storage.audit().record_event(&ev).await.unwrap();

    let a = queued(&pool, plain, ev.id).await.remove(0).1;
    let text = a.to_string();
    for leak in [
        "Asha",
        "Ravi",
        "ravi@",
        "203.0.113.9",
        "Mozilla",
        "changed email",
    ] {
        assert!(!text.contains(leak), "plain payload leaks {leak}: {text}");
    }
    assert_eq!(a["metadata"], json!({"fields": ["name"], "count": 2}));
    assert_eq!(a["request_id"], "req-9");
    assert_eq!(a["event"], "User.Data.Updated");
    assert!(a.get("context").is_none());

    let b = queued(&pool, pii, ev.id).await.remove(0).1;
    assert_eq!(b["actor"]["name"], "Dr Asha Rao");
    assert_eq!(b["metadata"]["email"], "ravi@example.invalid");
    assert_eq!(b["context"]["ip"], "203.0.113.9");
    assert!(
        !b.to_string().contains("changed email"),
        "raw text never leaves"
    );

    cleanup(&pool, &[plain, pii]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retries_follow_the_schedule_then_fail_for_good() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.webhooks();
    let h = hook(&storage, &[], false, true).await;
    let id = store.enqueue_test(h).await.unwrap().unwrap();

    let first = row(&pool, id).await;
    assert_eq!((first.status.as_str(), first.attempts), ("pending", 0));
    assert_eq!(first.event_type, "Test");
    assert_eq!(first.payload["event"], "Test");

    for attempt in 1..=7i32 {
        make_due(&pool, id).await;
        let claim = claim(&store, h).await;
        assert_eq!(claim.id, id);
        assert_eq!(claim.attempts, attempt - 1);
        let long_body = "x".repeat(5000);
        let before = Utc::now();
        let state = store
            .record_attempt(&claim, &failed(Some(500), &long_body))
            .await
            .unwrap();
        let after = Utc::now();
        let r = row(&pool, id).await;
        assert_eq!(r.attempts, attempt);
        assert_eq!(r.status_code, Some(500));
        assert_eq!(r.last_error.as_deref(), Some("receiver answered 500"));
        assert_eq!(
            r.response_body.as_deref().map(str::len),
            Some(1024),
            "1 KB kept"
        );
        if attempt < 7 {
            let base = RETRY_DELAYS_SECS[(attempt - 1) as usize];
            let DeliveryState::Retrying { next_attempt_at } = state else {
                panic!("attempt {attempt}: {state:?}");
            };
            let lo = before + Duration::milliseconds((base as f64 * 800.0) as i64);
            let hi = after + Duration::milliseconds((base as f64 * 1200.0) as i64);
            assert!(
                next_attempt_at >= lo && next_attempt_at <= hi,
                "attempt {attempt}: {next_attempt_at} not in [{lo}, {hi}] (base {base}s)"
            );
            assert_eq!(r.status, "pending");
            let stored = r.next_attempt_at.unwrap();
            assert!((stored - next_attempt_at).num_milliseconds().abs() < 5);
        } else {
            assert_eq!(state, DeliveryState::Failed);
            assert_eq!(r.status, "failed");
            assert_eq!(r.next_attempt_at, None);
        }
    }
    // A failed delivery is never claimed again, even if someone makes it due.
    make_due(&pool, id).await;
    assert!(store.claim_due(10, Some(h)).await.unwrap().is_empty());
    assert!(store.claim_one(id).await.unwrap().is_none());

    cleanup(&pool, &[h]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_workers_claim_disjoint_deliveries_and_leases_hold() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let storage = Arc::new(storage);
    let h = hook(&storage, &[], false, true).await;
    let mut all = Vec::new();
    for _ in 0..40 {
        all.push(storage.webhooks().enqueue_test(h).await.unwrap().unwrap());
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let mut tasks = Vec::new();
    for _ in 0..3 {
        let storage = Arc::clone(&storage);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut mine = Vec::new();
            loop {
                let got = storage.webhooks().claim_due(4, Some(h)).await.unwrap();
                if got.is_empty() {
                    break;
                }
                mine.extend(got.into_iter().map(|c| c.id));
            }
            mine
        }));
    }
    let mut seen = std::collections::HashSet::new();
    let mut total = 0;
    let mut workers_with_rows = 0;
    for t in tasks {
        let mine = t.await.unwrap();
        total += mine.len();
        workers_with_rows += usize::from(!mine.is_empty());
        for id in mine {
            assert!(seen.insert(id), "{id} claimed twice");
        }
    }
    assert_eq!(total, 40);
    assert_eq!(seen.len(), 40);
    assert!(workers_with_rows >= 1);
    for id in &all {
        assert!(seen.contains(id));
    }

    // Claimed rows are leased (about two minutes), so nobody can take them now...
    assert!(storage
        .webhooks()
        .claim_due(100, Some(h))
        .await
        .unwrap()
        .is_empty());
    let leased = row(&pool, all[0]).await;
    let lease_ends = leased.next_attempt_at.unwrap();
    assert!(lease_ends > Utc::now() + Duration::seconds(100));
    assert!(lease_ends < Utc::now() + Duration::seconds(130));
    // ...until the lease runs out (a worker that died), when the row comes back.
    sqlx::query(
        "UPDATE webhook_deliveries SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE id = $1",
    )
    .bind(all[0])
    .execute(&pool)
    .await
    .unwrap();
    let again = storage.webhooks().claim_due(100, Some(h)).await.unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].id, all[0]);

    cleanup(&pool, &[h]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_webhooks_are_not_claimed_but_can_be_tested() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.webhooks();
    let h = hook(&storage, &[], false, false).await;
    let id = store.enqueue_test(h).await.unwrap().unwrap();
    assert!(store.claim_due(10, Some(h)).await.unwrap().is_empty());
    let one = store.claim_one(id).await.unwrap().unwrap();
    assert_eq!(one.id, id);
    assert_eq!(one.url, "https://hooks.example.invalid/lullaby");
    assert!(one.secret.starts_with("whsec_"));
    // Leased now: a second claim finds nothing.
    assert!(store.claim_one(id).await.unwrap().is_none());
    assert_eq!(store.enqueue_test(Uuid::new_v4()).await.unwrap(), None);
    cleanup(&pool, &[h]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_is_recorded_once() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.webhooks();
    let h = hook(&storage, &[], false, true).await;
    let id = store.enqueue_test(h).await.unwrap().unwrap();
    let claim = claim(&store, h).await;

    let ok = AttemptOutcome::Delivered {
        status_code: 204,
        response_body: String::new(),
    };
    assert_eq!(
        store.record_attempt(&claim, &ok).await.unwrap(),
        DeliveryState::Delivered
    );
    // The same claim cannot be recorded again, as a success or a failure.
    assert_eq!(
        store.record_attempt(&claim, &ok).await.unwrap(),
        DeliveryState::Stale
    );
    assert_eq!(
        store
            .record_attempt(&claim, &failed(Some(500), "no"))
            .await
            .unwrap(),
        DeliveryState::Stale
    );
    let r = row(&pool, id).await;
    assert_eq!(
        (r.status.as_str(), r.attempts, r.status_code),
        ("delivered", 1, Some(204))
    );
    assert!(r.delivered_at.is_some());
    assert_eq!(r.next_attempt_at, None);
    assert_eq!(r.last_error, None);
    // Delivered rows are not claimed again.
    make_due(&pool, id).await;
    assert!(store.claim_due(10, Some(h)).await.unwrap().is_empty());

    // The status column only takes the three states.
    let bad = sqlx::query("UPDATE webhook_deliveries SET status = 'bogus' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(bad.is_err());
    cleanup(&pool, &[h]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_queues_a_new_delivery_with_the_same_payload() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.webhooks();
    let h = hook(&storage, &[HookEvent::UserCreated], false, true).await;
    let other = hook(&storage, &[HookEvent::UserCreated], false, true).await;

    let ev = admin_event(key::USER_CREATED);
    storage.audit().record_event(&ev).await.unwrap();
    let original: Uuid = sqlx::query_scalar(
        "SELECT id FROM webhook_deliveries WHERE webhook_id = $1 AND audit_id = $2",
    )
    .bind(h)
    .bind(ev.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    // Deliver it, then replay the delivered row.
    make_due(&pool, original).await;
    let claim = claim(&store, h).await;
    store
        .record_attempt(
            &claim,
            &AttemptOutcome::Delivered {
                status_code: 200,
                response_body: "ok".into(),
            },
        )
        .await
        .unwrap();

    let replay = store.replay_delivery(h, original).await.unwrap().unwrap();
    assert_ne!(replay, original, "a replay has its own webhook-id");
    let (old, new) = (row(&pool, original).await, row(&pool, replay).await);
    assert_eq!(new.status, "pending");
    assert_eq!(new.attempts, 0);
    assert_eq!(new.replay_of, Some(original));
    assert_eq!(new.audit_id, Some(ev.id));
    assert_eq!(new.event_type, old.event_type);
    assert_eq!(new.payload, old.payload);
    assert_eq!(old.status, "delivered", "the original is untouched");
    // The replay is due now.
    let due = store.claim_due(10, Some(h)).await.unwrap();
    assert_eq!(due.iter().map(|c| c.id).collect::<Vec<_>>(), vec![replay]);

    // Another webhook's id, or an unknown one, replays nothing.
    assert_eq!(store.replay_delivery(other, original).await.unwrap(), None);
    assert_eq!(
        store.replay_delivery(h, Uuid::new_v4()).await.unwrap(),
        None
    );

    let shown = store.get_delivery(h, replay).await.unwrap().unwrap();
    assert_eq!(shown.replay_of, Some(original));
    assert!(store.get_delivery(other, replay).await.unwrap().is_none());
    cleanup(&pool, &[h, other]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deliveries_are_keyset_paginated_newest_first() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.webhooks();
    let h = hook(&storage, &[], false, true).await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(store.enqueue_test(h).await.unwrap().unwrap());
    }
    ids.reverse(); // newest first

    let p1 = store.list_deliveries(h, None, 2).await.unwrap();
    assert_eq!(
        p1.deliveries.iter().map(|d| d.id).collect::<Vec<_>>(),
        ids[0..2]
    );
    let c1 = p1.next_cursor.unwrap();
    let p2 = store.list_deliveries(h, Some(&c1), 2).await.unwrap();
    assert_eq!(
        p2.deliveries.iter().map(|d| d.id).collect::<Vec<_>>(),
        ids[2..4]
    );
    let c2 = p2.next_cursor.unwrap();
    let p3 = store.list_deliveries(h, Some(&c2), 2).await.unwrap();
    assert_eq!(
        p3.deliveries.iter().map(|d| d.id).collect::<Vec<_>>(),
        ids[4..5]
    );
    assert_eq!(p3.next_cursor, None);

    let all = store.list_deliveries(h, None, 0).await.unwrap();
    assert_eq!(all.deliveries.len(), 5);
    assert_eq!(all.next_cursor, None);
    assert_eq!(all.deliveries[0].status, "pending");
    // Another webhook's list is empty; a bad cursor is a validation error.
    assert!(store
        .list_deliveries(Uuid::new_v4(), None, 10)
        .await
        .unwrap()
        .deliveries
        .is_empty());
    assert!(matches!(
        store.list_deliveries(h, Some("garbage"), 10).await,
        Err(Error::Validation(_))
    ));
    cleanup(&pool, &[h]).await;
}

#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<(HookEvent, Uuid, DateTime<Utc>)>>,
}

impl HookDispatcher for Recorder {
    fn dispatch<'a>(
        &'a self,
        event: HookEvent,
        audit: &'a AuditEvent,
        created_at: DateTime<Utc>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push((event, audit.id, created_at));
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dispatcher_is_called_once_per_stored_hook_event_and_never_for_a_rejected_write() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (base, pool) = connect(&url).await;
    drop(base);
    let recorder = Arc::new(Recorder::default());
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap()
        .with_hook_dispatcher(Arc::clone(&recorder) as Arc<dyn HookDispatcher>);

    let ev = admin_event(key::USER_SUSPENDED);
    storage.audit().record_event(&ev).await.unwrap();
    let silent = admin_event(key::TOKEN_ISSUED);
    storage.audit().record_event(&silent).await.unwrap();
    let invalid = admin_event("not a key");
    assert!(storage.audit().record_event(&invalid).await.is_err());

    let seen = recorder.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, HookEvent::UserSuspensionStatusUpdated);
    assert_eq!(seen[0].1, ev.id);
    // created_at is the stored row's timestamp, not the in-memory one.
    let stored: DateTime<Utc> =
        sqlx::query_scalar("SELECT timestamp FROM audit_logs WHERE id = $1")
            .bind(ev.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(seen[0].2, stored);

    // The no-op dispatcher and a bare AuditStore queue nothing.
    let h = hook(&storage, &[], false, true).await;
    let quiet = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap()
        .with_hook_dispatcher(Arc::new(NoopHookDispatcher));
    let ev2 = admin_event(key::USER_CREATED);
    quiet.audit().record_event(&ev2).await.unwrap();
    let bare = lullaby_storage::AuditStore::new(pool.clone());
    let ev3 = admin_event(key::USER_CREATED);
    bare.record_event(&ev3).await.unwrap();
    assert!(queued(&pool, h, ev2.id).await.is_empty());
    assert!(queued(&pool, h, ev3.id).await.is_empty());
    cleanup(&pool, &[h]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscriptions_round_trip_and_never_expose_the_secret() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.webhooks();
    let h = hook(
        &storage,
        &[HookEvent::UserCreated, HookEvent::PostSignIn],
        true,
        true,
    )
    .await;

    let got = store.get_hook(h).await.unwrap().unwrap();
    assert_eq!(got.events, ["User.Created", "PostSignIn"]);
    assert!(got.include_pii && got.enabled);
    assert!(got.subscribes_to("PostSignIn") && !got.subscribes_to("User.Deleted"));
    assert!(!serde_json::to_string(&got).unwrap().contains("whsec_"));
    assert!(store.list_hooks().await.unwrap().iter().any(|w| w.id == h));

    let upd = store
        .update_hook(
            h,
            &lullaby_storage::webhooks::WebhookUpdate {
                url: Some("https://other.example.invalid/x".into()),
                include_pii: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(upd.url, "https://other.example.invalid/x");
    assert!(!upd.include_pii);
    assert_eq!(
        upd.events,
        ["User.Created", "PostSignIn"],
        "untouched fields stay"
    );
    assert!(upd.updated_at >= got.updated_at);

    assert!(store
        .rotate_secret(h, "whsec_bmV3LXNlY3JldC1uZXctc2VjcmV0LTAxMjM0NQ==")
        .await
        .unwrap());
    let id = store.enqueue_test(h).await.unwrap().unwrap();
    make_due(&pool, id).await;
    let claim = claim(&store, h).await;
    assert!(
        claim.secret.starts_with("whsec_bmV3"),
        "queued deliveries use the new secret"
    );
    assert!(!store.rotate_secret(Uuid::new_v4(), "x").await.unwrap());

    assert!(store.delete(h).await.unwrap());
    assert!(!store.delete(h).await.unwrap());
    let gone: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_deliveries WHERE webhook_id = $1")
            .bind(h)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(gone, 0, "deliveries go with their webhook");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prune_deliveries_removes_old_finished_rows_in_batches_and_keeps_the_rest() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let h = hook(&storage, &[], false, true).await;

    // (status, age in days): three old finished, one old pending, two recent finished.
    let spec = [
        ("delivered", 40),
        ("failed", 45),
        ("delivered", 90),
        ("pending", 40),
        ("delivered", 1),
        ("failed", 29),
    ];
    let mut ids = Vec::new();
    for (status, age_days) in spec {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO webhook_deliveries (id, webhook_id, event_type, payload, status, \
             attempts, created_at) VALUES ($1,$2,'User.Created','{}'::jsonb,$3,1,\
             NOW() - make_interval(days => $4))",
        )
        .bind(id)
        .bind(h)
        .bind(status)
        .bind(age_days)
        .execute(&pool)
        .await
        .unwrap();
        ids.push(id);
    }
    let remaining = |pool: PgPool| async move {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM webhook_deliveries WHERE webhook_id = $1")
            .bind(h)
            .fetch_all(&pool)
            .await
            .unwrap()
    };

    let cutoff = Utc::now() - Duration::days(30);
    let store = storage.webhooks();
    // A zero or negative batch deletes nothing.
    assert_eq!(store.prune_deliveries(cutoff, 0).await.unwrap(), 0);
    assert_eq!(remaining(pool.clone()).await.len(), 6);

    // Batches of 2 (other tests' old rows may share the table, so only the end state of this
    // hook's rows is asserted): a full batch means "call again", a short one means done.
    let first = store.prune_deliveries(cutoff, 2).await.unwrap();
    assert_eq!(first, 2, "at least three old finished rows exist");
    loop {
        if store.prune_deliveries(cutoff, 2).await.unwrap() < 2 {
            break;
        }
    }
    let left = remaining(pool.clone()).await;
    assert_eq!(left.len(), 3, "{left:?}");
    for kept in [ids[3], ids[4], ids[5]] {
        assert!(left.contains(&kept), "{kept} should have been kept");
    }
    // Nothing more to do.
    assert_eq!(store.prune_deliveries(cutoff, 5_000).await.unwrap(), 0);
    cleanup(&pool, &[h]).await;
}
