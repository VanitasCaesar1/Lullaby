//! DB-backed tests for the log-stream store (Wave 4, E3a; migration 082): a new stream starts at
//! the audit chain head, the checkpoint moves only by compare-and-swap, the lease is exclusive,
//! failures set the retry time and the `failing` status exactly once, and the secret is sealed.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op. Streams made here are deleted at the end of
//! each test (the worker is not running in these tests).

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key, AuditEvent};
use lullaby_common::config::DatabaseConfig;
use lullaby_common::SecretBox;
use lullaby_storage::log_streams::{LogStream, NewLogStream, UpdateLogStream};
use lullaby_storage::Storage;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

/// `claim_due` looks at every stream in the table, so the tests of this file run one at a time.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

async fn storage(url: &str, keys: &str) -> Storage {
    Storage::connect(url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::new(SecretBox::parse(keys).unwrap()))
}

async fn pool(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .connect(url)
        .await
        .unwrap()
}

async fn make(store: &Storage, secret: &str) -> LogStream {
    store
        .log_streams()
        .create(&NewLogStream {
            id: Uuid::new_v4(),
            kind: "https",
            name: "siem",
            endpoint: "https://siem.example.invalid/ingest",
            secret,
            settings: json!({}),
            key_prefixes: &[],
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap()
}

async fn head(pool: &PgPool) -> Option<(DateTime<Utc>, Uuid)> {
    let row: (Option<DateTime<Utc>>, Option<Uuid>) =
        sqlx::query_as("SELECT last_timestamp, last_id FROM audit_chain_head WHERE id = TRUE")
            .fetch_one(pool)
            .await
            .unwrap();
    row.0.zip(row.1)
}

/// Make stream `id` due and lease it; the token of the lease.
async fn lease(store: &Storage, pool: &PgPool, id: Uuid) -> Uuid {
    sqlx::query("UPDATE log_streams SET next_attempt_at = NOW(), lease_until = NULL, lease_token = NULL WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    store
        .log_streams()
        .claim(id, 60)
        .await
        .unwrap()
        .expect("the stream was leased")
        .lease_token
}

async fn drop_stream(store: &Storage, id: Uuid) {
    let _ = store.log_streams().delete(id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_stream_starts_at_the_head_not_the_beginning() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    store
        .audit()
        .record_event(&AuditEvent::new(key::ORGANIZATION_CREATED))
        .await
        .unwrap();
    let before = head(&pool).await.expect("a head after a write");
    let stream = make(&store, "hmac-secret").await;
    let after = head(&pool).await.unwrap();
    // The head moves only forward, so the cursor is a head from between the two reads.
    let cursor = (stream.cursor_timestamp, stream.cursor_id);
    assert!(
        before <= cursor && cursor <= after,
        "{before:?} {cursor:?} {after:?}"
    );
    assert_eq!(stream.status, "active");
    assert_eq!(stream.consecutive_failures, 0);
    assert!(stream.lease_until.is_none() && stream.last_success_at.is_none());
    drop_stream(&store, stream.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_moves_only_after_a_compare_and_swap() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let s = make(&store, "k").await;
    let from = (s.cursor_timestamp, s.cursor_id);
    let to = (from.0 + Duration::seconds(5), Uuid::new_v4());
    let streams = store.log_streams();
    let pool = pool(&url).await;
    let token = lease(&store, &pool, s.id).await;

    // Someone else's idea of the old position: nothing moves.
    let wrong = (from.0 - Duration::seconds(1), from.1);
    let out = streams
        .checkpoint(s.id, token, wrong, to, None)
        .await
        .unwrap();
    assert!(!out.applied && !out.recovered);
    let same = streams.get(s.id).await.unwrap().unwrap();
    assert_eq!((same.cursor_timestamp, same.cursor_id), from);
    assert!(same.last_success_at.is_none());

    // The right one: it moves, the failure count resets and the success is recorded.
    streams
        .record_failure(s.id, token, "HTTP 500", Duration::seconds(1))
        .await
        .unwrap();
    let token = lease(&store, &pool, s.id).await;
    let out = streams
        .checkpoint(s.id, token, from, to, None)
        .await
        .unwrap();
    assert!(
        out.applied && !out.recovered,
        "one failure is not `failing`"
    );
    let moved = streams.get(s.id).await.unwrap().unwrap();
    assert_eq!((moved.cursor_timestamp, moved.cursor_id), to);
    assert_eq!(moved.consecutive_failures, 0);
    assert!(moved.last_success_at.is_some() && moved.last_error.is_none());
    // Moving again from the old position is refused: the pair is spent.
    let token = lease(&store, &pool, s.id).await;
    assert!(
        !streams
            .checkpoint(s.id, token, from, to, None)
            .await
            .unwrap()
            .applied
    );
    drop_stream(&store, s.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_is_exclusive() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = Arc::new(storage(&url, T1).await);
    let pool = pool(&url).await;
    let s = make(&store, "k").await;

    // Eight claims at once: exactly one wins.
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        tasks.push(tokio::spawn(async move {
            store.log_streams().claim(s.id, 60).await.unwrap()
        }));
    }
    let mut winners = Vec::new();
    for t in tasks {
        winners.extend(t.await.unwrap());
    }
    assert_eq!(winners.len(), 1);
    let winner = winners[0].lease_token;
    // While it is held, nobody else gets it; after a release, somebody does.
    assert!(store.log_streams().claim(s.id, 60).await.unwrap().is_none());
    assert!(store.log_streams().release(s.id, winner).await.unwrap());
    // A released stream is not due again at once (a quiet pass must not make the worker spin)...
    assert!(store.log_streams().claim(s.id, 60).await.unwrap().is_none());
    let due = pool.clone();
    let make_due = || async {
        sqlx::query(
            "UPDATE log_streams SET next_attempt_at = NOW(), lease_until = NULL WHERE id = $1",
        )
        .bind(s.id)
        .execute(&due)
        .await
        .unwrap();
    };
    // ...but a moment later it is.
    make_due().await;
    assert!(store.log_streams().claim(s.id, 60).await.unwrap().is_some());
    // An expired lease can be taken over (the holder crashed).
    sqlx::query("UPDATE log_streams SET lease_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(s.id)
        .execute(&pool)
        .await
        .unwrap();
    let taken = store.log_streams().claim(s.id, 60).await.unwrap().unwrap();

    // Not due: not claimed. Disabled: not claimed.
    assert!(store
        .log_streams()
        .release(s.id, taken.lease_token)
        .await
        .unwrap());
    sqlx::query("UPDATE log_streams SET next_attempt_at = NOW() + INTERVAL '1 hour' WHERE id = $1")
        .bind(s.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.log_streams().claim(s.id, 60).await.unwrap().is_none());
    sqlx::query(
        "UPDATE log_streams SET next_attempt_at = NOW(), status = 'disabled' WHERE id = $1",
    )
    .bind(s.id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(store.log_streams().claim(s.id, 60).await.unwrap().is_none());
    drop_stream(&store, s.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_due_takes_the_due_stream_once() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let s = make(&store, "k").await;
    // Everything else is pushed out of the way for the moment this test looks.
    let mine = s.id;
    sqlx::query(
        "UPDATE log_streams SET next_attempt_at = NOW() + INTERVAL '1 hour' WHERE id <> $1",
    )
    .bind(mine)
    .execute(&pool)
    .await
    .unwrap();
    let first = store.log_streams().claim_due(60, None, &[]).await.unwrap();
    assert_eq!(first.map(|c| c.stream.id), Some(mine));
    assert!(store
        .log_streams()
        .claim_due(60, None, &[])
        .await
        .unwrap()
        .is_none());
    drop_stream(&store, mine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failures_set_the_retry_time_and_failing_once() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let s = make(&store, "k").await;
    let streams = store.log_streams();
    let pool_ = pool(&url).await;
    let mut flips = 0;
    for n in 1..=7 {
        let token = lease(&store, &pool_, s.id).await;
        let out = streams
            .record_failure(
                s.id,
                token,
                &format!("HTTP 500 #{n}"),
                Duration::seconds(30),
            )
            .await
            .unwrap()
            .expect("the stream exists");
        assert_eq!(out.consecutive_failures, n);
        flips += usize::from(out.became_failing);
        assert_eq!(out.became_failing, n == 5, "{n}");
    }
    assert_eq!(flips, 1);
    let now = streams.get(s.id).await.unwrap().unwrap();
    assert_eq!(now.status, "failing");
    assert_eq!(now.last_error.as_deref(), Some("HTTP 500 #7"));
    let wait = now.next_attempt_at - Utc::now();
    assert!(
        wait > Duration::seconds(20) && wait <= Duration::seconds(31),
        "{wait}"
    );
    assert!(now.lease_until.is_none(), "a failure gives the lease back");

    // A failing stream is still due when its time comes: it retries for as long as it exists.
    let token = lease(&store, &pool_, s.id).await;
    // The first success after `failing` is a recovery, reported once.
    let from = (now.cursor_timestamp, now.cursor_id);
    let to = (from.0 + Duration::seconds(1), Uuid::new_v4());
    let out = streams
        .checkpoint(s.id, token, from, to, None)
        .await
        .unwrap();
    assert!(out.applied && out.recovered);
    assert_eq!(streams.get(s.id).await.unwrap().unwrap().status, "active");
    let to2 = (to.0 + Duration::seconds(1), Uuid::new_v4());
    let token = lease(&store, &pool_, s.id).await;
    assert!(
        !streams
            .checkpoint(s.id, token, to, to2, None)
            .await
            .unwrap()
            .recovered
    );

    // An error text longer than the column allows is cut, never an error.
    let long = "x".repeat(2_000);
    let token = lease(&store, &pool_, s.id).await;
    streams
        .record_failure(s.id, token, &long, Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(
        streams
            .get(s.id)
            .await
            .unwrap()
            .unwrap()
            .last_error
            .unwrap()
            .chars()
            .count(),
        500
    );
    drop_stream(&store, s.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn skip_to_moves_the_cursor_by_compare_and_swap() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let s = make(&store, "k").await;
    let from = (s.cursor_timestamp, s.cursor_id);
    let to = (from.0 + Duration::days(1), Uuid::nil());
    assert!(!store
        .log_streams()
        .skip_to(s.id, (from.0 - Duration::days(1), from.1), to)
        .await
        .unwrap());
    assert!(store.log_streams().skip_to(s.id, from, to).await.unwrap());
    let moved = store.log_streams().get(s.id).await.unwrap().unwrap();
    assert_eq!((moved.cursor_timestamp, moved.cursor_id), to);
    // A skip is not a delivery: no success is recorded.
    assert!(moved.last_success_at.is_none());
    drop_stream(&store, s.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_secret_is_sealed_and_never_in_the_stream_value() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let secret = "whsec_very-secret-value-123";
    let s = make(&store, secret).await;
    let raw: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
        .bind(s.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(raw.starts_with("v1.t1."), "{raw}");
    assert!(!raw.contains(secret));
    // Sealed for this row: the same blob does not open for another stream id.
    let other = SecretBox::parse(T1).unwrap().decrypt(
        &raw,
        &lullaby_storage::secrets::aad_log_stream_secret(Uuid::new_v4()),
    );
    assert!(other.is_err());

    // The value handed out for lists and gets has no secret; only the claim and
    // `get_with_secret` open it.
    assert!(!format!("{s:?}").contains(secret));
    let listed = store.log_streams().list().await.unwrap();
    assert!(listed.iter().any(|l| l.id == s.id));
    assert!(!format!("{listed:?}").contains(secret));
    let opened = store
        .log_streams()
        .get_with_secret(s.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(opened.secret, secret);
    assert!(!format!("{opened:?}").contains(secret));
    let claimed = store.log_streams().claim(s.id, 60).await.unwrap().unwrap();
    assert_eq!(claimed.secret, secret);
    drop_stream(&store, s.id).await;

    // With no master key the value passes through, as for webhooks.
    let plain = storage(&url, "").await;
    let p = make(&plain, secret).await;
    let raw: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
        .bind(p.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(raw, secret);
    drop_stream(&plain, p.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_and_validation() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let new = |kind: &'static str, name: &'static str, prefixes: &'static [String]| NewLogStream {
        id: Uuid::new_v4(),
        kind,
        name,
        endpoint: "https://siem.example.invalid/ingest",
        secret: "k",
        settings: json!({}),
        key_prefixes: prefixes,
        created_by: Uuid::new_v4(),
    };
    let streams = store.log_streams();
    assert!(streams.create(&new("ftp", "x", &[])).await.is_err());
    assert!(streams.create(&new("https", "", &[])).await.is_err());
    let long: &'static str = Box::leak("n".repeat(101).into_boxed_str());
    assert!(streams.create(&new("https", long, &[])).await.is_err());
    // A prefix that is not dotted CamelCase is refused, a good one is kept.
    let bad: &'static [String] = Box::leak(vec!["user.%".to_string()].into_boxed_slice());
    assert!(streams.create(&new("https", "x", bad)).await.is_err());
    let good: &'static [String] = Box::leak(vec!["User.Mfa".to_string()].into_boxed_slice());
    let ok = streams.create(&new("https", "x", good)).await.unwrap();
    assert_eq!(ok.key_prefixes, ["User.Mfa"]);
    drop_stream(&store, ok.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_changes_only_what_is_sent_and_reseals_the_secret() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let s = make(&store, "old-secret").await;
    let streams = store.log_streams();
    let none = UpdateLogStream::default();

    // Nothing sent: nothing changes (but the row comes back).
    let same = streams.update(s.id, &none).await.unwrap().unwrap();
    assert_eq!(
        (same.name.as_str(), same.endpoint.as_str()),
        ("siem", s.endpoint.as_str())
    );

    let prefixes = vec!["User.".to_string()];
    let changed = streams
        .update(
            s.id,
            &UpdateLogStream {
                name: Some("renamed"),
                secret: Some("new-secret"),
                key_prefixes: Some(&prefixes),
                settings: Some(json!({"index": "x"})),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(changed.name, "renamed");
    assert_eq!(changed.endpoint, s.endpoint, "untouched");
    assert_eq!(changed.key_prefixes, ["User."]);
    assert_eq!(changed.settings, json!({"index": "x"}));
    let raw: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
        .bind(s.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(raw.starts_with("v1.t1.") && !raw.contains("new-secret"));
    assert_eq!(
        streams.get_with_secret(s.id).await.unwrap().unwrap().secret,
        "new-secret"
    );

    // Invalid values are refused and change nothing.
    for bad in [
        UpdateLogStream {
            name: Some(""),
            ..Default::default()
        },
        UpdateLogStream {
            status: Some("failing"),
            ..Default::default()
        },
        UpdateLogStream {
            status: Some("bogus"),
            ..Default::default()
        },
        UpdateLogStream {
            settings: Some(json!([1])),
            ..Default::default()
        },
    ] {
        assert!(streams.update(s.id, &bad).await.is_err());
    }
    assert_eq!(streams.get(s.id).await.unwrap().unwrap().name, "renamed");

    // Disabling keeps the failure history; enabling again starts clean and due now.
    let token = lease(&store, &pool, s.id).await;
    streams
        .record_failure(s.id, token, "HTTP 500", Duration::hours(1))
        .await
        .unwrap();
    let off = streams
        .update(
            s.id,
            &UpdateLogStream {
                status: Some("disabled"),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (off.status.as_str(), off.consecutive_failures),
        ("disabled", 1)
    );
    let on = streams
        .update(
            s.id,
            &UpdateLogStream {
                status: Some("active"),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!((on.status.as_str(), on.consecutive_failures), ("active", 0));
    assert!(on.last_error.is_none());
    assert!(on.next_attempt_at <= Utc::now() + Duration::seconds(1));

    // An unknown id is `None`.
    assert!(streams
        .update(Uuid::new_v4(), &none)
        .await
        .unwrap()
        .is_none());
    drop_stream(&store, s.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_whose_lease_was_taken_over_can_do_nothing() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let s = make(&store, "k").await;
    let streams = store.log_streams();
    let from = (s.cursor_timestamp, s.cursor_id);
    let to = (from.0 + Duration::seconds(5), Uuid::new_v4());

    // The first holder's lease runs out; a second instance claims the stream.
    let old = lease(&store, &pool, s.id).await;
    sqlx::query("UPDATE log_streams SET lease_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(s.id)
        .execute(&pool)
        .await
        .unwrap();
    let new = streams.claim(s.id, 60).await.unwrap().unwrap().lease_token;
    assert_ne!(old, new);

    // The old holder can neither release, nor move the checkpoint, nor record a failure.
    assert!(!streams.release(s.id, old).await.unwrap());
    for keep in [Some(60), None] {
        let out = streams.checkpoint(s.id, old, from, to, keep).await.unwrap();
        assert!(!out.applied, "keep={keep:?}");
    }
    assert!(streams
        .record_failure(s.id, old, "HTTP 500", Duration::seconds(30))
        .await
        .unwrap()
        .is_none());
    let held = streams.get(s.id).await.unwrap().unwrap();
    assert_eq!((held.cursor_timestamp, held.cursor_id), from);
    assert_eq!(held.consecutive_failures, 0);
    assert!(
        held.lease_until.unwrap() > Utc::now(),
        "the new lease stands"
    );
    assert!(streams.claim(s.id, 60).await.unwrap().is_none());

    // The new holder can.
    assert!(
        streams
            .checkpoint(s.id, new, from, to, None)
            .await
            .unwrap()
            .applied
    );
    drop_stream(&store, s.id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_checkpoint_of_a_long_pass_renews_the_lease() {
    let Some(url) = test_url() else { return };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let s = make(&store, "k").await;
    let streams = store.log_streams();
    sqlx::query("UPDATE log_streams SET next_attempt_at = NOW(), lease_until = NULL WHERE id = $1")
        .bind(s.id)
        .execute(&pool)
        .await
        .unwrap();

    // A 2 s lease and three pages 1.2 s apart: 3.6 s in all, longer than the lease.
    let token = streams.claim(s.id, 2).await.unwrap().unwrap().lease_token;
    let mut at = (s.cursor_timestamp, s.cursor_id);
    for _ in 0..3 {
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        let next = (at.0 + Duration::seconds(1), Uuid::new_v4());
        let out = streams
            .checkpoint(s.id, token, at, next, Some(2))
            .await
            .unwrap();
        assert!(out.applied, "the holder kept its lease through the pass");
        at = next;
        // Nobody else gets the stream while the pass is going.
        assert!(streams.claim(s.id, 2).await.unwrap().is_none());
    }
    drop_stream(&store, s.id).await;
}
