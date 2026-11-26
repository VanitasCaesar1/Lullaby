//! The log-stream worker (Wave 4, E3a; design Item 4, "Worker", "Failure model", "Retention
//! floor"), run against a stub sink: the checkpoint moves only after a 2xx, a sink that was down
//! is caught up in order and exactly once, five failures in a row make a stream `failing` once,
//! and a position behind the audit retention floor skips forward and says so.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. A stream filters by
//! the key `LogStream.Updated`, which only these tests write, and the assertions look at the
//! events a test recorded itself, so rows of other tests do not matter.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use lullaby_common::audit::{
    key, AuditActor, AuditActorType, AuditEvent, AuditTarget, StoredAuditEvent,
};
use lullaby_core::log_stream::{Sink, SinkError, SinkTarget};
use lullaby_storage::audit::{decode_feed_cursor, AuditEventFilter};
use lullaby_storage::log_streams::{LogStream, NewLogStream};
use serde_json::json;
use uuid::Uuid;

use crate::log_stream_worker::{run_due_among, run_stream, WorkerOptions};
use crate::test_support::{test_database_url, test_state};
use crate::AppState;

const PREFIX: &str = "LogStream.Updated";

/// A sink that records what it was given and fails on demand.
#[derive(Default)]
struct StubSink {
    /// While above zero, each send fails and counts one down.
    fail_next: AtomicUsize,
    always_fail: std::sync::atomic::AtomicBool,
    sent: Mutex<Vec<(SinkTarget, Vec<Uuid>)>>,
    calls: AtomicUsize,
    /// Milliseconds each send takes before it answers.
    delay_ms: AtomicUsize,
}

impl StubSink {
    fn failing() -> Arc<Self> {
        let s = Self::default();
        s.always_fail.store(true, Ordering::SeqCst);
        Arc::new(s)
    }

    fn working() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn recover(&self) {
        self.always_fail.store(false, Ordering::SeqCst);
    }

    fn delivered(&self) -> Vec<Uuid> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(_, ids)| ids.clone())
            .collect()
    }

    fn batches(&self) -> Vec<usize> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(_, ids)| ids.len())
            .collect()
    }
}

#[async_trait]
impl Sink for StubSink {
    async fn send(
        &self,
        target: &SinkTarget,
        events: &[StoredAuditEvent],
    ) -> Result<(), SinkError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay_ms.load(Ordering::SeqCst) as u64;
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        if self.always_fail.load(Ordering::SeqCst) {
            return Err(SinkError("HTTP 500".to_string()));
        }
        if self
            .fail_next
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(SinkError("HTTP 503".to_string()));
        }
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), events.iter().map(|e| e.id).collect()));
        Ok(())
    }
}

struct Fx {
    state: AppState,
    stream: LogStream,
    pool: sqlx::PgPool,
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let state = test_state().await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let stream = state
        .storage
        .log_streams()
        .create(&NewLogStream {
            id: Uuid::new_v4(),
            kind: "https",
            name: "siem",
            endpoint: "https://siem.example.invalid/ingest",
            secret: "whsec_stream-secret",
            settings: json!({"index": "audit"}),
            key_prefixes: &[PREFIX.to_string()],
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap();
    Some(Fx {
        state,
        stream,
        pool,
    })
}

impl Fx {
    /// Record one event this test owns; its audit id.
    async fn event(&self) -> Uuid {
        let e = AuditEvent::new(key::LOG_STREAM_UPDATED)
            .actor(AuditActor::new(AuditActorType::System, "test"))
            .target(AuditTarget::new("log_stream", Uuid::new_v4()));
        self.state.storage.audit().record_event(&e).await.unwrap();
        e.id
    }

    async fn events(&self, n: usize) -> Vec<Uuid> {
        let mut ids = Vec::new();
        for _ in 0..n {
            ids.push(self.event().await);
        }
        ids
    }

    async fn make_due(&self) {
        sqlx::query(
            "UPDATE log_streams SET next_attempt_at = NOW(), lease_until = NULL WHERE id = $1",
        )
        .bind(self.stream.id)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn now(&self) -> LogStream {
        self.state
            .storage
            .log_streams()
            .get(self.stream.id)
            .await
            .unwrap()
            .unwrap()
    }

    /// One worker pass over this stream.
    async fn run(&self, sink: &Arc<StubSink>, opts: &WorkerOptions) -> bool {
        self.make_due().await;
        run_stream(
            &self.state.storage,
            &self.state.config.retention,
            sink.as_ref(),
            opts,
            self.stream.id,
        )
        .await
        .unwrap()
    }

    /// The audit events of `key` about this stream (`target_id` is its id).
    async fn audit(&self, audit_key: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(audit_key.to_string()),
                target_id: Some(self.stream.id.to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .log_streams()
            .delete(self.stream.id)
            .await;
    }
}

fn mine(delivered: &[Uuid], recorded: &[Uuid]) -> Vec<Uuid> {
    let set: HashSet<&Uuid> = recorded.iter().collect();
    delivered
        .iter()
        .filter(|id| set.contains(id))
        .copied()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn checkpoint_moves_only_after_2xx() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions::default();
    let ids = f.events(3).await;
    let start = (f.stream.cursor_timestamp, f.stream.cursor_id);

    // The sink refuses: nothing moves, the failure is counted, the retry is in the future.
    let sink = StubSink::failing();
    assert!(f.run(&sink, &opts).await);
    let after_failure = f.now().await;
    assert_eq!(
        (after_failure.cursor_timestamp, after_failure.cursor_id),
        start
    );
    assert_eq!(after_failure.consecutive_failures, 1);
    assert_eq!(after_failure.status, "active");
    assert_eq!(after_failure.last_error.as_deref(), Some("HTTP 500"));
    assert!(after_failure.next_attempt_at > Utc::now());
    assert!(after_failure.lease_until.is_none());
    assert!(sink.delivered().is_empty());

    // The sink accepts: the checkpoint is at the last event it was given.
    sink.recover();
    assert!(f.run(&sink, &opts).await);
    assert_eq!(mine(&sink.delivered(), &ids), ids);
    let after_success = f.now().await;
    let delivered = sink.delivered();
    let last = delivered.last().unwrap();
    assert_eq!(after_success.cursor_id, *last);
    assert_eq!(after_success.consecutive_failures, 0);
    assert!(after_success.last_error.is_none() && after_success.last_success_at.is_some());
    // What the sink was told about the stream: its kind, endpoint, settings and opened secret.
    let (target, _) = sink.sent.lock().unwrap()[0].clone();
    assert_eq!(target.stream_id, f.stream.id);
    assert_eq!(target.kind, "https");
    assert_eq!(target.endpoint, "https://siem.example.invalid/ingest");
    assert_eq!(target.secret, "whsec_stream-secret");
    assert_eq!(target.settings["index"], json!("audit"));

    // Nothing new of this test's: a pass sends none of its events again. (The test database is
    // shared, so a test running beside this one may write a row the pass rightly sends.)
    assert!(f.run(&sink, &opts).await);
    assert_eq!(mine(&sink.delivered(), &ids), ids);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn outage_catches_up_in_order() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions {
        page_size: 2,
        ..WorkerOptions::default()
    };
    let mut recorded = f.events(3).await;
    let sink = StubSink::failing();
    f.run(&sink, &opts).await;
    f.run(&sink, &opts).await;
    // While it is down more events arrive; none is lost and nothing is queued anywhere else.
    recorded.extend(f.events(4).await);
    assert!(sink.delivered().is_empty());
    assert_eq!(f.now().await.consecutive_failures, 2);

    sink.recover();
    assert!(f.run(&sink, &opts).await);
    let delivered = sink.delivered();
    assert_eq!(
        mine(&delivered, &recorded),
        recorded,
        "in order, none missing"
    );
    assert_eq!(
        delivered.len(),
        delivered.iter().collect::<HashSet<_>>().len(),
        "none twice"
    );
    assert!(
        sink.batches().iter().all(|n| *n <= 2),
        "{:?}",
        sink.batches()
    );
    assert!(sink.batches().len() >= 4, "{:?}", sink.batches());
    assert_eq!(f.now().await.consecutive_failures, 0);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_fails_midway_resends_from_the_last_checkpoint() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions {
        page_size: 2,
        ..WorkerOptions::default()
    };
    let recorded = f.events(5).await;
    let sink = StubSink::working();
    // The first page goes through, the second is refused.
    sink.fail_next.store(0, Ordering::SeqCst);
    let first = Arc::clone(&sink);
    // Fail the second call only.
    struct Second(Arc<StubSink>, AtomicUsize);
    #[async_trait]
    impl Sink for Second {
        async fn send(&self, t: &SinkTarget, e: &[StoredAuditEvent]) -> Result<(), SinkError> {
            if self.1.fetch_add(1, Ordering::SeqCst) == 1 {
                return Err(SinkError("HTTP 502".to_string()));
            }
            self.0.send(t, e).await
        }
    }
    let flaky = Second(Arc::clone(&first), AtomicUsize::new(0));
    f.make_due().await;
    run_stream(
        &f.state.storage,
        &f.state.config.retention,
        &flaky,
        &opts,
        f.stream.id,
    )
    .await
    .unwrap();
    let after = f.now().await;
    assert_eq!(after.consecutive_failures, 1);
    // Exactly the first page is delivered and checkpointed; the second will be sent again.
    assert_eq!(first.batches(), [2]);
    let delivered = first.delivered();
    assert_eq!(after.cursor_id, *delivered.last().unwrap());
    f.run(&first, &opts).await;
    assert_eq!(mine(&first.delivered(), &recorded), recorded);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failing_after_five_failures() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions::default();
    let ids = f.events(2).await;
    let sink = StubSink::failing();
    for n in 1..=4 {
        f.run(&sink, &opts).await;
        let s = f.now().await;
        assert_eq!((s.consecutive_failures, s.status.as_str()), (n, "active"));
    }
    assert!(f.audit(key::LOG_STREAM_FAILING).await.is_empty());
    f.run(&sink, &opts).await;
    let s = f.now().await;
    assert_eq!((s.consecutive_failures, s.status.as_str()), (5, "failing"));
    // One `LogStream.Failing` for the transition, and no second one for the next failure.
    let failing = f.audit(key::LOG_STREAM_FAILING).await;
    assert_eq!(failing.len(), 1);
    let meta = failing[0].metadata.clone().unwrap();
    assert_eq!(meta["consecutive_failures"], json!(5));
    assert_eq!(meta["error"], json!("HTTP 500"));
    // Never the URL or the secret.
    let text = serde_json::to_string(&failing[0]).unwrap();
    assert!(
        !text.contains("siem.example.invalid") && !text.contains("whsec_"),
        "{text}"
    );
    f.run(&sink, &opts).await;
    assert_eq!(f.audit(key::LOG_STREAM_FAILING).await.len(), 1);
    assert_eq!(f.now().await.status, "failing");
    // It keeps being retried at the cap, never given up.
    let wait = f.now().await.next_attempt_at - Utc::now();
    assert!(
        wait > Duration::seconds(200) && wait <= Duration::seconds(300),
        "{wait}"
    );

    // The first good send is a recovery, reported once.
    sink.recover();
    assert!(f.run(&sink, &opts).await);
    assert_eq!(mine(&sink.delivered(), &ids), ids);
    let s = f.now().await;
    assert_eq!((s.consecutive_failures, s.status.as_str()), (0, "active"));
    assert_eq!(f.audit(key::LOG_STREAM_RECOVERED).await.len(), 1);
    f.events(1).await;
    f.run(&sink, &opts).await;
    assert_eq!(f.audit(key::LOG_STREAM_RECOVERED).await.len(), 1);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_poll_does_not_recover_a_failing_stream() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions::default();
    f.events(1).await;
    let sink = StubSink::failing();
    for _ in 0..5 {
        f.run(&sink, &opts).await;
    }
    assert_eq!(f.now().await.status, "failing");
    // The sink is up again but there is nothing to send: it was not contacted, so nothing
    // proves it is back.
    sink.recover();
    let calls = sink.calls.load(Ordering::SeqCst);
    sqlx::query(
        "UPDATE log_streams SET cursor_timestamp = NOW() + INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(f.stream.id)
    .execute(&f.pool)
    .await
    .unwrap();
    f.run(&sink, &opts).await;
    assert_eq!(sink.calls.load(Ordering::SeqCst), calls);
    assert_eq!(f.now().await.status, "failing");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cursor_behind_retention_skips_and_audits() {
    let Some(f) = fx().await else { return };
    // The test database is shared and keeps every retained audit row other
    // tests wrote, so the skip lands thousands of rows before this test's
    // own. Let the pass page through all of them instead of stopping at the
    // default 2,000 events.
    let opts = WorkerOptions {
        max_pages: 10_000,
        ..WorkerOptions::default()
    };
    let recorded = f.events(2).await;
    // The checkpoint is two years back; the audit log is kept a year at least.
    let old = Utc::now() - Duration::days(800);
    sqlx::query("UPDATE log_streams SET cursor_timestamp = $2, cursor_id = $3 WHERE id = $1")
        .bind(f.stream.id)
        .bind(old)
        .bind(Uuid::nil())
        .execute(&f.pool)
        .await
        .unwrap();
    let sink = StubSink::working();
    assert!(f.run(&sink, &opts).await);
    // It skipped to the oldest retained row and then sent what is there.
    assert_eq!(mine(&sink.delivered(), &recorded), recorded);
    let s = f.now().await;
    assert!(s.cursor_timestamp > old + Duration::days(400));
    let lost = f.audit(key::LOG_STREAM_EVENTS_LOST).await;
    assert_eq!(lost.len(), 1, "{lost:?}");
    let meta = lost[0].metadata.clone().unwrap();
    let from = chrono::DateTime::parse_from_rfc3339(meta["from"].as_str().unwrap()).unwrap();
    let to = chrono::DateTime::parse_from_rfc3339(meta["to"].as_str().unwrap()).unwrap();
    assert_eq!(from.timestamp_micros(), old.timestamp_micros());
    assert!(to > from);
    // A second pass has nothing to skip: still one event.
    f.run(&sink, &opts).await;
    assert_eq!(f.audit(key::LOG_STREAM_EVENTS_LOST).await.len(), 1);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_passes_at_once_send_each_event_once() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions::default();
    let recorded = f.events(6).await;
    let sink = StubSink::working();
    f.make_due().await;
    let run = |s: Arc<StubSink>| {
        let state = f.state.clone();
        let id = f.stream.id;
        let opts = opts.clone();
        async move {
            run_stream(
                &state.storage,
                &state.config.retention,
                s.as_ref(),
                &opts,
                id,
            )
            .await
            .unwrap()
        }
    };
    let (a, b) = tokio::join!(run(Arc::clone(&sink)), run(Arc::clone(&sink)));
    assert!(a ^ b, "exactly one pass got the lease ({a} {b})");
    assert_eq!(mine(&sink.delivered(), &recorded), recorded);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_stream_is_not_sent() {
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions::default();
    f.events(2).await;
    sqlx::query("UPDATE log_streams SET status = 'disabled' WHERE id = $1")
        .bind(f.stream.id)
        .execute(&f.pool)
        .await
        .unwrap();
    let sink = StubSink::working();
    assert!(
        !f.run(&sink, &opts).await,
        "a disabled stream is not claimed"
    );
    assert_eq!(sink.calls.load(Ordering::SeqCst), 0);
    // Its checkpoint cursor decodes as a feed position (sanity of the helper used above).
    let s = f.now().await;
    assert!(
        decode_feed_cursor(&lullaby_storage::audit::encode_feed_cursor(
            s.cursor_timestamp,
            s.cursor_id
        ))
        .is_some()
    );
    f.cleanup().await;
}

/// A second stream, filtered by `prefix`, for the tests that need two.
async fn extra_stream(f: &Fx, prefix: &str) -> LogStream {
    f.state
        .storage
        .log_streams()
        .create(&NewLogStream {
            id: Uuid::new_v4(),
            kind: "https",
            name: "quiet",
            endpoint: "https://siem.example.invalid/quiet",
            secret: "whsec_quiet",
            settings: json!({}),
            key_prefixes: &[prefix.to_string()],
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pass_over_due_streams_returns_after_serving_each_once() {
    // A quiet stream (nothing to send) used to stay due the moment it was released, so the
    // loop in `run_due` claimed it again for ever and starved the stream that had events.
    let Some(f) = fx().await else { return };
    let quiet = extra_stream(&f, "LogStream.Deleted").await;
    let recorded = f.events(3).await;
    let sink = StubSink::working();
    let opts = WorkerOptions::default();
    let ids = [f.stream.id, quiet.id];
    f.make_due().await;

    let ran = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        run_due_among(
            &f.state.storage,
            &f.state.config.retention,
            sink.as_ref(),
            &opts,
            Some(&ids),
        ),
    )
    .await
    .expect("the pass returns");
    assert_eq!(ran, 2, "each of the two streams was served exactly once");
    assert_eq!(mine(&sink.delivered(), &recorded), recorded);

    // Neither is due again at once: the next pass is a tick away, not a spin.
    for id in ids {
        let s = f
            .state
            .storage
            .log_streams()
            .get(id)
            .await
            .unwrap()
            .unwrap();
        assert!(s.next_attempt_at > Utc::now(), "{id} is due again at once");
        assert!(s.lease_until.is_none());
    }
    let _ = f.state.storage.log_streams().delete(quiet.id).await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pass_longer_than_the_lease_is_not_taken_over() {
    // Three pages of 1.8 s under a 4 s lease: the lease used to be set once, at the claim, and
    // ran out during the second page while the pass was still sending, so a second instance
    // claimed the stream and sent the same events again.
    let Some(f) = fx().await else { return };
    let opts = WorkerOptions {
        page_size: 1,
        max_pages: 3,
        lease_secs: 4,
        ..WorkerOptions::default()
    };
    f.events(3).await;
    let sink = StubSink::working();
    sink.delay_ms.store(1800, Ordering::SeqCst);
    f.make_due().await;

    let first = {
        let state = f.state.clone();
        let sink = Arc::clone(&sink);
        let opts = opts.clone();
        let id = f.stream.id;
        tokio::spawn(async move {
            run_stream(
                &state.storage,
                &state.config.retention,
                sink.as_ref(),
                &opts,
                id,
            )
            .await
            .unwrap()
        })
    };
    // Past the original lease (4 s), inside the pass (about 5.4 s).
    tokio::time::sleep(std::time::Duration::from_millis(4500)).await;
    let second = run_stream(
        &f.state.storage,
        &f.state.config.retention,
        sink.as_ref(),
        &opts,
        f.stream.id,
    )
    .await
    .unwrap();
    assert!(
        !second,
        "the lease is still held by the pass that is sending"
    );
    assert!(first.await.unwrap());

    let delivered = sink.delivered();
    let unique: HashSet<&Uuid> = delivered.iter().collect();
    assert_eq!(unique.len(), delivered.len(), "an event was sent twice");
    // Three pages of one event each (other tests' events may come first in the stream).
    assert_eq!(delivered.len(), 3);
    f.cleanup().await;
}
