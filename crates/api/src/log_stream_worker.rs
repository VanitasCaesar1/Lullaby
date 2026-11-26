//! The log-stream worker (Wave 4, E3a; design Item 4, "Worker", "Failure model", "Retention
//! floor"). A task ticks every two seconds, leases a due stream, reads the audit events after its
//! checkpoint in `(timestamp, id)` order (`AuditStore::events_after`, filtered by the stream's key
//! prefixes), hands them to the [`Sink`] in batches of at most 100 and moves the checkpoint, by
//! compare-and-swap, only after the sink answered 2xx. Delivery is at least once and in order.
//!
//! A failed send records the failure and the next attempt (`stream_retry_delay`, 10 s doubling to
//! a 5-minute cap, never giving up); the fifth in a row makes the stream `failing`, with one
//! `LogStream.Failing` audit event for the transition and one `LogStream.Recovered` for the first
//! good send after it. A pass that finds nothing to send does not count as a success: it only
//! moves the checkpoint over quiet time, so it cannot "recover" a stream whose sink it never
//! contacted. A checkpoint older than the audit retention floor skips forward to the oldest
//! retained row and records `LogStream.EventsLost {from, to}`.
//!
//! The audit events the worker writes name the stream's id and never its URL or secret.

use std::time::Duration as StdDuration;

use chrono::{DateTime, SecondsFormat, Utc};
use lullaby_common::audit::{
    key, AuditActor, AuditActorType, AuditEvent, AuditTarget, StoredAuditEvent,
};
use lullaby_common::config::RetentionConfig;
use lullaby_common::webhook::stream_retry_delay_jittered;
use lullaby_common::Result;
use lullaby_core::log_stream::{Sink, SinkTarget};
use lullaby_storage::audit::{decode_feed_cursor, encode_feed_cursor, EventsAfterFilter};
use lullaby_storage::log_streams::ClaimedStream;
use lullaby_storage::Storage;
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

/// How often the task looks for a due stream.
pub const TICK: StdDuration = StdDuration::from_secs(2);
/// A send that takes longer than this counts as a failure (the sinks time out sooner).
const SEND_DEADLINE: StdDuration = StdDuration::from_secs(30);

#[derive(Debug, Clone)]
pub struct WorkerOptions {
    /// Events per batch, at most 100.
    pub page_size: usize,
    /// Batches one lease may send before it hands the stream back (due again two seconds later).
    pub max_pages: usize,
    /// Seconds a lease lasts. Every checkpoint renews it for this long, so a pass of many pages
    /// holds the stream for as long as it keeps making progress and gives it up within this time
    /// of the last page.
    pub lease_secs: i64,
    /// The longest one send may take. It is held below half the lease, so the time from one
    /// renewal of the lease to the next (one send plus a read) stays inside the lease.
    pub send_deadline: StdDuration,
}

impl WorkerOptions {
    fn send_deadline(&self) -> StdDuration {
        let half_lease = StdDuration::from_secs(self.lease_secs.max(2) as u64 / 2);
        self.send_deadline.min(half_lease)
    }
}

impl Default for WorkerOptions {
    fn default() -> Self {
        Self {
            page_size: 100,
            max_pages: 20,
            lease_secs: 60,
            send_deadline: SEND_DEADLINE,
        }
    }
}

type Position = (DateTime<Utc>, Uuid);

fn worker_actor() -> AuditActor {
    AuditActor::new(AuditActorType::System, "log-stream-worker")
}

async fn record(storage: &Storage, event: AuditEvent) {
    if let Err(e) = storage.audit().record_event(&event).await {
        tracing::warn!(error = %e, key = %event.key, "Failed to record a log stream audit event");
    }
}

fn about(key: &str, stream_id: Uuid) -> AuditEvent {
    AuditEvent::new(key)
        .actor(worker_actor())
        .target(AuditTarget::new("log_stream", stream_id))
}

/// The audit keys a stream carries: every key the code can emit, narrowed to its prefixes (a key
/// matches a prefix the way the console's `key_prefix` filter does).
fn keys_for(prefixes: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = key::ALL
        .iter()
        .chain(key::EVENT_ONLY.iter())
        .filter(|k| prefixes.is_empty() || prefixes.iter().any(|p| k.starts_with(p.as_str())))
        .map(|k| k.to_string())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Lease stream `id` if it is due and send what is waiting. `Ok(false)` when it could not be
/// leased (disabled, not due, or another pass holds it).
#[cfg_attr(not(test), allow(dead_code))] // the tests drive one stream at a time
pub async fn run_stream(
    storage: &Storage,
    retention: &RetentionConfig,
    sink: &dyn Sink,
    opts: &WorkerOptions,
    id: Uuid,
) -> Result<bool> {
    match storage.log_streams().claim(id, opts.lease_secs).await? {
        Some(claimed) => {
            run_claimed(storage, retention, sink, opts, claimed).await;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// One pass over every due stream. Returns how many it ran.
pub async fn run_due(
    storage: &Storage,
    retention: &RetentionConfig,
    sink: &dyn Sink,
    opts: &WorkerOptions,
) -> usize {
    run_due_among(storage, retention, sink, opts, None).await
}

/// [`run_due`], limited to the streams in `only` when it is given (the tests share one table).
pub async fn run_due_among(
    storage: &Storage,
    retention: &RetentionConfig,
    sink: &dyn Sink,
    opts: &WorkerOptions,
    only: Option<&[Uuid]>,
) -> usize {
    let mut ran = 0;
    // A stream is served at most once per pass, whatever state it is left in.
    let mut served: Vec<Uuid> = Vec::new();
    loop {
        match storage
            .log_streams()
            .claim_due(opts.lease_secs, only, &served)
            .await
        {
            Ok(Some(claimed)) => {
                served.push(claimed.stream.id);
                run_claimed(storage, retention, sink, opts, claimed).await;
                ran += 1;
            }
            Ok(None) => return ran,
            Err(e) => {
                tracing::error!(error = %e, "Failed to lease a log stream");
                return ran;
            }
        }
    }
}

async fn run_claimed(
    storage: &Storage,
    retention: &RetentionConfig,
    sink: &dyn Sink,
    opts: &WorkerOptions,
    claimed: ClaimedStream,
) {
    let streams = storage.log_streams();
    let id = claimed.stream.id;
    let lease = claimed.lease_token;
    let release = || async {
        if let Err(e) = streams.release(id, lease).await {
            tracing::warn!(stream_id = %id, error = %e, "Failed to release a log stream lease");
        }
    };
    let mut cursor: Position = (claimed.stream.cursor_timestamp, claimed.stream.cursor_id);

    // A checkpoint older than the retention floor: the rows between it and the oldest retained
    // row may be gone. Skip forward and say so.
    match storage.retention().audit_floor(retention, Utc::now()).await {
        Ok(Some(floor)) if cursor.0 < floor => match storage.audit().oldest_feed_position().await {
            Ok(Some(oldest)) if oldest.0 > cursor.0 => {
                match streams.skip_to(id, cursor, oldest).await {
                    Ok(true) => {
                        record(
                            storage,
                            about(key::LOG_STREAM_EVENTS_LOST, id).metadata(json!({
                                "from": cursor.0.to_rfc3339_opts(SecondsFormat::Micros, true),
                                "to": oldest.0.to_rfc3339_opts(SecondsFormat::Micros, true),
                            })),
                        )
                        .await;
                        cursor = oldest;
                    }
                    Ok(false) => return release().await,
                    Err(e) => {
                        tracing::error!(stream_id = %id, error = %e, "Failed to skip a log stream forward");
                        return release().await;
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!(stream_id = %id, error = %e, "Failed to read the oldest audit row");
                return release().await;
            }
        },
        Ok(_) => {}
        Err(e) => {
            tracing::error!(stream_id = %id, error = %e, "Failed to read the audit retention floor");
            return release().await;
        }
    }

    let keys = keys_for(&claimed.stream.key_prefixes);
    let target = SinkTarget {
        stream_id: id,
        kind: claimed.stream.kind.clone(),
        endpoint: claimed.stream.endpoint.clone(),
        secret: claimed.secret.clone(),
        settings: claimed.stream.settings.clone(),
    };
    for page_no in 0..opts.max_pages.max(1) {
        let page = match storage
            .audit()
            .events_after(
                &EventsAfterFilter {
                    // A stream carries every row, failures included, as the console export does.
                    error_ok_keys: keys.clone(),
                    keys: keys.clone(),
                    organization_id: None,
                    cursor: Some(encode_feed_cursor(cursor.0, cursor.1)),
                    range_start: None,
                },
                opts.page_size.clamp(1, 100),
            )
            .await
        {
            Ok(page) => page,
            Err(e) => {
                // Not the sink's fault: no failure is counted, the next tick tries again.
                tracing::error!(stream_id = %id, error = %e, "Failed to read audit events for a log stream");
                return release().await;
            }
        };
        let Some(next) = decode_feed_cursor(&page.next_cursor) else {
            tracing::error!(stream_id = %id, "The audit feed returned a cursor that does not parse");
            return release().await;
        };

        if page.events.is_empty() {
            // Quiet time: move over it without calling it a delivery. The feed reads one day per
            // page, so an empty page with more after it is only a quiet day: keep walking in this
            // pass instead of crossing a long gap one day per pass.
            if next != cursor {
                match streams.skip_to(id, cursor, next).await {
                    Ok(true) => cursor = next,
                    Ok(false) => return release().await,
                    Err(e) => {
                        tracing::error!(stream_id = %id, error = %e, "Failed to advance a log stream");
                        return release().await;
                    }
                }
            }
            if page.has_more {
                continue;
            }
            return release().await;
        }

        if let Err(error) = send(sink, &target, &page.events, opts.send_deadline()).await {
            let failures = claimed.stream.consecutive_failures.saturating_add(1);
            match streams
                .record_failure(id, lease, &error, stream_retry_delay_jittered(failures))
                .await
            {
                Ok(Some(outcome)) => {
                    tracing::warn!(
                        stream_id = %id,
                        consecutive_failures = outcome.consecutive_failures,
                        "Log stream send failed"
                    );
                    if outcome.became_failing {
                        record(
                            storage,
                            about(key::LOG_STREAM_FAILING, id).metadata(json!({
                                "consecutive_failures": outcome.consecutive_failures,
                                "error": error,
                            })),
                        )
                        .await;
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!(stream_id = %id, error = %e, "Failed to record a log stream failure");
                    release().await;
                }
            }
            return;
        }

        let keep_lease = page.has_more && page_no + 1 < opts.max_pages.max(1);
        match streams
            .checkpoint(
                id,
                lease,
                cursor,
                next,
                keep_lease.then_some(opts.lease_secs),
            )
            .await
        {
            Ok(outcome) if outcome.applied => {
                if outcome.recovered {
                    record(
                        storage,
                        about(key::LOG_STREAM_RECOVERED, id)
                            .metadata(json!({ "kind": claimed.stream.kind })),
                    )
                    .await;
                }
                cursor = next;
                if !keep_lease {
                    return;
                }
            }
            Ok(_) => {
                // Moved or deleted under us: the other writer owns it now.
                return release().await;
            }
            Err(e) => {
                tracing::error!(stream_id = %id, error = %e, "Failed to move a log stream checkpoint");
                return release().await;
            }
        }
    }
    release().await;
}

/// Hand a batch to the sink; the error is the text to store.
async fn send(
    sink: &dyn Sink,
    target: &SinkTarget,
    events: &[StoredAuditEvent],
    deadline: StdDuration,
) -> std::result::Result<(), String> {
    match tokio::time::timeout(deadline, sink.send(target, events)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".to_string()),
    }
}

/// Run the worker until `shutdown` turns true: every [`TICK`], one [`run_due`] pass.
pub fn spawn(
    storage: std::sync::Arc<Storage>,
    retention: RetentionConfig,
    sink: std::sync::Arc<dyn Sink>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let opts = WorkerOptions::default();
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    run_due(&storage, &retention, sink.as_ref(), &opts).await;
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    })
}
