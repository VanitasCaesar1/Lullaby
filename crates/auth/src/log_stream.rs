//! What a log stream sends to (E3a and E3c): the [`Sink`]
//! trait the worker (`lullaby-api`'s `log_stream_worker`) calls with a batch of audit events, and
//! [`HttpSink`], the three real sinks behind it (Datadog, Splunk HEC, HTTPS). Tests use a stub.
//!
//! A sink returns `Ok` only when the receiver accepted the batch (2xx). Every failure is a
//! [`SinkError`] whose text is safe to store and to audit: it names the status or the kind of
//! failure, never the URL's query, a header or the secret.
//!
//! # Wire formats (fixed by the design; all send at most 100 events)
//!
//! - `datadog`: `endpoint` is the site (`datadoghq.com`, `datadoghq.eu`, `us3.datadoghq.com`,
//!   `us5.datadoghq.com`, `ap1.datadoghq.com`, `ddog-gov.com`; nothing else). `POST
//!   https://http-intake.logs.<site>/api/v2/logs` with `DD-API-KEY: <secret>` and a JSON array of
//!   `{"ddsource":"lullaby","ddtags":"env:<deployment>","service":"lullaby","message":
//!   "<the event JSON as a string>"}`.
//! - `splunk_hec`: `POST <endpoint>/services/collector/event` with `Authorization: Splunk
//!   <secret>` and one JSON object per event, concatenated: `{"time", "source":"lullaby",
//!   "sourcetype" (settings, default `lullaby:audit`), "index" (settings, omitted if unset),
//!   "event": <the event JSON plus `env`>}`.
//! - `https`: `POST <endpoint>` with an NDJSON body (`application/x-ndjson`), signed like a
//!   webhook (`webhook-id`, `webhook-timestamp`, `webhook-signature`, `sign_v1`) with the stream's
//!   secret as the HMAC key; no bearer token is sent. The `webhook-id` is the audit id of the
//!   batch's first event, so a retry of the same batch carries the same id.
//!
//! The event JSON is `StoredAuditEvent`, which `GET /admin/audit/export/v2` also returns. Every
//! request goes through the guarded client (`net_guard`): `https` URLs are validated again here
//! (a stored endpoint is not trusted), private addresses are dropped at connect time, there is no
//! proxy and no redirect.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use lullaby_common::audit::StoredAuditEvent;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::net_guard::{validate_stream_url, GuardedClient, NetGuardError};
use crate::webhook::sign_v1;

/// Events in one request, at most.
pub const MAX_BATCH: usize = 100;
/// The Datadog sites a stream may name. The intake host is built from one of these, never from
/// free text.
pub const DATADOG_SITES: [&str; 6] = [
    "datadoghq.com",
    "datadoghq.eu",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "ap1.datadoghq.com",
    "ddog-gov.com",
];
/// The `sourcetype` of a Splunk stream that sets none.
pub const DEFAULT_SOURCETYPE: &str = "lullaby:audit";
/// Per-request timeout of the sinks.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Where and how to send, with the secret opened. `Debug` leaves the secret out.
#[derive(Clone)]
pub struct SinkTarget {
    pub stream_id: Uuid,
    /// `datadog`, `splunk_hec` or `https`.
    pub kind: String,
    /// The Datadog site, or the URL of the other two.
    pub endpoint: String,
    /// The API key, HEC token or HMAC key.
    pub secret: String,
    /// `splunk_hec`: `{index, sourcetype}`.
    pub settings: serde_json::Value,
}

impl std::fmt::Debug for SinkTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkTarget")
            .field("stream_id", &self.stream_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// A failed send. The text is stored on the stream (`last_error`) and in the `LogStream.Failing`
/// audit event, so it must hold no secret and no URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkError(pub String);

impl std::fmt::Display for SinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SinkError {}

/// Delivers one batch (at most 100 events, oldest first) to one stream's receiver.
#[async_trait]
pub trait Sink: Send + Sync {
    async fn send(&self, target: &SinkTarget, events: &[StoredAuditEvent])
        -> Result<(), SinkError>;
}

/// One HTTP request a sink wants made. `Debug` leaves the header values out (one is the secret).
#[derive(Clone, PartialEq, Eq)]
pub struct OutRequest {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for OutRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutRequest")
            .field(
                "headers",
                &self.headers.iter().map(|h| h.0).collect::<Vec<_>>(),
            )
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Makes the HTTP call and answers its status. Production is [`GuardedTransport`]; tests stub it.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn post(&self, request: &OutRequest) -> Result<u16, SinkError>;
}

/// The production transport: the guarded client.
pub struct GuardedTransport(pub GuardedClient);

#[async_trait]
impl Transport for GuardedTransport {
    async fn post(&self, request: &OutRequest) -> Result<u16, SinkError> {
        let mut builder = self.0.post(&request.url).map_err(|e| match e {
            NetGuardError::Forbidden | NetGuardError::BadUrl => {
                SinkError("url is not allowed".to_string())
            }
            NetGuardError::Build(_) => SinkError("request failed".to_string()),
        })?;
        for (name, value) in &request.headers {
            builder = builder.header(*name, value);
        }
        match builder.body(request.body.clone()).send().await {
            Ok(response) => Ok(response.status().as_u16()),
            // The error text is chosen here; `reqwest::Error` can hold the URL.
            Err(e) if e.is_timeout() => Err(SinkError("timed out".to_string())),
            Err(e) if e.is_connect() => Err(SinkError("connection failed".to_string())),
            Err(_) => Err(SinkError("request failed".to_string())),
        }
    }
}

/// The three sinks. `env` is the deployment's name (`development` or `production`), carried in
/// every Datadog tag and Splunk event.
pub struct HttpSink {
    transport: Arc<dyn Transport>,
    env: String,
}

impl HttpSink {
    pub fn new(transport: Arc<dyn Transport>, env: impl Into<String>) -> Self {
        Self {
            transport,
            env: env.into(),
        }
    }

    /// The production sink: a guarded client (no loopback) with the 10-second timeout. An error
    /// means no client could be built, which is fatal for log streams.
    pub fn production(env: impl Into<String>) -> Result<Self, NetGuardError> {
        let client = GuardedClient::new(false, SEND_TIMEOUT, "Lullaby-LogStreams/1")?;
        Ok(Self::new(Arc::new(GuardedTransport(client)), env))
    }

    /// The request for one batch at `now`. No network.
    pub fn prepare(
        &self,
        target: &SinkTarget,
        events: &[StoredAuditEvent],
        now: DateTime<Utc>,
    ) -> Result<OutRequest, SinkError> {
        prepare(target, events, &self.env, now)
    }
}

#[async_trait]
impl Sink for HttpSink {
    async fn send(
        &self,
        target: &SinkTarget,
        events: &[StoredAuditEvent],
    ) -> Result<(), SinkError> {
        let request = self.prepare(target, events, Utc::now())?;
        match self.transport.post(&request).await? {
            200..=299 => Ok(()),
            status => Err(SinkError(format!("HTTP {status}"))),
        }
    }
}

fn event_json(event: &StoredAuditEvent) -> Result<Value, SinkError> {
    serde_json::to_value(event).map_err(|_| SinkError("event could not be encoded".to_string()))
}

fn encode(value: &Value) -> Result<Vec<u8>, SinkError> {
    serde_json::to_vec(value).map_err(|_| SinkError("event could not be encoded".to_string()))
}

/// Build the request one sink kind sends for `events` (see the module docs for the formats).
pub fn prepare(
    target: &SinkTarget,
    events: &[StoredAuditEvent],
    env: &str,
    now: DateTime<Utc>,
) -> Result<OutRequest, SinkError> {
    if events.is_empty() || events.len() > MAX_BATCH {
        return Err(SinkError("a batch is 1 to 100 events".to_string()));
    }
    match target.kind.as_str() {
        "datadog" => {
            let site = target.endpoint.as_str();
            if !DATADOG_SITES.contains(&site) {
                return Err(SinkError("unknown Datadog site".to_string()));
            }
            let mut logs = Vec::with_capacity(events.len());
            for event in events {
                let message = String::from_utf8(encode(&event_json(event)?)?)
                    .map_err(|_| SinkError("event could not be encoded".to_string()))?;
                logs.push(json!({
                    "ddsource": "lullaby",
                    "ddtags": format!("env:{env}"),
                    "service": "lullaby",
                    "message": message,
                }));
            }
            Ok(OutRequest {
                url: format!("https://http-intake.logs.{site}/api/v2/logs"),
                headers: vec![
                    ("DD-API-KEY", target.secret.clone()),
                    ("Content-Type", "application/json".to_string()),
                ],
                body: encode(&Value::Array(logs))?,
            })
        }
        "splunk_hec" => {
            validate_stream_url(&target.endpoint).map_err(|e| SinkError(e.to_string()))?;
            let setting = |name: &str| {
                target
                    .settings
                    .get(name)
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
            };
            let sourcetype =
                setting("sourcetype").unwrap_or_else(|| DEFAULT_SOURCETYPE.to_string());
            let index = setting("index");
            let mut body = Vec::new();
            for (n, event) in events.iter().enumerate() {
                let mut inner = event_json(event)?;
                if let Some(object) = inner.as_object_mut() {
                    object.insert("env".to_string(), json!(env));
                }
                let mut record = json!({
                    "time": event.timestamp.timestamp_micros() as f64 / 1_000_000.0,
                    "source": "lullaby",
                    "sourcetype": sourcetype,
                    "event": inner,
                });
                if let (Some(index), Some(object)) = (&index, record.as_object_mut()) {
                    object.insert("index".to_string(), json!(index));
                }
                if n > 0 {
                    body.push(b'\n');
                }
                body.extend_from_slice(&encode(&record)?);
            }
            let base = target.endpoint.trim_end_matches('/');
            Ok(OutRequest {
                url: format!("{base}/services/collector/event"),
                headers: vec![
                    ("Authorization", format!("Splunk {}", target.secret)),
                    ("Content-Type", "application/json".to_string()),
                ],
                body,
            })
        }
        "https" => {
            validate_stream_url(&target.endpoint).map_err(|e| SinkError(e.to_string()))?;
            let mut body = Vec::new();
            for event in events {
                body.extend_from_slice(&encode(&event_json(event)?)?);
                body.push(b'\n');
            }
            // The id of the batch is the audit id of its first event: a retry of the same batch
            // (same cursor, same page) carries the same id and a receiver can drop the repeat.
            let id = events[0].id.to_string();
            let timestamp = now.timestamp();
            let signature = sign_v1(&target.secret, &id, timestamp, &body)
                .ok_or_else(|| SinkError("payload could not be signed".to_string()))?;
            Ok(OutRequest {
                url: target.endpoint.clone(),
                headers: vec![
                    ("Content-Type", "application/x-ndjson".to_string()),
                    (lullaby_common::headers::WEBHOOK_ID, id),
                    (
                        lullaby_common::headers::WEBHOOK_TIMESTAMP,
                        timestamp.to_string(),
                    ),
                    (lullaby_common::headers::WEBHOOK_SIGNATURE, signature),
                ],
                body,
            })
        }
        _ => Err(SinkError("unknown stream kind".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::verify_v1;
    use lullaby_common::audit::{AuditActor, AuditActorType, AuditContext, AuditTarget};
    use std::sync::Mutex;

    const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    fn event(n: u32) -> StoredAuditEvent {
        StoredAuditEvent {
            id: Uuid::from_u128(0x1000 + n as u128),
            key: "User.Created".to_string(),
            timestamp: DateTime::from_timestamp_micros(1_700_000_000_000_000 + n as i64 * 1_000)
                .unwrap(),
            user_id: Uuid::nil(),
            action: "account_created".to_string(),
            actor: Some(AuditActor::new(AuditActorType::User, "u-1")),
            targets: vec![AuditTarget::new("user", "u-2")],
            context: AuditContext::default(),
            organization_id: None,
            result: Some("success".to_string()),
            error: None,
            metadata: Some(json!({"n": n})),
            details: None,
            hash: Some("ab".repeat(32)),
            prev_hash: None,
        }
    }

    fn target(kind: &str, endpoint: &str, settings: Value) -> SinkTarget {
        SinkTarget {
            stream_id: Uuid::new_v4(),
            kind: kind.to_string(),
            endpoint: endpoint.to_string(),
            secret: SECRET.to_string(),
            settings,
        }
    }

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).unwrap()
    }

    fn header<'a>(r: &'a OutRequest, name: &str) -> Option<&'a str> {
        r.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json_stream(body: &[u8]) -> Vec<Value> {
        serde_json::Deserializer::from_slice(body)
            .into_iter::<Value>()
            .map(|v| v.expect("a JSON value"))
            .collect()
    }

    #[test]
    fn datadog_request_shape() {
        let events = [event(1), event(2)];
        let r = prepare(
            &target("datadog", "datadoghq.eu", json!({})),
            &events,
            "development",
            at(1),
        )
        .unwrap();
        assert_eq!(r.url, "https://http-intake.logs.datadoghq.eu/api/v2/logs");
        assert_eq!(header(&r, "DD-API-KEY"), Some(SECRET));
        assert_eq!(header(&r, "Content-Type"), Some("application/json"));
        assert!(header(&r, "Authorization").is_none());
        let logs: Vec<Value> = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(logs.len(), 2);
        for (log, e) in logs.iter().zip(&events) {
            let mut keys: Vec<&String> = log.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(keys, ["ddsource", "ddtags", "message", "service"]);
            assert_eq!(log["ddsource"], "lullaby");
            assert_eq!(log["service"], "lullaby");
            assert_eq!(log["ddtags"], "env:development");
            // The message is the event JSON as a string, the same as the console export.
            let message: Value = serde_json::from_str(log["message"].as_str().unwrap()).unwrap();
            assert_eq!(message, serde_json::to_value(e).unwrap());
        }
        // The secret travels only in its header.
        assert!(!String::from_utf8_lossy(&r.body).contains(SECRET));
        let production = prepare(
            &target("datadog", "datadoghq.com", json!({})),
            &events,
            "production",
            at(1),
        )
        .unwrap();
        let logs: Vec<Value> = serde_json::from_slice(&production.body).unwrap();
        assert_eq!(logs[0]["ddtags"], "env:production");
    }

    #[test]
    fn datadog_site_allowlist() {
        for site in DATADOG_SITES {
            let r = prepare(
                &target("datadog", site, json!({})),
                &[event(1)],
                "development",
                at(1),
            )
            .unwrap();
            assert_eq!(
                r.url,
                format!("https://http-intake.logs.{site}/api/v2/logs")
            );
        }
        for site in [
            "",
            "evil.example",
            "datadoghq.com.evil.example",
            "evil.example/datadoghq.com",
            "evil.example#.datadoghq.com",
            "user@datadoghq.com",
            "datadoghq.com:8443",
            "datadoghq.com/",
            "DATADOGHQ.COM",
            " datadoghq.com",
            "http-intake.logs.datadoghq.com",
            "https://http-intake.logs.datadoghq.com",
            "127.0.0.1",
            "us1.datadoghq.com",
        ] {
            assert_eq!(
                prepare(
                    &target("datadog", site, json!({})),
                    &[event(1)],
                    "development",
                    at(1)
                )
                .err(),
                Some(SinkError("unknown Datadog site".to_string())),
                "{site:?}"
            );
        }
    }

    #[test]
    fn splunk_request_shape_and_settings() {
        let events = [event(1), event(2), event(3)];
        let t = target(
            "splunk_hec",
            "https://splunk.example.org:8088/",
            json!({"index": "audit_prod", "sourcetype": "lullaby:custom"}),
        );
        let r = prepare(&t, &events, "production", at(5)).unwrap();
        assert_eq!(
            r.url,
            "https://splunk.example.org:8088/services/collector/event"
        );
        assert_eq!(
            header(&r, "Authorization"),
            Some(format!("Splunk {SECRET}").as_str())
        );
        assert_eq!(header(&r, "Content-Type"), Some("application/json"));
        let records = json_stream(&r.body);
        assert_eq!(records.len(), 3);
        for (rec, e) in records.iter().zip(&events) {
            assert_eq!(rec["source"], "lullaby");
            assert_eq!(
                rec["sourcetype"], "lullaby:custom",
                "settings.sourcetype is honoured"
            );
            assert_eq!(rec["index"], "audit_prod", "settings.index is honoured");
            let time = rec["time"].as_f64().unwrap();
            assert!((time - e.timestamp.timestamp_micros() as f64 / 1e6).abs() < 1e-6);
            // The event plus `env`, added by the sink.
            let mut want = serde_json::to_value(e).unwrap();
            want.as_object_mut()
                .unwrap()
                .insert("env".into(), json!("production"));
            assert_eq!(rec["event"], want);
        }
        // Defaults: `lullaby:audit`, and no index key at all when none is set.
        let plain = prepare(
            &target("splunk_hec", "https://splunk.example.org/base", json!({})),
            &[event(1)],
            "development",
            at(5),
        )
        .unwrap();
        assert_eq!(
            plain.url,
            "https://splunk.example.org/base/services/collector/event"
        );
        let rec = &json_stream(&plain.body)[0];
        assert_eq!(rec["sourcetype"], DEFAULT_SOURCETYPE);
        assert!(rec.as_object().unwrap().get("index").is_none());
        // Empty or non-string settings count as unset.
        let odd = prepare(
            &target(
                "splunk_hec",
                "https://splunk.example.org",
                json!({"index": "", "sourcetype": 7}),
            ),
            &[event(1)],
            "development",
            at(5),
        )
        .unwrap();
        let rec = &json_stream(&odd.body)[0];
        assert!(rec.as_object().unwrap().get("index").is_none());
        assert_eq!(rec["sourcetype"], DEFAULT_SOURCETYPE);
        assert!(!String::from_utf8_lossy(&r.body).contains(SECRET));
    }

    #[test]
    fn splunk_and_https_endpoints_are_validated_again_at_send_time() {
        for kind in ["splunk_hec", "https"] {
            for url in [
                "http://siem.example.org/ingest",
                "https://localhost/ingest",
                "https://127.0.0.1/ingest",
                "https://169.254.169.254/latest",
                "https://10.0.0.1/",
                "https://[::ffff:10.0.0.1]/",
                "https://user:pw@siem.example.org/",
                "not a url",
                "",
            ] {
                assert!(
                    prepare(
                        &target(kind, url, json!({})),
                        &[event(1)],
                        "development",
                        at(1)
                    )
                    .is_err(),
                    "{kind} {url}"
                );
            }
        }
    }

    #[test]
    fn https_request_is_ndjson_signed_like_a_webhook() {
        let events = [event(1), event(2)];
        let t = target(
            "https",
            "https://siem.example.org/ingest?token=abc",
            json!({}),
        );
        let r = prepare(&t, &events, "development", at(1_700_000_100)).unwrap();
        assert_eq!(r.url, "https://siem.example.org/ingest?token=abc");
        assert_eq!(header(&r, "Content-Type"), Some("application/x-ndjson"));
        // One event per line, each exactly the event JSON, ending in a newline.
        assert!(r.body.ends_with(b"\n"));
        let lines: Vec<&[u8]> = r
            .body
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lines.len(), 2);
        for (line, e) in lines.iter().zip(&events) {
            assert_eq!(
                serde_json::from_slice::<Value>(line).unwrap(),
                serde_json::to_value(e).unwrap()
            );
        }
        // The signature is the webhook one over `id.timestamp.body` with the stream's secret.
        let id = header(&r, "webhook-id").unwrap();
        assert_eq!(id, events[0].id.to_string());
        let ts: i64 = header(&r, "webhook-timestamp").unwrap().parse().unwrap();
        assert_eq!(ts, 1_700_000_100);
        let sig = header(&r, "webhook-signature").unwrap();
        assert!(verify_v1(SECRET, id, ts, &r.body, sig));
        assert!(!verify_v1(
            "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            id,
            ts,
            &r.body,
            sig
        ));
        // No bearer token, and the secret appears nowhere in the request but as the HMAC key.
        assert!(header(&r, "Authorization").is_none());
        for (name, value) in &r.headers {
            assert!(!value.contains(SECRET), "{name}");
        }
        assert!(!String::from_utf8_lossy(&r.body).contains(SECRET));
    }

    #[test]
    fn webhook_id_of_a_batch_is_stable_on_retry() {
        let events = [event(1), event(2)];
        let t = target("https", "https://siem.example.org/ingest", json!({}));
        let first = prepare(&t, &events, "development", at(100)).unwrap();
        let retry = prepare(&t, &events, "development", at(160)).unwrap();
        assert_eq!(header(&first, "webhook-id"), header(&retry, "webhook-id"));
        assert_eq!(first.body, retry.body);
        // The timestamp, and so the signature, are fresh for each attempt.
        assert_ne!(
            header(&first, "webhook-timestamp"),
            header(&retry, "webhook-timestamp")
        );
        assert_ne!(
            header(&first, "webhook-signature"),
            header(&retry, "webhook-signature")
        );
        // A different batch has a different id.
        let next = prepare(&t, &[event(3)], "development", at(100)).unwrap();
        assert_ne!(header(&first, "webhook-id"), header(&next, "webhook-id"));
    }

    #[test]
    fn a_batch_is_one_to_a_hundred_events() {
        let t = target("https", "https://siem.example.org/ingest", json!({}));
        assert!(prepare(&t, &[], "development", at(1)).is_err());
        let hundred: Vec<StoredAuditEvent> = (0..100).map(event).collect();
        assert!(prepare(&t, &hundred, "development", at(1)).is_ok());
        let too_many: Vec<StoredAuditEvent> = (0..101).map(event).collect();
        assert!(prepare(&t, &too_many, "development", at(1)).is_err());
        assert!(prepare(
            &target("syslog", "x", json!({})),
            &[event(1)],
            "development",
            at(1)
        )
        .is_err());
    }

    /// A transport that records requests and answers a fixed status or error.
    struct Stub {
        answer: Mutex<Result<u16, SinkError>>,
        seen: Mutex<Vec<OutRequest>>,
    }

    impl Stub {
        fn answering(answer: Result<u16, SinkError>) -> Arc<Self> {
            Arc::new(Self {
                answer: Mutex::new(answer),
                seen: Mutex::default(),
            })
        }
    }

    #[async_trait]
    impl Transport for Stub {
        async fn post(&self, request: &OutRequest) -> Result<u16, SinkError> {
            self.seen.lock().unwrap().push(request.clone());
            self.answer.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn send_is_ok_only_for_2xx_and_errors_name_no_secret_or_url() {
        let t = target(
            "https",
            "https://siem.example.org/ingest?token=very-secret-query",
            json!({}),
        );
        for (answer, ok) in [
            (Ok(200), true),
            (Ok(204), true),
            (Ok(299), true),
            (Ok(301), false),
            (Ok(400), false),
            (Ok(401), false),
            (Ok(429), false),
            (Ok(500), false),
            (Err(SinkError("timed out".into())), false),
            (Err(SinkError("connection failed".into())), false),
        ] {
            let stub = Stub::answering(answer.clone());
            let sink = HttpSink::new(stub.clone(), "development");
            let result = sink.send(&t, &[event(1)]).await;
            assert_eq!(result.is_ok(), ok, "{answer:?}");
            assert_eq!(stub.seen.lock().unwrap().len(), 1);
            if let Err(e) = result {
                let text = e.to_string();
                assert!(
                    !text.contains(SECRET)
                        && !text.contains("siem.example.org")
                        && !text.contains("very-secret-query"),
                    "{text}"
                );
                if let Ok(status) = answer {
                    assert_eq!(text, format!("HTTP {status}"));
                }
            }
        }
        // A refused URL never reaches the transport.
        let stub = Stub::answering(Ok(200));
        let sink = HttpSink::new(stub.clone(), "development");
        let bad = target("https", "https://10.0.0.1/", json!({}));
        assert!(sink.send(&bad, &[event(1)]).await.is_err());
        assert!(stub.seen.lock().unwrap().is_empty());
        // The request value does not print the secret either.
        let r = sink.prepare(&t, &[event(1)], at(1)).unwrap();
        assert!(!format!("{r:?}").contains(SECRET));
        assert!(!format!("{t:?}").contains(SECRET));
    }

    #[tokio::test]
    async fn the_guarded_transport_sends_the_headers_and_maps_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A loopback receiver answering 202 and keeping what it was sent.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(String::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let (g, h) = (Arc::clone(&got), Arc::clone(&hits));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut seen = Vec::new();
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    seen.extend_from_slice(&buf[..n]);
                    if seen.windows(4).any(|w| w == b"\r\n\r\n") && seen.ends_with(b"}") {
                        break;
                    }
                }
                *g.lock().unwrap() = String::from_utf8_lossy(&seen).to_string();
                h.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        // Loopback allowed only so the test can reach a local server; the stream client in
        // production never allows it.
        let client = GuardedClient::new(true, Duration::from_secs(5), "Lullaby-Test/1").unwrap();
        let transport = GuardedTransport(client);
        let request = OutRequest {
            url: format!("http://127.0.0.1:{port}/api/v2/logs"),
            headers: vec![
                ("DD-API-KEY", "key-123".to_string()),
                ("Content-Type", "application/json".to_string()),
            ],
            body: b"{\"a\":1}".to_vec(),
        };
        assert_eq!(transport.post(&request).await, Ok(202));
        let wire = got.lock().unwrap().clone().to_lowercase();
        assert!(wire.starts_with("post /api/v2/logs "), "{wire}");
        assert!(wire.contains("dd-api-key: key-123"), "{wire}");
        assert!(wire.contains("content-type: application/json"), "{wire}");
        assert!(wire.contains("user-agent: lullaby-test/1"), "{wire}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // A private literal never connects, and the error names nothing.
        let refused = OutRequest {
            url: "http://10.0.0.1/x".to_string(),
            ..request.clone()
        };
        assert_eq!(
            transport.post(&refused).await,
            Err(SinkError("url is not allowed".to_string()))
        );
        // Nothing listens: a connection failure, with a fixed text.
        let dead = OutRequest {
            url: "http://127.0.0.1:1/x".to_string(),
            ..request
        };
        assert_eq!(
            transport.post(&dead).await,
            Err(SinkError("connection failed".to_string()))
        );
    }
}
