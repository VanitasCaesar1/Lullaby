//! The log-stream console routes: who may use them (Owner
//! and a step-up proof for every write, `test` included; Admin may read), what a stream may be
//! pointed at, that the secret never comes back, and that a new stream starts at the head.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. Every stream a test
//! makes is deleted at the end; streams are identified by their id.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::audit::{key, AuditActor, AuditActorType, AuditEvent, StoredAuditEvent};
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::log_stream::{Sink, SinkError, SinkTarget};
use lullaby_core::JwtService;
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::{ConsolePurpose, STEP_UP_HEADER};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

const PURPOSE: ConsolePurpose = ConsolePurpose::LogStreamChange;
const DD_KEY: &str = "dd-api-key-0123456789";

/// A sink that records what the routes hand it and answers as told.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<(SinkTarget, Vec<StoredAuditEvent>)>>,
    fail: Mutex<Option<SinkError>>,
}

#[async_trait]
impl Sink for Recorder {
    async fn send(
        &self,
        target: &SinkTarget,
        events: &[StoredAuditEvent],
    ) -> Result<(), SinkError> {
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), events.to_vec()));
        match self.fail.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

struct Fx {
    state: AppState,
    app: Router,
    owner: User,
    token: String,
    session: Uuid,
    sink: Arc<Recorder>,
    made: Mutex<Vec<Uuid>>,
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let sink = Arc::new(Recorder::default());
    let mut state = test_state_with(|c| c.security.console_step_up_required = true).await;
    state.log_stream_sink = sink.clone();
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (token, session) = session_token(&state, &owner).await;
    Some(Fx {
        state,
        app,
        owner,
        token,
        session,
        sink,
        made: Mutex::default(),
    })
}

async fn mint(state: &AppState, user: &User, session: Uuid, purpose: ConsolePurpose) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            user.id,
            session,
            purpose.as_str(),
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    proof
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    // Each request comes from its own address, so the console's 30-a-minute limit (one per
    // address) does not count the many calls a test makes.
    static NEXT_ADDRESS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT_ADDRESS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            "x-real-ip",
            format!("10.50.{}.{}", (n / 250) % 250, n % 250 + 1),
        )
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    send(app, builder.body(body).expect("valid request")).await
}

impl Fx {
    /// The owner calls a route with a fresh proof.
    async fn owner(&self, method: Method, uri: &str, body: Option<Value>) -> TestResponse {
        let proof = mint(&self.state, &self.owner, self.session, PURPOSE).await;
        call(&self.app, method, uri, &self.token, Some(&proof), body).await
    }

    async fn create(&self, body: Value) -> TestResponse {
        let res = self
            .owner(Method::POST, "/admin/log-streams", Some(body))
            .await;
        if res.status.is_success() {
            let id: Uuid = res.json()["stream"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            self.made.lock().unwrap().push(id);
        }
        res
    }

    async fn create_datadog(&self) -> Uuid {
        let res = self
            .create(json!({"kind": "datadog", "name": "dd", "endpoint": "datadoghq.eu", "secret": DD_KEY}))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()["stream"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    async fn list(&self) -> TestResponse {
        call(
            &self.app,
            Method::GET,
            "/admin/log-streams",
            &self.token,
            None,
            None,
        )
        .await
    }

    async fn audit(&self, audit_key: &str, id: Uuid) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(audit_key.to_string()),
                target_id: Some(id.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn cleanup(self) {
        let made: Vec<Uuid> = self.made.lock().unwrap().clone();
        for id in made {
            let _ = self.state.storage.log_streams().delete(id).await;
        }
        let _ = self.state.storage.users().delete(self.owner.id).await;
    }
}

fn is_step_up_refusal(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()
            == json!({
                "error": "step_up_required",
                "message": crate::handlers::console_guard::STEP_UP_MESSAGE,
            })
}

fn has_error(res: &TestResponse, status: StatusCode, code: &str) -> bool {
    res.status == status && res.json()["error"] == json!(code)
}

#[tokio::test(flavor = "multi_thread")]
async fn log_stream_writes_need_owner_and_step_up() {
    let Some(f) = fx().await else { return };
    let id = f.create_datadog().await;
    let admin = make_user(&f.state, UserStatus::Active, UserRole::Admin).await;
    let (admin_token, admin_session) = session_token(&f.state, &admin).await;
    let plain = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (plain_token, _) = session_token(&f.state, &plain).await;

    let writes: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::POST,
            "/admin/log-streams".into(),
            Some(
                json!({"kind": "datadog", "name": "x", "endpoint": "datadoghq.com", "secret": "k"}),
            ),
        ),
        (
            Method::PATCH,
            format!("/admin/log-streams/{id}"),
            Some(json!({"name": "renamed"})),
        ),
        (Method::POST, format!("/admin/log-streams/{id}/test"), None),
        (Method::DELETE, format!("/admin/log-streams/{id}"), None),
    ];
    for (method, uri, body) in &writes {
        // The owner with no proof, and with a proof minted for another purpose.
        let res = call(&f.app, method.clone(), uri, &f.token, None, body.clone()).await;
        assert!(is_step_up_refusal(&res), "{method} {uri}: {}", res.text());
        let other = mint(
            &f.state,
            &f.owner,
            f.session,
            ConsolePurpose::SigningKeyRotate,
        )
        .await;
        let res = call(
            &f.app,
            method.clone(),
            uri,
            &f.token,
            Some(&other),
            body.clone(),
        )
        .await;
        assert!(is_step_up_refusal(&res), "{method} {uri}: {}", res.text());

        // An Admin is refused for the role before the proof is looked at, even holding one.
        let proof = mint(&f.state, &admin, admin_session, PURPOSE).await;
        let res = call(
            &f.app,
            method.clone(),
            uri,
            &admin_token,
            Some(&proof),
            body.clone(),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert!(
            !is_step_up_refusal(&res),
            "{method} {uri}: refused for the role"
        );
        // A person who is not an administrator is refused outright.
        let res = call(
            &f.app,
            method.clone(),
            uri,
            &plain_token,
            None,
            body.clone(),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    // Nothing happened: the stream is intact, nothing was sent, nothing was created.
    assert_eq!(
        f.state
            .storage
            .log_streams()
            .get(id)
            .await
            .unwrap()
            .unwrap()
            .name,
        "dd"
    );
    assert!(f.sink.sent.lock().unwrap().is_empty());
    let listed = f.list().await.json();
    assert_eq!(
        listed["streams"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["name"] == "x")
            .count(),
        0
    );

    // An Admin may read.
    let res = call(
        &f.app,
        Method::GET,
        "/admin/log-streams",
        &admin_token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = call(
        &f.app,
        Method::GET,
        "/admin/log-streams",
        &plain_token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // The owner with the right proof does each write once; a proof is spent by its use.
    let proof = mint(&f.state, &f.owner, f.session, PURPOSE).await;
    let uri = format!("/admin/log-streams/{id}");
    let body = Some(json!({"name": "renamed"}));
    let res = call(
        &f.app,
        Method::PATCH,
        &uri,
        &f.token,
        Some(&proof),
        body.clone(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let again = call(&f.app, Method::PATCH, &uri, &f.token, Some(&proof), body).await;
    assert!(is_step_up_refusal(&again), "{}", again.text());
    let res = f.owner(Method::DELETE, &uri, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(f
        .state
        .storage
        .log_streams()
        .get(id)
        .await
        .unwrap()
        .is_none());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_route_sends_one_event() {
    let Some(f) = fx().await else { return };
    let id = f.create_datadog().await;
    let head_before = f
        .state
        .storage
        .log_streams()
        .get(id)
        .await
        .unwrap()
        .unwrap();

    let res = f
        .owner(Method::POST, &format!("/admin/log-streams/{id}/test"), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({"ok": true}));
    {
        let sent = f.sink.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "one request");
        let (target, events) = &sent[0];
        assert_eq!(events.len(), 1, "one event");
        assert_eq!((target.stream_id, target.kind.as_str()), (id, "datadog"));
        assert_eq!(target.endpoint, "datadoghq.eu");
        assert_eq!(target.secret, DD_KEY, "the sink gets the opened secret");
        // Not a real audit row: it carries a marker, names the stream and invents no person.
        let e = &events[0];
        assert_eq!(e.key, "LogStream.Test");
        assert_eq!(e.metadata.as_ref().unwrap()["test"], json!(true));
        assert!(e.hash.is_none());
    }
    // The test is not a delivery: the checkpoint and the failure count do not move.
    let after = f
        .state
        .storage
        .log_streams()
        .get(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            after.cursor_timestamp,
            after.cursor_id,
            after.consecutive_failures
        ),
        (head_before.cursor_timestamp, head_before.cursor_id, 0)
    );
    assert!(after.last_success_at.is_none());

    // A refusing receiver is a 200 with the reason in a fixed form; still one event per call.
    *f.sink.fail.lock().unwrap() = Some(SinkError("HTTP 403".to_string()));
    let res = f
        .owner(Method::POST, &format!("/admin/log-streams/{id}/test"), None)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json(), json!({"ok": false, "error": "HTTP 403"}));
    assert_eq!(f.sink.sent.lock().unwrap().len(), 2);
    assert_eq!(
        f.state
            .storage
            .log_streams()
            .get(id)
            .await
            .unwrap()
            .unwrap()
            .consecutive_failures,
        0
    );
    // An unknown stream: 404, nothing sent.
    let res = f
        .owner(
            Method::POST,
            &format!("/admin/log-streams/{}/test", Uuid::new_v4()),
            None,
        )
        .await;
    assert!(
        has_error(&res, StatusCode::NOT_FOUND, "log_stream_not_found"),
        "{}",
        res.text()
    );
    assert_eq!(f.sink.sent.lock().unwrap().len(), 2);
    // Both tests are audited, without the secret.
    let audited = f.audit(key::LOG_STREAM_UPDATED, id).await;
    assert_eq!(audited.len(), 2);
    assert!(audited
        .iter()
        .all(|e| e.metadata.as_ref().unwrap()["action"] == json!("test")));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_never_returned() {
    let Some(f) = fx().await else { return };
    // A Datadog stream: the key the owner typed comes back nowhere.
    let created = f
        .create(
            json!({"kind": "datadog", "name": "dd", "endpoint": "datadoghq.com", "secret": DD_KEY}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert!(!created.text().contains(DD_KEY), "{}", created.text());
    assert!(created.json().get("secret").is_none());
    let id: Uuid = created.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // A Splunk stream with a token in the URL's query: the console shows the URL without it.
    let splunk = f
        .create(json!({
            "kind": "splunk_hec", "name": "sp", "secret": "hec-token-9876",
            "endpoint": "https://splunk.example.org:8088/prefix?channel=very-secret-channel",
            "settings": {"index": "audit", "sourcetype": "lullaby:audit"},
        }))
        .await;
    assert_eq!(splunk.status, StatusCode::CREATED, "{}", splunk.text());
    assert!(
        !splunk.text().contains("hec-token-9876") && !splunk.text().contains("very-secret-channel")
    );
    assert_eq!(
        splunk.json()["stream"]["endpoint"],
        json!("https://splunk.example.org:8088/prefix")
    );
    assert_eq!(splunk.json()["stream"]["endpoint_has_query"], json!(true));
    let splunk_id: Uuid = splunk.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // An HTTPS stream: Lullaby makes the key, in the webhook secret format, and shows it once.
    let https = f
        .create(
            json!({"kind": "https", "name": "siem", "endpoint": "https://siem.example.org/ingest"}),
        )
        .await;
    assert_eq!(https.status, StatusCode::CREATED, "{}", https.text());
    let secret = https.json()["secret"]
        .as_str()
        .expect("shown once")
        .to_string();
    assert!(secret.starts_with("whsec_"), "{secret}");
    let https_id: Uuid = https.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(!https.json()["stream"].to_string().contains(&secret));

    // Never again: not in the list, not after an update, a test, an error or the audit log.
    let mut seen = vec![f.list().await.text()];
    let patched = f
        .owner(
            Method::PATCH,
            &format!("/admin/log-streams/{id}"),
            Some(json!({"name": "dd2", "secret": "dd-rotated-key-5555"})),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{}", patched.text());
    seen.push(patched.text());
    assert!(!patched.text().contains("dd-rotated-key-5555"));
    seen.push(
        f.owner(
            Method::POST,
            &format!("/admin/log-streams/{https_id}/test"),
            None,
        )
        .await
        .text(),
    );
    seen.push(
        f.owner(
            Method::PATCH,
            &format!("/admin/log-streams/{id}"),
            Some(json!({"endpoint": "not-a-site"})),
        )
        .await
        .text(),
    );
    for text in &seen {
        for secret in [
            DD_KEY,
            "dd-rotated-key-5555",
            "hec-token-9876",
            secret.as_str(),
            "very-secret-channel",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    // The audit log holds neither the secrets nor a query string.
    for stream in [id, splunk_id, https_id] {
        for audit_key in [key::LOG_STREAM_CREATED, key::LOG_STREAM_UPDATED] {
            for e in f.audit(audit_key, stream).await {
                let text = serde_json::to_string(&e).unwrap();
                for secret in [
                    DD_KEY,
                    "dd-rotated-key-5555",
                    "hec-token-9876",
                    secret.as_str(),
                    "very-secret-channel",
                    "channel=",
                ] {
                    assert!(!text.contains(secret), "{secret} in {text}");
                }
            }
        }
    }
    // The sink did get the real values (that is what they are for).
    assert_eq!(f.sink.sent.lock().unwrap()[0].0.secret, secret);
    // The sealed column is not the secret.
    let raw: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
        .bind(https_id)
        .fetch_one(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(raw, secret);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn new_stream_starts_at_head() {
    let Some(f) = fx().await else { return };
    // An event written before the stream exists, one after.
    let record = |marker: &'static str| {
        let state = f.state.clone();
        async move {
            let e = AuditEvent::new(key::LOG_STREAM_UPDATED)
                .actor(AuditActor::new(AuditActorType::System, marker));
            state.storage.audit().record_event(&e).await.unwrap();
            e
        }
    };
    let before = record("before").await;
    let res = f
        .create(json!({"kind": "https", "name": "siem", "endpoint": "https://siem.example.org/ingest", "key_prefixes": ["LogStream.Updated"]}))
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id: Uuid = res.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let after = record("after").await;

    let stream = f
        .state
        .storage
        .log_streams()
        .get(id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        stream.cursor_timestamp >= before.timestamp,
        "starts at or after the earlier event"
    );
    assert!(stream.cursor_timestamp < after.timestamp);
    // The worker sends the later event and never the earlier one.
    sqlx::query("UPDATE log_streams SET next_attempt_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(crate::log_stream_worker::run_stream(
        &f.state.storage,
        &f.state.config.retention,
        f.sink.as_ref(),
        &crate::log_stream_worker::WorkerOptions::default(),
        id,
    )
    .await
    .unwrap());
    let delivered: Vec<Uuid> = f
        .sink
        .sent
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(_, events)| events.iter().map(|e| e.id))
        .collect();
    assert!(delivered.contains(&after.id));
    assert!(!delivered.contains(&before.id));
    // The view says where it starts.
    let view = f.list().await.json();
    let mine = view["streams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == json!(id))
        .unwrap()
        .clone();
    assert!(mine["cursor_timestamp"].is_string());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_are_validated_before_anything_is_stored() {
    let Some(f) = fx().await else { return };
    // A name only this test uses: other tests create streams at the same time.
    let name = format!("bad-{}", Uuid::new_v4().simple());
    let name = name.as_str();
    let bad: Vec<(&str, Value)> = vec![
        (
            "unknown kind",
            json!({"kind": "syslog", "name": name, "endpoint": "https://a.example.org", "secret": "k"}),
        ),
        (
            "empty name",
            json!({"kind": "datadog", "name": " ", "endpoint": "datadoghq.com", "secret": "k"}),
        ),
        (
            "long name",
            json!({"kind": "datadog", "name": "n".repeat(101), "endpoint": "datadoghq.com", "secret": "k"}),
        ),
        (
            "datadog site",
            json!({"kind": "datadog", "name": name, "endpoint": "evil.example", "secret": "k"}),
        ),
        (
            "datadog url",
            json!({"kind": "datadog", "name": name, "endpoint": "https://http-intake.logs.datadoghq.com", "secret": "k"}),
        ),
        (
            "datadog no key",
            json!({"kind": "datadog", "name": name, "endpoint": "datadoghq.com"}),
        ),
        (
            "splunk no key",
            json!({"kind": "splunk_hec", "name": name, "endpoint": "https://s.example.org"}),
        ),
        (
            "http url",
            json!({"kind": "https", "name": name, "endpoint": "http://s.example.org/in"}),
        ),
        (
            "localhost",
            json!({"kind": "https", "name": name, "endpoint": "https://localhost/in"}),
        ),
        (
            "loopback",
            json!({"kind": "https", "name": name, "endpoint": "https://127.0.0.1/in"}),
        ),
        (
            "metadata",
            json!({"kind": "splunk_hec", "name": name, "endpoint": "https://169.254.169.254/", "secret": "k"}),
        ),
        (
            "cgnat",
            json!({"kind": "https", "name": name, "endpoint": "https://100.64.0.1/in"}),
        ),
        (
            "mapped",
            json!({"kind": "https", "name": name, "endpoint": "https://[::ffff:10.0.0.1]/in"}),
        ),
        (
            "credentials",
            json!({"kind": "https", "name": name, "endpoint": "https://u:p@s.example.org/in"}),
        ),
        (
            "https secret supplied",
            json!({"kind": "https", "name": name, "endpoint": "https://s.example.org/in", "secret": "mine"}),
        ),
        (
            "settings on datadog",
            json!({"kind": "datadog", "name": name, "endpoint": "datadoghq.com", "secret": "k", "settings": {"index": "a"}}),
        ),
        (
            "unknown setting",
            json!({"kind": "splunk_hec", "name": name, "endpoint": "https://s.example.org", "secret": "k", "settings": {"host": "a"}}),
        ),
        (
            "index chars",
            json!({"kind": "splunk_hec", "name": name, "endpoint": "https://s.example.org", "secret": "k", "settings": {"index": "a b"}}),
        ),
        (
            "sourcetype long",
            json!({"kind": "splunk_hec", "name": name, "endpoint": "https://s.example.org", "secret": "k", "settings": {"sourcetype": "s".repeat(101)}}),
        ),
        (
            "bad prefix",
            json!({"kind": "datadog", "name": name, "endpoint": "datadoghq.com", "secret": "k", "key_prefixes": ["user.%"]}),
        ),
        (
            "too many prefixes",
            json!({"kind": "datadog", "name": name, "endpoint": "datadoghq.com", "secret": "k", "key_prefixes": (0..21).map(|i| format!("User{i}")).collect::<Vec<_>>()}),
        ),
        (
            "unknown field",
            json!({"kind": "datadog", "name": name, "endpoint": "datadoghq.com", "secret": "k", "enabled": true}),
        ),
    ];
    for (why, body) in bad {
        let res = f.create(body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{why}: {}", res.text());
    }
    let listed = f.list().await.json();
    let stored = listed["streams"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["name"] == json!(name))
        .count();
    assert_eq!(stored, 0, "nothing was stored");

    // Updates are checked the same way, against the stream's own kind.
    let id = f.create_datadog().await;
    for (why, body) in [
        ("datadog site", json!({"endpoint": "evil.example"})),
        ("empty name", json!({"name": ""})),
        ("status", json!({"status": "failing"})),
        ("settings on datadog", json!({"settings": {"index": "a"}})),
        ("rotate on datadog", json!({"rotate_secret": true})),
    ] {
        let res = f
            .owner(
                Method::PATCH,
                &format!("/admin/log-streams/{id}"),
                Some(body),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{why}: {}", res.text());
    }
    let https = f
        .create(json!({"kind": "https", "name": "s", "endpoint": "https://s.example.org/in"}))
        .await;
    let https_id: Uuid = https.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let res = f
        .owner(
            Method::PATCH,
            &format!("/admin/log-streams/{https_id}"),
            Some(json!({"endpoint": "https://10.0.0.1/"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = f
        .owner(
            Method::PATCH,
            &format!("/admin/log-streams/{https_id}"),
            Some(json!({"secret": "mine"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn patch_disable_rotate_and_delete_are_audited_without_values() {
    let Some(f) = fx().await else { return };
    let https = f
        .create(json!({"kind": "https", "name": "siem", "endpoint": "https://siem.example.org/in?token=abc"}))
        .await;
    let first_secret = https.json()["secret"].as_str().unwrap().to_string();
    let id: Uuid = https.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let uri = format!("/admin/log-streams/{id}");

    // Disable: the stream stays, marked, and the worker leaves it alone.
    let res = f
        .owner(Method::PATCH, &uri, Some(json!({"status": "disabled"})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["stream"]["status"], json!("disabled"));
    // Rotate the HTTPS key: a new one, shown once; the old one no longer opens.
    let res = f
        .owner(
            Method::PATCH,
            &uri,
            Some(json!({"rotate_secret": true, "status": "active"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let second = res.json()["secret"]
        .as_str()
        .expect("the new key, once")
        .to_string();
    assert_ne!(second, first_secret);
    assert_eq!(res.json()["stream"]["status"], json!("active"));
    let opened = f
        .state
        .storage
        .log_streams()
        .get_with_secret(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(opened.secret, second);
    // A patch that changes nothing names nothing.
    let res = f.owner(Method::PATCH, &uri, Some(json!({}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json().get("secret").is_none());

    let updates = f.audit(key::LOG_STREAM_UPDATED, id).await;
    let mut changed: Vec<String> = updates
        .iter()
        .flat_map(|e| {
            e.metadata.as_ref().unwrap()["changed"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    changed.sort();
    assert_eq!(changed, ["secret", "status", "status"]);
    for e in &updates {
        assert_eq!(e.actor.as_ref().unwrap().id, f.owner.id.to_string());
        let text = serde_json::to_string(e).unwrap();
        assert!(
            !text.contains(&first_secret) && !text.contains(&second) && !text.contains("token=abc"),
            "{text}"
        );
    }
    let created = f.audit(key::LOG_STREAM_CREATED, id).await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        created[0].metadata.as_ref().unwrap()["kind"],
        json!("https")
    );

    // Delete: gone, audited, and a second delete is a 404.
    let res = f.owner(Method::DELETE, &uri, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(f.audit(key::LOG_STREAM_DELETED, id).await.len(), 1);
    let res = f.owner(Method::DELETE, &uri, None).await;
    assert!(
        has_error(&res, StatusCode::NOT_FOUND, "log_stream_not_found"),
        "{}",
        res.text()
    );
    let res = f
        .owner(Method::PATCH, &uri, Some(json!({"name": "x"})))
        .await;
    assert!(
        has_error(&res, StatusCode::NOT_FOUND, "log_stream_not_found"),
        "{}",
        res.text()
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_endpoint_needs_a_new_secret() {
    // The stored key goes to whatever host the endpoint names, so an owner who points a stream
    // at a host of their own must not collect the key that was saved for the old one.
    let Some(f) = fx().await else { return };
    let dd = f.create_datadog().await;
    let splunk = f
        .create(json!({"kind": "splunk_hec", "name": "hec", "endpoint": "https://splunk.example.org:8088/in", "secret": "hec-token-1"}))
        .await;
    let splunk: Uuid = splunk.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let https = f
        .create(json!({"kind": "https", "name": "siem", "endpoint": "https://siem.example.org/in"}))
        .await;
    let https: Uuid = https.json()["stream"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let patch = |id: Uuid, body: Value| {
        let f = &f;
        async move {
            f.owner(
                Method::PATCH,
                &format!("/admin/log-streams/{id}"),
                Some(body),
            )
            .await
        }
    };
    let secret_of = |id: Uuid| {
        let f = &f;
        async move {
            f.state
                .storage
                .log_streams()
                .get_with_secret(id)
                .await
                .unwrap()
                .unwrap()
                .secret
        }
    };
    let endpoint_of = |id: Uuid| {
        let f = &f;
        async move {
            f.state
                .storage
                .log_streams()
                .get(id)
                .await
                .unwrap()
                .unwrap()
                .endpoint
        }
    };

    // Refused with a clear code, and nothing changes.
    for (id, body) in [
        (dd, json!({"endpoint": "datadoghq.com"})),
        (
            splunk,
            json!({"endpoint": "https://elsewhere.example.net:8088/in"}),
        ),
        (
            https,
            json!({"endpoint": "https://elsewhere.example.net/in"}),
        ),
        (
            https,
            json!({"endpoint": "https://elsewhere.example.net/in", "name": "x"}),
        ),
    ] {
        let res = patch(id, body.clone()).await;
        assert!(
            has_error(
                &res,
                StatusCode::BAD_REQUEST,
                "secret_required_for_new_endpoint"
            ),
            "{body}: {} {}",
            res.status,
            res.text()
        );
    }
    assert_eq!(endpoint_of(dd).await, "datadoghq.eu");
    assert_eq!(secret_of(dd).await, DD_KEY);
    assert_eq!(
        endpoint_of(splunk).await,
        "https://splunk.example.org:8088/in"
    );
    assert_eq!(secret_of(splunk).await, "hec-token-1");
    assert_eq!(endpoint_of(https).await, "https://siem.example.org/in");

    // The same endpoint, or no endpoint, keeps the saved secret.
    for (id, body) in [
        (dd, json!({"endpoint": "datadoghq.eu", "name": "dd2"})),
        (
            splunk,
            json!({"endpoint": "https://splunk.example.org:8088/in"}),
        ),
        (https, json!({"name": "renamed"})),
    ] {
        let res = patch(id, body.clone()).await;
        assert_eq!(res.status, StatusCode::OK, "{body}: {}", res.text());
    }
    assert_eq!(secret_of(dd).await, DD_KEY);

    // With a new secret (a rotation for HTTPS) the endpoint moves.
    let res = patch(
        dd,
        json!({"endpoint": "datadoghq.com", "secret": "dd-new-key"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(endpoint_of(dd).await, "datadoghq.com");
    assert_eq!(secret_of(dd).await, "dd-new-key");
    let res = patch(
        splunk,
        json!({"endpoint": "https://elsewhere.example.net:8088/in", "secret": "hec-token-2"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(secret_of(splunk).await, "hec-token-2");
    let before = secret_of(https).await;
    let res = patch(
        https,
        json!({"endpoint": "https://elsewhere.example.net/in", "rotate_secret": true}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(endpoint_of(https).await, "https://elsewhere.example.net/in");
    assert_ne!(secret_of(https).await, before, "the HMAC key was rotated");
    assert!(
        res.json()["secret"].is_string(),
        "the new key is shown once"
    );
    f.cleanup().await;
}
