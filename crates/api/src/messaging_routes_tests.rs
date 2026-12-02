//! The email and SMS settings routes (`/admin/messaging`): who may use them (Admin; a step-up
//! proof to save or remove), what a provider may be set to, that a secret is sealed and never comes
//! back, that a saved provider wins over the environment and a removed one falls back to it, that
//! another instance picks a change up without a restart, and the test send.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The providers table
//! holds one row per channel for the whole database, so every test here holds `LOCK` and leaves
//! both channels unsaved.

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::post,
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::audit::{key, StoredAuditEvent};
use lullaby_common::config::DeploymentName;
use lullaby_common::messaging::{Channel, SLOT_DEFAULT};
use lullaby_common::{EmailConfig, EmailProviderKind, User, UserRole, UserStatus};
use lullaby_core::{EmailService, JwtService};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::{ConsolePurpose, STEP_UP_HEADER};
use crate::messaging_settings::{apply, apply_if_changed, DbObserver};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const PURPOSE: ConsolePurpose = ConsolePurpose::MessagingChange;
const RESEND_KEY: &str = "re_live_0123456789abcdWXYZ";
const HOOK_SECRET: &str = "whsec_0123456789abcdef0123456789abcdef";

/// One request a stub received.
#[derive(Debug, Clone)]
struct Received {
    path: String,
    body: Vec<u8>,
}

type Inbox = Arc<Mutex<Vec<Received>>>;

/// A stand-in mailer or SMS gateway on 127.0.0.1 that records every POST and answers `status`.
async fn stub(status: StatusCode) -> (String, Inbox) {
    let inbox: Inbox = Arc::default();
    let app = Router::new()
        .route(
            "/*path",
            post(
                move |State(inbox): State<Inbox>,
                      uri: axum::http::Uri,
                      _h: HeaderMap,
                      body: Bytes| async move {
                    inbox.lock().unwrap().push(Received {
                        path: uri.path().to_string(),
                        body: body.to_vec(),
                    });
                    status
                },
            ),
        )
        .with_state(Arc::clone(&inbox));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, inbox)
}

struct Fx {
    state: AppState,
    app: Router,
    admin: User,
    token: String,
    session: Uuid,
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

/// Remove whatever a test left in the shared rows.
async fn wipe(state: &AppState) {
    for channel in [Channel::Email, Channel::Sms] {
        let _ = state
            .storage
            .messaging()
            .delete(channel, SLOT_DEFAULT)
            .await;
    }
    sqlx::query("DELETE FROM messaging_delivery_status")
        .execute(&pool().await)
        .await
        .unwrap();
}

/// A state whose email runs on the `log` provider from the environment (unless `production`),
/// with delivery outcomes recorded, and an Admin with a session.
async fn fx_with(production: bool) -> Option<Fx> {
    test_database_url()?;
    let mut state = test_state_with(|c| {
        c.security.console_step_up_required = true;
        if production {
            c.deployment.name = Some(DeploymentName::Production);
        } else {
            c.email = EmailConfig {
                provider: Some(EmailProviderKind::Log),
                from_email: "env@example.com".into(),
                ..EmailConfig::default()
            };
        }
    })
    .await;
    // The services of this "instance" record their outcomes, as `main` wires them.
    let observer = Arc::new(DbObserver::new(state.storage.messaging()));
    state.email_service = Arc::new(
        EmailService::new(
            state.config.email.clone(),
            &state.config.branding.product_name,
        )
        .with_observer(observer.clone()),
    );
    state.sms_service = Arc::new(
        lullaby_core::SmsService::new(
            state.config.sms.clone(),
            &state.config.branding.product_name,
        )
        .with_cache(Arc::clone(&state.cache))
        .with_observer(observer),
    );
    state.messaging = Arc::new(crate::messaging_settings::Runtime::from_config(
        &state.config,
    ));
    wipe(&state).await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, session) = session_token(&state, &admin).await;
    Some(Fx {
        state,
        app,
        admin,
        token,
        session,
    })
}

async fn mint(state: &AppState, user: &User, session: Uuid) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            user.id,
            session,
            PURPOSE.as_str(),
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
    // Each request from its own address: the console's per-address limit does not count them.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            "x-real-ip",
            format!("10.61.{}.{}", (n / 250) % 250, n % 250 + 1),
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
    async fn get(&self) -> TestResponse {
        call(
            &self.app,
            Method::GET,
            "/admin/messaging",
            &self.token,
            None,
            None,
        )
        .await
    }

    async fn put(&self, channel: &str, body: Value) -> TestResponse {
        let proof = mint(&self.state, &self.admin, self.session).await;
        call(
            &self.app,
            Method::PUT,
            &format!("/admin/messaging/{channel}"),
            &self.token,
            Some(&proof),
            Some(body),
        )
        .await
    }

    async fn delete(&self, channel: &str) -> TestResponse {
        let proof = mint(&self.state, &self.admin, self.session).await;
        call(
            &self.app,
            Method::DELETE,
            &format!("/admin/messaging/{channel}"),
            &self.token,
            Some(&proof),
            None,
        )
        .await
    }

    async fn test_send(&self, channel: &str, to: &str) -> TestResponse {
        call(
            &self.app,
            Method::POST,
            &format!("/admin/messaging/{channel}/test"),
            &self.token,
            None,
            Some(json!({ "to": to })),
        )
        .await
    }

    async fn audit(&self, audit_key: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(audit_key.to_string()),
                actor_id: Some(self.admin.id.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }
}

fn resend(from: &str, key: Option<&str>) -> Value {
    let mut body = json!({ "provider": "resend", "settings": { "from_email": from } });
    if let Some(key) = key {
        body["secrets"] = json!({ "api_key": key });
    }
    body
}

fn webhook_email(url: &str, secret: Option<&str>) -> Value {
    let mut body = json!({
        "provider": "webhook",
        "settings": { "from_email": "id@example.com", "webhook_url": url },
    });
    if let Some(secret) = secret {
        body["secrets"] = json!({ "webhook_secret": secret });
    }
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_reads_the_settings_and_lower_roles_cannot() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(false).await else {
        return;
    };
    let res = f.get().await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["email"]["source"], "environment");
    assert_eq!(body["email"]["provider"], "log");
    assert_eq!(
        body["email"]["environment"]["settings"]["from_email"],
        "env@example.com"
    );
    assert!(body["email"]["saved"].is_null());
    assert_eq!(body["sms"]["source"], "none");
    assert!(body["message_kinds"].as_array().unwrap().len() >= 20);
    assert!(body["message_kinds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k["id"] == "sms_code" && k["channel"] == "sms"));
    assert_eq!(body["secrets_encrypted"], true);

    for role in [UserRole::ReadOnly, UserRole::Support] {
        let user = make_user(&f.state, UserStatus::Active, role).await;
        let (token, _) = session_token(&f.state, &user).await;
        let res = call(&f.app, Method::GET, "/admin/messaging", &token, None, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{role:?}");
        let res = call(
            &f.app,
            Method::POST,
            "/admin/messaging/email/test",
            &token,
            None,
            Some(json!({"to": "a@example.com"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{role:?}");
    }
    wipe(&f.state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn saving_needs_a_proof_and_valid_fields() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(false).await else {
        return;
    };
    // No proof.
    let res = call(
        &f.app,
        Method::PUT,
        "/admin/messaging/email",
        &f.token,
        None,
        Some(resend("id@example.com", Some(RESEND_KEY))),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.text().contains("step_up_required"), "{}", res.text());

    let cases = [
        (
            "email",
            resend("not an address", Some(RESEND_KEY)),
            "from_email",
        ),
        ("email", resend("id@example.com", None), "api_key"),
        (
            "email",
            webhook_email("http://mail.example.com/in", Some(HOOK_SECRET)),
            "webhook_url",
        ),
        (
            "email",
            webhook_email("https://mail.example.com/in?t=1", Some(HOOK_SECRET)),
            "webhook_url",
        ),
        (
            "email",
            webhook_email("https://mail.example.com/in", Some("short")),
            "webhook_secret",
        ),
        (
            "email",
            json!({"provider": "smtp", "settings": {"from_email": "id@example.com", "smtp_host": "smtp.example.com", "smtp_security": "none"}}),
            "smtp_security",
        ),
        (
            "sms",
            json!({"provider": "twilio", "settings": {"twilio_account_sid": "AC1", "twilio_from": "+14155550100"}, "secrets": {"twilio_auth_token": "tok_0123456789"}}),
            "twilio_account_sid",
        ),
    ];
    for (channel, body, field) in cases {
        let res = f.put(channel, body.clone()).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "invalid_messaging_settings", "{body}");
        assert_eq!(res.json()["field"], field, "{body}: {}", res.text());
    }
    // Unknown provider, unknown field, unknown secret, unknown channel.
    let res = f.put("email", json!({"provider": "carrier-pigeon"})).await;
    assert_eq!(res.json()["error"], "unknown_messaging_provider");
    let res = f
        .put("email", json!({"provider": "resend", "settings": {"from_email": "id@example.com", "colour": "red"}}))
        .await;
    assert_eq!(res.json()["error"], "invalid_settings");
    let res = f
        .put("email", json!({"provider": "resend", "settings": {"from_email": "id@example.com"}, "secrets": {"api_key": RESEND_KEY, "password": "x"}}))
        .await;
    assert_eq!(res.json()["error"], "unknown_secret");
    let res = f
        .put("fax", resend("id@example.com", Some(RESEND_KEY)))
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // Nothing was saved.
    assert!(f
        .state
        .storage
        .messaging()
        .get(Channel::Email, SLOT_DEFAULT)
        .await
        .unwrap()
        .is_none());
    wipe(&f.state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_log_providers_are_refused_on_production() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(true).await else {
        return;
    };
    let res = f
        .put(
            "email",
            json!({"provider": "log", "settings": {"from_email": "id@example.com"}}),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["field"], "provider");
    let res = f.put("sms", json!({"provider": "log"})).await;
    assert_eq!(res.json()["field"], "provider");
    // A webhook must be https on production, even to a loopback host.
    let res = f
        .put(
            "email",
            webhook_email("http://127.0.0.1:9/in", Some(HOOK_SECRET)),
        )
        .await;
    assert_eq!(res.json()["field"], "webhook_url");
    // Nor at a private address.
    for url in [
        "https://10.0.0.5/in",
        "https://localhost/in",
        "https://[::1]/in",
    ] {
        let res = f.put("email", webhook_email(url, Some(HOOK_SECRET))).await;
        assert_eq!(res.json()["field"], "webhook_url", "{url}: {}", res.text());
    }
    let res = f
        .put(
            "email",
            webhook_email("https://mail.example.com/in", Some(HOOK_SECRET)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let view = f.get().await.json();
    let log = view["email"]["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "log")
        .unwrap()
        .clone();
    assert_eq!(log["allowed"], false);
    wipe(&f.state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_is_sealed_never_returned_and_kept_only_for_the_same_destination() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(false).await else {
        return;
    };
    let res = f
        .put("email", resend("id@example.com", Some(RESEND_KEY)))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert!(!res.text().contains(RESEND_KEY), "the key never comes back");
    assert_eq!(body["source"], "database");
    assert_eq!(body["provider"], "resend");
    assert_eq!(body["saved"]["secrets"][0]["name"], "api_key");
    assert_eq!(body["saved"]["secrets"][0]["set"], true);
    assert_eq!(body["saved"]["secrets"][0]["last4"], "WXYZ");
    assert!(!f.get().await.text().contains(RESEND_KEY));

    // Sealed at rest with the master keys.
    let raw = f
        .state
        .storage
        .messaging()
        .raw_secrets(Channel::Email, SLOT_DEFAULT)
        .await
        .unwrap()
        .unwrap();
    assert!(raw.starts_with("v1."), "{raw}");
    assert!(!raw.contains(RESEND_KEY));

    // A new sender keeps the key (same provider, same destination).
    let res = f.put("email", resend("other@example.com", None)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["saved"]["secrets"][0]["last4"], "WXYZ");
    let stored = f
        .state
        .storage
        .messaging()
        .get(Channel::Email, SLOT_DEFAULT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.secrets.get("api_key").map(String::as_str),
        Some(RESEND_KEY)
    );

    // Another provider or another destination needs its own secret.
    let res = f
        .put("email", webhook_email("https://mail.example.com/in", None))
        .await;
    assert_eq!(res.json()["field"], "webhook_secret", "{}", res.text());
    let res = f
        .put(
            "email",
            webhook_email("https://mail.example.com/in", Some(HOOK_SECRET)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .put(
            "email",
            webhook_email("https://elsewhere.example.com/in", None),
        )
        .await;
    assert_eq!(res.json()["field"], "webhook_secret", "{}", res.text());

    // The audit names fields and secrets, never a value.
    let saved = f.audit(key::MESSAGING_PROVIDER_SAVED).await;
    assert_eq!(saved.len(), 3, "three saves");
    for event in &saved {
        let text = serde_json::to_string(event).unwrap();
        assert!(
            !text.contains(RESEND_KEY) && !text.contains(HOOK_SECRET),
            "{text}"
        );
    }
    let first = saved
        .iter()
        .find(|e| {
            e.metadata.as_ref().unwrap()["provider"] == "resend"
                && e.metadata.as_ref().unwrap()["secrets_changed"] == json!(["api_key"])
        })
        .unwrap();
    assert_eq!(first.metadata.as_ref().unwrap()["channel"], "email");
    wipe(&f.state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_provider_wins_reaches_other_instances_and_removal_falls_back() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(false).await else {
        return;
    };
    let (base, inbox) = stub(StatusCode::ACCEPTED).await;
    // Another instance of the same deployment: its own services and runtime, same database.
    let Some(other) = fx_with(false).await else {
        return;
    };
    assert_eq!(other.state.email_service.provider_name(), Some("log"));

    let res = f
        .put(
            "email",
            webhook_email(&format!("{base}/mail"), Some(HOOK_SECRET)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // This instance at once.
    assert_eq!(f.state.email_service.provider_name(), Some("webhook"));
    // The other one when its poll sees the change.
    assert_eq!(other.state.email_service.provider_name(), Some("log"));
    apply_if_changed(&other.state.messaging_targets()).await;
    assert_eq!(other.state.email_service.provider_name(), Some("webhook"));
    other
        .state
        .email_service
        .send_welcome("person@example.com", None)
        .await
        .unwrap();
    let got = inbox.lock().unwrap().last().unwrap().clone();
    assert_eq!(got.path, "/mail");
    let mail: Value = serde_json::from_slice(&got.body).unwrap();
    assert_eq!(mail["kind"], "welcome");
    assert_eq!(mail["from_email"], "id@example.com");

    // Removing it: the environment's provider again, here and there.
    let res = f.delete("email").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["source"], "environment");
    assert_eq!(f.state.email_service.provider_name(), Some("log"));
    apply_if_changed(&other.state.messaging_targets()).await;
    assert_eq!(other.state.email_service.provider_name(), Some("log"));
    let res = f.delete("email").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(f.audit(key::MESSAGING_PROVIDER_REMOVED).await.len(), 1);

    // A saved SMS provider turns SMS on, even when the environment has it off.
    assert!(!f.state.sms_service.is_enabled());
    let res = f
        .put(
            "sms",
            json!({"provider": "webhook", "settings": {"webhook_url": format!("{base}/sms")}, "secrets": {"webhook_secret": HOOK_SECRET}}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(f.state.sms_service.is_enabled());
    assert_eq!(f.state.sms_service.provider_name(), Some("webhook"));
    wipe(&f.state).await;
    apply(&f.state.messaging_targets()).await.unwrap();
    assert!(!f.state.sms_service.is_enabled());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_provider_whose_secrets_do_not_open_is_not_used() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(false).await else {
        return;
    };
    let res = f
        .put("email", resend("id@example.com", Some(RESEND_KEY)))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The blob of another row: it does not open here.
    let moved = lullaby_common::SecretBox::parse(crate::test_support::TEST_SECRET_KEYS)
        .unwrap()
        .encrypt(r#"{"api_key":"x"}"#, "messaging_secrets:sms:default")
        .unwrap();
    sqlx::query("UPDATE messaging_providers SET secrets = $1 WHERE channel = 'email'")
        .bind(&moved)
        .execute(&pool().await)
        .await
        .unwrap();
    apply(&f.state.messaging_targets()).await.unwrap();
    assert_eq!(f.state.email_service.provider_name(), Some("log"));
    let view = f.get().await.json();
    assert_eq!(view["email"]["source"], "environment");
    assert!(view["email"]["load_error"]
        .as_str()
        .unwrap()
        .contains("master keys"));
    assert_eq!(view["email"]["saved"]["provider"], "resend");
    wipe(&f.state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_send_goes_through_the_provider_in_use_is_recorded_and_limited() {
    let _guard = LOCK.lock().await;
    let Some(f) = fx_with(false).await else {
        return;
    };
    let (base, inbox) = stub(StatusCode::NO_CONTENT).await;
    let res = f
        .put(
            "email",
            webhook_email(&format!("{base}/mail"), Some(HOOK_SECRET)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = f.test_send("email", "not-an-address").await;
    assert_eq!(res.json()["error"], "invalid_test_recipient");
    let res = f.test_send("email", "admin@example.com").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({"ok": true, "provider": "webhook"}));
    let mail: Value = serde_json::from_slice(&inbox.lock().unwrap().last().unwrap().body).unwrap();
    assert_eq!(mail["kind"], "test");
    assert_eq!(mail["to"], "admin@example.com");

    // A provider that refuses: the answer and the status line say how, without the address.
    let (refusing, _) = stub(StatusCode::UNPROCESSABLE_ENTITY).await;
    let res = f
        .put(
            "email",
            webhook_email(&format!("{refusing}/mail"), Some(HOOK_SECRET)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f.test_send("email", "admin@example.com").await;
    let answer = res.json();
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["error_class"], "rejected");
    assert!(!res.text().contains("admin@example.com"));
    // The outcome is written off the request path.
    let mut status = Value::Null;
    for _ in 0..50 {
        status = f.get().await.json()["email"]["status"].clone();
        if !status["last_failure_at"].is_null() && !status["last_success_at"].is_null() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(status["provider"], "webhook", "{status}");
    assert_eq!(status["last_error_class"], "rejected", "{status}");
    assert!(!status["last_success_at"].is_null(), "{status}");

    // SMS: an E.164 number only, then through the SMS provider.
    let res = f.test_send("sms", "4155550100").await;
    assert_eq!(res.json()["error"], "invalid_test_recipient");
    let res = f
        .put(
            "sms",
            json!({"provider": "webhook", "settings": {"webhook_url": format!("{base}/sms")}, "secrets": {"webhook_secret": HOOK_SECRET}}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f.test_send("sms", "+14155550100").await;
    assert_eq!(res.json(), json!({"ok": true, "provider": "webhook"}));
    let sms: Value = serde_json::from_slice(&inbox.lock().unwrap().last().unwrap().body).unwrap();
    assert_eq!(sms["purpose"], "test");
    assert_eq!(sms["code"], "");

    // Five test sends an hour per administrator, then 429 (three went out above; the two with a
    // bad address were refused before counting).
    for _ in 0..2 {
        let res = f.test_send("sms", "+14155550100").await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    let res = f.test_send("sms", "+14155550100").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());

    // Audited without the address or number.
    let tests = f.audit(key::MESSAGING_TEST_SENT).await;
    assert_eq!(tests.len(), 5);
    for event in &tests {
        let text = serde_json::to_string(event).unwrap();
        assert!(
            !text.contains("admin@example.com") && !text.contains("4155550100"),
            "{text}"
        );
    }
    wipe(&f.state).await;
    apply(&f.state.messaging_targets()).await.unwrap();
}
