//! Captcha on password reset, recovery and `/identify`, against a local stub of
//! Turnstile's siteverify.
//!
//! DB-backed (the gate reads the one global sign-in-experience row, so each test holds `ROW_LOCK`
//! and puts the row back whatever happens) and, for the S6 tests, Redis-backed. Each returns at
//! once without `LULLABY_TEST_DATABASE_URL`, and the Redis ones also without Redis
//! (`LULLABY_REQUIRE_DB=1` and `LULLABY_REQUIRE_REDIS=1` make a missing one fail). A "client" is one
//! IPv6 /64, so every request has its own rate-limit address while S6 sees one client.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use axum::{extract::State, routing::post, Form, Json as AxumJson, Router};
use lullaby_common::OAuthClient;
use lullaby_core::TurnstileVerifier;
use serde_json::{json, Value};
use uuid::Uuid;

use super::sign_in_experience::tests::ROW_LOCK;
use crate::test_support::{
    app_for, give_redis, request_json_with, test_database_url, test_state_with, TestResponse,
};

type Forms = Arc<Mutex<Vec<HashMap<String, String>>>>;

async fn siteverify(
    State(forms): State<Forms>,
    Form(form): Form<HashMap<String, String>>,
) -> AxumJson<Value> {
    let good = form.get("response").map(String::as_str) == Some("good-token");
    if let Ok(mut forms) = forms.lock() {
        forms.push(form);
    }
    AxumJson(json!({"success": good}))
}

async fn start_stub() -> (String, Forms) {
    let forms = Forms::default();
    let app = Router::new()
        .route("/turnstile/v0/siteverify", post(siteverify))
        .with_state(Arc::clone(&forms));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), forms)
}

fn client(id: &str, redirect: &str) -> OAuthClient {
    OAuthClient::new(
        id.to_string(),
        id.to_string(),
        vec![redirect.to_string()],
        vec![],
    )
    .as_first_party()
}

/// What a scenario runs against.
#[derive(Clone)]
struct Rig {
    app: Router,
    forms: Forms,
    native_id: String,
    spa_id: String,
    /// A /64 nobody else uses.
    net: u16,
    next_host: Arc<std::sync::atomic::AtomicUsize>,
}

impl Rig {
    /// A POST from the next address of this rig's /64.
    async fn post(&self, uri: &str, body: &Value) -> TestResponse {
        let host = self
            .next_host
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ip = format!("2001:db8:{:x}:1::{:x}", self.net, host + 1);
        request_json_with(
            &self.app,
            Method::POST,
            uri,
            body,
            &[("x-real-ip", ip.as_str())],
        )
        .await
    }

    fn turnstile_calls(&self) -> usize {
        self.forms.lock().map(|f| f.len()).unwrap_or(0)
    }
}

/// Runs `scenario` with the captcha provider on or off, a stub verifier and, when `redis`, a real
/// Redis as the cache. Puts the row back and removes the clients whatever the scenario does.
async fn run<F, Fut>(provider_on: bool, redis: bool, scenario: F)
where
    F: FnOnce(Rig) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let (base, forms) = start_stub().await;
    let mut state = test_state_with(|c| c.security.progressive_lockout = true).await;
    state.captcha_verifier = Some(Arc::new(TurnstileVerifier::with_base_url(
        "test-secret",
        &base,
    )));
    let _redis = if redis {
        match give_redis(&mut state).await {
            Some(r) => Some(r),
            None => return,
        }
    } else {
        None
    };
    let original = state.storage.sign_in_experience().get().await.unwrap();
    let mut row = original.clone();
    if provider_on {
        row.captcha.provider = "turnstile".to_string();
        row.captcha.site_key = Some("0x4AAAAAAAsite".to_string());
    } else {
        row.captcha.provider = "none".to_string();
    }
    state
        .storage
        .sign_in_experience()
        .update(&row, None)
        .await
        .unwrap();

    let suffix = Uuid::new_v4().simple().to_string();
    let native_id = format!("risk-native-{suffix}");
    let spa_id = format!("risk-spa-{suffix}");
    state
        .storage
        .clients()
        .upsert(&client(&native_id, "com.example.risk://cb"))
        .await
        .unwrap();
    state
        .storage
        .clients()
        .upsert(&client(&spa_id, "https://spa.example.invalid/cb"))
        .await
        .unwrap();
    let rig = Rig {
        app: app_for(state.clone()).await,
        forms,
        native_id: native_id.clone(),
        spa_id: spa_id.clone(),
        net: (Uuid::new_v4().as_u128() % 0xff00) as u16 + 0x100,
        next_host: Arc::default(),
    };

    let outcome = tokio::spawn(scenario(rig)).await;

    state
        .storage
        .sign_in_experience()
        .update(&original, None)
        .await
        .unwrap();
    state.storage.clients().delete(&native_id).await.unwrap();
    state.storage.clients().delete(&spa_id).await.unwrap();
    outcome.unwrap();
}

fn required() -> Value {
    json!({"error": "captcha_required", "message": "A captcha token is required"})
}

fn failed() -> Value {
    json!({"error": "captcha_failed", "message": "The captcha check failed"})
}

fn email() -> String {
    format!("reset-{}@example.invalid", Uuid::new_v4())
}

fn phone() -> String {
    format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

fn send_body(extra: Value) -> Value {
    let mut body = json!({"attempt_id": Uuid::new_v4().to_string(), "rung": "phone_code"});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().cloned().unwrap_or_default());
    body
}

// ── The three routes that cost something: always gated ──────────────

#[tokio::test(flavor = "multi_thread")]
async fn reset_request_without_token_is_403_when_turnstile_is_on() {
    run(true, false, |rig| async move {
        // /password/reset/request sends an email: no token, no email.
        let res = rig
            .post("/password/reset/request", &json!({"email": email()}))
            .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        // A blank token is no token.
        let res = rig
            .post(
                "/password/reset/request",
                &json!({"email": email(), "captcha_token": "  "}),
            )
            .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        // A rejected token.
        let res = rig
            .post(
                "/password/reset/request",
                &json!({"email": email(), "captcha_token": "bad"}),
            )
            .await;
        assert_eq!((res.status, res.json()), (StatusCode::FORBIDDEN, failed()));
        // A good one is the ordinary answer.
        let res = rig
            .post(
                "/password/reset/request",
                &json!({"email": email(), "captcha_token": "good-token"}),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // /reset-password/initiate sends an SMS.
        let res = rig
            .post("/reset-password/initiate", &json!({"phone": phone()}))
            .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        let res = rig
            .post(
                "/reset-password/initiate",
                &json!({"phone": phone(), "captcha_token": "bad"}),
            )
            .await;
        assert_eq!((res.status, res.json()), (StatusCode::FORBIDDEN, failed()));
        // Past the gate it is the test config's "SMS not configured".
        let res = rig
            .post(
                "/reset-password/initiate",
                &json!({"phone": phone(), "captcha_token": "good-token"}),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );

        // /recovery/send sends an SMS or an email.
        let res = rig.post("/recovery/send", &send_body(json!({}))).await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        let res = rig
            .post(
                "/recovery/send",
                &send_body(json!({"captcha_token": "bad"})),
            )
            .await;
        assert_eq!((res.status, res.json()), (StatusCode::FORBIDDEN, failed()));
        let res = rig
            .post(
                "/recovery/send",
                &send_body(json!({"captcha_token": "good-token"})),
            )
            .await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn native_client_skips_the_gate() {
    run(true, false, |rig| async move {
        let native = json!({"client_id": rig.native_id});
        let res = rig
            .post(
                "/password/reset/request",
                &json!({"email": email(), "client_id": rig.native_id}),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = rig
            .post(
                "/reset-password/initiate",
                &json!({"phone": phone(), "client_id": rig.native_id}),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );
        let res = rig
            .post(
                "/recovery/send",
                &send_body(json!({"client_id": rig.native_id})),
            )
            .await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
        // Turnstile was never asked.
        assert_eq!(rig.turnstile_calls(), 0);
        let _ = native;

        // A first-party web client, or an unknown one, is not exempt.
        for id in [rig.spa_id.as_str(), "no-such-client"] {
            let res = rig
                .post(
                    "/password/reset/request",
                    &json!({"email": email(), "client_id": id}),
                )
                .await;
            assert_eq!(
                (res.status, res.json()),
                (StatusCode::FORBIDDEN, required()),
                "{id}"
            );
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn old_caller_with_no_fields_is_unchanged_while_turnstile_is_off() {
    run(false, true, |rig| async move {
        let res = rig
            .post("/password/reset/request", &json!({"email": email()}))
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = rig
            .post("/reset-password/initiate", &json!({"phone": phone()}))
            .await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );
        let res = rig.post("/recovery/send", &send_body(json!({}))).await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
        let res = rig.post("/identify", &json!({"identifier": email()})).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["status"], "new_user");
        let res = rig
            .post("/recovery/initiate", &json!({"identifier": email()}))
            .await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
        // Many identifiers with no widget to show: delayed, never refused, never a token.
        for _ in 0..35 {
            let res = rig.post("/identify", &json!({"identifier": email()})).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        }
        assert_eq!(rig.turnstile_calls(), 0);
    })
    .await;
}

// ── The two that cost almost nothing: gated when S6 trips ───────────

/// 29 distinct identifiers from one client, then the 30th.
const S6_SOFT: usize = 30;

#[tokio::test(flavor = "multi_thread")]
async fn identify_needs_no_token_until_s6_soft() {
    run(true, true, |rig| async move {
        for n in 1..S6_SOFT {
            let res = rig.post("/identify", &json!({"identifier": email()})).await;
            assert_eq!(res.status, StatusCode::OK, "identifier {n}: {}", res.text());
        }
        assert_eq!(
            rig.turnstile_calls(),
            0,
            "no token was needed below the level"
        );

        // The 30th distinct identifier trips S6: a widget-capable caller must show a token.
        let res = rig.post("/identify", &json!({"identifier": email()})).await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        // A valid token is accepted (and the answer is the ordinary one).
        let res = rig
            .post(
                "/identify",
                &json!({"identifier": email(), "captcha_token": "good-token"}),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        // A rejected one is captcha_failed.
        let res = rig
            .post(
                "/identify",
                &json!({"identifier": email(), "captcha_token": "bad"}),
            )
            .await;
        assert_eq!((res.status, res.json()), (StatusCode::FORBIDDEN, failed()));
        // /identify never answers 429.
        for _ in 0..3 {
            let res = rig.post("/identify", &json!({"identifier": email()})).await;
            assert_ne!(res.status, StatusCode::TOO_MANY_REQUESTS);
        }

        // Another client (another /64) is untouched.
        let other = Rig {
            net: rig.net.wrapping_add(7),
            next_host: Arc::default(),
            ..rig.clone()
        };
        let res = other
            .post("/identify", &json!({"identifier": email()}))
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn identify_s6_soft_without_a_widget_is_a_delay() {
    run(true, true, |rig| async move {
        // A native exempt client cannot show a widget: past S6 soft it is only delayed.
        for n in 1..=(S6_SOFT + 5) {
            let res = rig
                .post(
                    "/identify",
                    &json!({"identifier": email(), "client_id": rig.native_id}),
                )
                .await;
            assert_eq!(res.status, StatusCode::OK, "identifier {n}: {}", res.text());
        }
        assert_eq!(rig.turnstile_calls(), 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_send_needs_token_recovery_initiate_does_not_until_s6() {
    run(true, true, |rig| async move {
        // /recovery/send is always gated; /recovery/initiate is not, below S6.
        let res = rig.post("/recovery/send", &send_body(json!({}))).await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        for n in 1..S6_SOFT {
            let res = rig
                .post("/recovery/initiate", &json!({"identifier": email()}))
                .await;
            assert_eq!(
                res.status,
                StatusCode::ACCEPTED,
                "identifier {n}: {}",
                res.text()
            );
        }
        // The 30th distinct identifier (the count is shared with /identify) needs a token.
        let res = rig
            .post("/recovery/initiate", &json!({"identifier": email()}))
            .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
        let res = rig
            .post(
                "/recovery/initiate",
                &json!({"identifier": email(), "captcha_token": "good-token"}),
            )
            .await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
        // The same client asking /identify is now over the line too.
        let res = rig.post("/identify", &json!({"identifier": email()})).await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, required())
        );
    })
    .await;
}
