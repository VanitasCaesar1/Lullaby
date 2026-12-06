//! Test mode on the SMS path (`[test_mode]` phone patterns, site/content/docs/operations/test-mode.mdx): a
//! matching number signs in and signs up with the fixed code, and no provider is ever asked to send
//! or check it; any other number still goes to the provider. DB- and Redis-backed: skipped
//! without `LULLABY_TEST_DATABASE_URL` or a Redis.

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::routing::any;
use axum::Router;
use serde_json::json;
use uuid::Uuid;

use crate::test_support::{
    app_for, request_json_with, test_database_url, test_redis, test_state_with_cache,
};

const CODE: &str = "424242";
const SECRET: &str = "a-test-signing-secret-of-32-bytes!!";

type Calls = Arc<Mutex<Vec<String>>>;

/// A provider on 127.0.0.1 that records every request it gets (path and body) and answers 200.
async fn provider() -> (String, Calls) {
    let calls: Calls = Arc::default();
    let app = Router::new()
        .fallback(any(
            move |State(calls): State<Calls>, uri: Uri, body: Bytes| async move {
                calls
                    .lock()
                    .unwrap()
                    .push(format!("{uri} {}", String::from_utf8_lossy(&body)));
                StatusCode::OK
            },
        ))
        .with_state(Arc::clone(&calls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, calls)
}

/// An address of this test's own, so the per-address limit on new accounts is never the shared one.
fn own_ip() -> String {
    let b = Uuid::new_v4().into_bytes();
    format!("10.{}.{}.{}", b[0], b[1], b[2].max(1))
}

/// A number under the test pattern +9100000*, typed with spaces as people do.
fn test_number() -> (String, String) {
    let n = Uuid::new_v4().as_u128() % 100_000;
    (format!("+91 00000 {n:05}"), format!("+9100000{n:05}"))
}

async fn steps(number: &str) -> Vec<String> {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT metadata->>'step', metadata->>'channel' FROM audit_logs WHERE key = 'TestMode.CodeUsed' \
         AND metadata->>'identifier_sha256' = $1 ORDER BY timestamp",
    )
    .bind(lullaby_common::sha256_hex(number))
    .fetch_all(&pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(step, channel)| format!("{channel}:{step}"))
        .collect()
}

/// A webhook provider at `provider`, or Message Central at `mc_base` when given.
async fn app(
    provider: &str,
    mc_base: Option<&str>,
) -> Option<(crate::test_support::TestRedis, Router)> {
    app_and_state(provider, mc_base)
        .await
        .map(|(redis, app, _)| (redis, app))
}

/// [`app`], with its state, for a test that changes an account directly.
async fn app_and_state(
    provider: &str,
    mc_base: Option<&str>,
) -> Option<(crate::test_support::TestRedis, Router, crate::AppState)> {
    test_database_url()?;
    let redis = test_redis().await?;
    let url = provider.to_string();
    let mc = mc_base.map(str::to_string);
    let state = test_state_with_cache(redis.cache.clone(), move |c| {
        c.sms.enabled = true;
        match mc {
            Some(base) => {
                c.sms.provider = Some(lullaby_common::SmsProviderKind::MessageCentral);
                c.sms.message_central.customer_id = "C-TEST".into();
                c.sms.message_central.password = "test-password".into();
                c.sms.message_central.account_country = "91".into();
                c.sms.message_central.api_base = base;
            }
            None => {
                c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
                c.sms.webhook.url = format!("{url}/sms");
                c.sms.webhook.secret = SECRET.into();
            }
        }
        c.test_mode.identifiers = vec!["+9100000*".into(), "*+qa@example.invalid".into()];
        c.test_mode.code = Some(CODE.into());
    })
    .await;
    assert!(
        state.sms_service.is_enabled(),
        "the provider is configured, so skipping it is test mode's doing"
    );
    let app = app_for(state.clone()).await;
    // The caller holds `redis`: its server stops when the test ends.
    Some((redis, app, state))
}

async fn sign_in(app: &Router, typed: &str, ip: &str) -> crate::test_support::TestResponse {
    let res = request_json_with(
        app,
        Method::POST,
        "/otp/send",
        &json!({ "identifier": typed, "client_id": "example-app-dev" }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    request_json_with(
        app,
        Method::POST,
        "/otp/verify",
        &json!({ "identifier": typed, "code": CODE }),
        &[("x-real-ip", ip)],
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_number_signs_up_and_in_with_the_fixed_code_and_the_webhook_is_never_called() {
    let (base, calls) = provider().await;
    let Some((_redis, app)) = app(&base, None).await else {
        return;
    };
    let own = own_ip();
    let ip = own.as_str();
    let (typed, number) = test_number();
    let first = sign_in(&app, &typed, ip).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(first.json()["is_new_user"], true, "{}", first.text());
    let again = sign_in(&app, &number, ip).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(again.json()["is_new_user"], false);
    assert_eq!(
        again.json()["user_id"],
        first.json()["user_id"],
        "one account however typed"
    );
    assert!(
        calls.lock().unwrap().is_empty(),
        "the provider was called: {:?}",
        calls.lock().unwrap()
    );
    assert_eq!(
        steps(&number).await,
        ["sms:send", "sms:verify", "sms:send", "sms:verify"]
    );

    // A wrong code is still wrong.
    let res = request_json_with(
        &app,
        Method::POST,
        "/otp/send",
        &json!({ "identifier": number }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);
    let res = request_json_with(
        &app,
        Method::POST,
        "/otp/verify",
        &json!({ "identifier": number, "code": "000000" }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_code");
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn message_central_is_never_asked_to_send_or_check_a_test_numbers_code() {
    let (base, calls) = provider().await;
    let Some((_redis, app)) = app("", Some(&base)).await else {
        return;
    };
    let own = own_ip();
    let ip = own.as_str();
    let (typed, number) = test_number();
    let res = sign_in(&app, &typed, ip).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(
        calls.lock().unwrap().is_empty(),
        "Message Central was called: {:?}",
        calls.lock().unwrap()
    );
    // The older endpoints share the service, so they skip the provider too.
    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/request",
        &json!({ "phone": number }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let request_id = res.json()["request_id"].as_str().unwrap().to_string();
    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/verify",
        &json!({ "request_id": request_id, "phone": number, "otp": CODE }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn any_other_number_still_goes_to_the_provider() {
    let (base, calls) = provider().await;
    let Some((_redis, app)) = app(&base, None).await else {
        return;
    };
    let own = own_ip();
    let ip = own.as_str();
    let other = format!("+1415{:07}", Uuid::new_v4().as_u128() % 10_000_000);
    let res = request_json_with(
        &app,
        Method::POST,
        "/otp/send",
        &json!({ "identifier": other }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(calls.lock().unwrap().len(), 1, "the provider got the code");
    // The fixed code does not work for it.
    let res = request_json_with(
        &app,
        Method::POST,
        "/otp/verify",
        &json!({ "identifier": other, "code": CODE }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(steps(&other).await.is_empty());
}

/// The audited uses of test mode for `number` since `since`, as `purpose:step` (a reused test
/// database keeps other runs' rows for the same number).
async fn uses(number: &str, since: chrono::DateTime<chrono::Utc>) -> Vec<String> {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT metadata->>'purpose', metadata->>'step' FROM audit_logs WHERE key = 'TestMode.CodeUsed' \
         AND metadata->>'identifier_sha256' = $1 AND timestamp >= $2 ORDER BY timestamp",
    )
    .bind(lullaby_common::sha256_hex(number))
    .bind(since)
    .fetch_all(&pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(purpose, step)| format!("{purpose}:{step}"))
        .collect()
}

/// A test number's step-up code is the fixed code too when the account signs in with that code
/// alone, so an app's step-up and phone-change flows can be tested without a phone: no provider
/// is asked, each use is audited with its purpose, and a wrong code still fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_test_numbers_step_up_code_is_the_fixed_code_and_is_audited() {
    let (base, calls) = provider().await;
    let Some((_redis, app)) = app(&base, None).await else {
        return;
    };
    let since = chrono::Utc::now();
    let own = own_ip();
    let ip = own.as_str();
    let (_, number) = test_number();
    let signed_in = sign_in(&app, &number, ip).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    let bearer = format!(
        "Bearer {}",
        signed_in.json()["access_token"].as_str().unwrap()
    );
    let auth = [("x-real-ip", ip), ("authorization", bearer.as_str())];

    let sent = request_json_with(
        &app,
        Method::POST,
        "/account/step-up/otp",
        &json!({}),
        &auth,
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    assert_eq!(sent.json()["channel"], "sms", "{}", sent.text());
    let request_id = sent.json()["request_id"].as_str().unwrap().to_string();

    let wrong = request_json_with(
        &app,
        Method::POST,
        "/account/step-up",
        &json!({ "purpose": "account_delete", "method": "otp", "request_id": request_id, "otp": "000000" }),
        &auth,
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{}", wrong.text());

    let sent = request_json_with(
        &app,
        Method::POST,
        "/account/step-up/otp",
        &json!({}),
        &auth,
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    let request_id = sent.json()["request_id"].as_str().unwrap().to_string();
    let proved = request_json_with(
        &app,
        Method::POST,
        "/account/step-up",
        &json!({ "purpose": "account_delete", "method": "otp", "request_id": request_id, "otp": CODE }),
        &auth,
    )
    .await;
    assert!(proved.status.is_success(), "{}", proved.text());
    assert!(
        proved.json()["proof_token"].is_string(),
        "{}",
        proved.text()
    );

    assert!(
        calls.lock().unwrap().is_empty(),
        "the provider was called: {:?}",
        calls.lock().unwrap()
    );
    assert_eq!(
        uses(&number, since).await,
        [
            "sign_in:send",
            "sign_in:verify",
            "reauth:send",
            "reauth:send",
            "reauth:verify"
        ]
    );
}

/// Step-up proves that the person holding a session is its owner. For a test number whose
/// account needs more than the code to sign in (here an authenticator app), the step-up code
/// stays real: it goes to the provider, and the fixed code proves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_test_numbers_step_up_code_stays_real_when_the_account_has_a_second_factor() {
    let (base, calls) = provider().await;
    let Some((_redis, app, state)) = app_and_state(&base, None).await else {
        return;
    };
    let since = chrono::Utc::now();
    let own = own_ip();
    let ip = own.as_str();
    let (_, number) = test_number();
    let signed_in = sign_in(&app, &number, ip).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    let user_id: Uuid = signed_in.json()["user_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut user = state.storage.users().get(user_id).await.unwrap().unwrap();
    user.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
    user.totp_enabled = true;
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            user.totp_secret.as_deref(),
            true,
            &user.backup_codes,
        )
        .await
        .unwrap();
    let bearer = format!(
        "Bearer {}",
        signed_in.json()["access_token"].as_str().unwrap()
    );
    let auth = [("x-real-ip", ip), ("authorization", bearer.as_str())];

    let sent = request_json_with(
        &app,
        Method::POST,
        "/account/step-up/otp",
        &json!({}),
        &auth,
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    // One request reached the provider: the real code (the guard is dropped before any message).
    let seen = calls.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "the code went to the provider: {seen:?}");
    let request_id = sent.json()["request_id"].as_str().unwrap().to_string();
    let refused = request_json_with(
        &app,
        Method::POST,
        "/account/step-up",
        &json!({ "purpose": "account_delete", "method": "otp", "request_id": request_id, "otp": CODE }),
        &auth,
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        refused.text()
    );
    assert_eq!(
        uses(&number, since).await,
        ["sign_in:send", "sign_in:verify"]
    );
}
