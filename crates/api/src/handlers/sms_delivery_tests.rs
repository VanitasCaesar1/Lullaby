//! Phone codes over a delivery provider (`[sms] provider = "webhook"`): the service makes the
//! code, the gateway receives it in a signed POST, and the code signs the person in once.
//! DB- and Redis-backed: skipped without `LULLABY_TEST_DATABASE_URL` or a Redis.

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::test_support::{
    app_for, request_json_with, test_database_url, test_redis, test_state_with_cache,
};

pub(super) type Inbox = Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>;

/// A gateway on 127.0.0.1 that records each POST and answers `status`.
pub(super) async fn gateway(status: StatusCode) -> (String, Inbox) {
    let inbox: Inbox = Arc::default();
    let app = Router::new()
        .route(
            "/sms",
            post(
                move |State(inbox): State<Inbox>, headers: HeaderMap, body: Bytes| async move {
                    inbox.lock().unwrap().push((headers, body.to_vec()));
                    status
                },
            ),
        )
        .with_state(Arc::clone(&inbox));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/sms", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, inbox)
}

pub(super) const SECRET: &str = "a-test-signing-secret-of-32-bytes!!";

/// An address of this test's own: the per-address limit on new accounts is shared by every test
/// that sends none.
fn own_ip() -> String {
    let b = Uuid::new_v4().into_bytes();
    format!("10.{}.{}.{}", b[0], b[1], b[2].max(1))
}

fn phone() -> String {
    format!("+1415{:07}", Uuid::new_v4().as_u128() % 10_000_000)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_the_gateway_delivered_signs_in_once() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = test_redis().await else {
        return;
    };
    let (url, inbox) = gateway(StatusCode::OK).await;
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.branding.product_name = "Acme ID".into();
        c.sms.enabled = true;
        c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
        c.sms.webhook.url = url;
        c.sms.webhook.secret = SECRET.into();
    })
    .await;
    let app = app_for(state.clone()).await;
    let phone = phone();
    let own = own_ip();
    let ip = own.as_str();

    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/request",
        &json!({ "phone": phone }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let request_id = res.json()["request_id"].as_str().unwrap().to_string();

    let (headers, body) = inbox.lock().unwrap()[0].clone();
    let sent: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sent["type"], "sms");
    assert_eq!(sent["to"], phone.as_str());
    assert_eq!(sent["purpose"], "register");
    let code = sent["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 6);
    assert!(sent["body"].as_str().unwrap().contains(&code));
    assert!(sent["body"].as_str().unwrap().contains("Acme ID"));
    let id = headers["webhook-id"].to_str().unwrap();
    let ts: i64 = headers["webhook-timestamp"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sig = headers["webhook-signature"].to_str().unwrap();
    assert!(lullaby_core::webhook::verify_v1(SECRET, id, ts, &body, sig));

    // The cache holds a hash of the code, never the code.
    let pending = redis
        .cache
        .get(&format!("sms_otp:{request_id}"))
        .await
        .unwrap()
        .unwrap();
    assert!(!pending.contains(&code), "{pending}");

    let wrong = if code == "000000" { "111111" } else { "000000" };
    let verify = |otp: String| json!({ "request_id": request_id, "phone": phone, "otp": otp });
    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/verify",
        &verify(wrong.into()),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/verify",
        &verify(code.clone()),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["access_token"].is_string(), "{}", res.text());

    // Used up.
    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/verify",
        &verify(code),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    if let Ok(Some(user)) = state.storage.users().get_by_phone(&phone).await {
        let _ = state.storage.users().delete(user.id).await;
    }
}

/// A gateway that refuses leaves nothing to verify: the request answers like any other (no
/// enumeration), and the number has no pending code.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_delivery_leaves_no_pending_code() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = test_redis().await else {
        return;
    };
    let (url, inbox) = gateway(StatusCode::BAD_REQUEST).await;
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.sms.enabled = true;
        c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
        c.sms.webhook.url = url;
        c.sms.webhook.secret = SECRET.into();
    })
    .await;
    let app = app_for(state.clone()).await;
    let phone = phone();
    let own = own_ip();
    let ip = own.as_str();
    let res = request_json_with(
        &app,
        Method::POST,
        "/phone/otp/request",
        &json!({ "phone": phone }),
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(inbox.lock().unwrap().len(), 1);
    assert!(state
        .sms_service
        .find_pending_by_phone(&phone)
        .await
        .is_none());
}
