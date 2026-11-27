//! An app's display addresses (logo, privacy policy, terms, home page) end to end: refused when
//! saved through dynamic registration or the console's client API unless a page may link to or
//! load them, and left out when served even if a bad one is already in the database.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use lullaby_common::config::DeploymentName;
use lullaby_common::{OAuthClient, UserRole};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::user_with_token;
use crate::test_http::{get, get_auth, own_ip};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

/// The production deployment's own origin in these tests.
const PROD_ORIGIN: &str = "https://id.example.invalid";

struct Env {
    state: AppState,
    app: Router,
    token: String,
}

impl Env {
    /// An admin request from an address of its own (these tests send more than one bucket holds).
    async fn send(&self, method: Method, uri: &str, body: &Value) -> TestResponse {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-real-ip", own_ip())
            .body(Body::from(body.to_string()))
            .expect("valid request");
        send(&self.app, req).await
    }
}

/// A console admin on a production deployment (`production`) or a development one.
async fn env(production: bool) -> Option<Env> {
    test_database_url()?;
    let state = test_state_with(|c| {
        if production {
            c.deployment.name = Some(DeploymentName::Production);
            c.email.base_url = PROD_ORIGIN.to_string();
        }
    })
    .await;
    let app = app_for(state.clone()).await;
    let (_, token) = user_with_token(&state, UserRole::Admin).await;
    Some(Env { state, app, token })
}

/// Addresses no deployment accepts for a link or an image, with why.
fn hostile() -> Vec<(String, &'static str)> {
    vec![
        ("javascript:alert(document.cookie)".into(), "javascript"),
        ("JaVaScRiPt:alert(1)".into(), "javascript, mixed case"),
        ("data:text/html,<script>alert(1)</script>".into(), "data"),
        ("//evil.example/privacy".into(), "scheme-relative"),
        (
            "https://user:pass@app.example.invalid/privacy".into(),
            "credentials",
        ),
        ("https://app.example.invalid/pri vacy".into(), "whitespace"),
        (
            "https://app.example.invalid/x\ny".into(),
            "control character",
        ),
        ("http://evil.example/privacy".into(), "plain http elsewhere"),
        (
            format!("https://app.example.invalid/{}", "x".repeat(2100)),
            "too long",
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_refuses_an_unsafe_display_uri_as_invalid_client_metadata() {
    let Some(env) = env(true).await else { return };
    let mut bad = hostile();
    bad.push((
        "http://localhost:3000/privacy".into(),
        "loopback http on production",
    ));
    for field in ["logo_uri", "policy_uri", "tos_uri", "client_uri"] {
        for (value, why) in &bad {
            let name = format!("dcr-refused-{}", Uuid::new_v4());
            let mut body = json!({
                "client_name": name,
                "redirect_uris": ["https://app.example.invalid/cb"],
            });
            body[field] = json!(value);
            let res = env.send(Method::POST, "/clients/register", &body).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{field} {why}: {}",
                res.text()
            );
            let body = res.json();
            assert_eq!(body["error"], "invalid_client_metadata", "{field} {why}");
            assert!(
                body["error_description"]
                    .as_str()
                    .is_some_and(|d| d.contains(field)),
                "{field} {why}: {body}"
            );
            let stored = env.state.storage.clients().list().await.unwrap();
            assert!(
                stored.iter().all(|c| c.name != name),
                "{field} {why}: nothing is registered"
            );
        }
    }

    // https addresses are taken, trimmed; blank ones are none.
    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({
                "client_name": "DCR fine",
                "redirect_uris": ["https://app.example.invalid/cb"],
                "logo_uri": " https://app.example.invalid/logo.png ",
                "policy_uri": "https://app.example.invalid/privacy",
                "tos_uri": "",
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let body = res.json();
    assert_eq!(body["logo_uri"], "https://app.example.invalid/logo.png");
    assert!(body.get("tos_uri").is_none());
    let id = body["client_id"].as_str().unwrap().to_string();
    let client = env.state.storage.clients().get(&id).await.unwrap().unwrap();
    assert_eq!(
        client.privacy_policy_url.as_deref(),
        Some("https://app.example.invalid/privacy")
    );
    assert_eq!(client.terms_url, None);
    env.state.storage.clients().delete(&id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_development_deployment_also_takes_loopback_http() {
    let Some(env) = env(false).await else { return };
    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({
                "client_name": "DCR local",
                "redirect_uris": ["http://localhost:3000/cb"],
                "logo_uri": "http://localhost:3000/logo.png",
                "policy_uri": "http://127.0.0.1:3000/privacy",
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["client_id"].as_str().unwrap().to_string();
    // Still not javascript:, and not http off loopback.
    for value in ["javascript:alert(1)", "http://evil.example/logo.png"] {
        let res = env
            .send(
                Method::POST,
                "/clients/register",
                &json!({ "client_name": "DCR local bad", "logo_uri": value }),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(res.json()["error"], "invalid_client_metadata");
    }
    env.state.storage.clients().delete(&id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_api_refuses_an_unsafe_link_or_logo_on_create_and_update() {
    let Some(env) = env(true).await else { return };
    let mut bad = hostile();
    bad.push((
        "http://localhost:3000/privacy".into(),
        "loopback http on production",
    ));
    let id = format!("url-test-{}", Uuid::new_v4().simple());
    let base = json!({
        "name": "URL test",
        "redirect_uris": ["https://app.example.invalid/cb"],
        "scopes": ["openid"],
    });
    for field in ["logo_url", "privacy_policy_url", "terms_url"] {
        for (value, why) in &bad {
            let mut body = base.clone();
            body["client_id"] = json!(id);
            body[field] = json!(value);
            let res = env.send(Method::POST, "/clients", &body).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "create {field} {why}: {}",
                res.text()
            );
            assert!(res.text().contains(field), "{field} {why}: {}", res.text());
        }
    }
    assert!(
        env.state
            .storage
            .clients()
            .get(&id)
            .await
            .unwrap()
            .is_none(),
        "no refused create was stored"
    );

    let mut body = base.clone();
    body["client_id"] = json!(id);
    body["logo_url"] = json!("https://app.example.invalid/logo.png");
    body["privacy_policy_url"] = json!(format!("{PROD_ORIGIN}/legal/privacy"));
    let res = env.send(Method::POST, "/clients", &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json()["privacy_policy_url"],
        json!(format!("{PROD_ORIGIN}/legal/privacy")),
        "the deployment's own origin is fine"
    );

    let uri = format!("/clients/{id}");
    for field in ["logo_url", "privacy_policy_url", "terms_url"] {
        for (value, why) in &bad {
            let mut body = base.clone();
            body[field] = json!(value);
            let res = env.send(Method::PUT, &uri, &body).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "update {field} {why}: {}",
                res.text()
            );
        }
    }
    let client = env.state.storage.clients().get(&id).await.unwrap().unwrap();
    assert_eq!(
        client.logo_url.as_deref(),
        Some("https://app.example.invalid/logo.png"),
        "a refused update changes nothing"
    );
    env.state.storage.clients().delete(&id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_address_already_stored_is_never_served() {
    let Some(env) = env(true).await else { return };
    let id = format!("url-stored-{}", Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        id.clone(),
        "Stored bad".to_string(),
        vec!["https://app.example.invalid/cb".to_string()],
        vec!["openid".to_string()],
    );
    client.terms_url = Some("https://app.example.invalid/terms".to_string());
    env.state.storage.clients().upsert(&client).await.unwrap();

    // Written around the API, as a row saved before the check would be.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE oauth_clients SET logo_url = 'data:image/svg+xml,<svg onload=alert(1)>', \
         privacy_policy_url = 'javascript:alert(document.cookie)', \
         favicon_url = '//evil.example/favicon.ico' WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO client_branding (client_id, settings) VALUES ($1, $2::jsonb) \
         ON CONFLICT (client_id) DO UPDATE SET settings = EXCLUDED.settings",
    )
    .bind(&id)
    .bind(
        json!({
            "support_url": "javascript:alert(2)",
            "background_image_url": "http://evil.example/bg.png",
            "logo_dark_url": "https://cdn.example.invalid/dark.png",
        })
        .to_string(),
    )
    .execute(&pool)
    .await
    .unwrap();

    let res = get(&env.app, &format!("/clients/{id}/branding")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["logo_url"], Value::Null);
    assert_eq!(body["favicon_url"], Value::Null);
    assert_eq!(body["privacy_policy_url"], Value::Null);
    assert_eq!(body["terms_url"], "https://app.example.invalid/terms");
    let brand = &body["brand"];
    for field in [
        "logo_url",
        "icon_url",
        "privacy_url",
        "support_url",
        "background_image_url",
    ] {
        assert!(brand.get(field).is_none(), "brand.{field}: {brand}");
    }
    assert_eq!(
        brand["logo_dark_url"],
        "https://cdn.example.invalid/dark.png"
    );
    assert_eq!(brand["terms_url"], "https://app.example.invalid/terms");
    let text = res.text();
    for leak in ["javascript:", "data:", "evil.example"] {
        assert!(!text.contains(leak), "{leak} served: {text}");
    }

    let res = get(&env.app, &format!("/branding?client_id={id}")).await;
    assert_eq!(res.status, StatusCode::OK);
    for leak in ["javascript:", "data:", "evil.example"] {
        assert!(!res.text().contains(leak), "{leak} served by /branding");
    }

    // The console's view of the client leaves them out as well.
    let res = get_auth(&env.app, &format!("/clients/{id}"), &env.token).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["logo_url"], Value::Null);
    assert_eq!(res.json()["privacy_policy_url"], Value::Null);
    assert_eq!(res.json()["terms_url"], "https://app.example.invalid/terms");

    let _ = sqlx::query("DELETE FROM client_branding WHERE client_id = $1")
        .bind(&id)
        .execute(&pool)
        .await;
    env.state.storage.clients().delete(&id).await.unwrap();
}
