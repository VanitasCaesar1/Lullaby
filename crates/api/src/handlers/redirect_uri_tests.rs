//! Redirect URIs end to end: what dynamic registration (RFC 7591) and the console's client API
//! accept for each kind of client (`lullaby_common::redirect_uri`), and that the authorization
//! endpoint matches a requested URI exactly, except for a native app's loopback port.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use lullaby_common::config::DeploymentName;
use lullaby_common::{OAuthClient, User, UserRole};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::user_with_token;
use crate::test_http::own_ip;
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct Env {
    state: AppState,
    app: Router,
    token: String,
}

impl Env {
    async fn send(&self, method: Method, uri: &str, body: &Value) -> TestResponse {
        self.send_as(&self.token, method, uri, body).await
    }

    async fn send_as(&self, token: &str, method: Method, uri: &str, body: &Value) -> TestResponse {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-real-ip", own_ip())
            .body(Body::from(body.to_string()))
            .expect("valid request");
        send(&self.app, req).await
    }
}

/// A console admin on a production deployment, or a development one.
async fn env(production: bool) -> Option<Env> {
    test_database_url()?;
    let state = test_state_with(|c| {
        if production {
            c.deployment.name = Some(DeploymentName::Production);
            c.email.base_url = "https://id.example.invalid".to_string();
        }
    })
    .await;
    let app = app_for(state.clone()).await;
    let (_, token) = user_with_token(&state, UserRole::Admin).await;
    Some(Env { state, app, token })
}

/// URIs no client may register, with why.
fn never() -> Vec<(&'static str, &'static str)> {
    vec![
        ("javascript:alert(document.cookie)", "javascript"),
        ("data:text/html,<script>alert(1)</script>", "data"),
        ("file:///etc/passwd", "file"),
        ("https://app.example.invalid/cb#frag", "fragment"),
        ("https://*.example.invalid/cb", "wildcard host"),
        ("https://app.example.invalid/cb/*", "wildcard path"),
        ("/callback", "relative"),
        ("https://user:pw@app.example.invalid/cb", "credentials"),
        ("http://app.example.invalid/cb", "plain http elsewhere"),
        ("myapp://callback", "bare private-use scheme"),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_refuses_a_bad_redirect_uri_as_invalid_redirect_uri() {
    let Some(env) = env(true).await else { return };
    for application_type in ["web", "native"] {
        for (uri, why) in never() {
            let name = format!("dcr-redirect-{}", Uuid::new_v4());
            let body = json!({
                "client_name": name,
                "application_type": application_type,
                "redirect_uris": ["https://app.example.invalid/ok", uri],
            });
            let res = env.send(Method::POST, "/clients/register", &body).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{application_type} {why}: {}",
                res.text()
            );
            let body = res.json();
            assert_eq!(body["error"], "invalid_redirect_uri", "{why}");
            assert!(
                body["error_description"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("redirect_uris[1] ")),
                "{why}: {body}"
            );
            let stored = env.state.storage.clients().list().await.unwrap();
            assert!(stored.iter().all(|c| c.name != name), "{why}: not stored");
        }
    }

    // A web app may not register what only an installed app can receive.
    for uri in [
        "com.example.app:/callback",
        "http://127.0.0.1:8080/callback",
    ] {
        let body = json!({ "client_name": "web", "redirect_uris": [uri] });
        let res = env.send(Method::POST, "/clients/register", &body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(res.json()["error"], "invalid_redirect_uri", "{uri}");
    }

    // The authorization-code grant needs somewhere to send the code.
    for body in [
        json!({ "client_name": "none" }),
        json!({ "client_name": "none", "redirect_uris": [] }),
        json!({ "client_name": "none", "grant_types": ["authorization_code", "refresh_token"] }),
    ] {
        let res = env.send(Method::POST, "/clients/register", &body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(res.json()["error"], "invalid_redirect_uri", "{body}");
    }

    let too_many: Vec<String> = (0..51)
        .map(|i| format!("https://app.example.invalid/{i}"))
        .collect();
    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({ "client_name": "many", "redirect_uris": too_many }),
        )
        .await;
    assert_eq!(res.json()["error"], "invalid_redirect_uri");

    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({
                "client_name": "odd",
                "application_type": "desktop",
                "redirect_uris": ["https://app.example.invalid/cb"],
            }),
        )
        .await;
    assert_eq!(res.json()["error"], "invalid_client_metadata");
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_accepts_native_redirects_and_marks_the_client_native() {
    let Some(env) = env(true).await else { return };
    let uris = [
        "com.example.app:/oauth2redirect",
        "http://127.0.0.1/callback",
        "http://[::1]:8080/callback",
        "https://app.example.invalid/universal-link",
    ];
    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({
                "client_name": "Native app",
                "application_type": "native",
                "token_endpoint_auth_method": "none",
                "redirect_uris": uris,
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let body = res.json();
    assert_eq!(body["application_type"], "native");
    assert_eq!(body["redirect_uris"], json!(uris));
    let id = body["client_id"].as_str().unwrap().to_string();
    let stored = env.state.storage.clients().get(&id).await.unwrap().unwrap();
    assert!(stored.native);
    let _ = env.state.storage.clients().delete(&id).await;

    // A public client (no secret) is held to the native rules even without application_type.
    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({
                "client_name": "SPA or CLI",
                "token_endpoint_auth_method": "none",
                "redirect_uris": ["http://127.0.0.1/cb"],
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["application_type"], "web");
    let id = res.json()["client_id"].as_str().unwrap().to_string();
    let _ = env.state.storage.clients().delete(&id).await;

    // A machine client with only client_credentials needs no redirect URI.
    let res = env
        .send(
            Method::POST,
            "/clients/register",
            &json!({ "client_name": "Machine", "grant_types": ["client_credentials"] }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["client_id"].as_str().unwrap().to_string();
    let _ = env.state.storage.clients().delete(&id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_client_api_applies_the_same_rules() {
    let Some(env) = env(true).await else { return };
    let create = |id: &str, client_type: &str, native: bool, uris: Vec<&str>| {
        json!({
            "client_id": id,
            "name": "Redirect test",
            "client_type": client_type,
            "native": native,
            "redirect_uris": uris,
            "scopes": ["openid"],
        })
    };
    for (uri, why) in never() {
        for (client_type, native) in [("confidential", false), ("public", true)] {
            let id = format!("redirect-{}", Uuid::new_v4().simple());
            let res = env
                .send(
                    Method::POST,
                    "/clients",
                    &create(&id, client_type, native, vec![uri]),
                )
                .await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{client_type} {why}: {}",
                res.text()
            );
            assert_eq!(res.json()["error"], "invalid_redirect_uris", "{why}");
            assert!(
                res.json()["message"]
                    .as_str()
                    .is_some_and(|e| e.starts_with("redirect_uris[0] ")),
                "{why}: {}",
                res.text()
            );
            assert!(env
                .state
                .storage
                .clients()
                .get(&id)
                .await
                .unwrap()
                .is_none());
        }
    }

    // A confidential web app: https only on production.
    let id = format!("redirect-{}", Uuid::new_v4().simple());
    for uri in ["com.example.app:/cb", "http://localhost:3000/cb"] {
        let res = env
            .send(
                Method::POST,
                "/clients",
                &create(&id, "confidential", false, vec![uri]),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}: {}", res.text());
    }
    // A public native app: loopback and a reversed-domain scheme are fine.
    let res = env
        .send(
            Method::POST,
            "/clients",
            &create(
                &id,
                "public",
                true,
                vec!["com.example.app:/cb", "http://127.0.0.1/cb"],
            ),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // An update is checked against the client's kind too.
    let uri = format!("/clients/{id}");
    let mut body = json!({
        "name": "Redirect test",
        "redirect_uris": ["myapp://cb"],
        "scopes": ["openid"],
    });
    let res = env.send(Method::PUT, &uri, &body).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    body["redirect_uris"] = json!(["com.example.app:/other"]);
    let res = env.send(Method::PUT, &uri, &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = env.state.storage.clients().delete(&id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_client_may_use_loopback_http_on_development_only() {
    let Some(env) = env(false).await else { return };
    let id = format!("redirect-{}", Uuid::new_v4().simple());
    let res = env
        .send(
            Method::POST,
            "/clients",
            &json!({
                "client_id": id,
                "name": "Local dev",
                "client_type": "confidential",
                "redirect_uris": ["http://localhost:3000/api/auth/callback"],
                "scopes": ["openid"],
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = env.state.storage.clients().delete(&id).await;
}

/// The consent endpoint mints a code only for a registered redirect URI: exact, except a native
/// app's loopback URI with the port the app chose.
#[tokio::test(flavor = "multi_thread")]
async fn authorize_matches_exactly_except_a_native_loopback_port() {
    let Some(env) = env(true).await else { return };
    let client_id = format!("redirect-authz-{}", Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        client_id.clone(),
        "Native".to_string(),
        vec![
            "http://127.0.0.1/callback".to_string(),
            "https://app.example.invalid/callback".to_string(),
        ],
        vec!["openid".to_string()],
    );
    client.native = true;
    env.state.storage.clients().upsert(&client).await.unwrap();
    let user = User::new(
        format!("redirect-{}@example.invalid", Uuid::new_v4()),
        "not-a-real-hash".to_string(),
    );
    env.state.storage.users().create(&user).await.unwrap();
    let bearer = env
        .state
        .jwt_service
        .create_access_token(user.id, &user.email, None)
        .unwrap();

    let consent = |redirect_uri: &str| {
        json!({
            "client_id": client_id,
            "scope": "openid",
            "redirect_uri": redirect_uri,
            "state": "s",
            "response_type": "code",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "consent": "allow",
        })
    };
    for ok in [
        "http://127.0.0.1:51004/callback",
        "http://127.0.0.1/callback",
        "https://app.example.invalid/callback",
    ] {
        let res = env
            .send_as(&bearer, Method::POST, "/authorize/consent", &consent(ok))
            .await;
        assert_eq!(res.status, StatusCode::OK, "{ok}: {}", res.text());
        let to = res.json()["redirect_uri"].as_str().unwrap().to_string();
        assert!(to.starts_with(&format!("{ok}?code=")), "{ok}: {to}");
    }
    for refused in [
        "http://127.0.0.1:51004/callback/evil",
        "http://127.0.0.1:51004/callbackx",
        "http://127.0.0.1:51004/callback?x=1",
        "http://127.0.0.2:51004/callback",
        "http://localhost:51004/callback",
        "https://app.example.invalid/callback/",
        "https://app.example.invalid/callback/../evil",
        "https://app.example.invalid/callback?next=https://evil.example",
        "https://app.example.invalid:8443/callback",
        "https://app.example.invalid.evil.example/callback",
    ] {
        let res = env
            .send_as(
                &bearer,
                Method::POST,
                "/authorize/consent",
                &consent(refused),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{refused}: {}",
            res.text()
        );
        assert!(!res.headers.contains_key(header::LOCATION), "{refused}");
        assert!(
            res.text().contains("redirect_uri"),
            "{refused}: {}",
            res.text()
        );
    }

    // A confidential web client's loopback URI (development only) is matched exactly.
    client.native = false;
    client.client_type = lullaby_common::ClientType::Confidential;
    client.secret_hash = Some("unused".to_string());
    env.state.storage.clients().upsert(&client).await.unwrap();
    let res = env
        .send_as(
            &bearer,
            Method::POST,
            "/authorize/consent",
            &consent("http://127.0.0.1:51004/callback"),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(res.text().contains("redirect_uri"), "{}", res.text());

    let _ = env
        .state
        .storage
        .consent()
        .revoke(user.id, &client_id)
        .await;
    let _ = env.state.storage.users().delete(user.id).await;
    let _ = env.state.storage.clients().delete(&client_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_sets_passwordless_sign_up_and_checked_post_logout_uris() {
    let Some(env) = env(true).await else { return };
    let id = format!("redirect-{}", Uuid::new_v4().simple());
    let mut body = json!({
        "client_id": id,
        "name": "Web",
        "client_type": "confidential",
        "redirect_uris": ["https://app.example.invalid/cb"],
        "scopes": ["openid"],
        "passwordless_sign_up": true,
        "post_logout_redirect_uris": ["javascript:alert(1)"],
    });
    let res = env.send(Method::POST, "/clients", &body).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(
        res.text().contains("post_logout_redirect_uris[0]"),
        "{}",
        res.text()
    );
    body["post_logout_redirect_uris"] = json!(["https://app.example.invalid/"]);
    let res = env.send(Method::POST, "/clients", &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["passwordless_sign_up"], true);
    let stored = env.state.storage.clients().get(&id).await.unwrap().unwrap();
    assert!(stored.passwordless_sign_up);
    assert_eq!(
        stored.post_logout_redirect_uris,
        ["https://app.example.invalid/"]
    );

    // An update that leaves them out keeps them; one that sets them changes them.
    let uri = format!("/clients/{id}");
    let res = env
        .send(
            Method::PUT,
            &uri,
            &json!({ "name": "Web", "redirect_uris": ["https://app.example.invalid/cb"], "scopes": ["openid"] }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["passwordless_sign_up"], true);
    assert_eq!(
        res.json()["post_logout_redirect_uris"],
        json!(["https://app.example.invalid/"])
    );
    let res = env
        .send(
            Method::PUT,
            &uri,
            &json!({ "name": "Web", "redirect_uris": ["https://app.example.invalid/cb"], "scopes": ["openid"],
                     "passwordless_sign_up": false, "post_logout_redirect_uris": [] }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["passwordless_sign_up"], false);
    let _ = env.state.storage.clients().delete(&id).await;
}
