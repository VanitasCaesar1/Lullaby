//! Management keys end to end through the real router: created by an Owner's console session,
//! used as `Authorization: Bearer lsa_...` on console routes, held to their scopes, never past
//! the Admin role, never through a gated action their scope does not open, and audited.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use lullaby_common::{User, UserRole};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::user_with_token;
use crate::test_http::own_ip;
use crate::test_support::{
    app_for, send, test_database_url, test_state_with, TestResponse, RAW_REQUEST_HEADER,
};
use crate::AppState;

struct Env {
    state: AppState,
    app: Router,
    owner: User,
    owner_token: String,
}

async fn env(step_up_on: bool) -> Option<Env> {
    test_database_url()?;
    // A deployment holds at most 50 live keys: keys earlier runs left in the shared test database
    // must not use them up (this run's tests are minutes old at most).
    sqlx::query(
        "UPDATE management_keys SET revoked_at = NOW() \
         WHERE revoked_at IS NULL AND created_at < NOW() - INTERVAL '10 minutes'",
    )
    .execute(&pool().await)
    .await
    .unwrap();
    let state = test_state_with(|c| {
        c.security.console_step_up_required = step_up_on;
    })
    .await;
    let app = app_for(state.clone()).await;
    let (owner, owner_token) = user_with_token(&state, UserRole::SuperAdmin).await;
    Some(Env {
        state,
        app,
        owner,
        owner_token,
    })
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

impl Env {
    /// A console request as the Owner's browser session (the test shim turns the bearer into
    /// the session cookie).
    async fn console(&self, method: Method, uri: &str, body: Option<Value>) -> TestResponse {
        self.call(method, uri, &self.owner_token, false, body).await
    }

    /// A request with a management key as the bearer, exactly as sent.
    async fn with_key(
        &self,
        key: &str,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> TestResponse {
        self.call(method, uri, key, true, body).await
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        raw: bool,
        body: Option<Value>,
    ) -> TestResponse {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-real-ip", own_ip());
        if raw {
            b = b.header(RAW_REQUEST_HEADER, "1");
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        }
        .unwrap();
        send(&self.app, req).await
    }

    /// Create a key with `scopes` through the console; its secret and id.
    async fn key(&self, scopes: &[&str]) -> (String, String) {
        let res = self
            .console(
                Method::POST,
                "/admin/management-keys",
                Some(json!({ "name": "deploy pipeline", "scopes": scopes })),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let body = res.json();
        (
            body["key"].as_str().unwrap().to_string(),
            body["management_key"]["id"].as_str().unwrap().to_string(),
        )
    }
}

fn client_body(id: &str) -> Value {
    json!({
        "client_id": id,
        "name": "Managed by script",
        "client_type": "confidential",
        "redirect_uris": ["https://app.example.invalid/cb"],
        "scopes": ["openid"],
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_creates_lists_and_revokes_a_key_and_the_secret_is_shown_once() {
    let Some(env) = env(false).await else { return };
    let (secret, id) = env.key(&["admin:read", "admin:clients"]).await;
    assert!(secret.starts_with("lsa_dev_"), "{secret}");

    let res = env
        .console(Method::GET, "/admin/management-keys", None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let listed = body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == id)
        .cloned()
        .unwrap();
    assert_eq!(listed["status"], "active");
    assert_eq!(listed["scopes"], json!(["admin:read", "admin:clients"]));
    assert!(!res.text().contains(&secret), "the secret is never listed");
    let tail = &secret[secret.len() - 4..];
    assert!(listed["display"].as_str().unwrap().ends_with(tail));
    assert!(body["scopes"].as_array().unwrap().len() >= 7);

    // Refused bodies.
    for bad in [
        json!({ "name": "", "scopes": ["admin:read"] }),
        json!({ "name": "x", "scopes": [] }),
        json!({ "name": "x", "scopes": ["admin:everything"] }),
        json!({ "name": "x", "scopes": ["admin:read"], "expires_in_days": 0 }),
        json!({ "name": "x", "scopes": ["admin:read"], "expires_in_days": 366 }),
    ] {
        let res = env
            .console(Method::POST, "/admin/management-keys", Some(bad.clone()))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
    }

    let res = env.with_key(&secret, Method::GET, "/clients", None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = env
        .console(
            Method::DELETE,
            &format!("/admin/management-keys/{id}"),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = env.with_key(&secret, Method::GET, "/clients", None).await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "a revoked key is refused"
    );
    assert_eq!(res.json()["error"], "invalid_management_key");

    let res = env
        .console(Method::DELETE, "/admin/management-keys/nope", None)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_a_key_takes_a_step_up_proof_and_an_admin_cannot() {
    let Some(env) = env(true).await else { return };
    let res = env
        .console(
            Method::POST,
            "/admin/management-keys",
            Some(json!({ "name": "x", "scopes": ["admin:read"] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.text().contains("step_up_required"), "{}", res.text());

    let (_, admin_token) = user_with_token(&env.state, UserRole::Admin).await;
    let res = env
        .call(
            Method::GET,
            "/admin/management-keys",
            &admin_token,
            false,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "Owner only");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_held_to_its_scopes_and_never_past_admin() {
    let Some(env) = env(false).await else { return };
    let (read, _) = env.key(&["admin:read"]).await;
    let (clients, _) = env.key(&["admin:clients"]).await;
    let (everything, _) = env
        .key(&[
            "admin:read",
            "admin:users",
            "admin:clients",
            "admin:organizations",
            "admin:branding",
            "admin:messaging",
            "admin:settings",
        ])
        .await;

    // Read-only: configuration reads, nothing person-level, no writes.
    assert_eq!(
        env.with_key(&read, Method::GET, "/admin/sign-in-experience", None)
            .await
            .status,
        StatusCode::OK
    );
    for (method, uri, body) in [
        (Method::GET, "/admin/users".to_string(), None),
        (
            Method::POST,
            "/clients".to_string(),
            Some(client_body(&format!("mk-{}", Uuid::new_v4().simple()))),
        ),
    ] {
        let res = env.with_key(&read, method, &uri, body).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.text());
        assert_eq!(res.json()["error"], "insufficient_scope");
    }

    // The clients scope manages applications and nothing else.
    let id = format!("mk-{}", Uuid::new_v4().simple());
    let res = env
        .with_key(&clients, Method::POST, "/clients", Some(client_body(&id)))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["client_secret"].as_str().is_some());
    let res = env
        .with_key(&clients, Method::GET, "/admin/branding", None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // Never: Owner-only routes, the routes that hand out a way into an account, the key
    // routes, and areas no scope covers.
    let (target, _) = user_with_token(&env.state, UserRole::User).await;
    for (method, uri) in [
        (Method::DELETE, format!("/admin/users/{}", target.id)),
        (Method::PUT, format!("/admin/users/{}/role", target.id)),
        (
            Method::POST,
            format!("/admin/users/{}/sign-in-link", target.id),
        ),
        (Method::POST, format!("/admin/impersonate/{}", target.id)),
        (Method::POST, "/admin/signing-keys/rotate".to_string()),
        (Method::GET, "/admin/management-keys".to_string()),
        (Method::POST, "/admin/management-keys".to_string()),
        (Method::GET, "/admin/audit".to_string()),
        (Method::POST, "/admin/secrets/rotate".to_string()),
    ] {
        let res = env
            .with_key(&everything, method.clone(), &uri, Some(json!({})))
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {uri}: {}",
            res.text()
        );
    }

    // An Owner's key acts as an Admin: another console account is out of its reach.
    let (other_admin, _) = user_with_token(&env.state, UserRole::Admin).await;
    let res = env
        .with_key(
            &everything,
            Method::PUT,
            &format!("/admin/users/{}/status", other_admin.id),
            Some(json!({ "status": "suspended", "reason": "Scripted suspension test" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let still = env
        .state
        .storage
        .users()
        .get(other_admin.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still.status, lullaby_common::UserStatus::Active);

    let _ = env.state.storage.clients().delete(&id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn gated_actions_follow_the_documented_table_whatever_the_switch() {
    for step_up_on in [true, false] {
        let Some(env) = env(step_up_on).await else {
            return;
        };
        let (users, _) = if step_up_on {
            // With the guard on, creating a key in the console takes a proof (covered above):
            // make it in the store.
            let secret = lullaby_core::api_key::generate(
                lullaby_core::api_key::SecretKind::ManagementKey,
                env.state.config.deployment.key_marker(),
            );
            env.state
                .storage
                .management_keys()
                .create(lullaby_storage::management_keys::NewManagementKey {
                    id: &secret.id,
                    name: "gated",
                    secret_hash: secret.secret_hash,
                    secret_hint: &secret.hint,
                    scopes: &["admin:users".to_string(), "admin:clients".to_string()],
                    created_by: env.owner.id,
                    expires_at: chrono::Utc::now() + chrono::Duration::days(1),
                })
                .await
                .unwrap();
            (secret.value, secret.id)
        } else {
            env.key(&["admin:users", "admin:clients"]).await
        };

        // Allowed by `admin:clients`: changing an app (console_client_change), with no proof.
        let id = format!("mk-{}", Uuid::new_v4().simple());
        let res = env
            .with_key(&users, Method::POST, "/clients", Some(client_body(&id)))
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let mut update = client_body(&id);
        update["name"] = json!("Renamed by script");
        let res = env
            .with_key(&users, Method::PUT, &format!("/clients/{id}"), Some(update))
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["name"], "Renamed by script");

        // Allowed by `admin:users`: suspending (console_user_ban).
        let (target, _) = user_with_token(&env.state, UserRole::User).await;
        let res = env
            .with_key(
                &users,
                Method::PUT,
                &format!("/admin/users/{}/status", target.id),
                Some(json!({ "status": "suspended", "reason": "Scripted suspension test" })),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // Never through a key: changing someone's email (console_user_contact_change),
        // removing their authenticator (console_mfa_remove).
        for (method, uri, body) in [
            (
                Method::PATCH,
                format!("/admin/users/{}", target.id),
                json!({ "email": format!("moved-{}@example.invalid", Uuid::new_v4()) }),
            ),
            (
                Method::DELETE,
                format!("/admin/users/{}/mfa/totp", target.id),
                json!({}),
            ),
        ] {
            let res = env.with_key(&users, method.clone(), &uri, Some(body)).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{method} {uri} step_up={step_up_on}: {}",
                res.text()
            );
            assert!(
                res.text().contains("management_key_not_allowed"),
                "{method} {uri}: {}",
                res.text()
            );
        }
        let _ = env.state.storage.clients().delete(&id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_stops_with_its_creator_its_expiry_or_a_wrong_secret() {
    let Some(env) = env(false).await else { return };
    let (secret, id) = env.key(&["admin:read"]).await;
    let ok = |res: &TestResponse| res.status == StatusCode::OK;
    assert!(ok(&env
        .with_key(&secret, Method::GET, "/clients", None)
        .await));

    // A wrong secret with the right id, the other deployment's marker, garbage.
    let forged = format!("{}{}", &secret[..secret.len() - 4], "AAAA");
    let live = secret.replacen("lsa_dev_", "lsa_live_", 1);
    for bad in [forged.as_str(), live.as_str(), "lsa_dev_x.y", "lsa_"] {
        let res = env.with_key(bad, Method::GET, "/clients", None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{bad}");
    }
    // Any other bearer is still refused as before.
    let res = env
        .call(Method::GET, "/clients", &env.owner_token, true, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.json()["error"], "console_session_required");

    // The creator loses the console role: the key stops.
    let db = pool().await;
    sqlx::query("UPDATE users SET role = 'user' WHERE id = $1")
        .bind(env.owner.id)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        env.with_key(&secret, Method::GET, "/clients", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    sqlx::query("UPDATE users SET role = 'super_admin' WHERE id = $1")
        .bind(env.owner.id)
        .execute(&db)
        .await
        .unwrap();
    assert!(ok(&env
        .with_key(&secret, Method::GET, "/clients", None)
        .await));

    // Expiry.
    sqlx::query(
        "UPDATE management_keys SET created_at = NOW() - INTERVAL '2 days', \
         expires_at = NOW() - INTERVAL '1 second' WHERE id = $1",
    )
    .bind(&id)
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(
        env.with_key(&secret, Method::GET, "/clients", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_write_through_a_key_is_audited_with_the_key_and_last_use_is_recorded() {
    let Some(env) = env(false).await else { return };
    let (secret, key_id) = env.key(&["admin:clients"]).await;
    let id = format!("mk-{}", Uuid::new_v4().simple());
    let res = env
        .with_key(&secret, Method::POST, "/clients", Some(client_body(&id)))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let db = pool().await;
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT key, metadata FROM audit_logs WHERE metadata->>'management_key_id' = $1",
    )
    .bind(&key_id)
    .fetch_all(&db)
    .await
    .unwrap();
    let keys: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    assert!(keys.contains(&"ManagementKey.Created"), "{keys:?}");
    assert!(keys.contains(&"ManagementKey.Used"), "{keys:?}");
    assert!(
        rows.iter()
            .any(|(k, _)| k != "ManagementKey.Used" && k != "ManagementKey.Created"),
        "the handler's own event names the key: {keys:?}"
    );
    let used = rows
        .iter()
        .find(|(k, _)| k == "ManagementKey.Used")
        .map(|(_, m)| m.clone())
        .unwrap();
    assert_eq!(used["route"], "/clients");
    assert_eq!(used["method"], "POST");
    assert_eq!(used["status"], 200);

    let key = env
        .state
        .storage
        .management_keys()
        .get(&key_id)
        .await
        .unwrap()
        .unwrap();
    assert!(key.last_used_at.is_some());
    let _ = env.state.storage.clients().delete(&id).await;
}
