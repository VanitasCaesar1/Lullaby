//! `POST /internal/api-keys/verify` (Wave 4, M3b; design Item 3, "Verification"): what the
//! backend learns about a key, that an unknown key and a wrong secret are indistinguishable (T11),
//! that a storage failure is a 503 and never `valid: false`, that the route has its own rate-limit
//! bucket (T25), that registry retirement narrows the answer, and that no log line holds a secret
//! or its digest (T10).
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use serde_json::json;
use treato_auth_core::api_key::{self, NewSecret, SecretKind};
use treato_auth_core::JwtService;
use treato_common::{Organization, UserRole, UserStatus};
use treato_storage::org_api_keys::NewOrgApiKey;
use uuid::Uuid;

use crate::middleware::suspension_tests::{make_user, session_token};
use crate::middleware::{BACKEND_CLIENT_ID, SCOPE_API_KEYS_VERIFY};
use crate::ratelimit::AdminRateLimiter;
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

const SECRET: &str = "test-only-backend-secret-0123456789abcdef";
const VERIFY: &str = "/internal/api-keys/verify";

struct Fx {
    state: AppState,
    app: Router,
    org: Uuid,
    owner: Uuid,
    /// The backend's token (every scope of `treato-backend`).
    token: String,
}

async fn fx_with(state: AppState) -> Option<Fx> {
    test_database_url()?;
    let client = crate::test_http::backend_client(JwtService::hash_refresh_token(SECRET));
    state.storage.clients().upsert(&client).await.unwrap();
    state.jwt_service.add_expected_audience(&client.id);
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Verify {tag}"), format!("ver-{tag}"), owner.id);
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let token = client_token(&app, BACKEND_CLIENT_ID, SECRET, None).await;
    Some(Fx {
        state,
        app,
        org: org.id,
        owner: owner.id,
        token,
    })
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    fx_with(test_state().await).await
}

async fn client_token(app: &Router, client_id: &str, secret: &str, scope: Option<&str>) -> String {
    let mut body =
        format!("grant_type=client_credentials&client_id={client_id}&client_secret={secret}");
    if let Some(scope) = scope {
        body.push_str(&format!(
            "&scope={}",
            scope.replace(' ', "+").replace(':', "%3A")
        ));
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let res = send(app, req).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["access_token"].as_str().unwrap().to_string()
}

impl Fx {
    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org)
            .await;
        let _ = self.state.storage.users().delete(self.owner).await;
    }

    /// A live key of the organization with the given scopes; its whole value.
    async fn key(&self, scopes: &[&str], days: i64) -> NewSecret {
        let made = api_key::generate(SecretKind::ApiKey, "dev");
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        self.state
            .storage
            .org_api_keys()
            .create(NewOrgApiKey {
                id: &made.id,
                organization_id: self.org,
                name: "ci",
                secret_hash: made.secret_hash,
                secret_hint: &made.hint,
                scopes: &scopes,
                created_by: self.owner,
                expires_at: Utc::now() + Duration::days(days),
            })
            .await
            .unwrap();
        made
    }

    async fn verify_as(&self, token: &str, key: &str, ip: &str) -> TestResponse {
        let req = Request::builder()
            .method(Method::POST)
            .uri(VERIFY)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-real-ip", ip)
            .body(Body::from(json!({ "key": key }).to_string()))
            .unwrap();
        send(&self.app, req).await
    }

    async fn verify(&self, key: &str) -> TestResponse {
        self.verify_as(&self.token, key, "10.20.0.1").await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_live_key_verifies_with_its_organization_and_scopes() {
    let Some(f) = fx().await else { return };
    let key = f.key(&["events:read", "org:members:read"], 30).await;
    let res = f.verify(&key.value).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The answer is never cached by an intermediary.
    let cache = res
        .headers
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cache.contains("no-store"), "{cache}");
    let body = res.json();
    assert_eq!(body["valid"], json!(true));
    assert_eq!(body["key_id"], json!(key.id));
    assert_eq!(body["name"], json!("ci"));
    assert_eq!(body["organization_id"], json!(f.org));
    assert_eq!(body["scopes"], json!(["events:read", "org:members:read"]));
    assert!(body["expires_at"].is_string());
    // Nothing else: no hash, no hint, no creator.
    let mut keys: Vec<&String> = body.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "expires_at",
            "key_id",
            "name",
            "organization_id",
            "scopes",
            "valid"
        ]
    );

    // last_used_at moves, at most once a minute.
    let first = f
        .state
        .storage
        .org_api_keys()
        .get(f.org, &key.id)
        .await
        .unwrap()
        .unwrap()
        .last_used_at
        .expect("used");
    let again = f.verify(&key.value).await;
    assert_eq!(again.json()["valid"], json!(true));
    let second = f
        .state
        .storage
        .org_api_keys()
        .get(f.org, &key.id)
        .await
        .unwrap()
        .unwrap()
        .last_used_at
        .unwrap();
    assert_eq!(first, second);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_unknown_equals_wrong_secret() {
    let Some(f) = fx().await else { return };
    let key = f.key(&["events:read"], 30).await;
    let secret = key.value.rsplit_once('.').unwrap().1.to_string();
    let other = api_key::generate(SecretKind::ApiKey, "dev");
    let other_secret = other.value.rsplit_once('.').unwrap().1.to_string();

    let wrong_secret = key.value.replace(&secret, &other_secret);
    let unknown_id = other.value.clone();
    let wrong_marker = key.value.replacen("tsk_dev_", "tsk_live_", 1);

    // An expired key, a revoked key and a key of a suspended organization.
    let expired = f.key(&["events:read"], 30).await;
    let revoked = f.key(&["events:read"], 30).await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE org_api_keys SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(&expired.id)
        .execute(&pool)
        .await
        .unwrap();
    f.state
        .storage
        .org_api_keys()
        .revoke(f.org, &revoked.id, f.owner)
        .await
        .unwrap();
    let suspended_org = {
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(format!("Susp {tag}"), format!("susp-{tag}"), f.owner);
        f.state
            .storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
            .bind(org.id)
            .execute(&pool)
            .await
            .unwrap();
        org.id
    };
    let suspended = api_key::generate(SecretKind::ApiKey, "dev");
    f.state
        .storage
        .org_api_keys()
        .create(NewOrgApiKey {
            id: &suspended.id,
            organization_id: suspended_org,
            name: "s",
            secret_hash: suspended.secret_hash,
            secret_hint: &suspended.hint,
            scopes: &["events:read".to_string()],
            created_by: f.owner,
            expires_at: Utc::now() + Duration::days(1),
        })
        .await
        .unwrap();

    let cases: Vec<(&str, String)> = vec![
        ("wrong secret", wrong_secret),
        ("unknown id", unknown_id),
        ("wrong marker", wrong_marker),
        ("machine secret", key.value.replacen("tsk_", "tsm_", 1)),
        ("garbage", "not-a-key".to_string()),
        ("empty", String::new()),
        ("huge", "tsk_dev_".to_string() + &"a".repeat(5000)),
        ("expired", expired.value.clone()),
        ("revoked", revoked.value.clone()),
        ("suspended organization", suspended.value.clone()),
    ];
    let mut answers = Vec::new();
    for (n, (what, value)) in cases.iter().enumerate() {
        let res = f
            .verify_as(&f.token, value, &format!("10.20.1.{}", n + 1))
            .await;
        assert_eq!(res.status, StatusCode::OK, "{what}: {}", res.text());
        answers.push((what, res.text(), res.headers.len()));
    }
    // One answer for all of them: the same body, byte for byte, and the same headers.
    for (what, body, headers) in &answers {
        assert_eq!(body, &answers[0].1, "{what}");
        assert_eq!(*headers, answers[0].2, "{what}");
    }
    assert_eq!(answers[0].1, json!({"valid": false}).to_string());
    // The good key still verifies.
    assert_eq!(f.verify(&key.value).await.json()["valid"], json!(true));
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(suspended_org)
        .await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_storage_failure_is_503() {
    let Some(f) = fx().await else { return };
    let key = f.key(&["events:read"], 30).await;
    // A state whose database cannot be reached: the handler must answer 503, not `valid: false`.
    let mut broken = f.state.clone();
    broken.storage = Arc::new(
        treato_storage::Storage::connect_lazy(
            "postgres://nobody@127.0.0.1:1/treato_test_unreachable",
            &treato_common::config::DatabaseConfig {
                max_connections: 1,
                acquire_timeout_secs: 1,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let res = crate::handlers::internal_api_keys::verify(
        axum::extract::State(broken),
        Ok(axum::Json(
            serde_json::from_value(json!({ "key": key.value })).unwrap(),
        )),
    )
    .await;
    match res {
        Err(e) => assert_eq!(e.status(), StatusCode::SERVICE_UNAVAILABLE),
        Ok(ok) => panic!("a storage failure answered {}", ok.status()),
    }
    // A key that is not even well-formed never reaches storage: valid false, as for any bad key.
    let mut broken = f.state.clone();
    broken.storage = Arc::new(
        treato_storage::Storage::connect_lazy(
            "postgres://nobody@127.0.0.1:1/treato_test_unreachable",
            &treato_common::config::DatabaseConfig {
                max_connections: 1,
                acquire_timeout_secs: 1,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let res = crate::handlers::internal_api_keys::verify(
        axum::extract::State(broken),
        Ok(axum::Json(
            serde_json::from_value(json!({ "key": "not-a-key" })).unwrap(),
        )),
    )
    .await;
    assert!(res.is_ok());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_bucket_apart_from_step_up() {
    let Some(mut state) = test_database_url()
        .map(|_| ())
        .and(Some(test_state().await))
    else {
        return;
    };
    // Small buckets so the test can exhaust them: verify 3 a minute, the strict bucket 2.
    state.api_key_rate_limiter = Arc::new(AdminRateLimiter::named("apikeys", 3, 60));
    state.admin_rate_limiter = Arc::new(AdminRateLimiter::new(2, 60));
    let Some(f) = fx_with(state).await else {
        return;
    };
    let key = f.key(&["events:read"], 30).await;
    let step_up = |ip: &'static str| {
        let (app, token) = (f.app.clone(), f.token.clone());
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/internal/step-up/consume")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-real-ip", ip)
                .body(Body::from("{}"))
                .unwrap();
            send(&app, req).await
        }
    };

    // Exhaust the verify bucket from one address.
    for _ in 0..3 {
        assert_eq!(
            f.verify_as(&f.token, &key.value, "10.21.0.1").await.status,
            StatusCode::OK
        );
    }
    let res = f.verify_as(&f.token, &key.value, "10.21.0.1").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    // The step-up route from the same address is not refused for it.
    let res = step_up("10.21.0.1").await;
    assert_ne!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    // Another address is not affected.
    assert_eq!(
        f.verify_as(&f.token, &key.value, "10.21.0.2").await.status,
        StatusCode::OK
    );

    // And the other way round: the strict bucket spent does not refuse verification.
    for _ in 0..2 {
        assert_ne!(
            step_up("10.21.1.1").await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        step_up("10.21.1.1").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        f.verify_as(&f.token, &key.value, "10.21.1.1").await.status,
        StatusCode::OK
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_intersects_with_non_retired_scopes() {
    let Some(f) = fx().await else { return };
    let scope = format!("test:m3b_{}", &Uuid::new_v4().simple().to_string()[..8]);
    f.state
        .storage
        .developer_scopes()
        .create(&scope, "", f.owner)
        .await
        .unwrap();
    let key = f.key(&["events:read", scope.as_str()], 30).await;
    let res = f.verify(&key.value).await;
    assert_eq!(res.json()["scopes"], json!(["events:read", scope]));
    f.state
        .storage
        .developer_scopes()
        .update(&scope, None, Some(true))
        .await
        .unwrap();
    // The stored key is not rewritten; the answer leaves the retired scope out.
    let res = f.verify(&key.value).await;
    assert_eq!(res.json()["valid"], json!(true));
    assert_eq!(
        res.json()["scopes"],
        json!(["events:read"]),
        "{}",
        res.text()
    );
    let stored = f
        .state
        .storage
        .org_api_keys()
        .get(f.org, &key.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.scopes, vec!["events:read".to_string(), scope]);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_verify_scope_reaches_the_route() {
    let Some(f) = fx().await else { return };
    let key = f.key(&["events:read"], 30).await;
    // The seeded backend client holds the scope, and its token works.
    let client = crate::test_http::backend_client(JwtService::hash_refresh_token(SECRET));
    assert!(client.scopes.iter().any(|s| s == SCOPE_API_KEYS_VERIFY));
    assert_eq!(f.verify(&key.value).await.json()["valid"], json!(true));
    // A token of the same client narrowed to another scope does not.
    let narrow = client_token(&f.app, BACKEND_CLIENT_ID, SECRET, Some("internal:read")).await;
    assert_eq!(
        f.verify_as(&narrow, &key.value, "10.22.0.1").await.status,
        StatusCode::UNAUTHORIZED
    );
    // No token, a user's token and a garbage token.
    let req = Request::builder()
        .method(Method::POST)
        .uri(VERIFY)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"key": key.value}).to_string()))
        .unwrap();
    assert_eq!(send(&f.app, req).await.status, StatusCode::UNAUTHORIZED);
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (user_token, _) = session_token(&f.state, &user).await;
    assert_eq!(
        f.verify_as(&user_token, &key.value, "10.22.0.2")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.verify_as("garbage", &key.value, "10.22.0.3").await.status,
        StatusCode::UNAUTHORIZED
    );
    // The key itself is no credential for the route.
    assert_eq!(
        f.verify_as(&key.value, &key.value, "10.22.0.4")
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let _ = f.state.storage.users().delete(user.id).await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_body_is_json_with_one_key_and_nothing_else_is_taken() {
    let Some(f) = fx().await else { return };
    let key = f.key(&["events:read"], 30).await;
    for (what, body) in [
        ("no key", json!({})),
        ("extra field", json!({"key": key.value, "org": f.org})),
        ("number", json!({"key": 5})),
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(VERIFY)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", f.token))
            .header("x-real-ip", "10.23.0.1")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = send(&f.app, req).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{what}: {}",
            res.text()
        );
        assert!(!res.text().contains(&key.value));
    }
    // A key in the URL is never read: the route has no path parameter and no query.
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("{VERIFY}?key={}", key.value))
        .header(header::AUTHORIZATION, format!("Bearer {}", f.token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&f.app, req).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    f.cleanup().await;
}

/// A `tracing` writer that keeps everything written to it.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// A current-thread runtime, so the thread-local log capture sees the whole request.
#[tokio::test(flavor = "current_thread")]
async fn no_log_line_holds_a_secret_or_its_digest() {
    let Some(f) = fx().await else { return };
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _logs = tracing::subscriber::set_default(subscriber);

    // Create: through the organization route, as the organization's owner with a proof.
    let owner_user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    f.state
        .storage
        .organizations()
        .add_member(&treato_common::OrganizationMember::new(
            f.org,
            owner_user.id,
            treato_common::MemberRole::Owner,
        ))
        .await
        .unwrap();
    let (owner_token, owner_session) = session_token(&f.state, &owner_user).await;
    let proof = crate::test_support::mint_step_up_proof(
        &f.state,
        owner_user.id,
        owner_session,
        "org_credential_create",
        Some("totp"),
        None,
    )
    .await;
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/organizations/{}/api-keys", f.org))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {owner_token}"))
        .header("x-treato-step-up", proof)
        .body(Body::from(
            json!({"name": "ci", "scopes": ["events:read"]}).to_string(),
        ))
        .unwrap();
    let created = send(&f.app, req).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let made = created.json()["key"].as_str().unwrap().to_string();
    let made_secret = made.rsplit_once('.').unwrap().1.to_string();
    let made_digest = hex::encode(
        api_key::parse(SecretKind::ApiKey, "dev", &made)
            .unwrap()
            .secret_hash,
    );
    let _ = f.state.storage.users().delete(owner_user.id).await;

    let key = f.key(&["events:read"], 30).await;
    let secret = key.value.rsplit_once('.').unwrap().1.to_string();
    let digest = hex::encode(key.secret_hash);
    let wrong = api_key::generate(SecretKind::ApiKey, "dev");
    let wrong_secret = wrong.value.rsplit_once('.').unwrap().1.to_string();
    let bad = key.value.replace(&secret, &wrong_secret);
    // Verify: success, wrong secret, unknown id, garbage.
    for value in [&key.value, &bad, &wrong.value, &"junk".to_string()] {
        f.verify(value).await;
    }
    let logged = String::from_utf8_lossy(&captured.0.lock().expect("lock")).into_owned();
    for needle in [
        key.value.as_str(),
        secret.as_str(),
        digest.as_str(),
        wrong.value.as_str(),
        wrong_secret.as_str(),
        hex::encode(wrong.secret_hash).as_str(),
        made.as_str(),
        made_secret.as_str(),
        made_digest.as_str(),
    ] {
        assert!(!logged.contains(needle), "{needle} was logged");
    }
    f.cleanup().await;
}
