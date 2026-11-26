//! `developer_middleware` (Wave 4, E2a; design Item 3, "`developer_middleware`"): a bearer that
//! starts `tsk_` is an API key and goes only to the key check, anything else goes only to the org
//! M2M verifier, and neither falls back to the other; the scope, the app, the organization and the
//! token record are all checked at use; the developer buckets are apart from the other buckets.
//!
//! The routes under `/developer/v1/_test/` exist in test builds only. DB-backed: each test returns
//! at once without `TREATO_TEST_DATABASE_URL`.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_auth_core::api_key::{self, NewSecret, SecretKind};
use treato_auth_core::JwtService;
use treato_common::{Organization, UserRole, UserStatus};
use treato_storage::machine_apps::{NewMachineApp, NewMachineCredential};
use treato_storage::org_api_keys::NewOrgApiKey;
use uuid::Uuid;

use crate::middleware::suspension_tests::{make_user, session_token};
use crate::middleware::{bearer_kind, BearerKind};
use crate::ratelimit::AdminRateLimiter;
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

const EVENTS: &str = "/developer/v1/_test/events";
const MEMBERS: &str = "/developer/v1/_test/members";

struct Fx {
    state: AppState,
    app: Router,
    org: Uuid,
    owner: Uuid,
    client_id: String,
    cred_id: String,
    secret: String,
}

async fn fx_with(state: AppState) -> Option<Fx> {
    test_database_url()?;
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Dev {tag}"), format!("dev-{tag}"), owner.id);
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let client_id = api_key::new_machine_client_id();
    state
        .storage
        .machine_apps()
        .create_app(NewMachineApp {
            client_id: &client_id,
            organization_id: org.id,
            name: "feed",
            scopes: &["events:read".to_string()],
            created_by: owner.id,
        })
        .await
        .unwrap();
    let made: NewSecret = api_key::generate(SecretKind::MachineSecret, "dev");
    state
        .storage
        .machine_apps()
        .add_credential(
            org.id,
            &client_id,
            NewMachineCredential {
                id: &made.id,
                secret_hash: made.secret_hash,
                hint: &made.hint,
                created_by: owner.id,
                expires_at: Utc::now() + Duration::days(30),
            },
        )
        .await
        .unwrap();
    Some(Fx {
        state,
        app,
        org: org.id,
        owner: owner.id,
        client_id,
        cred_id: made.id,
        secret: made.value,
    })
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    fx_with(test_state().await).await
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

    /// A live key of the organization; its id and whole value.
    async fn key(&self, scopes: &[&str], days: i64) -> (String, String) {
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
        (made.id, made.value)
    }

    /// An org M2M token of the app, from `/token`.
    async fn m2m_token(&self) -> String {
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            self.client_id,
            urlencoding::encode(&self.secret)
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-real-ip", "10.30.0.1")
            .body(Body::from(body))
            .unwrap();
        let res = send(&self.app, req).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    }

    async fn pool(&self) -> sqlx::PgPool {
        sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap()
    }
}

async fn get(app: &Router, path: &str, bearer: Option<&str>, ip: &str) -> TestResponse {
    let mut b = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("x-real-ip", ip);
    if let Some(bearer) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    send(app, b.body(Body::empty()).unwrap()).await
}

fn unauthorized(res: &TestResponse) -> bool {
    res.status == StatusCode::UNAUTHORIZED
}

#[test]
fn a_bearer_is_a_key_only_by_its_tsk_prefix() {
    assert_eq!(bearer_kind("tsk_dev_abc.def"), BearerKind::ApiKey);
    assert_eq!(bearer_kind("tsk_"), BearerKind::ApiKey);
    assert_eq!(bearer_kind("a.b.c"), BearerKind::Jwt);
    assert_eq!(bearer_kind(""), BearerKind::Jwt);
    // Nothing but the exact lowercase prefix at the start makes a key.
    assert_eq!(bearer_kind("TSK_dev_abc.def"), BearerKind::Jwt);
    assert_eq!(bearer_kind(" tsk_dev_abc.def"), BearerKind::Jwt);
    assert_eq!(bearer_kind("xtsk_dev_abc.def"), BearerKind::Jwt);
    assert_eq!(bearer_kind("tsm_dev_abc.def"), BearerKind::Jwt);
}

#[tokio::test(flavor = "multi_thread")]
async fn tsk_bearer_is_never_tried_as_a_jwt() {
    let Some(f) = fx().await else { return };
    let (_, key) = f.key(&["events:read"], 30).await;
    let ok = get(&f.app, EVENTS, Some(&key), "10.30.1.1").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let body: Value = ok.json();
    assert_eq!(body["organization_id"], json!(f.org.to_string()));
    assert_eq!(body["credential"], json!("api_key"));

    // A valid org M2M token written behind the `tsk_` prefix is not rescued by the JWT check.
    let token = f.m2m_token().await;
    let disguised = format!("tsk_dev_{token}");
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&disguised), "10.30.1.2").await
    ));
    // A key of another marker is refused without a lookup, and never read as a token.
    let (_, live) = {
        let made = api_key::generate(SecretKind::ApiKey, "live");
        (made.id, made.value)
    };
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&live), "10.30.1.3").await
    ));
    // A revoked key stays refused.
    let (id, revoked) = f.key(&["events:read"], 30).await;
    f.state
        .storage
        .org_api_keys()
        .revoke(f.org, &id, f.owner)
        .await
        .unwrap();
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&revoked), "10.30.1.4").await
    ));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn jwt_bearer_is_never_tried_as_a_key() {
    let Some(f) = fx().await else { return };
    let token = f.m2m_token().await;
    let ok = get(&f.app, EVENTS, Some(&token), "10.30.2.1").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let body: Value = ok.json();
    assert_eq!(body["organization_id"], json!(f.org.to_string()));
    assert_eq!(body["credential"], json!("machine_app"));
    assert_eq!(body["client_id"], json!(f.client_id));

    // A valid key with something in front of its prefix is a JWT as far as the route is
    // concerned, and not one.
    let (_, key) = f.key(&["events:read"], 30).await;
    for bearer in [format!(" {key}"), key.to_uppercase(), format!("x{key}")] {
        assert!(
            unauthorized(&get(&f.app, EVENTS, Some(&bearer), "10.30.2.2").await),
            "{bearer}"
        );
    }
    // A user's access token (issuer is not the M2M one) and a machine-secret string are refused.
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (user_token, _) = session_token(&f.state, &user).await;
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&user_token), "10.30.2.3").await
    ));
    let _ = f.state.storage.users().delete(user.id).await;
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&f.secret), "10.30.2.4").await
    ));
    // No header, a non-bearer scheme, and an empty bearer.
    assert!(unauthorized(&get(&f.app, EVENTS, None, "10.30.2.5").await));
    let basic = Request::builder()
        .method(Method::GET)
        .uri(EVENTS)
        .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .header("x-real-ip", "10.30.2.6")
        .body(Body::empty())
        .unwrap();
    assert!(unauthorized(&send(&f.app, basic).await));
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(""), "10.30.2.7").await
    ));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_scope_403() {
    let Some(f) = fx().await else { return };
    // A key with events:read only.
    let (_, key) = f.key(&["events:read"], 30).await;
    assert_eq!(
        get(&f.app, EVENTS, Some(&key), "10.30.3.1").await.status,
        StatusCode::OK
    );
    let res = get(&f.app, MEMBERS, Some(&key), "10.30.3.2").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], json!("insufficient_scope"));

    // The same for the app's token: its scope is events:read.
    let token = f.m2m_token().await;
    assert_eq!(
        get(&f.app, MEMBERS, Some(&token), "10.30.3.3").await.status,
        StatusCode::FORBIDDEN
    );
    // A scope the registry retired since the key was made no longer counts.
    let (_, other) = f.key(&["events:read", "org:members:read"], 30).await;
    assert_eq!(
        get(&f.app, MEMBERS, Some(&other), "10.30.3.4").await.status,
        StatusCode::OK
    );
    let pool = f.pool().await;
    sqlx::query("UPDATE developer_scopes SET retired_at = NOW() WHERE name = 'org:members:read'")
        .execute(&pool)
        .await
        .unwrap();
    let after = get(&f.app, MEMBERS, Some(&other), "10.30.3.5").await;
    sqlx::query("UPDATE developer_scopes SET retired_at = NULL WHERE name = 'org:members:read'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(after.status, StatusCode::FORBIDDEN);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_app_or_suspended_org_401() {
    let Some(f) = fx().await else { return };
    let pool = f.pool().await;
    let token = f.m2m_token().await;
    let (_, key) = f.key(&["events:read"], 30).await;
    assert_eq!(
        get(&f.app, EVENTS, Some(&token), "10.30.4.1").await.status,
        StatusCode::OK
    );

    // A suspended organization refuses both credentials; active again, both work.
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&token), "10.30.4.2").await
    ));
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&key), "10.30.4.3").await
    ));
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        get(&f.app, EVENTS, Some(&token), "10.30.4.4").await.status,
        StatusCode::OK
    );

    // A disabled app: the token it already holds stops working at once.
    f.state
        .storage
        .machine_apps()
        .disable_app(f.org, &f.client_id)
        .await
        .unwrap();
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&token), "10.30.4.5").await
    ));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_credential_or_token_record_refuses_the_token() {
    let Some(f) = fx().await else { return };
    let token = f.m2m_token().await;
    assert_eq!(
        get(&f.app, EVENTS, Some(&token), "10.30.5.1").await.status,
        StatusCode::OK
    );
    // The token's record revoked: refused although the JWT still verifies.
    f.state
        .storage
        .tokens()
        .revoke(&JwtService::hash_refresh_token(&token))
        .await
        .unwrap();
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&token), "10.30.5.2").await
    ));
    // A signed token with no record (never issued by /token) is refused.
    let unrecorded = f
        .state
        .jwt_service
        .create_org_m2m_token(&f.client_id, f.org, &["events:read".to_string()])
        .unwrap();
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&unrecorded), "10.30.5.3").await
    ));
    let _ = &f.cred_id;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_credential_ends_the_tokens_it_minted() {
    // A token row carries no credential id, so revoking one credential used to leave every token
    // the app already held valid until it expired (an hour): a stolen secret kept working.
    let Some(f) = fx().await else { return };
    let token = f.m2m_token().await;
    assert_eq!(
        get(&f.app, EVENTS, Some(&token), "10.30.6.1").await.status,
        StatusCode::OK
    );
    // The app has a second credential, made before the first is revoked.
    let second: NewSecret = api_key::generate(SecretKind::MachineSecret, "dev");
    f.state
        .storage
        .machine_apps()
        .add_credential(
            f.org,
            &f.client_id,
            NewMachineCredential {
                id: &second.id,
                secret_hash: second.secret_hash,
                hint: &second.hint,
                created_by: f.owner,
                expires_at: Utc::now() + Duration::days(30),
            },
        )
        .await
        .unwrap();

    assert!(f
        .state
        .storage
        .machine_apps()
        .revoke_credential(f.org, &f.client_id, &f.cred_id)
        .await
        .unwrap());
    assert!(
        unauthorized(&get(&f.app, EVENTS, Some(&token), "10.30.6.2").await),
        "a token minted before the revocation is refused"
    );

    // Revoking a credential again changes nothing, so a token the remaining credential mints
    // afterwards stays good.
    let body = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}",
        f.client_id,
        urlencoding::encode(&second.value)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-real-ip", "10.30.6.9")
        .body(Body::from(body))
        .unwrap();
    let res = send(&f.app, req).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let fresh = res.json()["access_token"].as_str().unwrap().to_string();
    assert!(!f
        .state
        .storage
        .machine_apps()
        .revoke_credential(f.org, &f.client_id, &f.cred_id)
        .await
        .unwrap());
    assert_eq!(
        get(&f.app, EVENTS, Some(&fresh), "10.30.6.3").await.status,
        StatusCode::OK,
        "the remaining credential's new token works"
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_key_is_refused_and_a_use_is_recorded() {
    let Some(f) = fx().await else { return };
    let (id, key) = f.key(&["events:read"], 30).await;
    assert_eq!(
        get(&f.app, EVENTS, Some(&key), "10.30.6.1").await.status,
        StatusCode::OK
    );
    let listed = f.state.storage.org_api_keys().list(f.org).await.unwrap();
    assert!(listed
        .iter()
        .find(|k| k.id == id)
        .unwrap()
        .last_used_at
        .is_some());
    let pool = f.pool().await;
    sqlx::query("UPDATE org_api_keys SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1")
        .bind(&id)
        .execute(&pool)
        .await
        .ok();
    assert!(unauthorized(
        &get(&f.app, EVENTS, Some(&key), "10.30.6.2").await
    ));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn developer_bucket_apart_from_credential_bucket() {
    if test_database_url().is_none() {
        return;
    }
    let mut state = test_state().await;
    // Two a minute per address and two a minute per credential.
    state.developer_rate_limiter = Arc::new(AdminRateLimiter::named("developer", 2, 60));
    state.developer_credential_rate_limiter =
        Arc::new(AdminRateLimiter::named("developer_cred", 2, 60));
    let Some(f) = fx_with(state).await else {
        return;
    };
    let (_, a) = f.key(&["events:read"], 30).await;
    let (_, b) = f.key(&["events:read"], 30).await;

    // Credential A spends its two; the third is 429 with Retry-After, from fresh addresses.
    for n in 0..2 {
        let res = get(&f.app, EVENTS, Some(&a), &format!("10.31.0.{}", n + 1)).await;
        assert_eq!(res.status, StatusCode::OK);
    }
    let limited = get(&f.app, EVENTS, Some(&a), "10.31.0.9").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.contains_key(header::RETRY_AFTER));
    // Credential B is not touched by A's bucket.
    assert_eq!(
        get(&f.app, EVENTS, Some(&b), "10.31.0.10").await.status,
        StatusCode::OK
    );

    // The address bucket counts before authentication: three requests from one address, with
    // no credential at all, and the third is 429 whoever asks.
    for _ in 0..2 {
        assert!(unauthorized(&get(&f.app, EVENTS, None, "10.31.1.1").await));
    }
    assert_eq!(
        get(&f.app, EVENTS, None, "10.31.1.1").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        get(&f.app, EVENTS, Some(&b), "10.31.1.1").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Neither developer bucket is the one `/internal/api-keys/verify` or the strict 30 a minute
    // use: with both exhausted for this address, those limiters still count from zero.
    assert!(
        f.state
            .api_key_rate_limiter
            .check_shared(&f.state.cache, "apikeys:10.31.1.1")
            .await
    );
    assert!(
        f.state
            .admin_rate_limiter
            .check_shared(&f.state.cache, "10.31.1.1")
            .await
    );
    f.cleanup().await;
}
