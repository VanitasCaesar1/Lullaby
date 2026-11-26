//! Organization machine apps at `/token` (Wave 4, M3a; design Item 3, "Token" and "Keeping M2M
//! tokens out of the user API"): the claims of the token, `invalid_client` for every bad
//! credential, the per-(client, address) failure counter, reserved client ids, introspection,
//! and the walk of every registered route with an org M2M token.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use base64::Engine;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_auth_core::api_key::{self, NewSecret, SecretKind};
use treato_auth_core::JwtService;
use treato_common::{ClientType, OAuthClient, Organization, UserRole, UserStatus};
use treato_storage::machine_apps::{NewMachineApp, NewMachineCredential};
use uuid::Uuid;

use crate::middleware::suspension_tests::{make_user, session_token};
use crate::route_policy::RouteClass;
use crate::test_support::{
    app_for, send, test_database_url, test_state, TestResponse, RAW_REQUEST_HEADER, TEST_ORIGIN,
};
use crate::AppState;

const FORM: &str = "application/x-www-form-urlencoded";
const FIXED_UUID: &str = "00000000-0000-4000-8000-000000000001";
const BACKEND_SECRET: &str = "test-only-backend-secret-0123456789abcdef";

struct Fx {
    state: AppState,
    app: Router,
    org: Uuid,
    owner: Uuid,
    client_id: String,
    cred_id: String,
    secret: String,
    orgs: Vec<Uuid>,
    users: Vec<Uuid>,
}

fn encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("M2M {tag}"), format!("m2m-{tag}"), owner.id);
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
            scopes: &["events:read".to_string(), "org:members:read".to_string()],
            created_by: owner.id,
        })
        .await
        .unwrap();
    let (cred_id, secret) = add_credential(&state, org.id, &client_id, owner.id, 30).await;
    Some(Fx {
        state,
        app,
        org: org.id,
        owner: owner.id,
        client_id,
        cred_id,
        secret,
        orgs: vec![org.id],
        users: vec![owner.id],
    })
}

/// A live credential of the app; its id and the whole secret string.
async fn add_credential(
    state: &AppState,
    org: Uuid,
    client_id: &str,
    by: Uuid,
    days: i64,
) -> (String, String) {
    let made: NewSecret = api_key::generate(SecretKind::MachineSecret, "dev");
    state
        .storage
        .machine_apps()
        .add_credential(
            org,
            client_id,
            NewMachineCredential {
                id: &made.id,
                secret_hash: made.secret_hash,
                hint: &made.hint,
                created_by: by,
                expires_at: Utc::now() + Duration::days(days),
            },
        )
        .await
        .unwrap();
    (made.id, made.value)
}

impl Fx {
    async fn cleanup(self) {
        for id in &self.orgs {
            let _ = self
                .state
                .storage
                .organizations()
                .delete_organization(*id)
                .await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }

    async fn token(&self, pairs: &[(&str, &str)], ip: &str) -> TestResponse {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, FORM)
            .header("x-real-ip", ip)
            .body(Body::from(encode(pairs)))
            .unwrap();
        send(&self.app, req).await
    }

    /// `client_credentials` with the app's own id and secret.
    async fn grant(&self, scope: Option<&str>, ip: &str) -> TestResponse {
        let mut pairs = vec![
            ("grant_type", "client_credentials"),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.secret.as_str()),
        ];
        if let Some(scope) = scope {
            pairs.push(("scope", scope));
        }
        self.token(&pairs, ip).await
    }

    async fn access_token(&self) -> String {
        let res = self.grant(None, "10.1.0.1").await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    }
}

fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .expect("base64url payload"),
    )
    .expect("json payload")
}

fn invalid_client(res: &TestResponse) -> bool {
    res.status == StatusCode::UNAUTHORIZED && res.json()["error"] == json!("invalid_client")
}

#[tokio::test(flavor = "multi_thread")]
async fn org_app_gets_m2m_claims() {
    let Some(f) = fx().await else { return };
    let res = f.grant(None, "10.1.0.1").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["token_type"], json!("Bearer"));
    assert_eq!(body["scope"], json!("events:read org:members:read"));
    assert!(body.get("refresh_token").is_none() && body.get("id_token").is_none());
    let token = body["access_token"].as_str().unwrap();

    let issuer = f.state.config.jwt.issuer.trim_end_matches('/').to_string();
    let claims = payload(token);
    assert_eq!(claims["iss"], json!(format!("{issuer}/m2m")));
    assert_eq!(claims["sub"], json!(format!("m2m:{}", f.client_id)));
    assert_eq!(claims["aud"], json!(["treato-api"]));
    assert_eq!(claims["azp"], json!(f.client_id));
    assert_eq!(claims["org_id"], json!(f.org.to_string()));
    assert_eq!(claims["scope"], json!("events:read org:members:read"));
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        f.state.config.jwt.access_token_ttl_secs as i64
    );
    assert!(Uuid::parse_str(claims["jti"].as_str().unwrap()).is_ok());
    for absent in [
        "treato", "sid", "act", "email", "name", "roles", "phone", "amr",
    ] {
        assert!(claims.get(absent).is_none(), "{absent}: {claims}");
    }
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert!(header.kid.is_some());

    // Only the M2M verifier takes it; the service's own verifier does not.
    let verified = f.state.jwt_service.verify_org_m2m_token(token).unwrap();
    assert_eq!(verified.azp, f.client_id);
    assert!(f.state.jwt_service.verify_access_token(token).is_err());

    // The token is on record: nil user, the app's client id, the granted scopes.
    let record = f
        .state
        .storage
        .tokens()
        .get(&JwtService::hash_refresh_token(token))
        .await
        .unwrap()
        .unwrap();
    assert!(record.user_id.is_nil());
    assert_eq!(record.client_id, f.client_id);
    assert_eq!(record.scopes, vec!["events:read", "org:members:read"]);
    assert!(record.is_active());

    // The credential was used (last_used_at moves).
    let cred = f
        .state
        .storage
        .machine_apps()
        .list_credentials(f.org, &f.client_id)
        .await
        .unwrap();
    assert!(cred[0].last_used_at.is_some());

    // HTTP Basic carries the same credentials.
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", f.client_id, f.secret));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/token")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .header("x-real-ip", "10.1.0.2")
        .body(Body::from("grant_type=client_credentials"))
        .unwrap();
    let res = send(&f.app, req).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn requested_scopes_are_a_subset_of_the_apps_and_of_the_registry() {
    let Some(f) = fx().await else { return };
    let res = f.grant(Some("events:read"), "10.1.0.1").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["scope"], json!("events:read"));
    // A scope the app does not hold, even a registered one, is refused.
    let res = f.grant(Some("events:read patients:read"), "10.1.0.1").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["error"], json!("invalid_scope"));
    // Retiring a scope takes it out of what an app is granted, without rewriting the app. The
    // registry is shared by every test, so this one retires a scope of its own.
    let scope = format!("test:m3a_{}", &Uuid::new_v4().simple().to_string()[..8]);
    f.state
        .storage
        .developer_scopes()
        .create(&scope, "", f.owner)
        .await
        .unwrap();
    let client = api_key::new_machine_client_id();
    f.state
        .storage
        .machine_apps()
        .create_app(NewMachineApp {
            client_id: &client,
            organization_id: f.org,
            name: "retiring",
            scopes: &["events:read".to_string(), scope.clone()],
            created_by: f.owner,
        })
        .await
        .unwrap();
    let (_, secret) = add_credential(&f.state, f.org, &client, f.owner, 30).await;
    let mint = |wanted: Option<&'static str>| {
        let (f, client, secret) = (&f, client.clone(), secret.clone());
        async move {
            let mut pairs = vec![
                ("grant_type", "client_credentials"),
                ("client_id", client.as_str()),
                ("client_secret", secret.as_str()),
            ];
            if let Some(w) = wanted {
                pairs.push(("scope", w));
            }
            f.token(&pairs, "10.1.1.1").await
        }
    };
    let res = mint(None).await;
    assert_eq!(res.json()["scope"], json!(format!("events:read {scope}")));
    f.state
        .storage
        .developer_scopes()
        .update(&scope, None, Some(true))
        .await
        .unwrap();
    let res = mint(None).await;
    assert_eq!(res.json()["scope"], json!("events:read"), "{}", res.text());
    let wanted: &'static str = Box::leak(scope.clone().into_boxed_str());
    let res = mint(Some(wanted)).await;
    assert_eq!(res.json()["error"], json!("invalid_scope"));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_app_or_revoked_credential_invalid_client() {
    let Some(f) = fx().await else { return };
    let store = f.state.storage.machine_apps();
    let ok = f.grant(None, "10.2.0.1").await;
    assert_eq!(ok.status, StatusCode::OK);
    // Every way to be refused looks the same: 401 invalid_client with one description.
    let bodies = std::cell::RefCell::new(Vec::<String>::new());
    let refused = |res: TestResponse, what: &str| {
        assert!(
            invalid_client(&res),
            "{what}: {} {}",
            res.status,
            res.text()
        );
        bodies.borrow_mut().push(res.text());
    };

    // Wrong secret, a secret of another shape, no secret, a dev secret presented as live.
    let wrong = api_key::generate(SecretKind::MachineSecret, "dev").value;
    let other_id = f.secret.replacen(
        &f.cred_id,
        &api_key::generate(SecretKind::MachineSecret, "dev").id,
        1,
    );
    let live_marker = f.secret.replacen("tsm_dev_", "tsm_live_", 1);
    for (what, secret) in [
        ("wrong secret", wrong.as_str()),
        ("unknown credential id", other_id.as_str()),
        ("wrong marker", live_marker.as_str()),
        ("garbage", "not-a-secret"),
        (
            "an API key",
            "tsk_dev_aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        ("empty", ""),
    ] {
        let res = f
            .token(
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", &f.client_id),
                    ("client_secret", secret),
                ],
                &format!("10.2.1.{}", bodies.borrow().len() + 1),
            )
            .await;
        refused(res, what);
    }
    // The right secret with another app's client id, and for an unknown app.
    let other_app = api_key::new_machine_client_id();
    store
        .create_app(NewMachineApp {
            client_id: &other_app,
            organization_id: f.org,
            name: "other",
            scopes: &["events:read".to_string()],
            created_by: f.owner,
        })
        .await
        .unwrap();
    for (what, client) in [
        ("another app", other_app.as_str()),
        ("unknown app", "m2m_ffffffffffffffffffffffffffffffff"),
        ("not an m2m id", "m2m_nothex"),
    ] {
        let res = f
            .token(
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client),
                    ("client_secret", &f.secret),
                ],
                &format!("10.2.2.{}", bodies.borrow().len() + 1),
            )
            .await;
        refused(res, what);
    }

    // Revoked credential, expired credential, disabled app, suspended organization.
    let (revoked_id, revoked) = add_credential(&f.state, f.org, &f.client_id, f.owner, 30).await;
    store
        .revoke_credential(f.org, &f.client_id, &revoked_id)
        .await
        .unwrap();
    let (expired_id, expired) = add_credential(&f.state, f.org, &f.client_id, f.owner, 30).await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE machine_app_credentials SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(&expired_id)
    .execute(&pool)
    .await
    .unwrap();
    for (what, secret) in [("revoked", &revoked), ("expired", &expired)] {
        let res = f
            .token(
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", &f.client_id),
                    ("client_secret", secret),
                ],
                &format!("10.2.3.{}", bodies.borrow().len() + 1),
            )
            .await;
        refused(res, what);
    }
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    refused(f.grant(None, "10.2.4.1").await, "suspended organization");
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(f.grant(None, "10.2.4.2").await.status, StatusCode::OK);
    store
        .update_app(f.org, &f.client_id, None, None, Some(true))
        .await
        .unwrap();
    refused(f.grant(None, "10.2.4.3").await, "disabled app");

    // The refusals are one answer, whatever the reason.
    let mut bodies = bodies.into_inner();
    bodies.dedup();
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    assert!(!bodies[0].contains(&f.client_id) && !bodies[0].contains(&f.secret));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failure_counter_locks_one_address_not_the_client() {
    let Some(f) = fx().await else { return };
    let wrong = api_key::generate(SecretKind::MachineSecret, "dev").value;
    let bad = |ip: &'static str| {
        let f = &f;
        let wrong = wrong.clone();
        async move {
            f.token(
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", &f.client_id),
                    ("client_secret", &wrong),
                ],
                ip,
            )
            .await
        }
    };
    for n in 0..10 {
        let res = bad("10.3.0.1").await;
        assert!(invalid_client(&res), "attempt {n}: {}", res.text());
    }
    // The 11th, even with the right secret, is refused without being checked: the credential was
    // not used.
    let res = f.grant(None, "10.3.0.1").await;
    assert!(invalid_client(&res), "{}", res.text());
    let creds = f
        .state
        .storage
        .machine_apps()
        .list_credentials(f.org, &f.client_id)
        .await
        .unwrap();
    assert!(
        creds[0].last_used_at.is_none(),
        "the locked address reached the check"
    );
    // The same client from another address is not affected: a stranger cannot lock out the
    // organization's own integration.
    let res = f.grant(None, "10.3.0.2").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Another app from the locked address is not affected either (the key is client and address).
    let other = api_key::new_machine_client_id();
    f.state
        .storage
        .machine_apps()
        .create_app(NewMachineApp {
            client_id: &other,
            organization_id: f.org,
            name: "other",
            scopes: &["events:read".to_string()],
            created_by: f.owner,
        })
        .await
        .unwrap();
    let (_, other_secret) = add_credential(&f.state, f.org, &other, f.owner, 30).await;
    let res = f
        .token(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", &other),
                ("client_secret", &other_secret),
            ],
            "10.3.0.1",
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn successful_grants_do_not_count_as_failures() {
    let Some(f) = fx().await else { return };
    for _ in 0..15 {
        let res = f.grant(None, "10.3.1.1").await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reserved_client_ids_refused() {
    let Some(f) = fx().await else { return };
    // The storage refuses them for every path that registers a client.
    for id in [
        "m2m_abc",
        "M2M_ABC",
        "m2m_00000000000000000000000000000001",
        "treato-api",
        "Treato-API",
    ] {
        let client = OAuthClient::new(
            id.to_string(),
            "Reserved".to_string(),
            vec!["https://app.example.invalid/cb".to_string()],
            vec!["openid".to_string()],
        );
        assert!(
            f.state.storage.clients().upsert(&client).await.is_err(),
            "{id} was registered"
        );
        assert!(f.state.storage.clients().get(id).await.unwrap().is_none());
    }
    assert!(treato_common::oauth::is_reserved_client_id("m2m_x"));
    assert!(!treato_common::oauth::is_reserved_client_id(
        "treato-mobile"
    ));
    assert!(!treato_common::oauth::is_reserved_client_id("dyn_m2m_x"));

    // And the console's create route answers a clear refusal.
    let admin = make_user(&f.state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (token, _) = session_token(&f.state, &admin).await;
    for id in ["m2m_abc", "treato-api"] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/clients")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"client_id": id, "name": "Reserved", "redirect_uris": [], "scopes": ["openid"]})
                    .to_string(),
            ))
            .unwrap();
        let res = send(&f.app, req).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{id}: {}", res.text());
    }
    let _ = f.state.storage.users().delete(admin.id).await;
    f.cleanup().await;
}

/// A first-party confidential client that may introspect (an org app is not a registered client),
/// and its Basic credentials.
async fn introspector(f: &Fx) -> (String, String) {
    let id = format!("m2m-introspector-{}", Uuid::new_v4().simple());
    let secret = "introspector-secret";
    let mut client = OAuthClient::new(
        id.clone(),
        "Introspector".to_string(),
        vec![],
        vec!["openid".to_string()],
    );
    client.client_type = ClientType::Confidential;
    client.secret_hash = Some(JwtService::hash_refresh_token(secret));
    f.state.storage.clients().upsert(&client).await.unwrap();
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
    (id, basic)
}

async fn introspect(f: &Fx, basic: &str, token: &str) -> Value {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/token/introspect")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .body(Body::from(encode(&[("token", token)])))
        .unwrap();
    let res = send(&f.app, req).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

#[tokio::test(flavor = "multi_thread")]
async fn introspect_shows_m2m_subject() {
    let Some(f) = fx().await else { return };
    let token = f.access_token().await;
    let (id, basic) = introspector(&f).await;
    let body = introspect(&f, &basic, &token).await;
    let issuer = f.state.config.jwt.issuer.trim_end_matches('/').to_string();
    assert_eq!(body["active"], json!(true));
    assert_eq!(body["sub"], json!(format!("m2m:{}", f.client_id)));
    assert_eq!(body["aud"], json!("treato-api"));
    assert_eq!(body["iss"], json!(format!("{issuer}/m2m")));
    assert_eq!(body["client_id"], json!(f.client_id));
    assert_eq!(body["scope"], json!("events:read org:members:read"));
    assert!(body.get("email").is_none() && body.get("username").is_none());
    let _ = f.state.storage.clients().delete(&id).await;
    f.cleanup().await;
}

/// A token is only as good as its app: disabling the app, archiving or suspending the
/// organization all make `/introspect` answer `active: false`, and the first two revoke the token
/// rows as well. Revoking one credential revokes every live token of the app too (a token row
/// has no credential id to tell which ones it minted).
#[tokio::test(flavor = "multi_thread")]
async fn introspect_is_inactive_after_the_app_is_disabled_or_the_organization_is_not_active() {
    let Some(f) = fx().await else { return };
    let (id, basic) = introspector(&f).await;
    let store = f.state.storage.machine_apps();
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let revoked = |token: String| {
        let tokens = f.state.storage.tokens();
        async move {
            tokens
                .get(&JwtService::hash_refresh_token(&token))
                .await
                .unwrap()
                .unwrap()
                .revoked
        }
    };

    // A suspended organization: inactive while it lasts, active again after (no row was changed).
    let token = f.access_token().await;
    assert_eq!(introspect(&f, &basic, &token).await["active"], json!(true));
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(introspect(&f, &basic, &token).await["active"], json!(false));
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(introspect(&f, &basic, &token).await["active"], json!(true));

    // A single credential revoked: the app's live tokens are revoked with it (a token row does
    // not say which credential minted it).
    store
        .revoke_credential(f.org, &f.client_id, &f.cred_id)
        .await
        .unwrap();
    assert_eq!(introspect(&f, &basic, &token).await["active"], json!(false));
    assert!(revoked(token.clone()).await);

    // The app disabled (delete): inactive, and the token row is revoked.
    assert!(store.disable_app(f.org, &f.client_id).await.unwrap());
    assert_eq!(introspect(&f, &basic, &token).await["active"], json!(false));
    assert!(revoked(token).await);

    // The app disabled by a change (PATCH path): same.
    let second = api_key::new_machine_client_id();
    store
        .create_app(NewMachineApp {
            client_id: &second,
            organization_id: f.org,
            name: "second",
            scopes: &["events:read".to_string()],
            created_by: f.owner,
        })
        .await
        .unwrap();
    let (_, second_secret) = add_credential(&f.state, f.org, &second, f.owner, 30).await;
    let res = f
        .token(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", &second),
                ("client_secret", &second_secret),
            ],
            "10.5.0.1",
        )
        .await;
    let second_token = res.json()["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        introspect(&f, &basic, &second_token).await["active"],
        json!(true)
    );
    store
        .update_app(f.org, &second, None, None, Some(true))
        .await
        .unwrap();
    assert_eq!(
        introspect(&f, &basic, &second_token).await["active"],
        json!(false)
    );
    assert!(revoked(second_token).await);

    // The organization archived: every app's tokens go, in the archive transaction.
    let third = api_key::new_machine_client_id();
    store
        .create_app(NewMachineApp {
            client_id: &third,
            organization_id: f.org,
            name: "third",
            scopes: &["events:read".to_string()],
            created_by: f.owner,
        })
        .await
        .unwrap();
    let (_, third_secret) = add_credential(&f.state, f.org, &third, f.owner, 30).await;
    let res = f
        .token(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", &third),
                ("client_secret", &third_secret),
            ],
            "10.5.0.2",
        )
        .await;
    let third_token = res.json()["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        introspect(&f, &basic, &third_token).await["active"],
        json!(true)
    );
    f.state
        .storage
        .organizations()
        .archive_organization(f.org, f.owner)
        .await
        .unwrap();
    assert_eq!(
        introspect(&f, &basic, &third_token).await["active"],
        json!(false)
    );
    assert!(revoked(third_token).await);

    let _ = f.state.storage.clients().delete(&id).await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn org_app_cannot_reach_internal() {
    let Some(f) = fx().await else { return };
    let token = f.access_token().await;
    // The service middleware refuses it before reading the record: a different issuer, a
    // non-nil subject, an audience that is no machine client.
    let (_, recorded) = crate::routes::create_router_recorded(f.state.clone());
    let internal: Vec<_> = recorded
        .iter()
        .filter(|r| r.class == RouteClass::Service)
        .collect();
    assert!(internal.len() > 5, "{} internal routes", internal.len());
    for (n, route) in internal.iter().enumerate() {
        let status = call(&f.app, route.method, route.path, Some(&token), &ip_for(n)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{} {}",
            route.method,
            route.path
        );
    }
    f.cleanup().await;
}

fn ip_for(n: usize) -> String {
    format!("10.9.{}.{}", n / 250, n % 250 + 1)
}

/// One request with an optional bearer, a unique client address and the cookie shim off.
async fn call(
    app: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    ip: &str,
) -> StatusCode {
    call_with(app, method, path, bearer, ip, true).await
}

/// [`call`]; with `raw` false the console cookie shim may turn a bearer on a console route into the
/// equivalent cookie request (the way an administrator's token reaches `/admin/*` in these tests).
async fn call_with(
    app: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    ip: &str,
    raw: bool,
) -> StatusCode {
    let uri: String = path
        .split('/')
        .map(|seg| {
            if seg.starts_with(':') || seg.starts_with('*') {
                FIXED_UUID
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    let method = Method::from_bytes(method.as_bytes()).unwrap();
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header("x-real-ip", ip);
    if raw {
        builder = builder.header(RAW_REQUEST_HEADER, "1");
    }
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from("{}")
    } else {
        Body::empty()
    };
    // Only the status is read: some routes stream a body far larger than a test reads.
    use tower::ServiceExt;
    app.clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .expect("router is infallible")
        .status()
}

#[tokio::test(flavor = "multi_thread")]
async fn m2m_token_refused_on_every_route() {
    let Some(f) = fx().await else { return };
    let token = f.access_token().await;
    let (_, recorded) = crate::routes::create_router_recorded(f.state.clone());
    assert!(recorded.len() > 250, "{} routes recorded", recorded.len());

    // The controls: on the same route a person's token, an administrator's and the backend's get
    // past the middleware, so a refusal of the M2M token is the middleware's, not the handler's.
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (user_token, user_session) = session_token(&f.state, &user).await;
    // The `/v1/*` routes are Treato Health's: they take a Health access token, which an ordinary
    // person's token is refused for by design, so that is the control there.
    let health_token = f
        .state
        .jwt_service
        .create_health_access_token(user.id, user_session, "baseline", &[], chrono::Utc::now())
        .unwrap();
    let admin = make_user(&f.state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (admin_token, _) = session_token(&f.state, &admin).await;
    let backend = crate::backend_client(JwtService::hash_refresh_token(BACKEND_SECRET));
    f.state.storage.clients().upsert(&backend).await.unwrap();
    f.state.jwt_service.add_expected_audience(&backend.id);
    let backend_token = {
        let res = f
            .token(
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", crate::middleware::BACKEND_CLIENT_ID),
                    ("client_secret", BACKEND_SECRET),
                ],
                "10.7.0.1",
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    };

    let mut classes = std::collections::BTreeSet::new();
    let mut failures = Vec::new();
    let mut extra_users = vec![user.id, admin.id];
    for (n, route) in recorded.iter().enumerate() {
        classes.insert(route.class);
        let with = call(&f.app, route.method, route.path, Some(&token), &ip_for(n)).await;
        let label = format!("{:?} {} {}", route.class, route.method, route.path);
        match route.class {
            RouteClass::Protected
            | RouteClass::Userinfo
            | RouteClass::Admin
            | RouteClass::Service => {
                // The exact refusal: the middleware's bare 401, never a 403 a handler could give.
                if with != StatusCode::UNAUTHORIZED {
                    failures.push(format!("{label} answered {} to the M2M token", with));
                }
                let safe = matches!(route.method, "GET" | "HEAD");
                match route.class {
                    RouteClass::Protected | RouteClass::Userinfo => {
                        // A person's token passes the middleware. A write uses a person of its
                        // own, so one that removes the account cannot end the walk.
                        let bearer = if route.path.starts_with("/v1/") {
                            health_token.clone()
                        } else if safe {
                            user_token.clone()
                        } else {
                            let who = make_user(&f.state, UserStatus::Active, UserRole::User).await;
                            extra_users.push(who.id);
                            session_token(&f.state, &who).await.0
                        };
                        let control = call(
                            &f.app,
                            route.method,
                            route.path,
                            Some(&bearer),
                            &ip_for(n + 2000),
                        )
                        .await;
                        if control == StatusCode::UNAUTHORIZED {
                            failures.push(format!("{label}: a person's token was refused too"));
                        }
                    }
                    RouteClass::Service => {
                        let control = call(
                            &f.app,
                            route.method,
                            route.path,
                            Some(&backend_token),
                            &ip_for(n + 2000),
                        )
                        .await;
                        if control == StatusCode::UNAUTHORIZED {
                            failures.push(format!("{label}: the backend's token was refused too"));
                        }
                    }
                    // Reads only: an administrator's write has effects a walk must not have.
                    RouteClass::Admin if safe => {
                        let control = call_with(
                            &f.app,
                            route.method,
                            route.path,
                            Some(&admin_token),
                            &ip_for(n + 2000),
                            false,
                        )
                        .await;
                        if matches!(control, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                            failures.push(format!(
                                "{label}: an administrator's token was refused too ({})",
                                control
                            ));
                        }
                    }
                    _ => {}
                }
            }
            // The setup portal refuses an `Authorization` header (401), or, with no `Origin` on a
            // write, the request (403): the token opens nothing there either.
            RouteClass::Setup => {
                if !matches!(with, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                    failures.push(format!("{label} answered {} to the M2M token", with));
                }
            }
            RouteClass::Public => {
                // The header changes nothing: the same answer as a request without it.
                let without = call(&f.app, route.method, route.path, None, &ip_for(n + 1000)).await;
                if with != without {
                    failures.push(format!(
                        "{label} answered {} with the token and {} without",
                        with, without
                    ));
                }
            }
            // Developer routes accept an org M2M token by design; `developer_tests` covers them.
            RouteClass::Developer => {}
            // SCIM takes a directory token only; with the flag off (as here) every path is a
            // SCIM 404, whatever header comes with it.
            RouteClass::Scim => {
                if with != StatusCode::NOT_FOUND {
                    failures.push(format!("{label} answered {} to the M2M token", with));
                }
            }
        }
    }
    for id in extra_users {
        let _ = f.state.storage.users().delete(id).await;
    }
    assert!(
        failures.is_empty(),
        "{} routes:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for class in [
        RouteClass::Protected,
        RouteClass::Userinfo,
        RouteClass::Admin,
        RouteClass::Service,
        RouteClass::Public,
        RouteClass::Setup,
        RouteClass::Scim,
    ] {
        assert!(classes.contains(&class), "{class:?} not walked");
    }

    // The three places that verify a bearer taken from a body or a header of a public route.
    let client = format!("m2m-walk-{}", Uuid::new_v4().simple());
    f.state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client.clone(),
            "Walk".to_string(),
            vec!["https://app.example.invalid/cb".to_string()],
            vec!["openid".to_string()],
        ))
        .await
        .unwrap();
    // Token exchange: the token is on record (nil user) and verifies as nothing.
    let res = f
        .token(
            &[
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                ("client_id", &client),
                ("subject_token", &token),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                ),
            ],
            "10.8.0.1",
        )
        .await;
    // The record names the nil user, which no token exchange accepts.
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(
        res.json()["error"],
        json!("invalid_grant"),
        "{}",
        res.text()
    );
    assert_eq!(
        res.json()["error_description"],
        json!("User not found"),
        "{}",
        res.text()
    );
    assert!(res.json().get("access_token").is_none());
    // /authorize with the token as the bearer.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/authorize")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-real-ip", "10.8.0.2")
        .body(Body::from(encode(&[
            ("client_id", &client),
            ("redirect_uri", "https://app.example.invalid/cb"),
            ("scope", "openid"),
        ])))
        .unwrap();
    let res = send(&f.app, req).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(res.json().get("redirect_uri").is_none());
    // The web-session exchange with the token as the access token.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/web/session")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, TEST_ORIGIN)
        .header("x-real-ip", "10.8.0.3")
        .body(Body::from(
            json!({"refresh_token": "not-a-refresh-token", "access_token": token}).to_string(),
        ))
        .unwrap();
    let res = send(&f.app, req).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(
        res.json()["error"],
        json!("invalid_session"),
        "{}",
        res.text()
    );
    assert!(res.headers.get(header::SET_COOKIE).is_none());
    let _ = f.state.storage.clients().delete(&client).await;
    f.cleanup().await;
}
