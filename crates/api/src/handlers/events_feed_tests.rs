//! The event feed (Wave 4, E2b; design Item 4, "Feed routes"): `GET /internal/events` for the
//! backend (platform-wide) and `GET /developer/v1/events` for an organization's credential, both
//! on `AuditStore::events_after`.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`. Every test reads with
//! `range_start` a minute back and the organization it made, so rows of other tests do not matter.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use serde_json::json;
use treato_auth_core::api_key::{self, SecretKind};
use treato_auth_core::JwtService;
use treato_common::audit::key;
use treato_common::audit::{AuditActor, AuditActorType, AuditEvent, AuditTarget};
use treato_common::webhook::HookEvent;
use treato_common::{Organization, UserRole, UserStatus};
use treato_storage::org_api_keys::NewOrgApiKey;
use uuid::Uuid;

use crate::middleware::suspension_tests::make_user;
use crate::middleware::BACKEND_CLIENT_ID;
use crate::ratelimit::AdminRateLimiter;
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

const SECRET: &str = "test-only-backend-secret-0123456789abcdef";
const INTERNAL: &str = "/internal/events";
const DEVELOPER: &str = "/developer/v1/events";

struct Fx {
    state: AppState,
    app: Router,
    org: Uuid,
    owner: Uuid,
    /// The backend's token (every scope of `treato-backend`).
    token: String,
    /// A key of `org` with `events:read`.
    key: String,
    from: String,
}

async fn fx_with(state: AppState) -> Option<Fx> {
    test_database_url()?;
    let client = crate::test_http::backend_client(JwtService::hash_refresh_token(SECRET));
    state.storage.clients().upsert(&client).await.unwrap();
    state.jwt_service.add_expected_audience(&client.id);
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let org = new_org(&state, owner.id).await;
    let token = client_token(&app, SECRET).await;
    let key = new_key(&state, org, owner.id, &["events:read"]).await;
    Some(Fx {
        state,
        app,
        org,
        owner: owner.id,
        token,
        key,
        from: (Utc::now() - Duration::minutes(1)).to_rfc3339(),
    })
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    fx_with(test_state().await).await
}

async fn new_org(state: &AppState, owner: Uuid) -> Uuid {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Feed {tag}"), format!("feed-{tag}"), owner);
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org.id
}

async fn new_key(state: &AppState, org: Uuid, by: Uuid, scopes: &[&str]) -> String {
    let made = api_key::generate(SecretKind::ApiKey, "dev");
    let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    state
        .storage
        .org_api_keys()
        .create(NewOrgApiKey {
            id: &made.id,
            organization_id: org,
            name: "feed",
            secret_hash: made.secret_hash,
            secret_hint: &made.hint,
            scopes: &scopes,
            created_by: by,
            expires_at: Utc::now() + Duration::days(30),
        })
        .await
        .unwrap();
    made.value
}

async fn client_token(app: &Router, secret: &str) -> String {
    let body = format!(
        "grant_type=client_credentials&client_id={BACKEND_CLIENT_ID}&client_secret={secret}"
    );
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

async fn get(app: &Router, uri: &str, bearer: &str, ip: &str) -> TestResponse {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header("x-real-ip", ip)
        .body(Body::empty())
        .unwrap();
    send(app, req).await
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

    /// Record one audit row for `org` under `key`.
    async fn record(&self, org: Uuid, audit_key: &str) -> AuditEvent {
        let event = AuditEvent::new(audit_key)
            .org(org)
            .actor(AuditActor::new(
                AuditActorType::User,
                self.owner.to_string(),
            ))
            .target(AuditTarget::new("organization", org));
        self.state
            .storage
            .audit()
            .record_event(&event)
            .await
            .unwrap();
        event
    }

    /// The platform feed for `org` from a minute ago, with a query tail.
    async fn platform(&self, org: Uuid, tail: &str) -> TestResponse {
        let uri = format!(
            "{INTERNAL}?organization_id={org}&range_start={}{tail}",
            urlencoding::encode(&self.from)
        );
        get(&self.app, &uri, &self.token, "10.40.0.1").await
    }

    /// The organization feed from a minute ago, with a query tail.
    async fn org_feed(&self, bearer: &str, tail: &str) -> TestResponse {
        let uri = format!(
            "{DEVELOPER}?range_start={}{tail}",
            urlencoding::encode(&self.from)
        );
        get(&self.app, &uri, bearer, "10.40.0.2").await
    }
}

fn names(res: &TestResponse) -> Vec<String> {
    res.json()["data"]
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .map(|i| i["event"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn range_start_xor_after_400() {
    let Some(f) = fx().await else { return };
    let cursor = "c1.1700000000000000.00000000-0000-0000-0000-000000000000";
    for (uri, why) in [
        (
            format!(
                "{INTERNAL}?after={cursor}&range_start={}",
                urlencoding::encode(&f.from)
            ),
            "both",
        ),
        (format!("{INTERNAL}?after=not-a-cursor"), "bad cursor"),
        (format!("{INTERNAL}?range_start=yesterday"), "bad time"),
        (format!("{INTERNAL}?limit=0"), "limit 0"),
        (format!("{INTERNAL}?limit=abc"), "limit text"),
        (format!("{INTERNAL}?events=Nope.Event"), "unknown event"),
        (format!("{INTERNAL}?events="), "empty list"),
        (format!("{INTERNAL}?organization_id=nope"), "bad org id"),
    ] {
        let res = get(&f.app, &uri, &f.token, "10.40.1.1").await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{why}: {}", res.text());
        assert_eq!(res.json()["error"], json!("invalid_request"), "{why}");
    }
    // The same on the organization route.
    let uri = format!(
        "{DEVELOPER}?after={cursor}&range_start={}",
        urlencoding::encode(&f.from)
    );
    assert_eq!(
        get(&f.app, &uri, &f.key, "10.40.1.2").await.status,
        StatusCode::BAD_REQUEST
    );
    // `limit` above 100 is clamped, not refused.
    let ok = f.platform(f.org, "&limit=1000").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_filter_by_wire_name() {
    let Some(f) = fx().await else { return };
    f.record(f.org, key::ORGANIZATION_CREATED).await;
    f.record(f.org, key::ORGANIZATION_DATA_UPDATED).await;
    f.record(f.org, key::ORGANIZATION_JIT_UPDATED).await; // same hook event as the one above
    f.record(f.org, key::USER_CREATED).await;

    let all = f.platform(f.org, "").await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text());
    assert_eq!(
        names(&all),
        [
            "Organization.Created",
            "Organization.Data.Updated",
            "Organization.Data.Updated",
            "User.Created"
        ]
    );

    let one = f.platform(f.org, "&events=Organization.Data.Updated").await;
    assert_eq!(
        names(&one),
        ["Organization.Data.Updated", "Organization.Data.Updated"]
    );
    let two = f
        .platform(f.org, "&events=User.Created,Organization.Created")
        .await;
    assert_eq!(names(&two), ["Organization.Created", "User.Created"]);
    // A name that is an audit key but not a hook event is not a filter.
    let bad = f.platform(f.org, "&events=Organization.Jit.Updated").await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    // The reply shape: list object, items {id, event, created_at, data}, cursor, has_more.
    let body = one.json();
    assert_eq!(body["object"], json!("list"));
    assert_eq!(body["has_more"], json!(false));
    assert!(body["next_cursor"].as_str().unwrap().starts_with("c1."));
    let item = &body["data"][0];
    let mut keys: Vec<&String> = item.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["created_at", "data", "event", "id"]);
    assert_eq!(item["data"]["event"], item["event"]);
    assert_eq!(item["data"]["audit_id"], item["id"]);
    assert_eq!(item["data"]["organization_id"], json!(f.org));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_that_failed_appear_only_for_exception_events() {
    let Some(f) = fx().await else { return };
    let failed_sign_in = AuditEvent::new(key::INTERACTION_SIGN_IN_SUBMIT)
        .org(f.org)
        .error("bad password");
    let lockout = AuditEvent::new(key::IDENTIFIER_LOCKOUT)
        .org(f.org)
        .error("locked");
    for e in [&failed_sign_in, &lockout] {
        f.state.storage.audit().record_event(e).await.unwrap();
    }
    let res = f.platform(f.org, "").await;
    assert_eq!(names(&res), ["Identifier.Lockout"]);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pages_follow_the_cursor_in_order() {
    let Some(f) = fx().await else { return };
    for k in [
        key::ORGANIZATION_CREATED,
        key::ORGANIZATION_DATA_UPDATED,
        key::ORGANIZATION_MEMBERSHIP_UPDATED,
    ] {
        f.record(f.org, k).await;
    }
    let first = f.platform(f.org, "&limit=2").await;
    let body = first.json();
    assert_eq!(body["has_more"], json!(true));
    assert_eq!(
        names(&first),
        ["Organization.Created", "Organization.Data.Updated"]
    );
    let after = body["next_cursor"].as_str().unwrap();
    let uri = format!("{INTERNAL}?organization_id={}&after={after}&limit=2", f.org);
    let second = get(&f.app, &uri, &f.token, "10.40.2.1").await;
    assert_eq!(names(&second), ["Organization.Membership.Updated"]);
    assert_eq!(second.json()["has_more"], json!(false));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cursor_expired_410() {
    let Some(f) = fx().await else { return };
    // The audit log is kept at least a year (the retention floor): a position two years back is
    // before the oldest row a reader may still count on.
    let old = (Utc::now() - Duration::days(800)).timestamp_micros();
    let cursor = format!("c1.{old}.{}", Uuid::nil());
    for (uri, bearer) in [
        (format!("{INTERNAL}?after={cursor}"), f.token.clone()),
        (format!("{DEVELOPER}?after={cursor}"), f.key.clone()),
    ] {
        let res = get(&f.app, &uri, &bearer, "10.40.3.1").await;
        assert_eq!(res.status, StatusCode::GONE, "{}", res.text());
        let body = res.json();
        assert_eq!(body["error"], json!("cursor_expired"));
        let oldest = body["oldest_available"].as_str().unwrap();
        // A time the reader can restart from with `range_start`.
        let at = chrono::DateTime::parse_from_rfc3339(oldest).unwrap();
        assert!(at > Utc::now() - Duration::days(800));
    }
    // A cursor inside the retained span is accepted.
    let recent = (Utc::now() - Duration::minutes(5)).timestamp_micros();
    let uri = format!(
        "{INTERNAL}?organization_id={}&after=c1.{recent}.{}",
        f.org,
        Uuid::nil()
    );
    assert_eq!(
        get(&f.app, &uri, &f.token, "10.40.3.2").await.status,
        StatusCode::OK
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn org_key_sees_only_its_org() {
    let Some(f) = fx().await else { return };
    let other = new_org(&f.state, f.owner).await;
    f.record(f.org, key::ORGANIZATION_CREATED).await;
    f.record(other, key::ORGANIZATION_DATA_UPDATED).await;

    let mine = f.org_feed(&f.key, "").await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.text());
    assert_eq!(names(&mine), ["Organization.Created"]);
    for item in mine.json()["data"].as_array().unwrap() {
        assert_eq!(item["data"]["organization_id"], json!(f.org));
    }
    // The other organization's key sees the other's event and not ours.
    let theirs_key = new_key(&f.state, other, f.owner, &["events:read"]).await;
    let theirs = f.org_feed(&theirs_key, "").await;
    assert_eq!(names(&theirs), ["Organization.Data.Updated"]);
    // Asking for another organization by id is refused, and so is a cursor taken from the other
    // organization's feed: it names a position, not a set of rows.
    let uri = format!(
        "{DEVELOPER}?organization_id={other}&range_start={}",
        urlencoding::encode(&f.from)
    );
    assert_eq!(
        get(&f.app, &uri, &f.key, "10.40.4.1").await.status,
        StatusCode::BAD_REQUEST
    );
    let cursor = theirs.json()["next_cursor"].as_str().unwrap().to_string();
    let uri = format!("{DEVELOPER}?after={cursor}");
    let after = get(&f.app, &uri, &f.key, "10.40.4.2").await;
    assert_eq!(after.status, StatusCode::OK);
    assert!(names(&after).is_empty());
    // A machine app of the organization works the same way.
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(other)
        .await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn org_feed_has_no_pii() {
    let Some(f) = fx().await else { return };
    let mut actor = AuditActor::new(AuditActorType::User, f.owner.to_string());
    actor.name = Some("Dr Asha Verma".to_string());
    let mut target = AuditTarget::new("user", "asha.verma@example.invalid");
    target.name = Some("Asha Verma".to_string());
    let event = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
        .org(f.org)
        .actor(actor)
        .target(target)
        .target(AuditTarget::new("user", Uuid::new_v4()))
        .context_from(
            Some("203.0.113.77"),
            Some("Mozilla/5.0 PiiBrowser"),
            Some("req-1"),
        )
        .metadata(
            json!({"role": "admin", "email": "x@example.invalid", "note": "+91 98765 43210"}),
        );
    f.state.storage.audit().record_event(&event).await.unwrap();

    for res in [
        f.org_feed(&f.key, "").await,
        // The platform feed carries the same body without `include_pii`.
        f.platform(f.org, "").await,
    ] {
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let text = res.text();
        for secret in [
            "Dr Asha Verma",
            "Asha Verma",
            "asha.verma@example.invalid",
            "203.0.113.77",
            "PiiBrowser",
            "x@example.invalid",
            "98765",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        let item = &res.json()["data"][0]["data"];
        // The actor id is a user UUID (pseudonymous, accepted by the founder on 30 Oct 2026).
        assert_eq!(item["actor"]["id"], json!(f.owner.to_string()));
        assert!(item.get("context").is_none());
        assert_eq!(item["metadata"]["role"], json!("admin"));
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn org_allowlist_is_the_five_organization_events() {
    let Some(f) = fx().await else { return };
    // One row per hook event, all in this organization.
    for event in HookEvent::ALL {
        let k = event.audit_keys()[0];
        f.record(f.org, k).await;
    }
    let platform = f.platform(f.org, "&limit=100").await;
    assert_eq!(platform.status, StatusCode::OK, "{}", platform.text());
    let mut all = names(&platform);
    all.sort();
    let mut want: Vec<String> = HookEvent::ALL
        .iter()
        .map(|e| e.as_str().to_string())
        .collect();
    want.sort();
    assert_eq!(all, want, "the platform sees every hook event");

    let org = f.org_feed(&f.key, "&limit=100").await;
    let mut seen = names(&org);
    seen.sort();
    assert_eq!(
        seen,
        [
            "Organization.Created",
            "Organization.Data.Updated",
            "Organization.Invitation.Accepted",
            "Organization.Invitation.Created",
            "Organization.Membership.Updated",
        ]
    );
    // Asking for anything else is a 400, not an empty list; the five are accepted.
    for name in ["User.Created", "Security.Alert", "PostSignIn"] {
        let res = f.org_feed(&f.key, &format!("&events={name}")).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{name}: {}",
            res.text()
        );
    }
    let ok = f
        .org_feed(&f.key, "&events=Organization.Invitation.Created")
        .await;
    assert_eq!(names(&ok), ["Organization.Invitation.Created"]);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_routes_need_events_read() {
    let Some(f) = fx().await else { return };
    // A key without the scope: 403 on the organization route.
    let weak = new_key(&f.state, f.org, f.owner, &["org:members:read"]).await;
    assert_eq!(f.org_feed(&weak, "").await.status, StatusCode::FORBIDDEN);
    // No bearer on the platform route, and an organization key there: both 401.
    let none = Request::builder()
        .method(Method::GET)
        .uri(INTERNAL)
        .header("x-real-ip", "10.40.5.1")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&f.app, none).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(&f.app, INTERNAL, &f.key, "10.40.5.2").await.status,
        StatusCode::UNAUTHORIZED
    );
    // The backend client holds the scope.
    assert!(crate::test_http::backend_client("x".to_string())
        .scopes
        .iter()
        .any(|s| s == "events:read"));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_bucket_apart_from_step_up_and_developer() {
    if test_database_url().is_none() {
        return;
    }
    let mut state = test_state().await;
    state.events_rate_limiter = Arc::new(AdminRateLimiter::named("events", 2, 60));
    let Some(f) = fx_with(state).await else {
        return;
    };
    for _ in 0..2 {
        assert_eq!(
            get(&f.app, INTERNAL, &f.token, "10.40.6.1").await.status,
            StatusCode::OK
        );
    }
    let limited = get(&f.app, INTERNAL, &f.token, "10.40.6.1").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.contains_key(header::RETRY_AFTER));
    // Another address is not limited, the organization route has its own buckets, and the strict
    // limiter the step-up and erasure routes share still counts from zero for this address.
    assert_eq!(
        get(&f.app, INTERNAL, &f.token, "10.40.6.2").await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&f.app, DEVELOPER, &f.key, "10.40.6.1").await.status,
        StatusCode::OK
    );
    assert!(
        f.state
            .admin_rate_limiter
            .check_shared(&f.state.cache, "10.40.6.1")
            .await
    );
    f.cleanup().await;
}
