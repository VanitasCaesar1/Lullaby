//! E2a: the SCIM router's gate, in process. Every test needs a database (`TREATO_TEST_DATABASE_URL`)
//! and a Redis (`redis-server` on `PATH`, or `TREATO_TEST_REDIS_URL`) and returns at once without
//! them, as the other handler tests do; `TREATO_REQUIRE_DB=1` and `TREATO_REQUIRE_REDIS=1` turn a
//! skip into a failure.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use treato_common::{Organization, UserRole, UserStatus};
use treato_storage::scim::ScimDirectory;
use treato_storage::Storage;
use uuid::Uuid;

use crate::handlers::coded_error::opaque;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, send, test_database_url, test_state, test_state_with_redis, TestRedis, TestResponse,
};
use crate::AppState;

pub(super) struct Fx {
    pub(super) state: AppState,
    pub(super) app: Router,
    pub(super) org: Organization,
    pub(super) dir: ScimDirectory,
    pub(super) token: String,
    pub(super) _redis: TestRedis,
}

pub(super) fn ip() -> String {
    let n = Uuid::new_v4().as_u128();
    format!("10.{}.{}.{}", (n >> 16) as u8, (n >> 8) as u8, n as u8)
}

pub(super) async fn directory_in(state: &AppState) -> (Organization, ScimDirectory, String) {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Scim {tag}"), format!("scim-{tag}"), Uuid::new_v4());
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let mut tx = state.storage.begin().await.unwrap();
    let dir = state
        .storage
        .scim()
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    let token = opaque("tscim_");
    state
        .storage
        .scim()
        .create_token_in(
            &mut tx,
            dir.id,
            &treato_auth_core::JwtService::hash_refresh_token(&token),
            Some("test"),
            None,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (org, dir, token)
}

/// `None` (the test returns) without a database or a Redis.
pub(super) async fn fx() -> Option<Fx> {
    test_database_url()?;
    let (state, redis) = test_state_with_redis(|c| c.security.scim_enabled = true).await?;
    let (org, dir, token) = directory_in(&state).await;
    let app = app_for(state.clone()).await;
    Some(Fx {
        state,
        app,
        org,
        dir,
        token,
        _redis: redis,
    })
}

impl Fx {
    pub(super) async fn done(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
    }
}

/// A copy of `state` whose database is unreachable: a request that needs a read fails with `500`.
pub(super) fn without_database(state: &AppState) -> AppState {
    let mut dead = state.clone();
    dead.storage = Arc::new(
        Storage::connect_lazy(
            "postgres://nobody:nothing@127.0.0.1:1/treato_test_unreachable",
            &treato_common::config::DatabaseConfig {
                max_connections: 1,
                acquire_timeout_secs: 1,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    dead
}

pub(super) async fn get(app: &Router, path: &str, token: Option<&str>, ip: &str) -> TestResponse {
    let mut b = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("x-real-ip", ip);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    send(app, b.body(Body::empty()).unwrap()).await
}

pub(super) fn assert_scim_error(res: &TestResponse, status: StatusCode) {
    assert_eq!(res.status, status, "{}", res.text());
    assert!(
        res.content_type().starts_with("application/scim+json"),
        "{}",
        res.content_type()
    );
    let body = res.json();
    assert_eq!(
        body["status"],
        status.as_u16().to_string(),
        "status is a string"
    );
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_flag_off_answers_a_scim_shaped_404_for_everything_under_scim() {
    // Needs no database and no cache: nothing past the flag is touched.
    let state = test_state().await;
    assert!(
        !state.config.security.scim_enabled,
        "SCIM is off unless a test turns it on"
    );
    let app = app_for(state).await;
    let id = Uuid::new_v4();
    for path in [
        format!("/scim/v2/{id}/ServiceProviderConfig"),
        format!("/scim/v2/{id}/Users"),
        format!("/scim/v2/{id}/Me"),
        format!("/scim/v2/{id}/anything/at/all"),
        format!("/scim/v2/{id}"),
    ] {
        let res = get(&app, &path, Some(&opaque("tscim_")), "10.9.9.9").await;
        assert_scim_error(&res, StatusCode::NOT_FOUND);
        assert!(
            res.headers.get(header::WWW_AUTHENTICATE).is_none(),
            "{path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_no_valid_directory_token_is_401_with_www_authenticate() {
    let Some(f) = fx().await else { return };
    let base = format!("/scim/v2/{}/ServiceProviderConfig", f.dir.id);
    let (_other_org, other_dir, other_token) = directory_in(&f.state).await;
    let user = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (jwt, _) = session_token(&f.state, &user).await;

    // The valid token works.
    assert_eq!(
        get(&f.app, &base, Some(&f.token), &ip()).await.status,
        StatusCode::OK
    );
    // And the scheme word is case-insensitive.
    let lower = send(
        &f.app,
        Request::builder()
            .uri(&base)
            .header("x-real-ip", ip())
            .header(header::AUTHORIZATION, format!("bearer {}", f.token))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(lower.status, StatusCode::OK);

    // Revoke a token, and a token with the right shape that nobody holds.
    let revoked = opaque("tscim_");
    let mut tx = f.state.storage.begin().await.unwrap();
    let made = f
        .state
        .storage
        .scim()
        .create_token_in(
            &mut tx,
            f.dir.id,
            &treato_auth_core::JwtService::hash_refresh_token(&revoked),
            None,
            None,
        )
        .await
        .unwrap();
    f.state
        .storage
        .scim()
        .revoke_token_in(&mut tx, f.dir.id, made.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let ip = ip();
    let unknown = opaque("tscim_");
    for (label, token) in [
        ("no token", None),
        ("a Treato JWT", Some(jwt.as_str())),
        ("a revoked token", Some(revoked.as_str())),
        ("an unknown token", Some(unknown.as_str())),
        ("another directory's token", Some(other_token.as_str())),
    ] {
        let res = get(&f.app, &base, token, &ip).await;
        assert_scim_error(&res, StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer realm=\"scim\""),
            "{label}"
        );
    }
    // And the other directory's token still works on its own directory.
    let own = get(
        &f.app,
        &format!("/scim/v2/{}/ServiceProviderConfig", other_dir.id),
        Some(&other_token),
        &ip,
    )
    .await;
    assert_eq!(own.status, StatusCode::OK);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_21st_failure_from_one_address_to_one_directory_is_429_before_any_database_read() {
    let Some(f) = fx().await else { return };
    let path = format!("/scim/v2/{}/ServiceProviderConfig", f.dir.id);
    let (_o2, other_dir, other_token) = directory_in(&f.state).await;
    let prober = ip();
    let bad = opaque("tscim_");

    for n in 1..=20 {
        let res = get(&f.app, &path, Some(&bad), &prober).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "failure {n}");
    }
    // The 21st: refused for ten minutes, answered from the cache alone. With the database
    // unreachable a request that read it would be a 500.
    let dead = app_for(without_database(&f.state)).await;
    let res = get(&dead, &path, Some(&bad), &prober).await;
    assert_scim_error(&res, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = res
        .headers
        .get(header::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((500..=600).contains(&retry), "Retry-After {retry}");
    // Even the valid token is refused from the locked pair.
    let res = get(&dead, &path, Some(&f.token), &prober).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);

    // A valid token from another address still passes, and so does the same address on another
    // directory.
    assert_eq!(
        get(&f.app, &path, Some(&f.token), &ip()).await.status,
        StatusCode::OK
    );
    let elsewhere = format!("/scim/v2/{}/ServiceProviderConfig", other_dir.id);
    assert_eq!(
        get(&f.app, &elsewhere, Some(&other_token), &prober)
            .await
            .status,
        StatusCode::OK
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cache_outage_refuses_with_503_and_counts_nothing_in_process() {
    if test_database_url().is_none() {
        return;
    }
    // The default test cache is disconnected: no counter can be read or written.
    let state = crate::test_support::test_state_with(|c| c.security.scim_enabled = true).await;
    let app = app_for(state).await;
    let path = format!("/scim/v2/{}/ServiceProviderConfig", Uuid::new_v4());
    let prober = ip();
    // More than the 20 a counter would allow: the answer never changes to a 401 or a 429.
    for _ in 0..30 {
        let res = get(&app, &path, Some(&opaque("tscim_")), &prober).await;
        assert_scim_error(&res, StatusCode::SERVICE_UNAVAILABLE);
        assert!(res.headers.get(header::RETRY_AFTER).is_some());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_unknown_hash_twice_reads_the_database_once() {
    let Some(f) = fx().await else { return };
    let path = format!("/scim/v2/{}/ServiceProviderConfig", f.dir.id);
    let (prober, bad) = (ip(), opaque("tscim_"));
    assert_eq!(
        get(&f.app, &path, Some(&bad), &prober).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The second time the database is unreachable; a read would be a 500, the cache answers 401.
    let dead = app_for(without_database(&f.state)).await;
    assert_eq!(
        get(&dead, &path, Some(&bad), &prober).await.status,
        StatusCode::UNAUTHORIZED
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn service_provider_config_says_what_the_server_does() {
    let Some(f) = fx().await else { return };
    let base = format!("/scim/v2/{}", f.dir.id);
    let res = get(
        &f.app,
        &format!("{base}/ServiceProviderConfig"),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.content_type().starts_with("application/scim+json"));
    let c = res.json();
    assert_eq!(c["patch"]["supported"], true);
    assert_eq!(c["bulk"]["supported"], false);
    assert_eq!(c["filter"]["supported"], true);
    assert_eq!(c["filter"]["maxResults"], 200);
    assert_eq!(c["sort"]["supported"], false);
    assert_eq!(c["etag"]["supported"], false);
    assert_eq!(c["changePassword"]["supported"], false);
    assert_eq!(c["authenticationSchemes"][0]["type"], "oauthbearertoken");
    assert_eq!(
        c["meta"]["location"],
        format!("http://localhost:3005{base}/ServiceProviderConfig")
    );

    // Resource types and schemas, with their by-id reads.
    let types = get(
        &f.app,
        &format!("{base}/ResourceTypes"),
        Some(&f.token),
        &ip(),
    )
    .await
    .json();
    assert_eq!(types["totalResults"], 2);
    let user_type = get(
        &f.app,
        &format!("{base}/ResourceTypes/User"),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_eq!(user_type.status, StatusCode::OK);
    assert_eq!(user_type.json()["endpoint"], "/Users");
    assert_eq!(
        get(
            &f.app,
            &format!("{base}/ResourceTypes/Nobody"),
            Some(&f.token),
            &ip()
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    let schemas = get(&f.app, &format!("{base}/Schemas"), Some(&f.token), &ip())
        .await
        .json();
    assert_eq!(schemas["totalResults"], 3);
    let one = get(
        &f.app,
        &format!("{base}/Schemas/urn:ietf:params:scim:schemas:core:2.0:Group"),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.json()["name"], "Group");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_601st_request_of_a_token_in_a_minute_is_429() {
    let Some(f) = fx().await else { return };
    let path = format!("/scim/v2/{}/ServiceProviderConfig", f.dir.id);
    let id = f
        .state
        .storage
        .scim()
        .find_live_token(&treato_auth_core::JwtService::hash_refresh_token(&f.token))
        .await
        .unwrap()
        .unwrap()
        .token_id;
    // Fill the token's counter for the current window to its limit, then one more request.
    let window = chrono::Utc::now().timestamp() as u64 / 60;
    f.state
        .cache
        .set(&format!("rl:scim_token:{id}:{window}"), "600", 120)
        .await
        .unwrap();
    let res = get(&f.app, &path, Some(&f.token), &ip()).await;
    if chrono::Utc::now().timestamp() as u64 / 60 == window {
        assert_scim_error(&res, StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers.get(header::RETRY_AFTER).is_some());
    }
    // The directory budget counts across tokens and is checked next.
    let window = chrono::Utc::now().timestamp() as u64 / 60;
    f.state
        .cache
        .set(
            &format!("rl:scim_directory:{}:{window}", f.dir.id),
            "1200",
            120,
        )
        .await
        .unwrap();
    let res = get(&f.app, &path, Some(&f.token), &ip()).await;
    if chrono::Utc::now().timestamp() as u64 / 60 == window {
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    }
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn me_bulk_and_search_are_501_and_anything_else_is_a_scim_404() {
    let Some(f) = fx().await else { return };
    let base = format!("/scim/v2/{}", f.dir.id);
    for path in ["Me", "Bulk", ".search"] {
        let res = get(&f.app, &format!("{base}/{path}"), Some(&f.token), &ip()).await;
        assert_scim_error(&res, StatusCode::NOT_IMPLEMENTED);
    }
    for path in ["Elsewhere", "Users/not/a/route", ""] {
        let res = get(&f.app, &format!("{base}/{path}"), Some(&f.token), &ip()).await;
        assert_scim_error(&res, StatusCode::NOT_FOUND);
    }
    // Both fail after authentication, so each left a row for the owner's console, with no value.
    let errors = f
        .state
        .storage
        .scim()
        .last_request_errors(f.dir.id, 20)
        .await
        .unwrap();
    assert!(errors.len() >= 5, "{errors:?}");
    assert!(errors
        .iter()
        .all(|e| e.token_id.is_some() && e.method == "GET"));
    assert!(errors
        .iter()
        .any(|e| e.status == 501 && e.route.ends_with("/Bulk")));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paused_directory_answers_503_with_retry_after() {
    let Some(f) = fx().await else { return };
    sqlx::query(
        "UPDATE scim_directories SET state = 'paused', resume_state = 'observing' WHERE id = $1",
    )
    .bind(f.dir.id)
    .execute(
        &sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    let res = get(
        &f.app,
        &format!("/scim/v2/{}/ServiceProviderConfig", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_scim_error(&res, StatusCode::SERVICE_UNAVAILABLE);
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_scim_path_is_protected_and_every_scim_route_has_class_scim() {
    use crate::route_policy::{RouteClass, PROTECTED_ROUTES};
    let (_, recorded) = crate::routes::create_router_recorded(test_state().await);
    assert!(PROTECTED_ROUTES
        .iter()
        .all(|r| !r.path.starts_with("/scim/")));
    let scim: Vec<_> = recorded
        .iter()
        .filter(|r| r.path.starts_with("/scim/"))
        .collect();
    assert!(!scim.is_empty());
    assert!(scim.iter().all(|r| r.class == RouteClass::Scim), "{scim:?}");
    assert!(recorded
        .iter()
        .filter(|r| r.class == RouteClass::Scim)
        .all(|r| r.path.starts_with("/scim/v2/:directory_id")));
}
