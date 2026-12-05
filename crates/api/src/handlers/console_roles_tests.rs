//! The console team roles on the server (`site/content/docs/operations/admin-console.mdx`,
//! Part A): the wire strings, the role matrix over every console route, the target rules and the
//! audit rows of the person-level reads.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    http::{Method, StatusCode},
    Router,
};
use lullaby_common::audit::key;
use lullaby_common::{ConsoleRole, User, UserRole, UserStatus};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::CONSOLE_ROUTE_ROLES;
use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::route_policy::RouteClass;
use crate::test_support::{
    app_for, test_database_url, test_state, test_state_with, TestResponse, RAW_REQUEST_HEADER,
};
use crate::AppState;

async fn delete_users(state: &AppState, ids: &[Uuid]) {
    for id in ids {
        let _ = state.storage.users().delete(*id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_reports_read_only_as_read_only_and_the_owner_as_superadmin() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let mut ids = Vec::new();
    for (role, want) in [
        (UserRole::User, "user"),
        (UserRole::ReadOnly, "read_only"),
        (UserRole::Support, "support"),
        (UserRole::Admin, "admin"),
        (UserRole::SuperAdmin, "superadmin"),
    ] {
        let (user, token) = user_with_token(&state, role).await;
        ids.push(user.id);
        let res = authed(&app, Method::GET, "/profile", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["role"], Value::from(want), "{role:?}");
    }
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_list_filter_takes_every_wire_role() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (admin, token) = user_with_token(&state, UserRole::Admin).await;
    for role in [
        "user",
        "read_only",
        "support",
        "admin",
        "owner",
        "super_admin",
        "superadmin",
    ] {
        let res: TestResponse = authed(
            &app,
            Method::GET,
            &format!("/admin/users?role={role}&limit=1"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{role}: {}", res.text());
    }
    let res = authed(&app, Method::GET, "/admin/users?role=root", &token, None).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    delete_users(&state, &[admin.id]).await;
}

// ── The role matrix (CR2) ────────────────────────────────────────────────────────────────────

const ROLES: [UserRole; 5] = [
    UserRole::User,
    UserRole::ReadOnly,
    UserRole::Support,
    UserRole::Admin,
    UserRole::SuperAdmin,
];

fn console_role(role: UserRole) -> Option<ConsoleRole> {
    let mut user = User::new("r@example.invalid".to_string(), String::new());
    user.role = role;
    user.console_role()
}

/// `path` with every `:param` filled with a fresh id. The ids name nothing, so a request that
/// passes the role gate ends in a `4xx` of the handler and writes nothing.
fn fill(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with(':') {
                Uuid::new_v4().to_string()
            } else {
                seg.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn refused_by_role(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN && res.json()["error"] == "console_role_required"
}

/// One request as `token`'s holder. A body (`{}`) goes with every method but GET.
async fn hit(app: &Router, method: &str, uri: &str, token: &str) -> TestResponse {
    let method = Method::from_bytes(method.as_bytes()).expect("method");
    let body = (method != Method::GET).then(|| json!({}));
    authed(app, method, uri, token, body.as_ref()).await
}

/// `hit` for the role sweep. Only a 403's body is read, since that is the only one `refused_by_role` looks at. A route
/// the role passes may answer with a whole export (`/admin/users/export`,
/// `/admin/audit/export`), which on a shared test database is bigger than any sane read limit.
async fn hit_status(app: &Router, method: &str, uri: &str, token: &str) -> TestResponse {
    use axum::body::Body;
    use axum::http::{header, Request};
    use tower::ServiceExt;
    let method = Method::from_bytes(method.as_bytes()).expect("method");
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = if method == Method::GET {
        Body::empty()
    } else {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(json!({}).to_string())
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).expect("valid request"))
        .await
        .expect("router is infallible");
    let (parts, body) = resp.into_parts();
    let body = if parts.status == StatusCode::FORBIDDEN {
        axum::body::to_bytes(body, 64 * 1024)
            .await
            .expect("read a 403 body")
            .to_vec()
    } else {
        Vec::new()
    };
    TestResponse {
        status: parts.status,
        headers: parts.headers,
        body,
    }
}

/// The body that gets a write past the handler's own validation to its target check.
fn body_for(method: &str, uri: &str) -> Value {
    if uri.ends_with("/status") {
        json!({ "status": "suspended", "reason": "console role test" })
    } else if uri.ends_with("/verification") {
        json!({ "email_verified": true })
    } else if uri.ends_with("/role") {
        json!({ "role": "super_admin" })
    } else if method == "PATCH" {
        json!({ "email": format!("changed-{}@example.invalid", Uuid::new_v4().simple()) })
    } else {
        json!({})
    }
}

/// [`hit`] with the body [`body_for`] names.
async fn hit_valid(app: &Router, method: &str, uri: &str, token: &str) -> TestResponse {
    let m = Method::from_bytes(method.as_bytes()).expect("method");
    authed(app, m, uri, token, Some(&body_for(method, uri))).await
}

/// A state whose guards are on, so a route that needs a step-up proof refuses without one (a
/// sweep that reached `POST /admin/signing-keys/rotate` must not rotate anything), and whose
/// admin limiter does not trip over about 550 requests from one address.
async fn sweep_state() -> AppState {
    let mut state = test_state_with(|c| c.security.console_step_up_required = true).await;
    state.admin_rate_limiter =
        std::sync::Arc::new(crate::ratelimit::AdminRateLimiter::new(1_000_000, 60));
    state
}

#[tokio::test(flavor = "multi_thread")]
async fn role_matrix_sweep() {
    // DB-backed. For each of the five kinds of account and every console route in the table:
    // the request passes the role gate exactly when the role meets the row.
    if test_database_url().is_none() {
        return;
    }
    let state = sweep_state().await;
    let app = app_for(state.clone()).await;
    let mut ids = Vec::new();
    let mut failures = Vec::new();
    for role in ROLES {
        let (user, token) = user_with_token(&state, role).await;
        ids.push(user.id);
        for (method, path, min) in CONSOLE_ROUTE_ROLES {
            let res = hit_status(&app, method, &fill(path), &token).await;
            let should_pass = console_role(role) >= Some(*min);
            if refused_by_role(&res) == should_pass {
                failures.push(format!(
                    "{role:?} {method} {path} (needs {min:?}): {} {}",
                    res.status,
                    res.text()
                ));
            }
        }
    }
    delete_users(&state, &ids).await;
    assert!(
        failures.is_empty(),
        "{} wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_cannot_make_any_non_get_request() {
    // DB-backed. Driven by the routes the router registers, not by the table, so a write that
    // someone gives a Read-only row fails here.
    if test_database_url().is_none() {
        return;
    }
    let state = sweep_state().await;
    let app = app_for(state.clone()).await;
    let (user, token) = user_with_token(&state, UserRole::ReadOnly).await;
    let (_, recorded) = crate::routes::create_router_recorded(state.clone());
    let mut checked = 0;
    for r in recorded
        .iter()
        .filter(|r| r.class == RouteClass::Admin && r.method != "GET")
    {
        let res = hit(&app, r.method, &fill(r.path), &token).await;
        assert!(
            refused_by_role(&res),
            "Read-only passed the role gate on {} {}: {} {}",
            r.method,
            r.path,
            res.status,
            res.text()
        );
        checked += 1;
    }
    assert!(checked > 40, "only {checked} console writes were walked");
    // And it can read a configuration route.
    let res = hit(&app, "GET", "/admin/stats", &token).await;
    assert!(!refused_by_role(&res), "{}", res.text());
    delete_users(&state, &[user.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn support_cannot_reach_metadata_export_impersonate_status_or_any_organization_write() {
    // DB-backed. The design's named exclusions, spelled out so that one wrong row in the table
    // cannot hide behind the sweep, which reads the same table.
    if test_database_url().is_none() {
        return;
    }
    let state = sweep_state().await;
    let app = app_for(state.clone()).await;
    let (user, token) = user_with_token(&state, UserRole::Support).await;
    let some = Uuid::new_v4();
    let denied: Vec<(&str, String)> = vec![
        ("GET", format!("/admin/users/{some}/metadata")),
        ("PUT", format!("/admin/users/{some}/metadata")),
        ("GET", "/admin/users/export".into()),
        ("GET", "/admin/audit/export".into()),
        ("GET", "/admin/audit/export/v2".into()),
        ("POST", format!("/admin/impersonate/{some}")),
        ("PUT", format!("/admin/users/{some}/status")),
        ("POST", "/admin/users/bulk-status".into()),
        ("PUT", format!("/admin/users/{some}/role")),
        ("DELETE", format!("/admin/users/{some}")),
        ("PATCH", format!("/admin/users/{some}")),
        ("POST", "/admin/users".into()),
        ("PUT", format!("/admin/users/{some}/verification")),
        ("DELETE", format!("/admin/users/{some}/mfa/totp")),
        ("DELETE", format!("/admin/users/{some}/mfa/passkeys/{some}")),
        ("PUT", format!("/admin/users/{some}/minor")),
        ("GET", format!("/admin/organizations/{some}")),
        ("PUT", format!("/admin/organizations/{some}/metadata")),
        ("POST", format!("/admin/organizations/{some}/restore")),
        ("PUT", format!("/admin/organizations/{some}/mfa-required")),
        ("POST", "/admin/webhooks".into()),
        ("PUT", format!("/admin/webhooks/{some}")),
        ("DELETE", format!("/admin/webhooks/{some}")),
        ("GET", format!("/admin/webhooks/{some}/deliveries")),
        ("POST", "/clients".into()),
        ("PUT", format!("/clients/{some}")),
        ("POST", "/clients/register".into()),
        ("PUT", "/admin/sign-in-experience".into()),
        ("PUT", "/admin/retention/audit".into()),
        ("PUT", format!("/admin/upstream-providers/{some}")),
        ("PUT", format!("/admin/rights-requests/{some}")),
        ("POST", "/admin/consent-notices".into()),
        ("POST", "/admin/incidents".into()),
        ("PUT", format!("/admin/incidents/{some}")),
        ("POST", format!("/admin/erasure-jobs/{some}/cancel")),
        ("GET", "/admin/ldap/config".into()),
        ("GET", "/admin/authz/outbox".into()),
        ("POST", "/admin/authz/reconcile".into()),
        ("POST", "/admin/secrets/rotate".into()),
        ("GET", "/admin/impersonation-logs".into()),
        ("GET", "/admin/log-streams".into()),
        ("POST", "/admin/signing-keys/rotate".into()),
        ("POST", "/admin/developer-scopes".into()),
    ];
    for (method, uri) in &denied {
        let res = hit(&app, method, uri, &token).await;
        assert!(
            refused_by_role(&res),
            "Support passed the role gate on {method} {uri}: {} {}",
            res.status,
            res.text()
        );
    }
    delete_users(&state, &[user.id]).await;
}

/// What `check_target` answers: the English in `message` (the codes are `super_admin_required`
/// and the like).
const SUPER_ADMIN_REQUIRED: &str = "Only a super admin can change another administrator";
const ACCOUNT_ERASED: &str = "This account was erased";

fn error_text(res: &TestResponse) -> String {
    res.json()["message"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// A user, with a lockout on record so an unlock is visible.
async fn locked_user(state: &AppState, role: UserRole, status: UserStatus) -> User {
    let mut user = User::new(
        format!("locked-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.role = role;
    user.status = status;
    state.storage.users().create(&user).await.unwrap();
    for _ in 0..5 {
        state
            .storage
            .lockout()
            .record_failure(user.id, 5)
            .await
            .unwrap();
    }
    user
}

async fn is_locked(state: &AppState, id: Uuid) -> bool {
    state.storage.lockout().get(id).await.unwrap().is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn support_cannot_unlock_an_owner_admin_or_erased_account() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (support, token) = user_with_token(&state, UserRole::Support).await;
    let owner = locked_user(&state, UserRole::SuperAdmin, UserStatus::Active).await;
    let admin = locked_user(&state, UserRole::Admin, UserStatus::Active).await;
    let erased = locked_user(&state, UserRole::User, UserStatus::Deleted).await;
    let ordinary = locked_user(&state, UserRole::User, UserStatus::Active).await;

    for (target, code, status) in [
        (&owner, SUPER_ADMIN_REQUIRED, StatusCode::FORBIDDEN),
        (&admin, SUPER_ADMIN_REQUIRED, StatusCode::FORBIDDEN),
        (&erased, ACCOUNT_ERASED, StatusCode::CONFLICT),
    ] {
        let res = hit(
            &app,
            "POST",
            &format!("/admin/users/{}/unlock", target.id),
            &token,
        )
        .await;
        assert_eq!(res.status, status, "{code}: {}", res.text());
        assert_eq!(error_text(&res), code, "{}", res.text());
        assert!(
            is_locked(&state, target.id).await,
            "{code}: the lockout was cleared"
        );
    }
    // The control: an ordinary account is unlocked.
    let res = hit(
        &app,
        "POST",
        &format!("/admin/users/{}/unlock", ordinary.id),
        &token,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!is_locked(&state, ordinary.id).await);
    // And an Admin is held to the same rule: not an Owner, not another Admin.
    let (admin_actor, admin_token) = user_with_token(&state, UserRole::Admin).await;
    for target in [&owner, &admin] {
        let res = hit(
            &app,
            "POST",
            &format!("/admin/users/{}/unlock", target.id),
            &admin_token,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(error_text(&res), SUPER_ADMIN_REQUIRED);
        assert!(is_locked(&state, target.id).await);
    }
    // An Owner can unlock either.
    let (owner_actor, owner_token) = user_with_token(&state, UserRole::SuperAdmin).await;
    for target in [&owner, &admin] {
        let res = hit(
            &app,
            "POST",
            &format!("/admin/users/{}/unlock", target.id),
            &owner_token,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(!is_locked(&state, target.id).await);
    }
    let ids: Vec<Uuid> = [
        &support,
        &admin_actor,
        &owner_actor,
        &owner,
        &admin,
        &erased,
        &ordinary,
    ]
    .iter()
    .map(|u| u.id)
    .collect();
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn support_password_reset_and_session_revoke_still_need_their_step_up() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    let app = app_for(state.clone()).await;
    let support = make_user(&state, UserStatus::Active, UserRole::Support).await;
    let (token, session) = session_token(&state, &support).await;
    let target = make_user(&state, UserStatus::Active, UserRole::User).await;
    let reset = format!("/admin/users/{}/password-reset", target.id);
    let revoke = format!("/admin/users/{}/sessions/revoke", target.id);
    for uri in [&reset, &revoke] {
        let res = hit(&app, "POST", uri, &token).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.text());
        assert_eq!(res.json()["error"], json!("step_up_required"), "{uri}");
    }
    // With its own proof the revoke goes through for Support; a proof for another purpose does not.
    let mint = |purpose: &'static str| {
        let state = state.clone();
        async move {
            let proof = format!("spt_{}", Uuid::new_v4());
            state
                .storage
                .step_up_proofs()
                .insert_step_up_proof(
                    &lullaby_core::JwtService::hash_refresh_token(&proof),
                    support.id,
                    session,
                    purpose,
                    chrono::Utc::now() + chrono::Duration::seconds(300),
                )
                .await
                .unwrap();
            proof
        }
    };
    let wrong = mint("console_user_delete").await;
    let right = mint("console_sessions_revoke_all").await;
    let send_with = |proof: String| {
        let (app, token, revoke) = (app.clone(), token.clone(), revoke.clone());
        async move {
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri(&revoke)
                .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-lullaby-step-up", proof)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap();
            crate::test_support::send(&app, req).await
        }
    };
    let res = send_with(wrong).await;
    assert_eq!(
        res.json()["error"],
        json!("step_up_required"),
        "{}",
        res.text()
    );
    let res = send_with(right).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    delete_users(&state, &[support.id, target.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_support_account_without_a_factor_gets_admin_mfa_required() {
    // DB-backed. The admin MFA rule runs for every console role that passes the table.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.admin_mfa_required = true).await;
    let app = app_for(state.clone()).await;
    let mut ids = Vec::new();
    for role in [UserRole::ReadOnly, UserRole::Support] {
        let (user, token) = user_with_token(&state, role).await;
        ids.push(user.id);
        let res = hit(&app, "GET", "/admin/stats", &token).await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{role:?}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], json!("admin_mfa_required"), "{role:?}");
    }
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bearer_token_is_refused_for_every_role() {
    // DB-backed. `x-test-raw` switches the test router's cookie shim off; without it the shim
    // would turn the bearer into a cookie and this test would pass for no reason.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let mut ids = Vec::new();
    for role in ROLES {
        let (user, token) = user_with_token(&state, role).await;
        ids.push(user.id);
        for uri in ["/admin/stats", "/admin/users", "/clients", "/metrics"] {
            let req = axum::http::Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                .header(RAW_REQUEST_HEADER, "1")
                .body(axum::body::Body::empty())
                .unwrap();
            let res = crate::test_support::send(&app, req).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{role:?} {uri}");
            assert_eq!(res.json()["error"], json!("console_session_required"));
        }
    }
    delete_users(&state, &ids).await;
}

/// The `GET /admin/users/:id/<suffix>` reads and the `view` each records.
const AUDITED_USER_READS: [(&str, &str); 5] = [
    ("mfa", "mfa"),
    ("devices", "devices"),
    ("identities", "identities"),
    ("login-history", "login_history"),
    ("memberships", "memberships"),
];

#[tokio::test(flavor = "multi_thread")]
async fn every_support_allowed_user_read_writes_admin_user_viewed() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    // A Support read of a person added to the table without an audit row fails here.
    let support_reads: Vec<&str> = CONSOLE_ROUTE_ROLES
        .iter()
        .filter(|(m, p, role)| {
            *m == "GET" && *role <= ConsoleRole::Support && p.starts_with("/admin/users/:id/")
        })
        .map(|(_, p, _)| &p["/admin/users/:id/".len()..])
        .collect();
    let mut covered: Vec<&str> = AUDITED_USER_READS.iter().map(|(s, _)| *s).collect();
    covered.sort_unstable();
    let mut listed = support_reads.clone();
    listed.sort_unstable();
    assert_eq!(
        listed, covered,
        "a person-level read in the table has no audit assertion"
    );

    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (support, token) = user_with_token(&state, UserRole::Support).await;
    let target = make_user(&state, UserStatus::Active, UserRole::User).await;
    for (suffix, _) in AUDITED_USER_READS {
        let res = hit(
            &app,
            "GET",
            &format!("/admin/users/{}/{suffix}", target.id),
            &token,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{suffix}: {}", res.text());
    }
    let res = hit(
        &app,
        "GET",
        &format!("/admin/sessions?user_id={}", target.id),
        &token,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = hit(&app, "GET", &format!("/admin/users/{}", target.id), &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let events = state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            actor_id: Some(support.id.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    let viewed: Vec<_> = events
        .iter()
        .filter(|e| e.key == key::ADMIN_USER_VIEWED)
        .collect();
    for (_, view) in AUDITED_USER_READS.iter().chain([&("", "sessions")]) {
        let hits: Vec<_> = viewed
            .iter()
            .filter(|e| e.metadata.as_ref().and_then(|m| m["view"].as_str()) == Some(*view))
            .collect();
        assert_eq!(hits.len(), 1, "one Admin.User.Viewed row for {view}");
        assert_eq!(hits[0].user_id, target.id, "{view}");
        // The row names ids and the view, never the person's address.
        let text = serde_json::to_string(&hits[0]).unwrap();
        assert!(!text.contains(&target.email), "{view}: {text}");
    }
    // `get_user` already wrote its own, with no `view`.
    assert!(
        viewed.iter().any(|e| {
            e.metadata.as_ref().and_then(|m| m.get("view")).is_none()
                && serde_json::to_string(&e.targets)
                    .unwrap()
                    .contains(&target.id.to_string())
        }),
        "no Admin.User.Viewed row for the record read: {viewed:?}"
    );
    delete_users(&state, &[support.id, target.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_console_route_is_still_rate_limited_for_every_role() {
    // DB-backed. The sweep raises the limit; this keeps the production limit (30 a minute per
    // address) under test for each kind of caller, because the limiter runs before the role gate.
    if test_database_url().is_none() {
        return;
    }
    for role in ROLES {
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, role).await;
        let mut limited = 0;
        for _ in 0..40 {
            if hit(&app, "GET", "/admin/stats", &token).await.status
                == StatusCode::TOO_MANY_REQUESTS
            {
                limited += 1;
            }
        }
        assert_eq!(limited, 10, "{role:?}: 40 requests against a limit of 30");
        delete_users(&state, &[user.id]).await;
    }
}

// ── Target and self rules for the new roles (CR3) ────────────────────────────────────────────

/// What a person-targeting repair or write answers, by `(method, uri)`.
fn person_repairs(id: Uuid) -> Vec<(&'static str, String)> {
    vec![
        ("POST", format!("/admin/users/{id}/unlock")),
        ("POST", format!("/admin/users/{id}/password-reset")),
        ("POST", format!("/admin/users/{id}/sessions/revoke")),
        ("POST", format!("/admin/users/{id}/verification-email")),
        ("POST", format!("/admin/users/{id}/sign-in-link")),
        ("POST", format!("/admin/users/{id}/invite")),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn support_cannot_unlock_reset_or_revoke_for_an_account_with_any_console_role() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (support, token) = user_with_token(&state, UserRole::Support).await;
    let mut ids = vec![support.id];
    for role in [
        UserRole::ReadOnly,
        UserRole::Support,
        UserRole::Admin,
        UserRole::SuperAdmin,
    ] {
        let target = make_user(&state, UserStatus::Active, role).await;
        ids.push(target.id);
        for (method, uri) in person_repairs(target.id) {
            let res = hit(&app, method, &uri, &token).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{role:?} {uri}: {}",
                res.text()
            );
            assert_eq!(error_text(&res), SUPER_ADMIN_REQUIRED, "{role:?} {uri}");
        }
        // A session of that account cannot be ended either.
        let session = lullaby_common::Session::new(
            target.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&session).await.unwrap();
        let res = hit(
            &app,
            "DELETE",
            &format!("/admin/sessions/{}", session.id),
            &token,
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{role:?}: {}",
            res.text()
        );
        assert!(
            state
                .storage
                .sessions()
                .get(session.id)
                .await
                .unwrap()
                .is_some(),
            "{role:?}: the session was ended"
        );
    }
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_cannot_act_on_a_support_account() {
    // DB-backed. Support is a console role, so the "any console role needs an Owner" rule holds
    // for an Admin actor too, as it does for an Admin target.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (admin, token) = user_with_token(&state, UserRole::Admin).await;
    let mut ids = vec![admin.id];
    for role in [UserRole::ReadOnly, UserRole::Support] {
        let target = make_user(&state, UserStatus::Active, role).await;
        ids.push(target.id);
        for (method, uri) in person_repairs(target.id).into_iter().chain([
            ("PATCH", format!("/admin/users/{}", target.id)),
            ("PUT", format!("/admin/users/{}/status", target.id)),
            ("PUT", format!("/admin/users/{}/verification", target.id)),
        ]) {
            let res = hit_valid(&app, method, &uri, &token).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{role:?} {method} {uri}: {}",
                res.text()
            );
        }
        let reloaded = state.storage.users().get(target.id).await.unwrap().unwrap();
        assert_eq!(reloaded.role, role);
        assert_eq!(reloaded.status, UserStatus::Active);
    }
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_can() {
    // DB-backed. The positive control of the two tests above: an Owner acts on every console
    // role, including a Support account.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (owner, token) = user_with_token(&state, UserRole::SuperAdmin).await;
    let mut ids = vec![owner.id];
    for role in [UserRole::ReadOnly, UserRole::Support, UserRole::Admin] {
        let target = locked_user(&state, role, UserStatus::Active).await;
        ids.push(target.id);
        let res = hit(
            &app,
            "POST",
            &format!("/admin/users/{}/unlock", target.id),
            &token,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{role:?}: {}", res.text());
        assert!(!is_locked(&state, target.id).await, "{role:?}");
        let res = hit(
            &app,
            "POST",
            &format!("/admin/users/{}/sessions/revoke", target.id),
            &token,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{role:?}: {}", res.text());
    }
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_role_changes_its_own_role_or_security_details() {
    // DB-backed. Whatever a caller's role, the routes that change how an account is secured or
    // what it may do refuse the caller's own account: by the role gate below Admin, and by
    // `own_account` at Admin and above. Nothing changes.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let mut ids = Vec::new();
    for role in [
        UserRole::ReadOnly,
        UserRole::Support,
        UserRole::Admin,
        UserRole::SuperAdmin,
    ] {
        let (me, token) = user_with_token(&state, role).await;
        ids.push(me.id);
        let before = state.storage.users().get(me.id).await.unwrap().unwrap();
        for (method, uri) in [
            ("PUT", format!("/admin/users/{}/role", me.id)),
            ("PATCH", format!("/admin/users/{}", me.id)),
            ("POST", format!("/admin/users/{}/password-reset", me.id)),
            ("POST", format!("/admin/users/{}/sessions/revoke", me.id)),
            ("DELETE", format!("/admin/users/{}/mfa/totp", me.id)),
            ("PUT", format!("/admin/users/{}/verification", me.id)),
        ] {
            let res = hit_valid(&app, method, &uri, &token).await;
            assert!(
                res.status == StatusCode::FORBIDDEN,
                "{role:?} {method} {uri} on its own account: {} {}",
                res.status,
                res.text()
            );
        }
        let after = state.storage.users().get(me.id).await.unwrap().unwrap();
        assert_eq!(
            (after.role, after.status),
            (before.role, before.status),
            "{role:?}"
        );
        assert_eq!(after.email, before.email, "{role:?}");
    }
    delete_users(&state, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn impersonation_refuses_a_target_with_any_console_role() {
    // DB-backed. Impersonation is Owner-only and its target must hold no console role at all, so
    // Support and Read-only holders cannot be impersonated either.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (owner, token) = user_with_token(&state, UserRole::SuperAdmin).await;
    let mut ids = vec![owner.id];
    for role in [
        UserRole::ReadOnly,
        UserRole::Support,
        UserRole::Admin,
        UserRole::SuperAdmin,
    ] {
        let target = make_user(&state, UserStatus::Active, role).await;
        ids.push(target.id);
        let res = authed(
            &app,
            Method::POST,
            &format!("/admin/impersonate/{}", target.id),
            &token,
            Some(&json!({ "reason": "console role target" })),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{role:?}: {}",
            res.text()
        );
    }
    delete_users(&state, &ids).await;
}

// ── GET /admin/console-roles (CR4) ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn console_roles_is_open_to_every_console_role_and_closed_to_users() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let mut ids = Vec::new();
    for role in ROLES {
        let (user, token) = user_with_token(&state, role).await;
        ids.push(user.id);
        let res = hit(&app, "GET", "/admin/console-roles", &token).await;
        if console_role(role).is_some() {
            assert_eq!(res.status, StatusCode::OK, "{role:?}: {}", res.text());
            let body = res.json();
            let roles: Vec<_> = body["roles"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    (
                        r["role"].as_str().unwrap().to_string(),
                        r["label"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            assert_eq!(roles.len(), 4);
            assert_eq!(
                roles[1],
                ("support".to_string(), "Console support".to_string())
            );
            // The minimums come from the table the middleware enforces.
            let caps = &body["capabilities"];
            assert_eq!(caps["stats.read"], json!("read_only"));
            assert_eq!(caps["users.read"], json!("support"));
            assert_eq!(caps["users.unlock"], json!("support"));
            assert_eq!(caps["users.metadata"], json!("admin"));
            assert_eq!(caps["users.export"], json!("admin"));
            assert_eq!(caps["users.role"], json!("super_admin"));
            assert_eq!(caps["log_streams.write"], json!("super_admin"));
            // No `[openfga]` in the test state: the mirror's page is hidden.
            assert!(caps.get("authz.read").is_none(), "{caps}");
            assert!(caps.get("authz.repair").is_none(), "{caps}");
        } else {
            assert!(refused_by_role(&res), "{role:?}: {}", res.text());
        }
    }
    delete_users(&state, &ids).await;
}

/// A webhook address can carry a token in its path or query, so a role below Admin reads only
/// `scheme://host` and a `url_masked` flag; an Admin and an Owner read the whole address and no
/// flag.
#[tokio::test(flavor = "multi_thread")]
async fn webhook_addresses_are_cut_to_scheme_and_host_below_admin() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let full = "https://hooks.example.com:8443/in/tok_secret123?key=abc#frag";
    let (owner, owner_token) = user_with_token(&state, UserRole::SuperAdmin).await;
    let id = Uuid::new_v4();
    state
        .storage
        .webhooks()
        .create_hook(&lullaby_storage::webhooks::NewWebhook {
            id,
            url: full,
            secret: "whsec_test_secret_0123456789",
            events: &[],
            include_pii: false,
            enabled: true,
            description: None,
            created_by: owner.id,
        })
        .await
        .unwrap();

    let mut ids = vec![owner.id];
    for (role, masked) in [
        (UserRole::ReadOnly, true),
        (UserRole::Support, true),
        (UserRole::Admin, false),
    ] {
        let (user, token) = user_with_token(&state, role).await;
        ids.push(user.id);
        let list = authed(&app, Method::GET, "/admin/webhooks", &token, None).await;
        assert_eq!(list.status, StatusCode::OK, "{role:?}: {}", list.text());
        let one = authed(
            &app,
            Method::GET,
            &format!("/admin/webhooks/{id}"),
            &token,
            None,
        )
        .await;
        // One webhook is not on the read list of the roles below Admin (403); the view is
        // masked for them all the same.
        assert_eq!(
            one.status,
            if masked {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            },
            "{role:?}: {}",
            one.text()
        );
        let listed = list
            .json()
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["id"] == id.to_string())
            .cloned()
            .unwrap();
        let mut views = vec![("list", listed)];
        if !masked {
            views.push(("one", one.json()));
        }
        for (what, hook) in views {
            if masked {
                assert_eq!(
                    hook["url"], "https://hooks.example.com:8443",
                    "{role:?} {what}"
                );
                assert_eq!(hook["url_masked"], true, "{role:?} {what}");
                assert!(
                    !hook.to_string().contains("tok_secret123"),
                    "{role:?} {what}: {hook}"
                );
            } else {
                assert_eq!(hook["url"], full, "{role:?} {what}");
                assert!(hook.get("url_masked").is_none(), "{role:?} {what}: {hook}");
            }
        }
    }
    let one = authed(
        &app,
        Method::GET,
        &format!("/admin/webhooks/{id}"),
        &owner_token,
        None,
    )
    .await;
    assert_eq!(one.json()["url"], full);
    assert!(one.json().get("url_masked").is_none());

    let _ = state.storage.webhooks().delete(id).await;
    delete_users(&state, &ids).await;
}
