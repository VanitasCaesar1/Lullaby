//! The browser session end to end through the real router (site/content/docs/operations/admin-console.mdx).
//! DB-backed: every test returns at once when `LULLABY_TEST_DATABASE_URL` is unset.
//!
//! Requests here go through `test_support::cookie_request` or carry `x-test-raw`, so the
//! test router's bearer-to-cookie shim never rewrites them.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::{
    MemberRole, Organization, OrganizationMember, Session, User, UserRole, UserStatus,
};
use lullaby_core::JwtService;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::cookies::SESSION_COOKIE;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, browser_session, browser_session_signed_in_with, cookie_request, send,
    test_database_url, test_state, test_state_with, TestResponse, AMR_PASSWORD_TOTP,
    RAW_REQUEST_HEADER,
};
use crate::AppState;

const ORIGIN: &str = "http://localhost:3005";

/// A request exactly as written: a bearer, no cookie, whatever headers the test adds.
async fn raw(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> TestResponse {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(RAW_REQUEST_HEADER, "1");
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    send(app, b.body(body).unwrap()).await
}

fn bearer(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
}

/// A web-class session of `user` that has not been exchanged yet: its sign-in refresh token and
/// an access token bound to it.
async fn fresh_sign_in(
    state: &AppState,
    user: &User,
    client_id: Option<&str>,
) -> (String, String, Uuid) {
    let refresh = format!("rt-{}", Uuid::new_v4());
    let mut session = Session::new(
        user.id,
        JwtService::hash_refresh_token(&refresh),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    session.client_id = client_id.map(str::to_string);
    state.storage.sessions().create(&session).await.unwrap();
    let access = state
        .jwt_service
        .create_access_token_with_session(
            user.id,
            &user.email,
            None,
            None,
            None,
            None,
            client_id,
            session.id,
        )
        .unwrap();
    (refresh, access, session.id)
}

fn set_cookie(res: &TestResponse) -> String {
    res.headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

fn secret_of(set_cookie: &str) -> String {
    set_cookie
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .and_then(|rest| rest.split(';').next())
        .unwrap_or_default()
        .to_string()
}

async fn exchange(app: &Router, origin: Option<&str>, body: Value) -> TestResponse {
    let mut h = Vec::new();
    if let Some(o) = origin {
        h.push(("origin", o.to_string()));
    }
    raw(app, Method::POST, "/web/session", &h, Some(body)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bearer_token_is_refused_on_every_console_route() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (token, _) = session_token(&state, &admin).await;
    for (method, uri) in [
        (Method::GET, "/admin/users"),
        (Method::GET, "/admin/stats"),
        (Method::POST, "/admin/users"),
        (
            Method::DELETE,
            "/admin/sessions/00000000-0000-0000-0000-000000000000",
        ),
        (Method::GET, "/clients"),
        (Method::GET, "/metrics"),
        (Method::GET, "/admin/rights-requests"),
    ] {
        let res = raw(
            &app,
            method.clone(),
            uri,
            &[bearer(&token)],
            Some(json!({})),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_eq!(
            res.json(),
            json!({ "error": "console_session_required", "message": "A console session is required" }),
            "{method} {uri}"
        );
    }
    // Any scheme, and a bearer next to a valid cookie: the bearer decides, and it is refused.
    let (secret, _) = browser_session(&state, &admin).await;
    let res = raw(
        &app,
        Method::GET,
        "/admin/stats",
        &[
            ("authorization", "Basic dXNlcjpwYXNz".to_string()),
            ("cookie", format!("{SESSION_COOKIE}={secret}")),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = raw(
        &app,
        Method::GET,
        "/admin/stats",
        &[
            bearer(&token),
            ("cookie", format!("{SESSION_COOKIE}={secret}")),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // The same account through its cookie is in.
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_impersonation_token_is_refused_on_console_routes() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let target = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = state
        .jwt_service
        .create_impersonation_token(
            target.id,
            &target.email,
            None,
            None,
            owner.id,
            &owner.email,
            None,
            Uuid::new_v4(),
            300,
            None,
        )
        .unwrap();
    let res = raw(&app, Method::GET, "/admin/users", &[bearer(&token)], None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // It cannot be turned into a cookie either: it has no refresh token and no session.
    let res = exchange(
        &app,
        Some(ORIGIN),
        json!({ "refresh_token": token, "access_token": token }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cookie_opens_console_and_account_routes() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (secret, session) = browser_session(&state, &admin).await;

    for uri in ["/admin/users", "/admin/stats", "/clients"] {
        let res = cookie_request(&app, Method::GET, uri, &secret, None, None).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    }
    // An account route takes it too, and `/profile` reports what a token would have carried.
    let res = cookie_request(&app, Method::GET, "/profile", &secret, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["id"], json!(admin.id.to_string()));
    // A write passes with the right Origin.
    let res = cookie_request(&app, Method::GET, "/sessions", &secret, Some(ORIGIN), None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(
        res.text().contains(&session.to_string()),
        "the cookie's session is listed"
    );

    // A plain account has no console role; a wrong or empty secret is nobody.
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (user_secret, _) = browser_session(&state, &user).await;
    let res = cookie_request(&app, Method::GET, "/admin/users", &user_secret, None, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(
        res.json(),
        json!({ "error": "console_role_required", "message": "Your console role is not enough for this" })
    );
    for bad in ["nope", ""] {
        let res = cookie_request(&app, Method::GET, "/admin/users", bad, None, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{bad:?}");
    }
    let res = raw(&app, Method::GET, "/admin/users", &[], None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "no credential at all");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_or_missing_origin_cannot_use_the_cookie() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (secret, _) = browser_session(&state, &owner).await;
    let victim = make_user(&state, UserStatus::Active, UserRole::User).await;
    let delete = format!("/admin/users/{}", victim.id);

    let refused = |res: &TestResponse, what: &str| {
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{what}: {}", res.text());
        assert_eq!(
            res.json(),
            json!({ "error": "origin_refused", "message": "The request came from an origin that is not allowed" }),
            "{what}"
        );
    };
    for origin in [
        "https://lullaby.test",
        "https://evil.example",
        "null",
        "http://localhost:3006",
    ] {
        let res = cookie_request(
            &app,
            Method::GET,
            "/admin/users",
            &secret,
            Some(origin),
            None,
        )
        .await;
        refused(&res, &format!("GET from {origin}"));
        let res = cookie_request(&app, Method::DELETE, &delete, &secret, Some(origin), None).await;
        refused(&res, &format!("DELETE from {origin}"));
        let res = cookie_request(&app, Method::GET, "/profile", &secret, Some(origin), None).await;
        refused(&res, &format!("account GET from {origin}"));
    }
    // A write with no Origin at all.
    let res = cookie_request(&app, Method::DELETE, &delete, &secret, None, None).await;
    refused(&res, "DELETE with no Origin");
    let res = cookie_request(
        &app,
        Method::POST,
        "/admin/users",
        &secret,
        None,
        Some(json!({})),
    )
    .await;
    refused(&res, "POST with no Origin");
    // Fetch metadata says another site, even with the right Origin; "none" is for reads only.
    let h = |site: &str, origin: bool| {
        let mut v = vec![
            ("cookie", format!("{SESSION_COOKIE}={secret}")),
            ("sec-fetch-site", site.to_string()),
        ];
        if origin {
            v.push(("origin", ORIGIN.to_string()));
        }
        v
    };
    let res = raw(
        &app,
        Method::GET,
        "/admin/users",
        &h("same-site", true),
        None,
    )
    .await;
    refused(&res, "same-site");
    let res = raw(
        &app,
        Method::GET,
        "/admin/users",
        &h("cross-site", false),
        None,
    )
    .await;
    refused(&res, "cross-site");
    let res = raw(&app, Method::DELETE, &delete, &h("none", false), None).await;
    refused(&res, "none on a write");
    let res = raw(&app, Method::GET, "/admin/users", &h("none", false), None).await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a typed address may read: {}",
        res.text()
    );
    let res = raw(
        &app,
        Method::GET,
        "/admin/users",
        &h("same-origin", true),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);

    // Nothing was deleted by any refused request.
    assert!(state
        .storage
        .users()
        .get(victim.id)
        .await
        .unwrap()
        .is_some());
    // A refused origin never spends a step-up proof (the layer is behind the origin check).
    // Another origin's bearer is unaffected: the cookie is not consulted for it.
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;
    let res = raw(
        &app,
        Method::GET,
        "/profile",
        &[
            bearer(&token),
            ("origin", "https://lullaby.test".to_string()),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_exchange_sets_the_cookie_once_and_a_replay_revokes_the_session() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (refresh, access, session_id) = fresh_sign_in(&state, &admin, None).await;
    let body = json!({ "refresh_token": refresh, "access_token": access });

    let res = exchange(&app, Some(ORIGIN), body.clone()).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let cookie = set_cookie(&res);
    let secret = secret_of(&cookie);
    assert_eq!(secret.len(), 43, "32 random bytes, base64url: {cookie}");
    for part in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(part), "{part} in {cookie}");
    }
    assert!(!cookie.contains("Domain"));
    // The cookie opens the console; only its hash is stored.
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = state
        .storage
        .sessions()
        .get(session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.refresh_token_hash.contains(&secret));
    assert!(state
        .storage
        .sessions()
        .get_by_browser_secret(&secret)
        .await
        .unwrap()
        .is_none());

    // The sign-in refresh token is spent: `/refresh` cannot use it, and presenting it again
    // (here to the exchange) revokes the session and the cookie with it.
    let res = exchange(&app, Some(ORIGIN), body).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        res.json(),
        json!({ "error": "invalid_session", "message": "The session is missing or no longer valid" })
    );
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "the replay revoked it"
    );
    assert!(
        state
            .storage
            .sessions()
            .get(session_id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spent_refresh_token_at_refresh_revokes_the_browser_session() {
    if test_database_url().is_none() {
        return;
    }
    // The old-bundle tab: it still holds the refresh token the exchange spent.
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (refresh, access, _) = fresh_sign_in(&state, &user, None).await;
    let res = exchange(
        &app,
        Some(ORIGIN),
        json!({ "refresh_token": refresh, "access_token": access }),
    )
    .await;
    let secret = secret_of(&set_cookie(&res));
    let res = raw(
        &app,
        Method::POST,
        "/refresh",
        &[],
        Some(json!({ "refresh_token": refresh })),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_exchange_refuses_what_it_must() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    // Origin: foreign and missing are refused, and nothing is spent.
    let (refresh, access, sid) = fresh_sign_in(&state, &user, None).await;
    let body = json!({ "refresh_token": refresh, "access_token": access });
    for origin in [Some("https://lullaby.test"), None] {
        let res = exchange(&app, origin, body.clone()).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin:?}");
        assert_eq!(
            res.json(),
            json!({ "error": "origin_refused", "message": "The request came from an origin that is not allowed" })
        );
    }
    assert!(
        !state
            .storage
            .sessions()
            .get(sid)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );

    // The access token is required, and must be this session's.
    for bad in [
        json!({ "refresh_token": refresh }),
        json!({ "refresh_token": refresh, "access_token": "" }),
        json!({ "refresh_token": refresh, "access_token": "garbage" }),
    ] {
        let res = exchange(&app, Some(ORIGIN), bad.clone()).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{bad}");
    }
    let (_, other_access, _) = fresh_sign_in(&state, &user, None).await;
    let res = exchange(
        &app,
        Some(ORIGIN),
        json!({ "refresh_token": refresh, "access_token": other_access }),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "another session's access token"
    );

    // A native-class session never becomes a cookie.
    let (n_refresh, n_access, _) = fresh_sign_in(&state, &user, Some("test-native")).await;
    let res = exchange(
        &app,
        Some(ORIGIN),
        json!({ "refresh_token": n_refresh, "access_token": n_access }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "native class");

    // The retired one-time migration: `migrate` no longer waives the access token.
    let res = exchange(
        &app,
        Some(ORIGIN),
        json!({ "refresh_token": refresh, "migrate": true }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({ "error": "invalid_session", "message": "The session is missing or no longer valid" })
    );
    assert!(set_cookie(&res).is_empty());
}

/// Only a session the hosted Lullaby sign-in created (no client; the hosted SSO sign-in makes
/// one too) becomes a cookie. A website-BFF session, a desktop-app session, a third-party client's
/// session and one of the retired `legacy-sso` client are refused, and nothing about them changes.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_hosted_sign_in_session_becomes_a_cookie() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let third_party = format!("partner-{}", Uuid::new_v4());
    for client in ["test-web", "test-web-2", "legacy-sso", third_party.as_str()] {
        // The access token verifies: the refusal is the session's client, not the token.
        state.jwt_service.add_expected_audience(client);
        let (refresh, access, sid) = fresh_sign_in(&state, &user, Some(client)).await;
        assert!(state.jwt_service.verify_access_token(&access).is_ok());
        let res = exchange(
            &app,
            Some(ORIGIN),
            json!({ "refresh_token": refresh, "access_token": access }),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{client}");
        assert_eq!(
            res.json(),
            json!({ "error": "invalid_session", "message": "The session is missing or no longer valid" }),
            "{client}"
        );
        assert!(set_cookie(&res).is_empty(), "{client}");
        let row = state.storage.sessions().get(sid).await.unwrap().unwrap();
        assert!(!row.is_revoked, "{client}: a refusal changes nothing");
        assert_eq!(
            row.refresh_token_hash,
            JwtService::hash_refresh_token(&refresh),
            "{client}: the app keeps its refresh token"
        );
    }

    let (refresh, access, _) = fresh_sign_in(&state, &user, None).await;
    let res = exchange(
        &app,
        Some(ORIGIN),
        json!({ "refresh_token": refresh, "access_token": access }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_and_revocation_end_the_cookie() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;

    // DELETE /web/session: origin first, then it revokes and clears.
    let (secret, session) = browser_session(&state, &admin).await;
    let cookie_h = ("cookie", format!("{SESSION_COOKIE}={secret}"));
    let res = raw(
        &app,
        Method::DELETE,
        "/web/session",
        std::slice::from_ref(&cookie_h),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "no Origin");
    assert!(
        !state
            .storage
            .sessions()
            .get(session)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    let res = raw(
        &app,
        Method::DELETE,
        "/web/session",
        &[cookie_h.clone(), ("origin", ORIGIN.to_string())],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(set_cookie(&res).contains("Max-Age=0"));
    assert!(
        state
            .storage
            .sessions()
            .get(session)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // Signing out with no cookie is still 204.
    let res = raw(
        &app,
        Method::DELETE,
        "/web/session",
        &[("origin", ORIGIN.to_string())],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    // An administrator revoking the person's sessions ends the cookie at once.
    let victim = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (v_secret, v_session) = browser_session(&state, &victim).await;
    let res = cookie_request(&app, Method::GET, "/admin/stats", &v_secret, None, None).await;
    assert_eq!(res.status, StatusCode::OK);
    let (o_secret, _) = browser_session(&state, &admin).await;
    let res = cookie_request(
        &app,
        Method::DELETE,
        &format!("/admin/sessions/{v_session}"),
        &o_secret,
        Some(ORIGIN),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = cookie_request(&app, Method::GET, "/admin/stats", &v_secret, None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // Suspension and the idle/absolute deadlines too.
    let (s_secret, _) = browser_session(&state, &victim).await;
    let mut suspended = state.storage.users().get(victim.id).await.unwrap().unwrap();
    suspended.status = UserStatus::Suspended;
    state
        .storage
        .users()
        .set_status(suspended.id, suspended.status)
        .await
        .unwrap();
    let res = cookie_request(&app, Method::GET, "/admin/stats", &s_secret, None, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(
        res.json(),
        json!({ "error": "account_suspended", "message": "This account is suspended" })
    );
    let res = cookie_request(&app, Method::GET, "/profile", &s_secret, None, None).await;
    assert_eq!(
        res.json(),
        json!({ "error": "account_suspended", "message": "This account is suspended" })
    );

    let (e_secret, e_session) = browser_session(&state, &admin).await;
    let mut ended = state
        .storage
        .sessions()
        .get(e_session)
        .await
        .unwrap()
        .unwrap();
    ended.expires_at = chrono::Utc::now() - chrono::Duration::minutes(1);
    state.storage.sessions().update(&ended).await.unwrap();
    let res = cookie_request(&app, Method::GET, "/admin/stats", &e_secret, None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "an ended session");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_role_and_step_up_and_mfa_hold_under_the_cookie() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| {
        c.security.console_step_up_required = true;
        c.security.admin_mfa_required = true;
    })
    .await;
    let app = app_for(state.clone()).await;
    let mut admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (secret, _) = browser_session(&state, &admin).await;

    // Admin MFA: no second factor, no console. Once one is enabled, a cookie whose sign-in did
    // not use it is told to sign in again; one whose sign-in used it opens the console.
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(
        res.json(),
        json!({
            "error": "admin_mfa_required",
            "message": "Your administrator account needs a second factor to use the console",
        })
    );
    admin.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
    admin.totp_enabled = true;
    state.storage.users().update(&admin).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(
            admin.id,
            admin.totp_secret.as_deref(),
            admin.totp_enabled,
            &admin.backup_codes,
        )
        .await
        .unwrap();
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(
        res.json(),
        json!({
            "error": "admin_mfa_sign_in_required",
            "message": "Sign in again with your second factor to use the console",
        })
    );
    let (secret, session) = browser_session_signed_in_with(&state, &admin, AMR_PASSWORD_TOTP).await;
    let res = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // An Admin cannot reach an Owner route, and is refused before any proof is spent.
    let mut target = make_user(&state, UserStatus::Active, UserRole::User).await;
    // A console role goes only to an account with a verified address.
    target.email_verified = true;
    state.storage.users().update(&target).await.unwrap();
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            admin.id,
            session,
            "console_role_change",
            chrono::Utc::now() + chrono::Duration::seconds(300),
        )
        .await
        .unwrap();
    let put = |secret: &str, proof: &str| {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/admin/users/{}/role", target.id))
            .header(RAW_REQUEST_HEADER, "1")
            .header(header::COOKIE, format!("{SESSION_COOKIE}={secret}"))
            .header(header::ORIGIN, ORIGIN)
            .header("x-lullaby-step-up", proof.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "role": "admin" }).to_string()))
            .unwrap();
        let app = app.clone();
        async move { send(&app, req).await }
    };
    let res = put(&secret, &proof).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(
        res.json(),
        json!({ "error": "console_role_required", "message": "Your console role is not enough for this" })
    );
    let delete = cookie_request(
        &app,
        Method::DELETE,
        &format!("/admin/users/{}", target.id),
        &secret,
        Some(ORIGIN),
        None,
    )
    .await;
    assert_eq!(
        delete.json(),
        json!({ "error": "console_role_required", "message": "Your console role is not enough for this" })
    );
    // The proof is still there: an Owner on a second session spends one made for that session
    // only. Another session's proof is not accepted.
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let mut owner_row = state.storage.users().get(owner.id).await.unwrap().unwrap();
    owner_row.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
    owner_row.totp_enabled = true;
    state.storage.users().update(&owner_row).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(
            owner_row.id,
            owner_row.totp_secret.as_deref(),
            owner_row.totp_enabled,
            &owner_row.backup_codes,
        )
        .await
        .unwrap();
    let (o_secret, o_session) =
        browser_session_signed_in_with(&state, &owner, AMR_PASSWORD_TOTP).await;
    let (_, other_session) = browser_session(&state, &owner).await;
    let mint = |session: Uuid| {
        let state = state.clone();
        let owner_id = owner.id;
        async move {
            let proof = format!("spt_{}", Uuid::new_v4());
            state
                .storage
                .step_up_proofs()
                .insert_step_up_proof(
                    &JwtService::hash_refresh_token(&proof),
                    owner_id,
                    session,
                    "console_role_change",
                    chrono::Utc::now() + chrono::Duration::seconds(300),
                )
                .await
                .unwrap();
            proof
        }
    };
    let foreign = mint(other_session).await;
    let res = put(&o_secret, &foreign).await;
    assert_eq!(
        res.json(),
        json!({ "error": "step_up_required", "message": crate::handlers::console_guard::STEP_UP_MESSAGE }),
        "another session's proof"
    );
    let res = put(&o_secret, "").await;
    assert_eq!(
        res.json(),
        json!({ "error": "step_up_required", "message": crate::handlers::console_guard::STEP_UP_MESSAGE }),
        "no proof"
    );
    let mine = mint(o_session).await;
    let res = put(&o_secret, &mine).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = put(&o_secret, &mine).await;
    assert_eq!(
        res.json(),
        json!({ "error": "step_up_required", "message": crate::handlers::console_guard::STEP_UP_MESSAGE }),
        "spent once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_admin_power_on_organization_routes_is_the_cookie_s_alone() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Cookie {tag}"),
        format!("cookie-{tag}"),
        Uuid::new_v4(),
    );
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, _) = session_token(&state, &admin).await;
    let (secret, _) = browser_session(&state, &admin).await;
    let uri = format!("/organizations/{}", org.id);

    // Not a member: the access token of a console admin is an ordinary user's here.
    let res = raw(&app, Method::GET, &uri, &[bearer(&token)], None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // The browser session has the platform-admin power.
    let res = cookie_request(&app, Method::GET, &uri, &secret, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_organization_on_a_cookie_stores_it_on_the_session_and_returns_no_token() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let tag = Uuid::new_v4().simple().to_string();
    let store = state.storage.organizations();
    let org = Organization::new(format!("Sw {tag}"), format!("sw-{tag}"), Uuid::new_v4());
    store.create_organization(&org).await.unwrap();
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    store
        .add_member(&OrganizationMember::new(
            org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let (secret, session) = browser_session(&state, &user).await;

    let res = cookie_request(&app, Method::GET, "/profile", &secret, None, None).await;
    let profile = res.json();
    assert_eq!(
        profile["tenants"][0]["id"],
        json!(org.id.to_string()),
        "{profile}"
    );
    assert!(
        profile["active_org"].is_null(),
        "no organization chosen yet"
    );

    let res = cookie_request(
        &app,
        Method::POST,
        "/switch-org",
        &secret,
        Some(ORIGIN),
        Some(json!({ "org_id": org.id })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert!(body.get("access_token").is_none(), "{body}");
    assert_eq!(body["active_org"]["org_id"], json!(org.id.to_string()));
    let stored = state
        .storage
        .sessions()
        .get(session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.org_id, Some(org.id));
    let res = cookie_request(&app, Method::GET, "/profile", &secret, None, None).await;
    assert_eq!(res.json()["active_org"]["id"], json!(org.id.to_string()));

    // A bearer caller still gets a token, and `/profile` for it has none of the new fields.
    let (token, _) = session_token(&state, &user).await;
    let res = raw(
        &app,
        Method::POST,
        "/switch-org",
        &[bearer(&token)],
        Some(json!({ "org_id": org.id })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["access_token"].is_string());
    let res = raw(&app, Method::GET, "/profile", &[bearer(&token)], None).await;
    assert!(res.json().get("tenants").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_request_claims_of_a_cookie_are_the_documented_mapping() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    user.name = Some("Ada".into());
    let org = Uuid::new_v4();
    let mut session = Session::new(
        user.id,
        "h".into(),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    session.org_id = Some(org);
    let now = chrono::Utc::now();
    session.assurance = lullaby_common::SessionAssurance {
        amr: vec!["pwd".into(), "otp".into()],
        acr: Some("urn:lullaby:strong".into()),
        auth_time: Some(now),
    };
    let c = crate::web_session::request_claims(&state, &session, &user, now);
    assert_eq!(c.sub, user.id.to_string());
    assert_eq!(c.sid.as_deref(), Some(session.id.to_string().as_str()));
    // The address only once the account proved it (security audit 30 Oct 2026).
    assert_eq!(c.email, "");
    assert_eq!(c.email_verified, None);
    user.email_verified = true;
    let c = crate::web_session::request_claims(&state, &session, &user, now);
    assert_eq!(c.email, user.email);
    assert_eq!(c.email_verified, Some(true));
    assert_eq!(c.name.as_deref(), Some("Ada"));
    assert_eq!(c.iss, state.config.jwt.issuer);
    assert_eq!(c.aud, Some(vec![state.config.jwt.issuer.clone()]));
    assert_eq!(c.exp, session.expires_at.timestamp());
    assert_eq!(c.org_id, Some(org.to_string()));
    assert_eq!(c.amr, vec!["pwd".to_string(), "otp".to_string()]);
    assert_eq!(c.acr.as_deref(), Some("urn:lullaby:strong"));
    assert_eq!(c.auth_time, Some(now.timestamp()));
    assert!(c.act.is_none() && c.impersonator_id.is_none());
    assert!(c.roles.is_none() && c.lullaby.is_none() && c.scope.is_none() && c.jti.is_none());
    // A migrated session has no assurance: empty amr, no acr, no auth_time (fail closed).
    session.assurance = lullaby_common::SessionAssurance::default();
    let c = crate::web_session::request_claims(&state, &session, &user, now);
    assert!(c.amr.is_empty() && c.acr.is_none() && c.auth_time.is_none());
}
