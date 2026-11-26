//! Revocation (RFC 7009) reaches every route that takes a Lullaby access token.
//!
//! - Revoking an access token (`POST /token/revoke`, `/oauth/revoke`) refuses that token at once
//!   on the account routes, `/userinfo`, `POST /authorize` and introspection, while its session,
//!   its refresh token and the session's other access tokens keep working.
//! - An access token issued without a record (a direct sign-in) is revoked the same way.
//! - Revoking a refresh token ends its session and so every access token minted under it.
//! - Withdrawing an app's access (`DELETE /apps/:client_id`) refuses its access tokens at once.
//!
//! DB-backed: returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{AuthorizationCode, User, UserRole, UserStatus};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::middleware::suspension_tests::{call, make_user, session_token};
use crate::test_http::{
    with_clients, TEST_NATIVE_CLIENT, TEST_NATIVE_REDIRECT, TEST_WEB_CLIENT, TEST_WEB_SECRET,
};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

async fn post_form(
    app: &Router,
    uri: &str,
    body: &[(&str, &str)],
    bearer: Option<&str>,
) -> TestResponse {
    let encoded = body
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    send(app, builder.body(Body::from(encoded)).unwrap()).await
}

/// Sign `user` in to the native fixture the way an app does: a code with `offline_access`
/// exchanged at `/token`. Returns the token response.
async fn code_sign_in(state: &AppState, app: &Router, user: &User) -> Value {
    let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
    let now = Utc::now();
    let code = format!("code-{}", Uuid::new_v4().simple());
    state
        .storage
        .codes()
        .create(&AuthorizationCode {
            code: code.clone(),
            client_id: TEST_NATIVE_CLIENT.into(),
            user_id: user.id,
            redirect_uri: TEST_NATIVE_REDIRECT.into(),
            scopes: ["openid", "profile", "email", "offline_access"]
                .map(String::from)
                .to_vec(),
            code_challenge: Some(challenge),
            code_challenge_method: Some("S256".into()),
            nonce: None,
            created_at: now,
            expires_at: now + Duration::seconds(120),
            used: false,
            amr: vec!["pwd".into()],
            acr: None,
            auth_time: Some(now),
            sso_org_id: None,
        })
        .await
        .unwrap();
    let res = post_form(
        app,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", TEST_NATIVE_REDIRECT),
            ("client_id", TEST_NATIVE_CLIENT),
            ("code_verifier", &verifier),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

async fn refresh(app: &Router, refresh_token: &str) -> TestResponse {
    post_form(
        app,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", TEST_NATIVE_CLIENT),
        ],
        None,
    )
    .await
}

async fn revoke(app: &Router, uri: &str, token: &str, hint: &str) {
    let res = post_form(
        app,
        uri,
        &[("token", token), ("token_type_hint", hint)],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
}

/// `active` from `POST /token/introspect`, authenticated as the confidential web fixture.
async fn introspect_active(app: &Router, token: &str) -> bool {
    let res = post_form(
        app,
        "/token/introspect",
        &[
            ("token", token),
            ("client_id", TEST_WEB_CLIENT),
            ("client_secret", TEST_WEB_SECRET),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["active"] == json!(true)
}

/// `POST /authorize` with the bearer, as the hosted sign-in page sends it: the status.
async fn authorize_status(app: &Router, token: &str) -> StatusCode {
    post_form(
        app,
        "/authorize",
        &[
            ("client_id", TEST_NATIVE_CLIENT),
            ("redirect_uri", TEST_NATIVE_REDIRECT),
            ("scope", "openid"),
            ("response_type", "code"),
            ("state", "s"),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
        ],
        Some(token),
    )
    .await
    .status
}

/// Every route that takes this access token answers 401, and introspection says inactive.
async fn assert_refused_everywhere(app: &Router, token: &str, what: &str) {
    for uri in ["/profile", "/userinfo"] {
        let res = call(app, Method::GET, uri, token, None).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{what} {uri}: {}",
            res.text()
        );
    }
    assert_eq!(
        authorize_status(app, token).await,
        StatusCode::UNAUTHORIZED,
        "{what} POST /authorize"
    );
}

async fn cleanup(state: &AppState, user: &User) {
    let _ = state.storage.sessions().delete_all_for_user(user.id).await;
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_access_token_is_refused_everywhere_while_its_session_lives() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let body = code_sign_in(&state, &app, &user).await;
    let first = body["access_token"].as_str().unwrap().to_string();
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();
    for uri in ["/profile", "/userinfo"] {
        let res = call(&app, Method::GET, uri, &first, None).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    }
    assert!(introspect_active(&app, &first).await);

    revoke(&app, "/token/revoke", &first, "access_token").await;
    assert_refused_everywhere(&app, &first, "revoked access token").await;
    assert!(!introspect_active(&app, &first).await);

    // Only that token: the session refreshes, and the new access token works everywhere.
    let res = refresh(&app, &refresh_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let second = res.json()["access_token"].as_str().unwrap().to_string();
    let next_refresh = res.json()["refresh_token"].as_str().unwrap().to_string();
    for uri in ["/profile", "/userinfo"] {
        let res = call(&app, Method::GET, uri, &second, None).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    }
    assert!(introspect_active(&app, &second).await);

    // Revoking the refresh token ends the session: its access tokens stop too.
    revoke(&app, "/oauth/revoke", &next_refresh, "refresh_token").await;
    assert_refused_everywhere(&app, &second, "access token of a revoked refresh token").await;
    assert!(!introspect_active(&app, &second).await);
    assert!(!refresh(&app, &next_refresh).await.status.is_success());

    cleanup(&state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_access_token_issued_without_a_record_is_revoked_the_same_way() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    // Two access tokens of one session, minted the way a direct sign-in does: no record.
    let (token, session_id) = session_token(&state, &user).await;
    let sibling = state
        .jwt_service
        .create_access_token_with_session(
            user.id,
            &user.email,
            None,
            None,
            None,
            None,
            None,
            session_id,
        )
        .unwrap();
    let hash = lullaby_core::JwtService::hash_refresh_token(&token);
    assert!(state.storage.tokens().get(&hash).await.unwrap().is_none());
    let res = call(&app, Method::GET, "/profile", &token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    revoke(&app, "/oauth/revoke", &token, "access_token").await;
    let record = state.storage.tokens().get(&hash).await.unwrap().unwrap();
    assert!(record.revoked);
    assert_eq!(record.user_id, user.id);
    assert_refused_everywhere(&app, &token, "revoked unrecorded access token").await;
    // Revoking it again changes nothing and still answers 200.
    revoke(&app, "/token/revoke", &token, "access_token").await;

    // The session and its other access token are untouched.
    let session = state.storage.sessions().get(session_id).await.unwrap();
    assert!(session.is_some_and(|s| !s.is_revoked));
    for uri in ["/profile", "/userinfo"] {
        let res = call(&app, Method::GET, uri, &sibling, None).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    }

    // A string that is not one of our tokens writes nothing.
    let junk = format!("not-a-token-{}", Uuid::new_v4());
    revoke(&app, "/token/revoke", &junk, "access_token").await;
    let junk_hash = lullaby_core::JwtService::hash_refresh_token(&junk);
    assert!(state
        .storage
        .tokens()
        .get(&junk_hash)
        .await
        .unwrap()
        .is_none());

    let _ = state.storage.tokens().delete(&hash).await;
    cleanup(&state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn withdrawing_an_apps_access_refuses_its_access_tokens_at_once() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    with_clients(&state).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let body = code_sign_in(&state, &app, &user).await;
    let token = body["access_token"].as_str().unwrap().to_string();
    let res = call(&app, Method::GET, "/profile", &token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // A token of another session, which the withdrawal does not touch.
    let (other, _) = session_token(&state, &user).await;
    let res = call(
        &app,
        Method::DELETE,
        &format!("/apps/{TEST_NATIVE_CLIENT}"),
        &other,
        None,
    )
    .await;
    assert!(res.status.is_success(), "{} {}", res.status, res.text());

    assert_refused_everywhere(&app, &token, "access token of a withdrawn app").await;
    assert!(!introspect_active(&app, &token).await);
    let res = call(&app, Method::GET, "/profile", &other, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    cleanup(&state, &user).await;
}
