//! `GET /oauth/end-session` (OpenID Connect RP-Initiated Logout) through the real router: the
//! hosted browser session and the hint's session end, the browser goes only to a registered
//! post-logout URI (with `state`), and anything else goes to the hosted "Signed out" page.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use chrono::Utc;
use lullaby_common::{IdTokenClaims, OAuthClient, UserRole, UserStatus};
use uuid::Uuid;

use crate::cookies::SESSION_COOKIE;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, browser_session, send, test_database_url, test_state, TestResponse,
};

const AFTER: &str = "https://app.example.invalid/signed-out";

async fn get(app: &axum::Router, uri: &str, cookie: Option<&str>) -> TestResponse {
    let mut b = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("x-real-ip", crate::test_http::own_ip());
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("{SESSION_COOKIE}={c}"));
    }
    send(app, b.body(Body::empty()).unwrap()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn end_session_signs_out_and_redirects_only_to_a_registered_uri() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let client_id = format!("logout-{}", Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        client_id.clone(),
        "Web".into(),
        vec!["https://app.example.invalid/auth/callback".into()],
        vec!["openid".into()],
    );
    client.post_logout_redirect_uris = vec![AFTER.to_string()];
    state.storage.clients().upsert(&client).await.unwrap();
    state.jwt_service.add_expected_audience(&client_id);

    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (_, app_session) = session_token(&state, &user).await;
    let (cookie, browser) = browser_session(&state, &user).await;
    let now = Utc::now().timestamp();
    let hint = state
        .key_ring
        .sign_claims(&IdTokenClaims {
            iss: state.config.jwt.issuer.clone(),
            sub: user.id.to_string(),
            aud: client_id.clone(),
            // An expired hint still names who signs out.
            exp: now - 60,
            iat: now - 3600,
            auth_time: None,
            amr: Vec::new(),
            acr: None,
            nonce: None,
            at_hash: None,
            sid: Some(app_session.to_string()),
            name: None,
            picture: None,
            email: None,
            email_verified: None,
        })
        .unwrap();

    let uri = format!(
        "/oauth/end-session?id_token_hint={hint}&post_logout_redirect_uri={}&state=xyz%201",
        urlencoding::encode(AFTER)
    );
    let res = get(&app, &uri, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert_eq!(
        res.headers.get(header::LOCATION).unwrap(),
        &format!("{AFTER}?state=xyz%201")
    );
    let set_cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        set_cookie.contains(SESSION_COOKIE) && set_cookie.contains("Max-Age=0"),
        "{set_cookie}"
    );
    for id in [app_session, browser] {
        let s = state.storage.sessions().get(id).await.unwrap().unwrap();
        assert!(s.is_revoked, "session {id} is ended");
    }

    // An unregistered URI, a client that disagrees with the hint, or no client: the page.
    for uri in [
        format!(
            "/oauth/end-session?client_id={client_id}&post_logout_redirect_uri={}",
            urlencoding::encode("https://evil.example/")
        ),
        format!(
            "/oauth/end-session?client_id={client_id}&post_logout_redirect_uri={}",
            urlencoding::encode(&format!("{AFTER}/x"))
        ),
        format!(
            "/oauth/end-session?id_token_hint={hint}&client_id=someone-else&post_logout_redirect_uri={}",
            urlencoding::encode(AFTER)
        ),
        format!(
            "/oauth/end-session?post_logout_redirect_uri={}",
            urlencoding::encode(AFTER)
        ),
        "/oauth/end-session?id_token_hint=not-a-token".to_string(),
    ] {
        // Never the asked-for address: the hosted "Signed out" page.
        let res = get(&app, &uri, None).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(res.headers.get(header::LOCATION).unwrap(), "/signed-out", "{uri}");
    }

    // client_id alone (no hint) may redirect to its registered URI.
    let res = get(
        &app,
        &format!(
            "/oauth/end-session?client_id={client_id}&post_logout_redirect_uri={}",
            urlencoding::encode(AFTER)
        ),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);

    // A hint for another person's session ends nothing of theirs.
    let other = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (_, other_session) = session_token(&state, &other).await;
    let forged = state
        .key_ring
        .sign_claims(&IdTokenClaims {
            iss: state.config.jwt.issuer.clone(),
            sub: user.id.to_string(),
            aud: client_id.clone(),
            exp: now + 60,
            iat: now,
            auth_time: None,
            amr: Vec::new(),
            acr: None,
            nonce: None,
            at_hash: None,
            sid: Some(other_session.to_string()),
            name: None,
            picture: None,
            email: None,
            email_verified: None,
        })
        .unwrap();
    get(
        &app,
        &format!("/oauth/end-session?id_token_hint={forged}"),
        None,
    )
    .await;
    let s = state
        .storage
        .sessions()
        .get(other_session)
        .await
        .unwrap()
        .unwrap();
    assert!(!s.is_revoked);

    let disc = get(&app, "/.well-known/openid-configuration", None).await;
    assert!(disc.json()["end_session_endpoint"]
        .as_str()
        .unwrap()
        .ends_with("/oauth/end-session"));
    let _ = state.storage.clients().delete(&client_id).await;
}
