//! Session policy comes from the OAuth client's own settings, never from a list of client ids:
//! `native` (the class a new session records, and so its lifetime), `max_sessions_per_user`
//! (the cap of the client's bucket) and `rotate_refresh_tokens` (whether `/token` rotates the
//! refresh token).
//!
//! DB-backed: returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_auth_core::PasswordService;
use treato_common::{AuthorizationCode, OAuthClient, Session, SessionLifetime, User, UserStatus};
use uuid::Uuid;

use crate::test_support::{
    app_for, request_json, send, test_database_url, test_state, TestResponse,
};
use crate::AppState;

const REDIRECT: &str = "com.example.policy://callback";
const PASSWORD: &str = "Str0ng-Passw0rd";

/// A first-party public client with these session settings.
async fn client(state: &AppState, settings: impl FnOnce(OAuthClient) -> OAuthClient) -> String {
    let id = format!("policy-{}", Uuid::new_v4().simple());
    let client = OAuthClient::new(
        id.clone(),
        "Policy test".into(),
        vec![REDIRECT.into()],
        ["openid", "profile", "email", "offline_access"]
            .map(String::from)
            .to_vec(),
    )
    .as_first_party();
    state
        .storage
        .clients()
        .upsert(&settings(client))
        .await
        .unwrap();
    state.jwt_service.add_expected_audience(&id);
    id
}

async fn user(state: &AppState) -> User {
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(
        format!("policy-{}@example.invalid", Uuid::new_v4().simple()),
        hash,
    );
    user.email_verified = true;
    user.status = UserStatus::Active;
    state.storage.users().create(&user).await.unwrap();
    user
}

async fn cleanup(state: &AppState, user: &User, clients: &[&str]) {
    let _ = state.storage.sessions().delete_all_for_user(user.id).await;
    let _ = state.storage.users().delete(user.id).await;
    for c in clients {
        let _ = state.storage.clients().delete(c).await;
    }
}

async fn form(app: &Router, body: &[(&str, &str)]) -> TestResponse {
    let encoded = body
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    send(
        app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(encoded))
            .unwrap(),
    )
    .await
}

/// Sign `user` in to `client_id` the way an app does: a code (with `offline_access`) exchanged
/// at `/token`. Returns the token response.
async fn code_sign_in(state: &AppState, app: &Router, user: &User, client_id: &str) -> Value {
    let (verifier, challenge) = crate::handlers::sso_binding_tests::pkce();
    let now = Utc::now();
    let code = format!("code-{}", Uuid::new_v4().simple());
    state
        .storage
        .codes()
        .create(&AuthorizationCode {
            code: code.clone(),
            client_id: client_id.into(),
            user_id: user.id,
            redirect_uri: REDIRECT.into(),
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
    let res = form(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

async fn refresh(app: &Router, client_id: &str, refresh_token: &str) -> TestResponse {
    form(
        app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
    )
    .await
}

async fn session_of(state: &AppState, body: &Value) -> Session {
    let id = Uuid::parse_str(body["session_id"].as_str().expect("session_id")).unwrap();
    state.storage.sessions().get(id).await.unwrap().unwrap()
}

/// `expires_at` is one idle lifetime of `class` from about now.
fn expires_one_idle_from_now(session: &Session, class: SessionLifetime) -> bool {
    let want = Utc::now() + class.idle;
    (session.expires_at - want).num_seconds().abs() <= 60
}

#[tokio::test(flavor = "multi_thread")]
async fn a_native_clients_sessions_record_the_native_class_on_every_sign_in_path() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = user(&state).await;
    let native = client(&state, OAuthClient::as_native).await;
    let web = client(&state, |c| c).await;

    // The code grant on `/token`.
    let body = code_sign_in(&state, &app, &user, &native).await;
    let session = session_of(&state, &body).await;
    assert!(session.native);
    assert!(expires_one_idle_from_now(
        &session,
        SessionLifetime::native()
    ));

    let body = code_sign_in(&state, &app, &user, &web).await;
    let session = session_of(&state, &body).await;
    assert!(!session.native);
    assert!(expires_one_idle_from_now(&session, SessionLifetime::web()));

    // A direct sign-in (`/login`) that names the client.
    for (client_id, want_native) in [(&native, true), (&web, false)] {
        let res = request_json(
            &app,
            Method::POST,
            "/login",
            &json!({"email": user.email, "password": PASSWORD, "client_id": client_id}),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let sessions = state.storage.sessions().get_by_user(user.id).await.unwrap();
        let newest = sessions.first().expect("the sign-in's session");
        assert_eq!(newest.client_id.as_deref(), Some(client_id.as_str()));
        assert_eq!(newest.native, want_native, "{client_id}");
        assert!(expires_one_idle_from_now(
            newest,
            SessionLifetime::of(want_native)
        ));
    }
    cleanup(&state, &user, &[&native, &web]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cap_is_the_clients_own() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = user(&state).await;
    let capped = client(&state, |c| c.with_max_sessions(2)).await;

    let mut ids = Vec::new();
    for _ in 0..3 {
        let body = code_sign_in(&state, &app, &user, &capped).await;
        let session = session_of(&state, &body).await;
        // The bucket is the client id.
        assert_eq!(session.app_source.as_deref(), Some(capped.as_str()));
        ids.push(session.id);
    }
    let live = state
        .storage
        .sessions()
        .count_active_for_user_app(user.id, &capped)
        .await
        .unwrap();
    assert_eq!(live, 2, "the client's cap of two holds");
    let first = state.storage.sessions().get(ids[0]).await.unwrap().unwrap();
    assert!(first.is_revoked, "the oldest session made room");

    // The direct sign-in counts in the same bucket and keeps the same cap.
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({"email": user.email, "password": PASSWORD, "client_id": capped}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let live = state
        .storage
        .sessions()
        .count_active_for_user_app(user.id, &capped)
        .await
        .unwrap();
    assert_eq!(live, 2);
    let second = state.storage.sessions().get(ids[1]).await.unwrap().unwrap();
    assert!(second.is_revoked);
    cleanup(&state, &user, &[&capped]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_rotates_or_keeps_the_token_as_the_client_says() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = user(&state).await;
    let kept = client(&state, OAuthClient::without_refresh_rotation).await;
    let rotating = client(&state, |c| c).await;

    // Not rotating: no new refresh token, and the same one keeps working.
    let body = code_sign_in(&state, &app, &user, &kept).await;
    let token = body["refresh_token"].as_str().unwrap().to_string();
    for _ in 0..2 {
        let res = refresh(&app, &kept, &token).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let got = res.json();
        assert_eq!(got["refresh_token"], Value::Null, "{got}");
        assert!(got["id_token"].is_string(), "openid gives an id_token");
        assert_eq!(got["refresh_family_id"], Value::Null);
    }

    // Rotating (the default): a new refresh token each time.
    let body = code_sign_in(&state, &app, &user, &rotating).await;
    let token = body["refresh_token"].as_str().unwrap().to_string();
    let res = refresh(&app, &rotating, &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let got = res.json();
    let next = got["refresh_token"].as_str().expect("a new refresh token");
    assert_ne!(next, token);
    assert!(got["id_token"].is_string(), "openid gives an id_token");
    let res = refresh(&app, &rotating, next).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["refresh_token"].is_string());
    cleanup(&state, &user, &[&kept, &rotating]).await;
}

/// `POST /oauth/revoke` (the discovery document's `revocation_endpoint`) ends the refresh token of
/// any client, not only one app's: it answers `{}` and the token no longer refreshes.
#[tokio::test(flavor = "multi_thread")]
async fn the_advertised_revocation_endpoint_revokes_any_clients_refresh_token() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = user(&state).await;
    let kept = client(&state, OAuthClient::without_refresh_rotation).await;
    let body = code_sign_in(&state, &app, &user, &kept).await;
    let token = body["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(refresh(&app, &kept, &token).await.status, StatusCode::OK);

    let encoded = format!(
        "token={}&token_type_hint=refresh_token&client_id={}",
        urlencoding::encode(&token),
        urlencoding::encode(&kept)
    );
    let res = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/oauth/revoke")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(encoded))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({}));
    let res = refresh(&app, &kept, &token).await;
    assert!(
        res.status.is_client_error(),
        "{} {}",
        res.status,
        res.text()
    );
    assert!(res.json().get("access_token").is_none());
    cleanup(&state, &user, &[&kept]).await;
}

#[test]
fn a_new_client_rotates_is_browser_class_and_caps_at_five() {
    let client = OAuthClient::new("new".into(), "New".into(), vec![], vec![]);
    assert!(client.rotate_refresh_tokens);
    assert!(!client.native);
    assert_eq!(client.max_sessions_per_user, 5);
    // A stored client without the fields (older JSON) gets the same defaults.
    let parsed: OAuthClient = serde_json::from_value(json!({
        "id": "old", "secret_hash": null, "name": "Old", "redirect_uris": [], "scopes": [],
        "client_type": "public", "created_at": "2026-01-01T00:00:00Z",
    }))
    .unwrap();
    assert!(parsed.rotate_refresh_tokens);
    assert!(!parsed.native);
    assert_eq!(parsed.max_sessions_per_user, 5);
}
