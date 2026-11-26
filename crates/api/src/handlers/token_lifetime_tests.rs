//! Session lifetimes (plan decision D5) at the refresh grant on `/token`, the path every app
//! uses: browser-class sessions last 1 h idle and 24 h in all, native-class sessions (created for
//! a client set as native) 30 d idle and 90 d in all; a session from before migration 044 keeps
//! its expiry.
//!
//! Needs `TREATO_TEST_DATABASE_URL`; skipped otherwise.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::{DateTime, Duration, Utc};
use treato_auth_core::JwtService;
use treato_common::{OAuthClient, Session, User, UserStatus};

use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

struct Case {
    /// The class recorded on the session when it was created; decides the lifetime.
    native: bool,
    signed_in_ago: Duration,
    used_ago: Duration,
    /// Sessions that existed when migration 044 ran carry their old expiry here.
    from_before_044: bool,
}

async fn refresh(state: &AppState, case: Case) -> (TestResponse, Session) {
    let app = app_for(state.clone()).await;
    let mut user = User::new(
        format!("lifetime-{}@example.invalid", uuid::Uuid::new_v4()),
        String::new(),
    );
    user.status = UserStatus::Active;
    state.storage.users().create(&user).await.unwrap();

    // The refresh is sent by a plain client; the lifetime follows the session's recorded class.
    let client_id = format!("lifetime-client-{}", uuid::Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "Lifetime test client".into(),
            vec![],
            vec!["openid".into()],
        ))
        .await
        .unwrap();

    let now = Utc::now();
    let refresh = state.jwt_service.create_refresh_token();
    let mut session = Session::new(
        user.id,
        JwtService::hash_refresh_token(&refresh),
        now + Duration::days(80),
    );
    session.client_id = Some(client_id.clone());
    session.native = case.native;
    session.created_at = now - case.signed_in_ago;
    session.last_used = now - case.used_ago;
    if case.from_before_044 {
        session.absolute_expires_at = Some(session.expires_at);
    }
    state.storage.sessions().create(&session).await.unwrap();

    let res = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={}&client_id={client_id}",
                urlencoding::encode(&refresh)
            )))
            .expect("valid request"),
    )
    .await;

    let _ = state.storage.sessions().delete_all_for_user(user.id).await;
    let _ = state.storage.users().delete(user.id).await;
    let _ = state.storage.clients().delete(&client_id).await;
    (res, session)
}

fn absolute_at(res: &TestResponse) -> DateTime<Utc> {
    res.json()["refresh_absolute_expires_at"]
        .as_str()
        .expect("refresh_absolute_expires_at")
        .parse()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_session_idle_for_over_an_hour_is_over() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let (res, _) = refresh(
        &state,
        Case {
            native: false,
            signed_in_ago: Duration::hours(3),
            used_ago: Duration::hours(2),
            from_before_044: false,
        },
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_grant");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_session_in_use_gets_another_hour_within_its_day() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let (res, session) = refresh(
        &state,
        Case {
            native: false,
            signed_in_ago: Duration::hours(3),
            used_ago: Duration::minutes(10),
            from_before_044: false,
        },
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["refresh_inactivity_expires_in"], 3600);
    let deadline = session.created_at + Duration::hours(24);
    assert!((absolute_at(&res) - deadline).num_seconds().abs() <= 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_session_past_its_day_is_over() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let (res, _) = refresh(
        &state,
        Case {
            native: false,
            signed_in_ago: Duration::hours(25),
            used_ago: Duration::minutes(1),
            from_before_044: false,
        },
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_app_session_lasts_through_a_quiet_week() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let (res, session) = refresh(
        &state,
        Case {
            native: true,
            signed_in_ago: Duration::days(20),
            used_ago: Duration::days(7),
            from_before_044: false,
        },
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["refresh_inactivity_expires_in"], 30 * 24 * 3600);
    let deadline = session.created_at + Duration::days(90);
    assert!((absolute_at(&res) - deadline).num_seconds().abs() <= 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_from_before_the_change_keeps_working() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    // Signed in on the website a week ago, last refreshed three hours ago.
    let (res, session) = refresh(
        &state,
        Case {
            native: false,
            signed_in_ago: Duration::days(7),
            used_ago: Duration::hours(3),
            from_before_044: true,
        },
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["refresh_inactivity_expires_in"], 3600);
    assert!((absolute_at(&res) - session.expires_at).num_seconds().abs() <= 1);
}
