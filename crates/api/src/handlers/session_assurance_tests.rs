//! Session assurance (enterprise SSO design §A.2, commit A4): how a session was signed in is
//! recorded on the session, copied into the codes it mints and into the session `/token`
//! creates, so a password plus authenticator sign-in keeps `["password","totp","mfa"]`,
//! `urn:treato:mfa` and its `auth_time` through the code exchange, the ID token, the `/token`
//! refresh grant and `POST /refresh`.
//!
//! DB-backed: returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use base64::Engine;
use serde_json::{json, Value};
use sha2::Digest;
use treato_auth_core::PasswordService;
use treato_common::{OAuthClient, User, UserRole, UserStatus};
use uuid::Uuid;

use crate::middleware::suspension_tests::make_user;
use crate::test_support::{app_for, request_json, send, test_database_url, test_state};
use crate::AppState;

const PASSWORD: &str = "assurance-Test-pass-9183";
const REDIRECT: &str = "https://app.example.invalid/callback";
const WANT_AMR: [&str; 3] = ["password", "totp", "mfa"];

fn want_amr() -> Vec<String> {
    WANT_AMR.iter().map(|m| m.to_string()).collect()
}

/// A user with a password and an authenticator app.
async fn user_with_password_and_totp(state: &AppState) -> User {
    let mut user = make_user(state, UserStatus::Active, UserRole::User).await;
    user.password_hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    user.email_verified = true;
    user.totp_secret = Some(treato_auth_core::TotpService::generate_secret().unwrap());
    user.totp_enabled = true;
    state.storage.users().update(&user).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            user.totp_secret.as_deref(),
            user.totp_enabled,
            &user.backup_codes,
        )
        .await
        .unwrap();
    state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();
    user
}

/// A first-party public client (no consent; PKCE required).
async fn client(state: &AppState) -> String {
    let client_id = format!("assurance-{}", Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        client_id.clone(),
        "Assurance test".into(),
        vec![REDIRECT.into()],
        ["openid", "profile", "email", "offline_access"]
            .map(String::from)
            .to_vec(),
    );
    client.first_party = true;
    state.storage.clients().upsert(&client).await.unwrap();
    client_id
}

async fn form(app: &Router, uri: &str, bearer: Option<&str>, body: &[(&str, &str)]) -> Value {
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
    let res = send(app, builder.body(Body::from(encoded)).unwrap()).await;
    assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    res.json()
}

/// The payload of a signed JWT (the signature is the service's own; this test reads claims).
fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .expect("base64url payload");
    serde_json::from_slice(&bytes).expect("json payload")
}

fn assert_assurance(case: &str, claims: &Value, auth_time: i64) {
    assert_eq!(claims["amr"], json!(WANT_AMR), "{case}: amr");
    assert_eq!(claims["acr"], "urn:treato:mfa", "{case}: acr");
    assert_eq!(
        claims["auth_time"], auth_time,
        "{case}: auth_time is the sign-in's"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn password_and_totp_assurance_survives_the_code_the_id_token_and_both_refreshes() {
    if test_database_url().is_none() {
        return;
    }
    let mut state = test_state().await;
    // `/login/mfa` counts its attempts in the cache.
    let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = user_with_password_and_totp(&state).await;
    let client_id = client(&state).await;

    // Password, then the authenticator code.
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let mfa_token = res.json()["mfa_token"]
        .as_str()
        .expect("an authenticator account owes its code")
        .to_string();
    let code = treato_auth_core::TotpService::generate_current(
        user.totp_secret.as_deref().unwrap(),
        &user.email,
        "Treato ID",
    )
    .unwrap();
    let res = request_json(
        &app,
        Method::POST,
        "/login/mfa",
        &json!({ "mfa_token": mfa_token, "code": code, "method": "totp" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let hosted = res.json();
    let hosted_access = hosted["access_token"].as_str().unwrap().to_string();
    let hosted_claims = state
        .jwt_service
        .verify_access_token(&hosted_access)
        .unwrap();
    assert_eq!(hosted_claims.amr, want_amr());
    let auth_time = hosted_claims.auth_time.expect("the sign-in has a time");

    // The hosted session itself records it.
    let hosted_sid = Uuid::parse_str(hosted_claims.sid.as_deref().unwrap()).unwrap();
    let hosted_session = state
        .storage
        .sessions()
        .get(hosted_sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hosted_session.assurance.amr, want_amr());
    assert_eq!(
        hosted_session.assurance.acr.as_deref(),
        Some("urn:treato:mfa")
    );

    // The hosted page resumes /oauth/authorize for the app with PKCE.
    let verifier = format!("verifier-{}-{}", Uuid::new_v4(), Uuid::new_v4());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    let authorized = form(
        &app,
        "/oauth/authorize",
        Some(&hosted_access),
        &[
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT),
            ("scope", "openid profile email offline_access"),
            ("state", "app-state"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("nonce", "app-nonce"),
            ("response_type", "code"),
        ],
    )
    .await;
    let redirect = authorized["redirect_uri"].as_str().unwrap();
    let auth_code = webauthn_rs::prelude::Url::parse(redirect)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code");
    let stored = state
        .storage
        .codes()
        .get(&auth_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.amr, want_amr(), "the code carries the session's amr");
    assert_eq!(stored.authentication_method.as_deref(), Some("password"));

    // Code exchange: access token, ID token and the app session.
    let tokens = form(
        &app,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &auth_code),
            ("redirect_uri", REDIRECT),
            ("client_id", &client_id),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    let access = payload(tokens["access_token"].as_str().unwrap());
    assert_assurance("code access token", &access, auth_time);
    let id_token = payload(tokens["id_token"].as_str().unwrap());
    assert_assurance("code ID token", &id_token, auth_time);
    assert_eq!(id_token["nonce"], "app-nonce");
    let app_sid = Uuid::parse_str(access["sid"].as_str().unwrap()).unwrap();
    let app_session = state
        .storage
        .sessions()
        .get(app_sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app_session.assurance.amr, want_amr());

    // The /token refresh grant.
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();
    let refreshed = form(
        &app,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_assurance(
        "refresh grant access token",
        &payload(refreshed["access_token"].as_str().unwrap()),
        auth_time,
    );
    assert_assurance(
        "refresh grant ID token",
        &payload(refreshed["id_token"].as_str().unwrap()),
        auth_time,
    );
    let refresh_token = refreshed["refresh_token"]
        .as_str()
        .unwrap_or(&refresh_token)
        .to_string();

    // POST /refresh.
    let res = request_json(
        &app,
        Method::POST,
        "/refresh",
        &json!({ "refresh_token": refresh_token }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_assurance(
        "POST /refresh access token",
        &payload(res.json()["access_token"].as_str().unwrap()),
        auth_time,
    );

    let _ = state.storage.clients().delete(&client_id).await;
    let _ = state.storage.users().delete(user.id).await;
}

/// The discovery document lists the `amr` values tokens carry.
#[tokio::test]
async fn discovery_lists_the_amr_values() {
    let app = crate::test_support::test_app().await;
    let res =
        crate::test_support::request(&app, Method::GET, "/.well-known/openid-configuration").await;
    assert_eq!(res.status, StatusCode::OK);
    let values = res.json()["amr_values_supported"].clone();
    for method in WANT_AMR {
        assert!(
            values.as_array().unwrap().iter().any(|v| v == method),
            "{method} in {values}"
        );
    }
    let claims = res.json()["claims_supported"].clone();
    assert!(claims.as_array().unwrap().iter().any(|v| v == "amr"));
}

/// A code takes its assurance and binding only from a live session of the same user: a token
/// whose `sid` names another user's session or a revoked one gets its own claims and no
/// binding.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_borrows_nothing_from_another_users_or_a_revoked_session() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let other = make_user(&state, UserStatus::Active, UserRole::User).await;
    let org = Uuid::new_v4();
    let bound = |owner: Uuid| {
        let mut session = treato_common::Session::new(
            owner,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        )
        .with_assurance(treato_common::SessionAssurance::verified(
            Some(&want_amr()[..2]),
            chrono::Utc::now(),
        ));
        session.sso_org_id = Some(org);
        session
    };
    let others = bound(other.id);
    state.storage.sessions().create(&others).await.unwrap();
    let revoked = bound(user.id);
    state.storage.sessions().create(&revoked).await.unwrap();
    state
        .storage
        .sessions()
        .revoke_session(revoked.id)
        .await
        .unwrap();

    let token = state
        .jwt_service
        .create_access_token(user.id, &user.email, None)
        .unwrap();
    let mut claims = state.jwt_service.verify_access_token(&token).unwrap();
    claims.amr = vec!["sms".into()];
    for (case, sid) in [("another user's", others.id), ("a revoked", revoked.id)] {
        claims.sid = Some(sid.to_string());
        let (assurance, sso_org_id) =
            super::authorize::minting_assurance(&state, Some(&claims), user.id)
                .await
                .unwrap();
        assert_eq!(
            assurance.amr,
            vec!["sms"],
            "{case} session: the token's own amr"
        );
        assert_eq!(sso_org_id, None, "{case} session: no binding");
    }

    let _ = state.storage.users().delete(user.id).await;
    let _ = state.storage.users().delete(other.id).await;
}
