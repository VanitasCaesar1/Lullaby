//! Adaptive MFA on passkey sign-in, opt in: a caller that sends
//! `supports: ["mfa"]` to `/login/passkey/start` is asked for the authenticator code when a rule
//! fired; every other caller gets tokens, as before, and the account holder an alert.
//!
//! DB-backed with a real Redis (`/login/mfa` counts its attempts there): each returns at once
//! without them, and fails under `LULLABY_REQUIRE_DB=1` / `LULLABY_REQUIRE_REDIS=1`. The sign-in
//! experience row is global, so each holds `ROW_LOCK` and puts the original back.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{Method, StatusCode};
use axum::{Extension, Json};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::{AdaptiveMfa, LoginAttempt, MfaPolicy, SignInExperience, User};
use lullaby_core::TotpService;
use lullaby_storage::audit::AuditEventFilter;
use lullaby_storage::GeoIpResolver;
use serde_json::{json, Value};
use uuid::Uuid;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use crate::handlers::sign_in_experience::tests::ROW_LOCK;
use crate::test_support::{app_for, give_redis, request_json_with, test_database_url, test_state};
use crate::AppState;

const IN_IP: &str = "203.0.113.10";
const US_IP: &str = "198.51.100.20";

struct Fx {
    state: AppState,
    app: axum::Router,
    original: SignInExperience,
    _redis: crate::test_support::TestRedis,
    _row: crate::handlers::sign_in_experience::tests::RowGuard,
}

/// New country switched on, GeoIP with a fixed table, a real Redis.
async fn fixture(rule_on: bool) -> Option<Fx> {
    test_database_url()?;
    let row = ROW_LOCK.lock().await;
    let mut state = test_state().await;
    state.geoip = Arc::new(GeoIpResolver::with_fixed([(IN_IP, "IN"), (US_IP, "US")]));
    let redis = give_redis(&mut state).await?;
    state.jwt_service.add_expected_audience("test-native");
    let app = app_for(state.clone()).await;
    let original = state.storage.sign_in_experience().get().await.unwrap();
    let mut exp = original.clone();
    exp.mfa.policy = MfaPolicy::PromptOnlyAtSignIn;
    exp.mfa.adaptive = AdaptiveMfa {
        new_country: rule_on,
        ..AdaptiveMfa::default()
    };
    state
        .storage
        .sign_in_experience()
        .update(&exp, None)
        .await
        .unwrap();
    Some(Fx {
        state,
        app,
        original,
        _redis: redis,
        _row: row,
    })
}

impl Fx {
    async fn done(self, users: &[&User]) {
        self.state
            .storage
            .sign_in_experience()
            .update(&self.original, None)
            .await
            .unwrap();
        for u in users {
            let _ = self.state.storage.users().delete(u.id).await;
        }
    }
}

/// A user with a registered soft passkey, an authenticator app when `totp`, and a last sign-in
/// from India three days ago.
async fn user_with_passkey(
    state: &AppState,
    totp: bool,
) -> (User, WebauthnAuthenticator<SoftPasskey>) {
    user_with_passkey_at(
        state,
        totp,
        format!("passkey-adaptive-{}@example.invalid", Uuid::new_v4()),
    )
    .await
}

/// [`user_with_passkey`] for the given address (the MFA policy tests put it on an
/// organization's domain).
pub(super) async fn user_with_passkey_at(
    state: &AppState,
    totp: bool,
    email: String,
) -> (User, WebauthnAuthenticator<SoftPasskey>) {
    let mut user = User::new(email, String::new());
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
    let Json(reg) = crate::handlers::passkey::passkey_register_start(
        State(state.clone()),
        Extension(user.id),
        axum::http::HeaderMap::new(),
        None,
        None,
    )
    .await
    .unwrap();
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let created = authenticator
        .do_registration(origin, serde_json::from_value(reg.challenge).unwrap())
        .unwrap();
    let _added = crate::handlers::passkey::passkey_register_finish(
        State(state.clone()),
        Extension(user.id),
        None,
        None,
        Json(crate::handlers::passkey::PasskeyFinishRequest {
            session_id: reg.session_id,
            name: "Soft key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .unwrap();
    // The app comes after the passkey: an account that has an authenticator app already is asked
    // to sign in with it before it may add a passkey.
    if totp {
        user.totp_secret = Some(TotpService::generate_secret().unwrap());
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
    }
    let mut seed = LoginAttempt::success(user.id, &user.email, "192.0.2.1", "seed")
        .with_country_code(Some("IN".to_string()));
    seed.timestamp = chrono::Utc::now() - chrono::Duration::days(3);
    state.storage.audit().record_login(&seed).await.unwrap();
    (user, authenticator)
}

/// A passkey sign-in from `ip`; `supports` goes in the start body when given.
async fn passkey_sign_in(
    fx: &Fx,
    user: &User,
    authenticator: &mut WebauthnAuthenticator<SoftPasskey>,
    ip: &str,
    supports: Option<&[&str]>,
) -> crate::test_support::TestResponse {
    passkey_sign_in_on(&fx.app, user, authenticator, ip, supports).await
}

/// [`passkey_sign_in`] on any router, as client `test-native` (the caller registers that audience).
pub(super) async fn passkey_sign_in_on(
    app: &axum::Router,
    user: &User,
    authenticator: &mut WebauthnAuthenticator<SoftPasskey>,
    ip: &str,
    supports: Option<&[&str]>,
) -> crate::test_support::TestResponse {
    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
    let mut start_body = json!({"identifier": user.email});
    if let Some(supports) = supports {
        start_body["supports"] = json!(supports);
    }
    let start = request_json_with(
        app,
        Method::POST,
        "/login/passkey/start",
        &start_body,
        &[("x-real-ip", ip)],
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text());
    let start = start.json();
    let assertion = authenticator
        .do_authentication(
            origin,
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    request_json_with(
        app,
        Method::POST,
        "/login/passkey/finish",
        &json!({
            "session_id": start["session_id"],
            "credential": serde_json::to_value(&assertion).unwrap(),
            "client_id": "test-native",
        }),
        &[("x-real-ip", ip)],
    )
    .await
}

async fn events(state: &AppState, user: &User, key: &str, by_actor: bool) -> Vec<StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some(key.to_string()),
            actor_id: by_actor.then(|| user.id.to_string()),
            target_id: (!by_actor).then(|| user.id.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

const LEGACY_FIELDS: [&str; 5] = [
    "access_token",
    "refresh_token",
    "token_type",
    "expires_in",
    "session_id",
];

fn assert_legacy_shape(body: &Value, text: &str) {
    let mut keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut want = LEGACY_FIELDS.to_vec();
    want.sort_unstable();
    assert_eq!(keys, want, "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_new_country_with_totp_gets_challenge_when_client_supports_mfa() {
    let Some(fx) = fixture(true).await else {
        return;
    };
    let (user, mut key) = user_with_passkey(&fx.state, true).await;

    let res = passkey_sign_in(&fx, &user, &mut key, US_IP, Some(&["mfa"])).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["requires_mfa"], json!(true), "{body}");
    assert_eq!(body["reason"], json!("new_country"), "{body}");
    assert!(body.get("access_token").is_none(), "no tokens yet: {body}");
    // The passkey is the first factor: the step offered is the authenticator code, not another
    // passkey prompt.
    let methods = body["mfa_methods"].as_array().unwrap();
    assert!(methods.contains(&json!("totp")), "{body}");
    assert!(!methods.contains(&json!("passkey")), "{body}");

    // The code finishes it at /login/mfa, which keeps the passkey in the sign-in's amr.
    let code =
        TotpService::generate_current(user.totp_secret.as_deref().unwrap(), &user.email, "Lullaby")
            .unwrap();
    let done = request_json_with(
        &fx.app,
        Method::POST,
        "/login/mfa",
        &json!({"mfa_token": body["mfa_token"], "code": code, "client_id": "test-native"}),
        &[("x-real-ip", US_IP)],
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(done.json()["access_token"].is_string());
    let signed_in = events(&fx.state, &user, "Interaction.SignIn.Submit", true).await;
    assert_eq!(signed_in.len(), 1);
    assert_eq!(
        signed_in[0].metadata,
        Some(json!({"adaptive_reason": "new_country"}))
    );
    // A challenge answered is not an alert.
    assert!(events(&fx.state, &user, "Security.SignIn.Flagged", false)
        .await
        .is_empty());
    fx.done(&[&user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_passkey_caller_gets_tokens_and_an_alert() {
    let Some(fx) = fixture(true).await else {
        return;
    };
    let (user, mut key) = user_with_passkey(&fx.state, true).await;

    // No `supports`: today's response, byte for byte in its fields, and the holder is told.
    let res = passkey_sign_in(&fx, &user, &mut key, US_IP, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_legacy_shape(&res.json(), &res.text());
    let flagged = events(&fx.state, &user, "Security.SignIn.Flagged", false).await;
    assert_eq!(flagged.len(), 1);
    assert_eq!(
        flagged[0].metadata,
        Some(json!({"alert": "adaptive_signal", "user_id": user.id.to_string()}))
    );
    // `supports` without "mfa" is no opt-in either.
    let (other, mut other_key) = user_with_passkey(&fx.state, true).await;
    let res = passkey_sign_in(&fx, &other, &mut other_key, US_IP, Some(&["sso"])).await;
    assert_legacy_shape(&res.json(), &res.text());
    fx.done(&[&user, &other]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_only_user_and_unflagged_sign_ins_are_never_challenged() {
    let Some(fx) = fixture(true).await else {
        return;
    };
    // No authenticator app: nothing to ask for, even from an opted-in caller. Alert only.
    let (plain, mut plain_key) = user_with_passkey(&fx.state, false).await;
    let res = passkey_sign_in(&fx, &plain, &mut plain_key, US_IP, Some(&["mfa"])).await;
    assert_legacy_shape(&res.json(), &res.text());
    assert_eq!(
        events(&fx.state, &plain, "Security.SignIn.Flagged", false)
            .await
            .len(),
        1
    );
    // A rule that did not fire: tokens and no alert, opted in or not.
    let (home, mut home_key) = user_with_passkey(&fx.state, true).await;
    let res = passkey_sign_in(&fx, &home, &mut home_key, IN_IP, Some(&["mfa"])).await;
    assert_legacy_shape(&res.json(), &res.text());
    assert!(events(&fx.state, &home, "Security.SignIn.Flagged", false)
        .await
        .is_empty());
    fx.done(&[&plain, &home]).await;
}
