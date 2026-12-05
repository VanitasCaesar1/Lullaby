//! The signing-key console routes (`site/content/docs/guides/developer-guide.mdx`): the routes, the
//! production gate, the step-up and the role.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The `signing_keys`
//! table is global, so every test holds the lock shared with `signing_keys_tests`, empties the
//! table and boots a ring from it (as `main` does), with the step-up guard on. Generating a key
//! is real RSA key generation, so each test rotates or replaces as few times as it can.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::config::{Config, DeploymentName};
use lullaby_common::{SecretBox, User, UserRole, UserStatus};
use lullaby_core::key_ring::KeyRing;
use lullaby_core::keys::{boot_signing_keys, BootParams};
use lullaby_core::JwtService;
use lullaby_storage::audit::AuditEventFilter;
use lullaby_storage::signing_keys::KeyStatus;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::handlers::console_guard::{ConsolePurpose, STEP_UP_HEADER};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::signing_keys_tests::{SEED_KID, SEED_PEM, TABLE};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

struct Fx {
    _table: tokio::sync::MutexGuard<'static, ()>,
    state: AppState,
    app: Router,
    owner: User,
    token: String,
    session: Uuid,
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().expect("database"))
        .await
        .expect("pool")
}

/// The seed key is `active` in an empty table; the state signs through a ring loaded from it.
async fn fx_with(tweak: impl FnOnce(&mut Config)) -> Option<Fx> {
    test_database_url()?;
    let table = TABLE.lock().await;
    let mut state = test_state_with(|c| {
        c.security.console_step_up_required = true;
        tweak(c)
    })
    .await;
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool().await)
        .await
        .unwrap();
    let boot = boot_signing_keys(
        &state.storage,
        &BootParams {
            seed_env: Some(SEED_PEM.to_string()),
            key_path: String::new(),
            public_key_path: String::new(),
            public_bind: true,
            production: false,
        },
    )
    .await
    .expect("boot");
    let ring = KeyRing::from_boot(Some(Arc::clone(&state.storage)), &boot);
    let mut jwt = JwtService::with_secret(
        b"test-secret-key-at-least-32-bytes".to_vec(),
        state.config.jwt.issuer.clone(),
        900,
        604_800,
        7_776_000,
    );
    jwt.set_key_ring(Arc::clone(&ring));
    state.key_ring = ring;
    state.jwt_service = Arc::new(jwt);
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (token, session) = session_token(&state, &owner).await;
    Some(Fx {
        _table: table,
        state,
        app,
        owner,
        token,
        session,
    })
}

async fn fx() -> Option<Fx> {
    fx_with(|_| {}).await
}

async fn mint(state: &AppState, user: &User, session: Uuid, purpose: ConsolePurpose) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            user.id,
            session,
            purpose.as_str(),
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    proof
}

async fn send_as(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    send(app, builder.body(body).expect("valid request")).await
}

impl Fx {
    /// The owner calls a route with a fresh proof for `purpose`.
    async fn owner_call(
        &self,
        method: Method,
        uri: &str,
        purpose: ConsolePurpose,
        body: Option<Value>,
    ) -> TestResponse {
        let proof = mint(&self.state, &self.owner, self.session, purpose).await;
        send_as(&self.app, method, uri, &self.token, Some(&proof), body).await
    }

    async fn rotate(&self) -> TestResponse {
        self.owner_call(
            Method::POST,
            "/admin/signing-keys/rotate",
            ConsolePurpose::SigningKeyRotate,
            None,
        )
        .await
    }

    async fn revoke(&self, kid: &str, body: Value) -> TestResponse {
        self.owner_call(
            Method::POST,
            &format!("/admin/signing-keys/{kid}/revoke"),
            ConsolePurpose::SigningKeyRevoke,
            Some(body),
        )
        .await
    }

    async fn rows(&self) -> Vec<lullaby_storage::signing_keys::SigningKeyRow> {
        self.state.storage.signing_keys().list().await.unwrap()
    }

    async fn status(&self, kid: &str) -> Option<KeyStatus> {
        self.rows()
            .await
            .into_iter()
            .find(|r| r.kid == kid)
            .and_then(|r| r.status)
    }

    async fn jwks_kids(&self) -> Vec<String> {
        let res = send_as(
            &self.app,
            Method::GET,
            "/.well-known/jwks.json",
            "",
            None,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_string())
            .collect()
    }

    async fn events(&self, key: &str) -> Vec<lullaby_common::audit::StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(key.to_string()),
                actor_id: Some(self.owner.id.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }
}

fn is_step_up_refusal(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()
            == json!({
                "error": "step_up_required",
                "message": crate::handlers::console_guard::STEP_UP_MESSAGE,
            })
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_needs_step_up() {
    let Some(fx) = fx().await else { return };
    let uri = "/admin/signing-keys/rotate";
    // No proof, and a proof minted for the other signing-key purpose.
    let res = send_as(&fx.app, Method::POST, uri, &fx.token, None, None).await;
    assert!(is_step_up_refusal(&res), "{}", res.text());
    let wrong = mint(
        &fx.state,
        &fx.owner,
        fx.session,
        ConsolePurpose::SigningKeyRevoke,
    )
    .await;
    let res = send_as(&fx.app, Method::POST, uri, &fx.token, Some(&wrong), None).await;
    assert!(is_step_up_refusal(&res), "{}", res.text());
    assert_eq!(fx.rows().await.len(), 1, "nothing was created");

    // The right proof rotates; the same proof twice does not.
    let proof = mint(
        &fx.state,
        &fx.owner,
        fx.session,
        ConsolePurpose::SigningKeyRotate,
    )
    .await;
    let res = send_as(&fx.app, Method::POST, uri, &fx.token, Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let kid = body["kid"].as_str().unwrap().to_string();
    assert_eq!(body["status"], "pending");
    assert!(body["activate_at"].is_string());
    assert_eq!(fx.status(&kid).await, Some(KeyStatus::Pending));
    let again = send_as(&fx.app, Method::POST, uri, &fx.token, Some(&proof), None).await;
    assert!(is_step_up_refusal(&again), "{}", again.text());

    // Published at once (pending keys are in the JWKS), signing is still the seed key.
    let kids = fx.jwks_kids().await;
    assert_eq!(kids[0], SEED_KID, "the active key first");
    assert!(kids.contains(&kid));
    assert_eq!(fx.state.key_ring.snapshot().signer_kid(), Some(SEED_KID));

    // Audited with the admin as actor; no key material anywhere in the answer or the event.
    let created = fx.events("SigningKey.Created").await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].targets[0].id, kid);
    assert_eq!(created[0].metadata.as_ref().unwrap()["status"], "pending");
    for text in [res.text(), serde_json::to_string(&created[0]).unwrap()] {
        assert!(!text.contains("PRIVATE") && !text.contains("v1."), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_role_cannot_rotate_owner_can() {
    let Some(fx) = fx().await else { return };
    let admin = make_user(&fx.state, UserStatus::Active, UserRole::Admin).await;
    let (token, session) = session_token(&fx.state, &admin).await;

    // An Admin may read the list, not change anything, even holding a valid proof.
    let res = send_as(
        &fx.app,
        Method::GET,
        "/admin/signing-keys",
        &token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let proof = mint(&fx.state, &admin, session, ConsolePurpose::SigningKeyRotate).await;
    let res = send_as(
        &fx.app,
        Method::POST,
        "/admin/signing-keys/rotate",
        &token,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(
        !is_step_up_refusal(&res),
        "refused for the role, before the proof"
    );
    let proof = mint(&fx.state, &admin, session, ConsolePurpose::SigningKeyRevoke).await;
    let res = send_as(
        &fx.app,
        Method::POST,
        &format!("/admin/signing-keys/{SEED_KID}/revoke"),
        &token,
        Some(&proof),
        Some(json!({"reason": "x", "replace": true})),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(fx.rows().await.len(), 1);
    assert_eq!(fx.status(SEED_KID).await, Some(KeyStatus::Active));

    // The Owner can.
    let res = fx.rotate().await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_in_progress_409() {
    let Some(fx) = fx().await else { return };
    assert_eq!(fx.rotate().await.status, StatusCode::OK);
    let res = fx.rotate().await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "rotation_in_progress");
    assert_eq!(fx.rows().await.len(), 2, "no second pending key");
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_drops_key_from_jwks() {
    let Some(fx) = fx().await else { return };
    let rotated = fx.rotate().await;
    let new_kid = rotated.json()["kid"].as_str().unwrap().to_string();
    // A token the seed key signed before the revoke: it works now.
    let res = send_as(&fx.app, Method::GET, "/profile", &fx.token, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = fx
        .revoke(
            SEED_KID,
            json!({"reason": "key was in a leaked backup", "replace": true}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // The revoked key left the JWKS, the published pending key took its place, and the instance
    // that handled the revoke signs with it at once.
    let kids = fx.jwks_kids().await;
    assert!(!kids.contains(&SEED_KID.to_string()), "{kids:?}");
    assert_eq!(kids, vec![new_kid.clone()]);
    assert_eq!(
        fx.state.key_ring.snapshot().signer_kid(),
        Some(new_kid.as_str())
    );

    // A token signed by the revoked key is refused; a new one is accepted.
    let res = send_as(&fx.app, Method::GET, "/profile", &fx.token, None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let (fresh, _) = session_token(&fx.state, &fx.owner).await;
    let res = send_as(&fx.app, Method::GET, "/profile", &fresh, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_replace_route_activates_pending_key() {
    let Some(fx) = fx().await else { return };
    let new_kid = fx.rotate().await.json()["kid"]
        .as_str()
        .unwrap()
        .to_string();
    let res = fx
        .revoke(SEED_KID, json!({"reason": "compromised", "replace": true}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["revoked"], SEED_KID);
    assert_eq!(body["activated"], new_kid.as_str());
    assert_eq!(body["replacement_generated"], false);
    assert_eq!(fx.status(SEED_KID).await, Some(KeyStatus::Revoked));
    assert_eq!(fx.status(&new_kid).await, Some(KeyStatus::Active));
    let seed_row = fx
        .rows()
        .await
        .into_iter()
        .find(|r| r.kid == SEED_KID)
        .unwrap();
    assert!(
        seed_row.private_sealed.is_none(),
        "the private half is wiped"
    );
    assert_eq!(seed_row.revoked_reason.as_deref(), Some("compromised"));

    let revoked = fx.events("SigningKey.Revoked").await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].targets[0].id, SEED_KID);
    assert_eq!(
        revoked[0].metadata.as_ref().unwrap()["reason"],
        "compromised"
    );
    let activated = fx.events("SigningKey.Activated").await;
    assert_eq!(activated.len(), 1);
    assert_eq!(activated[0].targets[0].id, new_kid);
    assert_eq!(
        activated[0].metadata.as_ref().unwrap()["via"],
        "revoke_replace"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_replace_without_a_pending_key_generates_one_and_activates_it_at_once() {
    let Some(fx) = fx().await else { return };
    let res = fx
        .revoke(SEED_KID, json!({"reason": "emergency", "replace": true}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["replacement_generated"], true);
    let new_kid = body["activated"].as_str().unwrap().to_string();
    assert_ne!(new_kid, SEED_KID);
    assert_eq!(fx.status(&new_kid).await, Some(KeyStatus::Active));
    assert_eq!(
        fx.state.key_ring.snapshot().signer_kid(),
        Some(new_kid.as_str())
    );
    assert_eq!(fx.jwks_kids().await, vec![new_kid.clone()]);
    let created = fx.events("SigningKey.Created").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        created[0].metadata.as_ref().unwrap()["via"],
        "revoke_replace"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_only_active_without_replace_409() {
    let Some(fx) = fx().await else { return };
    for body in [
        json!({"reason": "x"}),
        json!({"reason": "x", "replace": false}),
    ] {
        let res = fx.revoke(SEED_KID, body).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        assert_eq!(res.json()["error"], "no_signing_key_left");
    }
    assert_eq!(fx.status(SEED_KID).await, Some(KeyStatus::Active));
    assert!(fx.events("SigningKey.Revoked").await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_input_and_state_errors() {
    let Some(fx) = fx().await else { return };
    let pending = fx.rotate().await.json()["kid"]
        .as_str()
        .unwrap()
        .to_string();
    // A reason is required, and the kid has the key-id shape.
    let res = fx
        .revoke(SEED_KID, json!({"reason": "  ", "replace": true}))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = fx.revoke(SEED_KID, json!({"replace": true})).await;
    assert!(res.status.is_client_error(), "{}", res.text());
    let res = fx
        .revoke(
            SEED_KID,
            json!({"reason": "x".repeat(501), "replace": true}),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = fx.revoke("not-a-kid", json!({"reason": "x"})).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // An unknown key is 404; a pending key can be revoked on its own, and only once.
    let res = fx.revoke("1111111111111111", json!({"reason": "x"})).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = fx.revoke(&pending, json!({"reason": "unneeded"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["activated"], Value::Null);
    assert_eq!(fx.status(SEED_KID).await, Some(KeyStatus::Active));
    assert_eq!(fx.jwks_kids().await, vec![SEED_KID.to_string()]);
    let res = fx.revoke(&pending, json!({"reason": "again"})).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "signing_key_not_revocable");
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_refused_on_production_until_enabled() {
    // Production, flag unset: rotation works (it is not gated), revoke is refused.
    let Some(fx) = fx_with(|c| c.deployment.name = Some(DeploymentName::Production)).await else {
        return;
    };
    let pending = fx.rotate().await;
    assert_eq!(pending.status, StatusCode::OK, "{}", pending.text());
    let res = fx
        .revoke(SEED_KID, json!({"reason": "leak", "replace": true}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "revocation_not_enabled");
    assert_eq!(fx.status(SEED_KID).await, Some(KeyStatus::Active));
    assert!(fx.events("SigningKey.Revoked").await.is_empty());
    let res = send_as(
        &fx.app,
        Method::GET,
        "/admin/signing-keys",
        &fx.token,
        None,
        None,
    )
    .await;
    assert_eq!(res.json()["revoke_enabled"], false);
    drop(fx);

    // Production with the flag set: the revoke goes through.
    let Some(fx) = fx_with(|c| {
        c.deployment.name = Some(DeploymentName::Production);
        c.deployment.signing_key_revoke_enabled = true;
    })
    .await
    else {
        return;
    };
    assert_eq!(fx.rotate().await.status, StatusCode::OK);
    let res = fx
        .revoke(SEED_KID, json!({"reason": "leak", "replace": true}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(fx.status(SEED_KID).await, Some(KeyStatus::Revoked));
    drop(fx);

    // Development never needs the flag (every other test above runs there).
}

#[tokio::test(flavor = "multi_thread")]
async fn without_master_keys_rotate_and_revoke_are_409() {
    let Some(mut fx) = fx().await else { return };
    let storage = Arc::new(
        (*fx.state.storage)
            .clone()
            .with_secret_box(Arc::new(SecretBox::disabled())),
    );
    fx.state.storage = storage;
    fx.app = app_for(fx.state.clone()).await;
    let res = fx.rotate().await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "secrets_master_key_required");
    let res = fx
        .revoke(SEED_KID, json!({"reason": "x", "replace": true}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "secrets_master_key_required");
    // The list still answers, and says why nothing can change.
    let res = send_as(
        &fx.app,
        Method::GET,
        "/admin/signing-keys",
        &fx.token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rotation_available"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn list_shows_state_and_age_and_never_key_material() {
    let Some(fx) = fx().await else { return };
    // Back-date the active key so the age is not zero.
    sqlx::query("UPDATE signing_keys SET created_at = NOW() - INTERVAL '200 days' WHERE kid = $1")
        .bind(SEED_KID)
        .execute(&pool().await)
        .await
        .unwrap();
    fx.rotate().await;
    let res = send_as(
        &fx.app,
        Method::GET,
        "/admin/signing-keys",
        &fx.token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["kid"], SEED_KID);
    assert_eq!(keys[0]["status"], "active");
    assert_eq!(keys[0]["age_days"], 200);
    assert_eq!(keys[1]["status"], "pending");
    assert_eq!(body["rotation_available"], true);
    assert_eq!(body["revoke_enabled"], true, "development: no flag needed");
    let text = res.text();
    for forbidden in ["private", "PRIVATE", "v1.", "sealed"] {
        assert!(!text.contains(forbidden), "{forbidden} in {text}");
    }
    // Plain accounts and anonymous callers are refused.
    let user = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    let (user_token, _) = session_token(&fx.state, &user).await;
    let res = send_as(
        &fx.app,
        Method::GET,
        "/admin/signing-keys",
        &user_token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = send_as(
        &fx.app,
        Method::GET,
        "/admin/signing-keys",
        "bad",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}
