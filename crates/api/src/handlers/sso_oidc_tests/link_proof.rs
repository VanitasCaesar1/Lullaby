//! The first-link proof of an SSO sign-in (enterprise SSO design §A.11, commit A13), through the
//! real router: the callback leaves a pending link, the person proves the account, and the link,
//! the seat, the session and its handoff appear in one transaction.
//!
//! These are children of `sso_oidc_tests` for its fixture (an organization whose OIDC connection
//! is the in-process stub IdP). They need a database and a Redis (the limits are counters in the
//! cache); each test returns at once without either.

use super::*;

use axum::body::Body;
use chrono::Duration;
use lullaby_common::audit::StoredAuditEvent;
use lullaby_core::{email_otp_stored_code, PendingEmailOtp, TotpService};
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use crate::handlers::sso_flow::handoff_hash;
use crate::handlers::sso_link_limits as limits;
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{bound_sessions, test_database_url};

pub(super) const ORIGIN: &str = "http://localhost:3005";
const CODE: &str = "482913";

// ── Helpers ─────────────────────────────────────────────────────────────────────────────────

/// A client address no other request of this process used, so the per-IP limit of a test is
/// its own.
fn fresh_ip() -> String {
    use std::sync::atomic::AtomicU32;
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("198.51.{}.{}", (n / 250) % 250, n % 250 + 1)
}

/// `POST` a JSON body, with a cookie pair when given, from a client address of its own.
async fn post_json(env: &Env, uri: &str, cookie: Option<&str>, body: Value) -> TestResponse {
    let mut builder = axum::http::Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("x-real-ip", fresh_ip())
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    send(
        &env.app,
        builder.body(Body::from(body.to_string())).unwrap(),
    )
    .await
}

fn verify_body(pending: &FinishedSignIn, method: &str, proof: Value) -> Value {
    json!({ "pending": pending.secret, "method": method, "proof": proof })
}

async fn verify(env: &Env, pending: &FinishedSignIn, method: &str, proof: Value) -> TestResponse {
    post_json(
        env,
        "/sso/link/verify",
        Some(&pending.cookie),
        verify_body(pending, method, proof),
    )
    .await
}

/// A sign-in that ends at the confirm page, for the existing account that holds the address.
async fn pending(env: &Env, fx: &Fixture) -> FinishedSignIn {
    assert_needs_proof(&sign_in_with(env, fx, |_| {}).await)
}

/// The existing, verified account that holds the fixture's address, with a seat of `role`.
async fn holder(env: &Env, fx: &mut Fixture, role: MemberRole) -> User {
    let mut user = User::new(fx.email("asha.rao"), String::new());
    user.role = UserRole::User;
    user.email_verified = true;
    env.state.storage.users().create(&user).await.unwrap();
    fx.users.push(user.id);
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(fx.org.id, user.id, role))
        .await
        .unwrap();
    user
}

/// A fixture with the verified domain every test here needs, and the cache they need.
async fn setup() -> Option<(Env, Fixture)> {
    let env = env_with_cache().await?;
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    Some((env, fx))
}

/// Pretend the mail for `pending` went out: the code `CODE` for `address`, in the cache as the
/// e-mail OTP service keeps it, with the purpose given.
async fn seed_email_code(env: &Env, pending: &FinishedSignIn, address: &str, purpose: &str) {
    let request_id = Uuid::new_v4();
    let now = Utc::now();
    let record = PendingEmailOtp {
        request_id,
        email: address.to_lowercase(),
        code: email_otp_stored_code(request_id, CODE),
        attempts: 0,
        created_at: now,
        expires_at: now + Duration::minutes(10),
        purpose: purpose.to_string(),
    };
    env.state
        .cache
        .set(
            &format!("email_otp:{request_id}"),
            &serde_json::to_string(&record).unwrap(),
            600,
        )
        .await
        .unwrap();
    let stored = env
        .state
        .storage
        .sso_link_pending()
        .set_otp_request(&handoff_hash(&pending.secret), request_id)
        .await
        .unwrap();
    assert!(stored);
}

async fn link_of(env: &Env, fx: &Fixture) -> Option<lullaby_storage::SsoLink> {
    env.state
        .storage
        .sso_links()
        .get(fx.org.id, &idp_key(env, fx), "sub-1001")
        .await
        .unwrap()
}

async fn pending_row(
    env: &Env,
    pending: &FinishedSignIn,
) -> Option<lullaby_storage::SsoLinkPending> {
    env.state
        .storage
        .sso_link_pending()
        .get(&handoff_hash(&pending.secret))
        .await
        .unwrap()
}

/// The `Organization.Sso.*` audit rows of the fixture's organization.
async fn sso_events(env: &Env, fx: &Fixture) -> Vec<StoredAuditEvent> {
    env.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.".to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

/// A software authenticator that holds one passkey of `user`, and what a browser would know of it.
pub(super) struct SoftKey {
    pub(super) authenticator: WebauthnAuthenticator<SoftPasskey>,
    /// The credential id, base64url.
    credential_id: Value,
    /// The user handle a discoverable credential reports: the account's UUID bytes, base64url.
    user_handle: String,
}

/// A software passkey registered for `user` through the real handlers.
pub(super) async fn register_passkey(env: &Env, user: &User) -> SoftKey {
    use axum::{extract::State, Extension, Json};
    let origin = webauthn_rs::prelude::Url::parse(ORIGIN).unwrap();
    let Json(reg) = crate::handlers::passkey::passkey_register_start(
        State(env.state.clone()),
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
        State(env.state.clone()),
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
    SoftKey {
        authenticator,
        credential_id: serde_json::to_value(&created).unwrap()["rawId"].clone(),
        user_handle: base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            user.id.as_bytes(),
        ),
    }
}

/// Move the organization's enterprise start: `offset_secs` from now.
async fn set_enterprise_start(org: Uuid, offset_secs: i64) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organizations SET enterprise_started_at = NOW() + make_interval(secs => $2) \
          WHERE id = $1",
    )
    .bind(org)
    .bind(offset_secs as f64)
    .execute(&pool)
    .await
    .unwrap();
}

/// Ask for the passkey challenge of `pending` and answer it with `key`.
///
/// The software authenticator cannot do what a platform authenticator does with a discoverable
/// credential (find it with an empty allow list, and report the user handle), so the test does
/// both for it: the allow list handed to the authenticator names its credential, and the user
/// handle is put into the assertion. The server's check does not depend on either: its challenge
/// has an empty allow list, and the signature covers neither.
async fn passkey_assertion(env: &Env, pending: &FinishedSignIn, key: &mut SoftKey) -> Value {
    let options = post_json(
        env,
        "/sso/link/passkey-options",
        Some(&pending.cookie),
        json!({ "pending": pending.secret }),
    )
    .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.text());
    let challenge = options.json();
    assert!(
        challenge["publicKey"]["challenge"].is_string(),
        "{challenge}"
    );
    // Discoverable: an empty allow list, and the authenticator must verify the person.
    assert!(
        challenge["publicKey"]["allowCredentials"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{challenge}"
    );
    assert_eq!(challenge["publicKey"]["userVerification"], "required");
    let mut challenge = challenge;
    challenge["publicKey"]["allowCredentials"] =
        json!([{ "type": "public-key", "id": key.credential_id }]);
    let assertion = key
        .authenticator
        .do_authentication(
            webauthn_rs::prelude::Url::parse(ORIGIN).unwrap(),
            serde_json::from_value(challenge).unwrap(),
        )
        .unwrap();
    let mut assertion = serde_json::to_value(&assertion).unwrap();
    assertion["response"]["userHandle"] = json!(key.user_handle);
    assertion
}

// ── The proofs ──────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_cannot_link_by_email_code_or_password() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let owner = holder(&env, &mut fx, MemberRole::Owner).await;
    let pending = pending(&env, &fx).await;

    // The page asks for a code; the answer is the same for everyone, and nothing is mailed.
    let res = post_json(
        &env,
        "/sso/link/email-code",
        Some(&pending.cookie),
        json!({ "pending": pending.secret }),
    )
    .await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    assert_eq!(res.json(), json!({ "sent": true }));
    assert_eq!(
        pending_row(&env, &pending).await.unwrap().otp_request_id,
        None
    );

    // Even a code that was mailed (the account became privileged after, say) does not link.
    seed_email_code(&env, &pending, &fx.email("asha.rao"), "sso_link").await;
    for (method, proof) in [
        ("email_code", json!(CODE)),
        ("password", json!("any-password")),
        ("backup_code", json!("backup-code-1")),
        ("phone_code", json!("123456")),
    ] {
        let res = verify(&env, &pending, method, proof).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{method}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "invalid_proof", "{method}");
    }
    assert!(link_of(&env, &fx).await.is_none());
    assert!(env
        .state
        .storage
        .sessions()
        .get_by_user(owner.id)
        .await
        .unwrap()
        .is_empty());
    // Four failures were counted against the pending link, and each raised an alert row that
    // holds no address and no code.
    assert_eq!(pending_row(&env, &pending).await.unwrap().attempts, 4);
    let events = sso_events(&env, &fx).await;
    let failed: Vec<_> = events
        .iter()
        .filter(|e| e.key == "Organization.Sso.ProofFailed")
        .collect();
    assert_eq!(failed.len(), 4, "{events:?}");
    let dump = serde_json::to_string(&events).unwrap();
    for leak in ["asha", CODE, "any-password", "backup-code-1"] {
        assert!(!dump.contains(leak), "{leak} in {dump}");
    }
    assert_eq!(
        failed[0].metadata.as_ref().unwrap()["alert"],
        "sso_proof_failed"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_privileged_account_with_no_factor_links_by_email_code() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;

    // A code of another purpose is not this code.
    let first = pending(&env, &fx).await;
    seed_email_code(&env, &first, &fx.email("asha.rao"), "sign_in").await;
    let res = verify(&env, &first, "email_code", json!(CODE)).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());
    // Nor is a wrong one.
    seed_email_code(&env, &first, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &first, "email_code", json!("000000")).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());
    assert!(link_of(&env, &fx).await.is_none());

    // The right code, for this link's purpose, links and answers with a handoff.
    seed_email_code(&env, &first, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &first, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let handoff = res.json()["handoff"].as_str().unwrap().to_string();
    let cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lullaby_sso_handoff=") && !v.starts_with("lullaby_sso_handoff=;"))
        .expect("a fresh handoff cookie")
        .to_string();
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/sso/", "Max-Age=60"] {
        assert!(cookie.contains(attribute), "{attribute} in {cookie}");
    }
    let link = link_of(&env, &fx).await.expect("the link is stored");
    assert_eq!(link.user_id, user.id);
    assert_eq!(link.linked_via, LinkedVia::EmailCode);
    assert!(
        pending_row(&env, &first).await.is_none(),
        "the pending link is consumed"
    );
    let (stored, session) = handoff_session(&env.state, &handoff).await;
    assert_eq!(session.user_id, user.id);
    assert_eq!(session.sso_org_id, Some(fx.org.id));
    assert_eq!(session.assurance.amr, ["sso"]);
    assert_eq!(stored.initiated, lullaby_storage::Initiated::Sp);

    // The page spends the handoff like any other.
    let cookie_pair = cookie.split(';').next().unwrap().to_string();
    let res = post_handoff(&env.app, &handoff, "web_session", Some(&cookie_pair)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // The audit event and the alert exist and say how, without the address.
    let events = sso_events(&env, &fx).await;
    let linked = events
        .iter()
        .find(|e| e.key == "Organization.Sso.AccountLinked")
        .unwrap_or_else(|| panic!("{events:?}"));
    let metadata = linked.metadata.as_ref().unwrap();
    assert_eq!(metadata["alert"], "sso_link_added");
    assert_eq!(metadata["method"], "email_code");
    assert_eq!(metadata["user_id"], user.id.to_string());
    assert!(!serde_json::to_string(&events).unwrap().contains("asha"));

    // The link now signs the account in without a proof.
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_signed_in(&res);
    // The same pending link cannot be proved again.
    let res = verify(&env, &first, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.text());
    assert_eq!(res.json()["error"], "proof_pending_expired");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_link_answers_only_to_the_browser_the_idp_answered() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    holder(&env, &mut fx, MemberRole::Member).await;
    let pending = pending(&env, &fx).await;
    seed_email_code(&env, &pending, &fx.email("asha.rao"), "sso_link").await;

    let body = verify_body(&pending, "email_code", json!(CODE));
    for (case, cookie) in [
        ("no cookie", None),
        ("another token", Some("lullaby_sso_handoff=not-the-token")),
    ] {
        let res = post_json(&env, "/sso/link/verify", cookie, body.clone()).await;
        assert_eq!(res.status, StatusCode::GONE, "{case}: {}", res.text());
        assert_eq!(res.json()["error"], "proof_pending_expired", "{case}");
    }
    let res = post_json(
        &env,
        "/sso/link/verify",
        Some(&pending.cookie),
        verify_body(
            &FinishedSignIn {
                secret: "not-a-pending-secret".into(),
                cookie: pending.cookie.clone(),
            },
            "email_code",
            json!(CODE),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.text());
    // None of that counted against the link, and the right browser still links.
    assert_eq!(pending_row(&env, &pending).await.unwrap().attempts, 0);
    let res = verify(&env, &pending, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anchored_passkey_with_user_verification_links() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Owner).await;
    let mut key = register_passkey(&env, &user).await;
    // The passkey came before the organization turned on SSO: nothing its IdP did made it.
    set_enterprise_start(fx.org.id, 3600).await;

    let pending = pending(&env, &fx).await;
    let assertion = passkey_assertion(&env, &pending, &mut key).await;
    let res = verify(&env, &pending, "passkey", assertion.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let link = link_of(&env, &fx).await.expect("linked");
    assert_eq!((link.user_id, link.linked_via), (user.id, LinkedVia::Proof));
    let handoff = res.json()["handoff"].as_str().unwrap().to_string();
    let (_, session) = handoff_session(&env.state, &handoff).await;
    assert_eq!(session.sso_org_id, Some(fx.org.id));

    // The challenge was one answer: the same assertion for another pending link fails.
    let second = pending_after_unlink(&env, &fx, &user).await;
    let res = verify(&env, &second, "passkey", assertion).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());
    fx.cleanup(&env).await;
}

/// A fresh pending link for `user` once their link is gone.
async fn pending_after_unlink(env: &Env, fx: &Fixture, user: &User) -> FinishedSignIn {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("DELETE FROM sso_links WHERE organization_id = $1 AND user_id = $2")
        .bind(fx.org.id)
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
    pending(env, fx).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_the_idp_could_have_influenced_or_another_persons_does_not_link() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;
    // Enrolled after the organization's enterprise start (the fixture saved its connection
    // first), in a session whose sign-in nothing vouches for: not anchored.
    let mut late = register_passkey(&env, &user).await;
    let pending_late = pending(&env, &fx).await;
    let assertion = passkey_assertion(&env, &pending_late, &mut late).await;
    let res = verify(&env, &pending_late, "passkey", assertion).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_proof");
    assert!(link_of(&env, &fx).await.is_none());

    // An anchored passkey of someone else names another account: refused.
    set_enterprise_start(fx.org.id, 3600).await;
    let mut other = User::new(
        format!("other-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    other.role = UserRole::User;
    env.state.storage.users().create(&other).await.unwrap();
    fx.users.push(other.id);
    let mut others_key = register_passkey(&env, &other).await;
    let pending_other = pending(&env, &fx).await;
    let assertion = passkey_assertion(&env, &pending_other, &mut others_key).await;
    let res = verify(&env, &pending_other, "passkey", assertion).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());
    assert!(link_of(&env, &fx).await.is_none());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anchored_authenticator_app_links_once_per_code() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let mut user = holder(&env, &mut fx, MemberRole::Owner).await;
    let secret = TotpService::generate_secret().unwrap();
    user.totp_secret = Some(secret.clone());
    user.totp_enabled = true;
    env.state.storage.users().update(&user).await.unwrap();
    env.state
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
    // An app with no recorded date counts as enrolled when the schema was installed, which is
    // before an enterprise start set later.
    set_enterprise_start(fx.org.id, 3600).await;

    let code = TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
    let pending = pending(&env, &fx).await;
    let res = verify(&env, &pending, "totp", json!("000000")).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());
    let res = verify(&env, &pending, "totp", json!(code)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        link_of(&env, &fx).await.unwrap().linked_via,
        LinkedVia::Proof
    );

    // The same code does not prove a second link.
    let again = pending_after_unlink(&env, &fx, &user).await;
    let res = verify(&env, &again, "totp", json!(code)).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_five_to_seven_run_after_the_proof() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;
    // A suspended seat: the proof is right and the sign-in is still refused, and nothing is
    // written.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE organization_members SET status = 'suspended' WHERE organization_id = $1 AND user_id = $2")
        .bind(fx.org.id)
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
    let pending = pending(&env, &fx).await;
    seed_email_code(&env, &pending, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &pending, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_membership_suspended");
    assert!(link_of(&env, &fx).await.is_none());
    assert!(pending_row(&env, &pending).await.is_some());
    fx.cleanup(&env).await;
}

// ── Limits ──────────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn ten_failures_lock_link_proofs_but_not_login() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    const PASSWORD: &str = "link-limits-Test-pass-5521";
    let mut user = holder(&env, &mut fx, MemberRole::Member).await;
    user.password_hash = lullaby_core::PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    env.state.storage.users().update(&user).await.unwrap();
    env.state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();

    // Five failures finish one pending link (the sixth answer is 429)...
    let first = pending(&env, &fx).await;
    for _ in 0..5 {
        let res = verify(&env, &first, "totp", json!("000000")).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let res = verify(&env, &first, "totp", json!("000000")).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "proof_attempts_exceeded");
    // ...and ten finish the account for the hour, whatever the link.
    let second = pending(&env, &fx).await;
    for _ in 0..5 {
        let res = verify(&env, &second, "totp", json!("000000")).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let third = pending(&env, &fx).await;
    seed_email_code(&env, &third, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &third, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(link_of(&env, &fx).await.is_none());

    // Sign-in is another budget: the password still works and no lockout was recorded.
    let res = crate::test_support::request_json(
        &env.app,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let after = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.failed_login_attempts, 0);
    assert!(after.locked_until.is_none());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn twenty_failures_in_thirty_days_stop_proofs_until_the_holder_allows_them() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;

    // Four rounds of five failures, the hour's budget reset between them (the test cannot wait
    // an hour; the 30-day counter is not touched by that).
    for _ in 0..4 {
        env.state
            .cache
            .delete(&limits::account_hour_key(user.id))
            .await
            .unwrap();
        let round = pending(&env, &fx).await;
        for _ in 0..5 {
            let res = verify(&env, &round, "totp", json!("000000")).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        }
    }
    env.state
        .cache
        .delete(&limits::account_hour_key(user.id))
        .await
        .unwrap();
    // Stopped: even the right code is refused now.
    let stopped = pending(&env, &fx).await;
    seed_email_code(&env, &stopped, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &stopped, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(link_of(&env, &fx).await.is_none());
    // The org's banner counts the account.
    let status = limits::status(&env.state, fx.org.id).await.unwrap();
    assert_eq!(status.accounts_over_monthly_limit, 1);

    // The holder allows linking again from a normal session, with an anchored factor's proof.
    let (token, session) = session_token(&env.state, &user).await;
    let allow = |proof: Option<String>| {
        let (app, token) = (env.app.clone(), token.clone());
        async move {
            let mut builder = axum::http::Request::builder()
                .method(Method::POST)
                .uri("/account/sso-links/allow")
                .header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(proof) = proof {
                builder = builder.header("x-lullaby-step-up", proof);
            }
            send(&app, builder.body(Body::empty()).unwrap()).await
        }
    };
    let mint = |purpose: &str, method: Option<&str>| {
        let (state, purpose, method) = (
            env.state.clone(),
            purpose.to_string(),
            method.map(str::to_string),
        );
        async move {
            let proof = format!("spt_{}", Uuid::new_v4());
            state
                .storage
                .step_up_proofs()
                .insert_step_up_proof_with(&lullaby_storage::NewStepUpProof {
                    token_hash: &lullaby_core::JwtService::hash_refresh_token(&proof),
                    user_id: user.id,
                    session_id: session,
                    purpose: &purpose,
                    expires_at: Utc::now() + Duration::seconds(300),
                    method: method.as_deref(),
                    sso_org_id: None,
                    anchor_org_id: None,
                })
                .await
                .unwrap();
            proof
        }
    };
    let res = allow(None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // A code to a phone or inbox is not an anchored factor, and a proof of another purpose is
    // not this one.
    let by_code = mint("sso_link_allow", Some("otp")).await;
    assert_eq!(allow(Some(by_code)).await.status, StatusCode::FORBIDDEN);
    let wrong_purpose = mint("sso_session_widen", Some("passkey")).await;
    assert_eq!(
        allow(Some(wrong_purpose)).await.status,
        StatusCode::FORBIDDEN
    );
    let proof = mint("sso_link_allow", Some("passkey")).await;
    let res = allow(Some(proof.clone())).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(
        allow(Some(proof)).await.status,
        StatusCode::FORBIDDEN,
        "spent once"
    );

    let res = verify(&env, &stopped, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(link_of(&env, &fx).await.is_some());

    // A bound session cannot lift the stop: the route refuses it by policy.
    let bound = bound_sessions(&env.state, &user, fx.org.id).await;
    let res = bound
        .call(
            &env.app,
            crate::test_support::Via::Bearer,
            Method::POST,
            "/account/sso-links/allow",
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_session_org_bound");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_failures_pause_the_organizations_proofs_and_owners_see_it() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;
    // 49 failures already this hour (the test cannot make that many accounts fail).
    env.state
        .cache
        .set(&limits::org_hour_key(fx.org.id), "49", 7200)
        .await
        .unwrap();
    let pending = pending(&env, &fx).await;
    let res = verify(&env, &pending, "totp", json!("000000")).await;
    assert_eq!(res.json()["error"], "invalid_proof", "{}", res.text());

    // The 50th paused the organization, once, with an event for the owners.
    let events = sso_events(&env, &fx).await;
    let paused: Vec<_> = events
        .iter()
        .filter(|e| e.key == "Organization.Sso.LinkProofsPaused")
        .collect();
    assert_eq!(paused.len(), 1, "{events:?}");
    assert_eq!(
        paused[0].metadata.as_ref().unwrap()["alert"],
        "sso_link_proofs_paused"
    );
    let other = pending_after_unlink(&env, &fx, &user).await;
    seed_email_code(&env, &other, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &other, "email_code", json!(CODE)).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert_eq!(res.json()["error"], "sso_link_paused");
    assert!(link_of(&env, &fx).await.is_none());

    // Owners and admins read the status; a member does not.
    let uri = format!("/organizations/{}/sso/link-status", fx.org.id);
    let res = authed(&env.app, Method::GET, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert!(body["paused_until"].is_string(), "{body}");
    assert_eq!(body["accounts_over_monthly_limit"], 0);
    let (_member, member_token) =
        crate::handlers::sign_in_experience::tests::user_with_token(&env.state, UserRole::User)
            .await;
    let res = authed(&env.app, Method::GET, &uri, &member_token, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_proofs_of_one_pending_link_have_one_winner() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;
    let pending = pending(&env, &fx).await;
    seed_email_code(&env, &pending, &fx.email("asha.rao"), "sso_link").await;

    let (a, b) = tokio::join!(
        verify(&env, &pending, "email_code", json!(CODE)),
        verify(&env, &pending, "email_code", json!(CODE)),
    );
    let statuses = [a.status, b.status];
    assert_eq!(
        statuses.iter().filter(|s| **s == StatusCode::OK).count(),
        1,
        "{statuses:?}: {} / {}",
        a.text(),
        b.text()
    );
    // One link, one session, one handoff.
    let sessions = env
        .state
        .storage
        .sessions()
        .get_by_user(user.id)
        .await
        .unwrap();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert!(link_of(&env, &fx).await.is_some());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reassigned_name_id_link_stays_and_the_proof_is_of_the_linked_account() {
    // A link exists for the subject but the asserted address is no longer the account's: the
    // sign-in needs a proof of the linked account, and a proof keeps the link (no second row).
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let key = idp_key(&env, &fx);
    // A link made under an `emailAddress` NameID format (the OIDC stub has none, so make one).
    let user = holder(&env, &mut fx, MemberRole::Member).await;
    let mut tx = env.state.storage.begin().await.unwrap();
    env.state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &SsoLink {
                organization_id: fx.org.id,
                idp_key: key.clone(),
                subject: "sub-1001".into(),
                name_id_format: Some("emailAddress".into()),
                user_id: user.id,
                linked_at: Utc::now(),
                linked_via: LinkedVia::Migrated,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // The IdP now asserts another address for that subject.
    let res = sign_in_with(&env, &fx, |c| c["email"] = json!(fx.email("ceo"))).await;
    let pending = assert_needs_proof(&res);
    assert_eq!(pending_row(&env, &pending).await.unwrap().user_id, user.id);
    seed_email_code(&env, &pending, &fx.email("asha.rao"), "sso_link").await;
    let res = verify(&env, &pending, "email_code", json!(CODE)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let link = link_of(&env, &fx).await.unwrap();
    assert_eq!(
        link.linked_via,
        LinkedVia::Migrated,
        "the link was kept as it was"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn twenty_attempts_from_one_address_in_ten_minutes_are_the_limit() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let user = holder(&env, &mut fx, MemberRole::Member).await;
    for attempt in 1..=20 {
        limits::gate(&env.state, fx.org.id, user.id, "203.0.113.9")
            .await
            .unwrap_or_else(|e| panic!("attempt {attempt}: {e:?}"));
    }
    assert_eq!(
        limits::gate(&env.state, fx.org.id, user.id, "203.0.113.9").await,
        Err(limits::Refused::TooMany)
    );
    // Another address has its own budget.
    assert!(limits::gate(&env.state, fx.org.id, user.id, "203.0.113.10")
        .await
        .is_ok());
    // Without a cache nothing is counted, so nothing is allowed.
    let no_cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    let mut state = env.state.clone();
    state.cache = std::sync::Arc::new(no_cache);
    assert_eq!(
        limits::gate(&state, fx.org.id, user.id, "203.0.113.11").await,
        Err(limits::Refused::Unavailable)
    );
    fx.cleanup(&env).await;
}
