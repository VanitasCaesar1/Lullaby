//! The enrolment-only token of a refused SSO phone-code sign-in (enterprise SSO design §A.13,
//! commit A14): who gets one, what it opens, and that it is spent once.
//!
//! DB-backed: every test returns at once without `TREATO_TEST_DATABASE_URL`. The code check of a
//! phone-code sign-in calls the SMS provider, so these tests drive what both phone routes call
//! after it (`org_sign_in::require_org_sign_in_by_phone`) and then the real router.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::Utc;
use serde_json::{json, Value};
use treato_auth_core::TotpService;
use treato_common::factor::{AttachProof, PhoneAttachment};
use treato_common::{
    Credential, CredentialType, DomainVerification, Organization, SsoConfig, User,
    VerificationMethod,
};
use uuid::Uuid;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use super::factor_anchor::{is_anchored_for_org, FactorId};
use super::org_sign_in::{require_org_sign_in_by_phone, SignInError, SSO_REQUIRED};
use super::sign_in_experience::tests::ROW_LOCK;
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

struct Fx {
    state: AppState,
    app: axum::Router,
    org: Organization,
    domain: String,
    users: Vec<Uuid>,
}

impl Fx {
    /// An organization that enforces SSO on a verified domain of its own.
    async fn new() -> Self {
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let tag = Uuid::new_v4().simple().to_string();
        let owner = User::new(format!("own-{tag}@example.invalid"), String::new());
        state.storage.users().create(&owner).await.unwrap();
        let mut org = Organization::new(format!("Enrol {tag}"), format!("enrol-{tag}"), owner.id);
        org.settings.enforce_sso = true;
        org.settings.allow_password_login = false;
        org.sso_config = Some(SsoConfig::Oidc(treato_common::OidcConfig {
            issuer: "https://idp.example.invalid".to_string(),
            client_id: "x".to_string(),
            client_secret: "not-a-secret".to_string(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: vec!["openid".to_string()],
            claim_mapping: Default::default(),
            idp_enforces_mfa: false,
        }));
        let store = state.storage.organizations();
        store.create_organization(&org).await.unwrap();
        let domain = format!("enrol-{tag}.example.invalid");
        let row = DomainVerification {
            id: Uuid::new_v4(),
            organization_id: org.id,
            domain: domain.clone(),
            verification_method: VerificationMethod::DnsText,
            verification_token: "t".to_string(),
            verified: false,
            verified_at: None,
            created_at: Utc::now(),
        };
        store.create_domain_verification(&row).await.unwrap();
        store.mark_domain_verified(row.id).await.unwrap();
        crate::test_support::govern_domain(&state, org.id, row.id, org.owner_id).await;
        Self {
            state,
            app,
            org,
            domain,
            users: vec![owner.id],
        }
    }

    /// A member of the domain with a verified phone attached with `proof`.
    async fn user_with_phone(&mut self, proof: AttachProof) -> (User, String) {
        let user = User::new(
            format!("u-{}@{}", Uuid::new_v4().simple(), self.domain),
            String::new(),
        );
        self.state.storage.users().create(&user).await.unwrap();
        self.users.push(user.id);
        let phone = format!("+9195{:08}", Uuid::new_v4().as_u128() % 100_000_000);
        let cred = Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: CredentialType::Phone,
            identifier: phone.clone(),
            identifier_normalized: phone.clone(),
            is_verified: true,
            verified_at: Some(Utc::now()),
            is_primary: true,
            metadata: json!({}),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            detached_at: None,
        };
        let attachment = PhoneAttachment {
            amr: vec!["password".to_string()],
            sso_org_id: None,
            proof,
            via_factor: None,
        };
        self.state
            .storage
            .credentials()
            .create_phone(&cred, &attachment)
            .await
            .unwrap();
        (user, phone)
    }

    /// What the phone routes answer for `user` after the code checked out.
    async fn refusal(&self, user: &User, phone: &str) -> Value {
        match require_org_sign_in_by_phone(&self.state, user, phone).await {
            Err(SignInError::OrgPolicy(refusal)) => {
                assert_eq!(refusal.error, SSO_REQUIRED);
                serde_json::to_value(&refusal).unwrap()
            }
            other => panic!("expected an sso_required refusal, got {other:?}"),
        }
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for id in self.users {
            let _ = self.state.storage.users().delete(id).await;
        }
    }
}

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: &str,
    body: Value,
) -> TestResponse {
    send(
        app,
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

fn token_of(refusal: &Value) -> String {
    refusal["enroll_token"]
        .as_str()
        .expect("an enroll_token")
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_anchoring_phone_gets_a_token() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let mut fx = Fx::new().await;

    // A phone that made the account with its own code, or one attached with the password.
    for proof in [AttachProof::SmsSignup, AttachProof::Password] {
        let (user, phone) = fx.user_with_phone(proof).await;
        let body = fx.refusal(&user, &phone).await;
        let token = token_of(&body);
        assert!(token.starts_with("sso_enroll:"), "{token}");
        assert_eq!(token.len(), "sso_enroll:".len() + 43);
        assert_eq!(body["error"], "sso_required");
        assert_eq!(body["org_slug"], json!(fx.org.slug));
        assert!(body.get("access_token").is_none());
    }

    // A phone attached with an email code, or with no proof, anchors nothing: the same refusal
    // as before, and no `enroll_token` key at all.
    for proof in [AttachProof::Email, AttachProof::None] {
        let (user, phone) = fx.user_with_phone(proof).await;
        let body = fx.refusal(&user, &phone).await;
        assert!(body.get("enroll_token").is_none(), "{proof:?}: {body}");
        assert_eq!(
            body,
            json!({
                "error": "sso_required",
                "message": "This organization requires single sign-on",
                "org_slug": fx.org.slug,
                "sso_url": format!("/sso/{}/login", fx.org.slug),
            })
        );
    }

    // A number that is not the account's phone is no factor of the sign-in.
    let (user, _) = fx.user_with_phone(AttachProof::SmsSignup).await;
    let body = fx.refusal(&user, "+919500000001").await;
    assert!(body.get("enroll_token").is_none(), "{body}");

    // An account that already has the authenticator app signs in with it, or adds a factor with
    // a proof: no token.
    let (user, phone) = fx.user_with_phone(AttachProof::SmsSignup).await;
    let mut with_app = fx
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    with_app.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
    with_app.totp_enabled = true;
    fx.state.storage.users().update(&with_app).await.unwrap();
    fx.state
        .storage
        .users()
        .set_mfa(
            with_app.id,
            with_app.totp_secret.as_deref(),
            with_app.totp_enabled,
            &with_app.backup_codes,
        )
        .await
        .unwrap();
    let body = fx.refusal(&with_app, &phone).await;
    assert!(body.get("enroll_token").is_none(), "{body}");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_refused_everywhere_else_and_spent_once() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let mut fx = Fx::new().await;
    let (user, phone) = fx.user_with_phone(AttachProof::SmsSignup).await;
    let token = token_of(&fx.refusal(&user, &phone).await);

    // Not an access token: every other route refuses it.
    for (method, uri) in [
        (Method::GET, "/profile"),
        (Method::GET, "/2fa/totp/status"),
        (Method::DELETE, "/2fa/totp"),
        (Method::POST, "/2fa/totp/verify"),
        (Method::GET, "/2fa/passkeys"),
    ] {
        let res = call(&fx.app, method.clone(), uri, &token, json!({})).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}: {}",
            res.text()
        );
    }
    // A made-up token of the right shape is no better.
    let forged = format!("sso_enroll:{}", "A".repeat(43));
    let res = call(&fx.app, Method::POST, "/2fa/totp/setup", &forged, json!({})).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // On the enrolment routes it works: setup reads it, enable spends it.
    let res = call(&fx.app, Method::POST, "/2fa/totp/setup", &token, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let secret = res.json()["secret"].as_str().unwrap().to_string();
    let code = TotpService::generate_current(&secret, &user.email, "Treato ID").unwrap();

    // A wrong code does not burn it.
    let res = call(
        &fx.app,
        Method::POST,
        "/2fa/totp/enable",
        &token,
        json!({ "code": "000000" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // Two enables with the right code at once: one wins.
    let (a, b) = tokio::join!(
        call(
            &fx.app,
            Method::POST,
            "/2fa/totp/enable",
            &token,
            json!({ "code": code })
        ),
        call(
            &fx.app,
            Method::POST,
            "/2fa/totp/enable",
            &token,
            json!({ "code": code })
        ),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::UNAUTHORIZED],
        "{} / {}",
        a.text(),
        b.text()
    );

    // The app is anchored for the organization, by the token, and the phone is the recorded
    // factor.
    let factors = super::factor_anchor::load_user_factors(&fx.state, user.id)
        .await
        .unwrap();
    let totp = factors.totp.as_ref().expect("the app is on");
    assert!(totp.record.via_enrol_token);
    assert_eq!(totp.record.sso_org_id, None);
    assert!(totp
        .record
        .via_factor
        .as_deref()
        .is_some_and(|f| f.starts_with("phone:")));
    assert!(
        is_anchored_for_org(&fx.state, user.id, fx.org.id, FactorId::Totp)
            .await
            .unwrap()
    );

    // Spent: not even the route that read it works again.
    let res = call(&fx.app, Method::POST, "/2fa/totp/setup", &token, json!({})).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_enrolled_with_the_token_is_anchored() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let mut fx = Fx::new().await;
    let (user, phone) = fx.user_with_phone(AttachProof::Password).await;
    let token = token_of(&fx.refusal(&user, &phone).await);

    let res = call(
        &fx.app,
        Method::POST,
        "/2fa/passkey/register/start",
        &token,
        json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let start = res.json();
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let created = authenticator
        .do_registration(
            webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap(),
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let finish = json!({
        "session_id": start["session_id"],
        "name": "Soft key",
        "credential": serde_json::to_value(&created).unwrap(),
    });
    let res = call(
        &fx.app,
        Method::POST,
        "/2fa/passkey/register/finish",
        &token,
        finish.clone(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let passkey_id = res.json()["id"].as_str().unwrap().parse::<Uuid>().unwrap();
    assert!(
        is_anchored_for_org(&fx.state, user.id, fx.org.id, FactorId::Passkey(passkey_id))
            .await
            .unwrap()
    );

    // The same token does not enrol a second one.
    let res = call(
        &fx.app,
        Method::POST,
        "/2fa/passkey/register/start",
        &token,
        json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    fx.cleanup().await;
}
