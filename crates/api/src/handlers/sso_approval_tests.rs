//! Approval of SSO connection changes (enterprise SSO design, Phase B, commit B3a): `submit`, the
//! owner-only `approve` with the anchored step-up, removal under the same rule, `409 sso_enforced`,
//! `409 draft_not_tested`, the status route and the owners' mail.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    Extension, Json, Router,
};
use chrono::Utc;
use serde_json::{json, Value};
use treato_auth_core::{JwtService, TotpService};
use treato_common::{
    MemberRole, Organization, OrganizationMember, OrganizationSettings, SsoConfig, User, UserRole,
    UserStatus,
};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::step_up::{complete_step_up, StepUpMethod, StepUpRequest};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, mint_step_up_proof, send, test_database_url, test_state, test_state_with, TestResponse,
};
use crate::AppState;

const SECRET: &str = "client-secret-never-in-a-mail";

pub(super) fn oidc(client_id: &str) -> SsoConfig {
    SsoConfig::Oidc(treato_common::OidcConfig {
        issuer: "https://idp.example.test".into(),
        client_id: client_id.into(),
        client_secret: SECRET.into(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".into()],
        claim_mapping: treato_common::OidcClaimMapping::default(),
        idp_enforces_mfa: false,
    })
}

pub(super) struct Fx {
    pub(super) state: AppState,
    pub(super) app: Router,
    pub(super) org: Organization,
    pub(super) owner: User,
    pub(super) owner_secret: String,
    pub(super) owner_token: String,
    pub(super) owner_session: Uuid,
    pub(super) admin: User,
    pub(super) admin_token: String,
    pub(super) admin_session: Uuid,
    pub(super) users: Vec<Uuid>,
}

/// An organization with an owner (an authenticator app, enrolled before any draft) and an admin.
pub(super) async fn fx_with(state: AppState) -> Fx {
    let app = app_for(state.clone()).await;
    let mut owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let owner_secret = TotpService::generate_secret().unwrap();
    owner.totp_secret = Some(owner_secret.clone());
    owner.totp_enabled = true;
    state.storage.users().update(&owner).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(
            owner.id,
            owner.totp_secret.as_deref(),
            owner.totp_enabled,
            &owner.backup_codes,
        )
        .await
        .unwrap();
    let admin = make_user(&state, UserStatus::Active, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Approve {tag}"), format!("approve-{tag}"), owner.id);
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    for (user, role) in [(&owner, MemberRole::Owner), (&admin, MemberRole::Admin)] {
        store
            .add_member(&OrganizationMember::new(org.id, user.id, role))
            .await
            .unwrap();
    }
    let (owner_token, owner_session) = session_token(&state, &owner).await;
    let (admin_token, admin_session) = session_token(&state, &admin).await;
    Fx {
        users: vec![owner.id, admin.id],
        state,
        app,
        org,
        owner,
        owner_secret,
        owner_token,
        owner_session,
        admin,
        admin_token,
        admin_session,
    }
}

pub(super) async fn fx() -> Option<Fx> {
    test_database_url()?;
    Some(fx_with(test_state().await).await)
}

impl Fx {
    pub(super) fn uri(&self, tail: &str) -> String {
        format!("/organizations/{}/sso{tail}", self.org.id)
    }

    pub(super) async fn call(
        &self,
        token: &str,
        method: Method,
        tail: &str,
        if_match: Option<i64>,
        proof: Option<&str>,
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(self.uri(tail))
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(v) = if_match {
            builder = builder.header(header::IF_MATCH, format!("\"{v}\""));
        }
        if let Some(p) = proof {
            builder = builder.header(STEP_UP_HEADER, p);
        }
        send(&self.app, builder.body(Body::empty()).unwrap()).await
    }

    /// Save a draft as `actor` (the cores' storage call), after the draft at `expected`.
    pub(super) async fn draft(
        &self,
        expected: Option<i64>,
        config: &SsoConfig,
        actor: &User,
    ) -> i64 {
        match self
            .state
            .storage
            .sso_drafts()
            .save(self.org.id, expected, config, Some(actor.id))
            .await
            .unwrap()
        {
            treato_storage::SaveOutcome::Saved(v) => v,
            other => panic!("{other:?}"),
        }
    }

    /// A proof of `sso_config_approve` for the owner's session, anchored for the organization.
    pub(super) async fn owner_proof(&self) -> String {
        mint_step_up_proof(
            &self.state,
            self.owner.id,
            self.owner_session,
            "sso_config_approve",
            Some("totp"),
            Some(self.org.id),
        )
        .await
    }

    pub(super) async fn live_client_id(&self) -> Option<String> {
        let org = self
            .state
            .storage
            .organizations()
            .get_organization(self.org.id)
            .await
            .unwrap()
            .unwrap();
        match org.sso_config {
            Some(SsoConfig::Oidc(c)) => Some(c.client_id),
            Some(other) => panic!("{other:?}"),
            None => None,
        }
    }

    /// Make `client_id` live through the cores (as a finished approval leaves it).
    pub(super) async fn go_live(&self, client_id: &str) {
        let v = self.draft(None, &oidc(client_id), &self.owner).await;
        super::sso_draft::publish(
            &self.state,
            self.org.id,
            super::sso_draft::MemberActor::User(self.owner.id),
            v,
        )
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    }

    pub(super) async fn enforce(&self, on: bool) {
        let org = self
            .state
            .storage
            .organizations()
            .get_organization(self.org.id)
            .await
            .unwrap()
            .unwrap();
        let settings = OrganizationSettings {
            enforce_sso: on,
            ..org.settings.clone()
        };
        self.state
            .storage
            .organizations()
            .update_profile_and_settings(self.org.id, &org.name, &org.slug, &settings, Utc::now())
            .await
            .unwrap();
        // Enforcement is active only over an approved, enforced domain (B3c): the organization
        // gets one the first time.
        let store = self.state.storage.organizations();
        if on
            && store
                .list_domain_rows(self.org.id)
                .await
                .unwrap()
                .is_empty()
        {
            let row = treato_common::DomainVerification {
                id: uuid::Uuid::new_v4(),
                organization_id: self.org.id,
                domain: format!("enf-{}.example.invalid", self.org.id.simple()),
                verification_method: treato_common::VerificationMethod::DnsText,
                verification_token: "t".to_string(),
                verified: true,
                verified_at: Some(Utc::now()),
                created_at: Utc::now(),
            };
            // A row inserted verified is approved and enforced (migration 074's backfill rule).
            store.create_domain_verification(&row).await.unwrap();
        }
    }

    pub(super) async fn tested(&self, version: i64) {
        self.state
            .storage
            .sso_tests()
            .insert(&treato_storage::NewSsoTestResult {
                organization_id: self.org.id,
                target: "draft".into(),
                version,
                actor_id: Some(self.owner.id),
                setup_link_id: None,
                verified: true,
                reason: None,
                idp_mfa: None,
                result: json!({}),
            })
            .await
            .unwrap();
    }

    pub(super) async fn cleanup(self) {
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

pub(super) async fn proof_spent(proof: &str) -> bool {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query_scalar::<_, bool>(
        "SELECT used_at IS NOT NULL FROM health_step_up_proofs WHERE token_hash = $1",
    )
    .bind(JwtService::hash_refresh_token(proof))
    .fetch_one(&pool)
    .await
    .unwrap()
}

fn code(res: &TestResponse) -> Value {
    res.json()["error"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_freezes_the_version_and_a_later_write_returns_the_draft_to_editing() {
    let Some(fx) = fx().await else { return };
    let v1 = fx.draft(None, &oidc("client-1"), &fx.admin).await;

    // An admin submits; the version stays and the draft is `submitted`.
    let res = fx
        .call(
            &fx.admin_token,
            Method::POST,
            "/draft/submit",
            Some(v1),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["version"], v1);
    assert_eq!(res.json()["status"], "submitted");
    let got = fx
        .call(&fx.admin_token, Method::GET, "/draft", None, None)
        .await;
    assert_eq!(got.json()["draft"]["status"], "submitted");
    assert_eq!(got.json()["draft"]["version"], v1);

    // A later write is a new version, back in `editing`: nothing is approved by accident.
    let v2 = fx.draft(Some(v1), &oidc("client-2"), &fx.admin).await;
    assert!(v2 > v1);
    let got = fx
        .call(&fx.admin_token, Method::GET, "/draft", None, None)
        .await;
    assert_eq!(got.json()["draft"]["status"], "editing");

    // The preconditions: a version is needed, a stale one is `412`, no draft is `404`.
    let res = fx
        .call(&fx.admin_token, Method::POST, "/draft/submit", None, None)
        .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        res.text()
    );
    let res = fx
        .call(
            &fx.admin_token,
            Method::POST,
            "/draft/submit",
            Some(v1),
            None,
        )
        .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        res.text()
    );
    // Not an owner or admin: no.
    let member = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let (member_token, _) = session_token(&fx.state, &member).await;
    let res = fx
        .call(&member_token, Method::POST, "/draft/submit", Some(v2), None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let _ = fx.state.storage.users().delete(member.id).await;
    // Discard the draft, then there is nothing to submit.
    let res = fx
        .call(&fx.admin_token, Method::DELETE, "/draft", Some(v2), None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = fx
        .call(&fx.admin_token, Method::POST, "/draft/submit", None, None)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn approval_needs_an_owner_a_submitted_draft_and_an_anchored_proof_spent_once() {
    let Some(fx) = fx().await else { return };
    let v1 = fx.draft(None, &oidc("client-1"), &fx.admin).await;

    // An admin who is not an owner cannot approve, whatever proof they hold, and nothing is spent.
    let admin_proof = mint_step_up_proof(
        &fx.state,
        fx.admin.id,
        fx.admin_session,
        "sso_config_approve",
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v1),
        None,
    )
    .await;
    let res = fx
        .call(
            &fx.admin_token,
            Method::POST,
            "/draft/approve",
            Some(v1),
            Some(&admin_proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    assert!(!proof_spent(&admin_proof).await);

    // Every one of these is refused with `step_up_required`, and the draft stays a draft.
    let by_code = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_config_approve",
        Some("otp"),
        Some(fx.org.id),
    )
    .await;
    let unanchored = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_config_approve",
        Some("totp"),
        None,
    )
    .await;
    let other_org = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_config_approve",
        Some("totp"),
        Some(Uuid::new_v4()),
    )
    .await;
    let other_purpose = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_link_allow",
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    for (why, proof) in [
        ("no proof", None),
        ("a code", Some(by_code.as_str())),
        ("not anchored", Some(unanchored.as_str())),
        ("another organization", Some(other_org.as_str())),
        ("another purpose", Some(other_purpose.as_str())),
        ("nonsense", Some("spt_nope")),
    ] {
        let res = fx
            .call(
                &fx.owner_token,
                Method::POST,
                "/draft/approve",
                Some(v1),
                proof,
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{why}: {}", res.text());
        assert_eq!(code(&res), "step_up_required", "{why}");
    }
    assert_eq!(fx.live_client_id().await, None);

    // A stale version is `409 draft_changed`; the proof is not spent by it.
    let proof = fx.owner_proof().await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v1 + 100),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "draft_changed");
    assert!(!proof_spent(&proof).await);

    // An `editing` draft (a write after the submit) is not approvable, and spends nothing.
    let v2 = fx.draft(Some(v1), &oidc("client-2"), &fx.admin).await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v2),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "draft_not_submitted");
    assert!(!proof_spent(&proof).await);
    assert_eq!(fx.live_client_id().await, None);

    // Submitted, with the right proof: live, at that version, approved by the owner; the proof
    // is spent, and spent once.
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v2),
        None,
    )
    .await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v2),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["version"], v2);
    assert_eq!(fx.live_client_id().await.as_deref(), Some("client-2"));
    assert!(proof_spent(&proof).await);
    let versions = fx
        .state
        .storage
        .organizations()
        .sso_versions(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(versions.config_version, v2);
    assert_eq!(versions.approved_by, Some(fx.owner.id));
    let got = fx
        .call(&fx.owner_token, Method::GET, "/draft", None, None)
        .await;
    assert!(got.json()["draft"].is_null());
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v2),
            Some(&proof),
        )
        .await;
    assert_ne!(res.status, StatusCode::OK, "a proof is spent once");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_may_approve_their_own_submit() {
    let Some(fx) = fx().await else { return };
    let v = fx.draft(None, &oidc("mine"), &fx.owner).await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/submit",
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let proof = fx.owner_proof().await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(fx.live_client_id().await.as_deref(), Some("mine"));
    fx.cleanup().await;
}

/// The mint route, which the list of anchored purposes drives: no code, an anchored passkey or app
/// only, and the organization named.
#[tokio::test(flavor = "multi_thread")]
async fn the_approval_proof_is_minted_only_by_an_anchored_passkey_or_app() {
    let Some(fx) = fx().await else { return };
    let request =
        |method: StepUpMethod, org: Option<Uuid>, secret: &str, user: &User| StepUpRequest {
            purpose: "sso_config_approve".into(),
            method,
            request_id: None,
            otp: None,
            challenge_id: None,
            credential: None,
            code: Some(TotpService::generate_current(secret, &user.email, "Treato ID").unwrap()),
            organization_id: org,
        };
    let mint = |req: StepUpRequest| {
        let state = fx.state.clone();
        let user = fx.owner.clone();
        let session = fx.owner_session;
        async move {
            let token = state
                .jwt_service
                .create_access_token_with_session(
                    user.id,
                    &user.email,
                    None,
                    None,
                    None,
                    None,
                    None,
                    session,
                )
                .unwrap();
            let claims = state.jwt_service.verify_access_token(&token).unwrap();
            complete_step_up(
                State(state.clone()),
                Extension(user.id),
                Extension(claims),
                Json(req),
            )
            .await
        }
    };
    // A code to a phone or inbox is refused, with the app's code or without.
    let refused = mint(request(
        StepUpMethod::Otp,
        Some(fx.org.id),
        &fx.owner_secret,
        &fx.owner,
    ))
    .await
    .expect_err("a code is not enough");
    assert_eq!(
        (refused.status(), refused.code()),
        (StatusCode::BAD_REQUEST, "factor_proof_required")
    );
    // The organization must be named.
    let refused = mint(request(
        StepUpMethod::Totp,
        None,
        &fx.owner_secret,
        &fx.owner,
    ))
    .await
    .expect_err("organization required");
    assert_eq!(refused.code(), "organization_required");
    // The app, enrolled before the organization's first draft, is anchored once there is one.
    fx.draft(None, &oidc("c"), &fx.admin).await;
    let (status, Json(proof)) = mint(request(
        StepUpMethod::Totp,
        Some(fx.org.id),
        &fx.owner_secret,
        &fx.owner,
    ))
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(proof.purpose, "sso_config_approve");

    // Enrolled ten years before the enterprise start is anchored; after it (by the IdP's reach)
    // it is not.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET totp_last_step = NULL, totp_enrolled_at = NOW() + interval '1 hour', \
                totp_enrolled_amr = ARRAY['sso'] WHERE id = $1",
    )
    .bind(fx.owner.id)
    .execute(&pool)
    .await
    .unwrap();
    let refused = mint(request(
        StepUpMethod::Totp,
        Some(fx.org.id),
        &fx.owner_secret,
        &fx.owner,
    ))
    .await
    .expect_err("an app enrolled through the IdP is not anchored");
    assert_eq!(
        (refused.status(), refused.code()),
        (StatusCode::FORBIDDEN, "factor_not_anchored")
    );
    fx.cleanup().await;
}

/// §A.9 rule 4: an owner who signed up by phone and enrolled an authenticator app after the first
/// draft, in a session the phone signed in, can approve.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_signed_up_by_phone_and_enrolled_an_app_after_the_first_draft_can_approve() {
    let Some(fx) = fx().await else { return };
    let phone = format!("+9198{}", &Uuid::new_v4().as_u128().to_string()[..8]);
    let (mut phoned, _) = super::otp::resolve_or_create_user(
        &fx.state,
        &phone,
        &phone,
        &axum::http::HeaderMap::new(),
    )
    .await
    .unwrap();
    let rows = fx
        .state
        .storage
        .credentials()
        .phone_provenance(phoned.id)
        .await
        .unwrap();
    let phone_id = rows[0].id;
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            phoned.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    let secret = TotpService::generate_secret().unwrap();
    phoned.totp_secret = Some(secret.clone());
    phoned.totp_enabled = true;
    fx.state.storage.users().update(&phoned).await.unwrap();
    fx.state
        .storage
        .users()
        .set_mfa(
            phoned.id,
            phoned.totp_secret.as_deref(),
            phoned.totp_enabled,
            &phoned.backup_codes,
        )
        .await
        .unwrap();
    // The first draft starts the enterprise clock; the app is enrolled after it, with the phone
    // that made the account as the session's factor.
    fx.draft(None, &oidc("c"), &fx.admin).await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET totp_enrolled_at = NOW() + interval '1 hour', \
                totp_enrolled_via_factor = $2 WHERE id = $1",
    )
    .bind(phoned.id)
    .bind(format!("phone:{phone_id}"))
    .execute(&pool)
    .await
    .unwrap();
    let (token, session) = session_token(&fx.state, &phoned).await;
    let jwt = fx.state.jwt_service.verify_access_token(&token).unwrap();
    let (status, _) = complete_step_up(
        State(fx.state.clone()),
        Extension(phoned.id),
        Extension(jwt),
        Json(StepUpRequest {
            purpose: "sso_config_approve".into(),
            method: StepUpMethod::Totp,
            request_id: None,
            otp: None,
            challenge_id: None,
            credential: None,
            code: Some(TotpService::generate_current(&secret, &phoned.email, "Treato ID").unwrap()),
            organization_id: Some(fx.org.id),
        }),
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(status, StatusCode::CREATED);
    // The status route says so.
    let res = fx.call(&token, Method::GET, "/status", None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["can_approve"], true);
    let _ = session;
    let _ = fx.state.storage.users().delete(phoned.id).await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_route_is_the_banner_source_and_says_who_can_approve() {
    let Some(fx) = fx().await else { return };
    let res = fx
        .call(&fx.owner_token, Method::GET, "/status", None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert!(body["live"].is_null() && body["draft"].is_null());
    assert_eq!(body["enforcement_active"], false);

    let v = fx.draft(None, &oidc("c"), &fx.admin).await;
    let body = fx
        .call(&fx.owner_token, Method::GET, "/status", None, None)
        .await
        .json();
    assert_eq!(body["draft"]["version"], v);
    assert_eq!(body["draft"]["status"], "editing");
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v),
        None,
    )
    .await;
    let owner = fx
        .call(&fx.owner_token, Method::GET, "/status", None, None)
        .await
        .json();
    assert_eq!(owner["draft"]["status"], "submitted");
    assert_eq!(owner["can_approve"], true, "an owner with an anchored app");
    let admin = fx
        .call(&fx.admin_token, Method::GET, "/status", None, None)
        .await
        .json();
    assert_eq!(admin["draft"]["status"], "submitted");
    assert_eq!(admin["can_approve"], false, "an admin is not an owner");

    // An owner whose only factor is not anchored cannot; a plain member reads nothing.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET totp_enrolled_at = NOW() + interval '1 hour', \
                totp_enrolled_amr = ARRAY['sso'] WHERE id = $1",
    )
    .bind(fx.owner.id)
    .execute(&pool)
    .await
    .unwrap();
    let owner = fx
        .call(&fx.owner_token, Method::GET, "/status", None, None)
        .await
        .json();
    assert_eq!(owner["can_approve"], false);
    let member = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let (member_token, _) = session_token(&fx.state, &member).await;
    let res = fx
        .call(&member_token, Method::GET, "/status", None, None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let _ = fx.state.storage.users().delete(member.id).await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_needs_the_owner_proof_and_is_refused_while_enforced() {
    let Some(fx) = fx().await else { return };
    fx.go_live("live-client").await;

    // An admin cannot remove the connection; an owner needs the proof.
    let res = fx
        .call(&fx.admin_token, Method::DELETE, "", None, None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    let res = fx
        .call(&fx.owner_token, Method::DELETE, "", None, None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "step_up_required");
    assert!(fx.live_client_id().await.is_some());

    // While enforcement is active, the connection cannot be removed, proof or not, and the
    // proof is not spent.
    fx.enforce(true).await;
    let proof = fx.owner_proof().await;
    let res = fx
        .call(&fx.owner_token, Method::DELETE, "", None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "sso_enforced");
    assert!(!proof_spent(&proof).await);
    assert!(fx.live_client_id().await.is_some());

    // Enforcement off: the same proof removes it.
    fx.enforce(false).await;
    let res = fx
        .call(&fx.owner_token, Method::DELETE, "", None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(fx.live_client_id().await, None);
    assert!(proof_spent(&proof).await);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_untested_draft_is_not_approved_while_enforcement_is_active() {
    let Some(fx) = fx().await else { return };
    fx.go_live("live-client").await;
    fx.enforce(true).await;
    let v = fx.draft(None, &oidc("next-client"), &fx.admin).await;
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v),
        None,
    )
    .await;
    let proof = fx.owner_proof().await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "draft_not_tested");
    assert!(!proof_spent(&proof).await);
    assert_eq!(fx.live_client_id().await.as_deref(), Some("live-client"));

    // A verified test of this version lets it through.
    fx.tested(v).await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(fx.live_client_id().await.as_deref(), Some("next-client"));

    // Without enforcement an untested draft is approved (the diff says "not tested").
    fx.enforce(false).await;
    let v = fx.draft(None, &oidc("third"), &fx.admin).await;
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v),
        None,
    )
    .await;
    let proof = fx.owner_proof().await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup().await;
}

type Mail = Arc<Mutex<Vec<Value>>>;

async fn mail_stub() -> (String, Mail) {
    use axum::routing::post;
    async fn emails(State(mail): State<Mail>, Json(body): Json<Value>) -> StatusCode {
        if let Ok(mut all) = mail.lock() {
            all.push(body);
        }
        StatusCode::OK
    }
    let mail = Mail::default();
    let app = Router::new()
        .route("/emails", post(emails))
        .with_state(mail.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, mail)
}

async fn mails_to(mail: &Mail, expect: usize) -> Vec<Value> {
    for _ in 0..50 {
        let seen = mail.lock().unwrap().clone();
        if seen.len() >= expect {
            return seen;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    mail.lock().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_submit_mails_each_owner_the_diff_without_the_client_secret() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(move |c| {
        c.email.api_key = "test-key".into();
        c.email.api_base = base;
    })
    .await;
    let fx = fx_with(state).await;
    // Two owners with verified addresses (the second a co-owner seat); the admin is not mailed.
    let co_owner = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            co_owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    for user in [&fx.owner, &co_owner, &fx.admin] {
        let mut verified = user.clone();
        verified.email_verified = true;
        fx.state.storage.users().update(&verified).await.unwrap();
    }
    // A first connection, then a change of client: the second submit is a diff of two fields.
    fx.go_live("old-client").await;
    let v = fx.draft(None, &oidc("new-client"), &fx.admin).await;
    let res = fx
        .call(
            &fx.admin_token,
            Method::POST,
            "/draft/submit",
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let sent = mails_to(&mail, 2).await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    let mut recipients: Vec<String> = sent
        .iter()
        .map(|m| m["to"][0].as_str().unwrap().to_lowercase())
        .collect();
    recipients.sort();
    let mut owners = vec![fx.owner.email.to_lowercase(), co_owner.email.to_lowercase()];
    owners.sort();
    assert_eq!(recipients, owners);
    for m in &sent {
        let text = format!("{} {}", m["text"], m["html"]);
        assert!(
            text.contains("client_id") && text.contains("new-client"),
            "{text}"
        );
        assert!(!text.contains(SECRET), "a secret value in a mail");
        assert!(!text.contains("old-secret"));
    }
    let _ = fx.state.storage.users().delete(co_owner.id).await;
    fx.cleanup().await;
}

/// The approval raises the alert an owner reads (audit key `Organization.Sso.ChangeApproved`)
/// and the removal its own (`Organization.Sso.Removed`); a draft submit and a discard are
/// event-only.
#[tokio::test(flavor = "multi_thread")]
async fn approval_and_removal_raise_alerts_and_a_submit_is_event_only() {
    let Some(fx) = fx().await else { return };
    let v = fx.draft(None, &oidc("c"), &fx.admin).await;
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v),
        None,
    )
    .await;
    let proof = fx.owner_proof().await;
    fx.call(
        &fx.owner_token,
        Method::POST,
        "/draft/approve",
        Some(v),
        Some(&proof),
    )
    .await;
    let proof = fx.owner_proof().await;
    let res = fx
        .call(&fx.owner_token, Method::DELETE, "", None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    let events = |key: &str| {
        let (state, org, key) = (fx.state.clone(), fx.org.id, key.to_string());
        async move {
            state
                .storage
                .audit()
                .list_events(&treato_storage::audit::AuditEventFilter {
                    organization_id: Some(org),
                    key_prefix: Some(key),
                    limit: 50,
                    ..Default::default()
                })
                .await
                .unwrap()
                .events
                .into_iter()
                .filter_map(|e| e.metadata)
                .collect::<Vec<Value>>()
        }
    };
    let approved = events("Organization.Sso.ChangeApproved").await;
    assert_eq!(approved.len(), 1, "{approved:?}");
    assert_eq!(approved[0]["alert"], "sso_change_approved");
    let removed = events("Organization.Sso.Removed").await;
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0]["alert"], "sso_removed");
    let submitted = events("Organization.Sso.ChangeSubmitted").await;
    assert_eq!(submitted.len(), 1, "{submitted:?}");
    assert!(
        treato_common::webhook::HookEvent::for_audit_key("Organization.Sso.ChangeSubmitted")
            .is_none()
    );
    assert_eq!(
        treato_common::webhook::HookEvent::for_audit_key("Organization.Sso.ChangeApproved"),
        Some(treato_common::webhook::HookEvent::SecurityAlert)
    );
    fx.cleanup().await;
}
