//! Anchoring in `complete_step_up` and widening an SSO-bound session at `/switch-org` (enterprise
//! SSO design §A.5 part 4 and §A.11, commit A13).
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    Extension, Json, Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{MemberRole, Organization, OrganizationMember, User, UserRole, UserStatus};
use lullaby_core::{JwtService, TotpService};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::step_up::{complete_step_up, StepUpMethod, StepUpRequest};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::sso_binding::{SessionBinding, SSO_BINDING};
use crate::test_support::{
    app_for, bound_sessions, send, test_database_url, test_state, TestResponse, Via,
    RAW_REQUEST_HEADER, TEST_ORIGIN,
};
use crate::AppState;

async fn org_with_member(state: &AppState, user: &User, tag: &str) -> Organization {
    let id = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("{tag} {id}"), format!("{tag}-{id}"), Uuid::new_v4());
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(
            org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    org
}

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

/// A user with an enabled authenticator app (a legacy one: no recorded enrolment) and its secret.
async fn user_with_totp(state: &AppState) -> (User, String) {
    let mut user = make_user(state, UserStatus::Active, UserRole::User).await;
    let secret = TotpService::generate_secret().unwrap();
    user.totp_secret = Some(secret.clone());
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
    (user, secret)
}

fn totp_request(
    secret: &str,
    user: &User,
    purpose: &str,
    organization_id: Option<Uuid>,
) -> StepUpRequest {
    StepUpRequest {
        purpose: purpose.into(),
        method: StepUpMethod::Totp,
        request_id: None,
        otp: None,
        challenge_id: None,
        credential: None,
        code: Some(TotpService::generate_current(secret, &user.email, "Lullaby").unwrap()),
        organization_id,
    }
}

async fn step_up(
    state: &AppState,
    user: &User,
    session: Uuid,
    request: StepUpRequest,
) -> Result<(StatusCode, Json<super::step_up::StepUpResponse>), crate::error::ApiError> {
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
        Json(request),
    )
    .await
}

/// The method a stored proof records.
async fn proof_method(proof: &str) -> Option<String> {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query_scalar("SELECT method FROM step_up_proofs WHERE token_hash = $1")
        .bind(JwtService::hash_refresh_token(proof))
        .fetch_one(&pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_anchored_purposes_are_minted_only_by_an_anchored_factor() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let (user, secret) = user_with_totp(&state).await;
    let org = org_with_member(&state, &user, "anchor").await;
    let (_token, session) = session_token(&state, &user).await;

    for purpose in ["sso_session_widen", "sso_link_allow", "sso_link_remove"] {
        // The app was on the account before the organization turned SSO on: anchored. The
        // proof records how it was made.
        set_enterprise_start(org.id, 3600).await;
        let (status, Json(proof)) = step_up(
            &state,
            &user,
            session,
            totp_request(&secret, &user, purpose, Some(org.id)),
        )
        .await
        .unwrap_or_else(|e| panic!("{purpose}: {}", e.message()));
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            proof_method(&proof.proof_token).await.as_deref(),
            Some("totp")
        );
        // Moving the TOTP step forward is not possible inside a test; clear the claim so the
        // next purpose can use the (same-window) code again.
        let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap();
        sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
            .bind(user.id)
            .execute(&pool)
            .await
            .unwrap();
    }

    // The same app, once the organization's enterprise start is before the migration that
    // dated it (ten years ago): its IdP could have set it up. Refused, and no proof is stored.
    set_enterprise_start(org.id, -10 * 365 * 86_400).await;
    let refused = step_up(
        &state,
        &user,
        session,
        totp_request(&secret, &user, "sso_session_widen", Some(org.id)),
    )
    .await
    .expect_err("not anchored");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "factor_not_anchored");

    // A code to a phone or inbox is never enough for these, whatever the factor.
    let by_code = StepUpRequest {
        method: StepUpMethod::Otp,
        code: None,
        ..totp_request(&secret, &user, "sso_link_allow", Some(org.id))
    };
    let refused = step_up(&state, &user, session, by_code)
        .await
        .err()
        .unwrap();
    assert_eq!(
        (refused.status(), refused.code()),
        (StatusCode::BAD_REQUEST, "factor_proof_required")
    );

    // The organization must be named, and must exist.
    for (organization_id, code) in [
        (None, "organization_required"),
        (Some(Uuid::new_v4()), "organization_not_found"),
    ] {
        let refused = step_up(
            &state,
            &user,
            session,
            totp_request(&secret, &user, "sso_link_allow", organization_id),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            (refused.status(), refused.code()),
            (StatusCode::BAD_REQUEST, code)
        );
    }

    // Other purposes are untouched: no organization, any method.
    set_enterprise_start(org.id, 3600).await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = step_up(
        &state,
        &user,
        session,
        totp_request(&secret, &user, "emergency_access", None),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::CREATED);
    let _ = state
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_measures_its_factor_against_its_own_organization() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let (user, secret) = user_with_totp(&state).await;
    let bound_org = org_with_member(&state, &user, "own").await;
    let other_org = org_with_member(&state, &user, "other").await;
    set_enterprise_start(bound_org.id, 3600).await;
    let (_token, session) = session_token(&state, &user).await;
    let binding = SessionBinding::for_new_session(session, Some(bound_org.id));

    // Naming no organization means the bound one; naming another is refused.
    let (status, _) = SSO_BINDING
        .scope(
            binding,
            step_up(
                &state,
                &user,
                session,
                totp_request(&secret, &user, "sso_session_widen", None),
            ),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::CREATED);
    let refused = SSO_BINDING
        .scope(
            binding,
            step_up(
                &state,
                &user,
                session,
                totp_request(&secret, &user, "sso_session_widen", Some(other_org.id)),
            ),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code(), "sso_session_org_bound");
    for org in [bound_org.id, other_org.id] {
        let _ = state.storage.organizations().delete_organization(org).await;
    }
    let _ = state.storage.users().delete(user.id).await;
}

// ── Widening ────────────────────────────────────────────────────────────────────────────────

async fn mint(
    state: &AppState,
    user: &User,
    session: Uuid,
    purpose: &str,
    method: Option<&str>,
) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof_with(&lullaby_storage::NewStepUpProof {
            token_hash: &JwtService::hash_refresh_token(&proof),
            user_id: user.id,
            session_id: session,
            purpose,
            expires_at: Utc::now() + Duration::seconds(300),
            method,
            sso_org_id: None,
            anchor_org_id: None,
        })
        .await
        .unwrap();
    proof
}

async fn switch(
    app: &Router,
    sessions: &crate::test_support::BoundSessions,
    via: Via,
    org: Uuid,
    proof: Option<&str>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/switch-org")
        .header(RAW_REQUEST_HEADER, "1")
        .header(header::CONTENT_TYPE, "application/json");
    builder = match via {
        Via::Bearer => builder.header(header::AUTHORIZATION, format!("Bearer {}", sessions.bearer)),
        Via::Cookie => builder.header(header::ORIGIN, TEST_ORIGIN).header(
            header::COOKIE,
            format!("{}={}", crate::cookies::SESSION_COOKIE, sessions.cookie),
        ),
    };
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    send(
        app,
        builder
            .body(Body::from(json!({ "org_id": org }).to_string()))
            .unwrap(),
    )
    .await
}

async fn session_row(state: &AppState, id: Uuid) -> lullaby_common::Session {
    state.storage.sessions().get(id).await.unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_widens_with_an_anchored_proof_and_only_with_one() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let home = org_with_member(&state, &user, "home").await;
    let away = org_with_member(&state, &user, "away").await;

    for via in Via::BOTH {
        let sessions = bound_sessions(&state, &user, home.id).await;
        let session = sessions.session(via);

        // Without the proof another organization is out of reach.
        let res = switch(&app, &sessions, via, away.id, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
        assert_eq!(res.json()["error"], "sso_session_org_bound");
        // The bound organization itself needs none.
        let res = switch(&app, &sessions, via, home.id, None).await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        assert!(session_row(&state, session).await.sso_org_id.is_some());

        // A proof that is not an anchored factor's, or is for something else, or for another
        // session, does not widen, and leaves the session bound.
        for (why, proof) in [
            (
                "a code",
                mint(&state, &user, session, "sso_session_widen", Some("otp")).await,
            ),
            (
                "no method",
                mint(&state, &user, session, "sso_session_widen", None).await,
            ),
            (
                "an IdP re-authentication",
                mint(
                    &state,
                    &user,
                    session,
                    "sso_session_widen",
                    Some("idp_reauth"),
                )
                .await,
            ),
            (
                "another purpose",
                mint(&state, &user, session, "emergency_access", Some("passkey")).await,
            ),
            (
                "another session",
                mint(
                    &state,
                    &user,
                    session_token(&state, &user).await.1,
                    "sso_session_widen",
                    Some("passkey"),
                )
                .await,
            ),
            ("nonsense", "spt_not-a-proof".to_string()),
        ] {
            let res = switch(&app, &sessions, via, away.id, Some(&proof)).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{via:?} {why}: {}",
                res.text()
            );
            assert!(
                session_row(&state, session).await.sso_org_id.is_some(),
                "{via:?} {why}"
            );
        }

        // An anchored passkey's proof widens: the session is unbound, its `amr` gains the
        // method, and the token is for the other organization.
        let proof = mint(&state, &user, session, "sso_session_widen", Some("passkey")).await;
        let res = switch(&app, &sessions, via, away.id, Some(&proof)).await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        assert_eq!(res.json()["active_org"]["org_id"], away.id.to_string());
        let after = session_row(&state, session).await;
        assert_eq!(after.sso_org_id, None);
        assert!(
            after.assurance.amr.contains(&"passkey".to_string()),
            "{:?}",
            after.assurance.amr
        );
        if via == Via::Bearer {
            let claims = state
                .jwt_service
                .verify_access_token(res.json()["access_token"].as_str().unwrap())
                .unwrap();
            let lullaby = claims.lullaby.unwrap();
            assert_eq!(lullaby.sso_org, None);
            assert!(
                claims.amr.contains(&"passkey".to_string()),
                "{:?}",
                claims.amr
            );
        }
        // Widened for good: the session is unbound, so it needs no proof from now on, and the
        // spent proof is no longer good for anything.
        let res = switch(&app, &sessions, via, away.id, None).await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let mut conn = state.storage.begin().await.unwrap();
        let again = state
            .storage
            .step_up_proofs()
            .consume_step_up_proof_in(
                &mut conn,
                &JwtService::hash_refresh_token(&proof),
                user.id,
                session,
                "sso_session_widen",
            )
            .await
            .unwrap();
        assert_eq!(
            again, None,
            "{via:?}: the proof was spent with the widening"
        );
    }

    // The widening was audited, with the push and without anything the IdP sent.
    let events = state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(home.id),
            key_prefix: Some("Organization.Sso.".to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    let widened: Vec<Value> = events
        .iter()
        .filter(|e| e.key == "Organization.Sso.SessionWidened")
        .filter_map(|e| e.metadata.clone())
        .collect();
    assert_eq!(widened.len(), 2, "{events:?}");
    for metadata in widened {
        assert_eq!(metadata["alert"], "sso_session_widened");
        assert_eq!(metadata["method"], "passkey");
        assert_eq!(metadata["user_id"], user.id.to_string());
    }
    for org in [home.id, away.id] {
        let _ = state.storage.organizations().delete_organization(org).await;
    }
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_widening_proof_is_spent_with_the_widening_and_not_by_a_refused_one() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let home = org_with_member(&state, &user, "home").await;
    // The user is not a member of `stranger`: the widening is refused before the proof is spent.
    let stranger = Organization::new(
        format!("stranger {}", Uuid::new_v4().simple()),
        format!("stranger-{}", Uuid::new_v4().simple()),
        Uuid::new_v4(),
    );
    state
        .storage
        .organizations()
        .create_organization(&stranger)
        .await
        .unwrap();
    let sessions = bound_sessions(&state, &user, home.id).await;
    let proof = mint(
        &state,
        &user,
        sessions.bearer_session,
        "sso_session_widen",
        Some("totp"),
    )
    .await;
    let res = switch(&app, &sessions, Via::Bearer, stranger.id, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(session_row(&state, sessions.bearer_session)
        .await
        .sso_org_id
        .is_some());
    // The proof is still good for a real widening.
    let away = org_with_member(&state, &user, "away").await;
    let res = switch(&app, &sessions, Via::Bearer, away.id, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    for org in [home.id, away.id, stranger.id] {
        let _ = state.storage.organizations().delete_organization(org).await;
    }
    let _ = state.storage.users().delete(user.id).await;
}
