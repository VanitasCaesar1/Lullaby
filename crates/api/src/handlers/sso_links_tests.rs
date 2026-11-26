//! The account's SSO links (enterprise SSO design §A.17, commit A19): the list and its bound view,
//! the holder's removal with a proof that was anchored for that organization, and the e-mail
//! changes that end links on the address they leave.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    Extension, Json, Router,
};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_auth_core::{JwtService, TotpService};
use treato_common::audit::key;
use treato_common::{
    Credential, CredentialType, DomainVerification, MemberRole, Organization, OrganizationMember,
    User, UserRole, UserStatus, VerificationMethod,
};
use treato_storage::{LinkedVia, SsoLink};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::step_up::{complete_step_up, StepUpMethod, StepUpRequest};
use crate::middleware::suspension_tests::{call, make_user, session_token};
use crate::test_support::{
    app_for, bound_sessions, send, test_database_url, test_state, TestResponse, Via,
};
use crate::AppState;

async fn org(state: &AppState, tag: &str, domain: Option<&str>) -> Organization {
    let id = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("{tag} {id}"), format!("{tag}-{id}"), Uuid::new_v4());
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    if let Some(domain) = domain {
        store
            .create_domain_verification(&DomainVerification {
                id: Uuid::new_v4(),
                organization_id: org.id,
                domain: domain.to_string(),
                verification_method: VerificationMethod::DnsText,
                verification_token: "t".into(),
                verified: true,
                verified_at: Some(Utc::now()),
                created_at: Utc::now(),
            })
            .await
            .unwrap();
    }
    org
}

async fn link(state: &AppState, org: &Organization, user: &User) {
    let mut tx = state.storage.begin().await.unwrap();
    state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &SsoLink {
                organization_id: org.id,
                idp_key: "oidc|https://idp.example.test|client".into(),
                subject: format!("sub-{}", user.id.simple()),
                name_id_format: None,
                user_id: user.id,
                linked_at: Utc::now(),
                linked_via: LinkedVia::Proof,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn linked(state: &AppState, user: &User) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = state
        .storage
        .sso_links()
        .list_for_user(user.id, None)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.organization_id)
        .collect();
    ids.sort();
    ids
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

/// A proof of `purpose` for `session`, as `complete_step_up` stores it: `anchor` is the
/// organization its factor was checked against.
async fn mint(
    state: &AppState,
    user: &User,
    session: Uuid,
    purpose: &str,
    method: Option<&str>,
    anchor: Option<Uuid>,
) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .health()
        .insert_step_up_proof_with(&treato_storage::NewStepUpProof {
            token_hash: &JwtService::hash_refresh_token(&proof),
            user_id: user.id,
            session_id: session,
            purpose,
            expires_at: Utc::now() + Duration::seconds(300),
            method,
            sso_org_id: None,
            anchor_org_id: anchor,
        })
        .await
        .unwrap();
    proof
}

async fn proof_spent(proof: &str) -> bool {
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

async fn remove(app: &Router, token: &str, org: Uuid, proof: Option<&str>) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/account/sso-links/{org}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    send(app, builder.body(Body::empty()).unwrap()).await
}

async fn alerts(state: &AppState, org: &Organization, alert_key: &str) -> Vec<Value> {
    state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            organization_id: Some(org.id),
            key_prefix: Some(alert_key.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .into_iter()
        .filter_map(|e| e.metadata)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_shows_the_accounts_links_and_a_bound_session_only_its_own() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let other_user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let city = org(&state, "city", None).await;
    let lake = org(&state, "lake", None).await;
    link(&state, &city, &user).await;
    link(&state, &lake, &user).await;
    link(&state, &city, &other_user).await;

    let (token, _) = session_token(&state, &user).await;
    let res = call(&app, Method::GET, "/account/sso-links", &token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let links = body["links"].as_array().unwrap();
    let ids: Vec<Uuid> = links
        .iter()
        .map(|l| l["organization_id"].as_str().unwrap().parse().unwrap())
        .collect();
    assert_eq!(sorted(ids), sorted(vec![city.id, lake.id]));
    let row = links
        .iter()
        .find(|l| l["organization_id"] == json!(city.id))
        .unwrap();
    assert_eq!(row["organization_name"], city.name);
    assert_eq!(row["linked_via"], "proof");
    assert!(row["linked_at"].is_string());
    // Nothing the IdP sent, and nothing about the other account.
    let text = body.to_string();
    for secret in ["oidc|", "sub-", "idp.example"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert_eq!(links.len(), 2);

    // A session bound to one organization sees only that organization's link.
    for via in Via::BOTH {
        let sessions = bound_sessions(&state, &user, city.id).await;
        let res = sessions
            .call(&app, via, Method::GET, "/account/sso-links", None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let body = res.json();
        let links = body["links"].as_array().unwrap();
        assert_eq!(links.len(), 1, "{via:?}: {body}");
        assert_eq!(links[0]["organization_id"], json!(city.id));
    }
    for org in [&city, &lake] {
        let _ = state
            .storage
            .organizations()
            .delete_organization(org.id)
            .await;
    }
    for user in [&user, &other_user] {
        let _ = state.storage.users().delete(user.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_link_spends_a_proof_anchored_for_that_organization_and_nothing_else() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let city = org(&state, "city", None).await;
    let lake = org(&state, "lake", None).await;
    link(&state, &city, &user).await;
    link(&state, &lake, &user).await;
    let (token, session) = session_token(&state, &user).await;

    // A bound session cannot remove a link, with any proof, by either path.
    for via in Via::BOTH {
        let bound = bound_sessions(&state, &user, city.id).await;
        let proof = mint(
            &state,
            &user,
            bound.session(via),
            "sso_link_remove",
            Some("totp"),
            Some(city.id),
        )
        .await;
        let res = bound
            .call(
                &app,
                via,
                Method::DELETE,
                &format!("/account/sso-links/{}", city.id),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
        assert_eq!(res.json()["error"], "sso_session_org_bound");
        assert!(!proof_spent(&proof).await);
    }
    assert_eq!(linked(&state, &user).await, sorted(vec![city.id, lake.id]));

    // Each of these is refused with `step_up_required`, and the link stays.
    let for_lake = mint(
        &state,
        &user,
        session,
        "sso_link_remove",
        Some("totp"),
        Some(lake.id),
    )
    .await;
    let unanchored = mint(
        &state,
        &user,
        session,
        "sso_link_remove",
        Some("totp"),
        None,
    )
    .await;
    let by_code = mint(
        &state,
        &user,
        session,
        "sso_link_remove",
        Some("otp"),
        Some(city.id),
    )
    .await;
    let no_method = mint(
        &state,
        &user,
        session,
        "sso_link_remove",
        None,
        Some(city.id),
    )
    .await;
    let other_purpose = mint(
        &state,
        &user,
        session,
        "sso_link_allow",
        Some("totp"),
        Some(city.id),
    )
    .await;
    let other_session = {
        let (_, other) = session_token(&state, &user).await;
        mint(
            &state,
            &user,
            other,
            "sso_link_remove",
            Some("totp"),
            Some(city.id),
        )
        .await
    };
    for (why, proof) in [
        ("no proof", None),
        ("anchored for another organization", Some(for_lake.as_str())),
        ("not anchored for any", Some(unanchored.as_str())),
        ("a code", Some(by_code.as_str())),
        ("no method", Some(no_method.as_str())),
        ("another purpose", Some(other_purpose.as_str())),
        ("another session", Some(other_session.as_str())),
        ("nonsense", Some("spt_nope")),
    ] {
        let res = remove(&app, &token, city.id, proof).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{why}: {}", res.text());
        assert_eq!(res.json()["error"], "step_up_required", "{why}");
    }
    assert_eq!(linked(&state, &user).await, sorted(vec![city.id, lake.id]));
    // The proof anchored for the other organization was refused, not spent: it removes that link.
    assert!(!proof_spent(&for_lake).await);

    // The right proof removes the link, the bound sessions of that organization and nothing else.
    let bound_in_city = bound_sessions(&state, &user, city.id).await;
    let bound_in_lake = bound_sessions(&state, &user, lake.id).await;
    let proof = mint(
        &state,
        &user,
        session,
        "sso_link_remove",
        Some("passkey"),
        Some(city.id),
    )
    .await;
    let res = remove(&app, &token, city.id, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(linked(&state, &user).await, vec![lake.id]);
    let revoked = |id: Uuid| {
        let state = state.clone();
        async move {
            state
                .storage
                .sessions()
                .get(id)
                .await
                .unwrap()
                .unwrap()
                .is_revoked
        }
    };
    assert!(revoked(bound_in_city.bearer_session).await);
    assert!(revoked(bound_in_city.cookie_session).await);
    assert!(!revoked(bound_in_lake.bearer_session).await);
    assert!(!revoked(session).await);
    // It raised the alert: an audit event with the method, and no address or IdP value.
    let events = alerts(&state, &city, key::ORGANIZATION_SSO_LINK_REMOVED).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["alert"], "sso_link_removed");
    assert_eq!(events[0]["method"], "passkey");
    assert_eq!(events[0]["user_id"], json!(user.id));

    // A proof is spent once.
    let res = remove(&app, &token, city.id, Some(&proof)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

    // No link: `404`, and the proof is still good for the link that exists.
    let spare = mint(
        &state,
        &user,
        session,
        "sso_link_remove",
        Some("totp"),
        Some(city.id),
    )
    .await;
    let res = remove(&app, &token, city.id, Some(&spare)).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_link_not_found");
    assert!(!proof_spent(&spare).await);
    let res = remove(&app, &token, lake.id, Some(&for_lake)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(linked(&state, &user).await.is_empty());

    for org in [&city, &lake] {
        let _ = state
            .storage
            .organizations()
            .delete_organization(org.id)
            .await;
    }
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_step_up_for_the_link_records_the_organization_its_factor_was_anchored_for() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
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
    let org = org(&state, "anchor", None).await;
    state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    // The organization turned SSO on after the app was set up: the app is anchored for it.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organizations SET enterprise_started_at = NOW() + INTERVAL '1 hour' WHERE id = $1",
    )
    .bind(org.id)
    .execute(&pool)
    .await
    .unwrap();
    let (_token, session) = session_token(&state, &user).await;
    let access = state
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
    let claims = state.jwt_service.verify_access_token(&access).unwrap();
    let (status, Json(proof)) = complete_step_up(
        State(state.clone()),
        Extension(user.id),
        Extension(claims),
        Json(StepUpRequest {
            purpose: "sso_link_remove".into(),
            method: StepUpMethod::Totp,
            request_id: None,
            otp: None,
            challenge_id: None,
            credential: None,
            code: Some(TotpService::generate_current(&secret, &user.email, "Treato ID").unwrap()),
            organization_id: Some(org.id),
        }),
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(status, StatusCode::CREATED);
    let anchor: Option<Uuid> =
        sqlx::query_scalar("SELECT anchor_org_id FROM health_step_up_proofs WHERE token_hash = $1")
            .bind(JwtService::hash_refresh_token(&proof.proof_token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(anchor, Some(org.id));
    let _ = state
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
    let _ = state.storage.users().delete(user.id).await;
}

fn email_credential(user: &User, address: &str) -> Credential {
    let now = Utc::now();
    Credential {
        id: Uuid::new_v4(),
        user_id: user.id,
        credential_type: CredentialType::Email,
        identifier: address.to_string(),
        identifier_normalized: address.to_lowercase(),
        is_verified: true,
        verified_at: Some(now),
        is_primary: true,
        metadata: json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    }
}

/// An account on the organization's domain with its e-mail credential.
async fn member_on(state: &AppState, domain: &str) -> (User, Credential) {
    let mut user = make_user(state, UserStatus::Active, UserRole::User).await;
    user.email = format!("asha-{}@{domain}", Uuid::new_v4().simple());
    user.email_verified = true;
    state.storage.users().update(&user).await.unwrap();
    let credential = email_credential(&user, &user.email);
    state
        .storage
        .credentials()
        .create(&credential)
        .await
        .unwrap();
    (user, credential)
}

#[tokio::test(flavor = "multi_thread")]
async fn detaching_the_org_domain_email_through_the_route_deletes_the_link_and_raises_the_alert() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let domain = format!("d{}.example.invalid", Uuid::new_v4().simple());
    let city = org(&state, "city", Some(&domain)).await;
    let (user, credential) = member_on(&state, &domain).await;
    // A second verified credential, so the first may be detached.
    let backup = email_credential(
        &user,
        &format!("keep-{}@example.invalid", Uuid::new_v4().simple()),
    );
    state.storage.credentials().create(&backup).await.unwrap();
    link(&state, &city, &user).await;
    let (token, _) = session_token(&state, &user).await;

    let res = call(
        &app,
        Method::DELETE,
        &format!("/credentials/{}", credential.id),
        &token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(linked(&state, &user).await.is_empty());
    let events = alerts(&state, &city, key::ORGANIZATION_SSO_LINKS_DELETED).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["alert"], "sso_links_deleted");
    assert_eq!(events[0]["reason"], "email_detach");

    // An account the organization manages keeps its link.
    let (managed, managed_credential) = member_on(&state, &domain).await;
    let backup = email_credential(
        &managed,
        &format!("keep-{}@example.invalid", Uuid::new_v4().simple()),
    );
    state.storage.credentials().create(&backup).await.unwrap();
    sqlx::query("UPDATE users SET managed_by_org_id = $2 WHERE id = $1")
        .bind(managed.id)
        .bind(city.id)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    link(&state, &city, &managed).await;
    let (token, _) = session_token(&state, &managed).await;
    let res = call(
        &app,
        Method::DELETE,
        &format!("/credentials/{}", managed_credential.id),
        &token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(linked(&state, &managed).await, vec![city.id]);

    let _ = state
        .storage
        .organizations()
        .delete_organization(city.id)
        .await;
    for user in [&user, &managed] {
        let _ = state.storage.users().delete(user.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn confirming_an_email_change_deletes_the_links_on_the_old_address_even_without_a_credential_row(
) {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let domain = format!("d{}.example.invalid", Uuid::new_v4().simple());
    let city = org(&state, "city", Some(&domain)).await;
    // The address is only in `users.email`: no credential row to detach.
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
    user.email = format!("asha-{}@{domain}", Uuid::new_v4().simple());
    user.email_verified = true;
    state.storage.users().update(&user).await.unwrap();
    link(&state, &city, &user).await;
    let bound = bound_sessions(&state, &user, city.id).await;
    let (token, _) = session_token(&state, &user).await;

    let change = format!("tok{}", Uuid::new_v4().simple());
    state
        .storage
        .sessions()
        .store_temp(
            &format!("email_change:{change}"),
            &json!({
                "user_id": user.id,
                "old_email": user.email,
                "new_email": format!("changed-{}@example.invalid", Uuid::new_v4()),
                "created_at": Utc::now().timestamp(),
            })
            .to_string(),
            3600,
        )
        .await
        .unwrap();
    let res = call(
        &app,
        Method::POST,
        &format!("/account/email/change/{change}"),
        &token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(linked(&state, &user).await.is_empty());
    assert!(
        state
            .storage
            .sessions()
            .get(bound.bearer_session)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    let events = alerts(&state, &city, key::ORGANIZATION_SSO_LINKS_DELETED).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["reason"], "email_change");

    let _ = state
        .storage
        .organizations()
        .delete_organization(city.id)
        .await;
    let _ = state.storage.users().delete(user.id).await;
}
