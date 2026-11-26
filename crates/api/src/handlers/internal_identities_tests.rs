//! Placeholder identities (`docs/designs/placeholder-identities.md`, A8): a clinic's desk
//! registers a patient by phone, the person later proves the number by code and answers "Is this
//! you?". Each test is a guarantee that fails without the code it names.
//!
//! The SMS provider cannot be reached from a test, so "the code was right" is entered at
//! [`super::otp::sign_in_proven`], the step `/otp/verify` takes right after the provider says yes;
//! the ticket half of `/otp/verify` needs no provider and is driven over HTTP.
//!
//! DB-backed: every test returns at once without `TREATO_TEST_DATABASE_URL`.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use treato_auth_core::JwtService;
use treato_common::{CredentialType, User, UserRole};
use uuid::Uuid;

use super::mfa_policy::SignInOutcome;
use super::org_sign_in::SignInError;
use super::otp::{
    sign_in_proven, IdentityClaimRequired, OtpVerifyRequest, CLAIM_IN_TREATO_HEALTH,
    CLAIM_TICKET_REFUSED,
};
use super::proven_identifier::ClaimAnswer;
use crate::handlers::sign_in_experience::tests::user_with_token;
use crate::middleware::{BACKEND_CLIENT_ID, SCOPE_DIRECTORY_WRITE, SCOPE_PLATFORM_ROLES_ADMIN};
use crate::test_http::{own_ip, post_json};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

/// The secret the other backend-route tests seed `treato-backend` with (the client row is shared).
const SECRET: &str = "test-only-backend-secret-0123456789abcdef";

fn phone_number() -> String {
    format!("+9197{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

/// Client headers with an address of their own, so the per-address limits never trip.
fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        crate::client_ip::CLIENT_IP_HEADER,
        own_ip().parse().unwrap(),
    );
    headers
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    body: Option<&Value>,
) -> TestResponse {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-real-ip", own_ip());
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    };
    send(app, req.expect("valid request")).await
}

/// `treato-backend` with the test secret, and a service token for `scope`.
async fn backend_token(state: &AppState, app: &Router, scope: &str) -> String {
    let client = crate::test_http::backend_client(JwtService::hash_refresh_token(SECRET));
    state.storage.clients().upsert(&client).await.unwrap();
    state.jwt_service.add_expected_audience(&client.id);
    let body = format!(
        "grant_type=client_credentials&client_id={BACKEND_CLIENT_ID}&client_secret={SECRET}&scope={}",
        scope.replace(':', "%3A")
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-real-ip", own_ip())
        .body(Body::from(body))
        .unwrap();
    let res = send(app, req).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["access_token"].as_str().unwrap().to_string()
}

struct Env {
    state: AppState,
    app: Router,
    token: String,
}

async fn env() -> Option<Env> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let token = backend_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
    Some(Env { state, app, token })
}

impl Env {
    async fn create(&self, body: &Value) -> TestResponse {
        call(
            &self.app,
            Method::POST,
            "/internal/users",
            &self.token,
            Some(body),
        )
        .await
    }

    /// A placeholder for `phone` registered by `clinic`, named "Lakshmi Devi Rao".
    async fn placeholder(&self, phone: &str, clinic: Uuid) -> Uuid {
        let res = self
            .create(&json!({
                "phone": phone,
                "given_name": "Lakshmi Devi",
                "family_name": "Rao",
                "registered_by": {"clinic_id": clinic},
            }))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        Uuid::parse_str(res.json()["id"].as_str().unwrap()).unwrap()
    }

    async fn user(&self, id: Uuid) -> User {
        self.state.storage.users().get(id).await.unwrap().unwrap()
    }

    async fn profile(&self, id: Uuid) -> TestResponse {
        call(
            &self.app,
            Method::GET,
            &format!("/internal/users/{id}/profile"),
            &self.token,
            None,
        )
        .await
    }

    async fn move_phone(&self, id: Uuid, body: &Value) -> TestResponse {
        call(
            &self.app,
            Method::PUT,
            &format!("/internal/users/{id}/placeholder-phone"),
            &self.token,
            Some(body),
        )
        .await
    }

    /// The step `/otp/verify` takes once the provider accepted the code (no answer yet).
    async fn code_was_right(
        &self,
        phone: &str,
        client_id: Option<&str>,
    ) -> Result<SignInOutcome<super::otp::OtpVerifyResponse>, SignInError> {
        let req = OtpVerifyRequest {
            identifier: phone.to_string(),
            code: Some("123456".to_string()),
            client_id: client_id.map(str::to_string),
            app_source: None,
            claim_token: None,
            claim: None,
        };
        sign_in_proven(&self.state, &headers(), &req, phone, ClaimAnswer::Unasked)
            .await
            .map(|axum::Json(outcome)| outcome)
    }

    /// A right code for a placeholder's number: the question and its ticket.
    async fn asked(&self, phone: &str) -> IdentityClaimRequired {
        match self.code_was_right(phone, None).await {
            Err(SignInError::ClaimRequired(body)) => *body,
            Err(other) => panic!("expected the claim question, got an error: {other:?}"),
            Ok(_) => panic!("expected the claim question, got a sign-in"),
        }
    }

    /// The signed-in user id of a right code with no answer.
    async fn signs_in_as(&self, phone: &str) -> Uuid {
        match self.code_was_right(phone, None).await {
            Ok(SignInOutcome::Tokens(t)) => Uuid::parse_str(&t.user_id).unwrap(),
            Ok(_) => panic!("expected tokens, got a second-factor step"),
            Err(e) => panic!("expected tokens, got {e:?}"),
        }
    }

    async fn audit_ops(&self, key: &str, user_id: Uuid) -> Vec<Value> {
        self.state
            .storage
            .audit()
            .list_events(&treato_storage::audit::AuditEventFilter {
                target_id: Some(user_id.to_string()),
                key_prefix: Some(key.to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
            .into_iter()
            .map(|e| serde_json::to_value(&e).unwrap())
            .collect()
    }
}

fn answer_ticket(phone: &str, ticket: &str, claim: &str) -> Value {
    json!({"identifier": phone, "claim_token": ticket, "claim": claim})
}

// ── POST /internal/users (A2) ────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn create_answers_each_row_of_the_table() {
    let Some(env) = env().await else { return };
    let clinic = Uuid::new_v4();
    let phone = phone_number();

    // Otherwise: created, with the number only in `placeholder_phone`.
    let id = env.placeholder(&phone, clinic).await;
    let user = env.user(id).await;
    assert_eq!(user.phone, None);
    assert!(!user.phone_verified);
    assert_eq!(user.placeholder_phone.as_deref(), Some(phone.as_str()));
    assert_eq!(user.email, format!("placeholder-{id}@treato.local"));
    assert!(!user.email_verified && !user.has_password());
    assert_eq!(user.name.as_deref(), Some("Lakshmi Devi Rao"));
    assert_eq!(user.status, treato_common::UserStatus::Active);
    assert!(user.is_unclaimed_placeholder());
    assert_eq!(
        user.registered_by.as_ref().unwrap()["clinic_id"],
        json!(clinic)
    );
    assert!(env
        .state
        .storage
        .credentials()
        .list_by_user(id)
        .await
        .unwrap()
        .is_empty());
    let created = env
        .audit_ops(treato_common::audit::key::USER_PLACEHOLDER_CREATED, id)
        .await;
    assert_eq!(created.len(), 1);
    assert!(
        !created[0].to_string().contains(&phone[3..]),
        "no phone in the event"
    );

    // A claimable placeholder holds the phone: its id, whatever id was sent; nothing created.
    let other_id = Uuid::new_v4();
    let res = env
        .create(
            &json!({"id": other_id, "phone": phone, "given_name": "Someone",
                        "registered_by": {"clinic_id": Uuid::new_v4()}}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({"id": id, "existing": true, "placeholder": true})
    );
    assert!(env
        .state
        .storage
        .users()
        .get(other_id)
        .await
        .unwrap()
        .is_none());

    // An id that exists: 409 id_taken.
    let res = env
        .create(&json!({"id": id, "phone": phone_number(), "given_name": "",
                        "registered_by": {"clinic_id": clinic}}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "id_taken");

    // A verified owner holds the phone: that account, not a placeholder.
    let owned = phone_number();
    let owner = User::new_with_phone(owned.clone());
    env.state.storage.users().create(&owner).await.unwrap();
    let res = env
        .create(&json!({"phone": owned, "given_name": "X", "registered_by": {"clinic_id": clinic}}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({"id": owner.id, "existing": true, "placeholder": false})
    );
    // The client learned who owns the number: audited, ids only.
    let answered = env
        .audit_ops(
            treato_common::audit::key::USER_PLACEHOLDER_OWNER_ANSWERED,
            owner.id,
        )
        .await;
    assert_eq!(answered.len(), 1);
    assert_eq!(answered[0]["actor"]["id"], BACKEND_CLIENT_ID);
    assert!(
        !answered[0].to_string().contains(&owned[3..]),
        "no phone in the event"
    );

    // A row holding the phone unproven does not block creation.
    let squatted = phone_number();
    let mut squatter = User::new(
        format!("sq-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    squatter.phone = Some(squatted.clone());
    env.state.storage.users().create(&squatter).await.unwrap();
    let res = env
        .create(
            &json!({"phone": squatted, "given_name": "", "registered_by": {"clinic_id": clinic}}),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["placeholder"], true);

    // Bad bodies: the directory error shape.
    for bad in [
        json!({"phone": "98765", "given_name": "", "registered_by": {"clinic_id": clinic}}),
        json!({"phone": phone_number(), "given_name": "x".repeat(101),
               "registered_by": {"clinic_id": clinic}}),
        json!({"phone": phone_number(), "registered_by": {"clinic_id": clinic}}),
        json!({"phone": phone_number(), "given_name": "", "registered_by": {}}),
    ] {
        let res = env.create(&bad).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
        assert_eq!(res.json()["error"], "invalid_request");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_creates_at_once_make_one_placeholder() {
    let Some(env) = env().await else { return };
    let env = Arc::new(env);
    let phone = phone_number();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (env, barrier, phone) = (env.clone(), barrier.clone(), phone.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            env.create(
                &json!({"id": Uuid::new_v4(), "phone": phone, "given_name": "A",
                               "registered_by": {"clinic_id": Uuid::new_v4()}}),
            )
            .await
        }));
    }
    let mut created = 0;
    let mut ids = Vec::new();
    for task in tasks {
        let res = task.await.unwrap();
        assert!(res.status.is_success(), "{}", res.text());
        created += usize::from(res.status == StatusCode::CREATED);
        assert_eq!(res.json()["placeholder"], true);
        ids.push(res.json()["id"].clone());
    }
    assert_eq!(created, 1, "exactly one creates");
    assert_eq!(ids[0], ids[1], "both answer the same placeholder");
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_routes_refuse_another_scope_and_a_person_token() {
    let Some(env) = env().await else { return };
    let roles = backend_token(&env.state, &env.app, SCOPE_PLATFORM_ROLES_ADMIN).await;
    let (person, person_token) = user_with_token(&env.state, UserRole::User).await;
    let body = json!({"phone": phone_number(), "given_name": "", "registered_by": {"clinic_id": Uuid::new_v4()}});
    for token in [&roles, &person_token] {
        for (method, uri, body) in [
            (Method::POST, "/internal/users".to_string(), Some(&body)),
            (
                Method::GET,
                format!("/internal/users/{}/profile", person.id),
                None,
            ),
            (
                Method::PUT,
                format!("/internal/users/{}/placeholder-phone", person.id),
                Some(&body),
            ),
        ] {
            let res = call(&env.app, method, &uri, token, body).await;
            assert!(
                res.status == StatusCode::FORBIDDEN || res.status == StatusCode::UNAUTHORIZED,
                "{uri}: {}",
                res.status
            );
        }
    }
}

// ── A placeholder is invisible to every existing lookup (A1) ────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_placeholder_number_is_unknown_to_every_other_lookup_and_route() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let before = env.user(id).await;
    let storage = &env.state.storage;
    assert!(storage
        .users()
        .get_by_phone(&phone)
        .await
        .unwrap()
        .is_none());
    assert!(storage
        .credentials()
        .find_by_identifier(CredentialType::Phone, &phone)
        .await
        .unwrap()
        .is_none());
    assert!(storage
        .credentials()
        .find_verified(CredentialType::Phone, &phone)
        .await
        .unwrap()
        .is_none());
    assert!(storage
        .passkeys()
        .list_for_user(id)
        .await
        .unwrap()
        .is_empty());

    // Each public route answers the placeholder's number as it answers a number nobody has.
    let unknown = phone_number();
    let pairs = [
        (
            "/identify",
            json!({"identifier": phone}),
            json!({"identifier": unknown}),
        ),
        (
            "/login/phone",
            json!({"phone": phone, "password": "Guess-Pass-1234"}),
            json!({"phone": unknown, "password": "Guess-Pass-1234"}),
        ),
        (
            "/reset-password/initiate",
            json!({"phone": phone}),
            json!({"phone": unknown}),
        ),
        (
            "/reset-password/complete",
            json!({"request_id": Uuid::new_v4(), "phone": phone, "otp": "123456",
                   "new_password": "New-Pass-99887766"}),
            json!({"request_id": Uuid::new_v4(), "phone": unknown, "otp": "123456",
                   "new_password": "New-Pass-99887766"}),
        ),
    ];
    for (route, held, nobody) in pairs {
        let a = post_json(&env.app, route, &held).await;
        let b = post_json(&env.app, route, &nobody).await;
        assert_eq!(a.status, b.status, "{route}: {} vs {}", a.text(), b.text());
        assert_eq!(a.json(), b.json(), "{route}");
        assert!(a.json().get("access_token").is_none(), "{route}");
    }
    // Password sign-in by the placeholder's address: refused as for any passwordless account
    // (`400 no password set`, which a phone-only account answers too), and no tokens.
    let res = post_json(
        &env.app,
        "/login",
        &json!({"email": before.email, "password": "Guess-Pass-1234"}),
    )
    .await;
    assert!(res.status.is_client_error(), "{}", res.text());
    assert!(res.json().get("access_token").is_none());
    assert!(res.json().get("mfa_token").is_none());

    let after = env.user(id).await;
    assert_eq!(after.placeholder_phone, before.placeholder_phone);
    assert_eq!(after.phone, None);
    assert!(after.claimed_at.is_none() && after.last_login.is_none());
    let (sessions, _) = storage
        .sessions()
        .list_active_page(Some(id), 10, 0)
        .await
        .unwrap();
    assert!(sessions.is_empty());
}

// ── /otp/verify: the question, "Yes", "No" and the ticket (A4, A5) ──────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_right_code_asks_and_yes_signs_in_to_the_placeholder() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;

    // A right code with no answer: the question, and nothing changed.
    let asked = env.asked(&phone).await;
    assert_eq!(asked.code, "identity_claim_required");
    assert_eq!(asked.first_name, "Lakshmi");
    assert_eq!(asked.expires_in, 300);
    assert_eq!(asked.error, CLAIM_IN_TREATO_HEALTH);
    let still = env.user(id).await;
    assert!(still.is_unclaimed_placeholder());
    assert_eq!(still.placeholder_phone.as_deref(), Some(phone.as_str()));
    assert_eq!(still.phone, None);
    assert!(env
        .state
        .storage
        .users()
        .get_by_phone(&phone)
        .await
        .unwrap()
        .is_none());
    // Treato Health gets the sentence that asks for an update.
    match env.code_was_right(&phone, Some("treato-health")).await {
        Err(SignInError::ClaimRequired(body)) => assert_eq!(
            body.error,
            "A clinic registered records with this number. Update Treato Health to continue."
        ),
        _ => panic!("expected the claim question"),
    }

    // "Yes" with the ticket, no code: tokens for the placeholder's id.
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["user_id"], json!(id.to_string()));
    assert!(res.json()["access_token"].is_string());
    let claimed = env.user(id).await;
    assert!(claimed.claimed_at.is_some());
    assert_eq!(claimed.phone.as_deref(), Some(phone.as_str()));
    assert!(claimed.phone_verified);
    assert_eq!(claimed.placeholder_phone, None);
    assert_eq!(
        claimed.email,
        format!("phone_{}@treato.local", phone.trim_start_matches('+'))
    );
    let credential = env
        .state
        .storage
        .credentials()
        .find_verified(CredentialType::Phone, &phone)
        .await
        .unwrap()
        .expect("a verified phone credential");
    assert_eq!(credential.user_id, id);
    let provenance = env
        .state
        .storage
        .credentials()
        .phone_provenance(id)
        .await
        .unwrap();
    assert_eq!(provenance.len(), 1);
    assert_eq!(
        env.audit_ops(treato_common::audit::key::USER_PLACEHOLDER_CLAIMED, id)
            .await
            .len(),
        1
    );

    // The ticket is spent; the next sign-in asks nothing and lands on the same id.
    let again = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "{}", again.text());
    assert_eq!(again.json()["error"], CLAIM_TICKET_REFUSED);
    assert_eq!(env.signs_in_as(&phone).await, id);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_gives_a_fresh_account_and_leaves_the_records_with_the_placeholder() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let asked = env.asked(&phone).await;

    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "no"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let fresh = Uuid::parse_str(res.json()["user_id"].as_str().unwrap()).unwrap();
    assert_ne!(fresh, id);
    assert_eq!(res.json()["is_new_user"], true);

    let placeholder = env.user(id).await;
    assert_eq!(placeholder.placeholder_phone, None);
    assert!(placeholder.phone_disputed_at.is_some());
    assert!(placeholder.claimed_at.is_none());
    assert_eq!(placeholder.phone, None);
    let disputed = env
        .audit_ops(treato_common::audit::key::USER_PLACEHOLDER_DISPUTED, id)
        .await;
    assert_eq!(disputed.len(), 1);
    assert_eq!(disputed[0]["metadata"]["op"], "declined");

    // The next sign-in asks nothing and lands on the fresh account.
    assert_eq!(env.signs_in_as(&phone).await, fresh);
    let _ = env.state.storage.users().delete(fresh).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_ticket_sent_twice_at_once_signs_in_exactly_once() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let asked = env.asked(&phone).await;
    let body = answer_ticket(&phone, &asked.claim_token, "yes");

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (app, barrier, body) = (env.app.clone(), barrier.clone(), body.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            post_json(&app, "/otp/verify", &body).await
        }));
    }
    let mut won = 0;
    for task in tasks {
        let res = task.await.unwrap();
        if res.status == StatusCode::OK {
            won += 1;
            assert_eq!(res.json()["user_id"], json!(id.to_string()));
        } else {
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
            assert_eq!(res.json()["error"], CLAIM_TICKET_REFUSED);
        }
    }
    assert_eq!(won, 1, "exactly one request with the ticket succeeds");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_that_is_expired_foreign_unanswered_or_missing_is_refused() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let placeholders = env.state.storage.placeholders();

    let expired = placeholders
        .issue_ticket(&phone, id, std::time::Duration::from_secs(0))
        .await
        .unwrap();
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &expired, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], CLAIM_TICKET_REFUSED);

    // A ticket for this number does nothing for another one, and stays usable for its own.
    let live = env.asked(&phone).await.claim_token;
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone_number(), &live, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], CLAIM_TICKET_REFUSED);

    // A ticket without an answer, and a request with neither a code nor a ticket: 400.
    let res = post_json(
        &env.app,
        "/otp/verify",
        &json!({"identifier": phone, "claim_token": live}),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = post_json(&env.app, "/otp/verify", &json!({"identifier": phone})).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = post_json(
        &env.app,
        "/otp/verify",
        &json!({"identifier": phone, "claim_token": "made-up", "claim": "yes"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], CLAIM_TICKET_REFUSED);

    assert!(env.user(id).await.is_unclaimed_placeholder());
    assert_eq!(
        env.user(id).await.placeholder_phone.as_deref(),
        Some(phone.as_str())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_is_refused_after_the_clinic_moved_the_number() {
    let Some(env) = env().await else { return };
    let clinic = Uuid::new_v4();
    let phone = phone_number();
    let id = env.placeholder(&phone, clinic).await;
    let asked = env.asked(&phone).await;

    let moved = phone_number();
    let res = env
        .move_phone(id, &json!({"phone": moved, "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], CLAIM_TICKET_REFUSED);
    let user = env.user(id).await;
    assert!(user.is_unclaimed_placeholder());
    assert_eq!(user.placeholder_phone.as_deref(), Some(moved.as_str()));
    assert_eq!(user.phone, None);
}

// ── The other code routes (A6) and attach (A7) ─────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn the_phone_code_routes_refuse_a_placeholder_number_and_change_nothing() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;

    let (status, body) = super::phone::resolve_phone_user(&env.state, &headers(), &phone)
        .await
        .expect_err("refused");
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body.error, CLAIM_IN_TREATO_HEALTH);
    let (status, body) = super::otp::resolve_or_create_user(&env.state, &phone, &phone, &headers())
        .await
        .expect_err("refused");
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body.error, CLAIM_IN_TREATO_HEALTH);

    let user = env.user(id).await;
    assert!(user.is_unclaimed_placeholder());
    assert_eq!(user.placeholder_phone.as_deref(), Some(phone.as_str()));
    assert!(env
        .state
        .storage
        .users()
        .get_by_phone(&phone)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn attaching_a_placeholder_number_succeeds_and_collides_the_placeholder() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let mut account = User::new(
        format!("att-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    account.email_verified = true;
    env.state.storage.users().create(&account).await.unwrap();

    super::phone_attach::commit_attach(
        &env.state,
        &headers(),
        account.clone(),
        &phone,
        &super::factor_anchor::sms_signup_attachment(),
    )
    .await
    .unwrap();

    let attached = env.user(account.id).await;
    assert_eq!(attached.phone.as_deref(), Some(phone.as_str()));
    assert!(attached.phone_verified);
    let placeholder = env.user(id).await;
    assert_eq!(placeholder.placeholder_phone, None);
    assert!(placeholder.phone_disputed_at.is_some());
    // The placeholder lost the number only after the attach's credential was written: the
    // collide's transaction is later than the credential's (A7; it used to run first, so a failed
    // attach left the number with nobody).
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let (credential_xid, placeholder_xid): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT xmin::text::bigint FROM user_credentials \
                  WHERE user_id = $1 AND credential_type = 'phone' AND detached_at IS NULL), \
                (SELECT xmin::text::bigint FROM users WHERE id = $2)",
    )
    .bind(account.id)
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        credential_xid < placeholder_xid,
        "the credential ({credential_xid}) is written before the collide ({placeholder_xid})"
    );
    let disputed = env
        .audit_ops(treato_common::audit::key::USER_PLACEHOLDER_DISPUTED, id)
        .await;
    assert_eq!(disputed.len(), 1);
    assert_eq!(disputed[0]["metadata"]["op"], "collided");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_owner_collides_the_placeholder_at_the_next_code() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    // Another account came to hold the number verified (a console edit, an SSO profile).
    let owner = User::new_with_phone(phone.clone());
    env.state.storage.users().create(&owner).await.unwrap();

    assert_eq!(env.signs_in_as(&phone).await, owner.id);
    let placeholder = env.user(id).await;
    assert_eq!(placeholder.placeholder_phone, None);
    assert!(placeholder.phone_disputed_at.is_some());
}

// ── PUT placeholder-phone (A2b) and GET profile (A3) ───────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn the_registering_clinic_moves_the_number_and_the_profile_follows() {
    let Some(env) = env().await else { return };
    let clinic = Uuid::new_v4();
    let phone = phone_number();
    let id = env.placeholder(&phone, clinic).await;

    let res = env.profile(id).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({"id": id, "phone": null, "phone_verified": false, "email": null,
               "name": "Lakshmi Devi Rao", "status": "active", "placeholder": true,
               "claimed": false, "phone_disputed": false, "placeholder_phone": phone})
    );
    // The read is audited with ids only.
    let read = env
        .audit_ops(treato_common::audit::key::USER_PROFILE_READ_BY_SERVICE, id)
        .await;
    assert_eq!(read.len(), 1);
    assert_eq!(read[0]["actor"]["id"], BACKEND_CLIENT_ID);
    let printed = read[0].to_string();
    assert!(!printed.contains(&phone[3..]) && !printed.contains("Lakshmi"));

    // Another clinic may not point it elsewhere.
    let res = env
        .move_phone(
            id,
            &json!({"phone": phone_number(), "clinic_id": Uuid::new_v4()}),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "not_registering_clinic");

    // A number with a verified owner, or another placeholder's: phone_in_use.
    let owned = User::new_with_phone(phone_number());
    env.state.storage.users().create(&owned).await.unwrap();
    let other_phone = phone_number();
    env.placeholder(&other_phone, Uuid::new_v4()).await;
    for taken in [owned.phone.clone().unwrap(), other_phone] {
        let res = env
            .move_phone(id, &json!({"phone": taken, "clinic_id": clinic}))
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        assert_eq!(res.json()["error"], "phone_in_use");
    }

    // Move, then clear.
    let moved = phone_number();
    let res = env
        .move_phone(id, &json!({"phone": moved, "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({"id": id, "placeholder_phone": moved}));
    assert_eq!(
        env.profile(id).await.json()["placeholder_phone"],
        json!(moved)
    );
    let res = env
        .move_phone(id, &json!({"phone": null, "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({"id": id, "placeholder_phone": null}));

    // A disputed placeholder ("No") gets a number again and the dispute is cleared.
    let again = phone_number();
    env.move_phone(id, &json!({"phone": again, "clinic_id": clinic}))
        .await;
    assert!(env
        .state
        .storage
        .placeholders()
        .decline(id, &again)
        .await
        .unwrap());
    assert_eq!(env.profile(id).await.json()["phone_disputed"], true);
    let res = env
        .move_phone(id, &json!({"phone": again, "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let profile = env.profile(id).await.json();
    assert_eq!(profile["phone_disputed"], false);
    assert_eq!(profile["placeholder_phone"], json!(again));
    assert_eq!(
        env.audit_ops(
            treato_common::audit::key::USER_PLACEHOLDER_PHONE_UPDATED,
            id
        )
        .await
        .len(),
        4
    );

    // Claimed: no longer a placeholder the clinic can move; the profile shows the verified phone.
    let asked = env.asked(&again).await;
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&again, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = env
        .move_phone(id, &json!({"phone": phone_number(), "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "not_a_placeholder");
    let profile = env.profile(id).await.json();
    assert_eq!(profile["claimed"], true);
    assert_eq!(profile["phone"], json!(again));
    assert_eq!(profile["phone_verified"], true);
    assert_eq!(profile["placeholder_phone"], Value::Null);

    // Never a placeholder, and an unknown id.
    let res = env
        .move_phone(owned.id, &json!({"phone": null, "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "not_a_placeholder");
    let profile = env.profile(owned.id).await.json();
    assert_eq!(profile["placeholder"], false);
    assert_eq!(profile["phone"], json!(owned.phone));
    assert_eq!(
        profile["email"],
        Value::Null,
        "a @treato.local address is never answered"
    );
    let unknown = Uuid::new_v4();
    let res = env.profile(unknown).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "user_not_found");
    let res = env
        .move_phone(unknown, &json!({"phone": null, "clinic_id": clinic}))
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "user_not_found");
}

// ── Erasure (A1) and the console (A1) ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn an_erased_placeholder_is_found_by_neither_create_nor_a_code() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    env.state
        .storage
        .erasure()
        .erase_on_request(
            id,
            treato_storage::erasure::ErasureReason::Admin,
            &format!("placeholder-test-{}", Uuid::new_v4()),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let erased = env.user(id).await;
    assert_eq!(erased.placeholder_phone, None);
    assert_eq!(erased.registered_by, None);

    // A new registration of the number makes a new placeholder.
    let res = env
        .create(&json!({"phone": phone, "given_name": "", "registered_by": {"clinic_id": Uuid::new_v4()}}))
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let second = Uuid::parse_str(res.json()["id"].as_str().unwrap()).unwrap();
    assert_ne!(second, id);
    // A code asks about the new one, not the erased one.
    let asked = env.asked(&phone).await;
    assert_eq!(asked.first_name, "");
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(res.json()["user_id"], json!(second.to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_console_contact_edit_of_an_unclaimed_placeholder_is_refused() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let store = env.state.storage.user_admin();
    for (contact, value) in [
        (treato_storage::Contact::Phone, phone_number()),
        (
            treato_storage::Contact::Email,
            format!("p-{}@example.invalid", Uuid::new_v4()),
        ),
    ] {
        let err = store
            .change_contact(id, contact, Some(&value))
            .await
            .unwrap_err();
        assert!(
            matches!(err, treato_common::Error::UnclaimedPlaceholder),
            "{err}"
        );
        let api: crate::error::ApiError = err.into();
        assert_eq!(api.status(), StatusCode::CONFLICT);
        assert_eq!(api.code(), "unclaimed_placeholder");
    }
    let user = env.user(id).await;
    assert_eq!(user.phone, None);
    assert_eq!(user.email, format!("placeholder-{id}@treato.local"));
}

/// The ticket alone (no claim behind it): of two consumes at once exactly one gets it. The HTTP
/// race above is also stopped by the claim's row lock; this one fails if the consume is not
/// atomic.
#[tokio::test(flavor = "multi_thread")]
async fn two_consumes_of_one_ticket_at_once_give_it_to_exactly_one() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    for _ in 0..5 {
        let ticket = env
            .state
            .storage
            .placeholders()
            .issue_ticket(&phone, id, std::time::Duration::from_secs(300))
            .await
            .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (state, barrier, ticket, phone) = (
                env.state.clone(),
                barrier.clone(),
                ticket.clone(),
                phone.clone(),
            );
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                state
                    .storage
                    .placeholders()
                    .consume_ticket(&ticket, &phone)
                    .await
                    .unwrap()
            }));
        }
        let mut got = 0;
        for task in tasks {
            if let Some(t) = task.await.unwrap() {
                assert_eq!(t.user_id, id);
                got += 1;
            }
        }
        assert_eq!(got, 1, "exactly one consume gets the ticket");
    }
}

// ── Review fixes, 10 Nov 2026 ──────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn the_profile_route_refuses_console_and_platform_staff() {
    let Some(env) = env().await else { return };
    let mut console = User::new(
        format!("staff-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    console.role = UserRole::Support;
    env.state.storage.users().create(&console).await.unwrap();
    let platform = User::new(
        format!("staff-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    env.state.storage.users().create(&platform).await.unwrap();
    env.state
        .storage
        .rbac()
        .assign_global_role(platform.id, "compliance_officer", None)
        .await
        .unwrap();

    for staff in [console.id, platform.id] {
        let res = env.profile(staff).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(res.json()["error"], "forbidden");
        assert!(env
            .audit_ops(
                treato_common::audit::key::USER_PROFILE_READ_BY_SERVICE,
                staff
            )
            .await
            .is_empty());
    }

    // Control: an ordinary account is answered.
    let plain = User::new_with_phone(phone_number());
    env.state.storage.users().create(&plain).await.unwrap();
    let res = env.profile(plain.id).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    for id in [console.id, platform.id, plain.id] {
        let _ = env.state.storage.users().delete(id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_no_over_the_account_creation_limit_keeps_the_ticket_and_the_placeholder() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    let asked = env.asked(&phone).await;

    // This address already made its five accounts this hour.
    let ip = own_ip();
    for _ in 0..6 {
        let _ = env
            .state
            .storage
            .audit()
            .check_email_rate_limit(&format!("account_create_ip:{ip}"), 3600, 5)
            .await
            .unwrap();
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri("/otp/verify")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-real-ip", &ip)
        .body(Body::from(
            answer_ticket(&phone, &asked.claim_token, "no").to_string(),
        ))
        .unwrap();
    let res = send(&env.app, req).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());

    // Nothing changed: the placeholder holds its number and no dispute was written ...
    let placeholder = env.user(id).await;
    assert_eq!(
        placeholder.placeholder_phone.as_deref(),
        Some(phone.as_str())
    );
    assert!(placeholder.phone_disputed_at.is_none());
    assert!(env
        .audit_ops(treato_common::audit::key::USER_PLACEHOLDER_DISPUTED, id)
        .await
        .is_empty());
    // ... and the ticket was not spent: answered from elsewhere, it still works.
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["user_id"], json!(id.to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_number_held_by_an_inactive_placeholder_is_phone_in_use_not_a_500() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    // Suspended: not claimable, so the table does not answer with it, but it keeps the number.
    let user = env.user(id).await;
    env.state
        .storage
        .users()
        .update_and_set_status(&user, treato_common::UserStatus::Suspended)
        .await
        .unwrap();
    let user = env.user(id).await;
    assert_eq!(user.status, treato_common::UserStatus::Suspended);
    assert_eq!(user.placeholder_phone.as_deref(), Some(phone.as_str()));

    let res = env
        .create(&json!({"phone": phone, "given_name": "",
                        "registered_by": {"clinic_id": Uuid::new_v4()}}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "phone_in_use");
    assert!(res.json()["message"].is_string());
    let _ = env.state.storage.users().delete(id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_verified_owner_is_not_handed_to_a_clinic() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let mut owner = User::new_with_phone(phone.clone());
    owner.status = treato_common::UserStatus::Suspended;
    env.state.storage.users().create(&owner).await.unwrap();

    let res = env
        .create(&json!({"phone": phone, "given_name": "",
                        "registered_by": {"clinic_id": Uuid::new_v4()}}))
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_ne!(res.json()["id"], json!(owner.id));
    assert_eq!(res.json()["placeholder"], true);
    assert!(env
        .audit_ops(
            treato_common::audit::key::USER_PLACEHOLDER_OWNER_ANSWERED,
            owner.id
        )
        .await
        .is_empty());
    let created = Uuid::parse_str(res.json()["id"].as_str().unwrap()).unwrap();
    let _ = env.state.storage.users().delete(created).await;
    let _ = env.state.storage.users().delete(owner.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn yes_commits_when_another_account_holds_the_phone_address() {
    let Some(env) = env().await else { return };
    let phone = phone_number();
    let id = env.placeholder(&phone, Uuid::new_v4()).await;
    // Another account already holds `phone_<digits>@treato.local`.
    let address = format!("phone_{}@treato.local", phone.trim_start_matches('+'));
    let other = User::new(address.clone(), String::new());
    env.state.storage.users().create(&other).await.unwrap();

    let asked = env.asked(&phone).await;
    let res = post_json(
        &env.app,
        "/otp/verify",
        &answer_ticket(&phone, &asked.claim_token, "yes"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["user_id"], json!(id.to_string()));

    let claimed = env.user(id).await;
    assert!(claimed.claimed_at.is_some());
    assert_eq!(claimed.phone.as_deref(), Some(phone.as_str()));
    assert!(claimed.phone_verified);
    assert_eq!(claimed.email, format!("placeholder-{id}@treato.local"));
    assert_eq!(env.user(other.id).await.email, address);
    let _ = env.state.storage.users().delete(other.id).await;
}
