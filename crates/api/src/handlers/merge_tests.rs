//! Account merge and the console team: a donor account is set to `merged`, so a donor that holds
//! a console role (and could be the last Owner) is refused, whichever role it holds.
//!
//! Starting a merge needs a fresh `account_merge` step-up proof of the survivor (a stolen survivor
//! token must not be able to merge an attacker's account into it), bound to the survivor's
//! session and spent once; confirming is bound to the session that started it. A completed merge
//! retires the donor: status `merged`, no sign-in, no sessions, no refresh.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`; the tests that send
//! the donor its code also need a Redis (`LULLABY_TEST_REDIS_URL` or `redis-server`) and say so
//! when they skip. Mail goes to a local stand-in for Resend (`reauth::test_helpers::MailStub`).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use lullaby_common::{AccountMerge, Credential, CredentialType, Session, UserRole, UserStatus};
use lullaby_core::{JwtService, PasswordService};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::{STEP_UP_HEADER, STEP_UP_REQUIRED};
use super::factor_change_tests::mint_by;
use super::reauth::test_helpers::{mail_state, MailStub};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_redis, test_state_with};

const CONSOLE_ROLES: [UserRole; 4] = [
    UserRole::ReadOnly,
    UserRole::Support,
    UserRole::Admin,
    UserRole::SuperAdmin,
];

fn post(uri: &str, token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// `403 step_up_required`, naming `account_merge`.
fn needs_merge_proof(res: &crate::test_support::TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()["error"] == STEP_UP_REQUIRED
        && res.json()["purpose"] == "account_merge"
}

fn post_with_proof(uri: &str, token: &str, proof: Option<&str>, body: Value) -> Request<Body> {
    let mut request = post(uri, token, body);
    if let Some(proof) = proof {
        request
            .headers_mut()
            .insert(STEP_UP_HEADER, proof.parse().unwrap());
    }
    request
}

/// A pending merge of `donor` into `survivor`, as `initiate` would have stored it.
async fn pending_merge(state: &crate::AppState, survivor: Uuid, donor: Uuid) -> Uuid {
    let merge = AccountMerge {
        id: Uuid::new_v4(),
        survivor_id: survivor,
        donor_id: donor,
        initiated_by: "user".into(),
        admin_id: None,
        credentials_moved: 0,
        records_migrated: json!({}),
        donor_snapshot: json!({}),
        status: "pending".into(),
        rolled_back_at: None,
        rollback_reason: None,
        created_at: Utc::now(),
    };
    state.storage.merges().create(&merge).await.unwrap();
    merge.id
}

/// Confirming a merge whose donor holds a console role is `409`; the donor stays as it was, so
/// the last active Owner cannot be retired by a merge.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_cannot_retire_an_account_that_holds_a_console_role() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let app = app_for(state.clone()).await;
    let survivor = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &survivor).await;
    for role in CONSOLE_ROLES {
        let donor = make_user(&state, UserStatus::Active, role).await;
        let merge_id = pending_merge(&state, survivor.id, donor.id).await;
        let res = send(
            &app,
            post(
                "/merge/confirm",
                &token,
                json!({ "merge_id": merge_id, "otp": "123456" }),
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{role:?}: {}", res.text());
        let donor_now = state.storage.users().get(donor.id).await.unwrap().unwrap();
        assert_eq!(donor_now.status, UserStatus::Active, "{role:?}");
        assert_eq!(donor_now.role, role);
        let merge = state.storage.merges().get(merge_id).await.unwrap().unwrap();
        assert_eq!(merge.status, "pending", "{role:?}");
        let _ = state.storage.users().delete(donor.id).await;
    }
    let _ = state.storage.users().delete(survivor.id).await;
}

/// Starting a merge towards such an account is refused too, so no pending merge is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_cannot_be_started_towards_an_account_that_holds_a_console_role() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let app = app_for(state.clone()).await;
    let survivor = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, session) = session_token(&state, &survivor).await;
    let donor = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let address = format!("donor-{}@example.invalid", Uuid::new_v4());
    let now = Utc::now();
    state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: donor.id,
            credential_type: CredentialType::Email,
            identifier: address.clone(),
            identifier_normalized: address.clone(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: false,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();

    let proof = mint_by(
        &state,
        &survivor,
        session,
        "account_merge",
        Some("otp"),
        Duration::seconds(300),
    )
    .await;
    let res = send(
        &app,
        post_with_proof(
            "/merge/initiate",
            &token,
            Some(&proof),
            json!({ "donor_identifier": address, "identifier_type": "email" }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());

    // An ordinary donor is accepted, but this state has no mail provider to send the donor its
    // code through: 503, and no merge is left pending (the success path is below).
    let ordinary = make_user(&state, UserStatus::Active, UserRole::User).await;
    let address = format!("plain-{}@example.invalid", Uuid::new_v4());
    state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: ordinary.id,
            credential_type: CredentialType::Email,
            identifier: address.clone(),
            identifier_normalized: address.clone(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: false,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();
    let res = send(
        &app,
        post_with_proof(
            "/merge/initiate",
            &token,
            Some(&proof),
            json!({ "donor_identifier": address, "identifier_type": "email" }),
        ),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert!(state
        .storage
        .merges()
        .list_by_survivor(survivor.id)
        .await
        .unwrap()
        .is_empty());

    for id in [donor.id, ordinary.id, survivor.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

// ---- the donor's code -----------------------------------------------------------------------

struct Merge {
    state: crate::AppState,
    app: axum::Router,
    stub: MailStub,
    survivor: lullaby_common::User,
    token: String,
    session: Uuid,
    donor: lullaby_common::User,
    donor_address: String,
    _redis: crate::test_support::TestRedis,
}

/// A survivor, and a donor with a verified email credential, over a working mail channel.
async fn merge_env() -> Option<Merge> {
    if test_database_url().is_none() {
        eprintln!("skipped: no LULLABY_TEST_DATABASE_URL");
        return None;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return None;
    };
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;
    let survivor = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, session) = session_token(&state, &survivor).await;
    let donor = make_user(&state, UserStatus::Active, UserRole::User).await;
    let donor_address = format!("donor-{}@example.invalid", Uuid::new_v4());
    let now = Utc::now();
    state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: donor.id,
            credential_type: CredentialType::Email,
            identifier: donor_address.clone(),
            identifier_normalized: donor_address.clone(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: true,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();
    Some(Merge {
        state,
        app,
        stub,
        survivor,
        token,
        session,
        donor,
        donor_address,
        _redis: redis,
    })
}

impl Merge {
    /// A proof as `POST /account/step-up` records it for the survivor's session (a code to its
    /// own phone or inbox: `method: otp`).
    async fn proof_for(&self, purpose: &str) -> String {
        mint_by(
            &self.state,
            &self.survivor,
            self.session,
            purpose,
            Some("otp"),
            Duration::seconds(300),
        )
        .await
    }

    /// Start the merge with a fresh, valid `account_merge` proof.
    async fn initiate(&self) -> crate::test_support::TestResponse {
        let proof = self.proof_for("account_merge").await;
        self.initiate_with(Some(&proof)).await
    }

    async fn initiate_with(&self, proof: Option<&str>) -> crate::test_support::TestResponse {
        send(
            &self.app,
            post_with_proof(
                "/merge/initiate",
                &self.token,
                proof,
                json!({ "donor_identifier": self.donor_address, "identifier_type": "email" }),
            ),
        )
        .await
    }

    /// `merge_id` of a started merge, and its code.
    async fn started(&self) -> (String, String) {
        let res = self.initiate().await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let merge_id = res.json()["merge_id"].as_str().unwrap().to_string();
        (merge_id, self.stub.last_code().expect("the donor's code"))
    }

    async fn confirm(&self, merge_id: &str, otp: &str) -> crate::test_support::TestResponse {
        send(
            &self.app,
            post(
                "/merge/confirm",
                &self.token,
                json!({ "merge_id": merge_id, "otp": otp }),
            ),
        )
        .await
    }

    fn mails_to_donor(&self) -> usize {
        self.stub
            .sent()
            .iter()
            .filter(|b| b.contains(&self.donor_address))
            .count()
    }

    async fn donor_still_holds_its_address(&self) -> bool {
        self.state
            .storage
            .credentials()
            .list_by_user(self.donor.id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.identifier == self.donor_address)
    }

    async fn cleanup(&self) {
        for id in [self.donor.id, self.survivor.id] {
            let _ = self.state.storage.users().delete(id).await;
        }
    }
}

fn wrong_code(right: &str) -> &'static str {
    if right == "000000" {
        "000001"
    } else {
        "000000"
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn initiating_a_merge_sends_one_code_to_the_donors_email_and_the_right_code_merges() {
    let Some(m) = merge_env().await else { return };

    let res = m.initiate().await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let body = res.json();
    assert_eq!(body["code_channel"], "email");
    assert!(body["message"].as_str().unwrap().contains("code"), "{body}");
    assert_eq!(m.mails_to_donor(), 1, "exactly one mail, to the donor");
    assert_eq!(m.stub.sent().len(), 1, "and nothing to anyone else");
    let merge_id = body["merge_id"].as_str().unwrap().to_string();
    let code = m.stub.last_code().expect("the donor's code was mailed");

    let res = m.confirm(&merge_id, &code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["donor_deactivated"], true);
    // The donor's address left it, and the donor is retired.
    assert!(!m.donor_still_holds_its_address().await);
    let donor_now = m
        .state
        .storage
        .users()
        .get(m.donor.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(donor_now.status, UserStatus::Merged);
    let moved = m
        .state
        .storage
        .credentials()
        .list_by_user(m.survivor.id)
        .await
        .unwrap();
    assert!(moved.iter().any(|c| c.identifier == m.donor_address));
    let merge = m
        .state
        .storage
        .merges()
        .get(Uuid::parse_str(&merge_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(merge.status, "completed");

    // Replay: the same code does not merge again.
    let again = m.confirm(&merge_id, &code).await;
    assert_ne!(again.status, StatusCode::OK, "{}", again.text());
    assert!(again.status.is_client_error(), "{}", again.text());
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_fails_and_counts_until_the_code_is_burned() {
    let Some(m) = merge_env().await else { return };
    let res = m.initiate().await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let merge_id = res.json()["merge_id"].as_str().unwrap().to_string();
    let code = m.stub.last_code().unwrap();

    // Five wrong guesses are allowed and each is refused...
    for _ in 0..5 {
        let res = m.confirm(&merge_id, wrong_code(&code)).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    // ...then the code is burned: even the right one is refused, and nothing merged.
    let res = m.confirm(&merge_id, &code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(m.donor_still_holds_its_address().await);
    let merge = m
        .state
        .storage
        .merges()
        .get(Uuid::parse_str(&merge_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(merge.status, "pending");
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_belongs_to_its_merge_and_a_missing_or_empty_code_merges_nothing() {
    let Some(m) = merge_env().await else { return };
    let a = m.initiate().await;
    let a_id = a.json()["merge_id"].as_str().unwrap().to_string();
    let a_code = m.stub.last_code().unwrap();
    let b = m.initiate().await;
    assert_eq!(b.status, StatusCode::CREATED, "{}", b.text());
    let b_id = b.json()["merge_id"].as_str().unwrap().to_string();
    assert_ne!(a_id, b_id);
    assert_eq!(m.mails_to_donor(), 2);

    // A's code, aimed at B.
    let res = m.confirm(&b_id, &a_code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    // No code at all.
    let res = m.confirm(&b_id, "").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // A merge nobody started.
    let res = m.confirm(&Uuid::new_v4().to_string(), &a_code).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert!(m.donor_still_holds_its_address().await);

    // Another signed-in account cannot spend the code of a merge that is not theirs.
    let thief = make_user(&m.state, UserStatus::Active, UserRole::User).await;
    let (thief_token, _) = session_token(&m.state, &thief).await;
    let res = send(
        &m.app,
        post(
            "/merge/confirm",
            &thief_token,
            json!({ "merge_id": a_id, "otp": a_code }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let _ = m.state.storage.users().delete(thief.id).await;
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_donor_with_nothing_verified_to_receive_a_code_is_refused_and_sent_nothing() {
    let Some(m) = merge_env().await else { return };
    // An unproven claim is no donor at all.
    let claim = format!("claim-{}@example.invalid", Uuid::new_v4());
    let now = Utc::now();
    m.state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: m.donor.id,
            credential_type: CredentialType::Email,
            identifier: claim.clone(),
            identifier_normalized: claim.clone(),
            is_verified: false,
            verified_at: None,
            is_primary: false,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();
    let proof = m.proof_for("account_merge").await;
    let res = send(
        &m.app,
        post_with_proof(
            "/merge/initiate",
            &m.token,
            Some(&proof),
            json!({ "donor_identifier": claim, "identifier_type": "email" }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert!(m.stub.sent().is_empty());
    m.cleanup().await;
}

// ---- the survivor's step-up proof ------------------------------------------------------------

/// The attack this closes: a stolen survivor access token (no step-up) must not start a merge.
/// Nothing is looked up, sent, stored or counted without the proof, however often it is tried.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_cannot_be_started_without_a_step_up_proof_and_nothing_is_sent_or_counted() {
    let Some(m) = merge_env().await else { return };

    // Far more attempts than the hourly send limit (5): none is counted.
    for _ in 0..8 {
        let res = m.initiate_with(None).await;
        assert!(needs_merge_proof(&res), "{} {}", res.status, res.text());
    }
    assert!(m.stub.sent().is_empty(), "no code was sent");
    assert!(m
        .state
        .storage
        .merges()
        .list_by_survivor(m.survivor.id)
        .await
        .unwrap()
        .is_empty());
    // The refusal is the same for a donor that does not exist: no donor lookup happens first.
    let res = send(
        &m.app,
        post(
            "/merge/initiate",
            &m.token,
            json!({ "donor_identifier": "nobody@example.invalid", "identifier_type": "email" }),
        ),
    )
    .await;
    assert!(needs_merge_proof(&res), "{} {}", res.status, res.text());

    // And the rate limit is untouched: a valid proof still goes through.
    let res = m.initiate().await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(m.stub.sent().len(), 1);
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_for_another_purpose_user_or_session_does_not_start_a_merge() {
    let Some(m) = merge_env().await else { return };

    // Another purpose's proof (a code-made one for a sensitive purpose, and a passkey-made one).
    for purpose in [
        "email_change",
        "password_change",
        "mfa_change",
        "org_credential_create",
    ] {
        let proof = m.proof_for(purpose).await;
        let res = m.initiate_with(Some(&proof)).await;
        assert!(
            needs_merge_proof(&res),
            "{purpose}: {} {}",
            res.status,
            res.text()
        );
    }
    // A proof of the right purpose that belongs to another session of the same user...
    let (_, other_session) = session_token(&m.state, &m.survivor).await;
    let proof = mint_by(
        &m.state,
        &m.survivor,
        other_session,
        "account_merge",
        Some("otp"),
        Duration::seconds(300),
    )
    .await;
    let res = m.initiate_with(Some(&proof)).await;
    assert!(needs_merge_proof(&res), "{} {}", res.status, res.text());
    // ...to another user...
    let other = make_user(&m.state, UserStatus::Active, UserRole::User).await;
    let proof = mint_by(
        &m.state,
        &other,
        m.session,
        "account_merge",
        Some("otp"),
        Duration::seconds(300),
    )
    .await;
    let res = m.initiate_with(Some(&proof)).await;
    assert!(needs_merge_proof(&res), "{} {}", res.status, res.text());
    let _ = m.state.storage.users().delete(other.id).await;
    // ...an expired one, and a made-up one.
    let proof = mint_by(
        &m.state,
        &m.survivor,
        m.session,
        "account_merge",
        Some("otp"),
        Duration::seconds(-5),
    )
    .await;
    let res = m.initiate_with(Some(&proof)).await;
    assert!(needs_merge_proof(&res), "{} {}", res.status, res.text());
    let res = m.initiate_with(Some("spt_made-up")).await;
    assert!(needs_merge_proof(&res), "{} {}", res.status, res.text());

    assert!(m.stub.sent().is_empty(), "no code was sent for any of them");
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_valid_proof_starts_the_merge_once() {
    let Some(m) = merge_env().await else { return };
    let proof = m.proof_for("account_merge").await;

    let res = m.initiate_with(Some(&proof)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(m.mails_to_donor(), 1);

    // The same proof again: spent.
    let again = m.initiate_with(Some(&proof)).await;
    assert!(
        needs_merge_proof(&again),
        "{} {}",
        again.status,
        again.text()
    );
    assert_eq!(m.mails_to_donor(), 1, "no second code");
    m.cleanup().await;
}

/// Two requests with one proof at the same moment: exactly one starts a merge.
#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_starts_with_one_proof_make_one_merge() {
    let Some(m) = merge_env().await else { return };
    let proof = m.proof_for("account_merge").await;
    let (a, b) = tokio::join!(m.initiate_with(Some(&proof)), m.initiate_with(Some(&proof)));
    let created = [&a, &b]
        .iter()
        .filter(|r| r.status == StatusCode::CREATED)
        .count();
    let refused = [&a, &b].iter().filter(|r| needs_merge_proof(r)).count();
    assert_eq!((created, refused), (1, 1), "{} / {}", a.text(), b.text());
    assert_eq!(m.mails_to_donor(), 1);
    m.cleanup().await;
}

/// A refusal that is not about the proof (a donor nobody holds) leaves the proof usable, so the
/// person fixes the address without confirming it is them again.
#[tokio::test(flavor = "multi_thread")]
async fn a_mistyped_donor_does_not_use_up_the_proof() {
    let Some(m) = merge_env().await else { return };
    let proof = m.proof_for("account_merge").await;
    let res = send(
        &m.app,
        post_with_proof(
            "/merge/initiate",
            &m.token,
            Some(&proof),
            json!({ "donor_identifier": "typo@example.invalid", "identifier_type": "email" }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = m.initiate_with(Some(&proof)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    m.cleanup().await;
}

/// `account_merge` is a purpose `POST /account/step-up` mints (it is not refused as unknown, nor
/// as factor-only: a code to the survivor's own phone or inbox is allowed).
#[tokio::test(flavor = "multi_thread")]
async fn account_merge_is_a_purpose_the_step_up_route_knows() {
    let Some(m) = merge_env().await else { return };
    let res = send(
        &m.app,
        post(
            "/account/step-up",
            &m.token,
            json!({ "purpose": "account_merge", "method": "otp", "request_id": "none", "otp": "000000" }),
        ),
    )
    .await;
    let body = res.json();
    assert_ne!(body["error"], "invalid_purpose", "{}", res.text());
    assert_ne!(body["error"], "factor_proof_required", "{}", res.text());
    m.cleanup().await;
}

// ---- confirming belongs to the session that started the merge --------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn another_session_of_the_survivor_cannot_confirm_the_merge() {
    let Some(m) = merge_env().await else { return };
    let (merge_id, code) = m.started().await;

    // A second session of the same account, even with the right code.
    let (other_token, _) = session_token(&m.state, &m.survivor).await;
    let res = send(
        &m.app,
        post(
            "/merge/confirm",
            &other_token,
            json!({ "merge_id": merge_id, "otp": code }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(m.donor_still_holds_its_address().await);

    // Nothing was spent: the session that started the merge still finishes it.
    let res = m.confirm(&merge_id, &code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    m.cleanup().await;
}

/// A binding stored before the session was recorded (a merge started by the previous build)
/// cannot be confirmed: start it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_started_without_a_session_binding_cannot_be_confirmed() {
    let Some(m) = merge_env().await else { return };
    let (merge_id, code) = m.started().await;
    let key = format!("merge_otp:{merge_id}");
    let stored = m
        .state
        .storage
        .sessions()
        .get_temp(&key)
        .await
        .unwrap()
        .unwrap();
    let mut binding: Value = serde_json::from_str(&stored).unwrap();
    binding.as_object_mut().unwrap().remove("session_id");
    m.state
        .storage
        .sessions()
        .store_temp(&key, &binding.to_string(), 600)
        .await
        .unwrap();
    let res = m.confirm(&merge_id, &code).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(m.donor_still_holds_its_address().await);
    m.cleanup().await;
}

// ---- the merged donor ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_merged_donor_cannot_sign_in_and_holds_no_session_or_refresh_token() {
    let Some(m) = merge_env().await else { return };

    // The donor as a real account: a password and a verified email of its own, a session with a
    // refresh token, and a bearer bound to another session.
    let password = "Correct-horse-battery-9";
    let mut donor = m.donor.clone();
    let hash = PasswordService::hash_async(password.to_string())
        .await
        .unwrap();
    donor.email_verified = true;
    m.state.storage.users().update(&donor).await.unwrap();
    m.state
        .storage
        .users()
        .set_password(donor.id, &hash, None, None)
        .await
        .unwrap();
    let refresh_token = format!("donor-refresh-{}", Uuid::new_v4());
    let refresh = refresh_token.as_str();
    let session = Session::new(
        donor.id,
        JwtService::hash_refresh_token(refresh),
        Utc::now() + Duration::hours(1),
    );
    m.state.storage.sessions().create(&session).await.unwrap();
    let (bearer, _) = session_token(&m.state, &donor).await;
    let profile = |token: String| {
        let app = m.app.clone();
        async move {
            send(
                &app,
                Request::builder()
                    .method(Method::GET)
                    .uri("/profile")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
        }
    };
    let refresh_call = || {
        let app = m.app.clone();
        async move {
            send(
                &app,
                post_json("/refresh", json!({ "refresh_token": refresh })),
            )
            .await
        }
    };
    let login = || {
        let app = m.app.clone();
        let email = donor.email.clone();
        async move {
            send(
                &app,
                post_json("/login", json!({ "email": email, "password": password })),
            )
            .await
        }
    };
    // Control: before the merge the donor's token works.
    assert_eq!(profile(bearer.clone()).await.status, StatusCode::OK);
    let res = login().await;
    assert_eq!(res.status, StatusCode::OK, "control: {}", res.text());

    let (merge_id, code) = m.started().await;
    let res = m.confirm(&merge_id, &code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // Its status reads back as merged, not active.
    let now = m
        .state
        .storage
        .users()
        .get(donor.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(now.status, UserStatus::Merged);
    // Its sessions are gone: the old bearer and the refresh token are refused.
    assert!(m
        .state
        .storage
        .sessions()
        .get_by_user(donor.id)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(profile(bearer).await.status, StatusCode::UNAUTHORIZED);
    let res = refresh_call().await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    // A session or a token minted for it later (a restored row, a token with no session) is
    // refused on its status alone.
    let late = Session::new(
        donor.id,
        JwtService::hash_refresh_token(refresh),
        Utc::now() + Duration::hours(1),
    );
    m.state.storage.sessions().create(&late).await.unwrap();
    let res = refresh_call().await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let (late_bearer, _) = session_token(&m.state, &donor).await;
    assert_eq!(profile(late_bearer).await.status, StatusCode::UNAUTHORIZED);
    // The old address and password do not sign it in (its `users.email` is still its own).
    let res = login().await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    m.cleanup().await;
}

fn post_json(uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}
