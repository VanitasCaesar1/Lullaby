//! IdP re-authentication for the org-scoped step-ups of an SSO-bound session (enterprise SSO
//! design §A.5 part 4, commit A13a), through the real router and the in-process stub IdP.
//!
//! Children of `sso_oidc_tests` for its fixture. They need a database and a Redis (the start
//! limit is a counter in the cache); each test returns at once without either.

use super::*;

use axum::body::Body;
use chrono::Duration;

use super::link_proof;
use treato_auth_core::TotpService;

use crate::handlers::sso_reauth::MAX_AUTH_AGE_SECS;
use crate::test_support::{bound_sessions, test_database_url, BoundSessions, Via};

const SUB: &str = "sub-reauth";
const RETURN_TO: &str = "/clinic/chart/42";

struct Bound {
    user: User,
    sessions: BoundSessions,
}

/// A linked user of the fixture's organization with a bearer and a cookie session bound to it.
async fn bound(env: &Env, fx: &mut Fixture) -> Bound {
    let key = idp_key(env, fx);
    let user = seed_linked_user(env, fx, &key, SUB, MemberStatus::Active).await;
    let sessions = bound_sessions(&env.state, &user, fx.org.id).await;
    Bound { user, sessions }
}

async fn setup() -> Option<(Env, Fixture)> {
    let env = env_with_cache().await?;
    let fx = fixture(&env, OrgOpts::default()).await;
    Some((env, fx))
}

async fn reauth_start(
    env: &Env,
    b: &Bound,
    via: Via,
    purpose: &str,
    return_to: &str,
) -> TestResponse {
    b.sessions
        .call(
            &env.app,
            via,
            Method::POST,
            "/sso/reauth/start",
            Some(json!({ "purpose": purpose, "return_to": return_to })),
        )
        .await
}

/// Start a re-authentication for `emergency_access` and return what the IdP leg needs.
async fn started(env: &Env, b: &Bound, via: Via) -> Started {
    let res = reauth_start(env, b, via, "emergency_access", RETURN_TO).await;
    assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
    let location = res.json()["redirect"].as_str().unwrap().to_string();
    assert!(
        location.starts_with(&format!("{}/authorize?", env.stub.base)),
        "{location}"
    );
    let query = query_of(&location);
    Started {
        state_id: query["state"].clone(),
        nonce: query["nonce"].clone(),
        location,
        query,
        cookie: bind_cookie_pair(&res).expect("the start sets the binding cookie"),
    }
}

/// The IdP answers: the subject `sub`, with `edit` applied to the claims it signs.
async fn idp_answers(
    env: &Env,
    fx: &Fixture,
    started: &Started,
    edit: impl FnOnce(&mut Value),
) -> TestResponse {
    let mut value = claims(&started.nonce, SUB, &fx.email("asha.rao"));
    value["auth_time"] = json!(Utc::now().timestamp());
    edit(&mut value);
    set_claims(env, value);
    callback_for(env, &fx.slug, started).await
}

/// `303 <return_to>#reauth=<claim>`: the claim.
fn claim_of(res: &TestResponse) -> String {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let loc = location(res);
    loc.strip_prefix(&format!("{RETURN_TO}#reauth="))
        .unwrap_or_else(|| panic!("unexpected redirect {loc}"))
        .to_string()
}

/// `303 <return_to>#reauth_error=<code>`.
fn assert_reauth_refused(res: &TestResponse, code: &str) {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert_eq!(location(res), format!("{RETURN_TO}#reauth_error={code}"));
}

async fn claim(env: &Env, b: &Bound, via: Via, claim: &str) -> TestResponse {
    b.sessions
        .call(
            &env.app,
            via,
            Method::POST,
            "/account/step-up/reauth/claim",
            Some(json!({ "claim": claim })),
        )
        .await
}

async fn proof_row(proof: &str) -> (String, Option<String>, Option<Uuid>) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query_as("SELECT purpose, method, sso_org_id FROM step_up_proofs WHERE token_hash = $1")
        .bind(treato_auth_core::JwtService::hash_refresh_token(proof))
        .fetch_one(&pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_gets_an_emergency_access_proof_by_idp_reauth() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;

    for via in Via::BOTH {
        let sessions_before = env
            .state
            .storage
            .sessions()
            .get_by_user(b.user.id)
            .await
            .unwrap()
            .len();
        let started = started(&env, &b, via).await;
        // The IdP is told to ask again, and to say when.
        assert_eq!(started.query["prompt"], "login", "{}", started.location);
        assert_eq!(started.query["max_age"], MAX_AUTH_AGE_SECS.to_string());
        // The state is a re-authentication of this session, not a sign-in.
        let row = env
            .state
            .storage
            .organizations()
            .get_sso_state(&started.state_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.reauth_session_id, Some(b.sessions.session(via)));
        assert_eq!(row.reauth_purpose.as_deref(), Some("emergency_access"));
        assert_eq!(row.redirect_uri.as_deref(), Some(RETURN_TO));

        let res = idp_answers(&env, &fx, &started, |_| {}).await;
        let the_claim = claim_of(&res);
        // The answer signs nobody in: no handoff cookie, no new session.
        assert!(res
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .all(|v| !v.starts_with("treato_sso_handoff=")));
        assert_eq!(
            env.state
                .storage
                .sessions()
                .get_by_user(b.user.id)
                .await
                .unwrap()
                .len(),
            sessions_before,
            "the answer made no session"
        );

        // Another session of the same person cannot spend it, and that spends it for good.
        let other = bound_sessions(&env.state, &b.user, fx.org.id).await;
        let res = other
            .call(
                &env.app,
                via,
                Method::POST,
                "/account/step-up/reauth/claim",
                Some(json!({ "claim": the_claim })),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{via:?}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "invalid_claim");
        let res = claim(&env, &b, via, &the_claim).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{via:?}: spent by the refusal"
        );

        // The right session, a fresh claim: the proof, for this organization.
        let started = self::started(&env, &b, via).await;
        let the_claim = claim_of(&idp_answers(&env, &fx, &started, |_| {}).await);
        let res = claim(&env, &b, via, &the_claim).await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let body = res.json();
        let proof = body["proof"].as_str().unwrap().to_string();
        assert_eq!(body["purpose"], "emergency_access");
        let (purpose, method, org) = proof_row(&proof).await;
        assert_eq!(purpose, "emergency_access");
        assert_eq!(method.as_deref(), Some("idp_reauth"));
        assert_eq!(org, Some(fx.org.id));
        // Once only.
        let res = claim(&env, &b, via, &the_claim).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{via:?}");

        // Spending it says which organization it is for, and only for that purpose.
        let spend = |purpose: &'static str| {
            let (state, proof, user, session) = (
                env.state.clone(),
                proof.clone(),
                b.user.id,
                b.sessions.session(via),
            );
            async move {
                state
                    .storage
                    .step_up_proofs()
                    .consume_step_up_proof_spent(
                        &treato_auth_core::JwtService::hash_refresh_token(&proof),
                        user,
                        session,
                        purpose,
                    )
                    .await
                    .unwrap()
            }
        };
        assert_eq!(spend("billing_cancel").await, None);
        let spent = spend("emergency_access").await.expect("spent");
        assert_eq!(spent.sso_org_id, Some(fx.org.id));
        assert_eq!(spent.method.as_deref(), Some("idp_reauth"));
    }

    // The alert exists: audit event, push, no address.
    let events = env
        .state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.ReauthStepUp".to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 2, "{events:?}");
    let metadata = events[0].metadata.as_ref().unwrap();
    assert_eq!(metadata["alert"], "sso_reauth_step_up");
    assert_eq!(metadata["method"], "idp_reauth");
    assert_eq!(metadata["purpose"], "emergency_access");
    assert!(!serde_json::to_string(&events).unwrap().contains("asha"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_authentication_or_a_missing_auth_time_is_not_fresh() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;

    for (_why, edit) in [
        (
            "an hour old",
            (|c: &mut Value| c["auth_time"] = json!((Utc::now() - Duration::hours(1)).timestamp()))
                as fn(&mut Value),
        ),
        ("just past the limit", |c: &mut Value| {
            c["auth_time"] =
                json!((Utc::now() - Duration::seconds(MAX_AUTH_AGE_SECS + 30)).timestamp())
        }),
        ("from the future", |c: &mut Value| {
            c["auth_time"] = json!((Utc::now() + Duration::hours(1)).timestamp())
        }),
        ("missing", |c: &mut Value| {
            c.as_object_mut().unwrap().remove("auth_time");
        }),
    ] {
        let started = started(&env, &b, Via::Bearer).await;
        let res = idp_answers(&env, &fx, &started, edit).await;
        assert_reauth_refused(&res, "idp_reauth_not_fresh");
    }
    // Nothing was left to claim, and the refusals are audited with their reason.
    let events = failure_events(&env, &fx).await;
    assert!(
        events
            .iter()
            .any(|e| e.error.as_deref() == Some("reauth_not_fresh")),
        "{events:?}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_subject_is_refused() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;
    let key = idp_key(&env, &fx);
    // Somebody else, linked: they are not this session's person.
    seed_linked_user(&env, &mut fx, &key, "sub-colleague", MemberStatus::Active).await;
    for sub in ["sub-colleague", "sub-nobody"] {
        let started = started(&env, &b, Via::Bearer).await;
        let res = idp_answers(&env, &fx, &started, |c| c["sub"] = json!(sub)).await;
        assert_reauth_refused(&res, "sso_failed");
    }
    // A session that ended meanwhile gets nothing either.
    let started = started(&env, &b, Via::Bearer).await;
    env.state
        .storage
        .sessions()
        .revoke_session(b.sessions.bearer_session)
        .await
        .unwrap();
    let res = idp_answers(&env, &fx, &started, |_| {}).await;
    assert_reauth_refused(&res, "sso_failed");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn person_scoped_purposes_stay_refused_and_the_idp_cannot_widen() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;
    for via in Via::BOTH {
        // IdP re-authentication starts only for the org-scoped purposes.
        for purpose in [
            "password_change",
            "email_change",
            "account_delete",
            "revoke_other_sessions",
            "factor_enrol",
            "sso_session_widen",
            "sso_link_allow",
            "console_user_delete",
        ] {
            let res = reauth_start(&env, &b, via, purpose, RETURN_TO).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{via:?} {purpose}: {}",
                res.text()
            );
            assert_eq!(res.json()["error"], "sso_session_org_bound");
        }
        // The step-up route refuses them too, with any method, and the code route is refused.
        for purpose in ["password_change", "account_delete", "phone_change"] {
            let res = b
                .sessions
                .call(
                    &env.app,
                    via,
                    Method::POST,
                    "/account/step-up",
                    Some(json!({ "purpose": purpose, "method": "totp", "code": "123456" })),
                )
                .await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{via:?} {purpose}: {}",
                res.text()
            );
            assert_eq!(res.json()["error"], "sso_session_org_bound");
        }
        let res = b
            .sessions
            .call(
                &env.app,
                via,
                Method::POST,
                "/account/step-up",
                Some(json!({ "purpose": "emergency_access", "method": "otp" })),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
        let res = b
            .sessions
            .call(&env.app, via, Method::POST, "/account/step-up/otp", None)
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
    }
    // An unbound session has nothing to re-authenticate.
    let (token, _) = crate::middleware::suspension_tests::session_token(&env.state, &b.user).await;
    let res = send(
        &env.app,
        axum::http::Request::builder()
            .method(Method::POST)
            .uri("/sso/reauth/start")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "purpose": "emergency_access", "return_to": RETURN_TO }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "not_an_sso_session");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_steps_up_with_an_anchored_authenticator_app_and_the_proof_names_the_organization(
) {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;
    let secret = TotpService::generate_secret().unwrap();
    let mut user = b.user.clone();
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
    // Enrolled just now, by a session nothing vouches for.
    env.state
        .storage
        .users()
        .record_totp_enrolment(user.id, &treato_common::factor::EnrolmentRecord::default())
        .await
        .unwrap();
    let step_up = |code: String| {
        let (app, sessions) = (env.app.clone(), &b.sessions);
        async move {
            sessions
                .call(
                    &app,
                    Via::Bearer,
                    Method::POST,
                    "/account/step-up",
                    Some(json!({ "purpose": "billing_refund", "method": "totp", "code": code })),
                )
                .await
        }
    };
    let code = || TotpService::generate_current(&secret, &user.email, "Treato ID").unwrap();

    // The app was set up after the organization turned SSO on (the fixture just saved its
    // connection): the IdP could have done it. Refused.
    let res = step_up(code()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // The route is an old one: its errors keep the `{"error": "<message>"}` shape.
    assert!(
        res.json()["error"]
            .as_str()
            .unwrap()
            .contains("cannot approve this"),
        "{}",
        res.text()
    );

    // Before it: anchored. The proof records the method and the organization.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organizations SET enterprise_started_at = NOW() + interval '1 hour' WHERE id = $1",
    )
    .bind(fx.org.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
    let res = step_up(code()).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let proof = res.json()["proof_token"].as_str().unwrap().to_string();
    let (purpose, method, org) = proof_row(&proof).await;
    assert_eq!(
        (purpose.as_str(), method.as_deref(), org),
        ("billing_refund", Some("totp"), Some(fx.org.id))
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn start_is_limited_per_session_and_return_to_is_a_path_on_this_site() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;
    for bad in [
        "",
        "clinic",
        "//evil.example/x",
        "https://evil.example/",
        "/a#frag",
        "/a b",
    ] {
        let res = reauth_start(&env, &b, Via::Bearer, "emergency_access", bad).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{bad:?}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "invalid_return_to");
    }
    // Ten starts an hour for one session (the refused ones above did not count). The count is a
    // fixed clock-hour window, so starting near the end of an hour would put the eleventh start
    // in a fresh window: wait for the next hour first.
    let left = 3600 - chrono::Utc::now().timestamp().rem_euclid(3600);
    if left < 120 {
        tokio::time::sleep(std::time::Duration::from_secs(left as u64 + 1)).await;
    }
    for _ in 0..10 {
        let res = reauth_start(&env, &b, Via::Bearer, "emergency_access", RETURN_TO).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    let res = reauth_start(&env, &b, Via::Bearer, "emergency_access", RETURN_TO).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "reauth_rate_limited");
    // The cookie session has its own budget.
    let res = reauth_start(&env, &b, Via::Cookie, "emergency_access", RETURN_TO).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_is_offered_only_anchored_passkeys_and_steps_up_with_one() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;
    let mut key = link_proof::register_passkey(&env, &b.user).await;
    let start = || async {
        b.sessions
            .call(
                &env.app,
                Via::Bearer,
                Method::POST,
                "/account/step-up/passkey/start",
                None,
            )
            .await
    };

    // Enrolled after the organization turned SSO on (the fixture saved its connection first):
    // its IdP could have enrolled it, so a bound session is not even asked for it.
    let res = start().await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // Enrolled before: anchored, offered, and its answer mints the proof for the organization.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organizations SET enterprise_started_at = NOW() + interval '1 hour' WHERE id = $1",
    )
    .bind(fx.org.id)
    .execute(&pool)
    .await
    .unwrap();
    let res = start().await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let assertion = key
        .authenticator
        .do_authentication(
            webauthn_rs::prelude::Url::parse(link_proof::ORIGIN).unwrap(),
            serde_json::from_value(body["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let res = b
        .sessions
        .call(
            &env.app,
            Via::Bearer,
            Method::POST,
            "/account/step-up",
            Some(json!({
                "purpose": "emergency_access",
                "method": "passkey",
                "challenge_id": body["challenge_id"],
                "credential": serde_json::to_value(&assertion).unwrap(),
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let (purpose, method, org) = proof_row(res.json()["proof_token"].as_str().unwrap()).await;
    assert_eq!(
        (purpose.as_str(), method.as_deref(), org),
        ("emergency_access", Some("passkey"), Some(fx.org.id))
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_consume_route_names_the_organization_of_a_bound_sessions_proof() {
    use axum::http::Request;
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    const SECRET: &str = "test-only-backend-secret-0123456789abcdef";
    let b = bound(&env, &mut fx).await;
    let client =
        crate::test_http::backend_client(treato_auth_core::JwtService::hash_refresh_token(SECRET));
    env.state.storage.clients().upsert(&client).await.unwrap();
    env.state.jwt_service.add_expected_audience(&client.id);
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id=treato-backend&client_secret={SECRET}&scope=internal%3Astep_up"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let machine = res.json()["access_token"].as_str().unwrap().to_string();

    let mint = |sso_org_id: Option<Uuid>| {
        let (state, user, session) = (env.state.clone(), b.user.id, b.sessions.bearer_session);
        async move {
            let proof = format!("spt_{}", Uuid::new_v4());
            state
                .storage
                .step_up_proofs()
                .insert_step_up_proof_with(&treato_storage::NewStepUpProof {
                    token_hash: &treato_auth_core::JwtService::hash_refresh_token(&proof),
                    user_id: user,
                    session_id: session,
                    purpose: "emergency_access",
                    expires_at: Utc::now() + Duration::seconds(300),
                    method: Some("passkey"),
                    sso_org_id,
                    anchor_org_id: None,
                })
                .await
                .unwrap();
            proof
        }
    };
    let consume = |proof: String| {
        let (app, machine, user, session) = (
            env.app.clone(),
            machine.clone(),
            b.user.id,
            b.sessions.bearer_session,
        );
        async move {
            send(
                &app,
                Request::builder()
                    .method(Method::POST)
                    .uri("/internal/step-up/consume")
                    .header(header::AUTHORIZATION, format!("Bearer {machine}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "proof_token": proof,
                            "subject": user,
                            "session_id": session,
                            "purpose": "emergency_access",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
        }
    };
    // A bound session's proof says which organization it is for.
    let proof = mint(Some(fx.org.id)).await;
    let res = consume(proof.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "sso_org_id": fx.org.id }));
    assert_eq!(
        consume(proof).await.status,
        StatusCode::FORBIDDEN,
        "spent once"
    );
    // Any other proof answers as it always did.
    let res = consume(mint(None).await).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_spends_of_one_claim_have_one_winner() {
    let Some((env, mut fx)) = setup().await else {
        return;
    };
    let b = bound(&env, &mut fx).await;
    let started = started(&env, &b, Via::Bearer).await;
    let the_claim = claim_of(&idp_answers(&env, &fx, &started, |_| {}).await);
    let (a, c) = tokio::join!(
        claim(&env, &b, Via::Bearer, &the_claim),
        claim(&env, &b, Via::Bearer, &the_claim),
    );
    let mut statuses = [a.status, c.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::BAD_REQUEST],
        "{} / {}",
        a.text(),
        c.text()
    );
    fx.cleanup(&env).await;
}
