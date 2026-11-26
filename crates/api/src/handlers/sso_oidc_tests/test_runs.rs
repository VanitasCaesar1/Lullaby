//! Test sign-ins of an OIDC connection (enterprise SSO design, Phase B, commit B2), through the
//! real router and the in-process stub IdP.
//!
//! Children of `sso_oidc_tests` for its fixture. A test starts at `POST .../sso/tests`, goes to
//! the IdP, and comes back to the callback, which creates nothing and stores a masked result.
//! The parent's `configure` is the test wrapper that publishes what it saves; these tests use
//! the real one to leave a draft unpublished.

use super::*;

use crate::handlers::sso_capacity::{bucket_of, pending_key};
use crate::handlers::sso_draft::IfMatch;
use crate::handlers::sso_oidc::configure as save_draft;

const RETURN_TO: &str = "/dashboard/organizations";
const SUB: &str = "sub-1001";

/// A client address no other request of this process used.
fn ip() -> String {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("198.19.{}.{}", (n / 250) % 250, n % 250 + 1)
}

fn unconfigured() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        unconfigured: true,
    }
}

/// `POST .../sso/tests` as the bearer `token` from `ip`.
async fn start_test_as(
    env: &Env,
    fx: &Fixture,
    token: &str,
    ip: &str,
    body: Value,
) -> TestResponse {
    let auth = format!("Bearer {token}");
    request_with(
        env,
        Method::POST,
        &format!("/organizations/{}/sso/tests", fx.org.id),
        &[("authorization", &auth), ("x-real-ip", ip)],
        Some(body),
    )
    .await
}

async fn start_test(env: &Env, fx: &Fixture, target: &str) -> TestResponse {
    start_test_as(
        env,
        fx,
        &fx.owner_token,
        &ip(),
        json!({ "target": target, "return_to": RETURN_TO }),
    )
    .await
}

/// A started test: what the IdP leg needs, from the `{redirect}` answer.
fn started_of(env: &Env, res: &TestResponse) -> Started {
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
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
        cookie: bind_cookie_pair(res).expect("the start sets the binding cookie"),
    }
}

/// The IdP answers a test with `edit` applied to the claims it signs.
async fn idp_answers(
    env: &Env,
    fx: &Fixture,
    started: &Started,
    edit: impl FnOnce(&mut Value),
) -> TestResponse {
    let mut value = claims(&started.nonce, SUB, &fx.email("asha.rao"));
    edit(&mut value);
    set_claims(env, value);
    callback_for(env, &fx.slug, started).await
}

/// `303 <return_to>#test=<id>`: the id of the stored result.
fn result_id(res: &TestResponse) -> Uuid {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let loc = location(res);
    let id = loc
        .strip_prefix(&format!("{RETURN_TO}#test="))
        .unwrap_or_else(|| panic!("unexpected redirect {loc}"));
    Uuid::parse_str(id).expect("a result id")
}

async fn results(env: &Env, fx: &Fixture) -> Vec<Value> {
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/tests", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["results"].as_array().unwrap().clone()
}

/// A draft of the fixture's organization at the stub IdP as `idp_client`, left unpublished.
async fn draft_for(env: &Env, fx: &Fixture, idp_client: &str, if_match: IfMatch) -> i64 {
    let res = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        request_for(&env.stub.base, idp_client),
        if_match,
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    res.0["draft"]["version"].as_i64().expect("a draft version")
}

/// Row counts a sign-in would change, for this organization and this tester.
async fn counts(env: &Env, fx: &Fixture) -> Vec<i64> {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let like = format!("%@{}", fx.domain);
    let mut out = Vec::new();
    for (sql, org) in [
        ("SELECT COUNT(*) FROM users WHERE email LIKE $1", false),
        (
            "SELECT COUNT(*) FROM user_credentials WHERE identifier_normalized LIKE $1",
            false,
        ),
        ("SELECT COUNT(*) FROM sessions WHERE sso_org_id = $1", true),
        (
            "SELECT COUNT(*) FROM sso_handoffs h JOIN sessions s ON s.id = h.session_id \
             WHERE s.sso_org_id = $1",
            true,
        ),
        (
            "SELECT COUNT(*) FROM sso_links WHERE organization_id = $1",
            true,
        ),
        (
            "SELECT COUNT(*) FROM sso_link_pending WHERE organization_id = $1",
            true,
        ),
        (
            "SELECT COUNT(*) FROM organization_members WHERE organization_id = $1",
            true,
        ),
    ] {
        let query = sqlx::query_scalar::<_, i64>(sql);
        let n = if org {
            query.bind(fx.org.id).fetch_one(&pool).await.unwrap()
        } else {
            query.bind(&like).fetch_one(&pool).await.unwrap()
        };
        out.push(n);
    }
    let _ = env;
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_test_runs_with_no_live_connection_creates_nothing_and_stores_a_masked_result() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, unconfigured()).await;
    assert!(
        fx.org.sso_config.is_none(),
        "the organization has no live connection"
    );
    let version = draft_for(&env, &fx, &fx.idp_client, IfMatch::Absent).await;
    let before = counts(&env, &fx).await;

    let res = start_test(&env, &fx, "draft").await;
    let started = started_of(&env, &res);
    assert_eq!(started.query["client_id"], fx.idp_client);
    let res = idp_answers(&env, &fx, &started, |c| {
        c["amr"] = json!(["pwd", "mfa"]);
        c["groups"] = json!(["engineers"]);
    })
    .await;
    assert_bind_cookie_cleared(&res);
    let id = result_id(&res);

    // Nothing a sign-in creates exists: no account, session, handoff, link, pending link or seat,
    // and the cookie of a handoff is not set.
    assert_eq!(counts(&env, &fx).await, before);
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    assert!(!res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap_or("").starts_with("lullaby_sso_handoff=")));

    // The stored result names the draft's version and holds only masked things.
    let rows = results(&env, &fx).await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["id"], id.to_string());
    assert_eq!(row["target"], "draft");
    assert_eq!(row["version"], version);
    assert_eq!(row["status"], "verified");
    assert_eq!(row["reason"], Value::Null);
    assert_eq!(row["idp_mfa"], true);
    let result = &row["result"];
    assert_eq!(result["email"], format!("a***@{}", fx.domain));
    assert_eq!(result["idp_mfa"], true);
    assert_eq!(result["verdict"], "would_provision");
    let names: Vec<&str> = result["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in ["email", "groups", "sub"] {
        assert!(names.contains(&expected), "{names:?}");
    }
    let text = row.to_string();
    for leaked in ["asha.rao", SUB, "engineers", "good-code", SECRET] {
        assert!(!text.contains(leaked), "{leaked} in {text}");
    }

    // A test is audited, without any address.
    let events = env
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.TestRun".to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1, "{events:?}");
    let dump = serde_json::to_string(&events).unwrap();
    assert!(!dump.contains("asha"), "{dump}");
    assert_eq!(events[0].metadata.as_ref().unwrap()["status"], "verified");

    // The login state is spent: the same callback again is a refused sign-in, not a second test.
    let again = callback_for(&env, &fx.slug, &started).await;
    assert_ne!(again.status, StatusCode::OK);
    assert!(!location(&again).contains("#test="), "{}", location(&again));
    assert_eq!(results(&env, &fx).await.len(), 1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_test_uses_the_drafts_client_while_a_live_test_uses_the_live_one() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let draft_client = format!("{}-draft", fx.idp_client);
    let version = draft_for(&env, &fx, &draft_client, IfMatch::Absent).await;

    let started = started_of(&env, &start_test(&env, &fx, "draft").await);
    assert_eq!(started.query["client_id"], draft_client);
    result_id(&idp_answers(&env, &fx, &started, |_| {}).await);

    let started = started_of(&env, &start_test(&env, &fx, "live").await);
    assert_eq!(started.query["client_id"], fx.idp_client);
    result_id(&idp_answers(&env, &fx, &started, |_| {}).await);

    let rows = results(&env, &fx).await;
    assert_eq!(rows.len(), 2);
    // Newest first: the live test at the live version (the fixture published its first draft),
    // then the draft one at the draft's version.
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    let live_version = res.json()["version"].as_i64().unwrap();
    assert!(version > live_version);
    assert_eq!(
        (rows[0]["target"].as_str(), rows[0]["version"].as_i64()),
        (Some("live"), Some(live_version))
    );
    assert_eq!(
        (rows[1]["target"].as_str(), rows[1]["version"].as_i64()),
        (Some("draft"), Some(version))
    );

    // `GET .../sso` says when the live version last verified, and the draft that it was tested.
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert!(res.json()["tested_at"].is_string(), "{}", res.text());
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/draft", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert!(
        res.json()["draft"]["tested"]["at"].is_string(),
        "{}",
        res.text()
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_says_what_a_sign_in_would_do_whatever_it_would_decide_about_the_tester() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;

    // An address outside the organization's domains: refused as a sign-in, verified as a test.
    let started = started_of(&env, &start_test(&env, &fx, "live").await);
    set_claims(
        &env,
        claims(&started.nonce, SUB, "someone@elsewhere.example.test"),
    );
    result_id(&callback_for(&env, &fx.slug, &started).await);
    let rows = results(&env, &fx).await;
    assert_eq!(rows[0]["status"], "verified");
    assert_eq!(
        rows[0]["result"]["verdict"],
        "refused:sso_domain_not_allowed"
    );

    // An existing account that is not linked: the person would have to prove it.
    let existing = seed_unlinked_account(&env, &fx).await;
    let started = started_of(&env, &start_test(&env, &fx, "live").await);
    result_id(&idp_answers(&env, &fx, &started, |_| {}).await);
    let rows = results(&env, &fx).await;
    assert_eq!(rows[0]["result"]["verdict"], "would_need_proof");
    // It was not linked and no proof was left behind.
    assert_eq!(
        env.state
            .storage
            .sso_links()
            .list_for_user(existing, None)
            .await
            .unwrap()
            .len(),
        0
    );

    // A linked account signs in.
    let key = idp_key(&env, &fx);
    let mut fx = fx;
    seed_linked_user(&env, &mut fx, &key, "sub-linked", MemberStatus::Active).await;
    let started = started_of(&env, &start_test(&env, &fx, "live").await);
    set_claims(
        &env,
        claims(&started.nonce, "sub-linked", &fx.email("linked")),
    );
    result_id(&callback_for(&env, &fx.slug, &started).await);
    assert_eq!(
        results(&env, &fx).await[0]["result"]["verdict"],
        "would_sign_in"
    );
    fx.cleanup(&env).await;
}

/// An account holding the tester's address, verified, with no SSO link.
async fn seed_unlinked_account(env: &Env, fx: &Fixture) -> Uuid {
    let mut user = User::new(fx.email("asha.rao"), String::new());
    user.status = lullaby_common::UserStatus::Active;
    env.state.storage.users().create(&user).await.unwrap();
    add_email_credential(env, &user, &fx.email("asha.rao"), true).await;
    user.id
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_answer_is_a_failed_result_and_a_changed_draft_is_not_tested() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let v1 = draft_for(&env, &fx, &fx.idp_client, IfMatch::Absent).await;

    // An ID token for another sign-in (a wrong nonce).
    let started = started_of(&env, &start_test(&env, &fx, "draft").await);
    set_claims(&env, claims("not-the-nonce", SUB, &fx.email("asha.rao")));
    result_id(&callback_for(&env, &fx.slug, &started).await);
    let rows = results(&env, &fx).await;
    assert_eq!(rows[0]["status"], "failed");
    assert_eq!(rows[0]["reason"], "nonce_mismatch");
    assert_eq!(rows[0]["idp_mfa"], Value::Null);

    // The IdP refuses: a failed result as well.
    let started = started_of(&env, &start_test(&env, &fx, "draft").await);
    let res = callback_with(
        &env,
        &fx.slug,
        &format!(
            "error=access_denied&state={}",
            urlencoding::encode(&started.state_id)
        ),
        Some(&started.cookie),
    )
    .await;
    result_id(&res);
    assert_eq!(results(&env, &fx).await[0]["reason"], "idp_error");

    // No address in the token.
    let started = started_of(&env, &start_test(&env, &fx, "draft").await);
    let mut value = claims(&started.nonce, SUB, "x@example.test");
    value.as_object_mut().unwrap().remove("email");
    set_claims(&env, value);
    result_id(&callback_for(&env, &fx.slug, &started).await);
    assert_eq!(results(&env, &fx).await[0]["reason"], "email_missing");

    // The draft is saved again between the start and the callback: that version was not tested.
    let started = started_of(&env, &start_test(&env, &fx, "draft").await);
    let v2 = draft_for(&env, &fx, &fx.idp_client, IfMatch::Version(v1)).await;
    assert!(v2 > v1);
    result_id(&idp_answers(&env, &fx, &started, |_| {}).await);
    let rows = results(&env, &fx).await;
    assert_eq!(rows[0]["status"], "failed");
    assert_eq!(rows[0]["reason"], "draft_changed");
    assert_eq!(rows[0]["version"], v1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_callback_is_for_the_browser_that_started_it() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, unconfigured()).await;
    draft_for(&env, &fx, &fx.idp_client, IfMatch::Absent).await;
    let started = started_of(&env, &start_test(&env, &fx, "draft").await);
    set_claims(&env, claims(&started.nonce, SUB, &fx.email("asha.rao")));
    // Another browser, with no cookie: refused as a sign-in is, nothing stored, state spent.
    let res = callback_with_code(&env, &fx.slug, &started.state_id).await;
    assert_ne!(res.status, StatusCode::OK);
    assert!(!location(&res).contains("#test="), "{}", location(&res));
    assert!(results(&env, &fx).await.is_empty());
    let res = callback_for(&env, &fx.slug, &started).await;
    assert!(!location(&res).contains("#test="), "{}", location(&res));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn starting_a_test_takes_an_owner_or_admin_a_known_target_and_a_local_return_page() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let go = |token: String, body: Value| {
        let (env, fx) = (&env, &fx);
        async move { start_test_as(env, fx, &token, &ip(), body).await }
    };
    let ok = json!({ "target": "draft", "return_to": RETURN_TO });

    // No draft, no live connection.
    let res = go(fx.owner_token.clone(), ok.clone()).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = go(
        fx.owner_token.clone(),
        json!({ "target": "live", "return_to": RETURN_TO }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    draft_for(&env, &fx, &fx.idp_client, IfMatch::Absent).await;

    for (body, what) in [
        (
            json!({ "target": "both", "return_to": RETURN_TO }),
            "unknown target",
        ),
        (
            json!({ "target": "draft", "return_to": "//evil.example.test" }),
            "scheme-relative",
        ),
        (
            json!({ "target": "draft", "return_to": "https://evil.example.test" }),
            "absolute",
        ),
        (
            json!({ "target": "draft", "return_to": "/a#b" }),
            "fragment",
        ),
    ] {
        let res = go(fx.owner_token.clone(), body).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{what}: {}",
            res.text()
        );
    }

    let (member, member_token) = user_with_token(&env.state, UserRole::User).await;
    let (outsider, outsider_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    for token in [member_token, outsider_token] {
        let res = go(token.clone(), ok.clone()).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let res = authed(
            &env.app,
            Method::GET,
            &format!("/organizations/{}/sso/tests", fx.org.id),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    }
    let (admin, admin_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            admin.id,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    assert_eq!(go(admin_token, ok).await.status, StatusCode::OK);
    for user in [member.id, outsider.id, admin.id] {
        let _ = env.state.storage.users().delete(user).await;
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_eleventh_admin_start_in_an_hour_is_refused_an_owner_is_not_and_an_address_has_thirty()
{
    let Some(env) = env().await else { return };
    let fx = fixture(&env, unconfigured()).await;
    draft_for(&env, &fx, &fx.idp_client, IfMatch::Absent).await;
    let (admin, admin_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            admin.id,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    let body = json!({ "target": "draft", "return_to": RETURN_TO });
    let addr = ip();

    for n in 1..=10 {
        let res = start_test_as(&env, &fx, &admin_token, &addr, body.clone()).await;
        assert_eq!(res.status, StatusCode::OK, "start {n}: {}", res.text());
    }
    let res = start_test_as(&env, &fx, &admin_token, &addr, body.clone()).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_test_budget");

    // The owner is exempt from that budget (11 counted so far at this address; 30 in all).
    for n in 12..=30 {
        let res = start_test_as(&env, &fx, &fx.owner_token, &addr, body.clone()).await;
        assert_eq!(res.status, StatusCode::OK, "start {n}: {}", res.text());
    }
    // The address limit covers owners as well.
    let res = start_test_as(&env, &fx, &fx.owner_token, &addr, body.clone()).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_test_rate_limited");
    // Another address is not affected.
    let res = start_test_as(&env, &fx, &fx.owner_token, &ip(), body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = env.state.storage.users().delete(admin.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_start_leaves_the_pending_counter_alone_and_works_with_the_launch_gate_off() {
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    test_database_url().expect("a database, as the redis check passed");
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.security.enterprise_sso_enabled = false
    })
    .await;
    let stub = spawn_stub(crate::test_support::stub_idp_key()).await;
    let app = app_for(state.clone()).await;
    let env = Env {
        state,
        app,
        stub,
        _redis: Some(redis),
    };
    let fx = fixture(&env, unconfigured()).await;
    draft_for(&env, &fx, &fx.idp_client, IfMatch::Absent).await;

    let res = start_test(&env, &fx, "draft").await;
    let started = started_of(&env, &res);
    for bucket in [
        bucket_of(Utc::now().timestamp()),
        bucket_of(Utc::now().timestamp()) - 1,
    ] {
        assert_eq!(
            env.state
                .cache
                .get_count(&pending_key(fx.org.id, bucket))
                .await
                .unwrap(),
            None,
            "a test start is not an anonymous start"
        );
    }
    // The gate is closed for sign-ins (a state of the same organization is refused) ...
    let res = request(&env.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    assert_refused(&res, "sso_unavailable");
    // ... and the test still finishes, signing nobody in.
    result_id(&idp_answers(&env, &fx, &started, |_| {}).await);
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    fx.cleanup(&env).await;
}
