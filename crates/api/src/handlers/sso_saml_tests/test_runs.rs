//! Test sign-ins of a SAML connection (enterprise SSO design, Phase B, commit B2): the ACS
//! finishes a test state without creating anything and stores a masked result. Children of
//! `sso_saml_tests` for its fixture and IdP. The organization starts with no live connection
//! (`client_without_redirect`: the fixture then skips its own configure); the replay guard needs
//! a Redis.

use super::*;

const RETURN_TO: &str = "/dashboard/organizations";

fn unconfigured() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        client_without_redirect: true,
        ..OrgOpts::default()
    }
}

/// A draft of the fixture's organization at the test IdP; nothing is published.
async fn save_draft(env: &Env, fx: &Fixture) -> i64 {
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": env.idp.pem,
        })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["draft"]["version"]
        .as_i64()
        .expect("a draft version")
}

/// `POST .../sso/tests`: the RelayState, the AuthnRequest id and the binding cookie.
async fn start_test(env: &Env, fx: &Fixture, target: &str) -> (String, String, String) {
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/tests", fx.org.id),
        &fx.owner_token,
        Some(&json!({ "target": target, "return_to": RETURN_TO })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let cookie = bind_cookie_pair(&res).expect("the start sets the binding cookie");
    let url = reqwest::Url::parse(res.json()["redirect"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("idp.example.test"));
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let relay = pairs["RelayState"].clone();
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&relay)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.test_target.as_deref(), Some(target));
    (relay, row.request_id.unwrap(), cookie)
}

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

async fn counts(fx: &Fixture) -> Vec<i64> {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let like = format!("%@{}", fx.domain);
    let mut out = Vec::new();
    for (sql, by_org) in [
        ("SELECT COUNT(*) FROM users WHERE email LIKE $1", false),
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
        out.push(if by_org {
            query.bind(fx.org.id).fetch_one(&pool).await.unwrap()
        } else {
            query.bind(&like).fetch_one(&pool).await.unwrap()
        });
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_test_runs_with_no_live_connection_creates_nothing_and_stores_a_masked_result() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let version = save_draft(&env, &fx).await;
    let before = counts(&fx).await;

    let (relay, request_id, cookie) = start_test(&env, &fx, "draft").await;
    let mut spec = fx.spec(&request_id);
    spec.attrs.push((
        "http://schemas.microsoft.com/claims/authnmethodsreferences".to_string(),
        "http://schemas.microsoft.com/claims/multipleauthn".to_string(),
    ));
    let res = post_acs_with(
        &env,
        &fx.slug,
        &b64(&sign(&env.idp, &spec)),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    assert_bind_cookie_cleared(&res);
    let id = result_id(&res);

    assert_eq!(
        counts(&fx).await,
        before,
        "nothing a sign-in creates exists"
    );
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());
    assert!(!res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap_or("").starts_with("lullaby_sso_handoff=")));

    let rows = results(&env, &fx).await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["id"], id.to_string());
    assert_eq!(row["target"], "draft");
    assert_eq!(row["version"], version);
    assert_eq!(row["status"], "verified");
    assert_eq!(row["idp_mfa"], true);
    assert_eq!(row["result"]["email"], format!("a***@{}", fx.domain));
    assert_eq!(row["result"]["verdict"], "would_provision");
    let names: Vec<&str> = row["result"]["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        names.contains(&"email") && names.contains(&"displayName"),
        "{names:?}"
    );
    let text = row.to_string();
    for leaked in ["asha.rao", "Asha Rao", "nameid-"] {
        assert!(!text.contains(leaked), "{leaked} in {text}");
    }

    // The RelayState is spent, and a replayed response is not a second test.
    let res = post_acs_with(
        &env,
        &fx.slug,
        &b64(&sign(&env.idp, &spec)),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    assert!(!location(&res).contains("#test="), "{}", location(&res));
    assert_eq!(results(&env, &fx).await.len(), 1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_does_not_verify_is_a_failed_test_and_a_changed_draft_is_not_tested() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let v1 = save_draft(&env, &fx).await;

    // A response for another request.
    let (relay, _request_id, cookie) = start_test(&env, &fx, "draft").await;
    let res = post_acs_with(
        &env,
        &fx.slug,
        &b64(&sign(&env.idp, &fx.spec("_not_this_request"))),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    result_id(&res);
    let rows = results(&env, &fx).await;
    assert_eq!(rows[0]["status"], "failed");
    assert_eq!(rows[0]["reason"], "verification_failed");

    // The draft is saved again between the start and the answer.
    let (relay, request_id, cookie) = start_test(&env, &fx, "draft").await;
    let res = authed_if_match(&env, &fx, v1).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = post_acs_with(
        &env,
        &fx.slug,
        &b64(&sign(&env.idp, &fx.spec(&request_id))),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    result_id(&res);
    let rows = results(&env, &fx).await;
    assert_eq!(rows[0]["status"], "failed");
    assert_eq!(rows[0]["reason"], "draft_changed");
    assert_eq!(rows[0]["version"], v1);
    fx.cleanup(&env).await;
}

/// Save the draft again at `version` (`If-Match`).
async fn authed_if_match(env: &Env, fx: &Fixture, version: i64) -> TestResponse {
    let body = json!({
        "idp_entity_id": IDP_ENTITY,
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_certificate": env.idp.pem,
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/organizations/{}/sso/saml", fx.org.id))
        .header(header::AUTHORIZATION, format!("Bearer {}", fx.owner_token))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::IF_MATCH, format!("\"{version}\""))
        .body(Body::from(body.to_string()))
        .unwrap();
    send(&env.app, req).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_live_test_works_with_the_launch_gate_off_and_signs_nobody_in() {
    let Some(_) = test_database_url() else { return };
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.security.enterprise_sso_enabled = false
    })
    .await;
    let app = app_for(state.clone()).await;
    let off = Env {
        state,
        app,
        idp: new_idp(),
        probe: Arc::new(FakeProbe::default()),
        _redis: Some(redis),
    };
    let fx = fixture(
        &off,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let before = counts(&fx).await;
    // A sign-in cannot start (the gate), a test can.
    let res = request(&off.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    assert_refused(&res, "sso_unavailable");
    let (relay, request_id, cookie) = start_test(&off, &fx, "live").await;
    let res = post_acs_with(
        &off,
        &fx.slug,
        &b64(&sign(&off.idp, &fx.spec(&request_id))),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    result_id(&res);
    let rows = results(&off, &fx).await;
    assert_eq!(
        (rows[0]["target"].as_str(), rows[0]["status"].as_str()),
        (Some("live"), Some("verified"))
    );
    assert_eq!(counts(&fx).await, before);
    fx.cleanup(&off).await;
}
