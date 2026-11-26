//! The connection step of the setup-link portal (enterprise SSO phase D, D7): a link saves, tests
//! and submits a SAML draft through the same cores as the console, with its own budgets, no user
//! columns and no verdict. Children of `sso_saml_tests` for its fixture and IdP.
//!
//! The portal session is made straight in the store (the code flow has its own tests in
//! `setup_portal_tests`); every request goes through the real router with the setup cookie.

use super::*;

use lullaby_core::JwtService;
use lullaby_storage::setup_links::SetupLink;

use crate::handlers::security_alert_tests::{mail_config, mail_stub, Mail};
use crate::handlers::setup_portal_tests::{issue_link, COOKIE};

const CONTACT: &str = "it@vendor.example.invalid";

fn unconfigured() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        client_without_redirect: true,
        ..OrgOpts::default()
    }
}

struct Portal {
    link: SetupLink,
    cookie: String,
}

/// A link with `intents` for the fixture's organization and a live portal session.
async fn portal(env: &Env, fx: &Fixture, intents: &[&str]) -> Portal {
    let (link, _token) = issue_link(&env.state, &fx.org, fx.owner.id, CONTACT, intents).await;
    let cookie = crate::handlers::coded_error::opaque("");
    env.state
        .storage
        .setup_links()
        .create_session(link.id, &JwtService::hash_refresh_token(&cookie))
        .await
        .unwrap();
    Portal { link, cookie }
}

async fn call(
    env: &Env,
    p: &Portal,
    method: Method,
    uri: &str,
    body: Option<Value>,
    if_match: Option<&str>,
) -> TestResponse {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::ORIGIN, TEST_ORIGIN)
        .header("x-real-ip", "49.36.10.30")
        .header(header::USER_AGENT, "link-test/1")
        .header(header::COOKIE, format!("{COOKIE}={}", p.cookie));
    if let Some(v) = if_match {
        b = b.header(header::IF_MATCH, v);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    send(&env.app, b.body(body).unwrap()).await
}

fn manual(env: &Env) -> Value {
    json!({
        "idp_entity_id": IDP_ENTITY,
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_certificate": env.idp.pem,
    })
}

/// The link saves its first draft; returns the draft's version.
async fn link_saves(env: &Env, p: &Portal) -> i64 {
    let res = call(
        env,
        p,
        Method::POST,
        "/setup/sso/saml",
        Some(manual(env)),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["draft"]["version"].as_i64().expect("a version")
}

async fn draft_of(env: &Env, fx: &Fixture) -> Option<lullaby_storage::SsoDraft> {
    env.state.storage.sso_drafts().get(fx.org.id).await.unwrap()
}

async fn events(
    env: &Env,
    fx: &Fixture,
    key: &str,
) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    env.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some(key.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

fn etag(version: i64) -> String {
    format!("\"{version}\"")
}

// ── Drafts ──────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_link_saves_a_draft_and_the_live_connection_does_not_change() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let live_before = serde_json::to_value(
        env.state
            .storage
            .organizations()
            .get_organization(fx.org.id)
            .await
            .unwrap()
            .unwrap()
            .sso_config,
    )
    .unwrap();
    let p = portal(&env, &fx, &["sso"]).await;
    let mut body = manual(&env);
    body["idp_entity_id"] = json!("https://another-idp.example.test/entity");
    let res = call(&env, &p, Method::POST, "/setup/sso/saml", Some(body), None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.headers.contains_key(header::ETAG));
    let live_after = serde_json::to_value(
        env.state
            .storage
            .organizations()
            .get_organization(fx.org.id)
            .await
            .unwrap()
            .unwrap()
            .sso_config,
    )
    .unwrap();
    assert_eq!(live_before, live_after, "nothing a link saves is live");
    assert!(draft_of(&env, &fx).await.is_some());
    // And the state shows the contact the live summary, the draft and where to point the IdP.
    let state = call(&env, &p, Method::GET, "/setup/state", None, None).await;
    let sso = &state.json()["sso"];
    assert!(sso["live"].is_object() && sso["draft"].is_object(), "{sso}");
    assert_eq!(sso["sp"]["saml_acs_url"], fx.acs());
    assert_eq!(sso["sp"]["saml_entity_id"], fx.entity_id());
    // No secret and no certificate body in what the contact reads back.
    assert!(!sso.to_string().contains("BEGIN CERTIFICATE"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_save_and_submit_leave_the_user_columns_null_and_set_via_setup_link() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["status"], "submitted");

    let d = draft_of(&env, &fx).await.expect("the draft");
    assert_eq!(
        (d.created_by, d.updated_by, d.submitted_by),
        (None, None, None),
        "no user column holds a link"
    );
    assert_eq!(d.via_setup_link, Some(p.link.id));

    for (key, via) in [
        ("Organization.Sso.Configured", Some("setup_link")),
        ("Organization.Sso.ChangeSubmitted", None),
    ] {
        let found = events(&env, &fx, key).await;
        assert_eq!(found.len(), 1, "{key}: {found:?}");
        let actor = found[0].actor.as_ref().unwrap();
        assert_eq!(actor.kind.as_str(), "setup_link");
        assert_eq!(actor.id, p.link.id.to_string());
        assert_eq!(actor.name, None);
        assert_eq!(found[0].context.ip.as_deref(), Some("49.36.10.30"), "{key}");
        if let Some(via) = via {
            assert_eq!(found[0].metadata.as_ref().unwrap()["via"], via);
        }
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_a_link_submission_with_no_submitted_by() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/status", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let draft = &res.json()["draft"];
    assert_eq!(draft["status"], "submitted");
    assert!(draft["submitted_by"].is_null(), "{draft}");
    assert_eq!(draft["via_setup_link"], true);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_save_clears_via_setup_link() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    assert!(draft_of(&env, &fx).await.unwrap().via_setup_link.is_some());
    let res = authed_with_if_match(&env, &fx, &etag(v), manual(&env)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let d = draft_of(&env, &fx).await.unwrap();
    assert_eq!(d.via_setup_link, None, "the owner's content is the owner's");
    assert_eq!(d.updated_by, Some(fx.owner.id));
    fx.cleanup(&env).await;
}

async fn authed_with_if_match(
    env: &Env,
    fx: &Fixture,
    if_match: &str,
    body: Value,
) -> TestResponse {
    send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/organizations/{}/sso/saml", fx.org.id))
            .header(header::AUTHORIZATION, format!("Bearer {}", fx.owner_token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::IF_MATCH, if_match)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_if_match_is_412() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    // No version at all: 428. A stale one: 412. The right one: saved.
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(manual(&env)),
        None,
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        res.text()
    );
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(manual(&env)),
        Some(&etag(v + 7)),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        res.text()
    );
    assert_eq!(res.json()["error"], "draft_version_mismatch");
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(manual(&env)),
        Some(&etag(v)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_cannot_discard_a_submitted_draft() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    // An editing draft goes.
    let res = call(
        &env,
        &p,
        Method::DELETE,
        "/setup/sso/draft",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(draft_of(&env, &fx).await.is_none());
    // A submitted one stays for the owners.
    let v = link_saves(&env, &p).await;
    call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    let res = call(
        &env,
        &p,
        Method::DELETE,
        "/setup/sso/draft",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "draft_not_editing");
    assert!(draft_of(&env, &fx).await.is_some());
    fx.cleanup(&env).await;
}

// ── Tests of the draft ──────────────────────────────────────────────────────────

/// Start a test as the link; returns the RelayState, the AuthnRequest id and the binding cookie.
async fn link_starts_test(env: &Env, p: &Portal) -> (String, String, String) {
    let res = call(
        env,
        p,
        Method::POST,
        "/setup/sso/tests",
        Some(json!({})),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let cookie = bind_cookie_pair(&res).expect("the binding cookie");
    let url = reqwest::Url::parse(res.json()["redirect"].as_str().unwrap()).unwrap();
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
    (relay, row.request_id.unwrap(), cookie)
}

/// A whole test as the link: save, start, the IdP answers, the ACS stores the result.
async fn link_runs_a_test(env: &Env, fx: &Fixture, p: &Portal) -> (Uuid, String) {
    link_saves(env, p).await;
    let (relay, request_id, cookie) = link_starts_test(env, p).await;
    let state_row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&relay)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state_row.test_actor_id, None);
    assert_eq!(state_row.test_setup_link_id, Some(p.link.id));
    let spec = fx.spec(&request_id);
    let res = post_acs_with(
        env,
        &fx.slug,
        &b64(&sign(&env.idp, &spec)),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let loc = location(&res);
    let id = loc
        .strip_prefix("/org-setup/test#test=")
        .unwrap_or_else(|| panic!("unexpected redirect {loc}"));
    (Uuid::parse_str(id).unwrap(), relay)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_started_by_a_link_audits_as_setup_link() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    link_runs_a_test(&env, &fx, &p).await;
    let found = events(&env, &fx, "Organization.Sso.TestRun").await;
    assert_eq!(found.len(), 1, "{found:?}");
    let actor = found[0].actor.as_ref().expect("an actor");
    assert_eq!(actor.kind.as_str(), "setup_link");
    assert_eq!(actor.id, p.link.id.to_string());
    assert_eq!(actor.name, None);
    assert_eq!(found[0].metadata.as_ref().unwrap()["via"], "setup_link");
    assert_eq!(found[0].metadata.as_ref().unwrap()["status"], "verified");
    // Not the nil user the old path would have named.
    assert_ne!(actor.id, Uuid::nil().to_string());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_test_stores_no_user_id_in_the_login_state_or_the_result() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    // `link_runs_a_test` asserts the login state; the result is read here.
    let (id, _) = link_runs_a_test(&env, &fx, &p).await;
    let rows = env
        .state
        .storage
        .sso_tests()
        .list_for_link(fx.org.id, p.link.id, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id);
    assert_eq!(
        (rows[0].actor_id, rows[0].setup_link_id),
        (None, Some(p.link.id))
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contact_sees_no_verdict_in_a_test_result() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let (id, _) = link_runs_a_test(&env, &fx, &p).await;

    let listed = call(&env, &p, Method::GET, "/setup/sso/tests", None, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let state = call(&env, &p, Method::GET, "/setup/state", None, None).await;
    for row in [
        listed.json()["results"][0].clone(),
        state.json()["sso"]["tests"][0].clone(),
    ] {
        assert_eq!(row["id"], id.to_string());
        assert_eq!(row["status"], "verified");
        assert_eq!(row["email"], format!("a***@{}", fx.domain));
        assert!(row["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "email"));
        assert!(
            row.get("verdict").is_none() && row.get("result").is_none(),
            "{row}"
        );
        assert!(!row.to_string().contains("would_"), "{row}");
        assert!(!row.to_string().contains("asha.rao"), "{row}");
    }
    // The owners keep the full result.
    let owner = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/tests", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(
        owner.json()["results"][0]["result"]["verdict"],
        "would_provision"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_lists_only_tests_this_link_started() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    // An owner's result and another link's result exist for the organization.
    for (actor, link) in [(Some(fx.owner.id), None), (None, Some(Uuid::new_v4()))] {
        env.state
            .storage
            .sso_tests()
            .insert(&lullaby_storage::NewSsoTestResult {
                organization_id: fx.org.id,
                target: "draft".into(),
                version: 1,
                actor_id: actor,
                setup_link_id: link,
                verified: true,
                reason: None,
                idp_mfa: Some(false),
                result: json!({ "email": "o***@x.example", "attributes": [], "verdict": "would_sign_in" }),
            })
            .await
            .unwrap();
    }
    let (id, _) = link_runs_a_test(&env, &fx, &p).await;
    let state = call(&env, &p, Method::GET, "/setup/state", None, None).await;
    let tests = state.json()["sso"]["tests"].as_array().unwrap().clone();
    assert_eq!(tests.len(), 1, "{tests:?}");
    assert_eq!(tests[0]["id"], id.to_string());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_of_live_is_refused_for_a_link() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/tests",
        Some(json!({ "target": "live" })),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "setup_link_test_draft_only");
    // Nothing was started.
    let states: i64 = {
        let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap();
        sqlx::query_scalar("SELECT COUNT(*) FROM sso_login_states WHERE organization_id = $1")
            .bind(fx.org.id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(states, 0);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_eleventh_test_start_of_a_link_in_an_hour_is_429() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    link_saves(&env, &p).await;
    for n in 0..10 {
        let res = call(
            &env,
            &p,
            Method::POST,
            "/setup/sso/tests",
            Some(json!({})),
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "start {n}: {}", res.text());
    }
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/tests",
        Some(json!({})),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_test_budget");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_links_tests_never_consume_the_organizations_budget() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    link_saves(&env, &p).await;
    // An admin who is not an owner has the organization's budget: 10 starts an hour.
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
    // The link spends all ten of its own first.
    for _ in 0..10 {
        let res = call(
            &env,
            &p,
            Method::POST,
            "/setup/sso/tests",
            Some(json!({})),
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    // The admin still has every one of theirs, and then their own limit, not the link's.
    let start = || async {
        let body = json!({ "target": "draft", "return_to": "/dashboard/organizations" });
        let uri = format!("/organizations/{}/sso/tests", fx.org.id);
        authed(&env.app, Method::POST, &uri, &admin_token, Some(&body)).await
    };
    for n in 0..10 {
        let res = start().await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "admin start {n}: {}",
            res.text()
        );
    }
    assert_eq!(start().await.status, StatusCode::TOO_MANY_REQUESTS);
    let _ = env.state.storage.users().delete(admin.id).await;
    fx.cleanup(&env).await;
}

// ── Budgets of a link ───────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_link_fetches_idp_metadata_once_per_thirty_seconds_and_100_a_day() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let by_url = || json!({ "metadata_url": "http://idp.example.test/metadata" });
    // The first fetch is attempted (the URL is refused before the network), and claims the budget.
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(by_url()),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(
        res.json()["error"]
            .as_str()
            .unwrap()
            .contains("metadata URL is not allowed"),
        "{}",
        res.text()
    );
    // The second, a moment later, is refused before any fetch.
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(by_url()),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(
        res.json()["error"],
        "This was fetched a moment ago; wait 30 seconds and try again"
    );
    // The key is the link's: the organization's own refresh key is untouched.
    assert!(env
        .state
        .cache
        .get(&format!("sso_refresh:saml:{}", fx.org.id))
        .await
        .unwrap()
        .is_none());
    // Manual and XML settings fetch nothing, so they are never metered.
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(manual(&env)),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A hundred fetches in a day is the ceiling, 30 seconds apart or not.
    env.state
        .cache
        .delete(&format!("sso_refresh:saml:link:{}", p.link.id))
        .await
        .unwrap();
    env.state
        .cache
        .set(
            &crate::handlers::sso::link_fetch_day_key(p.link.id),
            "100",
            86_400,
        )
        .await
        .unwrap();
    let v = draft_of(&env, &fx).await.unwrap().version;
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml",
        Some(by_url()),
        Some(&etag(v)),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "setup_fetch_daily_limit");
    // The metadata refresh is metered the same way (an unfetchable stored URL).
    fx.cleanup(&env).await;
}

// ── The owners' mail ────────────────────────────────────────────────────────────

/// An environment whose mail goes to a stub, and a fixture whose owner has a mailable address.
async fn mail_env() -> Option<(Env, Fixture, Mail)> {
    test_database_url()?;
    let (base, mail) = mail_stub().await;
    let redis = test_redis().await?;
    let mut state = crate::test_support::test_state_with_cache(redis.cache.clone(), move |c| {
        mail_config(base)(c);
        c.security.detect_suspicious_logins = true;
    })
    .await;
    let probe = Arc::new(FakeProbe::default());
    state.domain_probe = probe.clone();
    let app = app_for(state.clone()).await;
    let env = Env {
        state,
        app,
        probe,
        idp: new_idp(),
        _redis: Some(redis),
    };
    let fx = fixture(&env, unconfigured()).await;
    let mut owner = fx.owner.clone();
    owner.email = format!("owner-{}@outside.example.invalid", Uuid::new_v4().simple());
    owner.email_verified = true;
    env.state.storage.users().update(&owner).await.unwrap();
    let fx = Fixture { owner, ..fx };
    Some((env, fx, mail))
}

#[tokio::test(flavor = "multi_thread")]
async fn submit_mails_owners_with_the_setup_link_label() {
    let Some((env, fx, mail)) = mail_env().await else {
        return;
    };
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(res.json()["owners_mailed"], true);
    assert_eq!(mail.wait_for(&fx.owner.email, 1).await, 1);
    let sent = &mail.to(&fx.owner.email)[0];
    for part in ["html", "text"] {
        let text = sent[part].as_str().unwrap_or_default();
        assert!(text.contains("setup link"), "{part}: {text}");
    }
    // The label says "a setup link", not who: no contact address in the owners' mail.
    assert!(!sent.to_string().contains(CONTACT));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resubmit_inside_ten_minutes_mails_no_owner_again() {
    let Some((env, fx, mail)) = mail_env().await else {
        return;
    };
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    let first = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(first.json()["owners_mailed"], true);
    assert_eq!(mail.wait_for(&fx.owner.email, 1).await, 1);
    // Submitting the same version again still succeeds, and mails nobody.
    let again = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(again.json()["owners_mailed"], false);
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    assert_eq!(mail.to(&fx.owner.email).len(), 1, "one mail in the window");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_submit_does_not_use_up_the_owners_mail() {
    let Some((env, fx, mail)) = mail_env().await else {
        return;
    };
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    // A submit that names a stale version fails and mails nobody ...
    let stale = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v + 7)),
    )
    .await;
    assert_ne!(stale.status, StatusCode::OK, "{}", stale.text());
    // ... and does not take the ten-minute slot: the submit that works still tells the owners.
    let ok = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(v)),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["owners_mailed"], true);
    assert_eq!(mail.wait_for(&fx.owner.email, 1).await, 1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_submit_that_fails_does_not_take_the_owners_mail_slot() {
    use crate::handlers::sso_draft::{submit, Actor, OwnerMail};
    let Some((env, fx, mail)) = mail_env().await else {
        return;
    };
    let p = portal(&env, &fx, &["sso"]).await;
    let v = link_saves(&env, &p).await;
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let once = || OwnerMail::OncePer {
        key: format!("setup_submit_mail:{}", p.link.id),
        secs: 600,
    };
    // A submit that goes wrong after the version was read (the draft moved) mails nobody ...
    let failed = submit(&env.state, &org, Actor::SetupLink(p.link.id), v + 7, once()).await;
    assert!(failed.is_err());
    // ... and leaves the slot: the submit that works still tells the owners.
    let (_, mailed) = submit(&env.state, &org, Actor::SetupLink(p.link.id), v, once())
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert!(
        mailed,
        "the owners are mailed by the first submit that works"
    );
    assert_eq!(mail.wait_for(&fx.owner.email, 1).await, 1);
    // And the slot is then taken.
    let (_, again) = submit(&env.state, &org, Actor::SetupLink(p.link.id), v, once())
        .await
        .unwrap();
    assert!(!again);
    fx.cleanup(&env).await;
}

// ── What a link cannot reach ────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_link_cannot_call_approve_remove_carry_or_policy() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let p = portal(&env, &fx, &["domain", "sso"]).await;
    let org = fx.org.id;
    let domain = Uuid::new_v4();
    for (method, uri) in [
        (
            Method::POST,
            format!("/organizations/{org}/sso/draft/approve"),
        ),
        (Method::DELETE, format!("/organizations/{org}/sso")),
        (
            Method::POST,
            format!("/organizations/{org}/sso/key-change/carry-over"),
        ),
        (Method::PUT, format!("/organizations/{org}/policy")),
        (Method::GET, format!("/organizations/{org}/policy")),
        (
            Method::POST,
            format!("/organizations/{org}/domains/{domain}/approve"),
        ),
        (
            Method::DELETE,
            format!("/organizations/{org}/domains/{domain}"),
        ),
        (Method::GET, format!("/organizations/{org}/members")),
        (Method::GET, format!("/organizations/{org}/sso/draft")),
        (Method::POST, format!("/organizations/{org}/sso/saml")),
        (Method::POST, format!("/organizations/{org}/setup-link")),
    ] {
        // The setup cookie, a body where one is expected, and an Origin: every one is refused
        // because no other route reads the portal's cookie.
        let res = call(
            &env,
            &p,
            method.clone(),
            &uri,
            Some(json!({})),
            Some("\"1\""),
        )
        .await;
        assert!(
            [
                StatusCode::UNAUTHORIZED,
                StatusCode::NOT_FOUND,
                StatusCode::METHOD_NOT_ALLOWED
            ]
            .contains(&res.status),
            "{method} {uri} answered {}: {}",
            res.status,
            res.text()
        );
        assert_ne!(res.status, StatusCode::OK);
    }
    // And no portal route exists for any of them.
    for (method, uri) in [
        (Method::POST, "/setup/sso/draft/approve"),
        (Method::DELETE, "/setup/sso"),
        (Method::POST, "/setup/sso/key-change/carry-over"),
        (Method::PUT, "/setup/policy"),
        (Method::POST, "/setup/domains/x/approve"),
        (Method::POST, "/setup/members"),
    ] {
        let res = call(&env, &p, method.clone(), uri, Some(json!({})), None).await;
        assert!(
            [StatusCode::NOT_FOUND, StatusCode::METHOD_NOT_ALLOWED].contains(&res.status),
            "{method} {uri} answered {}",
            res.status
        );
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_oidc_routes_reach_the_same_cores_under_the_links_budget() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    // Nothing to refresh before OIDC is configured (no fetch, so no budget spent).
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/oidc/refresh",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // An issuer that cannot be reached: discovery fails, the budget is spent, nothing is saved.
    let body = json!({
        "issuer": "https://idp-nowhere.example.invalid",
        "client_id": "lullaby",
        "client_secret": "s3cret-value",
    });
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/oidc",
        Some(body.clone()),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(draft_of(&env, &fx).await.is_none());
    let res = call(&env, &p, Method::POST, "/setup/sso/oidc", Some(body), None).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    // The secret never comes back, and nothing about the refusal names it.
    assert!(!res.text().contains("s3cret-value"));
    fx.cleanup(&env).await;
}

// ── End to end (D12) ────────────────────────────────────────────────────────────

/// The owner's request with an anchored proof of `purpose` for this organization.
async fn owner_call(
    env: &Env,
    fx: &Fixture,
    method: Method,
    uri: &str,
    body: Option<Value>,
    purpose: &str,
    if_match: Option<&str>,
) -> TestResponse {
    let (token, session) =
        crate::middleware::suspension_tests::session_token(&env.state, &fx.owner).await;
    let proof = crate::test_support::mint_step_up_proof(
        &env.state,
        fx.owner.id,
        session,
        purpose,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-lullaby-step-up", proof);
    if let Some(v) = if_match {
        b = b.header(header::IF_MATCH, v);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    send(&env.app, b.body(body).unwrap()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_setup_runs_end_to_end_in_process() {
    let Some((env, fx, mail)) = mail_env().await else {
        return;
    };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());

    // 1. An owner invites the IT contact (anchored proof, mail after commit).
    let issued = owner_call(
        &env,
        &fx,
        Method::POST,
        &format!("/organizations/{}/setup-link", fx.org.id),
        Some(json!({ "contact_email": contact, "intents": ["domain", "sso"] })),
        "setup_link_manage",
        None,
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.text());
    assert_eq!(mail.wait_for(&contact, 1).await, 1);
    let invite = mail.to(&contact).remove(0);
    let text = invite["text"].as_str().unwrap();
    let at = text.find("#t=").expect("the link is in the mail") + 3;
    let token = text[at..].split_whitespace().next().unwrap().to_string();

    // 2. They open it, ask for a code, and type it.
    let post = |uri: &'static str, body: Value, cookie: Option<String>| {
        let env = &env;
        async move {
            let mut b = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::ORIGIN, TEST_ORIGIN)
                .header("x-real-ip", "49.36.10.50")
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(c) = cookie {
                b = b.header(header::COOKIE, format!("{COOKIE}={c}"));
            }
            send(&env.app, b.body(Body::from(body.to_string())).unwrap()).await
        }
    };
    let opened = post("/setup/open", json!({ "token": token }), None).await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.text());
    assert_eq!(mail.wait_for(&contact, 2).await, 2);
    let code_mail = mail.to(&contact).pop().unwrap();
    let code = crate::handlers::setup_portal_tests::six_digits(code_mail["text"].as_str().unwrap())
        .unwrap();
    let verified = post(
        "/setup/verify",
        json!({ "token": token, "request_id": opened.json()["request_id"], "code": code }),
        None,
    )
    .await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());
    assert_eq!(verified.json()["org"]["name"], fx.org.name);
    let cookie =
        crate::handlers::setup_portal_tests::cookie_secret(&verified).expect("the portal cookie");
    let p = Portal {
        link: env
            .state
            .storage
            .setup_links()
            .active_for_org(fx.org.id)
            .await
            .unwrap()
            .unwrap(),
        cookie,
    };

    // 3. A domain, with the stub probe, then the connection from the in-process IdP.
    let domain = format!("e2e-{}.example.invalid", fx.slug);
    let added = call(
        &env,
        &p,
        Method::POST,
        "/setup/domains",
        Some(json!({ "domain": domain })),
        None,
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text());
    let (row_id, row_token) = (
        added.json()["id"].as_str().unwrap().to_string(),
        added.json()["verification_token"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    env.probe.set_txt(
        &format!("_lullaby-verification.{domain}"),
        Ok(vec![row_token]),
    );
    let v = call(
        &env,
        &p,
        Method::POST,
        &format!("/setup/domains/{row_id}/verify"),
        None,
        None,
    )
    .await;
    assert_eq!(v.json()["verified"], true, "{}", v.text());

    let (_, _) = link_runs_a_test(&env, &fx, &p).await;
    let version = draft_of(&env, &fx).await.unwrap().version;
    let sub = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/draft/submit",
        None,
        Some(&etag(version)),
    )
    .await;
    assert_eq!(sub.status, StatusCode::OK, "{}", sub.text());
    // The owners were mailed the request, labelled as a setup link's.
    assert!(mail.wait_for(&fx.owner.email, 1).await >= 1);
    assert!(
        mail.to(&fx.owner.email)
            .iter()
            .any(|m| m["text"].as_str().is_some_and(|t| t.contains("setup link"))),
        "the owner is told it came through a setup link"
    );

    // 4. Nothing is live yet. An owner approves the domain and the connection with anchored proofs.
    assert!(env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .sso_config
        .is_none());
    let approved_domain = owner_call(
        &env,
        &fx,
        Method::POST,
        &format!("/organizations/{}/domains/{row_id}/approve", fx.org.id),
        None,
        "sso_domain_approve",
        None,
    )
    .await;
    assert_eq!(
        approved_domain.status,
        StatusCode::OK,
        "{}",
        approved_domain.text()
    );
    let approved = owner_call(
        &env,
        &fx,
        Method::POST,
        &format!("/organizations/{}/sso/draft/approve", fx.org.id),
        None,
        "sso_config_approve",
        Some(&etag(version)),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text());

    // 5. The connection is live, and the link's session still reads it.
    let live = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(live.sso_config.is_some(), "approved by an owner, so live");
    let state = call(&env, &p, Method::GET, "/setup/state", None, None).await;
    assert_eq!(state.status, StatusCode::OK, "{}", state.text());
    assert!(state.json()["sso"]["live"].is_object());
    assert!(state.json()["sso"]["draft"].is_null());
    let listed = state.json()["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == row_id)
        .cloned()
        .unwrap();
    assert_eq!(listed["approved"], true);
    // Nothing the contact did named a person: every row it wrote is the link's.
    for key in [
        "Organization.Domain.Added",
        "Organization.Domain.Verified",
        "Organization.Sso.Configured",
        "Organization.Sso.TestRun",
        "Organization.Sso.ChangeSubmitted",
    ] {
        let rows = events(&env, &fx, key).await;
        assert!(!rows.is_empty(), "{key}");
        for row in rows {
            assert_eq!(
                row.actor.as_ref().unwrap().kind.as_str(),
                "setup_link",
                "{key}"
            );
            assert!(
                !format!("{row:?}").contains(&contact),
                "{key} names the contact"
            );
        }
    }

    // 6. The contact finishes: the link ends and the owners are told.
    let done = call(&env, &p, Method::POST, "/setup/complete", None, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(
        call(&env, &p, Method::GET, "/setup/state", None, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let link = env
        .state
        .storage
        .setup_links()
        .get(p.link.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(link.revoked_reason.as_deref(), Some("completed"));
    fx.cleanup(&env).await;
}

// ── The SP key (phase C, C3) ─────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_link_prepares_the_sp_key_and_no_user_id_is_written_for_it() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["sso"]).await;
    let state = call(&env, &p, Method::GET, "/setup/state", None, None).await;
    assert_eq!(
        state.json()["sso"]["sp"]["saml_sp_key"]["status"],
        "none",
        "{}",
        state.text()
    );
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml/prepare",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["created"], true);
    assert_eq!(res.json()["sp_key"]["status"], "ready");
    assert!(!res.text().contains("PRIVATE") && !res.text().contains("v1."));
    // Again: the same key.
    let again = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml/prepare",
        None,
        None,
    )
    .await;
    assert_eq!(again.json()["created"], false);
    // The row belongs to the organization, was created by nobody (a link id is never a user id),
    // and the audit event names the link as the way in.
    let rows = env
        .state
        .storage
        .saml_sp_keys()
        .list_for_org(fx.org.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].created_by, None);
    let created = events(&env, &fx, "Organization.Sso.SpKeyCreated").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        created[0].metadata.as_ref().map(|m| m["via"].clone()),
        Some(json!("setup_link"))
    );
    // The wizard's state now shows the fingerprint, and the public metadata the certificate.
    let state = call(&env, &p, Method::GET, "/setup/state", None, None).await;
    assert_eq!(
        state.json()["sso"]["sp"]["saml_sp_key"]["certificate_sha256"],
        res.json()["sp_key"]["certificate_sha256"]
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_without_the_sso_intent_cannot_prepare_a_key() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let p = portal(&env, &fx, &["domain"]).await;
    let res = call(
        &env,
        &p,
        Method::POST,
        "/setup/sso/saml/prepare",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(
        env.state
            .storage
            .saml_sp_keys()
            .count_for_org(fx.org.id)
            .await
            .unwrap(),
        0
    );
    fx.cleanup(&env).await;
}
