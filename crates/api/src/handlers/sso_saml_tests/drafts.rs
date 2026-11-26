//! SSO connection drafts through the SAML routes (enterprise SSO design, Phase B, commit B1):
//! configure and refresh write a draft, the live connection changes only on approval, `If-Match`
//! guards every later write, and the slug is locked while a draft exists. Children of
//! `sso_saml_tests` for its fixture and IdP. The organization starts unconfigured
//! (`client_without_redirect`: the fixture then skips its own configure).

use super::*;

use axum::body::Body;
use axum::http::Request;

use crate::middleware::suspension_tests::session_token;

fn unconfigured() -> OrgOpts {
    OrgOpts {
        client_without_redirect: true,
        ..OrgOpts::default()
    }
}

/// A request as `token` with an optional JSON body and `If-Match`.
async fn call(
    env: &Env,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<&Value>,
    if_match: Option<&str>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(v) = if_match {
        builder = builder.header(header::IF_MATCH, v);
    }
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    send(&env.app, builder.body(body).expect("valid request")).await
}

/// A proof of `sso_config_approve` for `session`, as an anchored passkey or app mints it.
async fn approval_proof(env: &Env, fx: &Fixture, session: Uuid) -> String {
    crate::test_support::mint_step_up_proof(
        &env.state,
        fx.owner.id,
        session,
        "sso_config_approve",
        Some("totp"),
        Some(fx.org.id),
    )
    .await
}

/// Submit the draft at `version` and approve it as the organization's owner (B3a): the owner's
/// session gets an anchored proof, as `complete_step_up` would mint it.
async fn approve(env: &Env, fx: &Fixture, version: i64) -> TestResponse {
    let submitted = call(
        env,
        &fx.owner_token,
        Method::POST,
        &sso_uri(fx, "/draft/submit"),
        None,
        Some(&format!("\"{version}\"")),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text());
    let (token, session) = session_token(&env.state, &fx.owner).await;
    let proof = approval_proof(env, fx, session).await;
    send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(sso_uri(fx, "/draft/approve"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::IF_MATCH, format!("\"{version}\""))
            .header("x-lullaby-step-up", proof)
            .body(Body::empty())
            .expect("valid request"),
    )
    .await
}

fn settings(env: &Env, idp_entity: &str) -> Value {
    json!({
        "idp_entity_id": idp_entity,
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_certificate": env.idp.pem,
    })
}

fn sso_uri(fx: &Fixture, tail: &str) -> String {
    format!("/organizations/{}/sso{tail}", fx.org.id)
}

async fn save(env: &Env, fx: &Fixture, idp_entity: &str, if_match: Option<&str>) -> TestResponse {
    call(
        env,
        &fx.owner_token,
        Method::POST,
        &sso_uri(fx, "/saml"),
        Some(&settings(env, idp_entity)),
        if_match,
    )
    .await
}

fn version_of(res: &TestResponse) -> i64 {
    res.json()["draft"]["version"]
        .as_i64()
        .expect("a draft version")
}

fn etag_of(res: &TestResponse) -> String {
    res.headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("an ETag")
        .to_string()
}

async fn live_idp(env: &Env, fx: &Fixture) -> Option<String> {
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    match org.sso_config {
        Some(lullaby_common::SsoConfig::Saml(c)) => Some(c.idp_entity_id),
        Some(other) => panic!("{other:?}"),
        None => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_writes_a_draft_and_the_live_connection_changes_only_on_approval() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;

    // The first write needs no `If-Match`; the answer carries the draft and its ETag.
    let res = save(&env, &fx, "https://idp.example.test/one", None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let v1 = version_of(&res);
    assert_eq!(etag_of(&res), format!("\"{v1}\""));
    assert_eq!(live_idp(&env, &fx).await, None, "nothing is live yet");
    // A sign-in cannot start against a connection that is only a draft.
    let res = request(&env.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    assert_ne!(res.status, StatusCode::OK);
    assert!(
        !location(&res).contains("idp.example.test"),
        "{}",
        location(&res)
    );

    // Submit and approve: the draft is live, at its version, and gone.
    let res = approve(&env, &fx, v1).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["version"], v1);
    assert_eq!(
        live_idp(&env, &fx).await.as_deref(),
        Some("https://idp.example.test/one")
    );
    let res = call(
        &env,
        &fx.owner_token,
        Method::GET,
        &sso_uri(&fx, "/draft"),
        None,
        None,
    )
    .await;
    assert_eq!(res.json()["draft"], Value::Null);
    let res = call(
        &env,
        &fx.owner_token,
        Method::GET,
        &sso_uri(&fx, ""),
        None,
        None,
    )
    .await;
    assert_eq!(res.json()["version"], v1);
    assert!(res.json()["approved_at"].is_string(), "{}", res.text());
    assert_eq!(res.json()["draft"], Value::Null);

    // A change is a draft again: a sign-in still uses the old config until it is approved.
    let res = save(&env, &fx, "https://idp.example.test/two", None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let v2 = version_of(&res);
    assert!(v2 > v1);
    assert_eq!(
        live_idp(&env, &fx).await.as_deref(),
        Some("https://idp.example.test/one")
    );
    let res = call(
        &env,
        &fx.owner_token,
        Method::GET,
        &sso_uri(&fx, ""),
        None,
        None,
    )
    .await;
    assert_eq!(res.json()["idp_entity_id"], "https://idp.example.test/one");
    assert_eq!(res.json()["draft"]["version"], v2);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_write_needs_if_match_and_a_stale_one_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let v1 = version_of(&save(&env, &fx, "https://idp.example.test/one", None).await);

    let res = save(&env, &fx, "https://idp.example.test/two", None).await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        res.text()
    );
    assert_eq!(res.json()["error"], "draft_version_required");
    for stale in [
        format!("\"{}\"", v1 + 1),
        "*".to_string(),
        "\"abc\"".to_string(),
    ] {
        let res = save(&env, &fx, "https://idp.example.test/two", Some(&stale)).await;
        assert_eq!(
            res.status,
            StatusCode::PRECONDITION_FAILED,
            "{stale}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "draft_version_mismatch");
    }
    let res = save(
        &env,
        &fx,
        "https://idp.example.test/two",
        Some(&format!("\"{v1}\"")),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let v2 = version_of(&res);
    assert!(v2 > v1);

    // The draft reads back with the settings, the diff against nothing and the new ETag.
    let res = call(
        &env,
        &fx.owner_token,
        Method::GET,
        &sso_uri(&fx, "/draft"),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(etag_of(&res), format!("\"{v2}\""));
    let draft = &res.json()["draft"];
    assert_eq!(draft["version"], v2);
    assert_eq!(
        draft["config"]["idp_entity_id"],
        "https://idp.example.test/two"
    );
    assert!(draft["diff"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["field"] == "idp_entity_id"));

    // Approving a version that is not the draft's, or with none, does nothing.
    let res = call(
        &env,
        &fx.owner_token,
        Method::POST,
        &sso_uri(&fx, "/draft/approve"),
        None,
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
        &fx.owner_token,
        Method::POST,
        &sso_uri(&fx, "/draft/approve"),
        None,
        Some(&format!("\"{v1}\"")),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "draft_changed");
    assert_eq!(live_idp(&env, &fx).await, None);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rename_and_an_approval_lose_neither_the_name_nor_the_new_config() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let v1 = version_of(&save(&env, &fx, "https://idp.example.test/one", None).await);
    let uri = format!("/organizations/{}", fx.org.id);
    let renamed = format!("{} renamed", fx.org.name);
    let res = call(
        &env,
        &fx.owner_token,
        Method::PUT,
        &uri,
        Some(&json!({ "name": renamed })),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = approve(&env, &fx, v1).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.name, renamed);
    assert!(org.sso_config.is_some());
    // And the other way round: a rename after the approval leaves the connection.
    let res = call(
        &env,
        &fx.owner_token,
        Method::PUT,
        &uri,
        Some(&json!({ "name": "Renamed again" })),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        live_idp(&env, &fx).await.as_deref(),
        Some("https://idp.example.test/one")
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_locks_the_slug_and_the_first_write_starts_the_enterprise_clock() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let store = env.state.storage.organizations();
    assert!(store
        .enterprise_started_at(fx.org.id)
        .await
        .unwrap()
        .is_none());
    let uri = format!("/organizations/{}", fx.org.id);
    let free = format!("{}-b", fx.slug);
    // Without a draft the slug changes (the organization has no connection either).
    let res = call(
        &env,
        &fx.owner_token,
        Method::PUT,
        &uri,
        Some(&json!({ "slug": free })),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let slug = free;

    let res = call(
        &env,
        &fx.owner_token,
        Method::POST,
        &sso_uri(&fx, "/saml"),
        Some(&settings(&env, "https://idp.example.test/one")),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(store
        .enterprise_started_at(fx.org.id)
        .await
        .unwrap()
        .is_some());
    // The SAML entity id is built from the slug: it is the new one.
    assert!(
        res.json()["entity_id"].as_str().unwrap().contains(&slug),
        "{}",
        res.text()
    );

    let res = call(
        &env,
        &fx.owner_token,
        Method::PUT,
        &uri,
        Some(&json!({ "slug": format!("{slug}-c") })),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    // The legacy body of this route carries the text, not the code.
    assert!(
        res.text()
            .contains("Remove single sign-on before changing the slug"),
        "{}",
        res.text()
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn discard_and_removal_take_the_draft_and_removal_takes_the_connection() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let v1 = version_of(&save(&env, &fx, "https://idp.example.test/one", None).await);
    let draft_uri = sso_uri(&fx, "/draft");

    let res = call(
        &env,
        &fx.owner_token,
        Method::DELETE,
        &draft_uri,
        None,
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
        &fx.owner_token,
        Method::DELETE,
        &draft_uri,
        None,
        Some(&format!("\"{}\"", v1 + 1)),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        res.text()
    );
    let res = call(
        &env,
        &fx.owner_token,
        Method::DELETE,
        &draft_uri,
        None,
        Some(&format!("\"{v1}\"")),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = call(
        &env,
        &fx.owner_token,
        Method::DELETE,
        &draft_uri,
        None,
        Some(&format!("\"{v1}\"")),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_FAILED,
        "no draft, a version named: {}",
        res.text()
    );

    // Publish one, then remove the connection while another draft waits: both go.
    let v2 = version_of(&save(&env, &fx, "https://idp.example.test/two", None).await);
    assert!(v2 > v1, "a discarded version does not come back");
    let res = approve(&env, &fx, v2).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let v3 = version_of(&save(&env, &fx, "https://idp.example.test/three", None).await);
    let (token, session) = session_token(&env.state, &fx.owner).await;
    let proof = approval_proof(&env, &fx, session).await;
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::DELETE)
            .uri(sso_uri(&fx, ""))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-lullaby-step-up", proof)
            .body(Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(live_idp(&env, &fx).await, None);
    let res = call(&env, &fx.owner_token, Method::GET, &draft_uri, None, None).await;
    assert_eq!(res.json()["draft"], Value::Null);
    let v4 = version_of(&save(&env, &fx, "https://idp.example.test/four", None).await);
    assert!(v4 > v3);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_reads_the_connection_but_never_a_draft_and_cannot_write() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let v1 = version_of(&save(&env, &fx, "https://idp.example.test/one", None).await);
    approve(&env, &fx, v1).await;
    save(&env, &fx, "https://idp.example.test/two", None).await;

    let (member, token) = user_with_token(&env.state, UserRole::User).await;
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
    let res = call(&env, &token, Method::GET, &sso_uri(&fx, ""), None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json().get("draft").is_none(), "{}", res.text());
    let res = call(
        &env,
        &token,
        Method::GET,
        &sso_uri(&fx, "/draft"),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = call(
        &env,
        &token,
        Method::POST,
        &sso_uri(&fx, "/draft/approve"),
        None,
        Some("\"1\""),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = call(
        &env,
        &token,
        Method::DELETE,
        &sso_uri(&fx, "/draft"),
        None,
        Some("\"1\""),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let _ = env.state.storage.users().delete(member.id).await;
    fx.cleanup(&env).await;
}
