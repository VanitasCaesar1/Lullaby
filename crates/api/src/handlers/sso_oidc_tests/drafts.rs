//! SSO connection drafts through OIDC configure and refresh (enterprise SSO design, Phase B,
//! commit B1). Children of `sso_oidc_tests` for its fixture and stub IdP. The parent's
//! `configure` is the test wrapper that publishes what it saves; these tests use the real one.

use super::*;

use crate::handlers::sso_draft::IfMatch;
use crate::handlers::sso_oidc::configure as save_draft;

fn live_client(org: &Organization) -> Option<String> {
    match &org.sso_config {
        Some(SsoConfig::Oidc(c)) => Some(c.client_id.clone()),
        Some(other) => panic!("{other:?}"),
        None => None,
    }
}

async fn read(env: &Env, fx: &Fixture) -> Organization {
    env.state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_saves_a_draft_and_leaves_the_live_connection_and_its_sign_in_alone() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let before = read(&env, &fx).await;
    assert_eq!(live_client(&before), Some(fx.idp_client.clone()));

    // A draft for another IdP client: the live row is the same row.
    let mut req = request_for(&env.stub.base, "another-client");
    req.client_secret = Some("another-secret".into());
    let res = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        req,
        IfMatch::Absent,
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    let v1 = res.0["draft"]["version"].as_i64().expect("a draft version");
    let after = read(&env, &fx).await;
    assert_eq!(live_client(&after), Some(fx.idp_client.clone()));
    assert_eq!(
        after.updated_at, before.updated_at,
        "nothing wrote the live row"
    );

    // Sign-in still goes to the IdP with the live client, and signs the person in.
    let started = start(&env, &fx).await;
    assert_eq!(started.query["client_id"], fx.idp_client);
    set_claims(
        &env,
        claims(&started.nonce, "sub-1001", &fx.email("asha.rao")),
    );
    assert_signed_in(&callback_for(&env, &fx.slug, &started).await);

    // The draft holds the new client, and a second write must name the version it read.
    let draft = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(draft.version, v1);
    match &draft.config {
        SsoConfig::Oidc(c) => assert_eq!(c.client_id, "another-client"),
        other => panic!("{other:?}"),
    }
    let again = request_for(&env.stub.base, "third-client");
    let err = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        again,
        IfMatch::Absent,
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::PRECONDITION_REQUIRED);
    let again = request_for(&env.stub.base, "third-client");
    let err = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        again,
        IfMatch::Version(v1 + 1),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::PRECONDITION_FAILED);

    // The secret is not repeated when the client stays the one in the draft.
    let mut keep = request_for(&env.stub.base, "another-client");
    keep.client_secret = None;
    let res = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        keep,
        IfMatch::Version(v1),
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert!(res.0["draft"]["version"].as_i64().unwrap() > v1);
    let draft = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    match &draft.config {
        SsoConfig::Oidc(c) => assert_eq!(c.client_secret, "another-secret"),
        other => panic!("{other:?}"),
    }
    // ... and is required for a client the draft does not hold (the live client's secret is not
    // lent to it).
    let other = ConfigureOidcRequest {
        client_secret: None,
        ..request_for(&env.stub.base, &fx.idp_client)
    };
    let err = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        other,
        IfMatch::Version(draft.version),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_stores_nothing_and_works_against_a_draft_with_no_live_config() {
    let Some(env) = env_with_cache().await else {
        return;
    };
    let fx = fixture(
        &env,
        OrgOpts {
            unconfigured: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        request_for(&env.stub.base, &fx.idp_client),
        IfMatch::Absent,
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    let v1 = res.0["draft"]["version"].as_i64().unwrap();
    assert_eq!(live_client(&read(&env, &fx).await), None);
    let raw_before = env
        .state
        .storage
        .sso_drafts()
        .raw_config(fx.org.id)
        .await
        .unwrap();

    let uri = format!("/organizations/{}/sso/oidc/refresh", fx.org.id);
    let res = crate::handlers::sign_in_experience::tests::authed(
        &env.app,
        Method::POST,
        &uri,
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["message"], "OIDC discovery refreshed");

    // Nothing was stored: no live config, and the draft is the same draft.
    assert_eq!(live_client(&read(&env, &fx).await), None);
    let draft = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(draft.version, v1);
    assert_eq!(
        env.state
            .storage
            .sso_drafts()
            .raw_config(fx.org.id)
            .await
            .unwrap(),
        raw_before
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_oidc_refresh_handler_still_claims_its_org_cooldown() {
    // Phase D, D1: the refresh is a core that takes a `FetchBudget`; the handler passes `Org`
    // (the 30 second key of the organization), the portal will pass its own.
    use crate::handlers::sso::FetchBudget;
    use crate::handlers::sso_draft::Actor;
    use crate::handlers::sso_oidc::refresh_oidc_discovery_core;

    let Some(env) = env_with_cache().await else {
        return;
    };
    let fx = fixture(&env, verified()).await;
    let key = format!("sso_refresh:oidc:{}", fx.org.id);
    let org = read(&env, &fx).await;

    // A core given no budget claims nothing and can run twice at once.
    for _ in 0..2 {
        let body = refresh_oidc_discovery_core(
            &env.state,
            Actor::User(fx.owner.id),
            &org,
            FetchBudget::None,
        )
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
        assert_eq!(body.0["message"], "OIDC discovery refreshed");
    }
    assert!(env.state.cache.get(&key).await.unwrap().is_none());

    // The handler claims the organization's key, and the second call is a 429.
    let uri = format!("/organizations/{}/sso/oidc/refresh", fx.org.id);
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(env
        .state
        .cache
        .ttl(&key)
        .await
        .unwrap()
        .is_some_and(|t| (1..=30).contains(&t)));
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    fx.cleanup(&env).await;
}
