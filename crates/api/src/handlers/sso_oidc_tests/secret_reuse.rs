//! A saved OIDC client secret is reused only for its owner's own settings change (enterprise SSO
//! phase D, finding M1): never for a setup link, and never when the token endpoint changes, so
//! it cannot be posted to an address someone else typed. Children of `sso_oidc_tests` for its
//! fixture and stub IdP.
//!
//! Skipped (each test returns at once) without `LULLABY_TEST_DATABASE_URL`.

use super::*;

use crate::handlers::setup_portal_tests::issue_link;
use crate::handlers::sso::FetchBudget;
use crate::handlers::sso_draft::Actor;
use crate::handlers::sso_oidc::{configure as save_draft, configure_oidc_core};

fn with_endpoints(env: &Env, fx: &Fixture, token: &str) -> ConfigureOidcRequest {
    let mut req = request_for(&env.stub.base, &fx.idp_client);
    req.client_secret = None;
    req.authorization_endpoint = Some(format!("{}/authorize", env.stub.base));
    req.token_endpoint = Some(format!("{}/{token}", env.stub.base));
    req.jwks_uri = Some(format!("{}/jwks", env.stub.base));
    req
}

/// The fixture's organization, live on manual endpoints (the issuer has no discovery document)
/// with `SECRET` saved.
async fn manual_fixture(env: &Env) -> Fixture {
    let fx = fixture(env, OrgOpts::default()).await;
    env.stub.discovery.store(false, Ordering::SeqCst);
    let mut req = with_endpoints(env, &fx, "token");
    req.client_secret = Some(SECRET.to_string());
    let _ = configure(&env.state, fx.owner.id, fx.org.id, req, true)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    fx
}

async fn as_link(env: &Env, fx: &Fixture, req: ConfigureOidcRequest) -> Result<(), StatusCode> {
    let (link, _) = issue_link(
        &env.state,
        &fx.org,
        fx.owner.id,
        "it@vendor.example.invalid",
        &["sso"],
    )
    .await;
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    configure_oidc_core(
        &env.state,
        Actor::SetupLink(link.id),
        &org,
        req,
        IfMatch::Absent,
        true,
        FetchBudget::None,
    )
    .await
    .map(|_| ())
    .map_err(|e| e.status())
}

async fn draft_exists(env: &Env, fx: &Fixture) -> bool {
    env.state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_moves_the_token_endpoint_without_a_secret_is_refused() {
    let Some(env) = env().await else { return };
    let fx = manual_fixture(&env).await;
    // The attack: same issuer and client id, the link's own endpoints, no secret.
    let res = as_link(&env, &fx, with_endpoints(&env, &fx, "token-of-the-link")).await;
    assert_eq!(res, Err(StatusCode::BAD_REQUEST));
    assert!(!draft_exists(&env, &fx).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_saves_without_a_secret_is_refused_even_for_the_same_endpoints() {
    let Some(env) = env().await else { return };
    let fx = manual_fixture(&env).await;
    let res = as_link(&env, &fx, with_endpoints(&env, &fx, "token")).await;
    assert_eq!(res, Err(StatusCode::BAD_REQUEST));
    assert!(!draft_exists(&env, &fx).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_gives_its_own_secret_still_saves() {
    let Some(env) = env().await else { return };
    let fx = manual_fixture(&env).await;
    let mut req = with_endpoints(&env, &fx, "token-of-the-link");
    req.client_secret = Some("the-links-own-secret".into());
    assert_eq!(as_link(&env, &fx, req).await, Ok(()));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_moves_the_token_endpoint_without_a_secret_is_refused() {
    let Some(env) = env().await else { return };
    let fx = manual_fixture(&env).await;
    let err = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        with_endpoints(&env, &fx, "another-token"),
        IfMatch::Absent,
        true,
    )
    .await
    .expect_err("refused");
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    assert!(!draft_exists(&env, &fx).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_changes_only_other_settings_keeps_the_secret() {
    let Some(env) = env().await else { return };
    let fx = manual_fixture(&env).await;
    let mut req = with_endpoints(&env, &fx, "token");
    req.scopes = Some(vec![
        "openid".into(),
        "email".into(),
        "offline_access".into(),
    ]);
    let _ = save_draft(
        &env.state,
        fx.owner.id,
        fx.org.id,
        req,
        IfMatch::Absent,
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    let draft = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .expect("a draft");
    match draft.config {
        SsoConfig::Oidc(c) => {
            assert_eq!(c.client_secret, SECRET);
            assert_eq!(c.token_endpoint, Some(format!("{}/token", env.stub.base)));
        }
        other => panic!("{other:?}"),
    }
    fx.cleanup(&env).await;
}
