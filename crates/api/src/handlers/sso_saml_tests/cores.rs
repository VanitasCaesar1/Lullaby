//! The SAML configure and refresh cores (phase D, D1): they take an actor, write a draft with
//! that actor's id, and audit it as that actor. Children of `sso_saml_tests` for its fixture.

use super::*;

use crate::handlers::sso::FetchBudget;
use crate::handlers::sso_draft::{Actor, IfMatch};
use crate::handlers::sso_saml::{
    configure_saml_core, refresh_saml_metadata_core, ConfigureSamlRequest,
};

fn unconfigured() -> OrgOpts {
    OrgOpts {
        client_without_redirect: true,
        ..OrgOpts::default()
    }
}

fn manual_request(env: &Env) -> ConfigureSamlRequest {
    serde_json::from_value(json!({
        "idp_entity_id": IDP_ENTITY,
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_certificate": env.idp.pem,
    }))
    .unwrap()
}

async fn configured_events(
    env: &Env,
    fx: &Fixture,
) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    env.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.Configured".to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_saml_core_writes_a_draft_with_the_actors_id() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let res = configure_saml_core(
        &env.state,
        Actor::User(fx.owner.id),
        &fx.org,
        IfMatch::Absent,
        &manual_request(&env),
        FetchBudget::None,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().contains_key(header::ETAG));
    let draft = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .expect("a draft");
    assert_eq!(draft.created_by, Some(fx.owner.id));
    assert_eq!(draft.updated_by, Some(fx.owner.id));
    // The live connection is untouched.
    let live = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(live.sso_config.is_none());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_saml_by_a_platform_admin_audits_as_admin() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let (admin, _) = user_with_token(&env.state, UserRole::Admin).await;
    configure_saml_core(
        &env.state,
        Actor::PlatformAdmin(admin.id),
        &fx.org,
        IfMatch::Absent,
        &manual_request(&env),
        FetchBudget::None,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    let events = configured_events(&env, &fx).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let actor = events[0].actor.as_ref().expect("an actor");
    assert_eq!(actor.kind.as_str(), "admin", "{events:?}");
    assert_eq!(actor.id, admin.id.to_string());

    // An owner configuring is still a user.
    let version = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .version;
    configure_saml_core(
        &env.state,
        Actor::User(fx.owner.id),
        &fx.org,
        IfMatch::Version(version),
        &manual_request(&env),
        FetchBudget::None,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    let kinds: Vec<_> = configured_events(&env, &fx)
        .await
        .iter()
        .filter_map(|e| e.actor.as_ref().map(|a| a.kind.as_str()))
        .collect();
    assert!(
        kinds.contains(&"user") && kinds.contains(&"admin"),
        "{kinds:?}"
    );
    let _ = env.state.storage.users().delete(admin.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_saml_refresh_core_claims_a_cooldown_only_when_told_to() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let org = with_unfetchable_metadata_url(&env, &fx).await;
    let key = format!("sso_refresh:saml:{}", fx.org.id);

    // `None` claims nothing (the metadata URL is refused, so nothing is fetched either).
    let err = refresh_saml_metadata_core(
        &env.state,
        Actor::User(fx.owner.id),
        &org,
        IfMatch::Absent,
        FetchBudget::None,
    )
    .await
    .expect_err("the unfetchable URL is refused");
    assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{}", err.message());
    assert!(env.state.cache.get(&key).await.unwrap().is_none());

    // `Org` claims the organization's key: the second call is a 429.
    for expected in [StatusCode::BAD_REQUEST, StatusCode::TOO_MANY_REQUESTS] {
        let err = refresh_saml_metadata_core(
            &env.state,
            Actor::User(fx.owner.id),
            &org,
            IfMatch::Absent,
            FetchBudget::Org,
        )
        .await
        .expect_err("refused");
        assert_eq!(err.status(), expected, "{}", err.message());
    }
    assert!(env.state.cache.get(&key).await.unwrap().is_some());
    fx.cleanup(&env).await;
}
