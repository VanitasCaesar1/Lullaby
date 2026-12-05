//! ID tokens shaped like Microsoft Entra ID's and Okta's through the real callback
//! (site/content/docs/enterprise/sso-okta-entra.mdx). Synthetic: shaped after their documentation, not
//! recorded from live tenants. Children of `sso_oidc_tests` for its fixture and stub IdP.

use super::*;

async fn identity_of(env: &Env, fx: &Fixture, email: &str) -> lullaby_common::SsoIdentity {
    let user = user_by_email(env, email).await.expect("user created");
    env.state
        .storage
        .organizations()
        .get_member(fx.org.id, user.id)
        .await
        .unwrap()
        .expect("member added")
        .sso_identity
        .expect("identity linked")
}

/// Entra ID v2.0: `tid`, `oid`, `preferred_username`, `ver`, group object ids, no
/// `email_verified` (Entra never sends it).
#[tokio::test(flavor = "multi_thread")]
async fn an_entra_shaped_id_token_signs_in_and_keeps_its_group_ids() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("asha.rao");
    let res = sign_in_with(&env, &fx, |c| {
        let o = c.as_object_mut().unwrap();
        o.remove("email_verified");
        o.insert("ver".into(), json!("2.0"));
        o.insert("tid".into(), json!("9188040d-6c67-4c5b-b112-36a304b66dad"));
        o.insert("oid".into(), json!("00000000-0000-0000-66f3-3332eca7ea81"));
        o.insert("preferred_username".into(), json!(email));
        o.insert(
            "groups".into(),
            json!([
                "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
                "1a2b3c4d-0000-1111-2222-333344445555"
            ]),
        );
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert_eq!(identity.groups.len(), 2);
    assert_eq!(identity.raw_attributes["groups_overage"], false);
    fx.cleanup(&env).await;
}

/// Entra ID's groups overage: `_claim_names` points at Graph and there is no `groups` claim.
#[tokio::test(flavor = "multi_thread")]
async fn entras_groups_overage_is_flagged() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("asha.rao");
    let res = sign_in_with(&env, &fx, |c| {
        let o = c.as_object_mut().unwrap();
        o.insert("_claim_names".into(), json!({ "groups": "src1" }));
        o.insert(
            "_claim_sources".into(),
            json!({ "src1": { "endpoint": "https://graph.windows.net/tenant/users/oid/getMemberObjects" } }),
        );
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert!(identity.groups.is_empty());
    assert_eq!(identity.raw_attributes["groups_overage"], true);
    fx.cleanup(&env).await;
}

/// Okta: `email_verified: true`, `idp`, and group names in `groups` (from a groups claim
/// filter on the app).
#[tokio::test(flavor = "multi_thread")]
async fn an_okta_shaped_id_token_signs_in_with_its_group_names() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("ravi.k");
    let res = sign_in_with(&env, &fx, |c| {
        let o = c.as_object_mut().unwrap();
        o.insert("email".into(), json!(email));
        o.insert("preferred_username".into(), json!(email));
        o.insert("groups".into(), json!(["Everyone", "Engineering"]));
        o.insert("idp".into(), json!("00o1abcd2EFGHijk3l4"));
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert_eq!(identity.groups, vec!["Everyone", "Engineering"]);
    fx.cleanup(&env).await;
}
