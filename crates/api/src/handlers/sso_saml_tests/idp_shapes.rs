//! Assertions shaped like Microsoft Entra ID's and Okta's, through the real ACS with the default
//! attribute mapping (site/content/docs/enterprise/sso-okta-entra.mdx). Synthetic: shaped after their
//! documentation, not recorded from live tenants. Children of `sso_saml_tests` for its fixture.

use super::*;

const ENTRA_EMAIL: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
const ENTRA_GIVEN: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname";
const ENTRA_SURNAME: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname";
const ENTRA_UPN: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
const ENTRA_OID: &str = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const ENTRA_GROUPS: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups";
const ENTRA_OVERAGE: &str = "http://schemas.microsoft.com/claims/groups.link";

fn verified() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    }
}

async fn identity_of(env: &Env, fx: &Fixture, email: &str) -> lullaby_common::SsoIdentity {
    let user = env
        .state
        .storage
        .users()
        .get_by_email(email)
        .await
        .unwrap()
        .expect("user created");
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

/// Entra ID's default: only the Assertion is signed, the attributes are claim URIs, a GUID-ish
/// NameID, no `email` attribute. The default mapping still finds the address and the name.
#[tokio::test(flavor = "multi_thread")]
async fn an_entra_shaped_assertion_signs_in_with_the_default_mapping() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("asha.rao");
    let upn = email.clone();
    let res = sp_initiated(&env, &fx, |s| {
        s.signed = SignedPart::Assertion;
        s.name_id = "AAAAAAAAAAAAAAAAAAAAAPv9YWGLBWr0Dn4RmyrwgaU".to_string();
        s.attrs = vec![
            (
                ENTRA_OID.to_string(),
                "8e4b2c1d-1111-4f1e-9d2a-3c4b5a6d7e8f".to_string(),
            ),
            (ENTRA_EMAIL.to_string(), email.to_uppercase()),
            (ENTRA_GIVEN.to_string(), "Asha".to_string()),
            (ENTRA_SURNAME.to_string(), "Rao".to_string()),
            (ENTRA_UPN.to_string(), upn),
            (
                ENTRA_GROUPS.to_string(),
                "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".to_string(),
            ),
        ];
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert_eq!(identity.email, email);
    assert_eq!(identity.name.as_deref(), Some("Asha Rao"));
    assert_eq!(
        identity.groups,
        vec!["0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"]
    );
    assert_eq!(identity.raw_attributes["groups_overage"], false);
    fx.cleanup(&env).await;
}

/// Over 150 groups Entra ID sends a Graph link instead: the identity says the list is
/// incomplete.
#[tokio::test(flavor = "multi_thread")]
async fn entras_groups_overage_is_flagged_not_read_as_no_groups() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("asha.rao");
    let res = sp_initiated(&env, &fx, |s| {
        s.signed = SignedPart::Assertion;
        s.attrs = vec![
            (ENTRA_EMAIL.to_string(), email.clone()),
            (
                ENTRA_OVERAGE.to_string(),
                "https://graph.windows.net/tenant/users/oid/getMemberObjects".to_string(),
            ),
        ];
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert!(identity.groups.is_empty());
    assert_eq!(identity.raw_attributes["groups_overage"], true);
    fx.cleanup(&env).await;
}

/// Okta's usual setup: Response and Assertion both signed, plain attribute names
/// (`email`, `firstName`, `lastName`, `groups`), an email NameID.
#[tokio::test(flavor = "multi_thread")]
async fn an_okta_shaped_response_signed_twice_signs_in() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("ravi.k");
    let res = sp_initiated(&env, &fx, |s| {
        s.signed = SignedPart::Both;
        s.name_id = email.clone();
        s.attrs = vec![
            ("email".to_string(), email.clone()),
            ("firstName".to_string(), "Ravi".to_string()),
            ("lastName".to_string(), "Kumar".to_string()),
            ("groups".to_string(), "Engineering".to_string()),
        ];
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert_eq!(identity.name.as_deref(), Some("Ravi Kumar"));
    assert_eq!(identity.groups, vec!["Engineering"]);
    fx.cleanup(&env).await;
}

/// The OIDs ADFS and Shibboleth use are found too.
#[tokio::test(flavor = "multi_thread")]
async fn oid_named_attributes_are_found() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let email = fx.email("mei.lin");
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs = vec![
            (
                "urn:oid:0.9.2342.19200300.100.1.3".to_string(),
                email.clone(),
            ),
            ("urn:oid:2.5.4.42".to_string(), "Mei".to_string()),
            ("urn:oid:2.5.4.4".to_string(), "Lin".to_string()),
        ];
    })
    .await;
    assert_signed_in(&res);
    let identity = identity_of(&env, &fx, &email).await;
    assert_eq!(identity.name.as_deref(), Some("Mei Lin"));
    fx.cleanup(&env).await;
}

/// A transient NameID (Entra ID and Okta both offer it) is refused as the identity key: the
/// connection must map a stable id attribute.
#[tokio::test(flavor = "multi_thread")]
async fn a_transient_name_id_needs_an_id_attribute() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let mut body = json!({
        "idp_entity_id": IDP_ENTITY,
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_certificate": env.idp.pem,
        "name_id_format": "transient",
    });
    let res = configure(&env, &fx, &body).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(res.text().contains("transient NameID"), "{}", res.text());
    body["attribute_mapping"] = json!({ "email": "email", "id": ENTRA_OID });
    let res = configure(&env, &fx, &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}
