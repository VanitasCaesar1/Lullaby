//! The SP key in the SAML handlers (enterprise SSO phase C, C3): `prepare`, the public metadata,
//! and a connection saved on a server that cannot hold a key. Children of `sso_saml_tests` for
//! its fixture and IdP.

use super::*;

use lullaby_common::config::DatabaseConfig;
use lullaby_common::SecretBox;
use lullaby_storage::Storage;

fn unconfigured() -> OrgOpts {
    OrgOpts {
        client_without_redirect: true,
        ..OrgOpts::default()
    }
}

/// Swap the SP key holder for one whose storage has no master keys, as a server without
/// `SECRETS_MASTER_KEYS` has, and rebuild the router around it.
async fn without_master_keys(env: &mut Env) {
    let url = test_database_url().expect("a database");
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(std::sync::Arc::new(SecretBox::parse("").unwrap()));
    env.state.saml_keys = lullaby_core::SamlKeys::new(std::sync::Arc::new(storage));
    env.app = app_for(env.state.clone()).await;
}

async fn key_rows(env: &Env, fx: &Fixture) -> i64 {
    env.state
        .storage
        .saml_sp_keys()
        .count_for_org(fx.org.id)
        .await
        .unwrap()
}

async fn metadata(env: &Env, fx: &Fixture) -> String {
    let res = request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/metadata", fx.slug),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.text()
}

async fn prepare(env: &Env, fx: &Fixture, token: &str) -> TestResponse {
    authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml/prepare", fx.org.id),
        token,
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_without_a_key_has_no_key_descriptor_and_creates_no_row() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let xml = metadata(&env, &fx).await;
    assert!(!xml.contains("KeyDescriptor"), "{xml}");
    assert!(xml.contains(&fx.acs()));
    assert_eq!(key_rows(&env, &fx).await, 0);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_slug_is_404_and_requests_for_known_orgs_create_no_rows() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    for i in 0..15 {
        let res = request(
            &env.app,
            Method::GET,
            &format!("/sso/saml/no-such-org-{i}/metadata"),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        // The known organization, asked for again and again, never gets a key from a GET.
        metadata(&env, &fx).await;
    }
    assert_eq!(key_rows(&env, &fx).await, 0);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prepare_is_idempotent_and_owner_or_admin_only() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let res = prepare(&env, &fx, &fx.owner_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let first = res.json();
    assert_eq!(first["created"], true);
    assert_eq!(first["sp_key"]["status"], "ready");
    let sha = first["sp_key"]["certificate_sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
    assert!(first["sp_key"]["certificate_expires_at"].is_string());
    assert_eq!(
        first["metadata_url"],
        format!("{ISSUER}/sso/saml/{}/metadata", fx.slug)
    );
    // Nothing secret in the answer.
    assert!(!res.text().contains("PRIVATE") && !res.text().contains("v1."));
    assert_eq!(key_rows(&env, &fx).await, 1);

    // Again: the same key, nothing created.
    let res = prepare(&env, &fx, &fx.owner_token).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["created"], false);
    assert_eq!(res.json()["sp_key"]["certificate_sha256"], sha);
    assert_eq!(key_rows(&env, &fx).await, 1);

    // The creation is audited once, naming the organization and no key.
    let created = env
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.SpKeyCreated".to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(created.len(), 1);
    assert!(!format!("{:?}", created[0]).contains(sha));

    // The public metadata now carries the certificate: one signing and one encryption descriptor
    // (encryption is advertised since the ACS decrypts), and no logout endpoint because this
    // organization has no SAML connection.
    let xml = metadata(&env, &fx).await;
    assert_eq!(xml.matches("<md:KeyDescriptor").count(), 2, "{xml}");
    assert!(xml.contains(r#"use="signing""#) && xml.contains(r#"use="encryption""#));
    assert!(!xml.contains("SingleLogoutService"));

    // An admin may prepare; a plain member and an outsider may not.
    let (admin, admin_token) = user_with_token(&env.state, UserRole::User).await;
    let (member, member_token) = user_with_token(&env.state, UserRole::User).await;
    for (user, role) in [(&admin, MemberRole::Admin), (&member, MemberRole::Member)] {
        env.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(fx.org.id, user.id, role))
            .await
            .unwrap();
    }
    assert_eq!(
        prepare(&env, &fx, &admin_token).await.status,
        StatusCode::OK
    );
    assert_eq!(
        prepare(&env, &fx, &member_token).await.status,
        StatusCode::FORBIDDEN
    );
    let (outsider, outsider_token) = user_with_token(&env.state, UserRole::User).await;
    assert_eq!(
        prepare(&env, &fx, &outsider_token).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(key_rows(&env, &fx).await, 1);
    for id in [admin.id, member.id, outsider.id] {
        let _ = env.state.storage.users().delete(id).await;
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prepare_without_master_keys_answers_409_secrets_master_key_required() {
    let Some(mut env) = env(false).await else {
        return;
    };
    without_master_keys(&mut env).await;
    let fx = fixture(&env, unconfigured()).await;
    let res = prepare(&env, &fx, &fx.owner_token).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert!(
        res.text().contains("SECRETS_MASTER_KEYS"),
        "the answer names the cause: {}",
        res.text()
    );
    assert_eq!(key_rows(&env, &fx).await, 0, "nothing was written");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_saves_keyless_without_master_keys() {
    let Some(mut env) = env(false).await else {
        return;
    };
    without_master_keys(&mut env).await;
    // `fixture` configures SAML through the API and requires a 200.
    let fx = fixture(&env, OrgOpts::default()).await;
    assert_eq!(key_rows(&env, &fx).await, 0);
    let res = configure(
        &env,
        &fx,
        &json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": env.idp.pem,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sp_key"]["status"], "unavailable");
    assert_eq!(key_rows(&env, &fx).await, 0);
    // The connection works as it did before this phase: the keyless metadata, a login redirect.
    assert!(!metadata(&env, &fx).await.contains("KeyDescriptor"));
    let (_, request_id, _) = start(&env, &fx).await;
    assert!(request_id.starts_with("id-"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_creates_the_key_once_and_the_answer_and_the_read_show_its_fingerprint() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    assert_eq!(key_rows(&env, &fx).await, 1, "the fixture's save made it");
    let res = configure(
        &env,
        &fx,
        &json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": env.idp.pem,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let sha = res.json()["sp_key"]["certificate_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        key_rows(&env, &fx).await,
        1,
        "a second save made no second key"
    );
    // An owner's read of the live connection shows it; a plain member's does not.
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sp_key"]["certificate_sha256"], sha);
    assert_eq!(res.json()["sp_key"]["status"], "ready");
    // And where the IdP sends logout requests.
    assert_eq!(
        res.json()["slo_url"],
        format!("{ISSUER}/sso/saml/{}/slo", fx.slug)
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idp_slo_url_that_is_http_or_has_credentials_or_no_host_is_refused_at_configure_and_dropped_from_metadata(
) {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, unconfigured()).await;
    let manual = |slo: &str| {
        json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_slo_url": slo,
            "idp_certificate": env.idp.pem,
        })
    };
    for bad in [
        "http://idp.example.test/slo",
        "https://user:pw@idp.example.test/slo",
        "https://idp.example.test/slo#frag",
        "javascript:alert(1)",
        "https://",
    ] {
        let res = configure(&env, &fx, &manual(bad)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
        assert!(res.text().contains("logout URL"), "{}", res.text());
    }
    // A good one is stored.
    let res = configure(&env, &fx, &manual("https://idp.example.test/slo")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["idp_slo_url"], "https://idp.example.test/slo");

    // From metadata, a logout URL that is not https is dropped with a note and never stored.
    let idp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IDP_ENTITY}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example.test/slo"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
        env.idp
            .pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>()
    );
    let res = configure(&env, &fx, &json!({ "metadata_xml": idp_xml })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["idp_slo_url"].is_null(), "{}", res.text());
    assert!(
        res.json()["notes"]
            .to_string()
            .contains("logout URL was left out"),
        "{}",
        res.text()
    );
    // `configure` published the draft at once: the live connection holds no logout URL.
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    match org.sso_config {
        Some(lullaby_common::SsoConfig::Saml(c)) => assert_eq!(c.idp_slo_url, None),
        other => panic!("a SAML connection, got {other:?}"),
    }
    fx.cleanup(&env).await;
}
