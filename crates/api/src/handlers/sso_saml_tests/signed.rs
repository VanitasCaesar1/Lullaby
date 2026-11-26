//! Signed AuthnRequests through the handlers (enterprise SSO phase C, C4): the request an IdP
//! receives verifies against the SP certificate in the public metadata, the IdP's
//! `WantAuthnRequestsSigned` turns signing on in the draft with a reason, an explicit `false`
//! wins, and the response must still answer the request id. Children of `sso_saml_tests` for
//! its fixture and IdP.

use super::*;

use lullaby_common::config::DatabaseConfig;
use lullaby_common::SecretBox;
use lullaby_storage::Storage;
use openssl::hash::MessageDigest;
use openssl::sign::Verifier;

fn verified() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    }
}

fn manual(env: &Env, sign: Option<bool>, sso_url: &str) -> Value {
    let mut body = json!({
        "idp_entity_id": IDP_ENTITY,
        "idp_sso_url": sso_url,
        "idp_certificate": env.idp.pem,
    });
    if let Some(sign) = sign {
        body["sign_requests"] = json!(sign);
    }
    body
}

/// IdP metadata that asks for signed requests (or says it does not).
fn idp_metadata(env: &Env, wants: Option<bool>) -> String {
    let attr = wants
        .map(|w| format!(r#" WantAuthnRequestsSigned="{w}""#))
        .unwrap_or_default();
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IDP_ENTITY}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"{attr}><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
        env.idp
            .pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>()
    )
}

async fn save(env: &Env, fx: &Fixture, body: &Value) -> TestResponse {
    configure(env, fx, body).await
}

async fn live_signs(env: &Env, fx: &Fixture) -> bool {
    match env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .sso_config
    {
        Some(lullaby_common::SsoConfig::Saml(c)) => c.sign_requests,
        other => panic!("a SAML connection, got {other:?}"),
    }
}

/// Verify the signature of a redirect to the IdP against the organization's published SP
/// certificate (what the IdP administrator imported from the metadata).
async fn assert_signed_by_the_sp_key(env: &Env, fx: &Fixture, url: &reqwest::Url, prefix: &str) {
    let query = url.query().unwrap();
    let (octets, _) = query.rsplit_once("&Signature=").unwrap();
    let signed = octets.strip_prefix(prefix).unwrap_or(octets);
    assert!(signed.starts_with("SAMLRequest="), "{signed}");
    assert!(
        signed.contains("&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256")
    );
    let signature = url
        .query_pairs()
        .find(|(k, _)| k == "Signature")
        .map(|(_, v)| {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, v.as_bytes())
                .unwrap()
        })
        .expect("a Signature parameter");
    let keys = env
        .state
        .saml_keys
        .keys_for(fx.org.id)
        .await
        .unwrap()
        .expect("the organization has keys");
    let cert = openssl::x509::X509::from_der(&keys.active.certificate_der).unwrap();
    let public = cert.public_key().unwrap();
    let mut verifier = Verifier::new(MessageDigest::sha256(), &public).unwrap();
    verifier.update(signed.as_bytes()).unwrap();
    assert!(
        verifier.verify(&signature).unwrap(),
        "the SP certificate verifies it"
    );
    // The certificate in the public metadata is the one that verified it.
    let metadata = request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/metadata", fx.slug),
    )
    .await
    .text();
    let b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &keys.active.certificate_der,
    );
    assert!(
        metadata.contains(&b64),
        "the metadata publishes that certificate"
    );
    assert!(
        metadata.contains(r#"AuthnRequestsSigned="true""#),
        "{metadata}"
    );
}

async fn login_redirect(env: &Env, fx: &Fixture, query: &str) -> reqwest::Url {
    let res = request(
        &env.app,
        Method::GET,
        &format!("/sso/{}/login{query}", fx.slug),
    )
    .await;
    assert_eq!(res.status, StatusCode::TEMPORARY_REDIRECT, "{}", res.text());
    reqwest::Url::parse(&location(&res)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_authn_request_verifies_with_openssl_over_the_exact_query() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let res = save(
        &env,
        &fx,
        &manual(&env, Some(true), "https://idp.example.test/sso"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sign_requests"], true);
    assert!(live_signs(&env, &fx).await);
    let url = login_redirect(&env, &fx, "").await;
    assert_signed_by_the_sp_key(&env, &fx, &url, "").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_preexisting_query_on_the_idp_url_stays_outside_the_signed_octets_on_the_wire() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let res = save(
        &env,
        &fx,
        &manual(&env, Some(true), "https://idp.example.test/sso?tenant=acme"),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let url = login_redirect(&env, &fx, "").await;
    assert!(url.query().unwrap().starts_with("tenant=acme&SAMLRequest="));
    assert_signed_by_the_sp_key(&env, &fx, &url, "tenant=acme&").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn login_hint_is_appended_after_the_signature_and_the_signed_prefix_is_unchanged_on_the_wire()
{
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    save(
        &env,
        &fx,
        &manual(&env, Some(true), "https://idp.example.test/sso"),
    )
    .await;
    // The hosted page's start sends the address as `login_hint`.
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/sso/{}/start", fx.slug))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "flow_id": "flow-id-0123456789abcdef",
                    "login_hint": fx.email("asha.rao"),
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let url = reqwest::Url::parse(res.json()["redirect"].as_str().unwrap()).unwrap();
    let query = url.query().unwrap();
    assert!(query.contains("&Signature="), "{query}");
    assert!(
        query.ends_with(&format!(
            "&login_hint={}",
            urlencoding::encode(&fx.email("asha.rao"))
        )),
        "the hint is after the signature: {query}"
    );
    // The signature still verifies once the hint is cut off.
    let (signed_part, _) = query.rsplit_once("&login_hint=").unwrap();
    let cut = reqwest::Url::parse(&format!("https://idp.example.test/sso?{signed_part}")).unwrap();
    assert_signed_by_the_sp_key(&env, &fx, &cut, "").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_response_still_must_answer_the_request_id() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    save(
        &env,
        &fx,
        &manual(&env, Some(true), "https://idp.example.test/sso"),
    )
    .await;
    // A response that answers the request we signed signs the person in.
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_signed_in(&res);
    // One that answers another request does not: signing the request changed nothing there.
    let (relay, _request_id, cookie) = start(&env, &fx).await;
    let spec = fx.spec("id-some-other-request");
    let response = b64(&sign(&env.idp, &spec));
    let res = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_request_is_signed_too() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // A draft that signs, tested before it is approved.
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&manual(&env, Some(true), "https://idp.example.test/sso")),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/tests", fx.org.id),
        &fx.owner_token,
        Some(&json!({ "target": "draft", "return_to": "/dashboard/organizations" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let url = reqwest::Url::parse(res.json()["redirect"].as_str().unwrap()).unwrap();
    assert_signed_by_the_sp_key(&env, &fx, &url, "").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_that_wants_signed_requests_turns_sign_requests_on_in_the_draft_with_a_reason() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&json!({ "metadata_xml": idp_metadata(&env, Some(true)) })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sign_requests"], true);
    assert!(
        res.json()["notes"]
            .to_string()
            .contains("because your IdP's metadata asks for them"),
        "{}",
        res.text()
    );
    fx.cleanup(&env).await;
    // An IdP that does not ask, or says it does not, leaves signing off (a fresh organization:
    // with a draft already signing, the previous value would stay).
    for wants in [None, Some(false)] {
        let fresh = fixture(
            &env,
            OrgOpts {
                client_without_redirect: true,
                ..OrgOpts::default()
            },
        )
        .await;
        let res = post(
            &env,
            &fresh,
            json!({ "metadata_xml": idp_metadata(&env, wants) }),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["sign_requests"], false, "{wants:?}");
        assert!(!res.json()["notes"].to_string().contains("asks for them"));
        fresh.cleanup(&env).await;
    }
}

async fn post(env: &Env, fx: &Fixture, body: Value) -> TestResponse {
    authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&body),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_false_beats_the_idp_wish() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&json!({
            "metadata_xml": idp_metadata(&env, Some(true)),
            "sign_requests": false,
        })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sign_requests"], false);
    assert!(!res.json()["notes"].to_string().contains("asks for them"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_requests_true_without_master_keys_is_409_and_a_metadata_default_stays_false_with_a_note(
) {
    let Some(mut env) = env(false).await else {
        return;
    };
    let url = test_database_url().unwrap();
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(std::sync::Arc::new(SecretBox::parse("").unwrap()));
    env.state.saml_keys = lullaby_core::SamlKeys::new(std::sync::Arc::new(storage));
    env.app = app_for(env.state.clone()).await;
    let fx = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // Explicit true: refused with the named reason, nothing saved.
    let res = post(
        &env,
        &fx,
        manual(&env, Some(true), "https://idp.example.test/sso"),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert!(res.text().contains("SECRETS_MASTER_KEYS"), "{}", res.text());
    assert!(env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .unwrap()
        .is_none());
    // The IdP's wish with no key to sign with: saved, signing stays off, and the note says why.
    let res = post(
        &env,
        &fx,
        json!({ "metadata_xml": idp_metadata(&env, Some(true)) }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["sign_requests"], false);
    assert!(
        res.json()["notes"]
            .to_string()
            .contains("cannot hold a signing key"),
        "{}",
        res.text()
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_turns_signing_off_needs_approval_and_one_that_turns_it_on_does_not() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    // Live, not signing. A draft that only turns signing on is immediate.
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&manual(&env, Some(true), "https://idp.example.test/sso")),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let draft = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/draft", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(
        draft.json()["draft"]["change_class"],
        "immediate",
        "{}",
        draft.text()
    );
    // Publish it, then a draft that turns signing off is approval-class.
    crate::test_support::publish_draft(&env.state, fx.org.id, fx.owner.id).await;
    assert!(live_signs(&env, &fx).await);
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml", fx.org.id),
        &fx.owner_token,
        Some(&manual(&env, Some(false), "https://idp.example.test/sso")),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let draft = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/draft", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(
        draft.json()["draft"]["change_class"],
        "approval",
        "{}",
        draft.text()
    );
    fx.cleanup(&env).await;
}
