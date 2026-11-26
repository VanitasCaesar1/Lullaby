//! Encrypted assertions through the ACS (enterprise SSO phase C, C5): a response encrypted to the
//! organization's published SP certificate signs the person in, what is refused is refused by
//! name in the audit and the admin's test result and in no body, a replay of the decrypted
//! assertion is a replay, and a panic in the verification task is a refusal. Children of
//! `sso_saml_tests` for its fixture and IdP. The replay guard needs a Redis.

use super::*;

use openssl::symm::{encrypt, encrypt_aead, Cipher};
use openssl::x509::X509;

const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";

fn verified() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    }
}

#[derive(Clone, Copy)]
pub(super) enum Cipher_ {
    Aes128Gcm,
    Aes128Cbc,
    /// Declared AES-256 with a plausible ciphertext.
    Aes256Cbc,
}

pub(super) fn random(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    openssl::rand::rand_bytes(&mut buf).unwrap();
    buf
}

/// The `EncryptedAssertion` for `assertion`, encrypted to the public key of `cert_der`.
pub(super) fn wrap(assertion: &str, cert_der: &[u8], cipher: Cipher_) -> String {
    let aes_key = random(16);
    let (algorithm, data) = match cipher {
        Cipher_::Aes128Gcm => {
            let iv = random(12);
            let mut tag = [0u8; 16];
            let ct = encrypt_aead(
                Cipher::aes_128_gcm(),
                &aes_key,
                Some(&iv),
                &[],
                assertion.as_bytes(),
                &mut tag,
            )
            .unwrap();
            (
                "http://www.w3.org/2009/xmlenc11#aes128-gcm",
                [iv, ct, tag.to_vec()].concat(),
            )
        }
        Cipher_::Aes128Cbc => {
            let iv = random(16);
            let ct = encrypt(
                Cipher::aes_128_cbc(),
                &aes_key,
                Some(&iv),
                assertion.as_bytes(),
            )
            .unwrap();
            (
                "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
                [iv, ct].concat(),
            )
        }
        Cipher_::Aes256Cbc => ("http://www.w3.org/2001/04/xmlenc#aes256-cbc", random(64)),
    };
    let public = X509::from_der(cert_der)
        .unwrap()
        .public_key()
        .unwrap()
        .rsa()
        .unwrap();
    let mut wrapped = vec![0u8; public.size() as usize];
    let n = public
        .public_encrypt(&aes_key, &mut wrapped, openssl::rsa::Padding::PKCS1_OAEP)
        .unwrap();
    wrapped.truncate(n);
    let b =
        |bytes: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
    format!(
        r#"<saml2:EncryptedAssertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="{XENC}" Type="{XENC}Element"><xenc:EncryptionMethod Algorithm="{algorithm}"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{XENC}rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml2:EncryptedAssertion>"#,
        b(&wrapped),
        b(&data),
    )
}

/// `spec`'s response with the assertion encrypted to `cert_der`, signed by the IdP (base64).
pub(super) fn encrypted_response(
    env: &Env,
    spec: &Spec,
    cert_der: &[u8],
    cipher: Cipher_,
) -> String {
    let xml = unsigned_xml(&env.idp, spec);
    let start = xml.find("<saml2:Assertion").expect("an assertion");
    let end_tag = "</saml2:Assertion>";
    let end = xml.find(end_tag).unwrap() + end_tag.len();
    let spliced = format!(
        "{}{}{}",
        &xml[..start],
        wrap(&xml[start..end], cert_der, cipher),
        &xml[end..]
    );
    b64(&sign_xml(&env.idp, &spliced))
}

/// The organization's published SP certificate: what an IdP encrypts to.
pub(super) async fn sp_cert(env: &Env, fx: &Fixture) -> Vec<u8> {
    env.state
        .saml_keys
        .keys_for(fx.org.id)
        .await
        .unwrap()
        .expect("the connection has an SP key")
        .active
        .certificate_der
        .clone()
}

async fn sign_in_with(env: &Env, fx: &Fixture, cipher: Cipher_) -> TestResponse {
    let cert = sp_cert(env, fx).await;
    let (relay, request_id, cookie) = start(env, fx).await;
    let response = encrypted_response(env, &fx.spec(&request_id), &cert, cipher);
    post_acs_with(env, &fx.slug, &response, Some(&relay), Some(&cookie)).await
}

fn reasons(events: &[treato_common::audit::StoredAuditEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| {
            e.metadata
                .as_ref()
                .and_then(|m| m["reason"].as_str())
                .map(str::to_string)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_assertions_sign_in_for_gcm_and_cbc_and_the_metadata_publishes_the_encryption_key(
) {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    // The public metadata now lists the encryption descriptor, with exactly what is decrypted.
    let xml = request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/metadata", fx.slug),
    )
    .await
    .text();
    assert_eq!(xml.matches(r#"use="encryption""#).count(), 1, "{xml}");
    assert_eq!(xml.matches("<md:EncryptionMethod").count(), 3);
    assert!(!xml.contains("aes256") && !xml.contains("WantAssertionsSigned"));
    for cipher in [Cipher_::Aes128Gcm, Cipher_::Aes128Cbc] {
        let res = sign_in_with(&env, &fx, cipher).await;
        let finished = assert_signed_in(&res);
        let (_, session) = handoff_session(&env.state, &finished.secret).await;
        assert_eq!(session.sso_org_id, Some(fx.org.id));
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_aes256_assertion_is_refused_and_the_audit_reason_names_the_encryption() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let res = sign_in_with(&env, &fx, Cipher_::Aes256Cbc).await;
    assert_refused(&res, "sso_provider_error");
    let reasons = reasons(&failure_events(&env, &fx).await);
    assert!(
        reasons.contains(&"assertion_encryption_unsupported".to_string()),
        "{reasons:?}"
    );
    // The audit row names the algorithms the IdP asked for (identifiers only, no key material).
    let events = failure_events(&env, &fx).await;
    let refusal = events
        .iter()
        .filter_map(|e| e.metadata.as_ref())
        .find(|m| m["reason"] == "assertion_encryption_unsupported")
        .expect("the refusal row");
    assert_eq!(refusal["encryption"]["refused"], "aes256-cbc", "{refusal}");
    assert_eq!(
        refusal["encryption"]["data_encryption"],
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
    );
    assert_eq!(
        refusal["encryption"]["key_transport"],
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
    );
    let text = refusal.to_string();
    assert!(
        !text.contains("CipherValue") && !text.contains("PRIVATE"),
        "{text}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn when_every_key_fails_the_reason_is_assertion_decrypt_failed_and_the_text_is_not_in_the_body(
) {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    // Encrypted to a certificate that is not the organization's.
    let foreign = new_idp().cert.der_data().to_vec();
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let response = encrypted_response(&env, &fx.spec(&request_id), &foreign, Cipher_::Aes128Gcm);
    let res = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_refused(&res, "sso_provider_error");
    let everything = format!("{:?} {}", res.headers, res.text()).to_lowercase();
    for word in ["decrypt", "crypto", "openssl", "samael", "encrypt", "key"] {
        assert!(!everything.contains(word), "{word} leaked: {everything}");
    }
    let reasons = reasons(&failure_events(&env, &fx).await);
    assert!(
        reasons.contains(&"assertion_decrypt_failed".to_string()),
        "{reasons:?}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_claim_uses_the_decrypted_assertion_id() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let cert = sp_cert(&env, &fx).await;
    // One assertion, wrapped twice into two signed responses answering two requests: the IdP
    // would never do it, but a captured assertion re-wrapped in another response is still the
    // same assertion, and its id is claimed once.
    let (relay_a, request_a, cookie_a) = start(&env, &fx).await;
    let (relay_b, request_b, cookie_b) = start(&env, &fx).await;
    let spec_a = fx.spec(&request_a);
    let mut spec_b = fx.spec(&request_b);
    // Same assertion id in both: the template draws a random one per build, so take the first.
    let xml_a = unsigned_xml(&env.idp, &spec_a);
    let id_of = |xml: &str| {
        let at = xml.find("<saml2:Assertion").unwrap();
        let rest = &xml[at..];
        let from = rest.find("ID=\"").unwrap() + 4;
        rest[from..from + rest[from..].find('"').unwrap()].to_string()
    };
    let assertion_id = id_of(&xml_a);
    let xml_b =
        unsigned_xml(&env.idp, &spec_b).replace(&id_of(&unsigned_xml(&env.idp, &spec_b)), "x");
    let _ = (&xml_b, &mut spec_b);
    let rebuilt = |spec: &Spec| {
        let mut xml = unsigned_xml(&env.idp, spec);
        let own = id_of(&xml);
        xml = xml.replace(&own, &assertion_id);
        let start = xml.find("<saml2:Assertion").unwrap();
        let end_tag = "</saml2:Assertion>";
        let end = xml.find(end_tag).unwrap() + end_tag.len();
        let spliced = format!(
            "{}{}{}",
            &xml[..start],
            wrap(&xml[start..end], &cert, Cipher_::Aes128Gcm),
            &xml[end..]
        );
        b64(&sign_xml(&env.idp, &spliced))
    };
    let first = post_acs_with(
        &env,
        &fx.slug,
        &rebuilt(&spec_a),
        Some(&relay_a),
        Some(&cookie_a),
    )
    .await;
    assert_signed_in(&first);
    let second = post_acs_with(
        &env,
        &fx.slug,
        &rebuilt(&fx.spec(&request_b)),
        Some(&relay_b),
        Some(&cookie_b),
    )
    .await;
    assert_refused(&second, "sso_provider_error");
    let reasons = reasons(&failure_events(&env, &fx).await);
    assert!(
        reasons.contains(&"assertion_replayed".to_string()),
        "{reasons:?}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_sign_in_result_carries_encrypted_true_and_the_algorithm_name_only() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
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
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": env.idp.pem,
        })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let cert = sp_cert(&env, &fx).await;
    let run = |cipher: Cipher_| {
        let (env, fx, cert) = (&env, &fx, cert.clone());
        async move {
            let res = authed(
                &env.app,
                Method::POST,
                &format!("/organizations/{}/sso/tests", fx.org.id),
                &fx.owner_token,
                Some(&json!({ "target": "draft", "return_to": "/dashboard/organizations" })),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let cookie = bind_cookie_pair(&res).unwrap();
            let url = reqwest::Url::parse(res.json()["redirect"].as_str().unwrap()).unwrap();
            let relay = url
                .query_pairs()
                .find(|(k, _)| k == "RelayState")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            let request_id = env
                .state
                .storage
                .organizations()
                .get_sso_state(&relay)
                .await
                .unwrap()
                .unwrap()
                .request_id
                .unwrap();
            let response = encrypted_response(env, &fx.spec(&request_id), &cert, cipher);
            let res = post_acs_with(env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
            assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        }
    };
    run(Cipher_::Aes128Gcm).await;
    run(Cipher_::Aes256Cbc).await;
    let list = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso/tests", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    let results = list.json()["results"].as_array().unwrap().clone();
    assert_eq!(results.len(), 2, "{}", list.text());
    let verified = results.iter().find(|r| r["status"] == "verified").unwrap();
    assert_eq!(verified["result"]["encrypted"], true);
    assert_eq!(verified["result"]["encryption_algorithm"], "aes128-gcm");
    let failed = results.iter().find(|r| r["status"] == "failed").unwrap();
    assert_eq!(failed["reason"], "assertion_encryption_unsupported");
    assert_eq!(failed["result"]["encryption_algorithm"], "aes256-cbc");
    assert_eq!(
        failed["result"]["encryption"]["data_encryption"],
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
    );
    assert_eq!(
        failed["result"]["encryption"]["key_transport"],
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
    );
    // A name and nothing else: no key, no ciphertext, no sub-text of the response.
    let text = list.text();
    assert!(
        !text.contains("CipherValue") && !text.contains("PRIVATE"),
        "{text}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_samael_panic_in_the_verification_task_is_a_refusal_and_not_a_500() {
    use crate::handlers::sso_saml::{refusal_reason, verify_blocking};
    // The task runner the ACS uses, given a job that panics as samael can on a malformed
    // ciphertext that got past the pre-checks.
    let outcome = verify_blocking(Uuid::new_v4(), || panic!("index out of bounds in samael")).await;
    let err = outcome.expect_err("a panic is an error, not a crash");
    assert!(matches!(
        err,
        treato_auth_core::saml::SamlError::Verification(_)
    ));
    // Over a response that mentions an EncryptedAssertion it is a decryption failure; over any
    // other, a plain verification failure.
    assert_eq!(
        refusal_reason(&err, true),
        ("assertion_decrypt_failed", None)
    );
    assert_eq!(refusal_reason(&err, false), ("verification_failed", None));
    // And the other reasons are what the audit and the admin's result carry.
    use treato_auth_core::saml::SamlError;
    assert_eq!(
        refusal_reason(&SamlError::EncryptionUnsupported("aes256-cbc"), false),
        ("assertion_encryption_unsupported", Some("aes256-cbc"))
    );
    assert_eq!(
        refusal_reason(&SamlError::DecryptFailed, false),
        ("assertion_decrypt_failed", None)
    );
    assert_eq!(
        refusal_reason(&SamlError::TooLarge, false),
        ("response_too_large", None)
    );
    // A message the hint matches only with a mention: the helper reads the base64 text.
    use treato_auth_core::saml_encryption::mentions_encrypted_assertion;
    assert!(mentions_encrypted_assertion(&b64(
        "<a><saml2:EncryptedAssertion/></a>"
    )));
    assert!(!mentions_encrypted_assertion(&b64(
        "<a><saml2:Assertion/></a>"
    )));
    assert!(!mentions_encrypted_assertion("not base64 !!"));
}
