//! Single logout verification and the logout response (enterprise SSO phase C, C6). IdP, keys and
//! signing are the C0 spike's fixtures; the redirect queries are built by hand so a test can break
//! one rule at a time.

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use samael::crypto::{CertificateDer, Crypto, CryptoProvider};
use samael::idp::{CertificateParams, Elliptic, IdentityProvider, KeyType};
use samael::signature::{DigestAlgorithm, Signature};
use samael::traits::ToXml;
use url::Url;

use crate::saml_keys::test_keys;
use crate::saml_slo::{
    check, id_is_safe, logout_response_url, logout_response_xml, parse_logout_request, verify_post,
    verify_redirect, Context, Refusal, MAX_SESSION_INDEXES,
};
use crate::saml_spike_tests::{party, Party};

const IDP: &str = "https://idp.example.test/entity";
const SLO: &str = "https://id.example.test/sso/saml/acme/slo";
const SP_ENTITY: &str = "https://id.example.test/sso/saml/acme/metadata";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

fn enc(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

struct Req<'a> {
    id: &'a str,
    issuer: &'a str,
    destination: Option<&'a str>,
    issued: DateTime<Utc>,
    not_on_or_after: Option<DateTime<Utc>>,
    name_id: &'a str,
    indexes: Vec<&'a str>,
    /// Extra markup before the NameID (`<EncryptedID>`, `<BaseID>`).
    extra: &'a str,
    /// The name id element's own text, replacing `name_id` (to put an entity in it).
    raw_name_id: Option<&'a str>,
}

impl Default for Req<'_> {
    fn default() -> Self {
        Req {
            id: "id-lr-1",
            issuer: IDP,
            destination: Some(SLO),
            issued: Utc::now(),
            not_on_or_after: None,
            name_id: "name-id-1",
            indexes: vec!["s-1"],
            extra: "",
            raw_name_id: None,
        }
    }
}

fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn xml_of(r: &Req<'_>, signature: &str) -> String {
    let destination = r
        .destination
        .map(|d| format!(r#" Destination="{d}""#))
        .unwrap_or_default();
    let not_on_or_after = r
        .not_on_or_after
        .map(|t| format!(r#" NotOnOrAfter="{}""#, time(t)))
        .unwrap_or_default();
    let indexes: String = r
        .indexes
        .iter()
        .map(|s| format!("<samlp:SessionIndex>{s}</samlp:SessionIndex>"))
        .collect();
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}"{destination}{not_on_or_after}><saml:Issuer>{}</saml:Issuer>{signature}{}<saml:NameID>{}</saml:NameID>{indexes}</samlp:LogoutRequest>"#,
        r.id,
        time(r.issued),
        r.issuer,
        r.extra,
        r.raw_name_id.unwrap_or(r.name_id),
    )
}

fn deflate_b64(xml: &str) -> String {
    use std::io::Write as _;
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(xml.as_bytes()).unwrap();
    base64::engine::general_purpose::STANDARD.encode(e.finish().unwrap())
}

fn sign_octets(key: &PKey<Private>, md: MessageDigest, octets: &str) -> String {
    let mut signer = openssl::sign::Signer::new(md, key).unwrap();
    signer.update(octets.as_bytes()).unwrap();
    base64::engine::general_purpose::STANDARD.encode(signer.sign_to_vec().unwrap())
}

/// The three raw pieces of a signed redirect, in the binding's order.
struct Parts {
    request: String,
    relay: Option<String>,
    sig_alg: String,
    signature: String,
}

fn redirect_parts(
    xml: &str,
    relay: Option<&str>,
    key: &PKey<Private>,
    md: MessageDigest,
    sig_alg: &str,
) -> Parts {
    let request = enc(&deflate_b64(xml));
    let relay = relay.map(enc);
    let sig_alg = enc(sig_alg);
    let mut octets = format!("SAMLRequest={request}");
    if let Some(r) = &relay {
        octets.push_str(&format!("&RelayState={r}"));
    }
    octets.push_str(&format!("&SigAlg={sig_alg}"));
    let signature = enc(&sign_octets(key, md, &octets));
    Parts {
        request,
        relay,
        sig_alg,
        signature,
    }
}

impl Parts {
    fn query(&self) -> String {
        let mut q = format!("SAMLRequest={}", self.request);
        if let Some(r) = &self.relay {
            q.push_str(&format!("&RelayState={r}"));
        }
        q.push_str(&format!(
            "&SigAlg={}&Signature={}",
            self.sig_alg, self.signature
        ));
        q
    }
}

fn ctx<'a>(certs: &'a [Vec<u8>], now: DateTime<Utc>) -> Context<'a> {
    Context {
        idp_entity_id: IDP,
        destination: SLO,
        idp_certificates: certs,
        now,
    }
}

fn certs_of(idp: &Party) -> Vec<Vec<u8>> {
    vec![idp.cert.der_data().to_vec()]
}

fn signed_redirect(idp: &Party, r: &Req<'_>, relay: Option<&str>) -> String {
    redirect_parts(
        &xml_of(r, ""),
        relay,
        &idp.key,
        MessageDigest::sha256(),
        RSA_SHA256,
    )
    .query()
}

/// A signed POST-binding message (enveloped signature, SHA-256 digest unless `digest` says).
fn signed_post(idp: &Party, r: &Req<'_>, digest: DigestAlgorithm) -> String {
    let mut signature = Signature::template(r.id, &idp.cert);
    for reference in &mut signature.signed_info.reference {
        reference.digest_method.algorithm = digest.clone();
    }
    let xml = xml_of(r, &signature.to_string().unwrap());
    let signed = Crypto::sign_xml(&xml, &idp.identity.export_private_key_der().unwrap()).unwrap();
    base64::engine::general_purpose::STANDARD.encode(signed.as_bytes())
}

#[test]
fn a_valid_redirect_logout_request_verifies_with_the_idp_certificate() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let now = Utc::now();
    let r = Req {
        indexes: vec!["s-1", "s-2"],
        ..Req::default()
    };
    let q = signed_redirect(&idp, &r, Some("relay value/1"));
    let ok = verify_redirect(&q, &ctx(&certs, now)).unwrap();
    assert_eq!(ok.request.id, "id-lr-1");
    assert_eq!(ok.request.issuer, IDP);
    assert_eq!(ok.request.name_id, "name-id-1");
    assert_eq!(ok.relay_state.as_deref(), Some("relay value/1"));
    assert_eq!(ok.request.session_indexes, ["s-1", "s-2"]);
    // SHA-384 and SHA-512 RSA signatures are accepted too.
    for (md, alg) in [
        (MessageDigest::sha384(), RSA_SHA384),
        (MessageDigest::sha512(), RSA_SHA512),
    ] {
        let q = redirect_parts(&xml_of(&r, ""), None, &idp.key, md, alg).query();
        assert!(verify_redirect(&q, &ctx(&certs, now)).is_ok(), "{alg}");
    }
    // A second IdP certificate (a rollover) is tried as well.
    let other = party("other");
    let both = vec![other.cert.der_data().to_vec(), idp.cert.der_data().to_vec()];
    assert!(verify_redirect(&q, &ctx(&both, now)).is_ok());
}

#[test]
fn reordered_parameters_still_verify_over_the_canonical_order() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let parts = redirect_parts(
        &xml_of(&Req::default(), ""),
        Some("rs"),
        &idp.key,
        MessageDigest::sha256(),
        RSA_SHA256,
    );
    let reordered = format!(
        "Signature={}&SigAlg={}&RelayState={}&SAMLRequest={}&other=1",
        parts.signature,
        parts.sig_alg,
        parts.relay.clone().unwrap(),
        parts.request
    );
    assert!(verify_redirect(&reordered, &ctx(&certs, Utc::now())).is_ok());
    // The octets are the raw pieces: a re-encoded SAMLRequest (a different spelling of the same
    // bytes) is a different signed string.
    let respelled = parts.query().replace("%2B", "%2b");
    if respelled != parts.query() {
        assert_eq!(
            verify_redirect(&respelled, &ctx(&certs, Utc::now())).unwrap_err(),
            Refusal::BadSignature
        );
    }
}

#[test]
fn a_repeated_or_missing_parameter_is_refused() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let now = Utc::now();
    let p = redirect_parts(
        &xml_of(&Req::default(), ""),
        Some("rs"),
        &idp.key,
        MessageDigest::sha256(),
        RSA_SHA256,
    );
    let good = p.query();
    for (name, extra) in [
        ("SAMLRequest", format!("&SAMLRequest={}", p.request)),
        (
            "RelayState",
            format!("&RelayState={}", p.relay.clone().unwrap()),
        ),
        ("SigAlg", format!("&SigAlg={}", p.sig_alg)),
        ("Signature", format!("&Signature={}", p.signature)),
    ] {
        assert_eq!(
            verify_redirect(&format!("{good}{extra}"), &ctx(&certs, now)).unwrap_err(),
            Refusal::Malformed,
            "repeated {name}"
        );
    }
    let without = |name: &str| -> String {
        good.split('&')
            .filter(|part| !part.starts_with(&format!("{name}=")))
            .collect::<Vec<_>>()
            .join("&")
    };
    assert_eq!(
        verify_redirect(&without("SAMLRequest"), &ctx(&certs, now)).unwrap_err(),
        Refusal::Malformed
    );
    // An unsigned request, or one that does not say how it was signed, has no valid signature.
    for name in ["Signature", "SigAlg"] {
        assert_eq!(
            verify_redirect(&without(name), &ctx(&certs, now)).unwrap_err(),
            Refusal::BadSignature,
            "missing {name}"
        );
    }
    assert_eq!(
        verify_redirect("", &ctx(&certs, now)).unwrap_err(),
        Refusal::Malformed
    );
}

#[test]
fn sha1_and_ecdsa_sig_algs_are_refused_on_the_redirect_binding() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let now = Utc::now();
    let xml = xml_of(&Req::default(), "");
    // A genuine RSA-SHA1 signature: refused for its algorithm, not its value.
    let q = redirect_parts(&xml, None, &idp.key, MessageDigest::sha1(), RSA_SHA1).query();
    assert_eq!(
        verify_redirect(&q, &ctx(&certs, now)).unwrap_err(),
        Refusal::BadSignature
    );
    // An ECDSA SigAlg is refused on this binding, whatever signed it.
    let q = redirect_parts(&xml, None, &idp.key, MessageDigest::sha256(), ECDSA_SHA256).query();
    assert_eq!(
        verify_redirect(&q, &ctx(&certs, now)).unwrap_err(),
        Refusal::BadSignature
    );
    // And so is an unknown one, and an EC certificate even with a SigAlg that names RSA.
    let q = redirect_parts(&xml, None, &idp.key, MessageDigest::sha256(), "urn:made-up").query();
    assert_eq!(
        verify_redirect(&q, &ctx(&certs, now)).unwrap_err(),
        Refusal::BadSignature
    );
    let ec = IdentityProvider::generate_new(KeyType::Elliptic(Elliptic::NISTP256)).unwrap();
    let ec_cert = ec
        .create_certificate(&CertificateParams {
            common_name: "ec",
            issuer_name: "ec",
            days_until_expiration: 30,
        })
        .unwrap();
    let ec_key = PKey::from_ec_key(
        openssl::ec::EcKey::private_key_from_der(&ec.export_private_key_der().unwrap()).unwrap(),
    )
    .unwrap();
    let q = redirect_parts(&xml, None, &ec_key, MessageDigest::sha256(), RSA_SHA256).query();
    assert_eq!(
        verify_redirect(&q, &ctx(&[ec_cert.der_data().to_vec()], now)).unwrap_err(),
        Refusal::BadSignature
    );
}

#[test]
fn a_request_signed_by_another_key_is_refused() {
    let (idp, other) = (party("idp"), party("other"));
    let certs = certs_of(&idp);
    let now = Utc::now();
    let q = signed_redirect(&other, &Req::default(), None);
    assert_eq!(
        verify_redirect(&q, &ctx(&certs, now)).unwrap_err(),
        Refusal::BadSignature
    );
    // A signed request whose message was swapped after signing.
    let good = redirect_parts(
        &xml_of(&Req::default(), ""),
        None,
        &idp.key,
        MessageDigest::sha256(),
        RSA_SHA256,
    );
    let forged = redirect_parts(
        &xml_of(
            &Req {
                name_id: "victim",
                ..Req::default()
            },
            "",
        ),
        None,
        &idp.key,
        MessageDigest::sha256(),
        RSA_SHA256,
    );
    let swapped = format!(
        "SAMLRequest={}&SigAlg={}&Signature={}",
        forged.request, good.sig_alg, good.signature
    );
    assert_eq!(
        verify_redirect(&swapped, &ctx(&certs, now)).unwrap_err(),
        Refusal::BadSignature
    );
    // No certificate at all verifies nothing.
    assert_eq!(
        verify_redirect(&good.query(), &ctx(&[], now)).unwrap_err(),
        Refusal::BadSignature
    );
}

#[test]
fn a_signed_post_logout_request_reduces_and_parses() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let b64 = signed_post(&idp, &Req::default(), DigestAlgorithm::Sha256);
    let request = verify_post(&b64, &ctx(&certs, Utc::now())).unwrap();
    assert_eq!(request.name_id, "name-id-1");
    assert_eq!(request.id, "id-lr-1");
    assert_eq!(request.session_indexes, ["s-1"]);
    // Tampered after signing, or signed by someone else: refused.
    let xml = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .unwrap(),
    )
    .unwrap();
    let tampered = base64::engine::general_purpose::STANDARD
        .encode(xml.replace("name-id-1", "victim").as_bytes());
    assert_eq!(
        verify_post(&tampered, &ctx(&certs, Utc::now())).unwrap_err(),
        Refusal::BadSignature
    );
    let other = party("other");
    assert_eq!(
        verify_post(&b64, &ctx(&certs_of(&other), Utc::now())).unwrap_err(),
        Refusal::BadSignature
    );
    assert!(verify_post("", &ctx(&certs, Utc::now())).is_err());
}

#[test]
fn the_post_binding_uses_the_connections_allowed_algorithms() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    // SHA-1 digests are refused, as they are for responses.
    let sha1 = signed_post(&idp, &Req::default(), DigestAlgorithm::Sha1);
    assert_eq!(
        verify_post(&sha1, &ctx(&certs, Utc::now())).unwrap_err(),
        Refusal::BadSignature
    );
    assert!(verify_post(
        &signed_post(&idp, &Req::default(), DigestAlgorithm::Sha256),
        &ctx(&certs, Utc::now())
    )
    .is_ok());
    // The list the POST binding uses is the one the responses use.
    let list = crate::saml::allowed_signature_algorithms();
    assert!(list.contains(&samael::crypto::AllowedSignatureAlgorithm::EcdsaSha256));
    assert!(!list.contains(&samael::crypto::AllowedSignatureAlgorithm::RsaSha224));
}

#[test]
fn a_wrapped_signature_in_the_post_binding_is_refused() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let signed_b64 = signed_post(&idp, &Req::default(), DigestAlgorithm::Sha256);
    let signed = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(signed_b64.as_bytes())
            .unwrap(),
    )
    .unwrap();
    // The genuine, signed request is carried inside a forged one that names someone else.
    let forged = Req {
        id: "id-forged",
        name_id: "victim",
        ..Req::default()
    };
    let outer = xml_of(&forged, &signed);
    let b64 = base64::engine::general_purpose::STANDARD.encode(outer.as_bytes());
    match verify_post(&b64, &ctx(&certs, Utc::now())) {
        Err(_) => {}
        // If anything comes out it is only what the signature covers, never the forged outside.
        Ok(request) => {
            assert_ne!(request.name_id, "victim");
            assert_ne!(request.id, "id-forged");
        }
    }
    // The signed element moved out from under a forged root, with the original left in place.
    let sig_start = signed.find("<ds:Signature").unwrap();
    let sig_end = signed.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let signature = &signed[sig_start..sig_end];
    let moved = xml_of(&forged, signature);
    let b64 = base64::engine::general_purpose::STANDARD.encode(moved.as_bytes());
    assert!(verify_post(&b64, &ctx(&certs, Utc::now())).is_err());
}

#[test]
fn a_request_older_than_five_minutes_or_past_not_on_or_after_is_refused() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let now = Utc::now();
    let at = |issued: DateTime<Utc>, noa: Option<DateTime<Utc>>| {
        let r = Req {
            issued,
            not_on_or_after: noa,
            ..Req::default()
        };
        verify_redirect(&signed_redirect(&idp, &r, None), &ctx(&certs, now)).map(|v| v.request)
    };
    assert!(at(now - Duration::minutes(4), None).is_ok());
    assert_eq!(
        at(now - Duration::minutes(6), None).unwrap_err(),
        Refusal::Stale
    );
    // A request from the future beyond the clock skew is stale too; within it is fine.
    assert!(at(now + Duration::minutes(2), None).is_ok());
    assert_eq!(
        at(now + Duration::minutes(10), None).unwrap_err(),
        Refusal::Stale
    );
    assert_eq!(
        at(now, Some(now - Duration::minutes(10))).unwrap_err(),
        Refusal::Stale
    );
    assert!(at(now, Some(now + Duration::minutes(10))).is_ok());
}

#[test]
fn wrong_issuer_and_wrong_destination_are_refused() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let now = Utc::now();
    let run = |r: Req<'_>| {
        verify_redirect(&signed_redirect(&idp, &r, None), &ctx(&certs, now)).map(|v| v.request)
    };
    assert_eq!(
        run(Req {
            issuer: "https://other-idp.example.test/entity",
            ..Req::default()
        })
        .unwrap_err(),
        Refusal::WrongIssuer
    );
    assert_eq!(
        run(Req {
            destination: Some("https://id.example.test/sso/saml/other-org/slo"),
            ..Req::default()
        })
        .unwrap_err(),
        Refusal::WrongDestination
    );
    // A request that names no destination is not refused for it.
    assert!(run(Req {
        destination: None,
        ..Req::default()
    })
    .is_ok());
}

#[test]
fn entities_and_doctype_in_the_xml_are_refused() {
    let idp = party("idp");
    let certs = certs_of(&idp);
    let now = Utc::now();
    // A signed redirect whose XML opens with a DOCTYPE and an entity.
    let xml = format!(
        "<!DOCTYPE r [<!ENTITY x \"y\">]>{}",
        xml_of(&Req::default(), "")
    );
    let q = redirect_parts(&xml, None, &idp.key, MessageDigest::sha256(), RSA_SHA256).query();
    assert_eq!(
        verify_redirect(&q, &ctx(&certs, now)).unwrap_err(),
        Refusal::Malformed
    );
    // And a POST one, before libxml parses it (the signature does not even get checked).
    let b64 = base64::engine::general_purpose::STANDARD.encode(xml.as_bytes());
    assert_eq!(
        verify_post(&b64, &ctx(&certs, now)).unwrap_err(),
        Refusal::Malformed
    );
    // An entity of our own in a value is not resolved.
    let r = Req {
        raw_name_id: Some("a&custom;b"),
        ..Req::default()
    };
    assert_eq!(
        verify_redirect(&signed_redirect(&idp, &r, None), &ctx(&certs, now)).unwrap_err(),
        Refusal::Malformed
    );
    // The five predefined ones and character references are.
    let r = Req {
        raw_name_id: Some("a&amp;b&#65;&#x42;"),
        ..Req::default()
    };
    let ok = verify_redirect(&signed_redirect(&idp, &r, None), &ctx(&certs, now)).unwrap();
    assert_eq!(ok.request.name_id, "a&bAB");
    // A message that is not a LogoutRequest, or not XML at all, is malformed.
    for bad in ["<a/>", "not xml", "<samlp:LogoutResponse/>", ""] {
        assert_eq!(
            parse_logout_request(bad).unwrap_err(),
            Refusal::Malformed,
            "{bad}"
        );
    }
}

#[test]
fn several_session_index_elements_are_read() {
    let r = Req {
        indexes: vec!["a", "b", "c"],
        ..Req::default()
    };
    let parsed = parse_logout_request(&xml_of(&r, "")).unwrap();
    assert_eq!(parsed.session_indexes, ["a", "b", "c"]);
    // None is fine, and too many are refused.
    let none = Req {
        indexes: vec![],
        ..Req::default()
    };
    assert!(parse_logout_request(&xml_of(&none, ""))
        .unwrap()
        .session_indexes
        .is_empty());
    let many = Req {
        indexes: vec!["x"; MAX_SESSION_INDEXES + 1],
        ..Req::default()
    };
    assert_eq!(
        parse_logout_request(&xml_of(&many, "")).unwrap_err(),
        Refusal::Malformed
    );
}

#[test]
fn an_encrypted_id_or_a_base_id_is_refused_as_malformed() {
    for extra in [
        "<saml:EncryptedID><x/></saml:EncryptedID>",
        "<saml:BaseID>someone</saml:BaseID>",
    ] {
        // With a NameID beside it, and in its place.
        let with = Req {
            extra,
            ..Req::default()
        };
        assert_eq!(
            parse_logout_request(&xml_of(&with, "")).unwrap_err(),
            Refusal::Malformed,
            "{extra}"
        );
    }
    let xml = xml_of(&Req::default(), "").replace("<saml:NameID>name-id-1</saml:NameID>", "");
    assert_eq!(parse_logout_request(&xml).unwrap_err(), Refusal::Malformed);
    // Two NameIDs are not one person.
    let twice = xml_of(&Req::default(), "").replace(
        "</samlp:LogoutRequest>",
        "<saml:NameID>other</saml:NameID></samlp:LogoutRequest>",
    );
    assert_eq!(
        parse_logout_request(&twice).unwrap_err(),
        Refusal::Malformed
    );
}

#[test]
fn a_request_id_outside_the_charset_is_refused() {
    let certs: Vec<Vec<u8>> = Vec::new();
    let now = Utc::now();
    let ok = parse_logout_request(&xml_of(&Req::default(), "")).unwrap();
    assert!(check(&ok, &ctx(&certs, now)).is_ok());
    let long = "a".repeat(129);
    for bad in [
        "",
        "has space",
        "quote\"d",
        "angle<",
        "amp&",
        "slash/",
        long.as_str(),
    ] {
        assert!(!id_is_safe(bad), "{bad:?}");
        let mut request = ok.clone();
        request.id = bad.to_string();
        assert_eq!(check(&request, &ctx(&certs, now)), Err(Refusal::Malformed));
    }
    assert!(id_is_safe("id-lr_1.2:3"));
    // A NameID that is empty or longer than 512 bytes is malformed too.
    let mut request = ok.clone();
    request.name_id = "n".repeat(513);
    assert_eq!(check(&request, &ctx(&certs, now)), Err(Refusal::Malformed));
    request.name_id = String::new();
    assert_eq!(check(&request, &ctx(&certs, now)), Err(Refusal::Malformed));
}

#[test]
fn the_logout_response_is_built_with_samael_and_escapes_markup_in_destination() {
    let now = Utc::now();
    let hostile = r#"https://idp.example.test/slo?a="1"&b=<x>"#;
    let xml = logout_response_xml("id-lr-1", hostile, SP_ENTITY, now).unwrap();
    assert!(!xml.contains(r#"a="1""#) && !xml.contains("<x>"), "{xml}");
    assert!(xml.contains("&quot;") && xml.contains("&lt;x&gt;") && xml.contains("&amp;b="));
    let parsed: samael::schema::LogoutResponse = xml.parse().unwrap();
    assert_eq!(parsed.destination.as_deref(), Some(hostile));
    assert_eq!(parsed.in_response_to.as_deref(), Some("id-lr-1"));
    assert_eq!(
        parsed.status.unwrap().status_code.value.as_deref(),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
    assert!(parsed.id.unwrap().starts_with("id-"));
    // The request id is echoed only when it is safe.
    assert!(logout_response_xml("a\"><evil/>", hostile, SP_ENTITY, now).is_err());
}

#[test]
fn the_signed_logout_response_verifies_with_the_sp_certificate_also_when_the_destination_has_a_query(
) {
    let keys = test_keys();
    let now = Utc::now();
    let url = logout_response_url(
        "https://idp.example.test/slo?tenant=acme",
        "id-lr-1",
        Some("relay-1"),
        SP_ENTITY,
        &keys,
        now,
    )
    .unwrap();
    assert!(url
        .as_str()
        .starts_with("https://idp.example.test/slo?tenant=acme&SAMLResponse="));
    let query = url.query().unwrap();
    let (octets, _) = query.rsplit_once("&Signature=").unwrap();
    let signed = octets.strip_prefix("tenant=acme&").unwrap();
    assert!(signed.contains("&RelayState=relay-1&SigAlg="), "{signed}");
    let signature = url
        .query_pairs()
        .find(|(k, _)| k == "Signature")
        .map(|(_, v)| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_bytes())
                .unwrap()
        })
        .unwrap();
    let cert = X509::from_der(&keys.active.certificate_der).unwrap();
    let public = cert.public_key().unwrap();
    let mut verifier = openssl::sign::Verifier::new(MessageDigest::sha256(), &public).unwrap();
    verifier.update(signed.as_bytes()).unwrap();
    assert!(verifier.verify(&signature).unwrap());
    // What the IdP gets inside is a Success for the request id.
    let xml = {
        use std::io::Read as _;
        let b64 = url
            .query_pairs()
            .find(|(k, _)| k == "SAMLResponse")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let mut out = String::new();
        flate2::read::DeflateDecoder::new(raw.as_slice())
            .read_to_string(&mut out)
            .unwrap();
        out
    };
    assert!(xml.contains(r#"InResponseTo="id-lr-1""#) && xml.contains("status:Success"));
    // A RelayState over 80 bytes is not echoed; a destination that is not https is refused.
    let long = "r".repeat(81);
    let url = logout_response_url(
        "https://idp.example.test/slo",
        "id-lr-1",
        Some(&long),
        SP_ENTITY,
        &keys,
        now,
    )
    .unwrap();
    assert!(!url.as_str().contains("RelayState"));
    for bad in [
        "http://idp.example.test/slo",
        "https://u:p@idp.example.test/slo",
        "javascript:x",
    ] {
        assert!(
            logout_response_url(bad, "id-lr-1", None, SP_ENTITY, &keys, now).is_err(),
            "{bad}"
        );
    }
    let _: Option<Url> = None;
    let _: Option<CertificateDer> = None;
}

#[test]
fn no_public_route_calls_url_verifier() {
    // samael's URL verifier panics on attacker input (parent design B6): neither the API nor this
    // crate may call it. The needle is split so this file does not match itself.
    let needle = concat!("Url", "Verifier");
    let mut hits = Vec::new();
    for dir in ["../api/src", "src"] {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut stack = vec![root];
        while let Some(path) = stack.pop() {
            for entry in std::fs::read_dir(&path).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "rs")
                    && std::fs::read_to_string(&p).unwrap().contains(needle)
                {
                    hits.push(p.display().to_string());
                }
            }
        }
    }
    assert!(hits.is_empty(), "{needle} is used in: {hits:?}");
}
