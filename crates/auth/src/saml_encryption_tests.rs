//! Encrypted assertions through `SamlSp::parse_response`: the
//! policy scan, the order of the organization's keys, and what is refused by name. The fixtures
//! (IdP, encrypted responses, AES and OAEP) are those of `saml_spike_tests.rs`.

use base64::Engine as _;
use lullaby_common::{NameIdFormat, SamlAttributeMapping, SamlConfig};
use openssl::x509::X509;

use crate::saml::{SamlError, SamlSp};
use crate::saml_encryption::{check_encryption_policy, refused_algorithms, scan_encryption};
use crate::saml_keys::{test_keys, SpKeys};
use crate::saml_spike_tests::{
    encrypted_assertion, encrypted_response, party, response_xml, sign, split_assertion, Data, Enc,
    Pad, Party,
};

const BASE: &str = "https://id.example.test";
const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
const SHA256_DIGEST: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
const OAEP_ENC11: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const MGF1_SHA256: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";

fn b64(xml: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(xml.as_bytes())
}

fn config_for(idp: &Party) -> SamlConfig {
    let pem = String::from_utf8(
        X509::from_der(idp.cert.der_data())
            .unwrap()
            .to_pem()
            .unwrap(),
    )
    .unwrap();
    SamlConfig {
        entity_id: String::new(),
        idp_entity_id: "https://idp.example.test/entity".to_string(),
        idp_sso_url: "https://idp.example.test/sso".to_string(),
        idp_slo_url: None,
        idp_certificate: pem,
        name_id_format: NameIdFormat::EmailAddress,
        attribute_mapping: SamlAttributeMapping::default(),
        sign_requests: false,
        want_assertions_signed: true,
        idp_certificates: Vec::new(),
        metadata_url: None,
        allow_idp_initiated: false,
        idp_initiated_client_id: None,
        metadata_fetched_at: None,
        idp_enforces_mfa: false,
        mfa_context_classes: Vec::new(),
    }
}

fn sp_with(idp: &Party, keys: Option<&SpKeys>) -> SamlSp {
    SamlSp::from_config(&config_for(idp), BASE, "acme", keys).unwrap()
}

/// An encrypted response for request `id-req-1`, encrypted to `to`'s public half.
fn encrypted_to(idp: &Party, to: &SpKeys, enc: &Enc, signed: bool) -> String {
    let key = to.active.private_key().clone();
    b64(&encrypted_response(idp, &key, enc, signed))
}

fn keys_of(active: SpKeys, next: Option<SpKeys>, retired: Option<SpKeys>) -> SpKeys {
    SpKeys {
        active: active.active,
        next: next.map(|k| k.active),
        retired: retired.map(|k| k.active),
    }
}

#[test]
fn quick_xml_scan_lists_algorithms_digest_mgf_and_cipher_length() {
    let (idp, sp) = (party("idp"), test_keys());
    let enc = Enc {
        declared_digest: Some(SHA256_DIGEST),
        declared_mgf: Some(MGF1_SHA256),
        ..Enc::gcm()
    };
    let xml = encrypted_response(&idp, sp.active.private_key(), &enc, true);
    let shape = scan_encryption(&xml)
        .unwrap()
        .expect("an encrypted assertion");
    assert_eq!(shape.assertions, 1);
    assert_eq!(shape.keys, 1);
    assert_eq!(
        shape.key_algorithm.as_deref(),
        Some("http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p")
    );
    assert_eq!(shape.key_digest.as_deref(), Some(SHA256_DIGEST));
    assert_eq!(shape.key_mgf.as_deref(), Some(MGF1_SHA256));
    assert_eq!(shape.data_algorithm.as_deref(), Some(AES128_GCM));
    // The assertion XML is a few hundred bytes: IV (12) + ciphertext + tag (16).
    assert!(shape.data_cipher_len.unwrap() > 28);
    // No digest and no MGF when none is written.
    let plain = encrypted_response(&idp, sp.active.private_key(), &Enc::gcm(), true);
    let shape = scan_encryption(&plain).unwrap().unwrap();
    assert_eq!((shape.key_digest, shape.key_mgf), (None, None));
    // A plaintext response has no encrypted assertion.
    assert_eq!(
        scan_encryption(&response_xml(&idp, "id-req-1", true)).unwrap(),
        None
    );
}

#[test]
fn the_scan_counts_several_assertions_reads_wrapped_base64_and_refuses_a_doctype() {
    let (idp, sp) = (party("idp"), test_keys());
    let xml = encrypted_response(&idp, sp.active.private_key(), &Enc::gcm(), true);
    // Two encrypted assertions in one document.
    let start = xml.find("<saml2:EncryptedAssertion").unwrap();
    let end =
        xml.find("</saml2:EncryptedAssertion>").unwrap() + "</saml2:EncryptedAssertion>".len();
    let block = xml[start..end].to_string();
    let doubled = format!("{}{block}{}", &xml[..end], &xml[end..]);
    assert_eq!(scan_encryption(&doubled).unwrap().unwrap().assertions, 2);
    assert!(matches!(
        check_encryption_policy(&scan_encryption(&doubled).unwrap().unwrap()),
        Err(SamlError::EncryptionUnsupported(
            "more-than-one-encrypted-assertion"
        ))
    ));
    // Base64 wrapped with character references for CR and LF still measures the same.
    let value_start = xml.rfind("<xenc:CipherValue>").unwrap() + "<xenc:CipherValue>".len();
    let value_end = xml.rfind("</xenc:CipherValue>").unwrap();
    let value = &xml[value_start..value_end];
    let wrapped: String = value
        .as_bytes()
        .chunks(64)
        .map(|c| format!("{}&#13;&#10;", String::from_utf8_lossy(c)))
        .collect();
    let rewritten = format!("{}{wrapped}{}", &xml[..value_start], &xml[value_end..]);
    assert_eq!(
        scan_encryption(&rewritten)
            .unwrap()
            .unwrap()
            .data_cipher_len,
        scan_encryption(&xml).unwrap().unwrap().data_cipher_len
    );
    // A document type declaration is refused, and so is anything that is not well-formed.
    let with_doctype = format!("<!DOCTYPE r [<!ENTITY x \"y\">]>{xml}");
    assert!(matches!(
        scan_encryption(&with_doctype),
        Err(SamlError::Verification(_))
    ));
    assert!(scan_encryption("<a><EncryptedAssertion></b>").is_err());
}

#[test]
fn an_aes128_cbc_encrypted_assertion_in_a_signed_response_signs_in() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    for pad in [Pad::Pkcs7, Pad::Iso10126] {
        let response = encrypted_to(&idp, &keys, &Enc::cbc(pad, 7), true);
        let identity = sp.parse_response(&response, Some("id-req-1")).unwrap();
        assert_eq!(identity.name_id, "name-id-1");
        assert_eq!(identity.encrypted_with, Some("aes128-cbc"));
        assert!(!identity.assertion_id.is_empty());
    }
}

#[test]
fn an_aes128_gcm_one_too() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    let response = encrypted_to(&idp, &keys, &Enc::gcm(), true);
    let identity = sp.parse_response(&response, Some("id-req-1")).unwrap();
    assert_eq!(identity.name_id, "name-id-1");
    assert_eq!(identity.encrypted_with, Some("aes128-gcm"));
    // A plaintext response says it was not encrypted.
    let plain = b64(&sign(&idp, &response_xml(&idp, "id-req-1", true)));
    assert_eq!(
        sp.parse_response(&plain, Some("id-req-1"))
            .unwrap()
            .encrypted_with,
        None
    );
}

#[test]
fn an_aes256_assertion_is_refused_with_assertion_encryption_unsupported() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    let enc = Enc {
        data: Data::Aes256Cbc,
        ..Enc::cbc(Pad::Pkcs7, 1)
    };
    let response = encrypted_to(&idp, &keys, &enc, true);
    match sp.parse_response(&response, Some("id-req-1")) {
        Err(SamlError::EncryptionUnsupported("aes256-cbc")) => {}
        other => panic!("expected the AES-256 refusal, got {other:?}"),
    }
    // Other ciphers are named too, and anything unknown has one fixed name.
    for (uri, name) in [
        ("http://www.w3.org/2009/xmlenc11#aes256-gcm", "aes256-gcm"),
        ("http://www.w3.org/2001/04/xmlenc#aes192-cbc", "aes192-cbc"),
        (
            "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
            "tripledes-cbc",
        ),
        ("urn:example:made-up-cipher", "unknown-cipher"),
    ] {
        let enc = Enc {
            data: Data::Literal {
                algorithm: Box::leak(uri.to_string().into_boxed_str()),
                base64: base64::engine::general_purpose::STANDARD.encode([5u8; 64]),
            },
            ..Enc::gcm()
        };
        let response = encrypted_to(&idp, &keys, &enc, true);
        match sp.parse_response(&response, Some("id-req-1")) {
            Err(SamlError::EncryptionUnsupported(got)) => assert_eq!(got, name, "{uri}"),
            other => panic!("expected a refusal for {uri}, got {other:?}"),
        }
    }
}

#[test]
fn an_encrypted_assertion_in_an_unsigned_response_is_refused() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    let response = encrypted_to(&idp, &keys, &Enc::gcm(), false);
    match sp.parse_response(&response, Some("id-req-1")) {
        // A signature failure, not a decryption failure: nothing was decrypted.
        Err(SamlError::Verification(_)) => {}
        other => panic!("expected a verification refusal, got {other:?}"),
    }
}

#[test]
fn rsa_1_5_and_xmlenc11_rsa_oaep_key_transport_are_refused_before_samael_decrypts() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    // samael itself would decrypt the RSA-1_5 message: `saml_spike_tests.rs` pins that it supports
    // it.
    let enc = Enc {
        key_algorithm: RSA_1_5,
        ..Enc::gcm()
    };
    let response = encrypted_to(&idp, &keys, &enc, true);
    let xml = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(response.as_bytes())
            .unwrap(),
    )
    .unwrap();
    let mut raw = crate::saml_spike_tests::service_provider(
        &idp.cert,
        Some(keys.active.private_key().clone()),
    );
    raw.max_issue_delay = chrono::Duration::minutes(5);
    assert!(
        crate::saml_spike_tests::parse(&raw, &xml).is_ok(),
        "samael decrypts RSA-1_5 on its own"
    );
    match sp.parse_response(&response, Some("id-req-1")) {
        Err(SamlError::EncryptionUnsupported("rsa-1_5")) => {}
        other => panic!("expected the RSA-1_5 refusal, got {other:?}"),
    }
    let enc = Enc {
        key_algorithm: OAEP_ENC11,
        ..Enc::gcm()
    };
    match sp.parse_response(&encrypted_to(&idp, &keys, &enc, true), Some("id-req-1")) {
        Err(SamlError::EncryptionUnsupported("rsa-oaep-xmlenc11")) => {}
        other => panic!("expected the xmlenc11 OAEP refusal, got {other:?}"),
    }
    let enc = Enc {
        key_algorithm: "urn:example:made-up-key-transport",
        ..Enc::gcm()
    };
    assert!(matches!(
        sp.parse_response(&encrypted_to(&idp, &keys, &enc, true), Some("id-req-1")),
        Err(SamlError::EncryptionUnsupported("unknown-key-transport"))
    ));
}

#[test]
fn an_oaep_sha256_digest_or_mgf_is_refused_with_a_named_reason() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    let digest = Enc {
        declared_digest: Some(SHA256_DIGEST),
        real_oaep_sha256: true,
        ..Enc::gcm()
    };
    assert!(matches!(
        sp.parse_response(&encrypted_to(&idp, &keys, &digest, true), Some("id-req-1")),
        Err(SamlError::EncryptionUnsupported("oaep-digest-not-sha1"))
    ));
    let mgf = Enc {
        declared_mgf: Some(MGF1_SHA256),
        ..Enc::gcm()
    };
    assert!(matches!(
        sp.parse_response(&encrypted_to(&idp, &keys, &mgf, true), Some("id-req-1")),
        Err(SamlError::EncryptionUnsupported("oaep-mgf-not-mgf1sha1"))
    ));
    // SHA-1 and MGF1-SHA-1 declarations are what samael does, and are fine.
    let ok = Enc {
        declared_digest: Some("http://www.w3.org/2000/09/xmldsig#sha1"),
        declared_mgf: Some("http://www.w3.org/2009/xmlenc11#mgf1sha1"),
        ..Enc::gcm()
    };
    assert!(sp
        .parse_response(&encrypted_to(&idp, &keys, &ok, true), Some("id-req-1"))
        .is_ok());
}

#[test]
fn an_empty_or_short_cipher_value_is_refused_before_samael_and_never_panics() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    let cases: Vec<(&'static str, Vec<u8>)> = vec![
        (AES128_GCM, vec![]),
        (AES128_GCM, vec![7; 10]),
        (AES128_GCM, vec![7; 27]),
        ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", vec![7; 16]),
        ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", vec![7; 33]),
        ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", vec![]),
    ];
    for (algorithm, bytes) in cases {
        let enc = Enc {
            data: Data::Literal {
                algorithm,
                base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            },
            ..Enc::gcm()
        };
        // A panic here would fail the test; the refusal comes before samael runs.
        match sp.parse_response(&encrypted_to(&idp, &keys, &enc, true), Some("id-req-1")) {
            Err(SamlError::EncryptionUnsupported("malformed-cipher-value")) => {}
            other => panic!("{algorithm} with {} bytes: {other:?}", bytes.len()),
        }
    }
}

#[test]
fn a_response_encrypted_to_the_next_key_decrypts_after_a_wrong_active_key() {
    let idp = party("idp");
    let (active, next) = (test_keys(), test_keys());
    let keys = keys_of(active, Some(next.clone()), None);
    let sp = sp_with(&idp, Some(&keys));
    // Encrypted to B only: the active key A fails with a provider error and B is tried next.
    let response = encrypted_to(&idp, &next, &Enc::gcm(), true);
    let identity = sp.parse_response(&response, Some("id-req-1")).unwrap();
    assert_eq!(identity.name_id, "name-id-1");
    // CBC takes the same road (a wrong key makes its padding fail differently).
    let response = encrypted_to(&idp, &next, &Enc::cbc(Pad::Pkcs7, 9), true);
    assert!(sp.parse_response(&response, Some("id-req-1")).is_ok());
}

#[test]
fn a_response_encrypted_to_the_retired_key_decrypts() {
    let idp = party("idp");
    let (active, next, retired) = (test_keys(), test_keys(), test_keys());
    let keys = keys_of(active, Some(next), Some(retired.clone()));
    let sp = sp_with(&idp, Some(&keys));
    let response = encrypted_to(&idp, &retired, &Enc::gcm(), true);
    assert!(sp.parse_response(&response, Some("id-req-1")).is_ok());
}

#[test]
fn a_signature_failure_does_not_try_the_next_key() {
    let (idp, other_idp) = (party("idp"), party("other idp"));
    let (active, next, retired) = (test_keys(), test_keys(), test_keys());
    let keys = keys_of(active, Some(next.clone()), Some(retired));
    let sp = sp_with(&idp, Some(&keys));
    // Signed by an IdP the connection does not trust, encrypted to a key it holds: the error is
    // the signature's. Had a later key been tried for it, the end would be `DecryptFailed`.
    let response = encrypted_to(&other_idp, &next, &Enc::gcm(), true);
    match sp.parse_response(&response, Some("id-req-1")) {
        Err(SamlError::Verification(_)) => {}
        other => panic!("expected a signature refusal, got {other:?}"),
    }
    // A response that answers another request fails on that, also without a key change.
    let response = encrypted_to(&idp, &next, &Enc::gcm(), true);
    assert!(matches!(
        sp.parse_response(&response, Some("id-some-other-request")),
        Err(SamlError::Verification(_))
    ));
}

#[test]
fn when_every_key_fails_the_result_is_decrypt_failed_and_no_provider_text_comes_with_it() {
    let idp = party("idp");
    let (active, next, foreign) = (test_keys(), test_keys(), test_keys());
    let keys = keys_of(active, Some(next), None);
    let sp = sp_with(&idp, Some(&keys));
    let response = encrypted_to(&idp, &foreign, &Enc::gcm(), true);
    let err = sp.parse_response(&response, Some("id-req-1")).unwrap_err();
    assert!(matches!(err, SamlError::DecryptFailed), "{err:?}");
    assert_eq!(err.to_string(), "the assertion could not be decrypted");
    // No key at all: the same answer, whatever the message.
    let keyless = sp_with(&idp, None);
    assert!(matches!(
        keyless.parse_response(&response, Some("id-req-1")),
        Err(SamlError::DecryptFailed)
    ));
}

#[test]
fn the_assertion_id_of_an_encrypted_assertion_is_the_decrypted_ones() {
    let (idp, keys) = (party("idp"), test_keys());
    let sp = sp_with(&idp, Some(&keys));
    // One assertion, encrypted twice (different IVs) into two signed responses: the assertion id
    // the caller claims for replay is the same, so a re-wrapped copy is still a replay.
    let xml = response_xml(&idp, "id-req-1", true);
    let (before, assertion, after) = split_assertion(&xml);
    let build = || {
        let wrapped = encrypted_assertion(assertion, keys.active.private_key(), &Enc::gcm());
        b64(&sign(&idp, &format!("{before}{wrapped}{after}")))
    };
    let (a, b) = (build(), build());
    assert_ne!(a, b);
    let (first, second) = (
        sp.parse_response(&a, Some("id-req-1")).unwrap(),
        sp.parse_response(&b, Some("id-req-1")).unwrap(),
    );
    assert_eq!(first.assertion_id, second.assertion_id);
    assert!(assertion.contains(&format!("ID=\"{}\"", first.assertion_id)));
}

/// What an IdP asked for is kept for the audit row of a refusal: Keycloak's defaults of 26.4
/// (`rsa-oaep` with AES-256-GCM, and `rsa-oaep-mgf1p` with a SHA-256 digest), as identifiers.
#[test]
fn a_refused_assertion_keeps_the_algorithms_it_asked_for_and_nothing_else() {
    let (idp, keys) = (party("idp"), test_keys());
    let digest = Enc {
        declared_digest: Some(SHA256_DIGEST),
        declared_mgf: Some(MGF1_SHA256),
        real_oaep_sha256: true,
        ..Enc::gcm()
    };
    let got = refused_algorithms(&encrypted_to(&idp, &keys, &digest, true)).unwrap();
    assert_eq!(
        got.fields(),
        vec![
            (
                "key_transport",
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
            ),
            ("key_digest", SHA256_DIGEST),
            ("key_mgf", MGF1_SHA256),
            ("data_encryption", AES128_GCM),
        ]
    );
    let enc11 = Enc {
        key_algorithm: OAEP_ENC11,
        ..Enc::gcm()
    };
    let got = refused_algorithms(&encrypted_to(&idp, &keys, &enc11, true)).unwrap();
    assert_eq!(got.key_transport.as_deref(), Some(OAEP_ENC11));
    // An identifier that is not a plain URI is never stored as sent.
    let odd = Enc {
        key_algorithm: "javascript:alert(1)//<script>",
        ..Enc::gcm()
    };
    let got = refused_algorithms(&encrypted_to(&idp, &keys, &odd, true)).unwrap();
    assert_eq!(got.key_transport.as_deref(), Some("unrecognised"));
    // No encrypted assertion, or not a Response at all: nothing.
    assert_eq!(
        refused_algorithms(&b64(&response_xml(&idp, "id-req-1", true))),
        None
    );
    assert_eq!(refused_algorithms("not base64 !!"), None);
}
