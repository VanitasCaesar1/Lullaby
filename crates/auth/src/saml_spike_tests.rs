//! Phase C, C0: what `samael 0.0.22` really does, pinned with fixtures.
//!
//! Nothing here is production code. Each test asserts one assumption the phase C design makes
//! about the library; a test that fails is the finding, and the commit that adds it says what
//! changed in the dependent row. The library is driven the way `saml.rs` drives it: a service
//! provider built from an `EntityDescriptor`, the default reduce mode, the allowed signature
//! algorithms of `SamlSp::from_config`.

use base64::Engine as _;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::{Padding, Rsa as OsslRsa};
use openssl::sign::Verifier;
use openssl::symm::{encrypt_aead, Cipher, Crypter, Mode};
use openssl::x509::X509;
use samael::crypto::{
    AllowedSignatureAlgorithm, CertificateDer, Crypto, CryptoProvider, ReduceMode,
};
use samael::idp::response_builder::build_response_template;
use samael::idp::{CertificateParams, IdentityProvider, KeyType, Rsa};
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{
    Endpoint, EntityDescriptor, IdpSsoDescriptor, KeyDescriptor, HTTP_REDIRECT_BINDING,
};
use samael::service_provider::{Error as SpError, ServiceProvider, ServiceProviderBuilder};
use samael::signature::{DigestAlgorithm, Signature};
use samael::traits::ToXml;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;
const IDP_ENTITY: &str = "https://idp.example.test/entity";
const SP_ENTITY: &str = "https://id.example.test/sso/saml/acme/metadata";
const SP_ACS: &str = "https://id.example.test/sso/saml/acme/acs";

const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
const AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
const AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
const SHA1_DIGEST: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256_DIGEST: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

// ── Fixtures ─────────────────────────────────────────────────────────────────────

pub(crate) struct Party {
    pub(crate) identity: IdentityProvider,
    pub(crate) cert: CertificateDer,
    pub(crate) key: PKey<Private>,
}

pub(crate) fn party(cn: &str) -> Party {
    let identity = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
    let cert = identity
        .create_certificate(&CertificateParams {
            common_name: cn,
            issuer_name: cn,
            days_until_expiration: 30,
        })
        .unwrap();
    let der = identity.export_private_key_der().unwrap();
    let key = PKey::from_rsa(OsslRsa::private_key_from_der(&der).unwrap()).unwrap();
    Party {
        identity,
        cert,
        key,
    }
}

pub(crate) fn public_key(key: &PKey<Private>) -> OsslRsa<Public> {
    OsslRsa::public_key_from_der(&key.rsa().unwrap().public_key_to_der().unwrap()).unwrap()
}

pub(crate) fn allowed() -> Vec<AllowedSignatureAlgorithm> {
    vec![
        AllowedSignatureAlgorithm::RsaSha256,
        AllowedSignatureAlgorithm::RsaSha384,
        AllowedSignatureAlgorithm::RsaSha512,
        AllowedSignatureAlgorithm::EcdsaSha256,
        AllowedSignatureAlgorithm::EcdsaSha384,
    ]
}

/// The service provider `SamlSp::from_config` builds, plus the decryption key when given.
pub(crate) fn service_provider(
    idp_cert: &CertificateDer,
    sp_key: Option<PKey<Private>>,
) -> ServiceProvider {
    let descriptor = IdpSsoDescriptor {
        id: None,
        valid_until: None,
        cache_duration: None,
        protocol_support_enumeration: Some("urn:oasis:names:tc:SAML:2.0:protocol".to_string()),
        error_url: None,
        signature: None,
        key_descriptors: vec![KeyDescriptor {
            key_use: Some("signing".to_string()),
            key_info: KeyInfo {
                id: None,
                x509_data: Some(X509Data {
                    certificates: vec![B64.encode(idp_cert.der_data())],
                }),
            },
            encryption_methods: None,
        }],
        organization: None,
        contact_people: Vec::new(),
        artifact_resolution_service: Vec::new(),
        single_logout_services: Vec::new(),
        manage_name_id_services: Vec::new(),
        name_id_formats: Vec::new(),
        want_authn_requests_signed: None,
        single_sign_on_services: vec![Endpoint {
            binding: HTTP_REDIRECT_BINDING.to_string(),
            location: "https://idp.example.test/sso".to_string(),
            response_location: None,
        }],
        name_id_mapping_services: Vec::new(),
        assertion_id_request_services: Vec::new(),
        attribute_profiles: Vec::new(),
        attributes: Vec::new(),
    };
    let idp_metadata = EntityDescriptor {
        entity_id: Some(IDP_ENTITY.to_string()),
        idp_sso_descriptors: Some(vec![descriptor]),
        ..EntityDescriptor::default()
    };
    let mut builder = ServiceProviderBuilder::default();
    builder
        .entity_id(SP_ENTITY.to_string())
        .metadata_url(SP_ENTITY.to_string())
        .acs_url(SP_ACS.to_string())
        .slo_url(SP_ACS.to_string())
        .idp_metadata(idp_metadata)
        .max_issue_delay(chrono::Duration::minutes(5))
        .max_clock_skew(chrono::Duration::minutes(3))
        .allowed_signature_algorithms(Some(allowed()));
    if let Some(key) = sp_key {
        builder.key(key);
    }
    builder.build().unwrap()
}

/// A response with a plaintext assertion, SHA-256 digests, not yet signed.
pub(crate) fn response_xml(idp: &Party, request_id: &str, signed: bool) -> String {
    let mut response = build_response_template(
        &idp.cert,
        "name-id-1",
        SP_ENTITY,
        IDP_ENTITY,
        SP_ACS,
        request_id,
        &[],
    );
    if let Some(signature) = response.signature.as_mut() {
        for reference in &mut signature.signed_info.reference {
            reference.digest_method.algorithm = DigestAlgorithm::Sha256;
        }
    }
    if !signed {
        response.signature = None;
    }
    let later = chrono::Utc::now() + chrono::Duration::minutes(5);
    let assertion = response.assertion.as_mut().unwrap();
    assertion.conditions.as_mut().unwrap().not_on_or_after = Some(later);
    for c in assertion
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .iter_mut()
        .flatten()
    {
        c.subject_confirmation_data
            .as_mut()
            .unwrap()
            .not_on_or_after = Some(later);
    }
    response.to_string().unwrap()
}

pub(crate) fn sign(idp: &Party, xml: &str) -> String {
    Crypto::sign_xml(xml, &idp.identity.export_private_key_der().unwrap()).unwrap()
}

/// Cut the plaintext assertion out of a response; returns `(before, assertion, after)`.
pub(crate) fn split_assertion(xml: &str) -> (&str, &str, &str) {
    let start = xml
        .find("<saml2:Assertion")
        .unwrap_or_else(|| panic!("no assertion in {xml}"));
    let end_tag = "</saml2:Assertion>";
    let end = xml.find(end_tag).unwrap() + end_tag.len();
    (&xml[..start], &xml[start..end], &xml[end..])
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Pad {
    Pkcs7,
    /// XML Encryption 1.0: arbitrary bytes, the last one is the length.
    Iso10126,
    /// ISO 10126 whose filler holds a `>` then a byte that is not UTF-8: random filler does
    /// this about once in 250 messages.
    Iso10126WithGt,
}

#[derive(Clone)]
pub(crate) enum Data {
    Aes128Cbc {
        pad: Pad,
        pad_len: usize,
    },
    Aes128Gcm,
    /// Declared AES-256 with a plausible CBC-sized ciphertext.
    Aes256Cbc,
    /// An arbitrary `CipherValue` body (base64 text), whatever the algorithm says.
    Literal {
        algorithm: &'static str,
        base64: String,
    },
}

#[derive(Clone)]
pub(crate) struct Enc {
    pub(crate) key_algorithm: &'static str,
    /// `DigestMethod` written inside the key's `EncryptionMethod`.
    pub(crate) declared_digest: Option<&'static str>,
    /// An `MGF` (XML Encryption 1.1) written inside it.
    pub(crate) declared_mgf: Option<&'static str>,
    /// Encrypt the AES key with OAEP-SHA256 (and MGF1-SHA256) instead of the SHA-1 OAEP.
    pub(crate) real_oaep_sha256: bool,
    pub(crate) data: Data,
}

impl Enc {
    pub(crate) fn cbc(pad: Pad, pad_len: usize) -> Self {
        Enc {
            key_algorithm: OAEP_MGF1P,
            declared_digest: None,
            declared_mgf: None,
            real_oaep_sha256: false,
            data: Data::Aes128Cbc { pad, pad_len },
        }
    }
    pub(crate) fn gcm() -> Self {
        Enc {
            data: Data::Aes128Gcm,
            ..Enc::cbc(Pad::Pkcs7, 1)
        }
    }
}

pub(crate) fn random(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    openssl::rand::rand_bytes(&mut buf).unwrap();
    buf
}

pub(crate) fn cbc_encrypt(key: &[u8], plaintext: &[u8], pad: Pad, pad_len: usize) -> Vec<u8> {
    // Spaces after the document change its length until the padding is `pad_len` bytes.
    let mut body = plaintext.to_vec();
    while 16 - (body.len() % 16) != pad_len {
        body.push(b' ');
    }
    match pad {
        Pad::Iso10126WithGt => {
            assert!(pad_len >= 3);
            body.push(b'>');
            body.extend(std::iter::repeat_n(0xB7u8, pad_len - 2));
            body.push(pad_len as u8);
        }
        Pad::Pkcs7 => body.extend(std::iter::repeat_n(pad_len as u8, pad_len)),
        Pad::Iso10126 => {
            // High bytes only: arbitrary padding is allowed and a fixed filler keeps the
            // fixture deterministic (random filler is covered by the note in the commit body).
            body.extend(std::iter::repeat_n(0xB7u8, pad_len - 1));
            body.push(pad_len as u8);
        }
    }
    assert_eq!(body.len() % 16, 0);
    let iv = random(16);
    let mut crypter = Crypter::new(Cipher::aes_128_cbc(), Mode::Encrypt, key, Some(&iv)).unwrap();
    crypter.pad(false);
    let mut out = vec![0u8; body.len() + 16];
    let mut n = crypter.update(&body, &mut out).unwrap();
    n += crypter.finalize(&mut out[n..]).unwrap();
    out.truncate(n);
    [iv, out].concat()
}

pub(crate) fn gcm_encrypt(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let iv = random(12);
    let mut tag = [0u8; 16];
    let ct = encrypt_aead(
        Cipher::aes_128_gcm(),
        key,
        Some(&iv),
        &[],
        plaintext,
        &mut tag,
    )
    .unwrap();
    [iv, ct, tag.to_vec()].concat()
}

pub(crate) fn wrap_key(sp_key: &PKey<Private>, aes_key: &[u8], enc: &Enc) -> Vec<u8> {
    if enc.real_oaep_sha256 {
        use openssl::pkey_ctx::PkeyCtx;
        let public = PKey::from_rsa(public_key(sp_key)).unwrap();
        let mut ctx = PkeyCtx::new(&public).unwrap();
        ctx.encrypt_init().unwrap();
        ctx.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
        ctx.set_rsa_oaep_md(openssl::md::Md::sha256()).unwrap();
        ctx.set_rsa_mgf1_md(openssl::md::Md::sha256()).unwrap();
        let mut out = Vec::new();
        ctx.encrypt_to_vec(aes_key, &mut out).unwrap();
        return out;
    }
    let padding = if enc.key_algorithm == RSA_1_5 {
        Padding::PKCS1
    } else {
        Padding::PKCS1_OAEP
    };
    let public = public_key(sp_key);
    let mut out = vec![0u8; public.size() as usize];
    let n = public.public_encrypt(aes_key, &mut out, padding).unwrap();
    out.truncate(n);
    out
}

/// The `EncryptedAssertion` element for `assertion`, encrypted to `sp_key`'s public half.
pub(crate) fn encrypted_assertion(assertion: &str, sp_key: &PKey<Private>, enc: &Enc) -> String {
    let aes_key = random(16);
    let (data_algorithm, cipher_value) = match &enc.data {
        Data::Aes128Cbc { pad, pad_len } => (
            AES128_CBC,
            B64.encode(cbc_encrypt(&aes_key, assertion.as_bytes(), *pad, *pad_len)),
        ),
        Data::Aes128Gcm => (
            AES128_GCM,
            B64.encode(gcm_encrypt(&aes_key, assertion.as_bytes())),
        ),
        Data::Aes256Cbc => (AES256_CBC, B64.encode(random(64))),
        Data::Literal { algorithm, base64 } => (*algorithm, base64.clone()),
    };
    let wrapped = B64.encode(wrap_key(sp_key, &aes_key, enc));
    let digest = enc
        .declared_digest
        .map(|d| format!(r#"<ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="{d}"/>"#))
        .unwrap_or_default()
        + &enc
            .declared_mgf
            .map(|m| format!(r#"<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="{m}"/>"#))
            .unwrap_or_default();
    format!(
        r#"<saml2:EncryptedAssertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="{XENC}" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="{data_algorithm}"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{key_algorithm}">{digest}</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>{wrapped}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{cipher_value}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml2:EncryptedAssertion>"#,
        key_algorithm = enc.key_algorithm,
    )
}

/// A response whose assertion is encrypted to `sp_key`, with the Response signed when asked.
pub(crate) fn encrypted_response(
    idp: &Party,
    sp_key: &PKey<Private>,
    enc: &Enc,
    signed: bool,
) -> String {
    let xml = response_xml(idp, "id-req-1", signed);
    let (before, assertion, after) = split_assertion(&xml);
    let encrypted = encrypted_assertion(assertion, sp_key, enc);
    let spliced = format!("{before}{encrypted}{after}");
    if signed {
        sign(idp, &spliced)
    } else {
        spliced
    }
}

pub(crate) fn parse(sp: &ServiceProvider, xml: &str) -> Result<samael::schema::Assertion, SpError> {
    sp.parse_xml_response(xml, Some(&["id-req-1"]))
}

pub(crate) fn name_id(a: &samael::schema::Assertion) -> &str {
    &a.subject.as_ref().unwrap().name_id.as_ref().unwrap().value
}

// ── Redirect binding ─────────────────────────────────────────────────────────────

#[test]
fn samael_signed_redirect_signs_the_idp_urls_existing_query() {
    let idp = party("idp");
    let sp_party = party("sp");
    let sp = service_provider(&idp.cert, None);
    let request = sp
        .make_authentication_request("https://idp.example.test/sso?tenant=acme")
        .unwrap();
    let url = request
        .signed_redirect("relay-1", &sp_party.key)
        .unwrap()
        .unwrap();
    let query = url.query().unwrap().to_string();
    let (signed_octets, _) = query.rsplit_once("&Signature=").unwrap();
    let signature = url
        .query_pairs()
        .find(|(k, _)| k == "Signature")
        .map(|(_, v)| B64.decode(v.as_bytes()).unwrap())
        .unwrap();
    let public = PKey::from_rsa(public_key(&sp_party.key)).unwrap();
    let verify = |octets: &str| {
        let mut v = Verifier::new(MessageDigest::sha256(), &public).unwrap();
        v.update(octets.as_bytes()).unwrap();
        v.verify(&signature).unwrap()
    };
    // What samael signed starts with the destination's own parameter.
    assert!(signed_octets.starts_with("tenant=acme&SAMLRequest="));
    assert!(verify(signed_octets));
    // SAML Bindings 3.4.4.1 signs `SAMLRequest&RelayState&SigAlg` only: that does not verify.
    let pair = |name: &str| {
        url.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };
    let enc = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    let binding_octets = format!(
        "SAMLRequest={}&RelayState={}&SigAlg={}",
        enc(&pair("SAMLRequest")),
        enc(&pair("RelayState")),
        enc(&pair("SigAlg"))
    );
    assert!(
        !verify(&binding_octets),
        "samael's signed_redirect would have been spec-conformant; the C.3 helper is not needed"
    );
}

// ── Encrypted assertions ─────────────────────────────────────────────────────────

#[test]
fn encrypted_assertion_in_a_signed_response_decrypts_aes128_cbc_and_gcm() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    for enc in [Enc::cbc(Pad::Pkcs7, 5), Enc::gcm()] {
        let xml = encrypted_response(&idp, &sp_party.key, &enc, true);
        let assertion = parse(&sp, &xml).unwrap();
        assert_eq!(name_id(&assertion), "name-id-1");
    }
}

#[test]
fn cbc_decrypts_for_every_padding_length_1_to_16_in_pkcs7_and_iso10126() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    let mut failures = Vec::new();
    for pad in [Pad::Pkcs7, Pad::Iso10126] {
        for pad_len in 1..=16usize {
            let xml = encrypted_response(&idp, &sp_party.key, &Enc::cbc(pad, pad_len), true);
            match parse(&sp, &xml) {
                Ok(a) if name_id(&a) == "name-id-1" => {}
                other => failures.push(format!("{pad:?} {pad_len}: {:?}", other.map(|_| ()))),
            }
        }
    }
    assert!(failures.is_empty(), "CBC failures: {failures:#?}");
}

#[test]
fn an_iso10126_filler_holding_a_gt_sign_still_decrypts() {
    // samael cuts a non-UTF-8 plaintext at its last `>`, so a `>` inside random ISO 10126
    // filler could have hurt; the trailing bytes after the root element are ignored by the
    // parser and it does not.
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    for pad_len in [3usize, 8, 16] {
        let enc = Enc::cbc(Pad::Iso10126WithGt, pad_len);
        let xml = encrypted_response(&idp, &sp_party.key, &enc, true);
        let assertion = parse(&sp, &xml).unwrap();
        assert_eq!(name_id(&assertion), "name-id-1");
    }
}

#[test]
fn a_wrong_rsa_key_fails_with_crypto_provider_error_and_not_failed_to_decrypt() {
    let (idp, sp_party, other) = (party("idp"), party("sp"), party("other"));
    let sp = service_provider(&idp.cert, Some(other.key.clone()));
    for enc in [Enc::cbc(Pad::Pkcs7, 4), Enc::gcm()] {
        let xml = encrypted_response(&idp, &sp_party.key, &enc, true);
        match parse(&sp, &xml) {
            Err(SpError::CryptoProviderError(_)) => {}
            other => panic!("expected CryptoProviderError, got {other:?}"),
        }
    }
}

#[test]
fn an_aes256_assertion_fails_with_crypto_provider_error() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    let enc = Enc {
        data: Data::Aes256Cbc,
        ..Enc::cbc(Pad::Pkcs7, 1)
    };
    let xml = encrypted_response(&idp, &sp_party.key, &enc, true);
    match parse(&sp, &xml) {
        Err(SpError::CryptoProviderError(_)) => {}
        other => panic!("expected CryptoProviderError, got {other:?}"),
    }
}

#[test]
fn a_gcm_cipher_value_shorter_than_the_tag_panics_in_samael() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    // An empty CipherValue does not reach the decryptor: the response no longer parses.
    {
        let enc = Enc {
            data: Data::Literal {
                algorithm: AES128_GCM,
                base64: String::new(),
            },
            ..Enc::gcm()
        };
        let xml = encrypted_response(&idp, &sp_party.key, &enc, true);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parse(&sp, &xml).map(|_| ())
        }));
        assert!(matches!(outcome, Ok(Err(_))), "{outcome:?}");
    }
    // A value shorter than IV plus tag panics inside samael.
    for bytes in [10usize, 27] {
        let enc = Enc {
            data: Data::Literal {
                algorithm: AES128_GCM,
                base64: B64.encode(vec![7u8; bytes]),
            },
            ..Enc::gcm()
        };
        let xml = encrypted_response(&idp, &sp_party.key, &enc, true);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = parse(&sp, &xml);
        }));
        assert!(
            outcome.is_err(),
            "a {bytes}-byte GCM value did not panic: the pre-check in C5 may be unnecessary"
        );
    }
}

#[test]
fn an_oaep_sha256_digest_method_is_ignored_and_fails_opaquely() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    // The declared digest is ignored: a SHA-1 OAEP key that says SHA-256 still decrypts.
    let declared = Enc {
        declared_digest: Some(SHA256_DIGEST),
        ..Enc::gcm()
    };
    let xml = encrypted_response(&idp, &sp_party.key, &declared, true);
    assert!(parse(&sp, &xml).is_ok());
    // A key really wrapped with OAEP-SHA256 fails with the same opaque provider error as a
    // wrong key; the IdP admin learns nothing from it.
    let real = Enc {
        declared_digest: Some(SHA256_DIGEST),
        real_oaep_sha256: true,
        ..Enc::gcm()
    };
    let xml = encrypted_response(&idp, &sp_party.key, &real, true);
    match parse(&sp, &xml) {
        Err(SpError::CryptoProviderError(_)) => {}
        other => panic!("expected CryptoProviderError, got {other:?}"),
    }
    // And a SHA-1 digest declaration is just as fine.
    let sha1 = Enc {
        declared_digest: Some(SHA1_DIGEST),
        ..Enc::gcm()
    };
    let xml = encrypted_response(&idp, &sp_party.key, &sha1, true);
    assert!(parse(&sp, &xml).is_ok());
}

#[test]
fn an_encrypted_assertion_in_an_unsigned_response_is_refused_before_decryption() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    let xml = encrypted_response(&idp, &sp_party.key, &Enc::gcm(), false);
    assert!(xml.contains("EncryptedAssertion") && !xml.contains("SignatureValue"));
    // The same service provider decrypts the signed twin, so the key is not the reason.
    assert!(parse(
        &sp,
        &encrypted_response(&idp, &sp_party.key, &Enc::gcm(), true)
    )
    .is_ok());
    match parse(&sp, &xml) {
        Err(SpError::FailedToValidateSignature) => {}
        other => panic!("expected FailedToValidateSignature, got {other:?}"),
    }
    // With no key at all the unsigned response still fails on the signature, not on the key.
    let keyless = service_provider(&idp.cert, None);
    match parse(&keyless, &xml) {
        Err(SpError::FailedToValidateSignature) => {}
        other => panic!("expected FailedToValidateSignature, got {other:?}"),
    }
}

#[test]
fn a_tampered_ciphertext_fails_the_response_signature_before_decryption() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let sp = service_provider(&idp.cert, Some(sp_party.key.clone()));
    let xml = encrypted_response(&idp, &sp_party.key, &Enc::cbc(Pad::Pkcs7, 3), true);
    // Flip a character of the data CipherValue (the last one in the document).
    let at = xml.rfind("<xenc:CipherValue>").unwrap() + "<xenc:CipherValue>".len() + 20;
    let mut bytes = xml.into_bytes();
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    match parse(&sp, &tampered) {
        Err(SpError::FailedToValidateSignature) => {}
        other => panic!("expected FailedToValidateSignature, got {other:?}"),
    }
}

#[test]
fn reduce_keeps_the_encrypted_assertion_when_the_response_is_signed() {
    let (idp, sp_party) = (party("idp"), party("sp"));
    let xml = encrypted_response(&idp, &sp_party.key, &Enc::gcm(), true);
    let reduced = Crypto::reduce_xml_to_signed_with_allowed_algorithms(
        &xml,
        std::slice::from_ref(&idp.cert),
        ReduceMode::default(),
        Some(&allowed()),
    )
    .unwrap();
    assert!(
        reduced.contains("EncryptedAssertion") && reduced.contains("CipherValue"),
        "the verified, reduced response lost its EncryptedAssertion: {reduced}"
    );
    // The signature element itself is gone from the reduced document.
    assert!(!reduced.contains("SignatureValue"));
}

// ── Logout ───────────────────────────────────────────────────────────────────────

fn logout_request_xml(idp: &Party, id: &str, session_indexes: &[&str]) -> String {
    let mut signature = Signature::template(id, &idp.cert);
    for reference in &mut signature.signed_info.reference {
        reference.digest_method.algorithm = DigestAlgorithm::Sha256;
    }
    let signature = signature.to_string().unwrap();
    let indexes: String = session_indexes
        .iter()
        .map(|s| format!("<samlp:SessionIndex>{s}</samlp:SessionIndex>"))
        .collect();
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{now}" Destination="https://id.example.test/sso/saml/acme/slo"><saml:Issuer>{IDP_ENTITY}</saml:Issuer>{signature}<saml:NameID>name-id-1</saml:NameID>{indexes}</samlp:LogoutRequest>"#,
        now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

#[test]
fn a_signed_logout_request_reduces_with_predigest_and_parses() {
    let idp = party("idp");
    let signed = sign(&idp, &logout_request_xml(&idp, "id-lr-1", &["s-1"]));
    let reduced = Crypto::reduce_xml_to_signed_with_allowed_algorithms(
        &signed,
        std::slice::from_ref(&idp.cert),
        ReduceMode::PreDigest,
        Some(&allowed()),
    )
    .unwrap();
    assert!(reduced.contains("LogoutRequest"), "{reduced}");
    let parsed: samael::schema::LogoutRequest = reduced.parse().unwrap();
    assert_eq!(parsed.id.as_deref(), Some("id-lr-1"));
    assert_eq!(parsed.name_id.unwrap().value, "name-id-1");
    // A different certificate does not verify it.
    let other = party("other");
    assert!(Crypto::reduce_xml_to_signed_with_allowed_algorithms(
        &signed,
        std::slice::from_ref(&other.cert),
        ReduceMode::PreDigest,
        Some(&allowed()),
    )
    .is_err());
    // Nor does a byte changed after signing.
    let tampered = signed.replace("name-id-1", "name-id-2");
    assert!(Crypto::reduce_xml_to_signed_with_allowed_algorithms(
        &tampered,
        std::slice::from_ref(&idp.cert),
        ReduceMode::PreDigest,
        Some(&allowed()),
    )
    .is_err());
    // The certificate really is the one in the template.
    assert!(X509::from_der(idp.cert.der_data()).is_ok());
}

#[test]
fn samael_logout_request_reads_session_index_as_an_attribute_only() {
    let idp = party("idp");
    let xml = logout_request_xml(&idp, "id-lr-2", &["s-1", "s-2"]);
    let unsigned: String = {
        // Drop the signature template: only the shape matters here.
        let start = xml.find("<ds:Signature").unwrap();
        let end = xml.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        format!("{}{}", &xml[..start], &xml[end..])
    };
    // The elements are not read: the field models an attribute. (A parse error is just as
    // good: either way samael cannot report both indexes.)
    if let Ok(parsed) = unsigned.parse::<samael::schema::LogoutRequest>() {
        assert_eq!(parsed.session_index, None);
    }
    // Our own `SessionIndex` elements are therefore parsed by C6's reader, not by samael.
    assert_eq!(unsigned.matches("<samlp:SessionIndex>").count(), 2);
}

#[test]
fn samael_logout_response_round_trips_and_escapes_attributes() {
    use samael::schema::{Issuer, LogoutResponse, Status, StatusCode};
    let destination = r#"https://idp.example.test/slo?a="1"&b=<x>"#;
    let response = LogoutResponse {
        id: Some("id-lo-1".to_string()),
        in_response_to: Some("id-lr-1".to_string()),
        version: Some("2.0".to_string()),
        issue_instant: Some(chrono::Utc::now()),
        destination: Some(destination.to_string()),
        consent: None,
        issuer: Some(Issuer {
            value: Some(SP_ENTITY.to_string()),
            ..Issuer::default()
        }),
        signature: None,
        status: Some(Status {
            status_code: StatusCode {
                value: Some("urn:oasis:names:tc:SAML:2.0:status:Success".to_string()),
            },
            status_message: None,
            status_detail: None,
        }),
    };
    let xml = response.to_string().unwrap();
    // Markup in an attribute value is escaped, never written raw.
    assert!(!xml.contains(r#"a="1""#), "{xml}");
    assert!(!xml.contains("<x>"), "{xml}");
    assert!(xml.contains("&quot;") && xml.contains("&lt;x&gt;") && xml.contains("&amp;b="));
    let parsed: LogoutResponse = xml.parse().unwrap();
    assert_eq!(parsed.destination.as_deref(), Some(destination));
    assert_eq!(parsed.in_response_to.as_deref(), Some("id-lr-1"));
    assert_eq!(
        parsed.status.unwrap().status_code.value.as_deref(),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
}
