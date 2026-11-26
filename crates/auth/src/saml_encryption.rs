//! The policy for encrypted SAML assertions (enterprise SSO phase C, C5): what Treato ID decrypts,
//! decided from a scan of the Response XML **before** samael sees any ciphertext.
//!
//! samael 0.0.22 decrypts `EncryptedAssertion` with RSA-OAEP (SHA-1 only, whatever the
//! `DigestMethod` says) or RSA-1_5 for the key and AES-128-CBC or AES-128-GCM for the data, and
//! it **panics** on a GCM `CipherValue` shorter than IV plus tag (pinned by the C0 spike tests).
//! RSA-1_5 key transport is the Bleichenbacher oracle of XML Encryption, so it is refused even
//! though samael could do it. The scan is a `quick-xml` event pass: no tree, no entity
//! expansion, and a `DOCTYPE` is refused.
//!
//! Decryption itself, and the order in which an organization's keys are tried, are in
//! `saml::SamlSp::parse_response`. The Response signature is the only authentication of an
//! encrypted assertion (samael never verifies a signature inside the decrypted one), and it is
//! checked by samael before it decrypts.

use base64::Engine as _;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::saml::SamlError;

const KEY_OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const KEY_RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
const KEY_OAEP_ENC11: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const DIGEST_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const MGF1_SHA1: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha1";
const AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";

/// Longest base64 text kept for one `CipherValue` while scanning (the whole response is capped at
/// 256 KiB of base64 before it gets here).
const MAX_CIPHER_TEXT: usize = 256 * 1024;

/// What the scan found in the `EncryptedAssertion` of a Response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EncryptionShape {
    /// `EncryptedAssertion` elements in the document.
    pub assertions: usize,
    /// `EncryptedKey` elements in the document (one is expected).
    pub keys: usize,
    /// `Algorithm` of the key's `EncryptionMethod`.
    pub key_algorithm: Option<String>,
    /// `Algorithm` of the `DigestMethod` inside it, when present.
    pub key_digest: Option<String>,
    /// `Algorithm` of an `MGF` element inside it, when present.
    pub key_mgf: Option<String>,
    /// `Algorithm` of the data's `EncryptionMethod`.
    pub data_algorithm: Option<String>,
    /// Decoded length of the data `CipherValue`: `None` when there is none or it is not base64.
    pub data_cipher_len: Option<usize>,
}

fn local(e: &BytesStart<'_>) -> String {
    String::from_utf8_lossy(e.local_name().as_ref()).into_owned()
}

fn algorithm(e: &BytesStart<'_>) -> Option<String> {
    e.attributes().flatten().find_map(|a| {
        (a.key.local_name().as_ref() == b"Algorithm")
            .then(|| {
                a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .ok()
                    .map(|v| v.into_owned())
            })
            .flatten()
    })
}

/// Which `CipherValue` the text being read belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Data,
    Key,
}

/// Scan `xml` (the decoded Response) for an `EncryptedAssertion` and describe it. `Ok(None)`
/// when there is none. A document that is not well-formed, or that has a `DOCTYPE`, is refused.
pub fn scan_encryption(xml: &str) -> Result<Option<EncryptionShape>, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<String> = Vec::new();
    let mut shape = EncryptionShape::default();
    let mut reading: Option<(Cipher, String)> = None;
    let mut data_text: Option<String> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                visit(&e, &stack, &mut shape);
                let name = local(&e);
                if name == "CipherValue" {
                    reading = cipher_of(&stack).map(|c| (c, String::new()));
                }
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                visit(&e, &stack, &mut shape);
                // An empty `CipherValue` is a value of zero bytes.
                if local(&e) == "CipherValue" && cipher_of(&stack) == Some(Cipher::Data) {
                    data_text = Some(String::new());
                }
            }
            Ok(Event::End(_)) => {
                if stack.pop().as_deref() == Some("CipherValue") {
                    if let Some((Cipher::Data, text)) = reading.take() {
                        data_text = Some(text);
                    }
                    reading = None;
                }
            }
            Ok(Event::Text(t)) => {
                if let Some((_, text)) = reading.as_mut() {
                    let piece = t.decode().map_err(|_| malformed())?;
                    if text.len() + piece.len() > MAX_CIPHER_TEXT {
                        return Err(malformed());
                    }
                    text.push_str(&piece);
                }
            }
            Ok(Event::CData(t)) => {
                if let Some((_, text)) = reading.as_mut() {
                    let piece = t.decode().map_err(|_| malformed())?;
                    if text.len() + piece.len() > MAX_CIPHER_TEXT {
                        return Err(malformed());
                    }
                    text.push_str(&piece);
                }
            }
            // `&#13;` and `&#10;` are how some IdPs wrap base64; samael's decoder drops line ends
            // too. Anything else inside a value is not base64.
            Ok(Event::GeneralRef(r)) => {
                if reading.is_some() {
                    let name = r.decode().map_err(|_| malformed())?;
                    if !matches!(name.as_ref(), "#13" | "#10" | "#xD" | "#xA" | "#xd" | "#xa") {
                        return Err(malformed());
                    }
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(SamlError::Verification(
                    "a document type declaration is not allowed".to_string(),
                ))
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(malformed()),
        }
    }
    if shape.assertions == 0 {
        return Ok(None);
    }
    shape.data_cipher_len = data_text.and_then(|text| {
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .ok()
            .map(|bytes| bytes.len())
    });
    Ok(Some(shape))
}

fn malformed() -> SamlError {
    SamlError::Verification("response is not well-formed XML".to_string())
}

/// The cipher a `CipherValue` is for, from the elements around it:
/// `EncryptedData > CipherData > CipherValue` or `EncryptedKey > CipherData > CipherValue`.
fn cipher_of(stack: &[String]) -> Option<Cipher> {
    let [.., parent, cipher_data] = stack else {
        return None;
    };
    if cipher_data != "CipherData" {
        return None;
    }
    match parent.as_str() {
        "EncryptedData" => Some(Cipher::Data),
        "EncryptedKey" => Some(Cipher::Key),
        _ => None,
    }
}

fn visit(e: &BytesStart<'_>, stack: &[String], shape: &mut EncryptionShape) {
    let name = local(e);
    let parent = stack.last().map(String::as_str);
    let grand = stack.len().checked_sub(2).map(|i| stack[i].as_str());
    match (name.as_str(), parent, grand) {
        ("EncryptedAssertion", _, _) => shape.assertions += 1,
        ("EncryptedKey", _, _) => shape.keys += 1,
        // The data's method hangs off `EncryptedData`, the key's off `EncryptedKey`.
        ("EncryptionMethod", Some("EncryptedData"), _) => {
            shape.data_algorithm = shape.data_algorithm.take().or_else(|| algorithm(e));
        }
        ("EncryptionMethod", Some("EncryptedKey"), _) => {
            shape.key_algorithm = shape.key_algorithm.take().or_else(|| algorithm(e));
        }
        ("DigestMethod", Some("EncryptionMethod"), Some("EncryptedKey")) => {
            shape.key_digest = shape.key_digest.take().or_else(|| algorithm(e));
        }
        ("MGF", Some("EncryptionMethod"), Some("EncryptedKey")) => {
            shape.key_mgf = shape.key_mgf.take().or_else(|| algorithm(e));
        }
        _ => {}
    }
}

/// A short name for a data cipher, for the audit reason and the admin's test result.
fn data_name(uri: &str) -> &'static str {
    match uri {
        AES128_CBC => "aes128-cbc",
        AES128_GCM => "aes128-gcm",
        "http://www.w3.org/2001/04/xmlenc#aes192-cbc" => "aes192-cbc",
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc" => "aes256-cbc",
        "http://www.w3.org/2009/xmlenc11#aes192-gcm" => "aes192-gcm",
        "http://www.w3.org/2009/xmlenc11#aes256-gcm" => "aes256-gcm",
        "http://www.w3.org/2001/04/xmlenc#tripledes-cbc" => "tripledes-cbc",
        _ => "unknown-cipher",
    }
}

fn key_name(uri: &str) -> &'static str {
    match uri {
        KEY_OAEP_MGF1P => "rsa-oaep-mgf1p",
        KEY_RSA_1_5 => "rsa-1_5",
        KEY_OAEP_ENC11 => "rsa-oaep-xmlenc11",
        _ => "unknown-key-transport",
    }
}

/// Decide whether Treato ID decrypts what `shape` describes. `Ok` is the data cipher's name;
/// `Err` is [`SamlError::EncryptionUnsupported`] with the name of what is refused. Every limit
/// here is one samael either ignores (the OAEP digest and MGF), cannot do (AES-192, AES-256,
/// 3DES), should not be asked to do (RSA-1_5), or panics on (a short or empty `CipherValue`).
pub fn check_encryption_policy(shape: &EncryptionShape) -> Result<&'static str, SamlError> {
    if shape.assertions != 1 {
        return Err(SamlError::EncryptionUnsupported(
            "more-than-one-encrypted-assertion",
        ));
    }
    if shape.keys > 1 {
        return Err(SamlError::EncryptionUnsupported(
            "more-than-one-encrypted-key",
        ));
    }
    // The key: RSA-OAEP with the MGF1P identifier only. RSA-1_5 is the Bleichenbacher oracle;
    // `xmlenc11#rsa-oaep` names its own digest and MGF, which samael would ignore.
    match shape.key_algorithm.as_deref() {
        Some(KEY_OAEP_MGF1P) => {}
        Some(other) => return Err(SamlError::EncryptionUnsupported(key_name(other))),
        None => return Err(SamlError::EncryptionUnsupported("missing-key-transport")),
    }
    // samael's OAEP is SHA-1 with MGF1-SHA-1 whatever the document says, so an IdP that asks for
    // anything else would get an opaque failure: it gets a name instead.
    if shape
        .key_digest
        .as_deref()
        .is_some_and(|d| d != DIGEST_SHA1)
    {
        return Err(SamlError::EncryptionUnsupported("oaep-digest-not-sha1"));
    }
    if shape.key_mgf.as_deref().is_some_and(|m| m != MGF1_SHA1) {
        return Err(SamlError::EncryptionUnsupported("oaep-mgf-not-mgf1sha1"));
    }
    let data = shape.data_algorithm.as_deref();
    let name = match data {
        Some(AES128_CBC) | Some(AES128_GCM) => data_name(data.unwrap_or_default()),
        Some(other) => return Err(SamlError::EncryptionUnsupported(data_name(other))),
        None => return Err(SamlError::EncryptionUnsupported("missing-cipher")),
    };
    // The data CipherValue must exist, be base64 and be long enough for its cipher. CBC: IV plus
    // whole blocks. GCM: 12-byte IV plus the 16-byte tag (samael slices without checking).
    let Some(len) = shape.data_cipher_len else {
        return Err(SamlError::EncryptionUnsupported("malformed-cipher-value"));
    };
    let long_enough = match data {
        Some(AES128_CBC) => len >= 32 && len % 16 == 0,
        _ => len >= 28,
    };
    if !long_enough {
        return Err(SamlError::EncryptionUnsupported("malformed-cipher-value"));
    }
    Ok(name)
}

/// The algorithm identifiers an encrypted assertion asked for, kept for the audit row and the
/// admin's test result of a refusal (never key material, never ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefusedAlgorithms {
    /// `EncryptedKey`'s `EncryptionMethod` (the key transport).
    pub key_transport: Option<String>,
    /// The OAEP `DigestMethod` inside it.
    pub key_digest: Option<String>,
    /// The OAEP `MGF` inside it.
    pub key_mgf: Option<String>,
    /// `EncryptedData`'s `EncryptionMethod` (the data cipher).
    pub data_encryption: Option<String>,
}

impl RefusedAlgorithms {
    /// `(field, identifier)` pairs for the fields that were present, in a fixed order.
    pub fn fields(&self) -> Vec<(&'static str, &str)> {
        [
            ("key_transport", &self.key_transport),
            ("key_digest", &self.key_digest),
            ("key_mgf", &self.key_mgf),
            ("data_encryption", &self.data_encryption),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.as_deref().map(|v| (k, v)))
        .collect()
    }
}

/// Longest identifier recorded as is.
const MAX_RECORDED_ALGORITHM: usize = 120;

/// An algorithm identifier as it may be stored. The scan runs **before** the Response signature
/// is checked, so the value is anyone's input: only a URI of plain characters and a sensible
/// length is kept (every identifier of XML Encryption and XML Signature is one); anything else is
/// `unrecognised`.
fn recordable(uri: &str) -> String {
    let plain = !uri.is_empty()
        && uri.len() <= MAX_RECORDED_ALGORITHM
        && (uri.starts_with("http://") || uri.starts_with("https://") || uri.starts_with("urn:"))
        && uri
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '_' | '#' | '-'));
    if plain {
        uri.to_string()
    } else {
        "unrecognised".to_string()
    }
}

/// The algorithms a Response's encrypted assertion asked for, read again from the base64
/// `SAMLResponse` after a refusal. `None` when the message has no encrypted assertion, is too
/// large or is not well-formed.
pub fn refused_algorithms(saml_response_b64: &str) -> Option<RefusedAlgorithms> {
    if saml_response_b64.len() > crate::saml::MAX_RESPONSE_B64_BYTES {
        return None;
    }
    let compact: String = saml_response_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .ok()?;
    let xml = String::from_utf8(bytes).ok()?;
    if !xml.contains("EncryptedAssertion") {
        return None;
    }
    let shape = scan_encryption(&xml).ok()??;
    Some(RefusedAlgorithms {
        key_transport: shape.key_algorithm.as_deref().map(recordable),
        key_digest: shape.key_digest.as_deref().map(recordable),
        key_mgf: shape.key_mgf.as_deref().map(recordable),
        data_encryption: shape.data_algorithm.as_deref().map(recordable),
    })
}

/// Whether the base64 `SAMLResponse` mentions an `EncryptedAssertion` at all: a hint for the
/// audit reason when the verification task failed, before anything is known about the message.
pub fn mentions_encrypted_assertion(saml_response_b64: &str) -> bool {
    if saml_response_b64.len() > crate::saml::MAX_RESPONSE_B64_BYTES {
        return false;
    }
    let compact: String = saml_response_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .ok()
        .is_some_and(|bytes| {
            bytes
                .windows(b"EncryptedAssertion".len())
                .any(|w| w == b"EncryptedAssertion")
        })
}
