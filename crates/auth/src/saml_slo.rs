//! Single logout, the pure part (enterprise SSO phase C, C6): verify an IdP-initiated
//! `LogoutRequest` and build the signed `LogoutResponse`. No database, no cache, no session.
//!
//! **Verification comes first.** Nothing a request names is acted on until its signature has been
//! checked against the connection's IdP certificates:
//!
//! * **HTTP-Redirect**: the signed octets are rebuilt from the **raw** query pieces in the fixed
//!   order of SAML Bindings 3.4.4.1, `SAMLRequest=<as sent>[&RelayState=<as sent>]&SigAlg=<as
//!   sent>`, never re-encoded. The parameters may come in any order, but one that repeats is
//!   refused. `SigAlg` must be RSA with SHA-256, 384 or 512 (SHA-1 and ECDSA are refused on this
//!   binding), and the signature is checked with `openssl::sign::Verifier` over those octets: a
//!   thin call into a vetted library, not samael's URL-verifying type (it panics on attacker input) and not hand-written crypto.
//! * **POST**: xmlsec's reduce (`PreDigest`) with the same allowed algorithms as responses, so a
//!   signature wrapped around other content cannot survive; only the reduced XML is parsed.
//!
//! The request is then parsed with `quick-xml` events (samael's `LogoutRequest` reads
//! `SessionIndex` as an attribute and has no `NotOnOrAfter`, `BaseID` or `EncryptedID`): no DTD,
//! no entity expansion, size-capped. `EncryptedID` and `BaseID` in place of a `NameID` are
//! refused. Semantics: version, issuer, destination, freshness, the id's charset, and the
//! sizes of the NameID and the `SessionIndex` list. Replay (the id claim in the cache) is the
//! caller's, after this returns.
//!
//! The answer is a `LogoutResponse` built with samael's type (its writer escapes attributes) and
//! signed through [`crate::saml::redirect_binding_url`].

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use openssl::hash::MessageDigest;
use openssl::pkey::Id;
use openssl::sign::Verifier;
use openssl::x509::X509;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use samael::crypto::{CertificateDer, Crypto, CryptoProvider, ReduceMode};
use samael::schema::{Issuer, LogoutResponse, Status, StatusCode};
use samael::traits::ToXml;
use url::Url;
use uuid::Uuid;

use crate::saml::{allowed_signature_algorithms, redirect_binding_url, SamlError, CLOCK_SKEW};
use crate::saml_keys::SpKeys;

/// The request is refused above this many bytes after it is inflated (or decoded, POST).
pub const MAX_REQUEST_BYTES: usize = 32 * 1024;
/// The base64 `SAMLRequest` of a redirect is refused above this length, before it is decoded.
pub const MAX_REDIRECT_PARAM_BYTES: usize = 16 * 1024;
/// A request older than this (by its `IssueInstant`) is stale.
pub const MAX_AGE: Duration = Duration::minutes(5);
/// Most `SessionIndex` elements read.
pub const MAX_SESSION_INDEXES: usize = 16;
/// Longest `NameID` read, in bytes.
pub const MAX_NAME_ID_BYTES: usize = 512;
/// `RelayState` is echoed back only up to this length (SAML Bindings 3.4.3).
pub const MAX_RELAY_STATE_BYTES: usize = 80;

const SIG_ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SIG_ALG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const SIG_ALG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

/// Why a logout request was not accepted. Each is an audit reason (`Organization.Sso.LogoutRefused`
/// `metadata.reason`); the answer to the browser is the same page for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No valid IdP signature (missing, wrong algorithm, wrong key, wrapped).
    BadSignature,
    /// Too old, in the future, or past its `NotOnOrAfter`.
    Stale,
    WrongIssuer,
    WrongDestination,
    /// Not well-formed, over a limit, a repeated parameter, an encrypted or base id, a bad id.
    Malformed,
}

impl Refusal {
    /// The audit reason code.
    pub fn code(self) -> &'static str {
        match self {
            Self::BadSignature => "bad_signature",
            Self::Stale => "stale",
            Self::WrongIssuer => "wrong_issuer",
            Self::WrongDestination => "wrong_destination",
            Self::Malformed => "malformed",
        }
    }
}

/// A `LogoutRequest` that passed every check here. `session_indexes` are read and never used to
/// narrow what ends (design Q3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    pub id: String,
    pub issue_instant: DateTime<Utc>,
    pub not_on_or_after: Option<DateTime<Utc>>,
    pub issuer: String,
    pub destination: Option<String>,
    /// The NameID as the exact trimmed string the request carried.
    pub name_id: String,
    pub session_indexes: Vec<String>,
}

/// What a request is checked against: the connection and this endpoint.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    /// The connection's `idp_entity_id`.
    pub idp_entity_id: &'a str,
    /// This organization's SLO URL: a request that names a destination must name this one.
    pub destination: &'a str,
    /// The connection's IdP signing certificates, DER.
    pub idp_certificates: &'a [Vec<u8>],
    pub now: DateTime<Utc>,
}

/// A verified Redirect-binding request with the `RelayState` it carried (decoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRedirect {
    pub request: LogoutRequest,
    pub relay_state: Option<String>,
}

/// `%XX` decoding of a raw query value. `+` stays `+` (base64 has it; a sender that did not
/// encode it still sent a `+`). `None` for a bad escape or non-UTF-8 text where UTF-8 is wanted.
fn percent_decode(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes.get(i + 1..i + 3)?;
            // Two hex digits, nothing else (`u8::from_str_radix` would take `+f`).
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let hex = std::str::from_utf8(pair).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

/// The four parameters of the redirect binding, raw, each at most once.
#[derive(Default)]
struct Pieces<'a> {
    request: Option<&'a str>,
    relay: Option<&'a str>,
    sig_alg: Option<&'a str>,
    signature: Option<&'a str>,
}

fn split_query(query: &str) -> Result<Pieces<'_>, Refusal> {
    let mut pieces = Pieces::default();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        let slot = match name {
            "SAMLRequest" => &mut pieces.request,
            "RelayState" => &mut pieces.relay,
            "SigAlg" => &mut pieces.sig_alg,
            "Signature" => &mut pieces.signature,
            // Other parameters (an IdP's own) are outside the signed octets and ignored.
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(Refusal::Malformed);
        }
    }
    Ok(pieces)
}

fn digest_of(sig_alg: &str) -> Option<MessageDigest> {
    match sig_alg {
        SIG_ALG_RSA_SHA256 => Some(MessageDigest::sha256()),
        SIG_ALG_RSA_SHA384 => Some(MessageDigest::sha384()),
        SIG_ALG_RSA_SHA512 => Some(MessageDigest::sha512()),
        _ => None,
    }
}

/// Verify an HTTP-Redirect `LogoutRequest`. `raw_query` is the request's query string exactly as
/// received (not parsed and re-encoded).
pub fn verify_redirect(raw_query: &str, ctx: &Context<'_>) -> Result<VerifiedRedirect, Refusal> {
    let pieces = split_query(raw_query)?;
    let request = pieces.request.ok_or(Refusal::Malformed)?;
    // No signature, or no say of how: the request is unsigned.
    let sig_alg = pieces.sig_alg.ok_or(Refusal::BadSignature)?;
    let signature = pieces.signature.ok_or(Refusal::BadSignature)?;
    if request.len() > MAX_REDIRECT_PARAM_BYTES {
        return Err(Refusal::Malformed);
    }
    let sig_alg_decoded = String::from_utf8(percent_decode(sig_alg).ok_or(Refusal::BadSignature)?)
        .map_err(|_| Refusal::BadSignature)?;
    let digest = digest_of(&sig_alg_decoded).ok_or(Refusal::BadSignature)?;
    let signature = percent_decode(signature)
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim().as_bytes())
                .ok()
        })
        .ok_or(Refusal::BadSignature)?;
    // Rebuild the octets in the binding's fixed order, from the raw pieces.
    let mut octets = format!("SAMLRequest={request}");
    if let Some(relay) = pieces.relay {
        octets.push_str(&format!("&RelayState={relay}"));
    }
    octets.push_str(&format!("&SigAlg={sig_alg}"));
    let verified = ctx.idp_certificates.iter().any(|der| {
        let Ok(cert) = X509::from_der(der) else {
            return false;
        };
        let Ok(public) = cert.public_key() else {
            return false;
        };
        // RSA only on this binding.
        if public.id() != Id::RSA {
            return false;
        }
        Verifier::new(digest, &public)
            .and_then(|mut v| {
                v.update(octets.as_bytes())?;
                v.verify(&signature)
            })
            .unwrap_or(false)
    });
    if !verified {
        return Err(Refusal::BadSignature);
    }
    // Only now is the message read.
    let deflated = percent_decode(request)
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim().as_bytes())
                .ok()
        })
        .ok_or(Refusal::Malformed)?;
    let xml = inflate(&deflated)?;
    let request = parse_logout_request(&xml)?;
    check(&request, ctx)?;
    // RelayState is an opaque form-encoded string: `+` is a space in it.
    let relay_state = pieces.relay.and_then(|raw| {
        url::form_urlencoded::parse(format!("r={raw}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
    });
    Ok(VerifiedRedirect {
        request,
        relay_state,
    })
}

fn inflate(deflated: &[u8]) -> Result<String, Refusal> {
    use std::io::Read as _;
    let mut out = String::new();
    let read = flate2::read::DeflateDecoder::new(deflated)
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_string(&mut out)
        .map_err(|_| Refusal::Malformed)?;
    if read > MAX_REQUEST_BYTES {
        return Err(Refusal::Malformed);
    }
    Ok(out)
}

/// Verify a POST-binding `LogoutRequest` (`SAMLRequest`, base64 XML).
pub fn verify_post(saml_request_b64: &str, ctx: &Context<'_>) -> Result<LogoutRequest, Refusal> {
    // The base64 text is a little over four thirds of the XML.
    if saml_request_b64.len() > MAX_REQUEST_BYTES * 2 {
        return Err(Refusal::Malformed);
    }
    let compact: String = saml_request_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| Refusal::Malformed)?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(Refusal::Malformed);
    }
    let xml = String::from_utf8(bytes).map_err(|_| Refusal::Malformed)?;
    // A DTD is refused before libxml sees the document.
    refuse_doctype(&xml)?;
    let certs: Vec<CertificateDer> = ctx
        .idp_certificates
        .iter()
        .map(|d| CertificateDer::from(d.clone()))
        .collect();
    if certs.is_empty() {
        return Err(Refusal::BadSignature);
    }
    // Only what the signature covers comes back, with the same algorithms as responses.
    let reduced = Crypto::reduce_xml_to_signed_with_allowed_algorithms(
        &xml,
        &certs,
        ReduceMode::PreDigest,
        Some(&allowed_signature_algorithms()),
    )
    .map_err(|_| Refusal::BadSignature)?;
    let request = parse_logout_request(&reduced)?;
    check(&request, ctx)?;
    Ok(request)
}

fn refuse_doctype(xml: &str) -> Result<(), Refusal> {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => return Err(Refusal::Malformed),
            Ok(Event::Start(_)) | Ok(Event::Empty(_)) | Ok(Event::Eof) => return Ok(()),
            Ok(_) => {}
            Err(_) => return Err(Refusal::Malformed),
        }
    }
}

fn attr(e: &BytesStart<'_>, name: &[u8]) -> Option<String> {
    e.attributes().flatten().find_map(|a| {
        (a.key.local_name().as_ref() == name)
            .then(|| {
                a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .ok()
                    .map(|v| v.into_owned())
            })
            .flatten()
    })
}

fn parse_time(raw: &str) -> Result<DateTime<Utc>, Refusal> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| Refusal::Malformed)
}

/// What a text value inside `Issuer`, `NameID` or `SessionIndex` belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Issuer,
    NameId,
    SessionIndex,
}

/// A character or predefined entity reference inside a value.
fn resolve_ref(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let digits = name.strip_prefix('#')?;
            let code = match digits.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => digits.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

/// Close the value being read, if any, into the field it belongs to.
fn finish_field(
    field: &mut Option<(Field, String)>,
    issuer: &mut Option<String>,
    name_id: &mut Option<String>,
    session_indexes: &mut Vec<String>,
) -> Result<(), Refusal> {
    if let Some((kind, text)) = field.take() {
        let text = text.trim().to_string();
        match kind {
            Field::Issuer => {
                issuer.get_or_insert(text);
            }
            Field::NameId => {
                // A second NameID is not a request about one person.
                if name_id.is_some() {
                    return Err(Refusal::Malformed);
                }
                *name_id = Some(text);
            }
            Field::SessionIndex => session_indexes.push(text),
        }
    }
    Ok(())
}

/// Parse a `LogoutRequest` document. The root must be `LogoutRequest`; no DTD; `EncryptedID` and
/// `BaseID` are refused; `ID`, `Version`, `IssueInstant` and a `NameID` are required. The checks
/// that need the connection are [`check`]'s.
pub fn parse_logout_request(xml: &str) -> Result<LogoutRequest, Refusal> {
    if xml.len() > MAX_REQUEST_BYTES {
        return Err(Refusal::Malformed);
    }
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut root_seen = false;
    let mut field: Option<(Field, String)> = None;
    let (mut id, mut version, mut issue_instant, mut not_on_or_after, mut destination) =
        (None, None, None, None, None);
    let (mut issuer, mut name_id): (Option<String>, Option<String>) = (None, None);
    let mut session_indexes: Vec<String> = Vec::new();
    let mut session_index_count = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => return Err(Refusal::Malformed),
            Ok(ev @ (Event::Start(_) | Event::Empty(_))) => {
                let empty = matches!(ev, Event::Empty(_));
                let (Event::Start(e) | Event::Empty(e)) = ev else {
                    return Err(Refusal::Malformed);
                };
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if !root_seen {
                    if name != "LogoutRequest" {
                        return Err(Refusal::Malformed);
                    }
                    root_seen = true;
                    id = attr(&e, b"ID");
                    version = attr(&e, b"Version");
                    issue_instant = attr(&e, b"IssueInstant");
                    not_on_or_after = attr(&e, b"NotOnOrAfter");
                    destination = attr(&e, b"Destination");
                } else if depth == 1 {
                    match name.as_str() {
                        "EncryptedID" | "BaseID" => return Err(Refusal::Malformed),
                        "Issuer" => field = Some((Field::Issuer, String::new())),
                        "NameID" => field = Some((Field::NameId, String::new())),
                        "SessionIndex" => {
                            session_index_count += 1;
                            if session_index_count > MAX_SESSION_INDEXES {
                                return Err(Refusal::Malformed);
                            }
                            field = Some((Field::SessionIndex, String::new()));
                        }
                        _ => {}
                    }
                }
                if empty {
                    // `<NameID/>` is a value of nothing: close it at once.
                    finish_field(&mut field, &mut issuer, &mut name_id, &mut session_indexes)?;
                } else {
                    depth += 1;
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    finish_field(&mut field, &mut issuer, &mut name_id, &mut session_indexes)?;
                }
            }
            Ok(Event::Text(t)) => {
                if let Some((_, text)) = field.as_mut() {
                    text.push_str(&t.decode().map_err(|_| Refusal::Malformed)?);
                    if text.len() > MAX_NAME_ID_BYTES * 4 {
                        return Err(Refusal::Malformed);
                    }
                }
            }
            Ok(Event::CData(t)) => {
                if let Some((_, text)) = field.as_mut() {
                    text.push_str(&t.decode().map_err(|_| Refusal::Malformed)?);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Some((_, text)) = field.as_mut() {
                    let name = r.decode().map_err(|_| Refusal::Malformed)?;
                    text.push(resolve_ref(&name).ok_or(Refusal::Malformed)?);
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(Refusal::Malformed),
        }
    }
    if !root_seen || depth != 0 {
        return Err(Refusal::Malformed);
    }
    let name_id = name_id.ok_or(Refusal::Malformed)?;
    if version.as_deref() != Some("2.0") {
        return Err(Refusal::Malformed);
    }
    Ok(LogoutRequest {
        id: id.ok_or(Refusal::Malformed)?,
        issue_instant: parse_time(&issue_instant.ok_or(Refusal::Malformed)?)?,
        not_on_or_after: not_on_or_after.as_deref().map(parse_time).transpose()?,
        issuer: issuer.unwrap_or_default(),
        destination,
        name_id,
        session_indexes,
    })
}

/// `[A-Za-z0-9_.:-]{1,128}`: an id that is safe to echo into the response and to key a cache with.
pub fn id_is_safe(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// The checks that need the connection and the clock. Run after the signature verified.
pub fn check(request: &LogoutRequest, ctx: &Context<'_>) -> Result<(), Refusal> {
    if !id_is_safe(&request.id) {
        return Err(Refusal::Malformed);
    }
    if request.name_id.is_empty() || request.name_id.len() > MAX_NAME_ID_BYTES {
        return Err(Refusal::Malformed);
    }
    if request.issuer != ctx.idp_entity_id {
        return Err(Refusal::WrongIssuer);
    }
    if request
        .destination
        .as_deref()
        .is_some_and(|d| d != ctx.destination)
    {
        return Err(Refusal::WrongDestination);
    }
    let age = ctx.now - request.issue_instant;
    if age > MAX_AGE || -age > CLOCK_SKEW {
        return Err(Refusal::Stale);
    }
    if request
        .not_on_or_after
        .is_some_and(|t| t + CLOCK_SKEW < ctx.now)
    {
        return Err(Refusal::Stale);
    }
    Ok(())
}

/// The `LogoutResponse` (Success) for `request_id`, as XML. Built with samael's type, whose
/// writer escapes attribute values; the request id is checked against [`id_is_safe`] first.
pub fn logout_response_xml(
    request_id: &str,
    destination: &str,
    sp_entity_id: &str,
    now: DateTime<Utc>,
) -> Result<String, SamlError> {
    if !id_is_safe(request_id) {
        return Err(SamlError::Config("logout request id is not safe to echo"));
    }
    let response = LogoutResponse {
        id: Some(format!("id-{}", Uuid::new_v4().simple())),
        in_response_to: Some(request_id.to_string()),
        version: Some("2.0".to_string()),
        issue_instant: Some(now),
        destination: Some(destination.to_string()),
        consent: None,
        issuer: Some(Issuer {
            value: Some(sp_entity_id.to_string()),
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
    response
        .to_string()
        .map_err(|e| SamlError::Verification(e.to_string()))
}

/// The redirect that answers a logout request: `303` to the IdP's logout URL with a signed
/// `SAMLResponse` (Success) and the request's `RelayState` echoed back as an opaque string, only
/// when it is at most [`MAX_RELAY_STATE_BYTES`], signed with the organization's active SP key.
/// `idp_slo_url` is the connection's stored URL, validated again here: never a value from the
/// request.
pub fn logout_response_url(
    idp_slo_url: &str,
    request_id: &str,
    relay_state: Option<&str>,
    sp_entity_id: &str,
    keys: &SpKeys,
    now: DateTime<Utc>,
) -> Result<Url, SamlError> {
    let url = crate::saml::validate_https_endpoint(idp_slo_url)?;
    let xml = logout_response_xml(request_id, url.as_str(), sp_entity_id, now)?;
    let relay = relay_state.filter(|r| !r.is_empty() && r.len() <= MAX_RELAY_STATE_BYTES);
    redirect_binding_url(
        url.as_str(),
        "SAMLResponse",
        &xml,
        relay,
        keys.active.private_key(),
    )
}

#[cfg(test)]
mod tests {
    use super::percent_decode;

    #[test]
    fn percent_decoding_takes_exactly_two_hex_digits() {
        assert_eq!(percent_decode("a%20b+c").unwrap(), b"a b+c");
        assert_eq!(percent_decode("%2B%2f%3D").unwrap(), b"+/=");
        // `from_str_radix` alone would read `+f` as 15 and `-1` as an error of another kind.
        for bad in ["%+f", "%-1", "%g0", "%0", "%", "abc%2", "%%20"] {
            assert!(percent_decode(bad).is_none(), "{bad}");
        }
    }
}
