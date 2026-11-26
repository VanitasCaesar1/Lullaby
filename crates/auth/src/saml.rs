//! SAML 2.0 service provider on the `samael` crate (Phase 4 item 7).
//!
//! This module is a thin wrapper. Nothing here parses or verifies XML signatures: `samael`
//! (libxmlsec1 underneath) reduces the response to its signed part, so signature wrapping is
//! handled there, and checks Destination, InResponseTo, IssueInstant, Issuer, Status,
//! NotBefore/NotOnOrAfter, the audience and the bearer SubjectConfirmation. What the wrapper adds:
//!
//! - the settings samael leaves open: only RSA-SHA2 and ECDSA-SHA2 signatures (never SHA-1), 3
//!   minutes of clock skew, 5 minutes between IssueInstant and arrival;
//! - at least one IdP signing certificate (samael skips verification when it has none);
//! - InResponseTo is pinned to the request we sent whenever we have one, even on a service
//!   provider that also accepts unsolicited responses (samael's flag is global, ours is
//!   per call);
//! - an assertion without an `ID`, a NameID, an issuer or an audience restriction for us is
//!   refused;
//! - a 256 KiB cap on the response before it is decoded;
//! - IdP metadata parsing (every signing certificate, for rollover) and a metadata fetch that
//!   refuses non-https URLs and private addresses.
//!
//! Replay detection (assertion ID seen before) is not in samael; the API handler does it with
//! the cache. AuthnRequests are signed (HTTP-Redirect binding, RSA-SHA256, the organization's SP
//! key) when the connection says `sign_requests`.
//!
//! `parse_response` is CPU-bound C code: call it under `tokio::task::spawn_blocking`.
//!
//! Errors from samael are wrapped as [`SamlError::Verification`] and carry its text; that text
//! is for the server log (with the organization id), never for a response body.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration as StdDuration;

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use openssl::asn1::Asn1Time;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use samael::crypto::AllowedSignatureAlgorithm;
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{
    EncryptionMethod, Endpoint, EntityDescriptor, EntityDescriptorType, IdpSsoDescriptor,
    KeyDescriptor, NameIdFormat as SamlNameIdFormat, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING,
};
use samael::service_provider::{ServiceProvider, ServiceProviderBuilder};
use samael::traits::ToXml;
use treato_common::{NameIdFormat, SamlConfig};
use url::Url;
use uuid::Uuid;

use crate::saml_encryption::{check_encryption_policy, scan_encryption};
use crate::saml_keys::{PublishedCert, SpKeys};

/// Largest base64 `SAMLResponse` accepted, before decoding.
pub const MAX_RESPONSE_B64_BYTES: usize = 256 * 1024;
/// Largest IdP metadata document accepted, fetched or pasted.
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;
/// Whole-request timeout of a metadata fetch.
pub const METADATA_FETCH_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// The XML signature algorithms Treato ID accepts from an IdP, for responses and logout requests
/// alike: RSA-SHA256/384/512 and ECDSA-SHA256/384. Never SHA-1.
pub(crate) fn allowed_signature_algorithms() -> Vec<AllowedSignatureAlgorithm> {
    vec![
        AllowedSignatureAlgorithm::RsaSha256,
        AllowedSignatureAlgorithm::RsaSha384,
        AllowedSignatureAlgorithm::RsaSha512,
        AllowedSignatureAlgorithm::EcdsaSha256,
        AllowedSignatureAlgorithm::EcdsaSha384,
    ]
}

pub(crate) const CLOCK_SKEW: Duration = Duration::minutes(3);
const MAX_ISSUE_DELAY: Duration = Duration::minutes(5);

/// Everything that can go wrong here. None of the texts is meant for a client.
#[derive(Debug, thiserror::Error)]
pub enum SamlError {
    /// The stored configuration cannot build a service provider (or the input to build one is
    /// bad). The text is a fixed phrase naming the problem, never input.
    #[error("invalid SAML configuration: {0}")]
    Config(&'static str),
    /// A feature this service does not implement yet.
    #[error("unsupported SAML feature: {0}")]
    Unsupported(&'static str),
    /// IdP metadata is not usable.
    #[error("invalid IdP metadata: {0}")]
    Metadata(String),
    /// A certificate could not be read.
    #[error("invalid certificate: {0}")]
    Certificate(&'static str),
    /// The metadata URL was refused before any request was made.
    #[error("metadata URL refused: {0}")]
    UrlRefused(&'static str),
    /// The metadata fetch failed.
    #[error("metadata fetch failed: {0}")]
    Fetch(&'static str),
    /// The response is too large to decode.
    #[error("SAML response is larger than {MAX_RESPONSE_B64_BYTES} bytes")]
    TooLarge,
    /// samael (or our own checks on what it returned) rejected the response.
    #[error("SAML response rejected: {0}")]
    Verification(String),
    /// The assertion is encrypted in a way Treato ID does not decrypt. The text is a fixed name
    /// (`aes256-cbc`, `rsa-1_5`, `oaep-sha256`, ...), never input.
    #[error("assertion encryption is not supported: {0}")]
    EncryptionUnsupported(&'static str),
    /// Every SP key of the organization failed to decrypt the assertion.
    #[error("the assertion could not be decrypted")]
    DecryptFailed,
}

/// An assertion that passed samael's checks and ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSamlIdentity {
    pub name_id: String,
    pub issuer: String,
    pub session_index: Option<String>,
    pub assertion_id: String,
    /// The assertion's `NotOnOrAfter` (Conditions, else the bearer SubjectConfirmationData).
    pub not_on_or_after: Option<DateTime<Utc>>,
    /// Attribute values by attribute name (and by friendly name when it differs).
    pub attributes: BTreeMap<String, Vec<String>>,
    /// The request ID the response answers (`InResponseTo` on the response or on the bearer
    /// confirmation). `Some` only for a solicited response: for an unsolicited one
    /// [`SamlSp::parse_response`] refuses a response that carries it.
    pub in_response_to: Option<String>,
    /// When the person authenticated at the IdP (`AuthnStatement/@AuthnInstant`, the earliest
    /// of several): what a re-authentication's freshness is judged by. `None` when the IdP did
    /// not say.
    pub authn_instant: Option<DateTime<Utc>>,
    /// The `AuthnContextClassRef` of each `AuthnStatement` that names one, trimmed, in document
    /// order (enterprise SSO design, Phase B, B6). A connection's `mfa_context_classes` decides
    /// which of them say the IdP used more than one factor.
    pub authn_context_class_refs: Vec<String>,
    /// The cipher the assertion was encrypted with (`aes128-cbc` or `aes128-gcm`), `None` for a
    /// plaintext assertion. A name only: what an admin reads in a test result.
    pub encrypted_with: Option<&'static str>,
}

/// The text of the [`SamlError::Verification`] for an unsolicited response that carries an
/// `InResponseTo`. The ACS maps it to its own audit reason.
pub const UNSOLICITED_WITH_REQUEST_ID: &str = "unsolicited response carries InResponseTo";

/// What an IdP metadata document says about the IdP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpMetadata {
    pub entity_id: String,
    /// `SingleSignOnService` with the HTTP-Redirect binding.
    pub sso_redirect_url: String,
    /// Where Treato ID sends `LogoutResponse`s: the HTTP-Redirect `SingleLogoutService`'s
    /// `ResponseLocation`, else its `Location`. A POST-only logout endpoint yields `None`
    /// (Treato ID never sends the IdP a `LogoutRequest`, so only the response matters).
    pub slo_url: Option<String>,
    /// `IDPSSODescriptor/@WantAuthnRequestsSigned`, when the IdP says.
    pub want_authn_requests_signed: Option<bool>,
    /// Every `KeyDescriptor` whose use is `signing` or unspecified, as PEM, without duplicates.
    pub signing_certificates_pem: Vec<String>,
}

/// One organization's service provider, built from its stored config.
pub struct SamlSp {
    /// Answers solicited responses only.
    solicited: ServiceProvider,
    /// Also answers unsolicited (IdP-initiated) responses; `None` unless the config allows them.
    unsolicited: Option<ServiceProvider>,
    idp_sso_url: String,
    entity_id: String,
    acs_url: String,
    slo_url: String,
    name_id_format: Option<String>,
    sign_requests: bool,
    /// The organization's opened SP keys, when it has them.
    keys: Option<SpKeys>,
}

/// Which optional parts of the SP metadata are written. Each is off unless the caller turns it
/// on: the encryption descriptor only once assertions can be decrypted, the single-logout
/// endpoints only once the endpoint exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetadataOptions {
    /// `AuthnRequestsSigned="true"` on the `SPSSODescriptor`.
    pub sign_requests: bool,
    /// `SingleLogoutService` for the Redirect and POST bindings.
    pub slo: bool,
    /// A `KeyDescriptor use="encryption"` for each published certificate.
    pub encryption: bool,
}

/// What Treato ID decrypts: the `EncryptionMethod`s the encryption descriptor lists, and nothing
/// else (samael's own metadata would also advertise AES-192 and AES-256, which it cannot decrypt).
pub const ENCRYPTION_METHODS: [&str; 3] = [
    "http://www.w3.org/2009/xmlenc11#aes128-gcm",
    "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
    "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
];

/// `{base_url}/sso/saml/{slug}/metadata`. `base_url` is the JWT issuer, as for upstream OIDC.
pub fn sp_entity_id(base_url: &str, org_slug: &str) -> String {
    format!(
        "{}/sso/saml/{}/metadata",
        base_url.trim_end_matches('/'),
        org_slug
    )
}

/// `{base_url}/sso/saml/{slug}/slo`.
pub fn sp_slo_url(base_url: &str, org_slug: &str) -> String {
    format!(
        "{}/sso/saml/{}/slo",
        base_url.trim_end_matches('/'),
        org_slug
    )
}

/// An endpoint URL Treato ID will send a browser to: it parses, is `https`, has a host and no
/// credentials or fragment, and is at most 2,048 bytes. The same check runs when the URL is
/// stored and again when it is used.
pub fn validate_https_endpoint(raw: &str) -> Result<Url, SamlError> {
    if raw.len() > 2048 {
        return Err(SamlError::Config("endpoint URL is too long"));
    }
    let url = Url::parse(raw).map_err(|_| SamlError::Config("endpoint URL is not a URL"))?;
    if url.scheme() != "https" {
        return Err(SamlError::Config("endpoint URL must be https"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(SamlError::Config("endpoint URL needs a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SamlError::Config(
            "endpoint URL must not contain credentials",
        ));
    }
    if url.fragment().is_some() {
        return Err(SamlError::Config(
            "endpoint URL must not contain a fragment",
        ));
    }
    Ok(url)
}

/// Every IdP signing certificate of `cfg` as DER, without duplicates.
pub fn idp_certificates_der(cfg: &SamlConfig) -> Result<Vec<Vec<u8>>, SamlError> {
    let mut ders: Vec<Vec<u8>> = Vec::new();
    for pem in cfg.signing_certificates() {
        for cert in parse_pem_certificates(pem)? {
            let der = cert
                .to_der()
                .map_err(|_| SamlError::Certificate("certificate cannot be encoded"))?;
            if !ders.contains(&der) {
                ders.push(der);
            }
        }
    }
    Ok(ders)
}

/// `{base_url}/sso/saml/{slug}/acs`.
pub fn sp_acs_url(base_url: &str, org_slug: &str) -> String {
    format!(
        "{}/sso/saml/{}/acs",
        base_url.trim_end_matches('/'),
        org_slug
    )
}

fn name_id_format_uri(format: &NameIdFormat) -> &'static str {
    match format {
        NameIdFormat::EmailAddress => SamlNameIdFormat::EmailAddressNameIDFormat.value(),
        NameIdFormat::Persistent => SamlNameIdFormat::PersistentNameIDFormat.value(),
        NameIdFormat::Transient => SamlNameIdFormat::TransientNameIDFormat.value(),
        NameIdFormat::Unspecified => SamlNameIdFormat::UnspecifiedNameIDFormat.value(),
    }
}

impl SamlSp {
    /// Build the service provider for `org_slug`. The entity id and ACS URL come from
    /// `base_url`; the stored `SamlConfig::entity_id` is not read.
    pub fn from_config(
        cfg: &SamlConfig,
        base_url: &str,
        org_slug: &str,
        keys: Option<&SpKeys>,
    ) -> Result<Self, SamlError> {
        if cfg.sign_requests && keys.is_none() {
            // A request cannot be signed without the SP key: refuse rather than send it unsigned.
            return Err(SamlError::Config("signed requests need the SP key"));
        }
        let sso_url = Url::parse(&cfg.idp_sso_url)
            .map_err(|_| SamlError::Config("IdP SSO URL is not a URL"))?;
        if sso_url.scheme() != "https" || sso_url.host_str().is_none() {
            return Err(SamlError::Config("IdP SSO URL must be https"));
        }
        let ders = idp_certificates_der(cfg)?;
        if ders.is_empty() {
            // samael skips signature checks when it knows no certificate.
            return Err(SamlError::Config("no IdP signing certificate"));
        }

        let entity_id = sp_entity_id(base_url, org_slug);
        let acs_url = sp_acs_url(base_url, org_slug);
        let name_id_format = name_id_format_uri(&cfg.name_id_format).to_string();

        let engine = base64::engine::general_purpose::STANDARD;
        let key_descriptors: Vec<KeyDescriptor> = ders
            .iter()
            .map(|der| KeyDescriptor {
                key_use: Some("signing".to_string()),
                key_info: KeyInfo {
                    id: None,
                    x509_data: Some(X509Data {
                        certificates: vec![engine.encode(der)],
                    }),
                },
                encryption_methods: None,
            })
            .collect();
        let idp_metadata = EntityDescriptor {
            entity_id: Some(cfg.idp_entity_id.clone()),
            idp_sso_descriptors: Some(vec![idp_descriptor(
                key_descriptors,
                &cfg.idp_sso_url,
                cfg.idp_slo_url.as_deref(),
            )]),
            ..EntityDescriptor::default()
        };

        let build = |allow_idp_initiated: bool| {
            ServiceProviderBuilder::default()
                .entity_id(entity_id.clone())
                .metadata_url(entity_id.clone())
                .acs_url(acs_url.clone())
                // samael refuses to write metadata without one; `metadata_xml` drops it.
                .slo_url(acs_url.clone())
                .idp_metadata(idp_metadata.clone())
                .authn_name_id_format(name_id_format.clone())
                .allow_idp_initiated(allow_idp_initiated)
                .max_issue_delay(MAX_ISSUE_DELAY)
                .max_clock_skew(CLOCK_SKEW)
                .allowed_signature_algorithms(Some(allowed_signature_algorithms()))
                .build()
                .map_err(|_| SamlError::Config("service provider cannot be built"))
        };
        let solicited = build(false)?;
        let unsolicited = if cfg.allow_idp_initiated {
            Some(build(true)?)
        } else {
            None
        };

        Ok(Self {
            solicited,
            unsolicited,
            idp_sso_url: cfg.idp_sso_url.clone(),
            entity_id,
            acs_url,
            slo_url: sp_slo_url(base_url, org_slug),
            name_id_format: Some(name_id_format),
            sign_requests: cfg.sign_requests,
            keys: keys.cloned(),
        })
    }

    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    pub fn acs_url(&self) -> &str {
        &self.acs_url
    }

    /// The IdP redirect URL for a new sign-in and the ID of the AuthnRequest in it. The caller
    /// stores the ID and hands it back to [`SamlSp::parse_response`].
    pub fn authn_redirect(&self, relay_state: &str) -> Result<(Url, String), SamlError> {
        self.authn_redirect_with(relay_state, false)
    }

    /// [`Self::authn_redirect`], with `ForceAuthn="true"` when `force_authn` (a
    /// re-authentication: the IdP must ask the person again, whatever session it holds).
    pub fn authn_redirect_with(
        &self,
        relay_state: &str,
        force_authn: bool,
    ) -> Result<(Url, String), SamlError> {
        let mut request = self
            .solicited
            .make_authentication_request(&self.idp_sso_url)
            .map_err(|e| SamlError::Verification(e.to_string()))?;
        request.force_authn = Some(force_authn);
        // samael numbers requests with 32 random bits; the ID is what ties a response to this
        // sign-in, so give it 128.
        request.id = format!("id-{}", Uuid::new_v4().simple());
        let url = if self.sign_requests {
            let key = self
                .keys
                .as_ref()
                .map(|k| k.active.private_key())
                .ok_or(SamlError::Config("signed requests need the SP key"))?;
            let xml = request
                .to_string()
                .map_err(|e| SamlError::Verification(e.to_string()))?;
            redirect_binding_url(
                &self.idp_sso_url,
                "SAMLRequest",
                &xml,
                Some(relay_state),
                key,
            )?
        } else {
            request
                .redirect(relay_state)
                .map_err(|e| SamlError::Verification(e.to_string()))?
                .ok_or(SamlError::Config("IdP SSO URL missing"))?
        };
        Ok((url, request.id))
    }

    /// Verify a base64 `SAMLResponse` and return the identity in it.
    ///
    /// With `expected_request_id` the response must answer that request. Without one the
    /// response is unsolicited and is accepted only when the config allows IdP-initiated
    /// sign-in. Run under `spawn_blocking`.
    pub fn parse_response(
        &self,
        saml_response_b64: &str,
        expected_request_id: Option<&str>,
    ) -> Result<VerifiedSamlIdentity, SamlError> {
        if saml_response_b64.len() > MAX_RESPONSE_B64_BYTES {
            return Err(SamlError::TooLarge);
        }
        // Some IdPs wrap the base64 at 76 columns; samael's decoder does not accept that.
        let cleaned: String = saml_response_b64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if cleaned.is_empty() {
            return Err(SamlError::Verification("empty response".to_string()));
        }
        let xml = base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| {
                SamlError::Verification("response is not base64 UTF-8 text".to_string())
            })?;

        let (sp, ids): (&ServiceProvider, Option<[&str; 1]>) = match expected_request_id {
            Some(id) => (&self.solicited, Some([id])),
            None => match &self.unsolicited {
                Some(sp) => (sp, None),
                None => {
                    return Err(SamlError::Verification(
                        "unsolicited response and IdP-initiated sign-in is off".to_string(),
                    ))
                }
            },
        };
        let ids = ids.as_ref().map(|a| a.as_slice());
        // Encryption policy first, on our own scan of the XML and before samael sees a byte of
        // ciphertext: what it cannot decrypt is refused with a name, and what it would panic on
        // never reaches it.
        let encryption = if xml.contains("EncryptedAssertion") {
            scan_encryption(&xml)?
        } else {
            None
        };
        let (assertion, encrypted_with) = match &encryption {
            None => (
                sp.parse_xml_response(&xml, ids)
                    .map_err(|e| SamlError::Verification(e.to_string()))?,
                None,
            ),
            Some(shape) => {
                let cipher = check_encryption_policy(shape)?;
                (self.decrypt_and_verify(sp, &xml, ids)?, Some(cipher))
            }
        };

        // `InResponseTo` on the response itself (read with samael's own parser from the signed
        // message; a bare assertion has none) and on the assertion's confirmation data.
        let on_response = xml
            .parse::<samael::schema::Response>()
            .ok()
            .and_then(|r| r.in_response_to)
            .filter(|v| !v.is_empty());
        let on_confirmation = assertion
            .subject
            .as_ref()
            .and_then(|s| s.subject_confirmations.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|c| c.subject_confirmation_data.as_ref())
            .find_map(|d| d.in_response_to.clone())
            .filter(|v| !v.is_empty());
        let in_response_to = on_response.or(on_confirmation);
        // SAML core 3.2.2: InResponseTo is present only when answering a request. A response
        // that names one but arrives with no request of ours is somebody else's sign-in (a
        // captured SP-initiated response), and samael does not look at it once IdP-initiated
        // sign-in is allowed.
        if expected_request_id.is_none() && in_response_to.is_some() {
            return Err(SamlError::Verification(
                UNSOLICITED_WITH_REQUEST_ID.to_string(),
            ));
        }

        if assertion.id.trim().is_empty() {
            return Err(SamlError::Verification("assertion has no ID".to_string()));
        }
        // samael skips the audience check when the assertion carries no audience restriction;
        // an assertion that does not name us may have been issued for another service.
        let audience_ok = assertion
            .conditions
            .as_ref()
            .and_then(|c| c.audience_restrictions.as_ref())
            .is_some_and(|restrictions| {
                !restrictions.is_empty()
                    && restrictions
                        .iter()
                        .all(|r| r.audience.iter().any(|a| a == &self.entity_id))
            });
        if !audience_ok {
            return Err(SamlError::Verification(
                "assertion has no audience restriction naming this service".to_string(),
            ));
        }
        let subject = assertion.subject.as_ref();
        let name_id = subject
            .and_then(|s| s.name_id.as_ref())
            .map(|n| n.value.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| SamlError::Verification("assertion has no NameID".to_string()))?;
        let issuer = assertion
            .issuer
            .value
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| SamlError::Verification("assertion has no issuer".to_string()))?;

        let session_index = assertion
            .authn_statements
            .iter()
            .flatten()
            .find_map(|s| s.session_index.clone());
        let not_on_or_after = assertion
            .conditions
            .as_ref()
            .and_then(|c| c.not_on_or_after)
            .or_else(|| {
                subject
                    .and_then(|s| s.subject_confirmations.as_ref())
                    .into_iter()
                    .flatten()
                    .filter_map(|c| c.subject_confirmation_data.as_ref())
                    .filter_map(|d| d.not_on_or_after)
                    .min()
            });

        let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for attribute in assertion
            .attribute_statements
            .iter()
            .flatten()
            .flat_map(|s| s.attributes.iter())
        {
            let values: Vec<String> = attribute
                .values
                .iter()
                .filter_map(|v| v.value.as_deref())
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect();
            for key in [attribute.name.as_ref(), attribute.friendly_name.as_ref()]
                .into_iter()
                .flatten()
                .filter(|k| !k.is_empty())
            {
                attributes
                    .entry(key.clone())
                    .or_default()
                    .extend(values.iter().cloned());
            }
        }

        // The earliest of the authentication instants: a re-authentication is as fresh as its
        // stalest statement.
        let authn_instant = assertion
            .authn_statements
            .iter()
            .flatten()
            .filter_map(|s| s.authn_instant)
            .min();
        let authn_context_class_refs = assertion
            .authn_statements
            .iter()
            .flatten()
            .filter_map(|s| s.authn_context.as_ref())
            .filter_map(|c| c.value.as_ref())
            .filter_map(|r| r.value.as_deref())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect();
        Ok(VerifiedSamlIdentity {
            name_id,
            issuer,
            session_index,
            assertion_id: assertion.id.clone(),
            not_on_or_after,
            attributes,
            in_response_to,
            authn_instant,
            authn_context_class_refs,
            encrypted_with,
        })
    }

    /// Verify a signed Response whose assertion is encrypted: try the organization's keys in
    /// order (active, next, retired), one samael service provider per key. Only a decryption-stage
    /// error moves on to the next key: a wrong RSA key, bad padding or a bad AES key
    /// (`CryptoProviderError`) and plaintext that does not parse (`FailedToDecryptAssertion`).
    /// Every other error (a bad signature above all) ends the attempt at once, because another key
    /// does not fix it. samael's text stays in the server log.
    fn decrypt_and_verify(
        &self,
        sp: &ServiceProvider,
        xml: &str,
        ids: Option<&[&str]>,
    ) -> Result<samael::schema::Assertion, SamlError> {
        use samael::service_provider::Error as SpError;
        let Some(keys) = &self.keys else {
            tracing::warn!("encrypted assertion for a connection with no SP key");
            return Err(SamlError::DecryptFailed);
        };
        for key in keys.decryption_keys() {
            let mut attempt = sp.clone();
            attempt.key = Some(key.private_key().clone());
            match attempt.parse_xml_response(xml, ids) {
                Ok(assertion) => return Ok(assertion),
                Err(SpError::CryptoProviderError(_)) | Err(SpError::FailedToDecryptAssertion) => {
                    continue
                }
                Err(e) => return Err(SamlError::Verification(e.to_string())),
            }
        }
        Err(SamlError::DecryptFailed)
    }

    /// This service provider's metadata document, for the IdP administrator: its entity id, ACS,
    /// the certificates of its published keys and whatever else `options` turns on. A connection
    /// that signs its requests says so whatever `options.sign_requests` was.
    pub fn metadata_xml(&self, options: MetadataOptions) -> Result<String, SamlError> {
        let published = self
            .keys
            .as_ref()
            .map(SpKeys::published)
            .unwrap_or_default();
        build_sp_metadata(
            &self.entity_id,
            &self.acs_url,
            &self.slo_url,
            self.name_id_format.as_deref(),
            &published,
            MetadataOptions {
                sign_requests: options.sign_requests || self.sign_requests,
                ..options
            },
        )
    }
}

/// `SigAlg` of every signature this module makes: RSA with SHA-256.
pub const RSA_SHA256_SIG_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

/// A signed HTTP-Redirect binding URL (SAML Bindings 3.4.4.1), for an AuthnRequest or a
/// LogoutResponse. `base` is the IdP's URL as stored: its own query stays in front, untouched and
/// **outside** the signed octets, as the binding requires (samael's `signed_redirect` signs the
/// destination's own query too, which an IdP verifying per the binding cannot reproduce). The
/// signed octets are exactly `<param>=<urlenc(deflate+base64 of xml)>[&RelayState=<urlenc>]
/// &SigAlg=<urlenc(rsa-sha256)>`, signed with RSA-SHA256 by `openssl`, and the URL is
/// `<base>?<octets>&Signature=<urlenc(base64)>`. `param` is `SAMLRequest` or `SAMLResponse`.
pub fn redirect_binding_url(
    base: &str,
    param: &str,
    xml: &str,
    relay_state: Option<&str>,
    key: &PKey<Private>,
) -> Result<Url, SamlError> {
    use std::io::Write as _;
    let url = Url::parse(base).map_err(|_| SamlError::Config("IdP URL is not a URL"))?;
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|_| SamlError::Config("message cannot be compressed"))?;
    let deflated = encoder
        .finish()
        .map_err(|_| SamlError::Config("message cannot be compressed"))?;
    let message = base64::engine::general_purpose::STANDARD.encode(deflated);
    let enc = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    let mut octets = format!("{param}={}", enc(&message));
    if let Some(relay) = relay_state.filter(|r| !r.is_empty()) {
        octets.push_str(&format!("&RelayState={}", enc(relay)));
    }
    octets.push_str(&format!("&SigAlg={}", enc(RSA_SHA256_SIG_ALG)));
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), key)
        .map_err(|_| SamlError::Config("the SP key cannot sign"))?;
    signer
        .update(octets.as_bytes())
        .map_err(|_| SamlError::Config("the SP key cannot sign"))?;
    let signature = signer
        .sign_to_vec()
        .map_err(|_| SamlError::Config("the SP key cannot sign"))?;
    let joiner = match url.query() {
        None => "?",
        Some(q) if q.is_empty() || q.ends_with('&') => "",
        Some(_) => "&",
    };
    let signed = format!(
        "{}{joiner}{octets}&Signature={}",
        url.as_str(),
        enc(&base64::engine::general_purpose::STANDARD.encode(signature))
    );
    Url::parse(&signed).map_err(|_| SamlError::Config("signed URL is not a URL"))
}

/// The service provider's metadata for `org_slug`, without any IdP configured yet (the IdP
/// administrator needs it before there is anything to configure). `published` is the
/// certificates of the organization's active and next keys: public data, no private key is ever
/// passed here. Empty gives today's keyless document.
pub fn sp_metadata_xml(
    base_url: &str,
    org_slug: &str,
    name_id_format: &NameIdFormat,
    published: &[PublishedCert],
    options: MetadataOptions,
) -> Result<String, SamlError> {
    build_sp_metadata(
        &sp_entity_id(base_url, org_slug),
        &sp_acs_url(base_url, org_slug),
        &sp_slo_url(base_url, org_slug),
        Some(name_id_format_uri(name_id_format)),
        published,
        options,
    )
}

fn key_descriptor(cert: &PublishedCert, usage: &str, encryption: bool) -> KeyDescriptor {
    let engine = base64::engine::general_purpose::STANDARD;
    KeyDescriptor {
        key_use: Some(usage.to_string()),
        key_info: KeyInfo {
            id: None,
            x509_data: Some(X509Data {
                certificates: vec![engine.encode(&cert.certificate_der)],
            }),
        },
        encryption_methods: encryption.then(|| {
            ENCRYPTION_METHODS
                .iter()
                .map(|algorithm| EncryptionMethod {
                    algorithm: (*algorithm).to_string(),
                })
                .collect()
        }),
    }
}

fn build_sp_metadata(
    entity_id: &str,
    acs_url: &str,
    slo_url: &str,
    name_id_format: Option<&str>,
    published: &[PublishedCert],
    options: MetadataOptions,
) -> Result<String, SamlError> {
    // No `.certificate(...)` on the builder: it writes a duplicate signing descriptor and
    // advertises AES-192 and AES-256. The descriptors are written below.
    let sp = ServiceProviderBuilder::default()
        .entity_id(entity_id.to_string())
        .metadata_url(entity_id.to_string())
        .acs_url(acs_url.to_string())
        // samael refuses to write metadata without one; it is replaced below.
        .slo_url(acs_url.to_string())
        .build()
        .map_err(|_| SamlError::Config("service provider cannot be built"))?;
    let mut entity = sp
        .metadata()
        .map_err(|e| SamlError::Verification(e.to_string()))?;
    for descriptor in entity.sp_sso_descriptors.iter_mut().flatten() {
        let mut keys = Vec::new();
        for cert in published {
            keys.push(key_descriptor(cert, "signing", false));
            if options.encryption {
                keys.push(key_descriptor(cert, "encryption", true));
            }
        }
        descriptor.key_descriptors = (!keys.is_empty()).then_some(keys);
        descriptor.authn_requests_signed = options.sign_requests.then_some(true);
        // samael writes `WantAssertionsSigned="true"`. The SP accepts a signed Response around an
        // unsigned assertion, and an IdP told otherwise would sign only the assertion, which
        // cannot be verified once it is encrypted: say nothing.
        descriptor.want_assertions_signed = None;
        descriptor.single_logout_services = options.slo.then(|| {
            [HTTP_REDIRECT_BINDING, HTTP_POST_BINDING]
                .into_iter()
                .map(|binding| Endpoint {
                    binding: binding.to_string(),
                    location: slo_url.to_string(),
                    response_location: None,
                })
                .collect()
        });
        descriptor.name_id_formats = name_id_format.map(|f| vec![f.to_string()]);
    }
    entity
        .to_string()
        .map_err(|e| SamlError::Verification(e.to_string()))
}

fn idp_descriptor(
    key_descriptors: Vec<KeyDescriptor>,
    sso_url: &str,
    slo_url: Option<&str>,
) -> IdpSsoDescriptor {
    IdpSsoDescriptor {
        id: None,
        valid_until: None,
        cache_duration: None,
        protocol_support_enumeration: Some("urn:oasis:names:tc:SAML:2.0:protocol".to_string()),
        error_url: None,
        signature: None,
        key_descriptors,
        organization: None,
        contact_people: Vec::new(),
        artifact_resolution_service: Vec::new(),
        single_logout_services: slo_url
            .map(|u| {
                vec![Endpoint {
                    binding: HTTP_REDIRECT_BINDING.to_string(),
                    location: u.to_string(),
                    response_location: None,
                }]
            })
            .unwrap_or_default(),
        manage_name_id_services: Vec::new(),
        name_id_formats: Vec::new(),
        want_authn_requests_signed: None,
        single_sign_on_services: vec![Endpoint {
            binding: HTTP_REDIRECT_BINDING.to_string(),
            location: sso_url.to_string(),
            response_location: None,
        }],
        name_id_mapping_services: Vec::new(),
        assertion_id_request_services: Vec::new(),
        attribute_profiles: Vec::new(),
        attributes: Vec::new(),
    }
}

// ── IdP metadata ────────────────────────────────────────────────────────────────

/// Read an IdP metadata document (`EntityDescriptor`, or an `EntitiesDescriptor` holding one
/// IdP). Returns every signing certificate, so a rollover that publishes two keeps working.
pub fn parse_idp_metadata(xml: &str) -> Result<IdpMetadata, SamlError> {
    if xml.len() > MAX_METADATA_BYTES {
        return Err(SamlError::Metadata("document is too large".to_string()));
    }
    let root: EntityDescriptorType = xml
        .parse()
        .map_err(|_| SamlError::Metadata("not a SAML metadata document".to_string()))?;
    let mut idps = root.iter().filter(|e| {
        e.idp_sso_descriptors
            .as_ref()
            .is_some_and(|d| !d.is_empty())
    });
    let entity = idps
        .next()
        .ok_or_else(|| SamlError::Metadata("no IdP descriptor".to_string()))?;
    if idps.next().is_some() {
        return Err(SamlError::Metadata(
            "document describes more than one IdP".to_string(),
        ));
    }
    let entity_id = entity
        .entity_id
        .clone()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| SamlError::Metadata("no entityID".to_string()))?;

    let mut sso_redirect_url = None;
    let mut slo_redirect = None;
    let mut want_signed = None;
    let mut certs: Vec<String> = Vec::new();
    for descriptor in entity.idp_sso_descriptors.iter().flatten() {
        if sso_redirect_url.is_none() {
            sso_redirect_url = descriptor
                .single_sign_on_services
                .iter()
                .find(|s| s.binding == HTTP_REDIRECT_BINDING)
                .map(|s| s.location.clone());
        }
        want_signed = want_signed.or(descriptor.want_authn_requests_signed);
        for slo in &descriptor.single_logout_services {
            // Only the Redirect binding: a LogoutResponse goes to its `ResponseLocation` (SAML
            // Bindings), else its `Location`. A POST-only endpoint is not used.
            if slo.binding == HTTP_REDIRECT_BINDING {
                let url = slo
                    .response_location
                    .as_deref()
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or(&slo.location);
                slo_redirect.get_or_insert_with(|| url.trim().to_string());
            }
        }
        for key in &descriptor.key_descriptors {
            // `use="encryption"` keys do not sign anything.
            if !matches!(key.key_use.as_deref(), None | Some("") | Some("signing")) {
                continue;
            }
            for b64 in key
                .key_info
                .x509_data
                .iter()
                .flat_map(|d| d.certificates.iter())
            {
                let pem = der_b64_to_pem(b64)?;
                if !certs.contains(&pem) {
                    certs.push(pem);
                }
            }
        }
    }
    let sso_redirect_url = sso_redirect_url
        .filter(|u| !u.is_empty())
        .ok_or_else(|| SamlError::Metadata("no HTTP-Redirect SingleSignOnService".to_string()))?;
    if certs.is_empty() {
        return Err(SamlError::Metadata("no signing certificate".to_string()));
    }
    Ok(IdpMetadata {
        entity_id,
        sso_redirect_url,
        slo_url: slo_redirect.filter(|u| !u.is_empty()),
        want_authn_requests_signed: want_signed,
        signing_certificates_pem: certs,
    })
}

// ── Certificates ────────────────────────────────────────────────────────────────

fn der_b64_to_pem(b64: &str) -> Result<String, SamlError> {
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|_| SamlError::Metadata("certificate is not base64".to_string()))?;
    let cert = X509::from_der(&der)
        .map_err(|_| SamlError::Metadata("certificate is not X.509".to_string()))?;
    pem_of(&cert)
}

fn pem_of(cert: &X509) -> Result<String, SamlError> {
    let pem = cert
        .to_pem()
        .map_err(|_| SamlError::Certificate("certificate cannot be encoded"))?;
    String::from_utf8(pem).map_err(|_| SamlError::Certificate("certificate cannot be encoded"))
}

fn parse_pem_certificates(pem: &str) -> Result<Vec<X509>, SamlError> {
    let certs = X509::stack_from_pem(pem.trim().as_bytes())
        .map_err(|_| SamlError::Certificate("not a PEM certificate"))?;
    if certs.is_empty() {
        return Err(SamlError::Certificate("not a PEM certificate"));
    }
    Ok(certs)
}

/// Normalize operator-supplied certificate text to one PEM per certificate. Fails when any of it
/// is not a certificate.
pub fn normalize_certificates(pems: &[&str]) -> Result<Vec<String>, SamlError> {
    let mut out: Vec<String> = Vec::new();
    for pem in pems {
        for cert in parse_pem_certificates(pem)? {
            let pem = pem_of(&cert)?;
            if !out.contains(&pem) {
                out.push(pem);
            }
        }
    }
    Ok(out)
}

fn not_after(cert: &X509) -> Result<DateTime<Utc>, SamlError> {
    let now =
        Asn1Time::days_from_now(0).map_err(|_| SamlError::Certificate("clock unavailable"))?;
    let diff = now
        .diff(cert.not_after())
        .map_err(|_| SamlError::Certificate("certificate has no expiry"))?;
    Ok(Utc::now() + Duration::days(i64::from(diff.days)) + Duration::seconds(i64::from(diff.secs)))
}

/// Every certificate in `pems` with its `notAfter`: `(SHA-256 of the DER, lower-case hex,
/// notAfter)`, duplicates once (enterprise SSO design B8: what the expiry notices are keyed by).
pub fn certificate_expiries(pems: &[&str]) -> Result<Vec<(String, DateTime<Utc>)>, SamlError> {
    let mut out: Vec<(String, DateTime<Utc>)> = Vec::new();
    for pem in pems {
        for cert in parse_pem_certificates(pem)? {
            let digest = cert
                .digest(openssl::hash::MessageDigest::sha256())
                .map_err(|_| SamlError::Certificate("certificate digest failed"))?;
            let sha: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            if !out.iter().any(|(s, _)| *s == sha) {
                out.push((sha, not_after(&cert)?));
            }
        }
    }
    Ok(out)
}

/// The earliest `notAfter` of every certificate in `pems`, or `None` for an empty list.
pub fn earliest_expiry(pems: &[&str]) -> Result<Option<DateTime<Utc>>, SamlError> {
    let mut earliest: Option<DateTime<Utc>> = None;
    for pem in pems {
        for cert in parse_pem_certificates(pem)? {
            let at = not_after(&cert)?;
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        }
    }
    Ok(earliest)
}

// ── Metadata fetch (SSRF guard) ─────────────────────────────────────────────────

/// True when `ip` is a public unicast address: not loopback, private, link-local (the cloud
/// metadata address lives there), carrier-grade NAT, multicast, reserved or documentation, and
/// for IPv6 not an embedded private IPv4 address either.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // carrier-grade NAT
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 240) // reserved
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if (seg[0] & 0xfe00) == 0xfc00 // unique local
        || (seg[0] & 0xffc0) == 0xfe80 // link local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
    // discard-only
    {
        return false;
    }
    // IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d), NAT64 (64:ff9b::/96) and 6to4
    // (2002::/16) carry an IPv4 address; it must be public too.
    let embedded = if let Some(v4) = ip.to_ipv4_mapped() {
        Some(v4)
    } else if seg[..6] == [0, 0, 0, 0, 0, 0] || seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        ))
    } else if seg[0] == 0x2002 {
        Some(Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        ))
    } else {
        None
    };
    embedded.is_none_or(is_public_v4)
}

/// Check a metadata URL without any network access: https, a host, no credentials, and (for an
/// IP literal) a public address.
pub fn check_metadata_url(raw: &str) -> Result<Url, SamlError> {
    if raw.len() > 2048 {
        return Err(SamlError::UrlRefused("url is too long"));
    }
    let url = Url::parse(raw).map_err(|_| SamlError::UrlRefused("url is not valid"))?;
    if url.scheme() != "https" {
        return Err(SamlError::UrlRefused("url must use https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SamlError::UrlRefused("url must not contain credentials"));
    }
    match url.host() {
        None => Err(SamlError::UrlRefused("url needs a host")),
        Some(url::Host::Ipv4(ip)) if !is_public_v4(ip) => {
            Err(SamlError::UrlRefused("url points at a private address"))
        }
        Some(url::Host::Ipv6(ip)) if !is_public_v6(ip) => {
            Err(SamlError::UrlRefused("url points at a private address"))
        }
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
            Err(SamlError::UrlRefused("url points at a private address"))
        }
        Some(_) => Ok(url),
    }
}

/// Fetch an IdP metadata document: https only, every address the host resolves to must be
/// public (the request is then pinned to one of them, so a second DNS answer cannot redirect
/// it), no redirects, 10 seconds, at most 1 MiB.
pub async fn fetch_metadata(raw_url: &str) -> Result<String, SamlError> {
    let url = check_metadata_url(raw_url)?;
    let port = url.port_or_known_default().unwrap_or(443);
    let mut builder = reqwest::Client::builder()
        .timeout(METADATA_FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Treato-ID-SAML/1");
    if let Some(url::Host::Domain(host)) = url.host() {
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            METADATA_FETCH_TIMEOUT,
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| SamlError::Fetch("dns timed out"))?
        .map_err(|_| SamlError::Fetch("dns lookup failed"))?
        .collect();
        if addrs.is_empty() {
            return Err(SamlError::Fetch("dns lookup failed"));
        }
        if addrs.iter().any(|a| !is_public_ip(a.ip())) {
            return Err(SamlError::UrlRefused("url points at a private address"));
        }
        if let Some(first) = addrs.first() {
            builder = builder.resolve(host, *first);
        }
    }
    let client = builder
        .build()
        .map_err(|_| SamlError::Fetch("http client unavailable"))?;
    let mut response = client
        .get(url)
        .header(
            reqwest::header::ACCEPT,
            "application/samlmetadata+xml, text/xml, application/xml",
        )
        .send()
        .await
        .map_err(|_| SamlError::Fetch("request failed"))?;
    if !response.status().is_success() {
        return Err(SamlError::Fetch("unexpected status"));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_METADATA_BYTES as u64)
    {
        return Err(SamlError::Fetch("document is too large"));
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| SamlError::Fetch("body read failed"))?
    {
        if body.len() + chunk.len() > MAX_METADATA_BYTES {
            return Err(SamlError::Fetch("document is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| SamlError::Fetch("document is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use samael::crypto::CertificateDer;
    use treato_common::SamlAttributeMapping;

    fn self_signed_pem(cn: &str, days: u32) -> String {
        use samael::idp::{CertificateParams, Elliptic, IdentityProvider, KeyType};
        let idp = IdentityProvider::generate_new(KeyType::Elliptic(Elliptic::NISTP256)).unwrap();
        let der = idp
            .create_certificate(&CertificateParams {
                common_name: cn,
                issuer_name: cn,
                days_until_expiration: days,
            })
            .unwrap();
        pem_of(&X509::from_der(der.der_data()).unwrap()).unwrap()
    }

    fn pem_body(pem: &str) -> String {
        pem.lines().filter(|l| !l.starts_with("-----")).collect()
    }

    fn config(pem: &str) -> SamlConfig {
        SamlConfig {
            entity_id: String::new(),
            idp_entity_id: "https://idp.example.test/entity".to_string(),
            idp_sso_url: "https://idp.example.test/sso".to_string(),
            idp_slo_url: None,
            idp_certificate: pem.to_string(),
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

    #[test]
    fn metadata_with_two_signing_certificates_returns_both() {
        let (a, b, enc) = (
            self_signed_pem("a", 30),
            self_signed_pem("b", 60),
            self_signed_pem("enc", 30),
        );
        let xml = format!(
            r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/entity">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{a}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{enc}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/slo"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/sso-post"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
            a = pem_body(&a),
            b = pem_body(&b),
            enc = pem_body(&enc),
        );
        let meta = parse_idp_metadata(&xml).unwrap();
        assert_eq!(meta.entity_id, "https://idp.example.test/entity");
        assert_eq!(meta.sso_redirect_url, "https://idp.example.test/sso");
        assert_eq!(
            meta.slo_url.as_deref(),
            Some("https://idp.example.test/slo")
        );
        assert_eq!(meta.signing_certificates_pem, vec![a, b]);
    }

    #[test]
    fn metadata_without_a_redirect_endpoint_or_certificate_is_refused() {
        let a = self_signed_pem("a", 30);
        let no_redirect = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="x"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://i.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
            pem_body(&a)
        );
        assert!(parse_idp_metadata(&no_redirect).is_err());
        let no_cert = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://i.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#;
        assert!(parse_idp_metadata(no_cert).is_err());
        assert!(parse_idp_metadata("<html/>").is_err());
        assert!(parse_idp_metadata("not xml").is_err());
    }

    #[test]
    fn from_config_refuses_signed_requests_missing_certificates_and_http_sso() {
        let pem = self_signed_pem("a", 30);
        let mut cfg = config(&pem);
        cfg.sign_requests = true;
        // Signed requests need the SP key: refused, never sent unsigned.
        assert!(matches!(
            SamlSp::from_config(&cfg, "https://id.example.test", "acme", None),
            Err(SamlError::Config("signed requests need the SP key"))
        ));
        let keys = crate::saml_keys::test_keys();
        assert!(SamlSp::from_config(&cfg, "https://id.example.test", "acme", Some(&keys)).is_ok());
        let mut cfg = config("");
        cfg.idp_certificates.clear();
        assert!(matches!(
            SamlSp::from_config(&cfg, "https://id.example.test", "acme", None),
            Err(SamlError::Config(_))
        ));
        let mut cfg = config(&pem);
        cfg.idp_sso_url = "http://idp.example.test/sso".to_string();
        assert!(SamlSp::from_config(&cfg, "https://id.example.test", "acme", None).is_err());
        let mut cfg = config("not a certificate");
        cfg.idp_certificates = vec![pem];
        assert!(SamlSp::from_config(&cfg, "https://id.example.test", "acme", None).is_err());
    }

    #[test]
    fn urls_come_from_the_base_url_and_metadata_lists_the_acs() {
        let pem = self_signed_pem("a", 30);
        let sp =
            SamlSp::from_config(&config(&pem), "https://id.example.test/", "acme", None).unwrap();
        assert_eq!(
            sp.entity_id(),
            "https://id.example.test/sso/saml/acme/metadata"
        );
        assert_eq!(sp.acs_url(), "https://id.example.test/sso/saml/acme/acs");
        let xml = sp.metadata_xml(MetadataOptions::default()).unwrap();
        assert!(xml.contains("https://id.example.test/sso/saml/acme/acs"));
        assert!(xml.contains("https://id.example.test/sso/saml/acme/metadata"));
        assert!(!xml.contains("SingleLogoutService"));
        assert!(!xml.contains("localhost"));
        let (url, id) = sp.authn_redirect("relay-1").unwrap();
        assert!(url
            .as_str()
            .starts_with("https://idp.example.test/sso?SAMLRequest="));
        assert!(url.as_str().contains("RelayState=relay-1"));
        assert!(id.starts_with("id-") && id.len() > 30);
    }

    #[test]
    fn oversized_and_unsolicited_responses_are_refused_before_any_xml_work() {
        let pem = self_signed_pem("a", 30);
        let sp =
            SamlSp::from_config(&config(&pem), "https://id.example.test", "acme", None).unwrap();
        let big = "A".repeat(MAX_RESPONSE_B64_BYTES + 1);
        assert!(matches!(
            sp.parse_response(&big, Some("id-1")),
            Err(SamlError::TooLarge)
        ));
        assert!(matches!(
            sp.parse_response("AAAA", None),
            Err(SamlError::Verification(_))
        ));
    }

    /// A response from `samael`'s own IdP helpers: signed with RSA-SHA256, and, unless the test
    /// changes it, a SHA-256 reference digest. `edit` runs on the response before signing.
    fn signed_response(
        sp: &SamlSp,
        idp: &samael::idp::IdentityProvider,
        cert: &CertificateDer,
        request_id: &str,
        edit: impl FnOnce(&mut samael::schema::Response),
    ) -> String {
        use samael::crypto::{Crypto, CryptoProvider};
        use samael::idp::response_builder::build_response_template;
        use samael::signature::DigestAlgorithm;
        let mut response = build_response_template(
            cert,
            "name-id-1",
            sp.entity_id(),
            "https://idp.example.test/entity",
            sp.acs_url(),
            request_id,
            &[],
        );
        if let Some(signature) = response.signature.as_mut() {
            for reference in &mut signature.signed_info.reference {
                reference.digest_method.algorithm = DigestAlgorithm::Sha256;
            }
        }
        let later = Utc::now() + Duration::minutes(5);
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
        edit(&mut response);
        let xml = response.to_string().unwrap();
        let signed =
            Crypto::sign_xml(xml.as_str(), &idp.export_private_key_der().unwrap()).unwrap();
        base64::engine::general_purpose::STANDARD.encode(signed.as_bytes())
    }

    fn idp_pair() -> (samael::idp::IdentityProvider, CertificateDer, String) {
        use samael::idp::{CertificateParams, IdentityProvider, KeyType, Rsa};
        let idp = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
        let cert = idp
            .create_certificate(&CertificateParams {
                common_name: "idp",
                issuer_name: "idp",
                days_until_expiration: 30,
            })
            .unwrap();
        let pem = pem_of(&X509::from_der(cert.der_data()).unwrap()).unwrap();
        (idp, cert, pem)
    }

    #[test]
    fn verifies_a_sha256_response_and_refuses_sha1_and_unknown_requests() {
        use samael::signature::DigestAlgorithm;
        let (idp, cert, pem) = idp_pair();
        let sp =
            SamlSp::from_config(&config(&pem), "https://id.example.test", "acme", None).unwrap();

        let good = signed_response(&sp, &idp, &cert, "id-1", |_| {});
        let identity = sp.parse_response(&good, Some("id-1")).unwrap();
        assert_eq!(identity.name_id, "name-id-1");
        assert_eq!(identity.issuer, "https://idp.example.test/entity");
        assert!(!identity.assertion_id.is_empty());
        assert!(identity.not_on_or_after.is_some());
        // Wrapped base64 (76 columns) is accepted.
        let wrapped: String = good
            .as_bytes()
            .chunks(76)
            .map(|c| format!("{}\r\n", String::from_utf8_lossy(c)))
            .collect();
        assert!(sp.parse_response(&wrapped, Some("id-1")).is_ok());

        // It must answer our request.
        assert!(sp.parse_response(&good, Some("id-2")).is_err());
        // And without a request of ours only when IdP-initiated sign-in is allowed.
        assert!(sp.parse_response(&good, None).is_err());
        let mut open = config(&pem);
        open.allow_idp_initiated = true;
        let open_sp = SamlSp::from_config(&open, "https://id.example.test", "acme", None).unwrap();
        // `good` answers request id-1: with no request of ours it is a captured response, not
        // an unsolicited one, even where IdP-initiated sign-in is allowed.
        match open_sp.parse_response(&good, None) {
            Err(SamlError::Verification(m)) => assert_eq!(m, UNSOLICITED_WITH_REQUEST_ID),
            other => panic!("a response that names a request was accepted unsolicited: {other:?}"),
        }
        // A genuine unsolicited response names no request, anywhere.
        let unsolicited = signed_response(&sp, &idp, &cert, "id-1", |r| {
            r.in_response_to = None;
            for c in r
                .assertion
                .as_mut()
                .unwrap()
                .subject
                .as_mut()
                .unwrap()
                .subject_confirmations
                .iter_mut()
                .flatten()
            {
                c.subject_confirmation_data.as_mut().unwrap().in_response_to = None;
            }
        });
        let identity = open_sp.parse_response(&unsolicited, None).unwrap();
        assert_eq!(identity.in_response_to, None);
        assert!(sp.parse_response(&unsolicited, None).is_err());
        // Naming it on the confirmation data alone, or on the response alone, is just as bad.
        let only_confirmation = signed_response(&sp, &idp, &cert, "id-1", |r| {
            r.in_response_to = None;
        });
        assert!(open_sp.parse_response(&only_confirmation, None).is_err());
        let only_response = signed_response(&sp, &idp, &cert, "id-1", |r| {
            for c in r
                .assertion
                .as_mut()
                .unwrap()
                .subject
                .as_mut()
                .unwrap()
                .subject_confirmations
                .iter_mut()
                .flatten()
            {
                c.subject_confirmation_data.as_mut().unwrap().in_response_to = None;
            }
        });
        assert!(open_sp.parse_response(&only_response, None).is_err());
        // Allowing unsolicited responses does not switch off the InResponseTo check on a
        // response to a request of ours.
        assert!(open_sp.parse_response(&good, Some("id-2")).is_err());
        // A solicited response reports the request it answers.
        assert_eq!(
            sp.parse_response(&good, Some("id-1"))
                .unwrap()
                .in_response_to
                .as_deref(),
            Some("id-1")
        );

        // samael's template digests with SHA-1; that is refused.
        let sha1 = signed_response(&sp, &idp, &cert, "id-1", |r| {
            // Restore the SHA-1 digest after the helper set SHA-256.
            for reference in &mut r.signature.as_mut().unwrap().signed_info.reference {
                reference.digest_method.algorithm = DigestAlgorithm::Sha1;
            }
        });
        assert!(sp.parse_response(&sha1, Some("id-1")).is_err());
    }

    #[test]
    fn address_classification() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            assert!(!is_public_ip(private.parse().unwrap()), "{private}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "52.1.2.3", "2606:4700:4700::1111"] {
            assert!(is_public_ip(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn metadata_urls_must_be_https_public_and_credential_free() {
        for bad in [
            "http://idp.example.com/metadata",
            "https://127.0.0.1/metadata",
            "https://[::1]/metadata",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/m",
            "https://localhost/m",
            "https://user:pw@idp.example.com/m",
            "ftp://idp.example.com/m",
            "not a url",
        ] {
            assert!(check_metadata_url(bad).is_err(), "{bad}");
        }
        assert!(check_metadata_url("https://idp.example.com/m").is_ok());
    }

    #[test]
    fn certificate_helpers_report_expiry_and_normalize() {
        let soon = self_signed_pem("soon", 3);
        let later = self_signed_pem("later", 40);
        let at = earliest_expiry(&[later.as_str(), soon.as_str()])
            .unwrap()
            .unwrap();
        let days = (at - Utc::now()).num_days();
        assert!((2..=3).contains(&days), "{days}");
        assert!(earliest_expiry(&[]).unwrap().is_none());
        assert!(earliest_expiry(&["garbage"]).is_err());
        let both = format!("{soon}\n{later}\n{soon}");
        assert_eq!(
            normalize_certificates(&[both.as_str()]).unwrap(),
            vec![soon, later]
        );
    }

    // ── C3: SP metadata and IdP logout handling ──────────────────────────────────────

    fn published(cn: &str) -> PublishedCert {
        let pem = self_signed_pem(cn, 30);
        let der = X509::from_pem(pem.as_bytes()).unwrap().to_der().unwrap();
        PublishedCert {
            certificate_der: der,
            cert_sha256: format!("sha-{cn}"),
            not_after: Utc::now() + Duration::days(30),
        }
    }

    fn sp_xml(keys: &[PublishedCert], options: MetadataOptions) -> String {
        sp_metadata_xml(
            "https://id.example.test",
            "acme",
            &NameIdFormat::EmailAddress,
            keys,
            options,
        )
        .unwrap()
    }

    const ALL_ON: MetadataOptions = MetadataOptions {
        sign_requests: true,
        slo: true,
        encryption: true,
    };

    #[test]
    fn sp_metadata_has_one_signing_and_one_encryption_descriptor_for_the_active_certificate() {
        let active = published("active");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&active.certificate_der);
        let xml = sp_xml(
            std::slice::from_ref(&active),
            MetadataOptions {
                encryption: true,
                ..MetadataOptions::default()
            },
        );
        assert_eq!(xml.matches("<md:KeyDescriptor").count(), 2, "{xml}");
        assert_eq!(xml.matches(r#"use="signing""#).count(), 1);
        assert_eq!(xml.matches(r#"use="encryption""#).count(), 1);
        assert_eq!(xml.matches(&b64).count(), 2, "the same certificate twice");
        // A next key is published as well: two more descriptors, never a third certificate.
        let next = published("next");
        let xml = sp_xml(&[active.clone(), next.clone()], ALL_ON);
        assert_eq!(xml.matches("<md:KeyDescriptor").count(), 4);
        let next_b64 = base64::engine::general_purpose::STANDARD.encode(&next.certificate_der);
        assert_eq!(xml.matches(&next_b64).count(), 2);
        // Without the encryption option only the signing descriptors are written.
        let xml = sp_xml(&[active, next], MetadataOptions::default());
        assert_eq!(xml.matches("<md:KeyDescriptor").count(), 2);
        assert!(!xml.contains(r#"use="encryption""#));
    }

    #[test]
    fn encryption_methods_are_exactly_aes128_gcm_aes128_cbc_and_rsa_oaep_mgf1p() {
        let xml = sp_xml(&[published("a")], ALL_ON);
        let mut found: Vec<&str> = xml
            .split("<md:EncryptionMethod Algorithm=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        found.sort_unstable();
        let mut want = ENCRYPTION_METHODS.to_vec();
        want.sort_unstable();
        assert_eq!(found, want, "{xml}");
        for forbidden in ["aes192", "aes256", "rsa-1_5", "xmlenc11#rsa-oaep\""] {
            assert!(!xml.contains(forbidden), "{forbidden} advertised");
        }
        // Only the encryption descriptor carries them (one descriptor, three methods).
        assert_eq!(xml.matches("<md:EncryptionMethod").count(), 3);
    }

    #[test]
    fn want_assertions_signed_is_absent() {
        for options in [MetadataOptions::default(), ALL_ON] {
            let xml = sp_xml(&[published("a")], options);
            assert!(!xml.contains("WantAssertionsSigned"), "{xml}");
        }
        let pem = self_signed_pem("a", 30);
        let sp =
            SamlSp::from_config(&config(&pem), "https://id.example.test", "acme", None).unwrap();
        assert!(!sp
            .metadata_xml(MetadataOptions::default())
            .unwrap()
            .contains("WantAssertionsSigned"));
    }

    #[test]
    fn metadata_without_a_key_has_no_key_descriptor() {
        let xml = sp_xml(&[], ALL_ON);
        assert!(!xml.contains("KeyDescriptor"), "{xml}");
        assert!(xml.contains("https://id.example.test/sso/saml/acme/acs"));
    }

    #[test]
    fn metadata_declares_authn_requests_signed_only_when_sign_requests() {
        let key = [published("a")];
        let off = sp_xml(&key, MetadataOptions::default());
        assert!(!off.contains("AuthnRequestsSigned"), "{off}");
        let on = sp_xml(
            &key,
            MetadataOptions {
                sign_requests: true,
                ..MetadataOptions::default()
            },
        );
        assert!(on.contains(r#"AuthnRequestsSigned="true""#), "{on}");
    }

    #[test]
    fn slo_endpoints_are_written_for_both_bindings_only_when_asked() {
        let key = [published("a")];
        let without = sp_xml(&key, MetadataOptions::default());
        assert!(!without.contains("SingleLogoutService"), "{without}");
        let with = sp_xml(
            &key,
            MetadataOptions {
                slo: true,
                ..MetadataOptions::default()
            },
        );
        assert_eq!(with.matches("<md:SingleLogoutService").count(), 2, "{with}");
        assert!(with.contains(HTTP_REDIRECT_BINDING) && with.contains(HTTP_POST_BINDING));
        assert_eq!(
            with.matches("Location=\"https://id.example.test/sso/saml/acme/slo\"")
                .count(),
            2
        );
    }

    fn idp_xml(descriptor_attrs: &str, slo: &str) -> String {
        let cert = self_signed_pem("idp", 30);
        format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/entity"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"{descriptor_attrs}><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>{slo}<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
            cert = pem_body(&cert),
        )
    }

    #[test]
    fn idp_metadata_want_authn_requests_signed_is_read() {
        for (attrs, want) in [
            (r#" WantAuthnRequestsSigned="true""#, Some(true)),
            (r#" WantAuthnRequestsSigned="false""#, Some(false)),
            ("", None),
        ] {
            let meta = parse_idp_metadata(&idp_xml(attrs, "")).unwrap();
            assert_eq!(meta.want_authn_requests_signed, want, "{attrs}");
        }
    }

    #[test]
    fn idp_metadata_slo_takes_the_redirect_binding_and_its_response_location_and_ignores_a_post_only_one(
    ) {
        let redirect = |extra: &str| {
            format!(
                r#"<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/slo"{extra}/>"#
            )
        };
        let post = r#"<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/slo-post" ResponseLocation="https://idp.example.test/slo-post-response"/>"#;
        let slo = |services: String| parse_idp_metadata(&idp_xml("", &services)).unwrap().slo_url;
        // The Location, when there is no ResponseLocation.
        assert_eq!(
            slo(redirect("")).as_deref(),
            Some("https://idp.example.test/slo")
        );
        // The ResponseLocation wins.
        assert_eq!(
            slo(redirect(
                r#" ResponseLocation="https://idp.example.test/slo-response""#
            ))
            .as_deref(),
            Some("https://idp.example.test/slo-response")
        );
        // A blank ResponseLocation falls back to the Location.
        assert_eq!(
            slo(redirect(r#" ResponseLocation="  ""#)).as_deref(),
            Some("https://idp.example.test/slo")
        );
        // A POST-only endpoint is ignored, in either order.
        assert_eq!(slo(post.to_string()), None);
        assert_eq!(
            slo(format!("{post}{}", redirect(""))).as_deref(),
            Some("https://idp.example.test/slo")
        );
        assert_eq!(
            slo(format!("{}{post}", redirect(""))).as_deref(),
            Some("https://idp.example.test/slo")
        );
        assert_eq!(slo(String::new()), None);
    }

    #[test]
    fn an_endpoint_url_must_be_https_with_a_host_and_no_credentials_or_fragment() {
        for good in [
            "https://idp.example.test/slo",
            "https://idp.example.test:8443/slo?tenant=a",
        ] {
            assert!(validate_https_endpoint(good).is_ok(), "{good}");
        }
        let too_long = format!("https://idp.example.test/{}", "a".repeat(2048));
        for bad in [
            "http://idp.example.test/slo",
            "https://user:pw@idp.example.test/slo",
            "https://user@idp.example.test/slo",
            "https://idp.example.test/slo#frag",
            "https://",
            "ftp://idp.example.test/slo",
            "javascript:alert(1)",
            "not a url",
            "",
            too_long.as_str(),
        ] {
            assert!(validate_https_endpoint(bad).is_err(), "{bad}");
        }
    }

    // ── C4: signed AuthnRequests ─────────────────────────────────────────────────────

    fn signing_sp(idp_sso_url: &str) -> (SamlSp, SpKeys) {
        let pem = self_signed_pem("a", 30);
        let mut cfg = config(&pem);
        cfg.sign_requests = true;
        cfg.idp_sso_url = idp_sso_url.to_string();
        let keys = crate::saml_keys::test_keys();
        let sp = SamlSp::from_config(&cfg, "https://id.example.test", "acme", Some(&keys)).unwrap();
        (sp, keys)
    }

    /// The signed octets and the signature of a redirect URL: everything before `&Signature=`.
    fn split_signed(url: &Url) -> (String, Vec<u8>) {
        let query = url.query().unwrap();
        let (octets, _) = query.rsplit_once("&Signature=").unwrap();
        let signature = url
            .query_pairs()
            .find(|(k, _)| k == "Signature")
            .map(|(_, v)| {
                base64::engine::general_purpose::STANDARD
                    .decode(v.as_bytes())
                    .unwrap()
            })
            .unwrap();
        (octets.to_string(), signature)
    }

    fn verifies(keys: &SpKeys, octets: &str, signature: &[u8]) -> bool {
        let cert = X509::from_der(&keys.active.certificate_der).unwrap();
        let public = cert.public_key().unwrap();
        let mut v =
            openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &public).unwrap();
        v.update(octets.as_bytes()).unwrap();
        v.verify(signature).unwrap()
    }

    fn inflated(url: &Url, param: &str) -> String {
        use std::io::Read as _;
        let b64 = url
            .query_pairs()
            .find(|(k, _)| k == param)
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let mut xml = String::new();
        flate2::read::DeflateDecoder::new(raw.as_slice())
            .read_to_string(&mut xml)
            .unwrap();
        xml
    }

    #[test]
    fn a_signed_authn_request_verifies_with_openssl_over_the_exact_query() {
        let (sp, keys) = signing_sp("https://idp.example.test/sso");
        let (url, id) = sp.authn_redirect("relay-1").unwrap();
        let (octets, signature) = split_signed(&url);
        let sig_alg = "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256";
        assert!(octets.starts_with("SAMLRequest="), "{octets}");
        assert!(
            octets.ends_with(&format!("&RelayState=relay-1&SigAlg={sig_alg}")),
            "{octets}"
        );
        assert!(verifies(&keys, &octets, &signature));
        // The request inside is ours, for this IdP, with the ID the caller stores.
        let xml = inflated(&url, "SAMLRequest");
        assert!(xml.contains(&format!("ID=\"{id}\"")), "{xml}");
        assert!(
            xml.contains("Destination=\"https://idp.example.test/sso\""),
            "{xml}"
        );
        assert!(url
            .as_str()
            .starts_with("https://idp.example.test/sso?SAMLRequest="));
    }

    #[test]
    fn a_preexisting_query_on_the_idp_url_stays_outside_the_signed_octets() {
        let (sp, keys) = signing_sp("https://idp.example.test/sso?tenant=acme&x=1");
        let (url, _) = sp.authn_redirect("relay-1").unwrap();
        let query = url.query().unwrap();
        assert!(query.starts_with("tenant=acme&x=1&SAMLRequest="), "{query}");
        let (with_prefix, signature) = split_signed(&url);
        let signed = with_prefix.strip_prefix("tenant=acme&x=1&").unwrap();
        assert!(verifies(&keys, signed, &signature), "binding octets verify");
        assert!(
            !verifies(&keys, &with_prefix, &signature),
            "the destination's own query is not signed"
        );
        // A URL ending in `?` or `&` does not get a doubled separator.
        for base in [
            "https://idp.example.test/sso?",
            "https://idp.example.test/sso?a=1&",
        ] {
            let (sp, _) = signing_sp(base);
            let (url, _) = sp.authn_redirect("r").unwrap();
            assert!(
                !url.as_str().contains("??") && !url.as_str().contains("&&"),
                "{url}"
            );
        }
    }

    #[test]
    fn login_hint_is_appended_after_the_signature_and_the_signed_prefix_is_unchanged() {
        let (sp, keys) = signing_sp("https://idp.example.test/sso?tenant=acme");
        let (mut url, _) = sp.authn_redirect("relay-1").unwrap();
        let signed_query = url.query().unwrap().to_string();
        // What `sso_saml::login` does.
        url.query_pairs_mut()
            .append_pair("login_hint", "asha.rao@example.test");
        let query = url.query().unwrap();
        assert!(query.starts_with(&signed_query), "{query}");
        assert!(
            query.ends_with("&login_hint=asha.rao%40example.test"),
            "{query}"
        );
        // The signature still verifies over the same octets.
        let (octets, signature) = split_signed(
            &Url::parse(&format!("https://idp.example.test/sso?{signed_query}")).unwrap(),
        );
        let signed = octets.strip_prefix("tenant=acme&").unwrap();
        assert!(verifies(&keys, signed, &signature));
    }

    #[test]
    fn a_tampered_relay_state_fails_the_signature_check() {
        let (sp, keys) = signing_sp("https://idp.example.test/sso");
        let (url, _) = sp.authn_redirect("relay-1").unwrap();
        let (octets, signature) = split_signed(&url);
        assert!(verifies(&keys, &octets, &signature));
        let tampered = octets.replace("RelayState=relay-1", "RelayState=relay-2");
        assert_ne!(tampered, octets);
        assert!(!verifies(&keys, &tampered, &signature));
        // Nor does a signature made by another key verify.
        let other = crate::saml_keys::test_keys();
        assert!(!verifies(&other, &octets, &signature));
    }

    #[test]
    fn an_unsigned_request_is_byte_identical_to_today() {
        let pem = self_signed_pem("a", 30);
        let sp =
            SamlSp::from_config(&config(&pem), "https://id.example.test", "acme", None).unwrap();
        let (url, id) = sp.authn_redirect("relay-1").unwrap();
        // Today's redirect: samael's own `redirect`, two parameters, no signature.
        let names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        assert_eq!(names, ["SAMLRequest", "RelayState"]);
        assert!(!url.as_str().contains("SigAlg") && !url.as_str().contains("Signature"));
        let xml = inflated(&url, "SAMLRequest");
        assert!(xml.contains(&format!("ID=\"{id}\"")) && xml.contains("ForceAuthn=\"false\""));
        // And a keyed SP whose connection does not sign is the same shape.
        let keys = crate::saml_keys::test_keys();
        let sp = SamlSp::from_config(
            &config(&pem),
            "https://id.example.test",
            "acme",
            Some(&keys),
        )
        .unwrap();
        let (url, _) = sp.authn_redirect("relay-1").unwrap();
        let names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        assert_eq!(names, ["SAMLRequest", "RelayState"]);
    }

    #[test]
    fn a_reauth_request_is_signed_and_asks_for_force_authn() {
        let (sp, keys) = signing_sp("https://idp.example.test/sso");
        let (url, _) = sp.authn_redirect_with("relay-1", true).unwrap();
        let (octets, signature) = split_signed(&url);
        assert!(verifies(&keys, &octets, &signature));
        assert!(inflated(&url, "SAMLRequest").contains("ForceAuthn=\"true\""));
    }

    #[test]
    fn redirect_binding_url_signs_a_logout_response_parameter_too() {
        // C6 reuses the helper for SAMLResponse; the parameter name is part of the octets.
        let keys = crate::saml_keys::test_keys();
        let url = redirect_binding_url(
            "https://idp.example.test/slo",
            "SAMLResponse",
            "<x/>",
            None,
            keys.active.private_key(),
        )
        .unwrap();
        let (octets, signature) = split_signed(&url);
        assert!(octets.starts_with("SAMLResponse=") && !octets.contains("RelayState"));
        assert!(verifies(&keys, &octets, &signature));
        assert_eq!(inflated(&url, "SAMLResponse"), "<x/>");
    }
}
