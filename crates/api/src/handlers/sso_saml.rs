//! SAML 2.0 single sign-on for organizations (Phase 4 item 7), on the `samael` crate through
//! `lullaby_core::saml`.
//!
//! - `POST /organizations/:org_id/sso/saml` (`configure_saml`): owner or admin. The IdP comes
//!   from exactly one of `metadata_url`, `metadata_xml` or the manual fields. The URL is fetched
//!   once, now (https only, public addresses only, 10 s, 1 MiB).
//! - `POST /organizations/:org_id/sso/saml/refresh-metadata`: the same fetch again, on request.
//!   Nothing fetches metadata per sign-in.
//! - `GET /sso/saml/:org_slug/metadata`: the service provider's metadata, public.
//! - `GET /sso/:org_slug/login` (in `sso.rs`) starts an SP-initiated sign-in: the AuthnRequest
//!   ID is stored with the RelayState row.
//! - `POST /sso/saml/:org_slug/acs` (`saml_acs`): the assertion consumer service.
//!
//! The ACS, in order: take the RelayState row (one `DELETE ... RETURNING`; it must belong to
//! this organization and carry a request ID), or, with no usable RelayState, accept an
//! unsolicited response only when the organization allows IdP-initiated sign-in; verify the
//! response on a blocking thread; claim the assertion ID in the cache (a second use is a replay;
//! a cache failure is a 503); map the identity; check the e-mail domain; sign the user in and
//! answer `303 /sign-in/sso#h=<handoff secret>`. Nothing in the SAML message or the
//! RelayState picks a redirect, and nothing here mints an authorization code: an unsolicited
//! response ends in a handoff with `initiated = idp`, which the hosted page spends only after the
//! person confirms.
//!
//! Every refusal writes an `Interaction.SignIn.Submit` audit event with `result = error`, the
//! organization id, a short reason code and, once an assertion was verified, the SHA-256 of its
//! ID. Never the assertion, the e-mail address or the XML. samael's error text goes to the log
//! with the organization id and never into a response.
//!
//! The wire shape of an error is `{"error": "<message>"}`; the machine codes below are for logs
//! and tests of `ApiError::code`.

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use std::sync::Arc;

use lullaby_common::audit::{key as audit_key, AuditEvent, AuditTarget};
use lullaby_common::{
    NameIdFormat, Organization, SamlAttributeMapping, SamlConfig, SsoConfig, SsoIdentity,
    SsoLoginState, SsoProviderType,
};
use lullaby_core::saml::{
    self, fetch_metadata, parse_idp_metadata, IdpMetadata, MetadataOptions, SamlError, SamlSp,
    VerifiedSamlIdentity, MAX_METADATA_BYTES,
};
use lullaby_core::saml_keys::{SpKeyError, SpKeys};

use lullaby_storage::{Initiated, SsoDraft};

use super::sso_draft::{
    actor_for, precondition, save_draft, with_etag, Actor, IfMatch, MemberActor,
};
use super::sso_test::TestState;

use super::sso::{
    base_url, browser_matches, claim_fetch, clear_bind_cookie, handoff_redirect, normalize_email,
    pending_redirect, record_sso_sign_in, require_enabled, require_org_admin, FetchBudget, Start,
};
use super::sso_flow::{sign_in, Attempt, LinkKey, Outcome};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// The SP metadata lists an encryption `KeyDescriptor` only when assertions can be decrypted: an
/// IdP that imported it and turned encryption on would otherwise fail every sign-in. True: the
/// ACS decrypts AES-128 CBC and GCM with RSA-OAEP (`saml_encryption`).
const ADVERTISE_ENCRYPTION: bool = true;
/// The SP metadata lists the single-logout endpoints only when the endpoint exists. True
/// (`sso_slo`): an organization with an active SP key and a SAML connection advertises them.
const ADVERTISE_SLO: bool = true;

/// Key prefix of the assertion-ID claims in the cache.
const ASSERTION_KEY_PREFIX: &str = "saml:assertion:";
/// Shortest and longest time an assertion ID stays claimed.
const REPLAY_TTL_FLOOR_SECS: i64 = 5 * 60;
const REPLAY_TTL_CAP_SECS: i64 = 24 * 60 * 60;
/// samael accepts an assertion up to this long after `NotOnOrAfter` (clock skew); the claim
/// must outlive that.
const CLOCK_SKEW_SECS: i64 = 3 * 60;

// ============================================================================
// Configuration
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct ConfigureSamlRequest {
    pub metadata_url: Option<String>,
    pub metadata_xml: Option<String>,
    pub idp_entity_id: Option<String>,
    pub idp_sso_url: Option<String>,
    pub idp_slo_url: Option<String>,
    pub idp_certificate: Option<String>,
    pub allow_idp_initiated: Option<bool>,
    pub idp_initiated_client_id: Option<String>,
    pub attribute_mapping: Option<SamlAttributeMapping>,
    pub name_id_format: Option<NameIdFormat>,
    /// The IdP requires more than one factor for every sign-in. Absent keeps the previous.
    pub idp_enforces_mfa: Option<bool>,
    /// `AuthnContextClassRef` values that mean more than one factor. Absent keeps the
    /// previous.
    pub mfa_context_classes: Option<Vec<String>>,
    /// Sign the AuthnRequest with the connection's SP key. An explicit value wins; absent,
    /// a metadata-sourced setup follows the IdP's `WantAuthnRequestsSigned`, and otherwise the
    /// previous value stays.
    pub sign_requests: Option<bool>,
}

/// Where the IdP settings of a configure request came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    MetadataUrl,
    MetadataXml,
    Manual,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::MetadataUrl => "metadata_url",
            Source::MetadataXml => "metadata_xml",
            Source::Manual => "manual",
        }
    }
}

/// The IdP settings, however they were given, with the certificates not yet checked.
struct IdpSettings {
    entity_id: String,
    sso_url: String,
    slo_url: Option<String>,
    certificates: Vec<String>,
    metadata_url: Option<String>,
    fetched_at: Option<DateTime<Utc>>,
    /// What the IdP's metadata asked for with `WantAuthnRequestsSigned`, when it said.
    wants_signed_requests: Option<bool>,
    /// Plain-word notes for the administrator about what was left out (never input).
    notes: Vec<&'static str>,
}

impl IdpSettings {
    fn from_metadata(meta: IdpMetadata, metadata_url: Option<String>) -> Self {
        let mut notes = Vec::new();
        // A logout URL the metadata offers that is not usable (http, credentials, no host) is
        // dropped with a note, never stored.
        let slo_url = match meta.slo_url {
            Some(url) if saml::validate_https_endpoint(&url).is_ok() => Some(url),
            Some(_) => {
                notes.push("The IdP's logout URL was left out: it is not an https address");
                None
            }
            None => None,
        };
        Self {
            entity_id: meta.entity_id,
            sso_url: meta.sso_redirect_url,
            slo_url,
            certificates: meta.signing_certificates_pem,
            fetched_at: Some(Utc::now()),
            metadata_url,
            wants_signed_requests: meta.want_authn_requests_signed,
            notes,
        }
    }
}

fn present(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

fn source_of(req: &ConfigureSamlRequest) -> Result<Source, ApiError> {
    let mut found = Vec::new();
    if present(&req.metadata_url).is_some() {
        found.push(Source::MetadataUrl);
    }
    if present(&req.metadata_xml).is_some() {
        found.push(Source::MetadataXml);
    }
    if [
        &req.idp_entity_id,
        &req.idp_sso_url,
        &req.idp_slo_url,
        &req.idp_certificate,
    ]
    .iter()
    .any(|v| present(v).is_some())
    {
        found.push(Source::Manual);
    }
    match found.as_slice() {
        [one] => Ok(*one),
        _ => Err(ApiError::from_code(
            ErrorCode::InvalidSamlSource,
            "Give exactly one of metadata_url, metadata_xml, or the manual IdP fields",
        )),
    }
}

/// An error from the metadata fetch or parse, worded for the administrator who configures SAML.
fn metadata_error(err: SamlError) -> ApiError {
    match err {
        SamlError::UrlRefused(why) => ApiError::from_code(
            ErrorCode::InvalidMetadataUrl,
            format!("The metadata URL is not allowed: {why}"),
        ),
        SamlError::Fetch(_) => {
            tracing::warn!(error = %err, "SAML metadata fetch failed");
            ApiError::from_code(
                ErrorCode::MetadataFetchFailed,
                "The IdP metadata could not be fetched",
            )
        }
        SamlError::Metadata(why) => ApiError::from_code(
            ErrorCode::InvalidIdpMetadata,
            format!("The IdP metadata cannot be used: {why}"),
        ),
        other => {
            tracing::warn!(error = %other, "SAML metadata rejected");
            ApiError::from_code(
                ErrorCode::InvalidIdpMetadata,
                "The IdP metadata cannot be used",
            )
        }
    }
}

async fn idp_from_request(
    req: &ConfigureSamlRequest,
    source: Source,
) -> Result<IdpSettings, ApiError> {
    match source {
        Source::MetadataUrl => {
            let url = present(&req.metadata_url).unwrap_or_default();
            let xml = fetch_metadata(url).await.map_err(metadata_error)?;
            let meta = parse_idp_metadata(&xml).map_err(metadata_error)?;
            Ok(IdpSettings::from_metadata(meta, Some(url.to_string())))
        }
        Source::MetadataXml => {
            let xml = present(&req.metadata_xml).unwrap_or_default();
            if xml.len() > MAX_METADATA_BYTES {
                return Err(ApiError::from_code(
                    ErrorCode::InvalidIdpMetadata,
                    "The IdP metadata is too large",
                ));
            }
            let meta = parse_idp_metadata(xml).map_err(metadata_error)?;
            Ok(IdpSettings::from_metadata(meta, None))
        }
        Source::Manual => {
            let missing = || {
                ApiError::from_code(
                    ErrorCode::InvalidSamlSource,
                    "Manual SAML setup needs idp_entity_id, idp_sso_url and idp_certificate",
                )
            };
            let slo_url = match present(&req.idp_slo_url) {
                Some(url) => {
                    saml::validate_https_endpoint(url).map_err(|_| {
                        ApiError::from_code(
                            ErrorCode::InvalidIdpSloUrl,
                            "The IdP logout URL must be an https address with no user name or fragment",
                        )
                    })?;
                    Some(url.to_string())
                }
                None => None,
            };
            Ok(IdpSettings {
                entity_id: present(&req.idp_entity_id).ok_or_else(missing)?.to_string(),
                sso_url: present(&req.idp_sso_url).ok_or_else(missing)?.to_string(),
                slo_url,
                certificates: vec![present(&req.idp_certificate)
                    .ok_or_else(missing)?
                    .to_string()],
                metadata_url: None,
                fetched_at: None,
                wants_signed_requests: None,
                notes: Vec::new(),
            })
        }
    }
}

/// Normalize the IdP's certificates and drop the ones that have already expired. The
/// configuration is refused when none is left (a rollover document may still list the old,
/// expired key next to the new one; an expired key never verifies anything here).
fn usable_certificates(pems: &[String]) -> Result<Vec<String>, ApiError> {
    let refs: Vec<&str> = pems.iter().map(String::as_str).collect();
    let normalized = saml::normalize_certificates(&refs).map_err(|_| {
        ApiError::from_code(
            ErrorCode::InvalidSamlCertificate,
            "The IdP certificate is not a valid PEM certificate",
        )
    })?;
    let now = Utc::now();
    let mut valid = Vec::new();
    for pem in normalized {
        let expiry = saml::earliest_expiry(&[pem.as_str()]).map_err(|_| {
            ApiError::from_code(
                ErrorCode::InvalidSamlCertificate,
                "The IdP certificate is not a valid PEM certificate",
            )
        })?;
        if expiry.is_some_and(|at| at > now) {
            valid.push(pem);
        }
    }
    if valid.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::SamlCertificateExpired,
            "The IdP signing certificate has expired",
        ));
    }
    Ok(valid)
}

/// The client an IdP-initiated sign-in lands on: it must exist and have a redirect URI. Returns
/// the first registered redirect URI.
async fn client_redirect_uri(
    state: &AppState,
    client_id: &str,
) -> Result<Option<String>, ApiError> {
    let client = state.storage.clients().get(client_id).await?;
    Ok(client.and_then(|c| c.redirect_uris.into_iter().next()))
}

fn validate_mapping(mapping: &SamlAttributeMapping) -> Result<(), ApiError> {
    let names = [
        Some(&mapping.email),
        mapping.name.as_ref(),
        mapping.first_name.as_ref(),
        mapping.last_name.as_ref(),
        mapping.groups.as_ref(),
        mapping.id.as_ref(),
        mapping.avatar.as_ref(),
    ];
    let bad = mapping.email.trim().is_empty()
        || names
            .into_iter()
            .flatten()
            .any(|n| n.len() > 512 || n.chars().any(char::is_control));
    if bad {
        return Err(ApiError::from_code(
            ErrorCode::InvalidAttributeMapping,
            "Attribute names must be 1 to 512 characters",
        ));
    }
    Ok(())
}

/// Whether the connection signs its AuthnRequests. An explicit `true` needs the SP key (`409` when
/// the server cannot hold one); an explicit `false` always stands, even against the IdP's wish.
/// Without a value, a metadata-sourced setup turns signing on when the IdP's metadata says
/// `WantAuthnRequestsSigned="true"` and a key exists (with a note saying why), or keeps it off
/// with a note when no key can exist; a manual setup keeps the previous value.
fn resolve_sign_requests(
    state: &AppState,
    org: &Organization,
    idp: &IdpSettings,
    req: &ConfigureSamlRequest,
    previous: Option<&SamlConfig>,
    keys: Option<&SpKeys>,
    notes: &mut Vec<&'static str>,
) -> Result<bool, ApiError> {
    match req.sign_requests {
        Some(true) if keys.is_none() => Err(if state.saml_keys.can_hold_keys() {
            key_error(org.id, SpKeyError::Unusable)
        } else {
            master_key_required()
        }),
        Some(explicit) => Ok(explicit),
        None if idp.wants_signed_requests == Some(true) => {
            if keys.is_some() {
                notes.push("Signed requests are on because your IdP's metadata asks for them");
                Ok(true)
            } else {
                notes.push(
                    "Your IdP asks for signed requests, but this server cannot hold a signing key, so they stay off",
                );
                Ok(false)
            }
        }
        // Signing needs the key: a previous `true` with no key to sign with stays off.
        None => Ok(previous.is_some_and(|p| p.sign_requests) && keys.is_some()),
    }
}

/// A SAML configuration built from `idp`, after checking that it makes a working service
/// provider. Nothing is stored: the caller writes it as the organization's draft. `previous` is
/// the SAML config being replaced (the draft, else the live one), if any: its attribute mapping
/// and NameID format survive a request that does not set them.
async fn build_config(
    state: &AppState,
    org: &Organization,
    idp: IdpSettings,
    req: &ConfigureSamlRequest,
    previous: Option<&SamlConfig>,
    keys: Option<&SpKeys>,
) -> Result<(SamlConfig, Vec<&'static str>), ApiError> {
    let notes = idp.notes.clone();
    let certificates = usable_certificates(&idp.certificates)?;
    let allow_idp_initiated = req.allow_idp_initiated.unwrap_or(false);
    let client_id = present(&req.idp_initiated_client_id).map(str::to_string);
    let idp_initiated_client_id = if allow_idp_initiated {
        let client_id = client_id.ok_or(ApiError::from_code(
            ErrorCode::InvalidIdpInitiatedClient,
            "IdP-initiated sign-in needs a client",
        ))?;
        if client_redirect_uri(state, &client_id).await?.is_none() {
            return Err(ApiError::from_code(
                ErrorCode::InvalidIdpInitiatedClient,
                "The client for IdP-initiated sign-in must be registered and have a redirect URI",
            ));
        }
        Some(client_id)
    } else {
        None
    };
    let attribute_mapping = req
        .attribute_mapping
        .clone()
        .or_else(|| previous.map(|p| p.attribute_mapping.clone()))
        .unwrap_or_default();
    validate_mapping(&attribute_mapping)?;
    let mfa_context_classes = match &req.mfa_context_classes {
        Some(classes) => super::sso_mfa::context_classes(classes)?,
        None => previous
            .map(|p| p.mfa_context_classes.clone())
            .unwrap_or_default(),
    };
    let idp_enforces_mfa = req
        .idp_enforces_mfa
        .or_else(|| previous.map(|p| p.idp_enforces_mfa))
        .unwrap_or(false);
    let mut notes = notes;
    let sign_requests = resolve_sign_requests(state, org, &idp, req, previous, keys, &mut notes)?;

    let config = SamlConfig {
        entity_id: saml::sp_entity_id(base_url(state), &org.slug),
        idp_entity_id: idp.entity_id,
        idp_sso_url: idp.sso_url,
        idp_slo_url: idp.slo_url,
        idp_certificate: certificates.first().cloned().unwrap_or_default(),
        name_id_format: req
            .name_id_format
            .clone()
            .or_else(|| previous.map(|p| p.name_id_format.clone()))
            .unwrap_or_default(),
        attribute_mapping,
        sign_requests,
        want_assertions_signed: true,
        idp_certificates: certificates,
        metadata_url: idp.metadata_url,
        allow_idp_initiated,
        idp_initiated_client_id,
        metadata_fetched_at: idp.fetched_at,
        idp_enforces_mfa,
        mfa_context_classes,
    };
    // A transient NameID is new at every sign-in: as the link's subject it would never match
    // again, so the person would prove the first link at each sign-in.
    let id_mapped = config
        .attribute_mapping
        .id
        .as_deref()
        .is_some_and(|a| !a.trim().is_empty());
    if matches!(config.name_id_format, NameIdFormat::Transient) && !id_mapped {
        return Err(ApiError::from_code(
            ErrorCode::TransientNameIdNeedsId,
            "A transient NameID changes at every sign-in: map the user id attribute (attribute_mapping.id)",
        ));
    }
    if config.idp_entity_id.is_empty() || config.idp_entity_id.len() > 1024 {
        return Err(ApiError::from_code(
            ErrorCode::InvalidSamlConfig,
            "The IdP entity id is missing or too long",
        ));
    }
    SamlSp::from_config(&config, base_url(state), &org.slug, keys).map_err(|e| match e {
        SamlError::Config(why) | SamlError::Certificate(why) => ApiError::from_code(
            ErrorCode::InvalidSamlConfig,
            format!("Invalid SAML settings: {why}"),
        ),
        other => {
            tracing::warn!(org_id = %org.id, error = %other, "SAML config refused");
            ApiError::from_code(ErrorCode::InvalidSamlConfig, "Invalid SAML settings")
        }
    })?;
    Ok((config, notes))
}

async fn audit_configured(
    state: &AppState,
    actor: Actor,
    org_id: Uuid,
    op: &'static str,
    source: &'static str,
) {
    let event = AuditEvent::new(audit_key::ORGANIZATION_SSO_CONFIGURED)
        .actor(actor.audit())
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(serde_json::json!({
            "provider": "saml",
            "op": op,
            "source": source,
            "via": actor.setup_link_id().map(|_| "setup_link"),
        }));
    super::consents::record_event(state, super::console_audit::with_current_request(event)).await;
}

/// The answer of a configure or refresh: the settings, the draft's version, the state of the SP
/// key and the notes about what was left out.
async fn configured_body(
    state: &AppState,
    org: &Organization,
    config: &SamlConfig,
    message: &str,
    version: i64,
    notes: &[&str],
) -> serde_json::Value {
    let mut body = config_json(state, org, config);
    let sp_key = sp_key_json(state, org.id).await;
    if let Some(map) = body.as_object_mut() {
        map.insert("message".into(), serde_json::json!(message));
        map.insert("draft".into(), serde_json::json!({ "version": version }));
        map.insert("sp_key".into(), sp_key);
        map.insert("notes".into(), serde_json::json!(notes));
    }
    body
}

/// What the console and the setup wizard are told about an organization's SP key: public data
/// only (the fingerprint and the expiry of the certificates), never the key. `status` is `ready`
/// (an active key exists), `none` (there is none yet and `prepare` can make one) or
/// `unavailable` (this server has no master key, so it cannot hold one).
pub(super) async fn sp_key_json(state: &AppState, org_id: Uuid) -> serde_json::Value {
    let public = |key: &lullaby_core::saml_keys::SpKey| {
        serde_json::json!({
            "certificate_sha256": key.cert_sha256,
            "certificate_expires_at": key.not_after,
        })
    };
    match state.saml_keys.keys_for(org_id).await {
        Ok(Some(keys)) => {
            let mut body = public(&keys.active);
            if let Some(map) = body.as_object_mut() {
                map.insert("status".into(), serde_json::json!("ready"));
                map.insert("next".into(), keys.next.as_ref().map(public).into());
            }
            body
        }
        Ok(None) if state.saml_keys.can_hold_keys() => serde_json::json!({ "status": "none" }),
        Ok(None) => serde_json::json!({ "status": "unavailable" }),
        Err(e) => {
            tracing::warn!(org_id = %org_id, error = %e, "SP key state could not be read");
            serde_json::json!({ "status": "unknown" })
        }
    }
}

/// [`sp_key_json`] with how the caller changes the key, for the console: `change_as` is `"owner"`
/// for someone who holds an owner seat (who pays with an anchored `sso_sp_key_change` proof),
/// `"platform_admin"` for a platform admin acting by power (a console proof), and `null` for
/// anyone else, who may see the key but not change it. The server decides it with
/// [`require_owner`](super::sso_approval::require_owner), the check every key step makes, so the
/// page never has to guess it from who `owner_id` is.
pub(super) async fn sp_key_json_as(
    state: &AppState,
    org_id: Uuid,
    change_as: Option<MemberActor>,
) -> serde_json::Value {
    let mut body = sp_key_json(state, org_id).await;
    if let Some(map) = body.as_object_mut() {
        let kind = change_as.map(|actor| match actor {
            MemberActor::User(_) => "owner",
            MemberActor::PlatformAdmin(_) => "platform_admin",
        });
        map.insert("change_as".into(), serde_json::json!(kind));
    }
    body
}

/// `409 secrets_master_key_required`, as the signing-key handler answers it.
fn master_key_required() -> ApiError {
    ApiError::from_code(
        ErrorCode::SecretsMasterKeyRequired,
        "This server cannot hold a signing key: SECRETS_MASTER_KEYS is not set",
    )
}

fn key_error(org_id: Uuid, err: SpKeyError) -> ApiError {
    match err {
        SpKeyError::Unavailable => master_key_required(),
        SpKeyError::Unusable => ApiError::from_code(
            ErrorCode::SpKeyUnusable,
            "This connection's SP key cannot be used; rotate or revoke it",
        ),
        SpKeyError::Generation => {
            tracing::error!(org_id = %org_id, "SP key generation failed");
            ApiError::internal()
        }
        SpKeyError::Storage(e) => e.into(),
    }
}

/// What the keys of an organization are when a save needs them.
enum KeyState {
    Ready(Arc<SpKeys>),
    /// No master key on this server: the connection is saved without a key.
    Unavailable,
    /// An active row exists that cannot be opened: saved without a key too.
    Unusable,
}

impl KeyState {
    fn keys(&self) -> Option<&SpKeys> {
        match self {
            KeyState::Ready(keys) => Some(keys),
            _ => None,
        }
    }
}

/// Make sure the organization has an SP key, as `actor`: a save needs one so the metadata the IdP
/// administrator imports can carry its certificate. A server that cannot hold a key, or a row
/// that cannot be used, is not an error here: the connection is saved keyless.
async fn ensure_keys(
    state: &AppState,
    actor: Actor,
    org: &Organization,
) -> Result<KeyState, ApiError> {
    match state
        .saml_keys
        .ensure_active_created(org.id, &org.slug, actor.user_id())
        .await
    {
        Ok((keys, created)) => {
            if created {
                audit_key_created(state, actor, org.id).await;
            }
            Ok(KeyState::Ready(keys))
        }
        Err(SpKeyError::Unavailable) => Ok(KeyState::Unavailable),
        Err(SpKeyError::Unusable) => Ok(KeyState::Unusable),
        Err(e) => Err(key_error(org.id, e)),
    }
}

async fn audit_key_created(state: &AppState, actor: Actor, org_id: Uuid) {
    let event = AuditEvent::new(audit_key::ORGANIZATION_SSO_SP_KEY_CREATED)
        .actor(actor.audit())
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(serde_json::json!({
            "via": actor.setup_link_id().map(|_| "setup_link"),
        }));
    super::consents::record_event(state, super::console_audit::with_current_request(event)).await;
}

/// The SAML config a configure or refresh builds on: the draft's if there is a draft, else the
/// live one. `None` when the base is not SAML.
fn saml_base(org: &Organization, draft: Option<&SsoDraft>) -> Option<SamlConfig> {
    let base = match draft {
        Some(d) => Some(&d.config),
        None => org.sso_config.as_ref(),
    };
    match base {
        Some(SsoConfig::Saml(c)) => Some(c.clone()),
        _ => None,
    }
}

/// `POST /organizations/:org_id/sso/saml`: save the settings as the organization's draft
/// (`If-Match`: none for the first write, the draft's version after). The live connection is
/// unchanged until the draft is approved.
pub async fn configure_saml(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<ConfigureSamlRequest>,
) -> Result<Response, ApiError> {
    super::sso::require_proof_when_acting_by_power(
        &state,
        user_id,
        org_id,
        &step_up,
        super::console_guard::ConsolePurpose::OrgSsoChange,
    )
    .await?;
    let org = require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    configure_saml_core(
        &state,
        actor,
        &org,
        IfMatch::from_headers(&headers),
        &req,
        FetchBudget::None,
    )
    .await
}

/// Save `req` as `org`'s SAML draft as `actor`. The caller has done the authorization.
pub(super) async fn configure_saml_core(
    state: &AppState,
    actor: Actor,
    org: &Organization,
    if_match: IfMatch,
    req: &ConfigureSamlRequest,
    fetch: FetchBudget,
) -> Result<Response, ApiError> {
    let draft = state.storage.sso_drafts().get(org.id).await?;
    let expected = precondition(draft.as_ref().map(|d| d.version), if_match)?;
    let source = source_of(req)?;
    if source == Source::MetadataUrl {
        claim_fetch(state, "saml", org.id, fetch).await?;
    }
    let idp = idp_from_request(req, source).await?;
    let previous = saml_base(org, draft.as_ref());
    let key_state = ensure_keys(state, actor, org).await?;
    let (config, notes) =
        build_config(state, org, idp, req, previous.as_ref(), key_state.keys()).await?;
    let version = save_draft(
        state,
        org.id,
        actor,
        expected,
        &SsoConfig::Saml(config.clone()),
    )
    .await?;
    audit_configured(state, actor, org.id, "configure", source.label()).await;
    Ok(with_etag(
        Json(
            configured_body(
                state,
                org,
                &config,
                "SAML settings saved as a draft",
                version,
                &notes,
            )
            .await,
        )
        .into_response(),
        version,
    ))
}

/// `POST /organizations/:org_id/sso/saml/refresh-metadata`: fetch the stored metadata URL again
/// and save the result as the draft (`If-Match` as for configure). The IdP's entity id must not
/// change (a changed one means a different IdP: configure again).
pub async fn refresh_saml_metadata(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let org = require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    refresh_saml_metadata_core(
        &state,
        actor,
        &org,
        IfMatch::from_headers(&headers),
        FetchBudget::Org,
    )
    .await
}

/// Fetch the draft's (or live) metadata URL again and save the result as the draft, as `actor`.
pub(super) async fn refresh_saml_metadata_core(
    state: &AppState,
    actor: Actor,
    org: &Organization,
    if_match: IfMatch,
    fetch: FetchBudget,
) -> Result<Response, ApiError> {
    let draft = state.storage.sso_drafts().get(org.id).await?;
    let expected = precondition(draft.as_ref().map(|d| d.version), if_match)?;
    let Some(previous) = saml_base(org, draft.as_ref()) else {
        return Err(ApiError::from_code(
            ErrorCode::SamlNotConfigured,
            "SAML is not configured",
        ));
    };
    let url = previous.metadata_url.clone().ok_or(ApiError::from_code(
        ErrorCode::SamlNoMetadataUrl,
        "This SAML setup was not made from a metadata URL",
    ))?;
    claim_fetch(state, "saml", org.id, fetch).await?;
    let xml = fetch_metadata(&url).await.map_err(metadata_error)?;
    let meta = parse_idp_metadata(&xml).map_err(metadata_error)?;
    if meta.entity_id != previous.idp_entity_id {
        return Err(ApiError::from_code(
            ErrorCode::SamlEntityIdChanged,
            "The IdP entity id in the metadata changed; configure SAML again",
        ));
    }
    let req = ConfigureSamlRequest {
        allow_idp_initiated: Some(previous.allow_idp_initiated),
        idp_initiated_client_id: previous.idp_initiated_client_id.clone(),
        ..ConfigureSamlRequest::default()
    };
    let key_state = ensure_keys(state, actor, org).await?;
    let (config, notes) = build_config(
        state,
        org,
        IdpSettings::from_metadata(meta, Some(url)),
        &req,
        Some(&previous),
        key_state.keys(),
    )
    .await?;
    let version = save_draft(
        state,
        org.id,
        actor,
        expected,
        &SsoConfig::Saml(config.clone()),
    )
    .await?;
    audit_configured(state, actor, org.id, "refresh", "metadata_url").await;
    Ok(with_etag(
        Json(
            configured_body(
                state,
                org,
                &config,
                "SAML metadata refreshed in the draft",
                version,
                &notes,
            )
            .await,
        )
        .into_response(),
        version,
    ))
}

/// What `GET /organizations/:org_id/sso` and the configure answers say about a SAML setup.
/// Nothing secret is stored for SAML; the certificates are public and are not repeated here.
pub fn config_json(state: &AppState, org: &Organization, config: &SamlConfig) -> serde_json::Value {
    let certs = config.signing_certificates();
    let expires_at = saml::earliest_expiry(&certs).ok().flatten();
    serde_json::json!({
        "type": "saml",
        "enabled": true,
        "entity_id": saml::sp_entity_id(base_url(state), &org.slug),
        "acs_url": saml::sp_acs_url(base_url(state), &org.slug),
        // Where the IdP sends single-logout requests (listed in the metadata once the connection
        // has an SP key).
        "slo_url": saml::sp_slo_url(base_url(state), &org.slug),
        "metadata_url": format!("{}/sso/saml/{}/metadata", base_url(state), org.slug),
        "idp_entity_id": config.idp_entity_id,
        "idp_sso_url": config.idp_sso_url,
        "idp_slo_url": config.idp_slo_url,
        "idp_metadata_url": config.metadata_url,
        "metadata_fetched_at": config.metadata_fetched_at,
        "certificate_expires_at": expires_at,
        "certificate_count": certs.len(),
        "name_id_format": config.name_id_format,
        "attribute_mapping": config.attribute_mapping,
        "allow_idp_initiated": config.allow_idp_initiated,
        "idp_initiated_client_id": config.idp_initiated_client_id,
        "idp_enforces_mfa": config.idp_enforces_mfa,
        "mfa_context_classes": config.mfa_context_classes,
        "sign_requests": config.sign_requests,
    })
}

// ============================================================================
// Service provider metadata
// ============================================================================

/// `GET /sso/saml/:org_slug/metadata`: public, so the IdP administrator can import it. It only
/// **reads**: for an organization with no SP key it serves the keyless document and creates
/// nothing (a key is made by an authenticated save or `prepare`, never by this request).
pub async fn saml_metadata(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
) -> Result<Response, ApiError> {
    let org = state
        .storage
        .organizations()
        .get_organization_by_slug(&org_slug)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;
    let live = match &org.sso_config {
        Some(SsoConfig::Saml(c)) => Some(c.clone()),
        _ => None,
    };
    // The draft counts too: an IdP administrator sets the connection up before it is approved.
    let draft = match state.storage.sso_drafts().get(org.id).await? {
        Some(SsoDraft {
            config: SsoConfig::Saml(c),
            ..
        }) => Some(c),
        _ => None,
    };
    let format = live
        .as_ref()
        .or(draft.as_ref())
        .map(|c| c.name_id_format.clone())
        .unwrap_or_default();
    let keys = state.saml_keys.keys_for(org.id).await.map_err(|e| {
        tracing::error!(org_id = %org.id, error = %e, "SP keys could not be read for the metadata");
        ApiError::internal()
    })?;
    let published = keys.as_ref().map(|k| k.published()).unwrap_or_default();
    let options = MetadataOptions {
        sign_requests: keys.is_some()
            && (live.as_ref().is_some_and(|c| c.sign_requests)
                || draft.as_ref().is_some_and(|c| c.sign_requests)),
        slo: ADVERTISE_SLO && keys.is_some() && (live.is_some() || draft.is_some()),
        encryption: ADVERTISE_ENCRYPTION && keys.is_some(),
    };
    let xml = saml::sp_metadata_xml(base_url(&state), &org.slug, &format, &published, options)
        .map_err(|e| {
            tracing::error!(org_id = %org.id, error = %e, "SAML SP metadata failed");
            ApiError::internal()
        })?;
    let mut response = (StatusCode::OK, xml).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml"),
    );
    Ok(response)
}

/// `POST /organizations/:org_id/sso/saml/prepare`: make sure the organization has its SP key and
/// certificate, so the SP metadata can carry the certificate, signed requests can be turned on
/// and an IdP can send single logout. Idempotent. Owner, admin or platform admin; a session bound
/// to an SSO organization is refused by the route policy. `409 secrets_master_key_required` on a
/// server that cannot hold a key.
pub async fn prepare_saml(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let org = require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    prepare_saml_core(&state, actor, &org).await
}

/// [`prepare_saml`] as `actor` (a setup link calls it through the portal). The caller has done the
/// authorization.
pub(super) async fn prepare_saml_core(
    state: &AppState,
    actor: Actor,
    org: &Organization,
) -> Result<Response, ApiError> {
    let (_, created) = state
        .saml_keys
        .ensure_active_created(org.id, &org.slug, actor.user_id())
        .await
        .map_err(|e| key_error(org.id, e))?;
    if created {
        audit_key_created(state, actor, org.id).await;
    }
    let base = base_url(state);
    Ok(Json(serde_json::json!({
        "created": created,
        "sp_key": sp_key_json(state, org.id).await,
        "metadata_url": format!("{base}/sso/saml/{}/metadata", org.slug),
    }))
    .into_response())
}

// ============================================================================
// Sign-in
// ============================================================================

/// The organization's service provider, with its opened SP keys when it has any (it never makes
/// one).
async fn sp_for(
    state: &AppState,
    org: &Organization,
    config: &SamlConfig,
) -> Result<SamlSp, ApiError> {
    let keys = state.saml_keys.keys_for(org.id).await.map_err(|e| {
        tracing::error!(org_id = %org.id, error = %e, "SP keys could not be read");
        ApiError::internal()
    })?;
    SamlSp::from_config(config, base_url(state), &org.slug, keys.as_deref()).map_err(|e| {
        tracing::warn!(org_id = %org.id, error = %e, "SAML config cannot build a service provider");
        ApiError::from_code(
            ErrorCode::SamlConfigInvalid,
            "SAML is not configured correctly",
        )
    })
}

/// A SAML organization's start (`GET /sso/:org_slug/login`, `POST /sso/:org_slug/start`): build
/// the AuthnRequest, park its ID and the hosted page's `flow_id` with the RelayState row and
/// return the IdP URL. The person's address goes to the IdP as `login_hint`, appended after the
/// request is built (the redirect binding signs nothing today; phase C appends it after signing).
pub(super) async fn login(
    state: &AppState,
    org: &Organization,
    config: &SamlConfig,
    start: Start,
    state_id: String,
    browser_hash: String,
) -> Result<String, ApiError> {
    let (mut url, request_id) =
        start_login(state, org, config, &state_id, start.reauth.is_some()).await?;
    if let Some(hint) = &start.login_hint {
        url.query_pairs_mut().append_pair("login_hint", hint);
    }
    let now = Utc::now();
    state
        .storage
        .organizations()
        .save_sso_state(&SsoLoginState {
            id: state_id,
            organization_id: org.id,
            // A re-authentication or a test returns to a page of ours: the state keeps it here.
            redirect_uri: start
                .reauth
                .as_ref()
                .map(|r| r.return_to.clone())
                .or_else(|| start.test.as_ref().map(|t| t.return_to.clone())),
            client_id: None,
            pkce_verifier: None,
            nonce: None,
            request_id: Some(request_id),
            browser_token_hash: Some(browser_hash),
            flow_id: start.flow_id,
            reauth_session_id: start.reauth.as_ref().map(|r| r.session_id),
            reauth_purpose: start.reauth.as_ref().map(|r| r.purpose.clone()),
            test_target: start.test.as_ref().map(|t| t.target.label().to_string()),
            test_version: start.test.as_ref().map(|t| t.version),
            test_actor_id: start.test.as_ref().and_then(|t| t.actor_id),
            test_setup_link_id: start.test.as_ref().and_then(|t| t.setup_link_id),
            created_at: now,
            expires_at: now + Duration::minutes(10),
        })
        .await?;
    Ok(url.to_string())
}

/// Start an SP-initiated sign-in: the IdP redirect URL and the ID of the AuthnRequest in it.
async fn start_login(
    state: &AppState,
    org: &Organization,
    config: &SamlConfig,
    relay_state: &str,
    force_authn: bool,
) -> Result<(reqwest::Url, String), ApiError> {
    sp_for(state, org, config)
        .await?
        .authn_redirect_with(relay_state, force_authn)
        .map_err(|e| {
            tracing::error!(org_id = %org.id, error = %e, "SAML AuthnRequest failed");
            ApiError::internal()
        })
}

#[derive(Debug, Deserialize)]
pub struct SamlAcsForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(rename = "RelayState", default)]
    pub relay_state: Option<String>,
}

fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Audit a refused sign-in and hand back the error to return. `assertion_id` is hashed.
async fn reject(
    state: &AppState,
    headers: &HeaderMap,
    org_id: Uuid,
    reason: &'static str,
    assertion_id: Option<&str>,
    err: ApiError,
) -> ApiError {
    let extra = assertion_id.map(|id| ("assertion_id_sha256", sha256_hex(id)));
    super::sso::reject(state, headers, org_id, "saml", reason, extra, err).await
}

/// How long an assertion ID stays claimed: until the assertion would be refused anyway
/// (`NotOnOrAfter` plus the clock skew samael allows), at least 5 minutes, at most 24 hours.
fn replay_ttl_secs(not_on_or_after: Option<DateTime<Utc>>, now: DateTime<Utc>) -> u64 {
    let remaining = not_on_or_after
        .map(|t| (t - now).num_seconds())
        .unwrap_or(0)
        .saturating_add(CLOCK_SKEW_SECS);
    u64::try_from(remaining.clamp(REPLAY_TTL_FLOOR_SECS, REPLAY_TTL_CAP_SECS))
        .unwrap_or(REPLAY_TTL_FLOOR_SECS as u64)
}

/// Claim the assertion ID. The key hashes the organization with the ID, so one organization's
/// IdP cannot use up IDs that belong to another's.
enum Claim {
    Fresh,
    Replayed,
}

async fn claim_assertion(
    state: &AppState,
    org_id: Uuid,
    identity: &VerifiedSamlIdentity,
) -> Result<Claim, ApiError> {
    let key = format!(
        "{ASSERTION_KEY_PREFIX}{}",
        sha256_hex(&format!("{org_id}:{}", identity.assertion_id))
    );
    let ttl = replay_ttl_secs(identity.not_on_or_after, Utc::now());
    match state.cache.set_if_absent(&key, "1", ttl).await {
        Ok(true) => Ok(Claim::Fresh),
        Ok(false) => Ok(Claim::Replayed),
        Err(e) => {
            tracing::error!(org_id = %org_id, error = %e, "SAML replay guard unavailable");
            Err(ApiError::from_code(
                ErrorCode::TemporarilyUnavailable,
                "Sign-in is temporarily unavailable",
            ))
        }
    }
}

fn first_value<'a>(identity: &'a VerifiedSamlIdentity, attribute: &str) -> Option<&'a str> {
    identity
        .attributes
        .get(attribute)
        .and_then(|v| v.first())
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

/// The names identity providers give the attributes Lullaby reads, tried when the mapped name is
/// not in the assertion: Microsoft Entra ID's claim URIs, the OIDs of eduPerson / ADFS /
/// Shibboleth, and the plain names Okta and Google use. site/content/docs/enterprise/sso-okta-entra.mdx.
mod aliases {
    pub const EMAIL: &[&str] = &[
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
        "urn:oid:0.9.2342.19200300.100.1.3",
        "email",
        "mail",
        "Email",
        "emailAddress",
    ];
    pub const DISPLAY_NAME: &[&str] = &[
        "http://schemas.microsoft.com/identity/claims/displayname",
        "urn:oid:2.16.840.1.113730.3.1.241",
        "displayName",
        "name",
    ];
    pub const FIRST_NAME: &[&str] = &[
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
        "urn:oid:2.5.4.42",
        "firstName",
        "givenName",
        "given_name",
    ];
    pub const LAST_NAME: &[&str] = &[
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
        "urn:oid:2.5.4.4",
        "lastName",
        "sn",
        "surname",
        "family_name",
    ];
    pub const GROUPS: &[&str] = &[
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
        "groups",
        "memberOf",
    ];
    /// Microsoft Entra ID sends this instead of the groups when a person is in more than 150
    /// (the "groups overage"): the groups must be read from Microsoft Graph.
    pub const GROUPS_OVERAGE: &str = "http://schemas.microsoft.com/claims/groups.link";
}

/// The first value of the mapped attribute, else of the first alias the assertion carries.
fn value_or_alias<'a>(
    identity: &'a VerifiedSamlIdentity,
    mapped: Option<&str>,
    alias: &[&str],
) -> Option<&'a str> {
    mapped
        .and_then(|a| first_value(identity, a))
        .or_else(|| alias.iter().find_map(|a| first_value(identity, a)))
}

/// The e-mail address of the assertion: the mapped attribute (or a well-known name for it),
/// else the NameID when the configured NameID format is e-mail.
fn assertion_email(config: &SamlConfig, identity: &VerifiedSamlIdentity) -> Option<String> {
    let raw = value_or_alias(
        identity,
        Some(&config.attribute_mapping.email),
        aliases::EMAIL,
    )
    .or_else(|| {
        matches!(config.name_id_format, NameIdFormat::EmailAddress)
            .then_some(identity.name_id.as_str())
    })?;
    normalize_email(raw)
}

/// The link key of an assertion: the IdP's entity id plus how it names people,
/// and the subject. With an id attribute mapped the subject is the attribute's first value and
/// a response without it is refused (there is no falling back to the NameID, which an IdP may
/// reassign); with none mapped it is the NameID, and the configured NameID format is kept on
/// the link. The error is the audit reason and the refusal.
fn link_key(
    config: &SamlConfig,
    identity: &VerifiedSamlIdentity,
) -> Result<LinkKey, (&'static str, ApiError)> {
    let missing = || {
        (
            "subject_missing",
            ApiError::from_code(
                ErrorCode::SsoSubjectMissing,
                "The identity provider did not send the user id attribute",
            ),
        )
    };
    let not_a_value = |v: &str| (!v.trim().is_empty()).then(|| v.trim().to_string());
    let (subject, name_id_format) = match config
        .attribute_mapping
        .id
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        Some(attribute) => {
            let value = first_value(identity, attribute)
                .and_then(not_a_value)
                .ok_or_else(missing)?;
            (value, None)
        }
        None => {
            let name_id = not_a_value(&identity.name_id).ok_or_else(missing)?;
            (name_id, Some(name_id_format_label(&config.name_id_format)))
        }
    };
    // The connection's key, derived as an approval derives it, so the two never disagree.
    let idp_key = super::sso_key::saml_idp_key(config).ok_or((
        "idp_key_invalid",
        ApiError::from_code(
            ErrorCode::SamlConfigInvalid,
            "SAML is not configured correctly",
        ),
    ))?;
    Ok(LinkKey {
        idp_key,
        subject,
        name_id_format,
    })
}

/// The NameID format as the SAML specification names it (what `sso_links.name_id_format` holds).
fn name_id_format_label(format: &NameIdFormat) -> &'static str {
    match format {
        NameIdFormat::EmailAddress => "emailAddress",
        NameIdFormat::Persistent => "persistent",
        NameIdFormat::Transient => "transient",
        NameIdFormat::Unspecified => "unspecified",
    }
}

/// The identity the rest of the sign-in works with. `external_id` is the link's subject.
fn sso_identity(
    config: &SamlConfig,
    identity: &VerifiedSamlIdentity,
    email: String,
    subject: &str,
) -> SsoIdentity {
    let mapping = &config.attribute_mapping;
    let mapped = |attr: &Option<String>| {
        attr.as_deref()
            .and_then(|a| first_value(identity, a))
            .map(str::to_string)
    };
    let or_alias = |attr: &Option<String>, alias: &[&str]| {
        value_or_alias(identity, attr.as_deref(), alias).map(str::to_string)
    };
    let name = or_alias(&mapping.name, aliases::DISPLAY_NAME).or_else(|| {
        let parts: Vec<String> = [
            or_alias(&mapping.first_name, aliases::FIRST_NAME),
            or_alias(&mapping.last_name, aliases::LAST_NAME),
        ]
        .into_iter()
        .flatten()
        .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    });
    // Groups only when a groups attribute is mapped (the default maps one): the mapped name,
    // else a well-known one.
    let groups = mapping
        .groups
        .as_deref()
        .and_then(|a| {
            identity.attributes.get(a).or_else(|| {
                aliases::GROUPS
                    .iter()
                    .find_map(|alias| identity.attributes.get(*alias))
            })
        })
        .cloned()
        .unwrap_or_default();
    // Entra ID's groups overage: the list is incomplete, never read as "no groups".
    let groups_overage = identity.attributes.contains_key(aliases::GROUPS_OVERAGE);
    if groups_overage {
        tracing::warn!(
            "SAML assertion carries Entra ID's groups overage link: the groups are incomplete"
        );
    }
    SsoIdentity {
        provider_type: SsoProviderType::Saml,
        external_id: subject.to_string(),
        email,
        name,
        groups,
        raw_attributes: serde_json::json!({
            "issuer": identity.issuer,
            "name_id": identity.name_id,
            "session_index": identity.session_index,
            "attributes": identity.attributes,
            "avatar": mapped(&mapping.avatar),
            "groups_overage": groups_overage,
        }),
    }
}

/// How this sign-in began.
enum Mode {
    /// The browser came back from the redirect this service sent: the request ID the response
    /// must answer, and the hosted page's id of the sign-in it started.
    Solicited {
        request_id: String,
        flow_id: Option<String>,
        /// The step-up re-authentication this state was started for: the
        /// answer signs nobody in.
        reauth: Option<super::sso_reauth::ReauthState>,
        /// The test sign-in this state was started for: the answer signs
        /// nobody in and is stored as a masked result.
        test: Option<TestState>,
    },
    /// The IdP started it. There is no client and no `flow_id`: the handoff takes the person to
    /// the hosted page, which asks before it signs them in (design §A.1 step 6).
    Unsolicited,
}

/// `POST /sso/saml/:org_slug/acs`. A sign-in that this service started must come back through
/// the browser that started it (the `lullaby_sso_bind` cookie); whatever the answer is, the
/// cookie is cleared with it.
pub async fn saml_acs(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<SamlAcsForm>,
) -> Response {
    let result = acs(&state, &org_slug, &headers, form).await;
    clear_bind_cookie(&state, result, true)
}

/// A refusal of the answer: for a sign-in the audited error, for a test (whose answer is
/// trusted from here on: the state was ours and the browser matched) a `failed` result and the
/// redirect back to the page that started it.
async fn refuse_or_fail(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    test: Option<&TestState>,
    reason: &'static str,
    assertion_id: Option<&str>,
    err: ApiError,
) -> Result<Response, ApiError> {
    match test {
        Some(test) => super::sso_test::finish_failed(state, headers, org, test, reason).await,
        None => Err(reject(state, headers, org.id, reason, assertion_id, err).await),
    }
}

/// The text of the [`SamlError::Verification`] a verification task that did not finish (samael
/// panicked) becomes.
const VERIFICATION_TASK_FAILED: &str = "verification task failed";

/// Run the CPU-bound verification on a blocking thread. A panic inside samael (it can on
/// malformed ciphertext that got past the pre-checks) is a refusal, never a `500`: it is logged
/// with the organization id and answered like any other failed verification.
pub(super) async fn verify_blocking<F>(
    org_id: Uuid,
    job: F,
) -> Result<VerifiedSamlIdentity, SamlError>
where
    F: FnOnce() -> Result<VerifiedSamlIdentity, SamlError> + Send + 'static,
{
    match tokio::task::spawn_blocking(job).await {
        Ok(result) => result,
        Err(e) => {
            tracing::error!(org_id = %org_id, error = %e, "SAML verification task failed");
            Err(SamlError::Verification(
                VERIFICATION_TASK_FAILED.to_string(),
            ))
        }
    }
}

/// The `encryption` object of a refusal's audit row and test result: the refused name and the
/// identifiers the assertion asked for.
fn refused_json(
    refused: Option<&str>,
    algorithms: &lullaby_core::saml_encryption::RefusedAlgorithms,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(name) = refused {
        map.insert("refused".into(), serde_json::json!(name));
    }
    for (field, uri) in algorithms.fields() {
        map.insert(field.into(), serde_json::json!(uri));
    }
    serde_json::Value::Object(map)
}

/// The audit reason (and, for a refused cipher, its name) of a failed verification.
/// `encrypted_hint` says the response mentions an `EncryptedAssertion`: a verification task that
/// died on one is a decryption failure, otherwise a plain verification failure.
pub(super) fn refusal_reason(
    err: &SamlError,
    encrypted_hint: bool,
) -> (&'static str, Option<&'static str>) {
    match err {
        SamlError::TooLarge => ("response_too_large", None),
        SamlError::EncryptionUnsupported(name) => ("assertion_encryption_unsupported", Some(*name)),
        SamlError::DecryptFailed => ("assertion_decrypt_failed", None),
        SamlError::Verification(m) if m == saml::UNSOLICITED_WITH_REQUEST_ID => {
            ("unsolicited_with_request_id", None)
        }
        SamlError::Verification(m) if m == VERIFICATION_TASK_FAILED && encrypted_hint => {
            ("assertion_decrypt_failed", None)
        }
        _ => ("verification_failed", None),
    }
}

async fn acs(
    state: &AppState,
    org_slug: &str,
    headers: &HeaderMap,
    form: SamlAcsForm,
) -> Result<Response, ApiError> {
    // The login state is read first: one that was started for a test skips the launch gate and
    // the live-connection check, because the test runs against the draft, or against the live
    // connection at a version, and creates no session. Every other state keeps both.
    let relay = form
        .relay_state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let org_store = state.storage.organizations();
    let consumed = match relay {
        Some(id) => org_store.consume_sso_state(id).await?,
        None => None,
    };
    let is_test = consumed.as_ref().and_then(TestState::of).is_some();
    if !is_test {
        require_enabled(state)?;
    }
    let org = org_store
        .get_organization_by_slug(org_slug)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))?;
    super::organizations::require_active_for_sign_in(&org)?;
    let live = match &org.sso_config {
        Some(SsoConfig::Saml(config)) => Some(config),
        _ => None,
    };
    if !is_test && live.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::SamlNotConfigured,
            "SAML not configured",
        ));
    }

    let mode = start_mode(state, headers, &org, live, consumed, relay.is_some()).await?;
    let test = match &mode {
        Mode::Solicited { test, .. } => test.clone(),
        Mode::Unsolicited => None,
    };
    let under_test;
    let config = match &test {
        Some(test) => {
            under_test = match super::sso_test::config_under_test(state, &org, test).await {
                Ok(SsoConfig::Saml(config)) => config,
                // The connection is no longer SAML (or no longer the tested version).
                Ok(SsoConfig::Oidc(_)) => {
                    return super::sso_test::finish_failed(
                        state,
                        headers,
                        &org,
                        test,
                        "state_wrong_flow",
                    )
                    .await
                }
                Err(reason) => {
                    return super::sso_test::finish_failed(state, headers, &org, test, reason).await
                }
            };
            &under_test
        }
        None => live.ok_or(ApiError::from_code(
            ErrorCode::SamlNotConfigured,
            "SAML not configured",
        ))?,
    };
    let request_id = match &mode {
        Mode::Solicited { request_id, .. } => Some(request_id.clone()),
        Mode::Unsolicited => None,
    };

    let sp = sp_for(state, &org, config).await?;
    let response_b64 = form.saml_response;
    let encrypted_hint = lullaby_core::saml_encryption::mentions_encrypted_assertion(&response_b64);
    let for_refusal = encrypted_hint.then(|| response_b64.clone());
    let verified = verify_blocking(org.id, move || {
        sp.parse_response(&response_b64, request_id.as_deref())
    })
    .await;
    let identity = match verified {
        Ok(identity) => identity,
        Err(e) => {
            tracing::warn!(org_id = %org.id, error = %e, "SAML response rejected");
            let (reason, detail) = refusal_reason(&e, encrypted_hint);
            let err =
                ApiError::from_code(ErrorCode::SamlValidationFailed, "SAML validation failed");
            // A refused encryption names the algorithms asked for (key transport and data cipher
            // identifiers, no key material), in the audit row and in the admin's test result.
            let algorithms = detail
                .and(for_refusal.as_deref())
                .and_then(lullaby_core::saml_encryption::refused_algorithms)
                .map(|a| refused_json(detail, &a));
            return match &test {
                // The admin's test result names what is refused (a cipher, never input).
                Some(test) => {
                    super::sso_test::finish_failed_with(
                        state, headers, &org, test, reason, detail, algorithms,
                    )
                    .await
                }
                None => Err(super::sso::reject_with(
                    state,
                    headers,
                    org.id,
                    "saml",
                    reason,
                    algorithms.map(|a| ("encryption", a)),
                    err,
                )
                .await),
            };
        }
    };
    let assertion_id = identity.assertion_id.clone();

    match claim_assertion(state, org.id, &identity).await {
        Ok(Claim::Fresh) => {}
        Ok(Claim::Replayed) => {
            return refuse_or_fail(
                state,
                headers,
                &org,
                test.as_ref(),
                "assertion_replayed",
                Some(&assertion_id),
                ApiError::from_code(
                    ErrorCode::SamlAssertionReplayed,
                    "SAML assertion already used",
                ),
            )
            .await
        }
        Err(e) => {
            return refuse_or_fail(
                state,
                headers,
                &org,
                test.as_ref(),
                "replay_guard_unavailable",
                Some(&assertion_id),
                e,
            )
            .await
        }
    }

    let Some(email) = assertion_email(config, &identity) else {
        return refuse_or_fail(
            state,
            headers,
            &org,
            test.as_ref(),
            "email_missing",
            Some(&assertion_id),
            ApiError::from_code(
                ErrorCode::SamlEmailMissing,
                "The identity provider did not send a usable e-mail address",
            ),
        )
        .await;
    };
    let key = match link_key(config, &identity) {
        Ok(key) => key,
        Err((reason, e)) => {
            return refuse_or_fail(
                state,
                headers,
                &org,
                test.as_ref(),
                reason,
                Some(&assertion_id),
                e,
            )
            .await
        }
    };
    let sso = sso_identity(config, &identity, email, &key.subject);

    // SAML has no `email_verified`: the assertion is signed by the IdP the organization chose.
    let (initiated, flow_id) = match mode {
        // A bound session asked the IdP to authenticate the person again for a step-up: check
        // it and leave a claim. No session, no handoff.
        Mode::Solicited {
            reauth: Some(reauth),
            ..
        } => {
            return super::sso_reauth::finish(
                state,
                headers,
                &org,
                &reauth,
                super::sso_reauth::IdpAnswer {
                    method: "saml",
                    key: &key,
                    authenticated_at: identity.authn_instant,
                },
            )
            .await
        }
        // A test: what a sign-in would do, stored as a masked result. Nothing is created.
        Mode::Solicited {
            test: Some(test), ..
        } => {
            let attempt = Attempt {
                identity: sso,
                key,
                email_verified: true,
                idp_mfa: idp_mfa(config, &identity),
                initiated: Initiated::Sp,
                flow_id: None,
                idp_session_hash: None,
            };
            let verdict =
                super::sso_flow::dry_run(state, &org, &SsoConfig::Saml(config.clone()), &attempt)
                    .await;
            return match verdict {
                Ok(verdict) => {
                    let observed = super::sso_test::Observed {
                        email: attempt.identity.email.clone(),
                        names: identity.attributes.keys().cloned().collect(),
                        idp_mfa: attempt.idp_mfa,
                        encrypted_with: identity.encrypted_with.map(str::to_string),
                        verdict,
                    };
                    super::sso_test::finish_verified(state, headers, &org, &test, observed).await
                }
                Err(e) => {
                    tracing::error!(org_id = %org.id, error = %e, "SSO test could not be evaluated");
                    super::sso_test::finish_failed(state, headers, &org, &test, "storage_error")
                        .await
                }
            };
        }
        Mode::Solicited { flow_id, .. } => (Initiated::Sp, flow_id),
        Mode::Unsolicited => (Initiated::Idp, None),
    };
    let attempt = Attempt {
        identity: sso,
        key,
        email_verified: true,
        idp_mfa: idp_mfa(config, &identity),
        initiated,
        flow_id,
        // The identity the IdP knows this person by, for a later single logout. The ACS has
        // verified the assertion; the hash is the keyed one `sso_idp_sessions` stores.
        idp_session_hash: Some(
            state
                .protection_key
                .idp_session_key(org.id, &identity.name_id),
        ),
    };
    let signed_in = match sign_in(state, &org, attempt).await {
        Ok(Outcome::SignedIn(signed_in)) => *signed_in,
        // An existing account the person has to prove they hold.
        Ok(Outcome::NeedsProof(pending)) => return pending_redirect(state, &pending),
        Err((reason, e)) => {
            return Err(reject(state, headers, org.id, reason, Some(&assertion_id), e).await)
        }
    };

    record_sso_sign_in(state, &org, headers, "saml", &signed_in, None).await;
    handoff_redirect(state, &signed_in)
}

/// The attribute Microsoft Entra sends with the authentication methods, and the value that
/// says more than one factor was used.
const AUTHN_METHODS_ATTRIBUTE: &str = "http://schemas.microsoft.com/claims/authnmethodsreferences";
const MULTIPLE_AUTHN: &str = "http://schemas.microsoft.com/claims/multipleauthn";

/// The assertion says the person used more than one factor at the IdP: Entra's authentication
/// methods attribute names `multipleauthn`, or an `AuthnContextClassRef` of any statement is one
/// the connection lists in `mfa_context_classes`.
fn idp_mfa(config: &SamlConfig, identity: &VerifiedSamlIdentity) -> bool {
    identity
        .attributes
        .get(AUTHN_METHODS_ATTRIBUTE)
        .is_some_and(|values| values.iter().any(|v| v == MULTIPLE_AUTHN))
        || super::sso_mfa::saml_class_says_mfa(config, &identity.authn_context_class_refs)
}

/// Work out how the sign-in began from the RelayState row `consumed` (taken by the caller, who
/// read it first), or accept an unsolicited response. `live` is the organization's live SAML
/// connection, which decides whether an IdP-initiated response is allowed; a test state never
/// reaches that branch. `relay_given` is whether the response named a RelayState.
async fn start_mode(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    live: Option<&SamlConfig>,
    consumed: Option<SsoLoginState>,
    relay_given: bool,
) -> Result<Mode, ApiError> {
    if let Some(row) = consumed {
        let reauth = super::sso_reauth::ReauthState::of(&row);
        let test = TestState::of(&row);
        if row.organization_id != org.id {
            return Err(reject(
                state,
                headers,
                org.id,
                "state_wrong_organization",
                None,
                ApiError::from_code(ErrorCode::InvalidOrExpiredState, "Invalid or expired state"),
            )
            .await);
        }
        // A sign-in this service started must come back through the same browser. Without
        // this, an attacker could start one, capture the IdP's response and have a victim's
        // browser post it. An IdP-initiated response has no state row and is not covered.
        let request_id = row.request_id;
        if request_id.is_some() && !browser_matches(headers, row.browser_token_hash.as_deref()) {
            return Err(reject(
                state,
                headers,
                org.id,
                "browser_mismatch",
                None,
                ApiError::from_code(ErrorCode::InvalidOrExpiredState, "Invalid or expired state"),
            )
            .await);
        }
        return match request_id {
            Some(request_id) => Ok(Mode::Solicited {
                request_id,
                flow_id: row.flow_id,
                reauth,
                test,
            }),
            None => Err(reject(
                state,
                headers,
                org.id,
                "state_without_request",
                None,
                ApiError::from_code(ErrorCode::InvalidOrExpiredState, "Invalid or expired state"),
            )
            .await),
        };
    }

    // No RelayState, or one that is unknown, expired or spent.
    let reason = if relay_given {
        "state_unknown_idp_initiated_disabled"
    } else {
        "idp_initiated_disabled"
    };
    let disabled = || {
        ApiError::from_code(
            ErrorCode::SamlIdpInitiatedDisabled,
            "IdP-initiated sign-in is not enabled",
        )
    };
    if !live.is_some_and(|config| config.allow_idp_initiated) {
        return Err(reject(state, headers, org.id, reason, None, disabled()).await);
    }
    Ok(Mode::Unsolicited)
}

#[cfg(test)]
mod unit_tests {
    use axum::response::Redirect;
    use chrono::Duration;

    use super::*;

    #[test]
    fn replay_ttl_is_clamped() {
        let now = Utc::now();
        assert_eq!(replay_ttl_secs(None, now), 300);
        assert_eq!(replay_ttl_secs(Some(now - Duration::hours(2)), now), 300);
        assert_eq!(
            replay_ttl_secs(Some(now + Duration::minutes(10)), now),
            600 + 180
        );
        assert_eq!(replay_ttl_secs(Some(now + Duration::days(9)), now), 86_400);
    }

    #[test]
    fn emails_are_trimmed_lowered_and_checked() {
        assert_eq!(
            normalize_email("  Asha.Rao@Acme.IN "),
            Some("asha.rao@acme.in".to_string())
        );
        for bad in ["", "no-at", "@x.in", "a@", "a@b@c", "a b@c.in"] {
            assert_eq!(normalize_email(bad), None, "{bad}");
        }
    }

    #[test]
    fn redirect_uses_the_303_status() {
        // The ACS answers a POST: the redirect must not replay it.
        let res = Redirect::to("https://app.example.test/cb?code=x").into_response();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }
}
