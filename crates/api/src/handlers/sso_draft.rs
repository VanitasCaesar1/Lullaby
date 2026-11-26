//! Drafts of an organization's SSO connection (enterprise SSO design, Phase B, commit B1).
//!
//! `organizations.sso_config` is the live connection and is written only by an approval
//! ([`publish`]), by removal and by a key rotation. Configure and the SAML metadata refresh write
//! a draft instead, with an `If-Match` precondition: the first write needs none, a later one
//! `428 draft_version_required`, a stale one `412 draft_version_mismatch`. The ETag of a draft is
//! its version in quotes; a version never repeats (`organizations.sso_version_seq`).
//!
//! The cores take an [`Actor`]; authorization stays in the handlers. A draft is `editing` until
//! [`submit`] freezes it for the owners (B3a); `POST .../sso/draft/approve` (`sso_approval.rs`)
//! then makes it live. [`publish`] is the core that copies a draft live, and does nothing about
//! who may ask: the approval route checks that, and tests that need a live connection call it
//! through `test_support::publish_draft`.
//!
//! `GET .../sso/draft` and `DELETE .../sso/draft` follow the read rule of the design: an owner,
//! an admin or a platform admin of the organization.

use std::collections::BTreeMap;

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine as _;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use lullaby_common::audit::{
    key as audit_key, AuditActor, AuditActorType, AuditEvent, AuditTarget,
};
use lullaby_common::crypto::SSO_SECRET_KEYS;
use lullaby_common::{MemberRole, MemberStatus, SsoConfig};
use lullaby_storage::{DiscardOutcome, SaveOutcome, SsoDraft, SubmitOutcome};

use crate::error::ApiError;
use crate::AppState;

/// Who does a draft operation. A setup-link actor (phase D) is the link, not a person: it has no
/// user id, so it can never land in a user column, and it cannot become a [`MemberActor`], which
/// the owner-only operations require.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    User(Uuid),
    /// Acting by platform-admin power, not as an owner or admin of the organization.
    PlatformAdmin(Uuid),
    /// A setup link (its id), acting through the portal.
    #[allow(dead_code)] // constructed by the portal routes (D5 onward)
    SetupLink(Uuid),
}

/// An actor that is a person: an owner, admin or platform admin. The owner-only operations take
/// this type (through [`super::sso_approval::require_owner`]), so a setup-link actor cannot reach
/// them: there is no conversion from [`Actor::SetupLink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberActor {
    User(Uuid),
    PlatformAdmin(Uuid),
}

impl MemberActor {
    pub fn id(self) -> Uuid {
        match self {
            Self::User(id) | Self::PlatformAdmin(id) => id,
        }
    }
}

impl From<MemberActor> for Actor {
    fn from(member: MemberActor) -> Self {
        match member {
            MemberActor::User(id) => Self::User(id),
            MemberActor::PlatformAdmin(id) => Self::PlatformAdmin(id),
        }
    }
}

impl Actor {
    /// The user this actor is, for a column that holds a user id: `None` for a setup link, whose
    /// id is not a user's and must not be written as one.
    pub fn user_id(self) -> Option<Uuid> {
        match self {
            Self::User(id) | Self::PlatformAdmin(id) => Some(id),
            Self::SetupLink(_) => None,
        }
    }

    /// The setup link this actor is, for the `via_setup_link` provenance columns.
    pub fn setup_link_id(self) -> Option<Uuid> {
        match self {
            Self::SetupLink(id) => Some(id),
            _ => None,
        }
    }

    /// `Some` for a person (owner, admin, platform admin); `None` for a setup link.
    #[allow(dead_code)] // the owner-only paths hold `MemberActor` through `require_owner`
    pub fn as_member(self) -> Option<MemberActor> {
        match self {
            Self::User(id) => Some(MemberActor::User(id)),
            Self::PlatformAdmin(id) => Some(MemberActor::PlatformAdmin(id)),
            Self::SetupLink(_) => None,
        }
    }

    pub(super) fn audit(self) -> AuditActor {
        match self {
            Self::User(id) => AuditActor::user(id),
            Self::PlatformAdmin(id) => AuditActor::admin(id),
            // Never a name: the contact's address is not an audit name.
            Self::SetupLink(id) => AuditActor::new(AuditActorType::SetupLink, id.to_string()),
        }
    }
}

/// The actor of a caller who already passed the organization-admin check: an owner or admin of
/// the organization is a `User`, anyone else who got through (a platform admin) acts by power.
pub async fn actor_for(state: &AppState, user_id: Uuid, org_id: Uuid) -> Result<Actor, ApiError> {
    let member_admin = state
        .storage
        .organizations()
        .get_member(org_id, user_id)
        .await?
        .is_some_and(|m| {
            m.status == MemberStatus::Active
                && matches!(m.role, MemberRole::Owner | MemberRole::Admin)
        });
    Ok(if member_admin {
        Actor::User(user_id)
    } else {
        Actor::PlatformAdmin(user_id)
    })
}

// ============================================================================
// Preconditions
// ============================================================================

/// The `If-Match` header of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfMatch {
    Absent,
    /// A draft version (the decimal in quotes, `W/` tolerated).
    Version(i64),
    /// Present but not a version (including `*`): it matches no draft.
    Malformed,
}

impl IfMatch {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let Some(raw) = headers.get(header::IF_MATCH) else {
            return Self::Absent;
        };
        let parsed = raw
            .to_str()
            .ok()
            .map(|v| v.trim().trim_start_matches("W/").trim_matches('"'))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v > 0);
        parsed.map_or(Self::Malformed, Self::Version)
    }
}

pub(super) fn version_required() -> ApiError {
    ApiError::coded(
        StatusCode::PRECONDITION_REQUIRED,
        "draft_version_required",
        "Send the draft's version in If-Match",
    )
}

pub(super) fn version_mismatch() -> ApiError {
    ApiError::coded(
        StatusCode::PRECONDITION_FAILED,
        "draft_version_mismatch",
        "The draft changed. Reload it and try again",
    )
}

pub(super) fn draft_changed() -> ApiError {
    ApiError::coded(
        StatusCode::CONFLICT,
        "draft_changed",
        "The draft changed. Reload it and try again",
    )
}

pub(super) fn draft_not_found() -> ApiError {
    ApiError::coded(
        StatusCode::NOT_FOUND,
        "draft_not_found",
        "There is no pending draft",
    )
}

/// The version a draft write is based on: `current` is the stored draft's version. With no draft
/// the write needs no `If-Match` (and one that names a version is stale); with one it must name
/// that version.
pub fn precondition(current: Option<i64>, if_match: IfMatch) -> Result<Option<i64>, ApiError> {
    match (current, if_match) {
        (None, IfMatch::Absent) => Ok(None),
        (None, _) => Err(version_mismatch()),
        (Some(_), IfMatch::Absent) => Err(version_required()),
        (Some(have), IfMatch::Version(sent)) if have == sent => Ok(Some(have)),
        (Some(_), _) => Err(version_mismatch()),
    }
}

/// `ETag: "<version>"`.
pub fn etag(version: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{version}\"")).unwrap_or(HeaderValue::from_static("\"0\""))
}

/// `response` with the draft's ETag.
pub fn with_etag(mut response: Response, version: i64) -> Response {
    response.headers_mut().insert(header::ETAG, etag(version));
    response
}

// ============================================================================
// Cores
// ============================================================================

async fn audit(
    state: &AppState,
    key: &str,
    actor: Actor,
    org_id: Uuid,
    change: &str,
    version: Option<i64>,
) {
    let event = AuditEvent::new(key)
        .actor(actor.audit())
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(json!({ "change": change, "version": version }));
    let event = super::console_audit::org_route_event(state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(organization_id = %org_id, error = %e, "Failed to audit an SSO draft change");
    }
}

/// Write `config` as the organization's draft. `expected` is what [`precondition`] returned for
/// the draft the caller read; the write checks it again in its own transaction, so two writers
/// cannot both win. Returns the new version.
pub async fn save_draft(
    state: &AppState,
    org_id: Uuid,
    actor: Actor,
    expected: Option<i64>,
    config: &SsoConfig,
) -> Result<i64, ApiError> {
    match state
        .storage
        .sso_drafts()
        .save_via(
            org_id,
            expected,
            config,
            actor.user_id(),
            actor.setup_link_id(),
        )
        .await?
    {
        SaveOutcome::Saved(version) => Ok(version),
        SaveOutcome::Stale => Err(version_mismatch()),
        SaveOutcome::NoOrganization => Err(ApiError::not_found(
            "organization_not_found",
            "Organization not found",
        )),
    }
}

/// Discard the draft at `expected`.
pub async fn discard(
    state: &AppState,
    org_id: Uuid,
    actor: Actor,
    expected: i64,
) -> Result<(), ApiError> {
    // A setup link discards its own unfinished work only, never a draft the owners were sent.
    let outcome = match actor {
        Actor::SetupLink(_) => {
            state
                .storage
                .sso_drafts()
                .discard_editing(org_id, expected)
                .await?
        }
        _ => state.storage.sso_drafts().discard(org_id, expected).await?,
    };
    match outcome {
        DiscardOutcome::Deleted => {
            audit(
                state,
                audit_key::ORGANIZATION_SSO_CHANGE_DISCARDED,
                actor,
                org_id,
                "draft_discarded",
                Some(expected),
            )
            .await;
            Ok(())
        }
        DiscardOutcome::Stale => Err(version_mismatch()),
        DiscardOutcome::NoDraft => Err(draft_not_found()),
        DiscardOutcome::NotEditing => Err(ApiError::coded(
            StatusCode::CONFLICT,
            "draft_not_editing",
            "The draft was already sent to the owners. Only an owner can discard it",
        )),
    }
}

/// Whether a submit mails the owners.
pub enum OwnerMail {
    /// Every submit does (the console: the one who asks may be reminding).
    Always,
    /// At most one submit in `secs` does, per cache `key`. The slot is taken only once the
    /// submit has gone through, so a submit that fails leaves it for the next one.
    OncePer { key: String, secs: u64 },
}

/// Freeze the draft at `expected` for the owners' approval and mail each owner what it changes
/// (B3a). Submitting a draft that is already submitted at that version is a no-op for the draft
/// and mails again: the one who asks may be reminding. Returns the draft as it stands and whether
/// the owners were mailed.
pub async fn submit(
    state: &AppState,
    org: &lullaby_common::Organization,
    actor: Actor,
    expected: i64,
    owner_mail: OwnerMail,
) -> Result<(SsoDraft, bool), ApiError> {
    match state
        .storage
        .sso_drafts()
        .submit_via(org.id, expected, actor.user_id(), actor.setup_link_id())
        .await?
    {
        SubmitOutcome::Submitted => {}
        SubmitOutcome::Stale => return Err(version_mismatch()),
        SubmitOutcome::NoDraft => return Err(draft_not_found()),
    }
    let draft = state
        .storage
        .sso_drafts()
        .get(org.id)
        .await?
        .filter(|d| d.version == expected)
        .ok_or_else(version_mismatch)?;
    audit(
        state,
        audit_key::ORGANIZATION_SSO_CHANGE_SUBMITTED,
        actor,
        org.id,
        "draft_submitted",
        Some(draft.version),
    )
    .await;
    let mail_owners = match owner_mail {
        OwnerMail::Always => true,
        OwnerMail::OncePer { key, secs } => {
            // The submit is done: a cache that fails now only costs the owners this mail.
            state
                .cache
                .set_if_absent(&key, "1", secs)
                .await
                .unwrap_or_else(|e| {
                    tracing::error!(error = %e, "SSO submit mail slot unavailable");
                    false
                })
        }
    };
    if mail_owners {
        let mut lines = change_lines(&diff(org.sso_config.as_ref(), &draft.config));
        if actor.setup_link_id().is_some() {
            // Said first, so an owner reads who asked before what: an outside contact, no account.
            lines.insert(
                0,
                "Submitted through a setup link, by the IT contact your organization invited"
                    .to_string(),
            );
        }
        let (state, org) = (state.clone(), org.clone());
        tokio::spawn(async move {
            super::sso_approval::mail_owners_the_request(&state, &org, lines).await;
        });
    }
    Ok((draft, mail_owners))
}

/// Make the draft at `expected` the live connection. `409 draft_changed` when it is no longer
/// that draft, or when the live connection moved since the draft was started. Returns the
/// version that is now live.
#[cfg(test)]
pub async fn publish(
    state: &AppState,
    org_id: Uuid,
    actor: MemberActor,
    expected: i64,
) -> Result<i64, ApiError> {
    let draft = state
        .storage
        .sso_drafts()
        .get(org_id)
        .await?
        .ok_or_else(draft_not_found)?;
    if draft.version != expected {
        return Err(draft_changed());
    }
    let mut tx = state.storage.begin().await?;
    let published = state
        .storage
        .organizations()
        .publish_draft_in(&mut tx, &draft, actor.id())
        .await?;
    if !published {
        return Err(draft_changed());
    }
    tx.commit().await.map_err(ApiError::internal_from)?;
    audit(
        state,
        audit_key::ORGANIZATION_SSO_CONFIGURED,
        actor.into(),
        org_id,
        "draft_approved",
        Some(draft.version),
    )
    .await;
    Ok(draft.version)
}

// ============================================================================
// Diff and change class
// ============================================================================

/// One field that differs between the live connection and a draft. A secret (a key of
/// `SSO_SECRET_KEYS`) is reported as changed and never with a value; certificates are reported
/// by SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldChange {
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
}

/// Whether a change goes through approval (every change but one) or may take effect without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeClass {
    Approval,
    Immediate,
}

/// Every leaf of `config` by dotted path. `null` is the same as absent.
fn flatten(config: &SsoConfig) -> BTreeMap<String, Value> {
    fn walk(prefix: &str, value: &Value, out: &mut BTreeMap<String, Value>) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    walk(&path, child, out);
                }
            }
            Value::Null => {}
            other => {
                out.insert(prefix.to_string(), other.clone());
            }
        }
    }
    let mut out = BTreeMap::new();
    if let Ok(doc) = serde_json::to_value(config) {
        walk("", &doc, &mut out);
    }
    out
}

fn is_secret(path: &str) -> bool {
    let leaf = path.rsplit('.').next().unwrap_or(path);
    SSO_SECRET_KEYS.contains(&leaf)
}

/// SHA-256 of the certificate's DER (of its text when it is not PEM), as `sha256:<hex>`.
fn certificate_digest(pem: &str) -> String {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.chars().filter(|c| !c.is_whitespace()))
        .collect();
    let digest = match base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
        Ok(der) if !der.is_empty() => Sha256::digest(&der),
        _ => Sha256::digest(pem.trim().as_bytes()),
    };
    format!("sha256:{}", hex::encode(digest))
}

fn display(path: &str, value: &Value) -> Value {
    match (path, value) {
        ("idp_certificate", Value::String(pem)) => Value::String(certificate_digest(pem)),
        ("idp_certificates", Value::Array(items)) => Value::Array(
            items
                .iter()
                .map(|v| match v {
                    Value::String(pem) => Value::String(certificate_digest(pem)),
                    other => other.clone(),
                })
                .collect(),
        ),
        _ => value.clone(),
    }
}

/// The fields that differ between `old` (the live connection, `None` when there is none) and
/// `new`, by path. A first connection lists every field it sets.
pub fn diff(old: Option<&SsoConfig>, new: &SsoConfig) -> Vec<FieldChange> {
    let before = old.map(flatten).unwrap_or_default();
    let after = flatten(new);
    let mut paths: Vec<&String> = before.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter(|p| before.get(*p) != after.get(*p))
        .map(|p| {
            let secret = is_secret(p);
            let show = |side: &BTreeMap<String, Value>| {
                if secret {
                    None
                } else {
                    side.get(p).map(|v| display(p, v))
                }
            };
            FieldChange {
                field: p.clone(),
                old: show(&before),
                new: show(&after),
                secret,
            }
        })
        .collect()
}

/// The diff as the lines of the approval-request mail: `field: old to new`, a secret only as
/// "changed", every value cut at 200 characters.
pub fn change_lines(changes: &[FieldChange]) -> Vec<String> {
    fn show(value: &Option<Value>) -> String {
        let text = match value {
            None => "(none)".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        };
        if text.chars().count() > 200 {
            let cut: String = text.chars().take(200).collect();
            format!("{cut}...")
        } else {
            text
        }
    }
    changes
        .iter()
        .map(|c| {
            if c.secret {
                format!("{}: changed", c.field)
            } else {
                format!("{}: {} to {}", c.field, show(&c.old), show(&c.new))
            }
        })
        .collect()
}

/// Every change is approval-class except `sign_requests` going from off to on, which asks the IdP
/// for less trust, not more (design Phase B, B1). A draft that changes nothing has nothing to
/// approve. `metadata_fetched_at` is ignored when deciding "only signing on": a metadata fetch
/// moves it whenever it runs, and a draft that turned signing on from fetched metadata would
/// otherwise always need approval (it stays in [`diff`], so the approval mail still lists it).
pub fn change_class(old: Option<&SsoConfig>, new: &SsoConfig) -> ChangeClass {
    let Some(old) = old else {
        return ChangeClass::Approval;
    };
    let changes = diff(Some(old), new);
    let relevant: Vec<&FieldChange> = changes
        .iter()
        .filter(|c| c.field != "metadata_fetched_at")
        .collect();
    let only_signing_on = !relevant.is_empty()
        && relevant.iter().all(|c| {
            c.field == "sign_requests"
                && c.old == Some(Value::Bool(false))
                && c.new == Some(Value::Bool(true))
        });
    if only_signing_on {
        ChangeClass::Immediate
    } else {
        ChangeClass::Approval
    }
}

// ============================================================================
// Routes
// ============================================================================

pub(super) fn config_body(
    state: &AppState,
    org: &lullaby_common::Organization,
    config: &SsoConfig,
) -> Value {
    match config {
        SsoConfig::Saml(c) => super::sso_saml::config_json(state, org, c),
        SsoConfig::Oidc(c) => super::sso_oidc::config_json(state, org, c),
    }
}

/// What a draft looks like to an admin: its non-secret settings, the diff against the live
/// connection and whether a test sign-in of this version verified (`tested: {at}`, else null).
pub(super) fn draft_body(
    state: &AppState,
    org: &lullaby_common::Organization,
    draft: &SsoDraft,
    tested: Option<Value>,
) -> Value {
    let live = org.sso_config.as_ref();
    json!({
        "version": draft.version,
        "base_version": draft.base_version,
        "status": draft.status,
        "submitted_at": draft.submitted_at,
        "config": config_body(state, org, &draft.config),
        "diff": diff(live, &draft.config),
        "change_class": change_class(live, &draft.config),
        "tested": tested,
        "updated_at": draft.updated_at,
        // Whether the draft was last written or submitted through a setup link (no user did).
        "via_setup_link": draft.via_setup_link.is_some(),
    })
}

/// `GET /organizations/:org_id/sso/draft`: `{draft: null | {...}}` with the draft's ETag.
pub async fn get_draft(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let org = super::sso::require_org_admin(&state, user_id, org_id).await?;
    let Some(draft) = state.storage.sso_drafts().get(org_id).await? else {
        return Ok(Json(json!({ "draft": null })).into_response());
    };
    let tested_at = state
        .storage
        .sso_tests()
        .last_verified_at(org_id, draft.version)
        .await?;
    let tested = tested_at.map(|at| json!({ "at": at }));
    let body = json!({ "draft": draft_body(&state, &org, &draft, tested) });
    Ok(with_etag(Json(body).into_response(), draft.version))
}

/// `DELETE /organizations/:org_id/sso/draft` (`If-Match`): `204`.
pub async fn discard_draft(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    super::sso::require_proof_when_acting_by_power(
        &state,
        user_id,
        org_id,
        &step_up,
        super::console_guard::ConsolePurpose::OrgSsoChange,
    )
    .await?;
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    let current = state
        .storage
        .sso_drafts()
        .get(org_id)
        .await?
        .map(|d| d.version);
    let expected = match precondition(current, IfMatch::from_headers(&headers))? {
        Some(version) => version,
        None => return Err(draft_not_found()),
    };
    discard(&state, org_id, actor, expected).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /organizations/:org_id/sso/draft/submit` (`If-Match`): an owner, an admin or a platform
/// admin (with the console proof) freezes the draft for the owners' approval. `200 {version,
/// status}` with the draft's ETag.
pub async fn submit_draft(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    super::sso::require_proof_when_acting_by_power(
        &state,
        user_id,
        org_id,
        &step_up,
        super::console_guard::ConsolePurpose::OrgSsoChange,
    )
    .await?;
    let org = super::sso::require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    let current = state
        .storage
        .sso_drafts()
        .get(org_id)
        .await?
        .map(|d| d.version);
    let expected = match precondition(current, IfMatch::from_headers(&headers))? {
        Some(version) => version,
        None => return Err(draft_not_found()),
    };
    let (draft, _) = submit(&state, &org, actor, expected, OwnerMail::Always).await?;
    let body = json!({ "version": draft.version, "status": draft.status.as_str() });
    Ok(with_etag(Json(body).into_response(), draft.version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::{
        NameIdFormat, OidcClaimMapping, OidcConfig, SamlAttributeMapping, SamlConfig,
    };

    fn saml() -> SamlConfig {
        SamlConfig {
            entity_id: "https://id.example.test/sso/saml/acme/metadata".into(),
            idp_entity_id: "https://idp.example.test/entity".into(),
            idp_sso_url: "https://idp.example.test/sso".into(),
            idp_slo_url: None,
            idp_certificate: String::new(),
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

    fn oidc(secret: &str) -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example.test".into(),
            client_id: "client".into(),
            client_secret: secret.into(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: vec!["openid".into()],
            claim_mapping: OidcClaimMapping::default(),
            idp_enforces_mfa: false,
        }
    }

    #[test]
    fn if_match_reads_a_quoted_decimal_and_nothing_else() {
        let with = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::IF_MATCH, HeaderValue::from_str(v).unwrap());
            IfMatch::from_headers(&h)
        };
        assert_eq!(IfMatch::from_headers(&HeaderMap::new()), IfMatch::Absent);
        assert_eq!(with("\"7\""), IfMatch::Version(7));
        assert_eq!(with("W/\"7\""), IfMatch::Version(7));
        assert_eq!(with("7"), IfMatch::Version(7));
        for bad in ["*", "\"x\"", "\"0\"", "\"-3\"", ""] {
            assert_eq!(with(bad), IfMatch::Malformed, "{bad}");
        }
    }

    #[test]
    fn a_write_needs_if_match_exactly_when_a_draft_exists() {
        assert_eq!(precondition(None, IfMatch::Absent).unwrap(), None);
        assert_eq!(
            precondition(None, IfMatch::Version(1))
                .unwrap_err()
                .status(),
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(
            precondition(Some(3), IfMatch::Absent).unwrap_err().status(),
            StatusCode::PRECONDITION_REQUIRED
        );
        assert_eq!(precondition(Some(3), IfMatch::Version(3)).unwrap(), Some(3));
        for sent in [IfMatch::Version(2), IfMatch::Malformed] {
            assert_eq!(
                precondition(Some(3), sent).unwrap_err().status(),
                StatusCode::PRECONDITION_FAILED
            );
        }
    }

    #[test]
    fn the_diff_names_changed_fields_and_never_a_secret_value() {
        let old = SsoConfig::Oidc(oidc("old-secret-value"));
        let mut changed = oidc("new-secret-value");
        changed.client_id = "client-2".into();
        let new = SsoConfig::Oidc(changed);
        let changes = diff(Some(&old), &new);
        let fields: Vec<&str> = changes.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(fields, ["client_id", "client_secret"]);
        let secret = changes.iter().find(|c| c.field == "client_secret").unwrap();
        assert!(secret.secret && secret.old.is_none() && secret.new.is_none());
        let text = serde_json::to_string(&changes).unwrap();
        assert!(!text.contains("secret-value"), "{text}");
        assert!(text.contains("client-2"));
        // Nothing differs, nothing is listed; a first connection lists what it sets.
        assert!(diff(Some(&new), &new).is_empty());
        assert!(diff(None, &new).iter().any(|c| c.field == "issuer"));
    }

    #[test]
    fn a_secret_that_stays_the_same_is_not_a_change_and_nested_paths_are_dotted() {
        let old = SsoConfig::Saml(saml());
        let mut changed = saml();
        changed.attribute_mapping.email = "mail".into();
        let changes = diff(Some(&old), &SsoConfig::Saml(changed));
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].field, "attribute_mapping.email");
        assert_eq!(changes[0].old, Some(json!("email")));
        assert_eq!(changes[0].new, Some(json!("mail")));
    }

    #[test]
    fn every_change_needs_approval_except_signed_requests_going_on() {
        let live = SsoConfig::Saml(saml());
        let mut signing = saml();
        signing.sign_requests = true;
        assert_eq!(
            change_class(Some(&live), &SsoConfig::Saml(signing.clone())),
            ChangeClass::Immediate
        );
        // Turning it off again, or any other field with it, is approval-class.
        assert_eq!(
            change_class(Some(&SsoConfig::Saml(signing.clone())), &live),
            ChangeClass::Approval
        );
        signing.idp_sso_url = "https://evil.example.test/sso".into();
        assert_eq!(
            change_class(Some(&live), &SsoConfig::Saml(signing)),
            ChangeClass::Approval
        );
        // A first connection, and a change of protocol.
        assert_eq!(change_class(None, &live), ChangeClass::Approval);
        assert_eq!(
            change_class(Some(&live), &SsoConfig::Oidc(oidc("s"))),
            ChangeClass::Approval
        );
    }

    #[test]
    fn a_metadata_refresh_that_only_turns_sign_requests_on_is_immediate() {
        // A metadata fetch moves `metadata_fetched_at` whenever it runs. A draft that turned
        // signing on from fetched metadata changes exactly these two fields, and is immediate;
        // before C4 it was approval-class because of the timestamp.
        let live = SsoConfig::Saml(saml());
        let mut refreshed = saml();
        refreshed.sign_requests = true;
        refreshed.metadata_fetched_at = Some(chrono::Utc::now());
        let draft = SsoConfig::Saml(refreshed.clone());
        assert_eq!(change_class(Some(&live), &draft), ChangeClass::Immediate);
        // The timestamp stays in the diff, so the approval mail would still list it.
        let fields: Vec<String> = diff(Some(&live), &draft)
            .into_iter()
            .map(|c| c.field)
            .collect();
        assert!(
            fields.contains(&"metadata_fetched_at".to_string()),
            "{fields:?}"
        );
        // A refresh that changes nothing but the timestamp is not "signing on".
        refreshed.sign_requests = false;
        assert_eq!(
            change_class(Some(&live), &SsoConfig::Saml(refreshed.clone())),
            ChangeClass::Approval
        );
        // Another field beside signing and the timestamp is still approval-class.
        refreshed.sign_requests = true;
        refreshed.idp_sso_url = "https://evil.example.test/sso".into();
        assert_eq!(
            change_class(Some(&live), &SsoConfig::Saml(refreshed)),
            ChangeClass::Approval
        );
    }

    #[test]
    fn turning_sign_requests_off_is_still_approval_class() {
        let mut on = saml();
        on.sign_requests = true;
        let mut off = saml();
        off.sign_requests = false;
        off.metadata_fetched_at = Some(chrono::Utc::now());
        assert_eq!(
            change_class(Some(&SsoConfig::Saml(on)), &SsoConfig::Saml(off)),
            ChangeClass::Approval
        );
    }
}
