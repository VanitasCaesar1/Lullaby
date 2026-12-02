//! OpenID Connect single sign-on for organizations (Phase 4 item 7), on the `openidconnect`
//! crate through `lullaby_core::UpstreamOidc`, the same type the upstream-provider sign-in
//! uses. Nothing here parses a JWT, builds an authorize URL or talks to the IdP by hand.
//!
//! - `POST /organizations/:org_id/sso/oidc` (`configure_oidc`): owner or admin. The issuer must
//!   be https; discovery runs now (10 s, a fixed error on failure). Endpoint overrides are kept
//!   only when the issuer publishes no discovery document. The client secret is required (an
//!   update of the same issuer and client id may leave it out and keep the stored one), is
//!   encrypted at the store boundary, and is never returned.
//! - `POST /organizations/:org_id/sso/oidc/refresh`: the same discovery again, on request.
//!   Sign-ins use the discovery copy cached for an hour (`UpstreamOidc::discover`).
//! - `GET /sso/:org_slug/login` (`login`, called from `sso.rs`): state and nonce from
//!   `generate_token`, PKCE S256; the verifier, nonce and the hosted page's `flow_id` are kept in
//!   the `sso_login_states` row.
//! - `GET /sso/oidc/:org_slug/callback` (`oidc_callback`): the state row is taken with one
//!   `DELETE ... RETURNING` (it must belong to this organization), the code is exchanged with
//!   the PKCE verifier, the ID token is verified by the crate (signature against the cached
//!   JWKS with one refresh on an unknown key, `iss`, `aud` = our client id, `exp`, `nonce`), the
//!   identity is mapped and the user signs in through the same `sign_in` as SAML, which ends in
//!   `303 /sign-in/sso#h=<handoff secret>`, never in an authorization code.
//!
//! The identity key is `(issuer, sub)`, stored as the external id `"<iss> <sub>"` (an issuer is
//! a URL and has no space in it); the e-mail address is never a key. A user who is already
//! linked signs in without the domain check and whatever `email_verified` says. Anyone else
//! needs an address on a verified domain of the organization, and an `email_verified` claim of
//! `false` refuses them (`email_unverified`). A claim that is absent counts as verified: the
//! domain check is what admits a person, and Microsoft Entra never sends the claim.
//!
//! Microsoft's multi-tenant endpoints (`common`, `organizations`, `consumers`) are refused:
//! their ID tokens come from any tenant, and an Entra e-mail address is not proof of anything.
//! Use the tenant's own issuer.
//!
//! Every refusal writes an `Interaction.SignIn.Submit` audit event with `result = error`, the
//! organization id and a reason code: `state_unknown`, `state_wrong_organization`,
//! `state_wrong_flow`, `idp_error`, `code_missing`, `discovery_failed`,
//! `exchange_failed`, `id_token_invalid`, `nonce_mismatch`, `email_missing`, `email_unverified`,
//! `domain_not_allowed`, `no_verified_domains`, `sign_in_refused`. Never the e-mail address, a
//! token, a code, or the IdP's error text; the library's error text goes to the log with the
//! organization id only.
//!
//! An issuer typed in by an administrator is reached only over https and only at public
//! addresses (see `UpstreamConfig::untrusted`). An `http://` issuer cannot be saved through the
//! API; one that is in the table anyway (written by hand, or by the tests) is reached without
//! those restrictions.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use uuid::Uuid;

use lullaby_common::audit::{key as audit_key, AuditEvent, AuditTarget};
use lullaby_common::{
    OidcClaimMapping, OidcConfig, Organization, SsoConfig, SsoIdentity, SsoLoginState,
    SsoProviderType,
};
use lullaby_core::{
    claim_value, is_https_issuer, is_microsoft_multi_tenant, ManualEndpoints, PkceCodes,
    UpstreamConfig, UpstreamError, UpstreamIdentity, UpstreamOidc, VerifiedClaims,
};

use lullaby_storage::{Initiated, SsoDraft};

use super::sso::{
    base_url, browser_matches, claim_fetch, clear_bind_cookie, generate_token, handoff_redirect,
    normalize_email, pending_redirect, record_sso_sign_in, require_enabled, require_org_admin,
    FetchBudget, Start,
};
use super::sso_draft::{actor_for, precondition, save_draft, with_etag, Actor, IfMatch};
use super::sso_flow::{sign_in, Attempt, LinkKey, Outcome};
use super::sso_test::TestState;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// How long a sign-in may take between the redirect and the callback.
const STATE_TTL_MINUTES: i64 = 10;
const MAX_STATE_LEN: usize = 128;
const MAX_CODE_LEN: usize = 4096;
const MAX_URL_LEN: usize = 2048;
const MAX_CLIENT_ID_LEN: usize = 512;
const MAX_SECRET_LEN: usize = 4096;
const MAX_SCOPES: usize = 50;
const MAX_SCOPE_LEN: usize = 128;
/// Longest claim name in a claim mapping.
const MAX_CLAIM_NAME_LEN: usize = 128;
const MAX_SUBJECT_LEN: usize = 512;
const MAX_NAME_LEN: usize = 256;
const MAX_GROUPS: usize = 100;
const DEFAULT_SCOPES: [&str; 3] = ["openid", "profile", "email"];

const MSG_DISCOVERY: &str = "The identity provider's discovery document could not be fetched";

// ============================================================================
// Configuration
// ============================================================================

#[derive(Deserialize)]
pub struct ConfigureOidcRequest {
    pub issuer: String,
    pub client_id: String,
    /// Required, except when this request keeps the issuer and client id of the stored setup.
    #[serde(default)]
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub claim_mapping: Option<OidcClaimMapping>,
    /// The four below are kept only when the issuer publishes no discovery document.
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    /// The IdP requires more than one factor for every sign-in. Absent keeps the previous.
    #[serde(default)]
    pub idp_enforces_mfa: Option<bool>,
}

fn invalid(code: ErrorCode, message: &'static str) -> ApiError {
    ApiError::from_code(code, message)
}

fn clean(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

/// `https://host/...` with a host, no credentials and no fragment (and, when `allow_http`,
/// `http://` too: for loopback providers in tests, reachable through the route only in test mode).
fn is_url(raw: &str, allow_http: bool) -> bool {
    if raw.len() > MAX_URL_LEN {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    let scheme_ok = url.scheme() == "https" || (allow_http && url.scheme() == "http");
    scheme_ok
        && url.host_str().is_some_and(|h| !h.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn validate_issuer(raw: &str, allow_http: bool) -> Result<String, ApiError> {
    let issuer = raw.trim();
    let shape_ok = issuer.len() <= MAX_URL_LEN
        && (is_https_issuer(issuer)
            || (allow_http
                && issuer.starts_with("http://")
                && is_https_issuer(&issuer.replacen("http://", "https://", 1))));
    if !shape_ok {
        return Err(invalid(
            ErrorCode::InvalidOidcIssuer,
            "The issuer must be an https URL without a query or fragment",
        ));
    }
    if is_microsoft_multi_tenant(issuer) {
        return Err(invalid(
            ErrorCode::OidcMultiTenantIssuer,
            "Use your tenant's own issuer; the common, organizations and consumers endpoints admit every tenant",
        ));
    }
    Ok(issuer.to_string())
}

fn validate_scopes(scopes: Option<Vec<String>>) -> Result<Vec<String>, ApiError> {
    let given = scopes.unwrap_or_else(|| DEFAULT_SCOPES.map(String::from).to_vec());
    let bad = || {
        invalid(
            ErrorCode::InvalidOidcScopes,
            "Scopes must be 1 to 128 characters without spaces, and at most 50",
        )
    };
    if given.len() > MAX_SCOPES {
        return Err(bad());
    }
    let mut out: Vec<String> = vec!["openid".to_string()];
    for scope in given {
        let scope = scope.trim().to_string();
        let ok = !scope.is_empty()
            && scope.len() <= MAX_SCOPE_LEN
            && !scope
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\');
        if !ok {
            return Err(bad());
        }
        if !out.contains(&scope) {
            out.push(scope);
        }
    }
    Ok(out)
}

/// Claim names: 1 to 128 characters (`email` must be set), no control characters. Empty
/// optional names mean "not mapped".
fn validate_mapping(mapping: OidcClaimMapping) -> Result<OidcClaimMapping, ApiError> {
    let bad = || {
        invalid(
            ErrorCode::InvalidClaimMapping,
            "Claim names must be 1 to 128 characters",
        )
    };
    let name_ok = |n: &str| n.len() <= MAX_CLAIM_NAME_LEN && !n.chars().any(char::is_control);
    let optional = |n: Option<String>| -> Result<Option<String>, ApiError> {
        match n.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
            Some(n) if !name_ok(&n) => Err(bad()),
            other => Ok(other),
        }
    };
    let email = mapping.email.trim().to_string();
    if email.is_empty() || !name_ok(&email) {
        return Err(bad());
    }
    Ok(OidcClaimMapping {
        email,
        name: optional(mapping.name)?,
        picture: optional(mapping.picture)?,
        groups: optional(mapping.groups)?,
    })
}

/// The manual endpoints of a request: all of authorization, token and JWKS, or none.
fn validate_endpoints(
    req: &ConfigureOidcRequest,
    allow_http: bool,
) -> Result<Option<ManualEndpoints>, ApiError> {
    let given = [
        clean(&req.authorization_endpoint),
        clean(&req.token_endpoint),
        clean(&req.userinfo_endpoint),
        clean(&req.jwks_uri),
    ];
    if given.iter().all(Option::is_none) {
        return Ok(None);
    }
    if given.iter().flatten().any(|u| !is_url(u, allow_http)) {
        return Err(invalid(
            ErrorCode::InvalidOidcEndpoint,
            "Endpoints must be https URLs",
        ));
    }
    match (given[0], given[1], given[3]) {
        (Some(authorization), Some(token), Some(jwks_uri)) => Ok(Some(ManualEndpoints {
            authorization: authorization.to_string(),
            token: token.to_string(),
            userinfo: given[2].map(str::to_string),
            jwks_uri: jwks_uri.to_string(),
        })),
        _ => Err(invalid(
            ErrorCode::InvalidOidcEndpoint,
            "Without discovery, give the authorization endpoint, token endpoint and JWKS URI",
        )),
    }
}

/// The crate's view of a stored configuration. Fails closed on an issuer that must not be
/// used for organization sign-in.
fn upstream_config(
    org: &Organization,
    config: &OidcConfig,
) -> Result<UpstreamConfig, UpstreamError> {
    if is_microsoft_multi_tenant(&config.issuer) {
        return Err(UpstreamError::Config(
            "multi-tenant issuers are not allowed".to_string(),
        ));
    }
    let endpoints = match (
        &config.authorization_endpoint,
        &config.token_endpoint,
        &config.jwks_uri,
    ) {
        (Some(authorization), Some(token), Some(jwks_uri)) => Some(ManualEndpoints {
            authorization: authorization.clone(),
            token: token.clone(),
            userinfo: config.userinfo_endpoint.clone(),
            jwks_uri: jwks_uri.clone(),
        }),
        _ => None,
    };
    Ok(UpstreamConfig {
        id: org.id.to_string(),
        issuer: config.issuer.clone(),
        client_id: config.client_id.clone(),
        client_secret: Some(config.client_secret.clone()),
        scopes: config.scopes.clone(),
        use_pkce: true,
        endpoints,
        // The API only saves https issuers, and those are reached with the restrictions.
        untrusted: is_https_issuer(&config.issuer),
    })
}

async fn connect(
    org: &Organization,
    config: &OidcConfig,
    fresh: bool,
) -> Result<UpstreamOidc, UpstreamError> {
    let upstream = upstream_config(org, config)?;
    if fresh {
        UpstreamOidc::discover_fresh(upstream).await
    } else {
        UpstreamOidc::discover(upstream).await
    }
}

fn discovery_failed(org: &Organization, e: &UpstreamError) -> ApiError {
    tracing::warn!(org_id = %org.id, error = %e, "OIDC discovery failed");
    invalid(ErrorCode::OidcDiscoveryFailed, MSG_DISCOVERY)
}

pub(super) fn callback_url(state: &AppState, org: &Organization) -> String {
    format!("{}/sso/oidc/{}/callback", base_url(state), org.slug)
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
            "provider": "oidc",
            "op": op,
            "source": source,
            "via": actor.setup_link_id().map(|_| "setup_link"),
        }));
    super::consents::record_event(state, super::console_audit::with_current_request(event)).await;
}

/// What `GET /organizations/:org_id/sso` and the configure answers say about an OIDC setup.
/// The client secret is never in it; `secret_set` only says there is one.
pub fn config_json(state: &AppState, org: &Organization, config: &OidcConfig) -> serde_json::Value {
    let manual = config.authorization_endpoint.is_some() && config.jwks_uri.is_some();
    serde_json::json!({
        "type": "oidc",
        "enabled": true,
        "issuer": config.issuer,
        "client_id": config.client_id,
        "secret_set": !config.client_secret.is_empty(),
        "scopes": config.scopes,
        "claim_mapping": config.claim_mapping,
        "callback_url": callback_url(state, org),
        "discovery": if manual { "manual" } else { "document" },
        "authorization_endpoint": config.authorization_endpoint,
        "token_endpoint": config.token_endpoint,
        "userinfo_endpoint": config.userinfo_endpoint,
        "jwks_uri": config.jwks_uri,
        "idp_enforces_mfa": config.idp_enforces_mfa,
    })
}

/// `POST /organizations/:org_id/sso/oidc`: save the settings as the organization's draft
/// (`If-Match`: none for the first write, the draft's version after). The live connection is
/// unchanged until the draft is approved.
pub async fn configure_oidc(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<ConfigureOidcRequest>,
) -> Result<Response, ApiError> {
    super::sso::require_proof_when_acting_by_power(
        &state,
        user_id,
        org_id,
        &step_up,
        super::console_guard::ConsolePurpose::OrgSsoChange,
    )
    .await?;
    let res = configure(
        &state,
        user_id,
        org_id,
        req,
        IfMatch::from_headers(&headers),
        state.config.loopback_http_issuer_allowed(),
    )
    .await?;
    let version = res.0["draft"]["version"].as_i64().unwrap_or_default();
    Ok(with_etag(res.into_response(), version))
}

/// `configure_oidc`. `allow_http` lets an `http://` issuer through, for loopback providers in
/// the tests and the browser suite; the route passes `[test_mode] allow_loopback_http_issuer`
/// (off by default, and never on in production).
pub(super) async fn configure(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
    req: ConfigureOidcRequest,
    if_match: IfMatch,
    allow_http: bool,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org = require_org_admin(state, user_id, org_id).await?;
    let actor = actor_for(state, user_id, org_id).await?;
    configure_oidc_core(
        state,
        actor,
        &org,
        req,
        if_match,
        allow_http,
        FetchBudget::None,
    )
    .await
}

/// Save `req` as `org`'s OIDC draft as `actor`. The caller has done the authorization.
pub(super) async fn configure_oidc_core(
    state: &AppState,
    actor: Actor,
    org: &Organization,
    req: ConfigureOidcRequest,
    if_match: IfMatch,
    allow_http: bool,
    fetch: FetchBudget,
) -> Result<Json<serde_json::Value>, ApiError> {
    let draft = state.storage.sso_drafts().get(org.id).await?;
    let expected = precondition(draft.as_ref().map(|d| d.version), if_match)?;
    let previous = oidc_base(org, draft.as_ref());

    let issuer = validate_issuer(&req.issuer, allow_http)?;
    let client_id = req.client_id.trim().to_string();
    if client_id.is_empty()
        || client_id.len() > MAX_CLIENT_ID_LEN
        || client_id.chars().any(char::is_control)
    {
        return Err(invalid(
            ErrorCode::InvalidOidcClientId,
            "The client id must be 1 to 512 characters",
        ));
    }
    // A secret may be left out only to change something else of the same IdP client at the
    // same token endpoint (checked below, once the endpoints are known): it is never sent to
    // another issuer, on behalf of another client, or to an address someone else typed. A setup
    // link never reuses one: its holder is not the owner and must prove they hold the secret.
    let mut reused_from: Option<&OidcConfig> = None;
    let client_secret = match clean(&req.client_secret) {
        Some(secret) if secret.len() <= MAX_SECRET_LEN => secret.to_string(),
        Some(_) => {
            return Err(invalid(
                ErrorCode::InvalidOidcSecret,
                "The client secret is too long",
            ))
        }
        None => match &previous {
            Some(p)
                if p.issuer == issuer
                    && p.client_id == client_id
                    && !matches!(actor, Actor::SetupLink(_)) =>
            {
                reused_from = Some(p);
                p.client_secret.clone()
            }
            _ => {
                return Err(invalid(
                    ErrorCode::InvalidOidcSecret,
                    "The client secret is required",
                ))
            }
        },
    };
    let scopes = validate_scopes(req.scopes.clone())?;
    let claim_mapping = validate_mapping(
        req.claim_mapping
            .clone()
            .or_else(|| previous.as_ref().map(|p| p.claim_mapping.clone()))
            .unwrap_or_default(),
    )?;
    let endpoints = validate_endpoints(&req, allow_http)?;

    let mut config = OidcConfig {
        issuer,
        client_id,
        client_secret,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes,
        claim_mapping,
        idp_enforces_mfa: req
            .idp_enforces_mfa
            .or_else(|| previous.as_ref().map(|p| p.idp_enforces_mfa))
            .unwrap_or(false),
    };

    // Discovery now, so a typo is an error here and not at the first sign-in. The endpoints
    // are tried only if the issuer has no discovery document, and are kept only then.
    let mut probe = config.clone();
    if let Some(e) = &endpoints {
        probe.authorization_endpoint = Some(e.authorization.clone());
        probe.token_endpoint = Some(e.token.clone());
        probe.userinfo_endpoint = e.userinfo.clone();
        probe.jwks_uri = Some(e.jwks_uri.clone());
    }
    claim_fetch(state, "oidc", org.id, fetch).await?;
    let oidc = connect(org, &probe, true)
        .await
        .map_err(|e| discovery_failed(org, &e))?;
    let source = if oidc.is_manual() {
        config = probe;
        "manual"
    } else {
        "discovery"
    };
    // A reused secret goes only to the token endpoint it was saved with: a changed endpoint is
    // another party's address, and the secret would be posted to it at the first test.
    if let Some(p) = reused_from {
        if config.token_endpoint != p.token_endpoint {
            return Err(invalid(
                ErrorCode::InvalidOidcSecret,
                "The client secret is required when the token endpoint changes",
            ));
        }
    }

    let version = save_draft(
        state,
        org.id,
        actor,
        expected,
        &SsoConfig::Oidc(config.clone()),
    )
    .await?;
    audit_configured(state, actor, org.id, "configure", source).await;

    let mut body = config_json(state, org, &config);
    if let Some(map) = body.as_object_mut() {
        map.insert(
            "message".into(),
            serde_json::json!("OIDC settings saved as a draft"),
        );
        map.insert("draft".into(), serde_json::json!({ "version": version }));
    }
    Ok(Json(body))
}

/// The OIDC config a configure builds on, or a refresh probes: the draft's if there is a draft,
/// else the live one. `None` when that is not OIDC.
fn oidc_base(org: &Organization, draft: Option<&SsoDraft>) -> Option<OidcConfig> {
    let base = match draft {
        Some(d) => Some(&d.config),
        None => org.sso_config.as_ref(),
    };
    match base {
        Some(SsoConfig::Oidc(c)) => Some(c.clone()),
        _ => None,
    }
}

/// `POST /organizations/:org_id/sso/oidc/refresh`: fetch the discovery document and the keys
/// again, for the draft if there is one, else for the live connection. Nothing is stored: the
/// keys are fetched fresh at every sign-in anyway, so there is nothing to approve (QB3).
pub async fn refresh_oidc_discovery(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org = require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    refresh_oidc_discovery_core(&state, actor, &org, FetchBudget::Org).await
}

/// Fetch the discovery document and keys again for `org`'s draft or live OIDC setup, as `actor`.
pub(super) async fn refresh_oidc_discovery_core(
    state: &AppState,
    actor: Actor,
    org: &Organization,
    fetch: FetchBudget,
) -> Result<Json<serde_json::Value>, ApiError> {
    let draft = state.storage.sso_drafts().get(org.id).await?;
    let Some(config) = oidc_base(org, draft.as_ref()) else {
        return Err(invalid(
            ErrorCode::OidcNotConfigured,
            "OIDC is not configured",
        ));
    };
    claim_fetch(state, "oidc", org.id, fetch).await?;
    let oidc = connect(org, &config, true)
        .await
        .map_err(|e| discovery_failed(org, &e))?;
    let source = if oidc.is_manual() {
        "manual"
    } else {
        "discovery"
    };
    audit_configured(state, actor, org.id, "refresh", source).await;
    let mut body = config_json(state, org, &config);
    if let Some(map) = body.as_object_mut() {
        map.insert(
            "message".into(),
            serde_json::json!("OIDC discovery refreshed"),
        );
    }
    Ok(Json(body))
}

// ============================================================================
// Sign-in: start
// ============================================================================

/// An OIDC organization's start (`GET /sso/:org_slug/login`, `POST /sso/:org_slug/start`): park
/// the state, nonce, PKCE verifier and the hosted page's `flow_id`, and return the IdP URL, with
/// the person's address as `login_hint` (set through the crate).
pub(super) async fn login(
    state: &AppState,
    org: &Organization,
    config: &OidcConfig,
    start: Start,
    state_id: String,
    browser_hash: String,
) -> Result<String, ApiError> {
    let oidc = connect(org, config, false).await.map_err(|e| {
        tracing::warn!(org_id = %org.id, error = %e, "OIDC provider unavailable");
        provider_unavailable()
    })?;

    let nonce = generate_token();
    let pkce = PkceCodes::generate();
    let url = oidc
        .authorize_url(
            &state_id,
            &nonce,
            Some(&pkce),
            &callback_url(state, org),
            start.login_hint.as_deref(),
            // A re-authentication: `prompt=login` and `max_age`, so the IdP asks again and
            // reports when.
            start.reauth.as_ref().map(|_| {
                std::time::Duration::from_secs(super::sso_reauth::MAX_AUTH_AGE_SECS as u64)
            }),
        )
        .map_err(|e| {
            tracing::error!(org_id = %org.id, error = %e, "OIDC authorize URL failed");
            ApiError::internal()
        })?;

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
            pkce_verifier: Some(pkce.verifier),
            nonce: Some(nonce),
            request_id: None,
            browser_token_hash: Some(browser_hash),
            flow_id: start.flow_id,
            reauth_session_id: start.reauth.as_ref().map(|r| r.session_id),
            reauth_purpose: start.reauth.as_ref().map(|r| r.purpose.clone()),
            test_target: start.test.as_ref().map(|t| t.target.label().to_string()),
            test_version: start.test.as_ref().map(|t| t.version),
            test_actor_id: start.test.as_ref().and_then(|t| t.actor_id),
            test_setup_link_id: start.test.as_ref().and_then(|t| t.setup_link_id),
            created_at: now,
            expires_at: now + Duration::minutes(STATE_TTL_MINUTES),
        })
        .await?;
    Ok(url)
}

fn provider_unavailable() -> ApiError {
    ApiError::from_code(
        ErrorCode::OidcProviderUnavailable,
        "The identity provider is unavailable",
    )
}

// ============================================================================
// Sign-in: callback
// ============================================================================

/// The IdP's `error_description` is not read at all: it is the IdP's text, not ours.
#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

fn invalid_state() -> ApiError {
    ApiError::from_code(ErrorCode::InvalidOrExpiredState, "Invalid or expired state")
}

async fn refuse(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    reason: &'static str,
    err: ApiError,
) -> ApiError {
    super::sso::reject(state, headers, org.id, "oidc", reason, None, err).await
}

/// A claim as one short line of text: trimmed, no control characters, at most 256 characters.
fn short_text(raw: &str) -> Option<String> {
    let text: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    let text: String = text.chars().take(MAX_NAME_LEN).collect();
    (!text.is_empty()).then_some(text)
}

fn claim_text(claims: &VerifiedClaims, name: &str) -> Option<String> {
    match claim_value(claims, name)? {
        serde_json::Value::String(s) => short_text(&s),
        _ => None,
    }
}

fn claim_list(claims: &VerifiedClaims, name: &str) -> Vec<String> {
    match claim_value(claims, name) {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .filter_map(short_text)
            .take(MAX_GROUPS)
            .collect(),
        Some(serde_json::Value::String(s)) => short_text(&s).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// What the claim mapping makes of a verified ID token (and the userinfo document the crate
/// merged in). `None` when there is no usable e-mail address. The e-mail is lower-cased and
/// checked; `email_verified` is `false` only when the IdP said so about the `email` claim.
fn map_identity(
    config: &OidcConfig,
    claims: &VerifiedClaims,
    identity: &UpstreamIdentity,
) -> Option<(SsoIdentity, bool)> {
    let mapping = &config.claim_mapping;
    let standard_email = mapping.email == "email";
    let raw_email = if standard_email {
        identity.email.clone()
    } else {
        claim_text(claims, &mapping.email)
    };
    let email = normalize_email(raw_email.as_deref()?)?;
    let email_verified = !standard_email || identity.email_verified != Some(false);

    let text = |name: &Option<String>, standard: &str, merged: &Option<String>| {
        let name = name.as_deref()?;
        if name == standard {
            merged.as_deref().and_then(short_text)
        } else {
            claim_text(claims, name)
        }
    };
    let name = text(&mapping.name, "name", &identity.name);
    let picture = text(&mapping.picture, "picture", &identity.picture);
    let groups = mapping
        .groups
        .as_deref()
        .map(|g| claim_list(claims, g))
        .unwrap_or_default();
    // Microsoft Entra ID's groups overage: over 200 groups (150 in SAML) the token names a
    // Graph source in `_claim_names` (or says `hasgroups`) instead of listing them. The list is
    // then incomplete, never read as "no groups".
    let groups_overage = matches!(
        claim_value(claims, "_claim_names"),
        Some(serde_json::Value::Object(names)) if names.contains_key("groups")
    ) || claim_value(claims, "hasgroups")
        == Some(serde_json::Value::Bool(true));
    if groups_overage {
        tracing::warn!("OIDC token carries Entra ID's groups overage: the groups are incomplete");
    }

    let issuer = claims.issuer().as_str();
    let subject = claims.subject().as_str();
    if subject.is_empty() || subject.len() > MAX_SUBJECT_LEN {
        return None;
    }
    let sso = SsoIdentity {
        provider_type: SsoProviderType::Oidc,
        // `(issuer, sub)`: an issuer is a URL, so a space cannot appear in it.
        external_id: format!("{issuer} {subject}"),
        email,
        name,
        groups,
        raw_attributes: serde_json::json!({
            "issuer": issuer,
            "subject": subject,
            "email_verified": identity.email_verified,
            "picture": picture,
            "groups_overage": groups_overage,
        }),
    };
    Some((sso, email_verified))
}

/// `GET /sso/oidc/:org_slug/callback`. The browser must hold the `lullaby_sso_bind` cookie set
/// when the sign-in started; whatever the answer is, the cookie is cleared with it.
pub async fn oidc_callback(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let result = callback(&state, &org_slug, &headers, query).await;
    clear_bind_cookie(&state, result, false)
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
    err: ApiError,
) -> Result<Response, ApiError> {
    match test {
        Some(test) => super::sso_test::finish_failed(state, headers, org, test, reason).await,
        None => Err(refuse(state, headers, org, reason, err).await),
    }
}

async fn callback(
    state: &AppState,
    org_slug: &str,
    headers: &HeaderMap,
    query: OidcCallbackQuery,
) -> Result<Response, ApiError> {
    let org_store = state.storage.organizations();
    let state_id = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_STATE_LEN);

    // The login state is read first: one that was started for a test skips the launch gate and
    // the live-connection check, because the test runs against the draft, or against the live
    // connection at a version, and creates no session. Every other state keeps both. The state
    // is spent either way (the IdP's refusal included).
    let consumed = match state_id {
        Some(id) => match org_store.consume_sso_state(id).await {
            Ok(row) => row,
            // As before, a refusal by the IdP clears the state without failing on its own error.
            Err(e) if query.error.is_some() => {
                tracing::warn!(error = %e, "OIDC state not cleared");
                None
            }
            Err(e) => return Err(e.into()),
        },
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
        Some(SsoConfig::Oidc(config)) => Some(config),
        _ => None,
    };
    if !is_test && live.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::OidcNotConfigured,
            "OIDC not configured",
        ));
    }

    // The IdP refused or the user cancelled. The state is spent; the IdP's words are not used.
    if query.error.is_some() {
        // A test of this organization comes back to its page with a failed result.
        if let Some(test) = consumed
            .as_ref()
            .filter(|row| {
                row.organization_id == org.id
                    && browser_matches(headers, row.browser_token_hash.as_deref())
            })
            .and_then(TestState::of)
        {
            return super::sso_test::finish_failed(state, headers, &org, &test, "idp_error").await;
        }
        return Err(refuse(
            state,
            headers,
            &org,
            "idp_error",
            ApiError::from_code(
                ErrorCode::OidcProviderError,
                "The identity provider did not complete the sign-in",
            ),
        )
        .await);
    }

    let Some(row) = consumed else {
        return Err(refuse(state, headers, &org, "state_unknown", invalid_state()).await);
    };
    if row.organization_id != org.id {
        return Err(refuse(
            state,
            headers,
            &org,
            "state_wrong_organization",
            invalid_state(),
        )
        .await);
    }
    let Some(nonce) = row.nonce.clone().filter(|_| row.request_id.is_none()) else {
        // A SAML state, or one without a nonce: not ours to finish.
        return Err(refuse(state, headers, &org, "state_wrong_flow", invalid_state()).await);
    };
    // The browser that finishes the sign-in must be the one that started it; otherwise an
    // attacker could push their own IdP response into a victim's browser.
    if !browser_matches(headers, row.browser_token_hash.as_deref()) {
        return Err(refuse(state, headers, &org, "browser_mismatch", invalid_state()).await);
    }
    // From here the answer is trusted to come from the browser that started it.
    let test = TestState::of(&row);
    let under_test;
    let config: &OidcConfig = match &test {
        Some(test) => {
            under_test = match super::sso_test::config_under_test(state, &org, test).await {
                Ok(SsoConfig::Oidc(config)) => config,
                // The connection is no longer OIDC (or no longer the tested version).
                Ok(SsoConfig::Saml(_)) => {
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
            ErrorCode::OidcNotConfigured,
            "OIDC not configured",
        ))?,
    };
    let Some(code) = query
        .code
        .as_deref()
        .filter(|c| !c.is_empty() && c.len() <= MAX_CODE_LEN)
    else {
        return refuse_or_fail(
            state,
            headers,
            &org,
            test.as_ref(),
            "code_missing",
            ApiError::from_code(
                ErrorCode::MissingAuthorizationCode,
                "Missing authorization code",
            ),
        )
        .await;
    };

    let oidc = match connect(&org, config, false).await {
        Ok(oidc) => oidc,
        Err(e) => {
            tracing::warn!(org_id = %org.id, error = %e, "OIDC provider unavailable");
            return refuse_or_fail(
                state,
                headers,
                &org,
                test.as_ref(),
                "discovery_failed",
                provider_unavailable(),
            )
            .await;
        }
    };
    let (claims, user_info) = match oidc
        .exchange_code(
            code,
            row.pkce_verifier.as_deref(),
            &callback_url(state, &org),
            &nonce,
        )
        .await
    {
        Ok(done) => done,
        Err(e) => {
            tracing::warn!(org_id = %org.id, error = %e, "OIDC sign-in failed");
            let (reason, err) = match e {
                UpstreamError::NonceMismatch => (
                    "nonce_mismatch",
                    ApiError::from_code(
                        ErrorCode::IdTokenValidationFailed,
                        "ID token validation failed",
                    ),
                ),
                UpstreamError::IdToken(_) | UpstreamError::NoIdToken => (
                    "id_token_invalid",
                    ApiError::from_code(
                        ErrorCode::IdTokenValidationFailed,
                        "ID token validation failed",
                    ),
                ),
                UpstreamError::Exchange(_)
                | UpstreamError::Config(_)
                | UpstreamError::Discovery(_) => (
                    "exchange_failed",
                    ApiError::from_code(ErrorCode::TokenExchangeFailed, "Token exchange failed"),
                ),
            };
            return refuse_or_fail(state, headers, &org, test.as_ref(), reason, err).await;
        }
    };

    let identity = UpstreamIdentity::from_claims(&claims, user_info.as_ref());
    let Some((sso, email_verified)) = map_identity(config, &claims, &identity) else {
        return refuse_or_fail(
            state,
            headers,
            &org,
            test.as_ref(),
            "email_missing",
            ApiError::from_code(
                ErrorCode::OidcEmailMissing,
                "The identity provider did not send a usable e-mail address",
            ),
        )
        .await;
    };

    // `(issuer, client id)` names the IdP, `sub` the person. The key is the
    // connection's, derived as an approval derives it: the configured issuer, spelled one way
    // (no trailing `/`). The ID token's issuer was checked against it above.
    let Some(idp_key) = super::sso_key::oidc_idp_key(&config.issuer, &config.client_id) else {
        return refuse_or_fail(
            state,
            headers,
            &org,
            test.as_ref(),
            "idp_key_invalid",
            ApiError::from_code(
                ErrorCode::OidcNotConfigured,
                "OIDC is not configured correctly",
            ),
        )
        .await;
    };
    let key = LinkKey {
        idp_key,
        subject: claims.subject().as_str().to_string(),
        name_id_format: None,
    };

    // A bound session asked the IdP to authenticate the person again for a step-up: check it
    // and leave a claim. No session, no handoff.
    if let Some(reauth) = super::sso_reauth::ReauthState::of(&row) {
        return super::sso_reauth::finish(
            state,
            headers,
            &org,
            &reauth,
            super::sso_reauth::IdpAnswer {
                method: "oidc",
                key: &key,
                // `auth_time` is required: `max_age` was sent, so an IdP that leaves it out
                // cannot say the authentication is fresh.
                authenticated_at: claims.auth_time(),
            },
        )
        .await;
    }

    let attempt = Attempt {
        identity: sso,
        key,
        email_verified,
        idp_mfa: idp_mfa(&claims),
        initiated: Initiated::Sp,
        // A test names no hosted-page flow.
        flow_id: if test.is_some() { None } else { row.flow_id },
        idp_session_hash: None,
    };

    // A test: what a sign-in would do, stored as a masked result. Nothing is created.
    if let Some(test) = &test {
        return match super::sso_flow::dry_run(
            state,
            &org,
            &SsoConfig::Oidc(config.clone()),
            &attempt,
        )
        .await
        {
            Ok(verdict) => {
                let observed = super::sso_test::Observed {
                    encrypted_with: None,
                    email: attempt.identity.email.clone(),
                    names: claim_names(&claims),
                    idp_mfa: attempt.idp_mfa,
                    verdict,
                };
                super::sso_test::finish_verified(state, headers, &org, test, observed).await
            }
            Err(e) => {
                tracing::error!(org_id = %org.id, error = %e, "SSO test could not be evaluated");
                super::sso_test::finish_failed(state, headers, &org, test, "storage_error").await
            }
        };
    }
    let signed_in = match sign_in(state, &org, attempt).await {
        Ok(Outcome::SignedIn(signed_in)) => *signed_in,
        // An existing account the person has to prove they hold.
        Ok(Outcome::NeedsProof(pending)) => return pending_redirect(state, &pending),
        Err((reason, e)) => return Err(refuse(state, headers, &org, reason, e).await),
    };

    record_sso_sign_in(state, &org, headers, "oidc", &signed_in, None).await;
    handoff_redirect(state, &signed_in)
}

/// The names of the claims in the verified ID token (and the userinfo document the crate merged
/// in): what a test result shows, never a value.
fn claim_names(claims: &VerifiedClaims) -> Vec<String> {
    match lullaby_core::all_claims(claims) {
        serde_json::Value::Object(map) => map.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// The ID token's `amr` names `mfa`. Entra's v2 ID tokens leave `amr` out unless
/// the IdP's administrator adds it as an optional claim.
fn idp_mfa(claims: &VerifiedClaims) -> bool {
    amr_names_mfa(claim_value(claims, "amr"))
}

pub(super) fn amr_names_mfa(amr: Option<serde_json::Value>) -> bool {
    match amr {
        Some(serde_json::Value::Array(items)) => items.iter().any(|m| m.as_str() == Some("mfa")),
        _ => false,
    }
}
