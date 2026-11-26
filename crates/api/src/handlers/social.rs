//! Social login — Google & Sign in with Apple.
//!
//! Phase A: native mobile flow only. The client's native SDK obtains a signed
//! ID token from Google/Apple and posts it to `POST /social/token`; we verify
//! it, find-or-create the Treato account, and issue Treato tokens.
//!
//! Account linking (never creates a duplicate account):
//!   1. `(provider, sub)` already linked   -> log in as that user
//!   2. provider-verified email matches an account that has no identity for this
//!      provider yet -> link + log in (one that has one: 409, never a second link)
//!   3. otherwise                           -> create a phone-less account + link
//!
//! The provider is the issuer (Google is `https://accounts.google.com`, Apple
//! `https://appleid.apple.com`), so `(provider, sub)` is the `(issuer, sub)` identity key.
//!
//! Verification runs on `UpstreamOidc` (the `openidconnect` crate), like the other federated
//! sign-ins: discovery and the JWKS are cached for an hour per issuer, an unknown `kid`
//! refreshes the keys once, and signature (RS256 only), `iss`, `aud`, `exp` and the nonce are
//! checked inside the crate. This file adds what the crate does not: the audience may be any
//! of the configured client ids (web, iOS, Android), the nonce is optional, and `iat` must be
//! no more than a minute in the future and no more than five minutes old.
//!
//! Threat model: the ID token is the only trusted input. Any failure is fail-closed
//! (rejected), and a provider with no configured client id answers 400
//! `social_provider_not_configured` instead of verifying anything.
//!
//! Mobile note: social accounts have no phone. Healthcare requires a verified
//! +91 phone, so the mobile app funnels social sign-ins into the phone-link OTP
//! step afterwards. This endpoint just returns the (phone-less) account.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Extension, Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use treato_auth_core::{
    all_claims, JwtService, ProviderQuirks, UpstreamConfig, UpstreamError, UpstreamIdentity,
    UpstreamOidc, VerifiedClaims, MALFORMED_ID_TOKEN,
};
use treato_common::{SocialAccount, SocialLoginState, SocialProvider, User};
use treato_storage::{device_info_from_headers, CreateLink};
use uuid::Uuid;

use super::mfa_policy::SignInOutcome;
use super::org_sign_in::{require_org_sign_in, SignInError, SignInMethod};
use super::register::ErrorResponse;
use crate::error::ApiError;
use crate::AppState;

/// Wire code of a provider that is switched on but has no client id to verify tokens for.
const NOT_CONFIGURED_CODE: &str = "social_provider_not_configured";
/// The fixed message that goes with it; the same for every provider and every endpoint.
const NOT_CONFIGURED_MESSAGE: &str = "This sign-in provider is not configured";
/// An ID token may not have been issued longer ago than this.
const MAX_TOKEN_AGE_SECS: i64 = 300;
/// Clock difference tolerated between the provider and this server.
const CLOCK_SKEW_SECS: i64 = 60;

// ============================================================================
// Request / Response
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SocialTokenRequest {
    /// "google" | "apple"
    pub provider: String,
    /// The signed ID token (JWT) from the provider's native SDK.
    pub id_token: String,
    /// Optional nonce the client set — verified against the token if present.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Apple, FIRST authorization only: the user's name. Apple never sends it
    /// again and it isn't in the ID token, so the client must forward it once.
    #[serde(default)]
    pub user: Option<AppleUserPayload>,
    /// OAuth client_id (for the token `aud` + session tracking).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Which app is making this request (per-app session limits).
    #[serde(default)]
    pub app_source: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AppleUserPayload {
    #[serde(default)]
    pub name: Option<AppleName>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AppleName {
    #[serde(rename = "firstName", default)]
    pub first_name: Option<String>,
    #[serde(rename = "lastName", default)]
    pub last_name: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SocialTokenResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub is_new_user: bool,
    pub session_id: String,
}

/// A verified identity extracted from a provider ID token.
struct VerifiedIdentity {
    sub: String,
    email: Option<String>,
    email_verified: bool,
    name: Option<String>,
    avatar_url: Option<String>,
    raw: serde_json::Value,
}

// ============================================================================
// POST /social/token
// ============================================================================

/// Verify a Google/Apple ID token from a native SDK and issue Treato tokens.
///
/// # Errors
/// - `400` unsupported provider / provider returned no email for a new account
/// - `401` ID token verification failed
/// - `429` account-creation rate limit exceeded
/// - `400` `social_provider_not_configured`: the provider has no client id on this server
#[utoipa::path(
    post,
    path = "/social/token",
    tag = "Social sign-in",
    operation_id = "social_token",
    request_body = SocialTokenRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<SocialTokenResponse>),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn social_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SocialTokenRequest>,
) -> Result<Json<SignInOutcome<SocialTokenResponse>>, SignInError> {
    let provider: SocialProvider = req
        .provider
        .parse()
        .map_err(|()| bad_request("Unsupported provider (expected 'google' or 'apple')"))?;
    super::sign_in_experience::require_method(
        &state,
        super::sign_in_experience::Method::Social(provider.as_str()),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;

    // 1. Verify the ID token (signature + iss/aud/exp/iat/nonce). Fail-closed.
    let mut identity =
        verify_provider_id_token(&state, provider, &req.id_token, req.nonce.as_deref())
            .await
            .map_err(|e| native_verify_error(provider, &e, &req.id_token))?;

    // Apple sends the display name only on the first authorization, in a side
    // payload — capture it since the ID token never carries it.
    if identity.name.is_none() {
        if let Some(u) = &req.user {
            if let Some(n) = &u.name {
                let full = [n.first_name.as_deref(), n.last_name.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                let full = full.trim().to_string();
                if !full.is_empty() {
                    identity.name = Some(full);
                }
            }
        }
    }

    // 2. Find or create the Treato account.
    let (user, is_new) = find_or_create_social_user(&state, provider, &identity, &headers).await?;

    if user.status.is_retired() {
        return Err(SignInError::from((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Account is unavailable".to_string(),
            }),
        )));
    }

    // 3. The organization that owns the account's email domain may require its own SSO.
    require_org_sign_in(&state, &user, SignInMethod::Social).await?;

    // 4. A second factor, when one is owed, before any token.
    let step = super::mfa_policy::passwordless_second_factor(
        &state,
        &user,
        &super::adaptive_mfa::SignInContext::from_headers(
            &headers,
            treato_common::amr::method::FEDERATED,
        ),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }

    // 5. Issue Treato tokens (mirrors otp.rs verify path).
    let issued = issue_social_session(
        &state,
        &headers,
        &user,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
        is_new,
    )
    .await?;

    // Social login is a federated method; reuse the `Sso` login-method label
    // (there is no dedicated `Social` variant in LoginMethod today).
    super::login::fire_login_events_with(
        &state,
        &user,
        super::login::LoginEvent::new(
            &issued.ip,
            &issued.user_agent,
            treato_common::LoginMethod::Sso,
            req.client_id.as_deref(),
            Some(issued.app_source.as_str()),
        )
        .flagged(step.adaptive),
    )
    .await;

    tracing::info!(user_id = %user.id, provider = %provider, is_new = is_new, "User logged in via social login");

    Ok(Json(SignInOutcome::Tokens(issued.response)))
}

/// A session issued for a federated sign-in, plus the request facts the caller needs to
/// write its own login events.
pub(crate) struct IssuedSocialSession {
    pub response: SocialTokenResponse,
    pub ip: String,
    pub user_agent: String,
    pub app_source: String,
}

/// Create the access token, refresh token and session row for `user` after a federated
/// sign-in (Google, Apple or an upstream OIDC provider). The caller has already verified the
/// identity and checked the account is usable; it also writes the login audit event.
pub(crate) async fn issue_social_session(
    state: &AppState,
    headers: &HeaderMap,
    user: &User,
    client_id: Option<&str>,
    app_source: Option<&str>,
    is_new: bool,
) -> Result<IssuedSocialSession, (StatusCode, Json<ErrorResponse>)> {
    let treato_claims = super::claims::build_treato_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::fresh_sign_in(),
        )
        .client(client_id),
    )
    .await;

    let session_id = uuid::Uuid::new_v4();
    let access_token = state
        .jwt_service
        .create_access_token_with_session(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            user.phone.as_deref(),
            Some(user.phone_verified),
            treato_claims,
            client_id,
            session_id,
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            internal("Failed to create session")
        })?;

    let refresh_token = state.jwt_service.create_refresh_token();
    let refresh_token_hash = JwtService::hash_refresh_token(&refresh_token);

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(headers);
    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());
    let device = device_info_from_headers(ua, dn, dos);
    let geo = state.geoip.lookup(&ip);

    let app_source = super::login::effective_app_source(app_source, client_id).to_string();
    super::login::enforce_session_limit_for_app(state, user.id, &app_source).await;

    let mut session = super::login::new_session(state, user.id, refresh_token_hash, client_id)
        .await
        .with_metadata(Some(ua.to_string()), Some(ip.to_string()))
        .with_app_source(Some(app_source.clone()), client_id.map(str::to_string))
        .with_device_info(
            device.device_name,
            device.device_type,
            device.os,
            device.browser,
        )
        .with_geo_info(
            geo.as_ref().and_then(|g| g.country.clone()),
            geo.as_ref().and_then(|g| g.country_code.clone()),
            geo.as_ref().and_then(|g| g.city.clone()),
        );
    session.id = session_id;

    state
        .storage
        .sessions()
        .create(&session)
        .await
        .map_err(|e| {
            tracing::error!("Failed to create session: {}", e);
            internal("Failed to create session")
        })?;

    Ok(IssuedSocialSession {
        response: SocialTokenResponse {
            user_id: user.id.to_string(),
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: state.config.jwt.access_token_ttl_secs,
            is_new_user: is_new,
            session_id: session.id.to_string(),
        },
        ip,
        user_agent: ua.to_string(),
        app_source,
    })
}

// ============================================================================
// Account resolution
// ============================================================================

async fn find_or_create_social_user(
    state: &AppState,
    provider: SocialProvider,
    identity: &VerifiedIdentity,
    headers: &HeaderMap,
) -> Result<(User, bool), (StatusCode, Json<ErrorResponse>)> {
    let social = state.storage.social();
    let users = state.storage.users();

    // 1. Already linked by (provider, sub) → log in as that user.
    match social.get_by_provider_sub(provider, &identity.sub).await {
        Ok(Some(acct)) => match users.get(acct.user_id).await {
            Ok(Some(mut user)) => {
                let first_login = user.last_login.is_none();
                user.last_login = Some(Utc::now());
                let _ = users.update(&user).await;
                let _ = social
                    .touch_profile(
                        acct.id,
                        identity.email.as_deref(),
                        identity.name.as_deref(),
                        identity.avatar_url.as_deref(),
                    )
                    .await;
                if first_login {
                    super::jit::apply_jit_membership(state, &user).await;
                }
                return Ok((user, false));
            }
            Ok(None) => {
                tracing::error!(user_id = %acct.user_id, "social link points to a missing user");
                return Err(internal("Internal error"));
            }
            Err(e) => {
                tracing::error!("Failed to load linked user: {}", e);
                return Err(internal("Internal error"));
            }
        },
        Ok(None) => {}
        Err(e) => {
            tracing::error!("social account lookup failed: {}", e);
            return Err(internal("Internal error"));
        }
    }

    // 2. Provider-verified email matches an existing account → link + log in.
    //    Only auto-link on a verified email (prevents sign-in pre-hijacking).
    if identity.email_verified {
        if let Some(email) = identity.email.as_deref() {
            let normalized = email.trim().to_lowercase();
            // The provider proved the address: settle who owns it first, so an account that only
            // typed it is stripped or detached, never linked as it stands.
            super::proven_identifier::settle_proven(
                state,
                headers,
                treato_common::CredentialType::Email,
                &normalized,
                &normalized,
                // An email is never a placeholder's number: `ClaimRequired` cannot come back.
                super::proven_identifier::ClaimAnswer::Unasked,
            )
            .await
            .map_err(|e| {
                tracing::error!("settle proven email failed: {}", e);
                internal("Internal error")
            })?;
            // An unclaimed placeholder's address is never linked (placeholder identities A4).
            match users.get_by_email(&normalized).await {
                Ok(Some(user)) if user.is_unclaimed_placeholder() => {}
                Ok(Some(mut user)) => {
                    // An account that already has an identity for this provider is not linked
                    // to a second one by e-mail: the address may have changed hands at the
                    // provider (a recycled mailbox has a new `sub`).
                    let linked = social.list_by_user(user.id).await.map_err(|e| {
                        tracing::error!("Failed to list social accounts: {}", e);
                        internal("Internal error")
                    })?;
                    if linked.iter().any(|a| a.provider == provider) {
                        return Err(provider_already_linked(provider));
                    }
                    link_account(state, provider, identity, user.id).await?;
                    user.last_login = Some(Utc::now());
                    let _ = users.update(&user).await;
                    return Ok((user, false));
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!("email lookup failed: {}", e);
                    return Err(internal("Internal error"));
                }
            }
        }
    }

    // 3. New account. We need an email from the provider to anchor it.
    let email = identity
        .email
        .as_deref()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
        .ok_or_else(|| bad_request("Provider did not return an email address"))?;

    // Rate-limit account creation per IP (mirrors otp.rs).
    let client_ip = super::login::extract_ip(headers);
    let creation_key = format!("account_create_ip:{}", client_ip);
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&creation_key, 3600, 5)
        .await
        .map_err(|e| {
            tracing::error!("Account creation rate limit check failed: {}", e);
            internal("Internal error")
        })?;
    if !allowed {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "Too many new accounts created. Please try again later.".to_string(),
            }),
        ));
    }

    let mut user = User::new(email, String::new());
    user.email_verified = identity.email_verified;
    user.name = identity.name.clone();
    user.avatar_url = identity.avatar_url.clone();
    user.last_login = Some(Utc::now());

    users.create(&user).await.map_err(|e| {
        tracing::error!("Failed to create user: {}", e);
        internal("Failed to create account")
    })?;

    link_account(state, provider, identity, user.id).await?;
    tracing::info!(user_id = %user.id, provider = %provider, "New user registered via social login");
    super::phone::audit_registered(state, user.id, "social").await;
    // A provider-verified email makes the new account eligible for organization auto-join.
    super::jit::apply_jit_membership(state, &user).await;
    Ok((user, true))
}

async fn link_account(
    state: &AppState,
    provider: SocialProvider,
    identity: &VerifiedIdentity,
    user_id: Uuid,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let now = Utc::now();
    let account = SocialAccount {
        id: Uuid::new_v4(),
        user_id,
        provider,
        provider_user_id: identity.sub.clone(),
        email: identity.email.clone(),
        name: identity.name.clone(),
        avatar_url: identity.avatar_url.clone(),
        raw_claims: identity.raw.clone(),
        created_at: now,
        updated_at: now,
    };
    match state.storage.social().create(&account).await {
        Ok(CreateLink::Created) => Ok(()),
        // Two sign-ins at once got past the read in `find_or_create_social_user`; the unique
        // index on (user, provider) lets one of them in.
        Ok(CreateLink::ProviderAlreadyLinked) => Err(provider_already_linked(provider)),
        Ok(CreateLink::IdentityTaken) => {
            tracing::error!("Failed to link social account: identity already linked");
            Err(internal("Failed to link account"))
        }
        Err(e) => {
            tracing::error!("Failed to link social account: {}", e);
            Err(internal("Failed to link account"))
        }
    }
}

// ============================================================================
// ID token verification
// ============================================================================

/// Why a provider ID token (or a code for one) was not accepted.
#[derive(Debug, thiserror::Error)]
enum SocialVerifyError {
    /// The provider is switched off or has no client id: nothing to verify against.
    #[error("provider has no client ids")]
    NotConfigured,
    /// The client secret (Google) or the Apple signing key is not set or unusable.
    #[error("{0}")]
    Secret(String),
    /// Discovery, the token endpoint or the token itself failed.
    #[error("{0}")]
    Upstream(#[from] UpstreamError),
    /// `iat` is in the future (beyond the skew) or the token is older than five minutes.
    #[error("ID token issue time is {0}")]
    IssueTime(&'static str),
    /// The token carries no subject.
    #[error("ID token has no subject")]
    NoSubject,
}

impl SocialVerifyError {
    /// Failures that happened while getting the token (the provider, not the token, is at
    /// fault) as opposed to the token being rejected.
    fn is_exchange(&self) -> bool {
        matches!(
            self,
            Self::Secret(_)
                | Self::Upstream(
                    UpstreamError::Config(_)
                        | UpstreamError::Discovery(_)
                        | UpstreamError::Exchange(_)
                        | UpstreamError::NoIdToken
                )
        )
    }
}

/// `400 social_provider_not_configured` with its fixed message.
fn not_configured() -> ApiError {
    ApiError::bad_request(NOT_CONFIGURED_CODE, NOT_CONFIGURED_MESSAGE)
}

/// The client ids a provider's tokens may be issued to; empty when the provider is switched off
/// in the config or has none.
fn provider_audiences(state: &AppState, provider: SocialProvider) -> Vec<String> {
    let config = state.config.social.provider(provider);
    if config.enabled {
        config.audiences()
    } else {
        Vec::new()
    }
}

/// The web client id of a provider that is switched on.
fn provider_web_client(state: &AppState, provider: SocialProvider) -> Option<String> {
    let config = state.config.social.provider(provider);
    config
        .enabled
        .then(|| config.web_client().map(str::to_string))
        .flatten()
}

/// The error a native sign-in or link answers when verification fails: the fixed 401, or the
/// provider-not-configured 400.
///
/// A Google token the crate cannot parse is looked at once more, only to learn whether it is
/// the legacy form that names the bare host `accounts.google.com` as issuer (refused, because
/// the crate cannot read an issuer that is not a URL). That is logged with the reason
/// `bare_google_issuer` so a real client sending it shows up; the answer is the same 401.
fn native_verify_error(
    provider: SocialProvider,
    e: &SocialVerifyError,
    id_token: &str,
) -> (StatusCode, Json<ErrorResponse>) {
    if matches!(e, SocialVerifyError::NotConfigured) {
        return super::sign_in_experience::plain_error(not_configured());
    }
    let malformed = matches!(e, SocialVerifyError::Upstream(UpstreamError::IdToken(m)) if m == MALFORMED_ID_TOKEN);
    if provider == SocialProvider::Google && malformed && is_bare_google_issuer(id_token) {
        tracing::warn!(provider = "google", reason = "bare_google_issuer");
    } else {
        tracing::warn!(provider = %provider, "Social ID token verification failed: {}", e);
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: "Invalid social login token".to_string(),
        }),
    )
}

/// Whether the (unverified) payload of `id_token` names exactly `accounts.google.com` as its
/// issuer. Reads `iss` and nothing else, and does no signature check: the result only picks a
/// log reason and never decides whether anyone signs in.
fn is_bare_google_issuer(id_token: &str) -> bool {
    #[derive(Deserialize)]
    struct IssuerOnly {
        iss: Option<String>,
    }
    let Some(payload) = id_token.split('.').nth(1) else {
        return false;
    };
    let Ok(bytes) =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
    else {
        return false;
    };
    serde_json::from_slice::<IssuerOnly>(&bytes)
        .ok()
        .and_then(|c| c.iss)
        .is_some_and(|iss| iss == "accounts.google.com")
}

/// Where the provider's quirks differ from a plain OpenID provider.
fn provider_quirks(provider: SocialProvider) -> ProviderQuirks {
    ProviderQuirks {
        // Apple's token endpoint only takes `client_secret_post`.
        secret_in_body: provider == SocialProvider::Apple,
        // Only the ID token is used.
        skip_userinfo: true,
    }
}

/// The provider as an `UpstreamOidc` for one client id. Discovery and the JWKS come from the
/// crate's per-issuer cache (an hour); the first call per issuer fetches them.
async fn provider_oidc(
    state: &AppState,
    provider: SocialProvider,
    client_id: &str,
    client_secret: Option<String>,
) -> Result<UpstreamOidc, SocialVerifyError> {
    let config = UpstreamConfig {
        id: provider.as_str().to_string(),
        issuer: state.config.social.issuer(provider),
        client_id: client_id.to_string(),
        client_secret,
        scopes: Vec::new(),
        use_pkce: false,
        endpoints: None,
        untrusted: false,
    };
    Ok(UpstreamOidc::discover(config)
        .await?
        .with_quirks(provider_quirks(provider)))
}

/// Verify a provider ID token from a native SDK and return the identity in it.
///
/// The crate checks the signature (RS256, by `kid`, with one key refresh on an unknown `kid`),
/// `iss`, `aud`, `exp` and, when `expected_nonce` is given, the nonce. The token's audience
/// must be one of the provider's configured client ids: each is tried in turn as the crate's
/// client id, and the first that accepts the token wins. `iat` is checked afterwards.
async fn verify_provider_id_token(
    state: &AppState,
    provider: SocialProvider,
    id_token: &str,
    expected_nonce: Option<&str>,
) -> Result<VerifiedIdentity, SocialVerifyError> {
    let audiences = provider_audiences(state, provider);
    if audiences.is_empty() {
        return Err(SocialVerifyError::NotConfigured);
    }
    let mut last = UpstreamError::IdToken("no configured client id accepted the token".into());
    for client_id in &audiences {
        let oidc = provider_oidc(state, provider, client_id, None).await?;
        match oidc.verify_native_id_token(id_token, expected_nonce).await {
            Ok(claims) => return identity_from_claims(provider, &claims),
            // The nonce is the same whichever client id is tried: no point going on.
            Err(e @ UpstreamError::NonceMismatch) => return Err(e.into()),
            Err(e) => last = e,
        }
    }
    Err(last.into())
}

/// Exchange a web-flow authorization `code` at the provider's token endpoint (through the
/// crate), verify the ID token it returns against the stored `nonce`, and return the identity.
async fn exchange_and_verify(
    state: &AppState,
    provider: SocialProvider,
    code: &str,
    redirect_uri: &str,
    nonce: &str,
) -> Result<VerifiedIdentity, SocialVerifyError> {
    let client_id = provider_web_client(state, provider).ok_or(SocialVerifyError::NotConfigured)?;
    let secret = match provider {
        SocialProvider::Google => env_var("GOOGLE_CLIENT_SECRET"),
        SocialProvider::Apple => apple_client_secret(&client_id),
    }
    .map_err(SocialVerifyError::Secret)?;
    let oidc = provider_oidc(state, provider, &client_id, Some(secret)).await?;
    let (claims, _) = oidc.exchange_code(code, None, redirect_uri, nonce).await?;
    identity_from_claims(provider, &claims)
}

/// The identity in verified claims, after the `iat` checks the crate does not make.
fn identity_from_claims(
    provider: SocialProvider,
    claims: &VerifiedClaims,
) -> Result<VerifiedIdentity, SocialVerifyError> {
    let age = Utc::now().timestamp() - claims.issue_time().timestamp();
    if age < -CLOCK_SKEW_SECS {
        return Err(SocialVerifyError::IssueTime("in the future"));
    }
    if age > MAX_TOKEN_AGE_SECS {
        return Err(SocialVerifyError::IssueTime("too old"));
    }

    let identity = UpstreamIdentity::from_claims(claims, None);
    if identity.subject.is_empty() {
        return Err(SocialVerifyError::NoSubject);
    }
    // `name`, else "given family" (what the old verifier did).
    let name = identity.name.or_else(|| {
        let given = claims
            .given_name()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str());
        let family = claims
            .family_name()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str());
        let joined = [given, family]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let joined = joined.trim().to_string();
        (!joined.is_empty()).then_some(joined)
    });
    tracing::info!(provider = %provider, "Social ID token verified");
    Ok(VerifiedIdentity {
        sub: identity.subject,
        email: identity.email,
        // Google sends a bool; Apple a string "true" (the crate reads both). Absent is false.
        email_verified: identity.email_verified.unwrap_or(false),
        name,
        avatar_url: identity.picture,
        raw: all_claims(claims),
    })
}

// ============================================================================
// Web redirect flow (website / clinic) — Phase C
// ============================================================================

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SocialAuthorizeQuery {
    /// Where to send the user back to after login (the calling app's callback).
    pub redirect_uri: String,
    /// The OAuth client_id of the calling app (e.g. "treato-website").
    pub client_id: String,
    /// `link` = attach provider to the authenticated user (requires Bearer token).
    #[serde(default)]
    pub mode: Option<String>,
}

/// GET /social/google/authorize — redirect the browser to Google.
///
/// # Errors
/// `400` `social_provider_not_configured` if Google has no web client id; `400` if
/// `client_id` is not a registered client or `redirect_uri` is not one of its URIs.
#[utoipa::path(
    get,
    path = "/social/google/authorize",
    tag = "Social sign-in",
    operation_id = "google_authorize",
    params(SocialAuthorizeQuery),
    responses(
        (status = 307, description = "Redirect to Google"),
        (status = 400, description = "`social_provider_not_configured`, an unknown client or a redirect_uri the client has not registered", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn google_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SocialAuthorizeQuery>,
) -> Result<Response, ApiError> {
    social_authorize(&state, &headers, SocialProvider::Google, q).await
}

/// GET /social/apple/authorize — redirect the browser to Apple.
///
/// # Errors
/// `400` `social_provider_not_configured` if Apple has no web client id; `400` if
/// `client_id` is not a registered client or `redirect_uri` is not one of its URIs.
#[utoipa::path(
    get,
    path = "/social/apple/authorize",
    tag = "Social sign-in",
    operation_id = "apple_authorize",
    params(SocialAuthorizeQuery),
    responses(
        (status = 307, description = "Redirect to Apple"),
        (status = 400, description = "`social_provider_not_configured`, an unknown client or a redirect_uri the client has not registered", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn apple_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SocialAuthorizeQuery>,
) -> Result<Response, ApiError> {
    social_authorize(&state, &headers, SocialProvider::Apple, q).await
}

/// The `client_id` and `redirect_uri` of a browser sign-in must name a registered client and
/// one of its redirect URIs, exactly (`sso::check_login_target`). Both are required here.
async fn check_return_target(
    state: &AppState,
    client_id: &str,
    redirect_uri: &str,
) -> Result<(), ApiError> {
    super::sso::check_login_target(state, Some(client_id), Some(redirect_uri)).await
}

async fn social_authorize(
    state: &AppState,
    headers: &HeaderMap,
    provider: SocialProvider,
    q: SocialAuthorizeQuery,
) -> Result<Response, ApiError> {
    super::sign_in_experience::require_method(
        state,
        super::sign_in_experience::Method::Social(provider.as_str()),
    )
    .await?;
    let client_id = provider_web_client(state, provider).ok_or_else(not_configured)?;
    // Where the browser comes back to: a registered client and one of its redirect URIs,
    // exactly, as for the SSO logins. Checked before any state is saved.
    check_return_target(state, &q.client_id, &q.redirect_uri).await?;

    let is_link = q.mode.as_deref() == Some("link");
    let mut oauth_params = serde_json::json!({
        "redirect_uri": q.redirect_uri,
        "client_id": q.client_id,
    });

    if is_link {
        let token = headers
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or(ApiError::unauthorized(
                "bearer_token_required_for_mode",
                "Bearer token required for mode=link",
            ))?;
        let claims = state
            .verify_bearer(token)
            .await
            .map_err(|_| ApiError::unauthorized("invalid_access_token", "Invalid access token"))?;
        // A session signed in through an organization's IdP cannot link a provider (§A.5).
        let (user, binding) = super::require_user_subject(state, &claims).await?;
        crate::sso_binding::refuse_if_bound(&binding)?;
        let user_id = user.id;
        oauth_params["mode"] = serde_json::json!("link");
        oauth_params["link_user_id"] = serde_json::json!(user_id.to_string());
    }

    let state_id = generate_token();
    let nonce = generate_token();

    let record = SocialLoginState {
        id: state_id.clone(),
        provider,
        oauth_params,
        nonce: Some(nonce.clone()),
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::minutes(10),
    };
    state.storage.social().save_state(&record).await?;

    let callback = format!(
        "{}/social/{}/callback",
        auth_base_url().trim_end_matches('/'),
        provider
    );

    let url = match provider {
        SocialProvider::Google => format!(
            "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&nonce={}&prompt=select_account",
            urlencoding::encode(&client_id),
            urlencoding::encode(&callback),
            urlencoding::encode("openid email profile"),
            state_id,
            nonce,
        ),
        SocialProvider::Apple => format!(
            "https://appleid.apple.com/auth/authorize?client_id={}&redirect_uri={}&response_type=code&response_mode=form_post&scope={}&state={}&nonce={}",
            urlencoding::encode(&client_id),
            urlencoding::encode(&callback),
            urlencoding::encode("name email"),
            state_id,
            nonce,
        ),
    };

    Ok(Redirect::temporary(&url).into_response())
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SocialCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// GET /social/google/callback
///
/// # Errors
/// `400`/`502` on invalid state, provider error, or token-exchange failure.
#[utoipa::path(
    get,
    path = "/social/google/callback",
    tag = "Social sign-in",
    operation_id = "google_callback",
    params(SocialCallbackQuery),
    responses(
        (status = 303, description = "Redirect to the client with a code, or back to it with an error"),
        (status = 400, description = "Invalid state or provider error", body = crate::openapi::ApiErrorPlain),
        (status = 502, description = "Token exchange with the provider failed", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn google_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SocialCallbackQuery>,
) -> Result<Response, ApiError> {
    social_callback(
        &state,
        &headers,
        SocialProvider::Google,
        q.code,
        q.state,
        q.error,
        None,
    )
    .await
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AppleCallbackForm {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Apple posts the user's name as a JSON string on the FIRST login only.
    #[serde(default)]
    pub user: Option<String>,
}

/// POST /social/apple/callback — Apple uses `response_mode=form_post`.
///
/// # Errors
/// `400`/`502` on invalid state, provider error, or token-exchange failure.
#[utoipa::path(
    post,
    path = "/social/apple/callback",
    tag = "Social sign-in",
    operation_id = "apple_callback",
    request_body(content = AppleCallbackForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Redirect to the client with a code, or back to it with an error"),
        (status = 400, description = "Invalid state or provider error", body = crate::openapi::ApiErrorPlain),
        (status = 502, description = "Token exchange with the provider failed", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn apple_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<AppleCallbackForm>,
) -> Result<Response, ApiError> {
    let name = form.user.as_deref().and_then(parse_apple_form_user);
    social_callback(
        &state,
        &headers,
        SocialProvider::Apple,
        form.code,
        form.state,
        form.error,
        name,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn social_callback(
    state: &AppState,
    headers: &HeaderMap,
    provider: SocialProvider,
    code: Option<String>,
    state_id: Option<String>,
    error: Option<String>,
    apple_name: Option<String>,
) -> Result<Response, ApiError> {
    if let Some(err) = error {
        tracing::warn!(provider = %provider, error = %err, "Social provider returned an error");
        return Err(ApiError::bad_request(
            "provider_error",
            format!("{} sign-in error", provider),
        ));
    }
    let code = code.ok_or(ApiError::bad_request(
        "missing_authorization_code",
        "Missing authorization code",
    ))?;
    let state_id = state_id.ok_or(ApiError::bad_request("missing_state", "Missing state"))?;

    // Consume the one-time CSRF state.
    let login_state = state
        .storage
        .social()
        .consume_state(&state_id)
        .await?
        .ok_or(ApiError::bad_request(
            "invalid_or_expired_state",
            "Invalid or expired state",
        ))?;
    if login_state.provider != provider {
        return Err(ApiError::bad_request(
            "state_provider_mismatch",
            "State/provider mismatch",
        ));
    }

    let redirect_uri = login_state
        .oauth_params
        .get("redirect_uri")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::bad_request(
            "state_missing_redirect_uri",
            "State missing redirect_uri",
        ))?
        .to_string();
    let client_id = login_state
        .oauth_params
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or("treato-web")
        .to_string();
    // The state may predate the check at the authorize step: look again before anything is
    // exchanged or any code is issued.
    check_return_target(state, &client_id, &redirect_uri).await?;

    // Exchange the code for an ID token at the provider's token endpoint and verify it (the
    // nonce against the stored state), both inside `UpstreamOidc`.
    let callback = format!(
        "{}/social/{}/callback",
        auth_base_url().trim_end_matches('/'),
        provider
    );
    // Every state the authorize step saves carries a nonce; one without is not ours.
    let nonce = login_state.nonce.as_deref().ok_or(ApiError::bad_request(
        "invalid_or_expired_state",
        "Invalid or expired state",
    ))?;
    let mut identity = exchange_and_verify(state, provider, &code, &callback, nonce)
        .await
        .map_err(|e| {
            tracing::warn!(provider = %provider, error = %e, "Social code exchange or ID token validation failed");
            match e {
                SocialVerifyError::NotConfigured => not_configured(),
                e if e.is_exchange() => {
                    ApiError::bad_gateway("token_exchange_failed", "Token exchange failed")
                }
                _ => ApiError::bad_request(
                    "id_token_validation_failed",
                    "ID token validation failed",
                ),
            }
        })?;

    if identity.name.is_none() {
        if let Some(n) = apple_name {
            identity.name = Some(n);
        }
    }

    // Authenticated link flow: attach to existing user, then redirect with status.
    if login_state
        .oauth_params
        .get("mode")
        .and_then(|v| v.as_str())
        == Some("link")
    {
        let link_user_id = login_state
            .oauth_params
            .get("link_user_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or(ApiError::bad_request(
                "link_state_missing_user",
                "Link state missing user",
            ))?;

        match complete_web_social_link(state, provider, &identity, link_user_id).await {
            Ok(email_updated) => {
                let sep = if redirect_uri.contains('?') { '&' } else { '?' };
                let url = format!(
                    "{}{}linked={}&email_updated={}",
                    redirect_uri,
                    sep,
                    provider.as_str(),
                    email_updated
                );
                // 303, not 307: Apple's callback is a POST (form_post). 307 would
                // re-POST to the BFF, which only accepts GET (HTTP 405).
                return Ok(Redirect::to(&url).into_response());
            }
            Err(err) => {
                let sep = if redirect_uri.contains('?') { '&' } else { '?' };
                let url = format!(
                    "{}{}error={}",
                    redirect_uri,
                    sep,
                    urlencoding::encode(err.message())
                );
                return Ok(Redirect::to(&url).into_response());
            }
        }
    }

    // Find or create the account (shared with the native flow).
    let (user, _is_new) = find_or_create_social_user(state, provider, &identity, headers)
        .await
        .map_err(api_error)?;

    // Issue a one-time auth code + redirect back to the client (no tokens in
    // the URL — the client exchanges the code via POST /token, like SSO).
    complete_social_web_login(state, &user, &redirect_uri, &client_id, headers, None).await
}

/// Link provider identity to `user_id` using the same rules as `POST /social/link`.
async fn complete_web_social_link(
    state: &AppState,
    provider: SocialProvider,
    identity: &VerifiedIdentity,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    match state
        .storage
        .social()
        .get_by_provider_sub(provider, &identity.sub)
        .await
    {
        Ok(Some(existing)) if existing.user_id != user_id => {
            return Err(ApiError::conflict(
                "this_social_account_is_already",
                "This social account is already linked to another user",
            ));
        }
        Ok(Some(existing)) => {
            let _ = state
                .storage
                .social()
                .touch_profile(
                    existing.id,
                    identity.email.as_deref(),
                    identity.name.as_deref(),
                    identity.avatar_url.as_deref(),
                )
                .await;
            return apply_social_email_rules(state, user_id, identity)
                .await
                .map_err(api_error);
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!("social account lookup failed: {}", e);
            return Err(ApiError::internal());
        }
    }

    let existing_for_user = state
        .storage
        .social()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list social accounts: {}", e);
            ApiError::internal()
        })?;
    if existing_for_user.iter().any(|a| a.provider == provider) {
        return Err(ApiError::conflict(
            "provider_already_linked",
            format!(
                "{} is already linked. Unlink it before linking a different account.",
                provider
            ),
        ));
    }

    link_account(state, provider, identity, user_id)
        .await
        .map_err(api_error)?;
    apply_social_email_rules(state, user_id, identity)
        .await
        .map_err(api_error)
}

/// Issue a one-time authorization code for `user` and redirect the browser back to the
/// calling app. `downstream_state` is the app's own `state`, echoed back when it sent one.
/// `headers` are the callback request's, for the adaptive rules (the client address).
pub(crate) async fn complete_social_web_login(
    state: &AppState,
    user: &User,
    redirect_uri: &str,
    client_id: &str,
    headers: &HeaderMap,
    downstream_state: Option<&str>,
) -> Result<Response, ApiError> {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };

    // An organization that requires its own SSO does not accept a Google, Apple or upstream
    // sign-in for its domain. No page here can show it, so the browser goes back with the OIDC
    // `access_denied` error.
    match require_org_sign_in(state, user, SignInMethod::Social).await {
        Ok(()) => {}
        Err(SignInError::OrgPolicy(refusal)) => {
            let mut url = format!(
                "{redirect_uri}{sep}error=access_denied&error_description={}",
                urlencoding::encode(refusal.error)
            );
            if let Some(s) = downstream_state {
                url.push_str("&state=");
                url.push_str(&urlencoding::encode(s));
            }
            tracing::info!(user_id = %user.id, "Social web login refused by organization policy");
            return Ok(Redirect::to(&url).into_response());
        }
        Err(SignInError::Plain(status, body) | SignInError::RetryAfter(status, body, _)) => {
            return Err(ApiError::new(status, "org_policy_unavailable", body.error));
        }
        // Only `/otp/verify` answers this; the organization check never does.
        Err(SignInError::ClaimRequired(_)) => return Err(ApiError::internal()),
    }

    // No page on this path can ask for a second factor. An account that owes one goes back
    // with the OIDC `interaction_required` error and signs in with a code or a password, which
    // then ask for it.
    let owes = super::mfa_policy::owes_second_factor(
        state,
        user,
        &super::adaptive_mfa::SignInContext::from_headers(
            headers,
            treato_common::amr::method::FEDERATED,
        ),
    )
    .await?;
    if owes.owed {
        let mut url = format!(
            "{redirect_uri}{sep}error=interaction_required&error_description={}",
            urlencoding::encode(
                "This account needs its authenticator code. Sign in with a code or your password."
            )
        );
        if let Some(s) = downstream_state {
            url.push_str("&state=");
            url.push_str(&urlencoding::encode(s));
        }
        tracing::info!(
            user_id = %user.id,
            adaptive_reason = owes.adaptive.map(super::adaptive_mfa::AdaptiveReason::as_str),
            "Social web login needs a second factor; sent back"
        );
        return Ok(Redirect::to(&url).into_response());
    }

    let code = generate_token();
    let now = Utc::now();
    let auth_code = treato_common::AuthorizationCode {
        code: code.clone(),
        client_id: client_id.to_string(),
        user_id: user.id,
        redirect_uri: redirect_uri.to_string(),
        scopes: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
            "offline_access".to_string(),
        ],
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        created_at: now,
        expires_at: now + Duration::seconds(120),
        used: false,
        authentication_method: None,
        assurance_level: None,
        security_transaction_id: None,
        // Minted straight from the provider callback, with no session: no assurance recorded,
        // as the social sign-in's own tokens record none.
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    };
    state.storage.codes().create(&auth_code).await?;

    let mut url = format!("{}{}code={}", redirect_uri, sep, code);
    if let Some(s) = downstream_state {
        url.push_str("&state=");
        url.push_str(&urlencoding::encode(s));
    }
    tracing::info!(
        user_id = %user.id,
        adaptive_reason = owes.adaptive.map(super::adaptive_mfa::AdaptiveReason::as_str),
        "Social web login complete — redirecting with auth code"
    );
    // No step can be shown here and no new-sign-in e-mail is sent: a flag is the alert, e-mail
    // included.
    if let Some(reason) = owes.adaptive {
        super::adaptive_mfa::raise_unchallenged(state, user.id, reason, true).await;
    }
    // 303 See Other so a form_post (Apple) becomes a GET on the BFF callback.
    Ok(Redirect::to(&url).into_response())
}

/// Build Apple's `client_secret` — an ES256 JWT signed with the `.p8` key.
fn apple_client_secret(client_id: &str) -> Result<String, String> {
    let team_id = env_var("APPLE_TEAM_ID")?;
    let key_id = env_var("APPLE_KEY_ID")?;
    // Env may store the PEM with literal "\n" — normalize to real newlines.
    let private_key_pem = env_var("APPLE_PRIVATE_KEY")?.replace("\\n", "\n");

    let key = jsonwebtoken::EncodingKey::from_ec_pem(private_key_pem.as_bytes())
        .map_err(|e| format!("invalid Apple private key: {}", e))?;

    let now = Utc::now();
    let claims = serde_json::json!({
        "iss": team_id,
        "iat": now.timestamp(),
        "exp": (now + Duration::minutes(5)).timestamp(),
        "aud": "https://appleid.apple.com",
        "sub": client_id,
    });

    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(key_id);
    jsonwebtoken::encode(&header, &claims, &key)
        .map_err(|e| format!("failed to sign Apple client secret: {}", e))
}

// ============================================================================
// Helpers
// ============================================================================

/// Fold the native flow's `(status, {"error"})` helper errors into `ApiError`
/// for the web redirect flow. 500s are redacted again by `ApiError`.
fn api_error((status, body): (StatusCode, Json<ErrorResponse>)) -> ApiError {
    ApiError::new(status, "social_error", body.0.error)
}

fn bad_request(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

/// 409 for an account that already has an identity for `provider`.
fn provider_already_linked(provider: SocialProvider) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::CONFLICT,
        Json(ErrorResponse {
            error: format!(
                "{} is already linked. Unlink it before linking a different account.",
                provider
            ),
        }),
    )
}

fn internal(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

/// Read a required env var, erroring if unset/empty.
fn env_var(key: &str) -> Result<String, String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{} is not configured", key))
}

/// The public base URL of this auth service (used to build provider callbacks).
/// Reads `JWT_ISSUER` (prod: `https://auth.treatoapp.com`, dev: localhost).
fn auth_base_url() -> String {
    std::env::var("JWT_ISSUER")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://auth.treatoapp.com".to_string())
}

/// Parse Apple's `user` form field (JSON, first login only) into a display name.
fn parse_apple_form_user(raw: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let name = v.get("name")?;
    let first = name.get("firstName").and_then(|x| x.as_str());
    let last = name.get("lastName").and_then(|x| x.as_str());
    let full = [first, last]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let full = full.trim().to_string();
    if full.is_empty() {
        None
    } else {
        Some(full)
    }
}

/// Generate a random URL-safe token (CSRF state / nonce / auth code).
fn generate_token() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

// ============================================================================
// Authenticated: list / link / unlink
// ============================================================================

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SocialAccountResponse {
    pub provider: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub linked_at: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SocialAccountsListResponse {
    pub accounts: Vec<SocialAccountResponse>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SocialLinkResponse {
    pub linked: bool,
    pub provider: String,
    pub email_updated: bool,
}

/// GET /social/accounts — list linked social providers for the current user.
#[utoipa::path(
    get,
    path = "/social/accounts",
    tag = "Social sign-in",
    operation_id = "list_social_accounts",
    responses(
        (status = 200, description = "Success", body = SocialAccountsListResponse),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn list_social_accounts(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<SocialAccountsListResponse>, (StatusCode, Json<ErrorResponse>)> {
    let accounts = state
        .storage
        .social()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list social accounts: {}", e);
            internal("Internal error")
        })?;

    Ok(Json(SocialAccountsListResponse {
        accounts: accounts
            .into_iter()
            .map(|a| SocialAccountResponse {
                provider: a.provider.as_str().to_string(),
                email: a.email,
                name: a.name,
                avatar_url: a.avatar_url,
                linked_at: a.created_at.to_rfc3339(),
            })
            .collect(),
    }))
}

/// POST /social/link — link a Google/Apple identity to the authenticated user.
///
/// Body matches [`SocialTokenRequest`] (`provider`, `id_token`, optional `nonce`/`user`).
/// Applies email-adoption rules without overwriting a different verified email.
#[utoipa::path(
    post,
    path = "/social/link",
    tag = "Social sign-in",
    operation_id = "link_social_account",
    request_body = SocialTokenRequest,
    responses(
        (status = 200, description = "Success", body = SocialLinkResponse),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn link_social_account(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<SocialTokenRequest>,
) -> Result<Json<SocialLinkResponse>, (StatusCode, Json<ErrorResponse>)> {
    let provider: SocialProvider = req
        .provider
        .parse()
        .map_err(|()| bad_request("Unsupported provider (expected 'google' or 'apple')"))?;

    let mut identity =
        verify_provider_id_token(&state, provider, &req.id_token, req.nonce.as_deref())
            .await
            .map_err(|e| native_verify_error(provider, &e, &req.id_token))?;

    // Apple name side-channel (first auth only).
    if identity.name.is_none() {
        if let Some(u) = &req.user {
            if let Some(n) = &u.name {
                let full = [n.first_name.as_deref(), n.last_name.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                let full = full.trim().to_string();
                if !full.is_empty() {
                    identity.name = Some(full);
                }
            }
        }
    }

    // 409 if (provider, sub) already linked to another user.
    match state
        .storage
        .social()
        .get_by_provider_sub(provider, &identity.sub)
        .await
    {
        Ok(Some(existing)) if existing.user_id != user_id => {
            return Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "This social account is already linked to another user".to_string(),
                }),
            ));
        }
        Ok(Some(existing)) => {
            // Idempotent — already linked to this user.
            let _ = state
                .storage
                .social()
                .touch_profile(
                    existing.id,
                    identity.email.as_deref(),
                    identity.name.as_deref(),
                    identity.avatar_url.as_deref(),
                )
                .await;
            let email_updated = apply_social_email_rules(&state, user_id, &identity).await?;
            return Ok(Json(SocialLinkResponse {
                linked: true,
                provider: provider.as_str().to_string(),
                email_updated,
            }));
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!("social account lookup failed: {}", e);
            return Err(internal("Internal error"));
        }
    }

    // Refuse linking a second identity for the same provider (unlink first).
    let existing_for_user = state
        .storage
        .social()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list social accounts: {}", e);
            internal("Internal error")
        })?;
    if existing_for_user.iter().any(|a| a.provider == provider) {
        return Err(provider_already_linked(provider));
    }

    link_account(&state, provider, &identity, user_id).await?;
    let email_updated = apply_social_email_rules(&state, user_id, &identity).await?;

    tracing::info!(user_id = %user_id, provider = %provider, "Social account linked");

    Ok(Json(SocialLinkResponse {
        linked: true,
        provider: provider.as_str().to_string(),
        email_updated,
    }))
}

/// DELETE /social/accounts/:provider — unlink a social provider.
///
/// Refuses if it would leave the user with zero sign-in methods.
#[utoipa::path(
    delete,
    path = "/social/accounts/{provider}",
    tag = "Social sign-in",
    operation_id = "unlink_social_account",
    params(("provider" = String, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn unlink_social_account(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(provider_str): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let provider: SocialProvider = provider_str
        .parse()
        .map_err(|()| bad_request("Unsupported provider (expected 'google' or 'apple')"))?;

    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            internal("Internal error")
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "User not found".to_string(),
                }),
            )
        })?;

    let accounts = state
        .storage
        .social()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list social accounts: {}", e);
            internal("Internal error")
        })?;

    if !accounts.iter().any(|a| a.provider == provider) {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("{} is not linked to this account", provider),
            }),
        ));
    }

    let remaining_social = accounts.iter().filter(|a| a.provider != provider).count();
    if !has_login_method_after_unlink(&user, remaining_social) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Cannot unlink the only sign-in method. Add a phone, password, passkey, or another social account first.".to_string(),
            }),
        ));
    }

    let deleted = state
        .storage
        .social()
        .delete(user_id, provider)
        .await
        .map_err(|e| {
            tracing::error!("Failed to unlink social account: {}", e);
            internal("Internal error")
        })?;

    if !deleted {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("{} is not linked to this account", provider),
            }),
        ));
    }

    tracing::info!(user_id = %user_id, provider = %provider, "Social account unlinked");
    Ok(StatusCode::NO_CONTENT)
}

/// Email adoption rules when linking a social identity to an existing user.
/// Never overwrites a different verified email.
async fn apply_social_email_rules(
    state: &AppState,
    user_id: Uuid,
    identity: &VerifiedIdentity,
) -> Result<bool, (StatusCode, Json<ErrorResponse>)> {
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            internal("Internal error")
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "User not found".to_string(),
                }),
            )
        })?;

    // Verified real email — never change.
    if !user.is_phone_only() && !user.email.is_empty() && user.email_verified {
        return Ok(false);
    }

    let Some(provider_email) = identity
        .email
        .as_deref()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
    else {
        return Ok(false);
    };

    if !identity.email_verified {
        return Ok(false);
    }

    let mut changed = false;

    if user.is_phone_only() || user.email.is_empty() {
        // Adopt provider email for phone-only / empty-email users.
        if let Ok(Some(other)) = state.storage.users().get_by_email(&provider_email).await {
            if other.id != user_id {
                return Err((
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: "Provider email is already used by another account".to_string(),
                    }),
                ));
            }
        }
        user.email = provider_email;
        user.email_verified = true;
        changed = true;
    } else if user.email.eq_ignore_ascii_case(&provider_email) && !user.email_verified {
        // Same email, currently unverified → mark verified.
        user.email_verified = true;
        changed = true;
    }
    // else: different unverified email → link only

    if changed {
        user.updated_at = Utc::now();
        state.storage.users().update(&user).await.map_err(|e| {
            tracing::error!("Failed to update user email from social link: {}", e);
            internal("Internal error")
        })?;
    }

    Ok(changed)
}

/// True if the user would still have at least one sign-in method after unlink.
fn has_login_method_after_unlink(user: &User, remaining_social: usize) -> bool {
    if user.has_password() {
        return true;
    }
    if user.phone.as_ref().map(|p| !p.is_empty()).unwrap_or(false) {
        return true;
    }
    if !user.webauthn_credentials.is_empty() {
        return true;
    }
    if remaining_social > 0 {
        return true;
    }
    // Real verified email can sign in via email OTP.
    if !user.is_phone_only() && user.email_verified && !user.email.is_empty() {
        return true;
    }
    false
}
