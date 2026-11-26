//! IdP re-authentication for the org-scoped step-ups of an SSO-bound session (enterprise SSO
//! design §A.5 part 4, commit A13a).
//!
//! A session bound to organization O may do what O's own IdP vouches for in O: the org-scoped
//! step-ups a relying party spends (`emergency_access`, `billing_cancel`, `billing_refund`). It
//! gets the proof either from an anchored passkey or authenticator app (`complete_step_up`), or
//! by signing in at the IdP again:
//!
//! 1. `POST /sso/reauth/start {purpose, return_to}`: a bound session, an org-scoped purpose, a
//!    same-origin path. A login state with the session id and the purpose is saved, and the
//!    answer is `{redirect}` to the IdP with `ForceAuthn="true"` (SAML) or `prompt=login` and
//!    `max_age=300` (OIDC), plus the binding cookie. At most 10 starts per session per hour.
//! 2. The IdP answers at the ACS or callback, which verify the response as for a sign-in and
//!    then ([`finish`]) require the same IdP key and subject as the session's link, and a fresh
//!    authentication: SAML `AuthnInstant`, or the OIDC `auth_time` claim (required, because
//!    `max_age` was sent), no older than 5 minutes. An IdP that ignores the request and answers
//!    from an old session is `idp_reauth_not_fresh`. No session is created. The answer is
//!    `303 <return_to>#reauth=<claim>` (or `#reauth_error=<code>`).
//! 3. `POST /account/step-up/reauth/claim {claim}` from the same session spends the claim and
//!    mints the proof: method `idp_reauth`, `sso_org_id = O`. The claim is single use, bound to
//!    the user and the session, and lives two minutes. The proof is minted here, not at the
//!    callback, so no proof secret is ever stored.
//!
//! IdP re-authentication never mints `sso_session_widen` (the IdP cannot vouch for the person
//! outside its organization) and nothing person-scoped.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use treato_auth_core::Claims;
use treato_common::{Organization, SsoLoginState};
use treato_storage::NewStepUpProof;

use super::security_alert::{self, Alert, AlertKind};
use super::sso::{generate_token, normalize_email, require_enabled, Start};
use super::sso_flow::{handoff_hash, LinkKey};
use crate::error::ApiError;
use crate::sso_binding::{org_bound, SessionBinding};
use crate::AppState;

/// The step-up purposes the IdP may vouch for: what a person does for the organization they sign
/// in to.
pub const IDP_REAUTH_PURPOSES: &[&str] = &["emergency_access", "billing_cancel", "billing_refund"];
/// How old the IdP's authentication may be (SAML `AuthnInstant`, OIDC `auth_time`), and the
/// `max_age` sent.
pub const MAX_AUTH_AGE_SECS: i64 = 300;
/// A clock a little ahead of ours is not an authentication from the future.
const CLOCK_SKEW_SECS: i64 = 60;
/// Re-authentications one session may start per hour.
const STARTS_PER_HOUR: u64 = 10;
/// How long a claim lives.
const CLAIM_TTL_SECS: u64 = 120;
const CLAIM_PREFIX: &str = "sso_reauth_claim:";
const MAX_RETURN_TO: usize = 512;
const MAX_CLAIM_LEN: usize = 128;

/// The method a proof minted by IdP re-authentication records.
pub const METHOD_IDP_REAUTH: &str = "idp_reauth";

/// The public code of a re-authentication the IdP did not make fresh (shown on the return page).
pub const NOT_FRESH: &str = "idp_reauth_not_fresh";

/// What a login state started for a re-authentication carries to the callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReauthState {
    pub session_id: Uuid,
    pub purpose: String,
    /// A same-origin path: where the browser lands with the claim.
    pub return_to: String,
}

impl ReauthState {
    /// The re-authentication a login state was started for, if it was.
    pub fn of(state: &SsoLoginState) -> Option<Self> {
        Some(Self {
            session_id: state.reauth_session_id?,
            purpose: state.reauth_purpose.clone()?,
            return_to: state.redirect_uri.clone()?,
        })
    }
}

/// A same-origin path: starts with one `/`, no scheme, no second slash, no backslash, no
/// fragment, no control character or whitespace, at most 512 bytes.
pub fn valid_return_to(path: &str) -> bool {
    path.len() <= MAX_RETURN_TO
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['\\', '#'])
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[derive(Debug, Deserialize)]
pub struct ReauthStartRequest {
    pub purpose: String,
    pub return_to: String,
}

/// `POST /sso/reauth/start`.
pub async fn reauth_start(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    Extension(binding): Extension<SessionBinding>,
    Json(req): Json<ReauthStartRequest>,
) -> Result<Response, ApiError> {
    let Some(org_id) = binding.sso_org_id else {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "not_an_sso_session",
            "Only a session signed in through your organization re-authenticates there.",
        ));
    };
    // A person-scoped purpose, and widening, are never vouched for by the IdP.
    if !IDP_REAUTH_PURPOSES.contains(&req.purpose.as_str()) {
        return Err(org_bound());
    }
    if !valid_return_to(&req.return_to) {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_return_to",
            "return_to must be a path on this site.",
        ));
    }
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| ApiError::unauthorized("session_required", "Sign in again to continue."))?;
    require_enabled(&state)?;

    // Ten starts per session per hour (fixed window); a cache that cannot count refuses.
    let window = Utc::now().timestamp() / 3600;
    let starts = state
        .cache
        .incr_with_ttl(&format!("sso_reauth_start:{session_id}:{window}"), 7200)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "Sign-in is temporarily unavailable",
            )
        })?;
    if starts > STARTS_PER_HOUR {
        return Err(ApiError::coded(
            StatusCode::TOO_MANY_REQUESTS,
            "reauth_rate_limited",
            "Too many re-authentications. Try again later.",
        ));
    }

    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| ApiError::not_found("organization_not_found", "Organization not found"))?;
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user_not_found", "User not found"))?;
    let start = Start {
        flow_id: None,
        login_hint: normalize_email(&user.email),
        reauth: Some(ReauthState {
            session_id,
            purpose: req.purpose,
            return_to: req.return_to,
        }),
        test: None,
    };
    let started = super::sso::begin_in_org(&state, org, start)
        .await
        .map_err(ApiError::into_coded)?;
    super::sso::started_response(started)
}

/// What the callbacks hand [`finish`] besides the organization and the state: how the IdP
/// answered. `authenticated_at` is when the person last authenticated at the IdP: SAML
/// `AuthnInstant`, OIDC `auth_time`.
pub(super) struct IdpAnswer<'a> {
    /// `saml` or `oidc`, for the audit event of a refusal.
    pub method: &'static str,
    pub key: &'a LinkKey,
    pub authenticated_at: Option<DateTime<Utc>>,
}

/// The answer of a re-authentication that failed after the state was read: the return page,
/// with the public code in the fragment.
fn error_redirect(return_to: &str, code: &str) -> Response {
    Redirect::to(&format!("{return_to}#reauth_error={code}")).into_response()
}

/// What a refusal of a re-authentication needs: the audit event and the return page.
struct Refusing<'a> {
    state: &'a AppState,
    headers: &'a HeaderMap,
    org_id: Uuid,
    method: &'static str,
    return_to: &'a str,
}

impl Refusing<'_> {
    /// Audit the refusal (`Interaction.SignIn.Submit` with the reason: no address, no token) and
    /// send the browser back with the public `code`.
    async fn refuse(&self, reason: &'static str, code: &'static str) -> Result<Response, ApiError> {
        let _ = super::sso::reject(
            self.state,
            self.headers,
            self.org_id,
            self.method,
            reason,
            None,
            ApiError::forbidden(code, "Re-authentication refused"),
        )
        .await;
        Ok(error_redirect(self.return_to, code))
    }
}

/// Whether `authenticated_at` is a fresh authentication: at most [`MAX_AUTH_AGE_SECS`] old and
/// not from the future. `None` (the IdP did not say) is not fresh.
pub fn is_fresh(authenticated_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    authenticated_at.is_some_and(|at| {
        let age = (now - at).num_seconds();
        (-CLOCK_SKEW_SECS..=MAX_AUTH_AGE_SECS).contains(&age)
    })
}

/// The IdP answered a re-authentication: check it and hand the browser a claim. Always `Ok`:
/// a refusal is a redirect to the return page, which shows the code. The checks, in order: the
/// session is still live and still bound to this organization, the IdP key and subject are the
/// ones the session's account is linked under, and the authentication is fresh.
pub(super) async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    reauth: &ReauthState,
    answer: IdpAnswer<'_>,
) -> Result<Response, ApiError> {
    let refusing = Refusing {
        state,
        headers,
        org_id: org.id,
        method: answer.method,
        return_to: &reauth.return_to,
    };

    let session = state.storage.sessions().get(reauth.session_id).await?;
    let Some(session) =
        session.filter(|s| !s.is_revoked && !s.is_expired() && s.sso_org_id == Some(org.id))
    else {
        return refusing.refuse("reauth_session_gone", "sso_failed").await;
    };
    let linked = state
        .storage
        .sso_links()
        .get(org.id, &answer.key.idp_key, &answer.key.subject)
        .await?;
    if linked.is_none_or(|link| link.user_id != session.user_id) {
        return refusing
            .refuse("reauth_subject_mismatch", "sso_failed")
            .await;
    }
    if !is_fresh(answer.authenticated_at, Utc::now()) {
        return refusing.refuse("reauth_not_fresh", NOT_FRESH).await;
    }

    let claim = generate_token();
    let stored = json!({
        "user_id": session.user_id,
        "session_id": session.id,
        "organization_id": org.id,
        "purpose": reauth.purpose,
    });
    state
        .storage
        .sessions()
        .store_temp(
            &format!("{CLAIM_PREFIX}{}", handoff_hash(&claim)),
            &stored.to_string(),
            CLAIM_TTL_SECS,
        )
        .await?;
    Ok(Redirect::to(&format!("{}#reauth={claim}", reauth.return_to)).into_response())
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ClaimRequest {
    pub claim: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClaimResponse {
    pub proof: String,
    pub purpose: String,
    pub expires_in: i64,
}

fn invalid_claim() -> ApiError {
    ApiError::coded(
        StatusCode::BAD_REQUEST,
        "invalid_claim",
        "This confirmation is no longer valid. Start again.",
    )
}

/// `POST /account/step-up/reauth/claim {claim}`: the same session that started the
/// re-authentication spends the claim and gets the proof.
#[utoipa::path(
    post,
    path = "/account/step-up/reauth/claim",
    tag = "Step-up",
    operation_id = "reauth_claim",
    request_body = ClaimRequest,
    responses(
        (status = 200, description = "Success", body = ClaimResponse),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn reauth_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    Extension(binding): Extension<SessionBinding>,
    Json(req): Json<ClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    if req.claim.is_empty() || req.claim.len() > MAX_CLAIM_LEN {
        return Err(invalid_claim());
    }
    // One read, one delete: spent even when it is the wrong session's.
    let stored = state
        .storage
        .sessions()
        .consume_temp(&format!("{CLAIM_PREFIX}{}", handoff_hash(&req.claim)))
        .await?
        .ok_or_else(invalid_claim)?;
    let stored: serde_json::Value =
        serde_json::from_str(&stored).map_err(ApiError::internal_from)?;
    let field = |name: &str| stored.get(name).and_then(serde_json::Value::as_str);
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok());
    let (Some(claim_user), Some(claim_session), Some(org_id), Some(purpose)) = (
        field("user_id").and_then(|v| Uuid::parse_str(v).ok()),
        field("session_id").and_then(|v| Uuid::parse_str(v).ok()),
        field("organization_id").and_then(|v| Uuid::parse_str(v).ok()),
        field("purpose"),
    ) else {
        return Err(invalid_claim());
    };
    if claim_user != user_id
        || Some(claim_session) != session_id
        || binding.sso_org_id != Some(org_id)
        || !IDP_REAUTH_PURPOSES.contains(&purpose)
    {
        return Err(invalid_claim());
    }

    let proof = super::coded_error::opaque("spt_");
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof_with(&NewStepUpProof {
            token_hash: &treato_auth_core::JwtService::hash_refresh_token(&proof),
            user_id,
            session_id: claim_session,
            purpose,
            expires_at: Utc::now() + Duration::seconds(super::step_up::PROOF_TTL_SECS),
            method: Some(METHOD_IDP_REAUTH),
            sso_org_id: Some(org_id),
            anchor_org_id: None,
        })
        .await
        .map_err(ApiError::internal_from)?;
    tracing::info!(user_id = %user_id, purpose, "step-up proof issued by IdP re-authentication");
    if let Some(org) = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
    {
        security_alert::raise(
            &state,
            &headers,
            Alert {
                kind: AlertKind::ReauthStepUp,
                scope: security_alert::Scope::Org(&org),
                user_id: Some(user_id),
                method: Some(METHOD_IDP_REAUTH),
                email: true,
                extra: Some(json!({ "purpose": purpose })),
                actor: None,
            },
        )
        .await;
    }
    Ok(Json(ClaimResponse {
        proof,
        purpose: purpose.to_string(),
        expires_in: super::step_up::PROOF_TTL_SECS,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_is_a_path_on_this_site() {
        for ok in ["/", "/records/42", "/a?b=c&d=e", "/a/b-c_d.e"] {
            assert!(valid_return_to(ok), "{ok}");
        }
        for bad in [
            "",
            "records",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example/",
            "/a#frag",
            "/a b",
            "/a\nb",
            "/a\u{7f}",
            &format!("/{}", "a".repeat(600)),
        ] {
            assert!(!valid_return_to(bad), "{bad:?}");
        }
    }

    #[test]
    fn only_a_fresh_authentication_counts() {
        let now = Utc::now();
        assert!(is_fresh(Some(now), now));
        assert!(is_fresh(Some(now - Duration::seconds(299)), now));
        assert!(is_fresh(Some(now - Duration::seconds(300)), now));
        assert!(!is_fresh(Some(now - Duration::seconds(301)), now));
        assert!(!is_fresh(Some(now - Duration::hours(8)), now));
        assert!(!is_fresh(None, now));
        // A clock a little ahead is allowed; an authentication from the future is not.
        assert!(is_fresh(Some(now + Duration::seconds(30)), now));
        assert!(!is_fresh(Some(now + Duration::minutes(10)), now));
    }

    #[test]
    fn the_idp_never_vouches_for_person_scoped_purposes_or_widening() {
        for never in [
            "password_change",
            "email_change",
            "phone_change",
            "passkey_change",
            "mfa_change",
            "account_delete",
            "org_records_export",
            "revoke_other_sessions",
            "factor_enrol",
            "sso_session_widen",
            "sso_link_allow",
            "sso_link_remove",
            "console_user_delete",
        ] {
            assert!(!IDP_REAUTH_PURPOSES.contains(&never), "{never}");
        }
        for purpose in IDP_REAUTH_PURPOSES {
            assert!(treato_common::step_up::valid_step_up_purpose(purpose));
        }
    }
}
