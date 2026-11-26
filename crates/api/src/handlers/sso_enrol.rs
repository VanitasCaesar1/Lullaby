//! The enrolment-only token for a stranded phone-code user (enterprise SSO design §A.13,
//! commit A14).
//!
//! When a phone-code sign-in is refused with `sso_required`, the account has no passkey and no
//! authenticator app, and the phone that received the code *anchors* for the governing
//! organization (§A.9 rule 4), the refusal adds `"enroll_token": "sso_enroll:<43 base64url>"`.
//! With it the person can enrol a first passkey or authenticator app, and nothing else:
//!
//! - It lives in `temp_data` for 10 minutes, under the hash of the token (a database reader
//!   cannot use it), and is not a JWT.
//! - `auth_middleware` accepts it as a bearer only on the four enrolment routes
//!   (`mfa_policy::is_enrollment_route`), where it becomes an [`EnrolmentScope`] next to the
//!   user id. On every other route it is an invalid token (`401`).
//! - `/2fa/totp/setup` and `/2fa/passkey/register/start` only read the scope. `/2fa/totp/enable`
//!   and `/2fa/passkey/register/finish` spend it ([`spend`], one atomic `DELETE ... RETURNING`)
//!   after their own checks and before the factor is written, so of two concurrent finishes one
//!   wins, and a typo in a code does not burn the token.
//! - The factor it enrols records `enrolled_via_enrol_token = true` and the phone as
//!   `enrolled_via_factor`, which is what makes it anchored (§A.9 rule 3).
//! - It never yields an access token, and no SMS is sent to issue it.
//!
//! **Choice where the design is silent:** the token is issued only when the account has *no*
//! passkey and *no* authenticator app (the design says: no *anchored* one). An account with a
//! factor already needs a `factor_enrol` proof for another (`passkey::require_enrol_proof`), and a
//! token must not let a stolen phone number bypass a factor the account holds.

use lullaby_common::factor::FactorRef;
use lullaby_common::User;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::factor_anchor::{is_anchored_for_org, phone_factor_ref, FactorId};
use crate::error::ApiError;
use crate::AppState;

/// What every token starts with.
pub(crate) const TOKEN_PREFIX: &str = "sso_enroll:";
/// The characters after the prefix: 32 random bytes in base64url without padding.
const SECRET_LEN: usize = 43;
const TTL_SECS: u64 = 600;
/// The `temp_data` key prefix of a stored scope.
const KEY_PREFIX: &str = "sso_enroll_scope:";

/// What an enrolment-only token allows: the user, and the phone that signed them in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnrolmentScope {
    pub user_id: Uuid,
    /// The [`FactorRef`] of the phone, `phone:<credential id>`.
    pub first_factor: String,
    /// The `temp_data` key [`spend`] deletes.
    key: String,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    user_id: Uuid,
    first_factor: String,
}

fn key_of(token: &str) -> String {
    format!(
        "{KEY_PREFIX}{}",
        hex::encode(Sha256::digest(token.as_bytes()))
    )
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "{TOKEN_PREFIX}{}",
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
    )
}

/// Whether `token` has the shape of an enrolment-only token (no lookup).
pub(crate) fn is_token(token: &str) -> bool {
    token
        .strip_prefix(TOKEN_PREFIX)
        .is_some_and(|secret| secret.len() == SECRET_LEN)
}

/// The token for the phone-code sign-in of `user` with `phone`, when one may be issued: the
/// account has no passkey and no authenticator app, and the phone that received the code is
/// anchored for organization `org_id`. `None` for everything else, including a failed read (the
/// refusal then stands without a token).
pub(crate) async fn issue(
    state: &AppState,
    user: &User,
    org_id: Uuid,
    phone: &str,
) -> Option<String> {
    if user.has_passkeys() || user.has_totp() {
        return None;
    }
    let Some(FactorRef::Phone(credential_id)) = phone_factor_ref(state, phone, user.id).await
    else {
        return None;
    };
    match is_anchored_for_org(state, user.id, org_id, FactorId::Phone(credential_id)).await {
        Ok(true) => {}
        Ok(false) => return None,
        Err(e) => {
            tracing::error!(user_id = %user.id, error = ?e, "Could not check the phone for an enrolment token");
            return None;
        }
    }
    let token = new_token();
    let stored = Stored {
        user_id: user.id,
        first_factor: FactorRef::Phone(credential_id).to_string(),
    };
    let value = serde_json::to_string(&stored).ok()?;
    if let Err(e) = state
        .storage
        .sessions()
        .store_temp(&key_of(&token), &value, TTL_SECS)
        .await
    {
        tracing::error!(user_id = %user.id, error = %e, "Could not store an enrolment token");
        return None;
    }
    tracing::info!(user_id = %user.id, org_id = %org_id, "Enrolment-only token issued");
    Some(token)
}

/// The scope of a live token for the route that enrols `factor` (`totp` or `webauthn`), or
/// `None` when it is not one: unknown, spent, expired, or the factor is switched off in the
/// sign-in experience. Does not spend it.
pub(crate) async fn resolve(
    state: &AppState,
    token: &str,
    factor: &str,
) -> Result<Option<EnrolmentScope>, ApiError> {
    if !is_token(token) {
        return Ok(None);
    }
    let key = key_of(token);
    let Some(value) = state
        .storage
        .sessions()
        .get_temp(&key)
        .await
        .map_err(ApiError::internal_from)?
    else {
        return Ok(None);
    };
    let Ok(stored) = serde_json::from_str::<Stored>(&value) else {
        return Ok(None);
    };
    let exp = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(ApiError::internal_from)?;
    if !exp.mfa.factors.iter().any(|f| f == factor) {
        return Ok(None);
    }
    Ok(Some(EnrolmentScope {
        user_id: stored.user_id,
        first_factor: stored.first_factor,
        key,
    }))
}

/// Spend the token: `true` for the one caller that deleted it, `false` for a loser or a token
/// that expired meanwhile.
pub(crate) async fn spend(state: &AppState, scope: &EnrolmentScope) -> Result<bool, ApiError> {
    Ok(state
        .storage
        .sessions()
        .consume_temp(&scope.key)
        .await
        .map_err(ApiError::internal_from)?
        .is_some())
}

/// The refusal of a finish route whose token was spent by a concurrent request.
pub(crate) fn spent() -> ApiError {
    ApiError::coded(
        axum::http::StatusCode::UNAUTHORIZED,
        "enrol_token_spent",
        "This enrolment link was already used. Sign in again.",
    )
}

/// The enrolment record of a factor made with `scope`: no session exists, so no binding; the
/// phone code is the method.
pub(crate) fn record(scope: &EnrolmentScope) -> lullaby_common::factor::EnrolmentRecord {
    lullaby_common::factor::EnrolmentRecord {
        amr: Some(vec![lullaby_common::amr::method::SMS.to_string()]),
        sso_org_id: None,
        via_factor: Some(scope.first_factor.clone()),
        via_enrol_token: true,
    }
}
