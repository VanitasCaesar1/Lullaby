//! Organization context switching
//!
//! POST /switch-org — Switch the active organization context.
//! Issues a new access token with the selected org's role and permissions.
//! Used by people who belong to several organizations.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use lullaby_core::Claims;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::LegacyErrorResponse as ErrorResponse;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct SwitchOrgRequest {
    /// Organization ID to switch to
    pub org_id: String,
}

#[derive(Debug, Serialize)]
pub struct SwitchOrgResponse {
    /// New access token with org context. Absent on a browser-session request: the organization
    /// is stored on the session and `GET /profile` reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Token type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    /// Expiry in seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// Active org info
    pub active_org: ActiveOrgInfo,
}

#[derive(Debug, Serialize)]
pub struct ActiveOrgInfo {
    pub org_id: String,
    pub org_type: String,
    pub role: String,
    pub permissions: Vec<String>,
}

/// `403 sso_session_org_bound`.
fn bound_refusal() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: crate::sso_binding::SSO_SESSION_ORG_BOUND.to_string(),
        }),
    )
}

fn plain(e: crate::error::ApiError) -> (StatusCode, Json<ErrorResponse>) {
    (
        e.status(),
        Json(ErrorResponse {
            error: e.message().to_string(),
        }),
    )
}

/// Spend the `sso_session_widen` proof in `headers` and widen the session in the same
/// transaction: `sso_org_id` is cleared and the proof's method (`passkey`
/// or `totp`) joins the session's `auth_amr`. Returns the method. A session that is not bound
/// (or no longer live) is `403 sso_session_org_bound`: there is nothing to widen. Then the
/// alert: audit event `Organization.Sso.SessionWidened`, the `Security.Alert` push and an e-mail.
async fn widen_session(
    state: &AppState,
    headers: &HeaderMap,
    user_id: Uuid,
    session_id: Uuid,
    bound_org: Option<Uuid>,
) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let internal = |e: lullaby_common::Error| plain(crate::error::ApiError::from(e));
    let mut tx = state.storage.begin().await.map_err(internal)?;
    let spent = super::step_up::spend_account_proof_in(
        state,
        &mut tx,
        headers,
        user_id,
        session_id,
        "sso_session_widen",
    )
    .await
    .map_err(plain)?;
    let method = spent
        .method
        .filter(|m| m == "passkey" || m == "totp")
        .ok_or_else(bound_refusal)?;
    let cleared = state
        .storage
        .sessions()
        .clear_sso_binding_in(&mut tx, session_id, &method)
        .await
        .map_err(internal)?;
    if !cleared {
        return Err(bound_refusal());
    }
    tx.commit().await.map_err(|e| {
        plain(crate::error::ApiError::internal_from(format!(
            "widening commit failed: {e}"
        )))
    })?;
    if let Some(org) = match bound_org {
        Some(id) => state
            .storage
            .organizations()
            .get_organization(id)
            .await
            .ok()
            .flatten(),
        None => None,
    } {
        super::security_alert::raise(
            state,
            headers,
            super::security_alert::Alert {
                kind: super::security_alert::AlertKind::SessionWidened,
                scope: super::security_alert::Scope::Org(&org),
                user_id: Some(user_id),
                method: Some(&method),
                email: true,
                extra: None,
                actor: None,
            },
        )
        .await;
    }
    Ok(method)
}

/// Switch active organization context and issue a new access token.
///
/// POST /switch-org
///
/// Requires a valid Bearer token. The user must be a member of the target org.
/// Returns a new access token with the org's role and permissions embedded.
///
/// A session bound to an organization's IdP stays in that organization. It enters
/// another one only with `X-Lullaby-Step-Up` carrying a proof for `sso_session_widen`, which a
/// passkey or the authenticator app anchored for the bound organization mints (never an IdP
/// re-authentication: the IdP cannot vouch for the person outside its organization). Spending it
/// widens the session in one transaction: the binding is cleared and the method joins the
/// session's `amr`. Without the header the answer is `403 sso_session_org_bound`.
pub async fn switch_org(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    credential: Option<Extension<crate::middleware::Credential>>,
    Extension(binding): Extension<crate::sso_binding::SessionBinding>,
    headers: HeaderMap,
    Json(req): Json<SwitchOrgRequest>,
) -> Result<Json<SwitchOrgResponse>, (StatusCode, Json<ErrorResponse>)> {
    let org_id = Uuid::parse_str(&req.org_id).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid org_id format".to_string(),
            }),
        )
    })?;

    // A session signed in through an organization's IdP stays in that organization: another one
    // is refused before any membership is read, unless the request carries the proof that
    // widens it (below).
    let widening = !binding.allows_org(org_id);
    if widening && !headers.contains_key(super::console_guard::STEP_UP_HEADER) {
        return Err(bound_refusal());
    }

    // Verify user is a member of this org
    state
        .storage
        .rbac()
        .get_org_membership(user_id, org_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to check org membership: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "You are not a member of this organization".to_string(),
                }),
            )
        })?;

    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Please sign in again to switch organizations".to_string(),
                }),
            )
        })?;

    // Widening: spend the proof and clear the binding in one transaction.
    let mut amr = claims.amr.clone();
    let mut bound_org = binding.sso_org_id;
    if widening {
        let method = widen_session(&state, &headers, user_id, session_id, bound_org).await?;
        if !amr.contains(&method) {
            amr.push(method);
        }
        bound_org = None;
    }

    // An organization that requires MFA is only entered with a second factor in the session.
    // Checked after membership so non-members learn nothing about the organization.
    super::mfa_policy::require_org_mfa(&state, org_id, &amr, bound_org)
        .await
        // This route still answers the old `{"error"}` shape (batch 1b); the policy refusal's
        // `error` has always been its code, `mfa_required_for_organization`.
        .map_err(|e| {
            (
                e.status(),
                Json(ErrorResponse {
                    error: e.code().to_string(),
                }),
            )
        })?;

    // Get user for token creation
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "User not found".to_string(),
                }),
            )
        })?;

    let session = state
        .storage
        .sessions()
        .get(session_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .filter(|session| {
            session.user_id == user_id
                && !session.is_revoked
                && session.expires_at > chrono::Utc::now()
        })
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Session is no longer active".into(),
                }),
            )
        })?;

    // Build RBAC claims with org context (global roles, tenants, active org and its
    // permissions). No active org means the membership is not active: refuse.
    // No client: this token is minted with no client binding (see below), so it carries no JWT
    // template claims; the app's next refresh does.
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        &state,
        &crate::handlers::claims::ClaimsRequest::new(
            user_id,
            &crate::sso_binding::SessionBinding::of_session(&session),
        )
        .org(Some(org_id), None),
    )
    .await;
    let active_org = lullaby_claims
        .as_ref()
        .and_then(|c| c.active_org.clone())
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "You are not a member of this organization".to_string(),
                }),
            )
        })?;

    // A browser session holds no token: keep the organization on the session row and answer with
    // the active organization only.
    if credential.is_some_and(|Extension(c)| c == crate::middleware::Credential::BrowserSession) {
        state
            .storage
            .sessions()
            .set_org(session.id, org_id, &active_org.org_type)
            .await
            .map_err(|e| {
                tracing::error!("Failed to store the active organization: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?;
        let audit =
            lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::OrgSwitched)
                .with_details(&format!("org_id={}, role={}", org_id, active_org.role));
        let _ = state.storage.audit().record_audit(&audit).await;
        return Ok(Json(SwitchOrgResponse {
            access_token: None,
            token_type: None,
            expires_in: None,
            active_org: ActiveOrgInfo {
                org_id: org_id.to_string(),
                org_type: active_org.org_type,
                role: active_org.role,
                permissions: active_org.permissions,
            },
        }));
    }

    let access_token = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            user.phone.as_deref(),
            Some(user.phone_verified),
            lullaby_claims,
            None, // switch-org reuses existing session, no new client binding
            session.id,
            claims.acr.as_deref(),
            &amr,
            claims.auth_time,
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create token".to_string(),
                }),
            )
        })?;

    tracing::info!(
        user_id = %user_id,
        org_id = %org_id,
        role = %active_org.role,
        "User switched org context"
    );

    // Audit: org switched
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::OrgSwitched)
        .with_details(&format!("org_id={}, role={}", org_id, active_org.role));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(SwitchOrgResponse {
        access_token: Some(access_token),
        token_type: Some("Bearer".to_string()),
        expires_in: Some(state.config.jwt.access_token_ttl_secs),
        active_org: ActiveOrgInfo {
            org_id: org_id.to_string(),
            org_type: active_org.org_type,
            role: active_org.role,
            permissions: active_org.permissions,
        },
    }))
}

#[cfg(test)]
mod tests {
    //! DB-backed: returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

    use axum::http::{Method, StatusCode};
    use lullaby_common::{
        MemberRole, MemberStatus, Organization, OrganizationMember, Session, User,
    };
    use serde_json::json;

    use super::*;
    use crate::handlers::sign_in_experience::tests::authed;
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn switching_issues_a_token_with_the_org_permissions_and_tenants() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let store = state.storage.organizations();
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(
            format!("Switch {tag}"),
            format!("switch-{tag}"),
            Uuid::new_v4(),
        );
        store.create_organization(&org).await.unwrap();

        let user = User::new(format!("switch-{tag}@example.invalid"), String::new());
        state.storage.users().create(&user).await.unwrap();
        store
            .add_member(&OrganizationMember::new(
                org.id,
                user.id,
                MemberRole::Member,
            ))
            .await
            .unwrap();
        let plain = store
            .resolve_role_names(org.id, &["member".to_string()])
            .await
            .unwrap();
        store
            .set_member_roles(org.id, user.id, &[plain[0].id], None)
            .await
            .unwrap();
        let session = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&session).await.unwrap();
        let bearer = state
            .jwt_service
            .create_access_token_with_session(
                user.id,
                &user.email,
                None,
                None,
                None,
                None,
                None,
                session.id,
            )
            .unwrap();
        let body = json!({"org_id": org.id});

        let res = authed(&app, Method::POST, "/switch-org", &bearer, Some(&body)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let json = res.json();
        assert_eq!(json["active_org"]["role"], "member");
        assert_eq!(json["active_org"]["org_type"], "organization");
        let response_permissions = json["active_org"]["permissions"].clone();
        assert!(response_permissions
            .as_array()
            .unwrap()
            .contains(&json!("org:members:read")));

        // The token carries the same active org and lists the membership.
        let issued = state
            .jwt_service
            .verify_access_token(json["access_token"].as_str().unwrap())
            .unwrap();
        let lullaby = issued.lullaby.unwrap();
        let active = lullaby.active_org.unwrap();
        assert_eq!(active.id, org.id.to_string());
        assert_eq!(json!(active.permissions), response_permissions);
        let tenants = lullaby.tenants.unwrap();
        assert_eq!(tenants.len(), 1);
        assert_eq!(tenants[0].id, org.id.to_string());
        assert_eq!(tenants[0].roles, ["member"]);
        assert!(tenants[0].scopes.contains(&"org:members:read".to_string()));

        // A suspended member gets no organization context.
        let mut suspended = state
            .storage
            .organizations()
            .get_member(org.id, user.id)
            .await
            .unwrap()
            .unwrap();
        suspended.status = MemberStatus::Suspended;
        // No store method flips the status; remove and re-add with it set.
        store.remove_member(org.id, user.id).await.unwrap();
        store.add_member(&suspended).await.unwrap();
        let res = authed(&app, Method::POST, "/switch-org", &bearer, Some(&body)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

        let _ = store.delete_organization(org.id).await;
        let _ = state.storage.users().delete(user.id).await;
    }
}
