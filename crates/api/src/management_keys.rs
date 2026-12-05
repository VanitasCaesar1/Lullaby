//! Management keys: the admin API without a browser (site/content/docs/operations/management-api.mdx).
//!
//! A console route (`/admin/*`, `/clients*`, behind `admin_middleware`) takes either the
//! console's browser session or `Authorization: Bearer lsa_<live|dev>_<id>.<secret>`, a key an
//! Owner created in the console (`/admin/management-keys`). A key request passes when all hold:
//!
//! 1. the key parses, its digest matches (constant time), and it is neither revoked nor expired;
//! 2. the account that created it is active and still holds a console role;
//! 3. the per-key rate limit has room;
//! 4. the route is one a key may call at all: never an Owner-only route, never the
//!    management-key routes themselves, never one of [`NEVER_FOR_KEYS`];
//! 5. the creator's console role is at least the route's ([`required_console_role`]), counting an
//!    Owner as Admin;
//! 6. the key holds the scope of the route's area ([`AREAS`]), or the route is a `GET` the
//!    Read-only console role may call and the key holds `admin:read`.
//!
//! The request then runs as the creator (capped at Admin: `admin_users::acting_admin`), with no
//! session (so no step-up proof can ever be spent for it) and with [`MANAGEMENT_KEY`] set. A
//! step-up gated action is allowed only when the key holds the scope
//! [`step_up_scopes`] lists for its purpose; every other gated action is refused with `403
//! management_key_not_allowed`, whatever `console_step_up_required` says. Every write through a
//! key is audited (`ManagementKey.Used`), and every audit event written while it runs carries
//! the key's id.
//!
//! [`required_console_role`]: crate::handlers::console_guard::required_console_role

use axum::{
    extract::Request,
    http::Method,
    middleware::Next,
    response::{IntoResponse, Response},
};
use lullaby_common::audit::{AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{ConsoleRole, UserStatus};
use lullaby_core::api_key::{self, SecretKind};
use lullaby_core::Claims;
use uuid::Uuid;

use crate::handlers::console_guard;
use crate::AppState;

/// Read configuration and aggregates: every `GET` the Read-only console role may call.
pub const SCOPE_READ: &str = "admin:read";
pub const SCOPE_USERS: &str = "admin:users";
pub const SCOPE_CLIENTS: &str = "admin:clients";
pub const SCOPE_ORGANIZATIONS: &str = "admin:organizations";
pub const SCOPE_BRANDING: &str = "admin:branding";
pub const SCOPE_MESSAGING: &str = "admin:messaging";
pub const SCOPE_SETTINGS: &str = "admin:settings";

/// Every scope a management key may hold, with what it allows (the console shows the text).
pub const SCOPES: &[(&str, &str)] = &[
    (
        SCOPE_READ,
        "Read configuration and aggregates (what the Read-only console role sees; no person-level data)",
    ),
    (
        SCOPE_USERS,
        "Users: read, create, invite, unlock, suspend, metadata, sign out everywhere",
    ),
    (
        SCOPE_CLIENTS,
        "Applications: create, change, delete, rotate secrets, token templates",
    ),
    (
        SCOPE_ORGANIZATIONS,
        "Organizations: read, metadata, the MFA requirement, branding",
    ),
    (
        SCOPE_BRANDING,
        "Branding: the deployment's and each app's, and brand assets",
    ),
    (SCOPE_MESSAGING, "Email and SMS providers"),
    (
        SCOPE_SETTINGS,
        "Settings: sign-in experience, webhooks, upstream providers, developer scopes, roles and scopes catalogue, retention",
    ),
];

/// Whether `scope` is one of [`SCOPES`].
pub fn is_scope(scope: &str) -> bool {
    SCOPES.iter().any(|(s, _)| *s == scope)
}

/// Route areas: a route template under a prefix (the whole template or a `/`-separated part
/// of it) needs the area's scope. First match wins, so a narrower prefix comes first.
pub const AREAS: &[(&str, &str)] = &[
    ("/admin/clients/:client_id/branding", SCOPE_BRANDING),
    ("/admin/clients", SCOPE_CLIENTS),
    ("/clients", SCOPE_CLIENTS),
    ("/admin/users", SCOPE_USERS),
    ("/admin/sessions", SCOPE_USERS),
    ("/admin/organizations", SCOPE_ORGANIZATIONS),
    ("/admin/branding", SCOPE_BRANDING),
    ("/admin/messaging", SCOPE_MESSAGING),
    ("/admin/sign-in-experience", SCOPE_SETTINGS),
    ("/admin/webhooks", SCOPE_SETTINGS),
    ("/admin/upstream-providers", SCOPE_SETTINGS),
    ("/admin/developer-scopes", SCOPE_SETTINGS),
    ("/admin/global-roles", SCOPE_SETTINGS),
    ("/admin/organization-scopes", SCOPE_SETTINGS),
    ("/admin/organization-roles", SCOPE_SETTINGS),
    ("/admin/retention", SCOPE_SETTINGS),
];

/// Routes a key may never call, whatever it holds: they hand out a way into someone's account
/// or manage keys.
pub const NEVER_FOR_KEYS: &[(&str, &str)] = &[
    ("POST", "/admin/users/:id/sign-in-link"),
    ("POST", "/admin/impersonate/:user_id"),
    ("GET", "/admin/management-keys"),
    ("POST", "/admin/management-keys"),
    ("DELETE", "/admin/management-keys/:id"),
];

/// The scope of the area `path` (a route template) is in, if any.
pub fn area_scope(path: &str) -> Option<&'static str> {
    AREAS
        .iter()
        .find(|(prefix, _)| {
            path == *prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .map(|(_, scope)| *scope)
}

/// Whether a key holding `scopes` may call `method path` (a route template) needing `role`.
pub fn route_allowed(scopes: &[String], method: &Method, path: &str, role: ConsoleRole) -> bool {
    if role == ConsoleRole::Owner
        || NEVER_FOR_KEYS
            .iter()
            .any(|(m, p)| *m == method.as_str() && *p == path)
    {
        return false;
    }
    let holds = |scope: &str| scopes.iter().any(|s| s == scope);
    if area_scope(path).is_some_and(holds) {
        return true;
    }
    *method == Method::GET && role == ConsoleRole::ReadOnly && holds(SCOPE_READ)
}

/// The scopes that let a key take a step-up gated action of `purpose` (a step-up purpose
/// string) without a proof. Empty: never through a key. The route's area scope is checked
/// first, so a purpose shared by two areas is still confined to the route's. The table is
/// documented in site/content/docs/operations/management-api.mdx.
pub fn step_up_scopes(purpose: &str) -> &'static [&'static str] {
    match purpose {
        "console_client_change" | "console_client_delete" => &[SCOPE_CLIENTS],
        // An app's secret or a webhook's: the route's own area decides which (the deployment's
        // master secrets are in no area, so never).
        "console_secret_rotate" => &[SCOPE_CLIENTS, SCOPE_SETTINGS],
        // The deployment's and an app's branding (admin:branding routes), or an organization's
        // (admin:organizations routes).
        "console_branding_change" => &[SCOPE_BRANDING, SCOPE_ORGANIZATIONS],
        "console_messaging_change" => &[SCOPE_MESSAGING],
        "console_sign_in_experience_change"
        | "console_webhook_change"
        | "console_upstream_change"
        | "console_developer_scope_change"
        | "console_access_catalog_change" => &[SCOPE_SETTINGS],
        "console_user_ban" | "console_sessions_revoke_all" => &[SCOPE_USERS],
        "console_metadata_change" => &[SCOPE_USERS, SCOPE_ORGANIZATIONS],
        "console_org_mfa_change" => &[SCOPE_ORGANIZATIONS],
        _ => &[],
    }
}

/// The key behind the request being handled. Set by [`serve`] around the handler; absent for
/// a browser session.
#[derive(Debug, Clone)]
pub struct ManagementCaller {
    pub key_id: String,
    pub scopes: Vec<String>,
}

tokio::task_local! {
    pub static MANAGEMENT_KEY: ManagementCaller;
}

/// The management key of the current request, if it came with one.
pub fn current() -> Option<ManagementCaller> {
    MANAGEMENT_KEY.try_with(Clone::clone).ok()
}

/// For a request made with a key: whether it may take the gated action of `purpose`.
/// `None` outside a key request (the browser's proof rules apply).
pub fn step_up_decision(purpose: &str) -> Option<Result<(), crate::error::ApiError>> {
    let caller = current()?;
    let allowed = step_up_scopes(purpose)
        .iter()
        .any(|needed| caller.scopes.iter().any(|s| s == needed));
    Some(if allowed {
        tracing::info!(key_id = %caller.key_id, purpose, "Gated action allowed by a management key scope");
        Ok(())
    } else {
        tracing::warn!(key_id = %caller.key_id, purpose, "Gated action refused to a management key");
        Err(not_allowed())
    })
}

/// `403 {"error": "management_key_not_allowed"}`.
pub fn not_allowed() -> crate::error::ApiError {
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::ManagementKeyNotAllowed,
        "A management key cannot do this",
    )
}

/// The longest string worth parsing as a key (`lsa_live_` + 22 + `.` + 43).
const MAX_KEY_CHARS: usize = 80;

fn refuse(code: crate::error::ErrorCode, message: &'static str) -> Response {
    crate::error::ApiError::from_code(code, message).into_response()
}

fn unauthorized() -> Response {
    refuse(
        crate::error::ErrorCode::InvalidManagementKey,
        "The management key is missing, invalid, expired or revoked",
    )
}

fn unavailable() -> Response {
    refuse(
        crate::error::ErrorCode::TemporarilyUnavailable,
        "Temporarily unavailable",
    )
}

/// Whether `token` is shaped like a management key (by its prefix alone).
pub fn is_management_key(token: &str) -> bool {
    token.starts_with(api_key::MANAGEMENT_KEY_PREFIX)
}

/// The key path of `admin_middleware`: authenticate `token`, apply the rules in the module docs
/// and run the handler as the key's creator.
pub async fn serve(state: AppState, token: String, mut request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let headers = request.headers().clone();
    let Some(path) = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string())
    else {
        return unauthorized();
    };
    let parsed = (token.chars().count() <= MAX_KEY_CHARS)
        .then(|| {
            api_key::parse(
                SecretKind::ManagementKey,
                state.config.deployment.key_marker(),
                &token,
            )
            .ok()
        })
        .flatten();
    let Some(parsed) = parsed else {
        return unauthorized();
    };
    let found = match state
        .storage
        .management_keys()
        .find_for_verify(&parsed.id)
        .await
    {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(error = %e, "Management key lookup failed closed");
            return unavailable();
        }
    };
    let stored: &[u8] = found
        .as_ref()
        .map(|k| k.secret_hash.as_slice())
        .unwrap_or(api_key::dummy_hash());
    let matches = api_key::digests_match(stored, &parsed.secret_hash);
    let Some(key) = found.filter(|k| matches && k.is_usable(chrono::Utc::now())) else {
        tracing::warn!("Management key refused");
        return unauthorized();
    };

    let creator = match state.storage.users().get(key.created_by).await {
        Ok(Some(user)) => user,
        Ok(None) => return unauthorized(),
        Err(e) => {
            tracing::error!(error = %e, "Management key creator lookup failed closed");
            return unavailable();
        }
    };
    let creator_role = creator.console_role().map(|r| r.min(ConsoleRole::Admin));
    if creator.status != UserStatus::Active || creator_role.is_none() {
        tracing::warn!(key_id = %key.id, "Management key of an account without console access refused");
        return unauthorized();
    }

    let bucket = format!("management_key:{}", key.id);
    if !state
        .developer_credential_rate_limiter
        .check_shared(&state.cache, &bucket)
        .await
    {
        tracing::warn!(key_id = %key.id, "Management key rate limit exceeded");
        return crate::ratelimit::too_many(
            state.developer_credential_rate_limiter.retry_after_secs(),
        );
    }

    let Some(needed) = console_guard::required_console_role(&method, Some(&path)) else {
        return unauthorized();
    };
    if !route_allowed(&key.scopes, &method, &path, needed) {
        tracing::warn!(key_id = %key.id, route = %path, "Management key lacks the route's scope");
        return refuse(
            crate::error::ErrorCode::InsufficientScope,
            "The management key does not hold the scope this route needs",
        );
    }
    if creator_role < Some(needed) {
        return refuse(
            crate::error::ErrorCode::ConsoleRoleRequired,
            "The management key's console role is not enough for this",
        );
    }

    if let Err(e) = state.storage.management_keys().touch(&key.id).await {
        tracing::warn!(key_id = %key.id, error = %e, "Failed to record a management key use");
    }

    let claims = key_claims(&state, creator.id);
    request.extensions_mut().insert(creator.id);
    request.extensions_mut().insert(claims);
    request
        .extensions_mut()
        .insert(crate::middleware::Credential::ManagementKey);
    request
        .extensions_mut()
        .insert(crate::sso_binding::SessionBinding::none());
    let caller = ManagementCaller {
        key_id: key.id.clone(),
        scopes: key.scopes.clone(),
    };
    let response = crate::sso_binding::SSO_BINDING
        .scope(
            crate::sso_binding::SessionBinding::none(),
            console_guard::BROWSER_SESSION.scope(
                false,
                console_guard::SECOND_FACTOR_USED.scope(
                    false,
                    crate::handlers::console_audit::REQUEST_HEADERS.scope(
                        headers.clone(),
                        MANAGEMENT_KEY.scope(caller, next.run(request)),
                    ),
                ),
            ),
        )
        .await;

    if method != Method::GET {
        let event = AuditEvent::new(lullaby_common::audit::key::MANAGEMENT_KEY_USED)
            .actor(AuditActor::admin(creator.id))
            .target(AuditTarget::new("management_key", &key.id))
            .metadata(serde_json::json!({
                "management_key_id": key.id,
                "method": method.as_str(),
                "route": path,
                "status": response.status().as_u16(),
            }));
        crate::handlers::console_audit::record(
            &state,
            crate::handlers::console_audit::with_request(event, &headers),
        )
        .await;
    }
    response
}

/// The claims a key request carries: the creator as subject, no session, no factor, no scope.
fn key_claims(state: &AppState, creator: Uuid) -> Claims {
    let now = chrono::Utc::now().timestamp();
    Claims {
        sub: creator.to_string(),
        email: String::new(),
        email_verified: None,
        name: None,
        iss: state.config.jwt.issuer.clone(),
        iat: now,
        exp: now,
        aud: None,
        phone: None,
        phone_verified: None,
        roles: None,
        org_id: None,
        impersonator_id: None,
        lullaby: None,
        act: None,
        jti: None,
        sid: None,
        scope: None,
        acr: None,
        amr: Vec::new(),
        auth_time: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn areas_match_whole_segments_only() {
        assert_eq!(
            area_scope("/admin/organizations"),
            Some(SCOPE_ORGANIZATIONS)
        );
        assert_eq!(
            area_scope("/admin/organizations/:org_id/metadata"),
            Some(SCOPE_ORGANIZATIONS)
        );
        assert_eq!(
            area_scope("/admin/organization-scopes/:name"),
            Some(SCOPE_SETTINGS)
        );
        assert_eq!(
            area_scope("/admin/clients/:client_id/branding"),
            Some(SCOPE_BRANDING)
        );
        assert_eq!(
            area_scope("/admin/clients/:client_id/rotate-secret"),
            Some(SCOPE_CLIENTS)
        );
        assert_eq!(area_scope("/clients/register"), Some(SCOPE_CLIENTS));
        assert_eq!(area_scope("/admin/usersx"), None);
        assert_eq!(area_scope("/admin/signing-keys/rotate"), None);
        assert_eq!(area_scope("/admin/audit"), None);
    }

    #[test]
    fn a_key_never_reaches_owner_or_listed_routes() {
        let all = s(&SCOPES.iter().map(|(s, _)| *s).collect::<Vec<_>>());
        assert!(!route_allowed(
            &all,
            &Method::DELETE,
            "/admin/users/:id",
            ConsoleRole::Owner
        ));
        assert!(!route_allowed(
            &all,
            &Method::POST,
            "/admin/users/:id/sign-in-link",
            ConsoleRole::Support
        ));
        assert!(!route_allowed(
            &all,
            &Method::POST,
            "/admin/management-keys",
            ConsoleRole::Owner
        ));
        assert!(!route_allowed(
            &all,
            &Method::GET,
            "/admin/audit",
            ConsoleRole::Support
        ));
    }

    #[test]
    fn read_is_read_only_and_areas_are_separate() {
        let read = s(&[SCOPE_READ]);
        assert!(route_allowed(
            &read,
            &Method::GET,
            "/clients",
            ConsoleRole::ReadOnly
        ));
        assert!(route_allowed(
            &read,
            &Method::GET,
            "/admin/sign-in-experience",
            ConsoleRole::ReadOnly
        ));
        assert!(!route_allowed(
            &read,
            &Method::GET,
            "/admin/users",
            ConsoleRole::Support
        ));
        assert!(!route_allowed(
            &read,
            &Method::POST,
            "/clients",
            ConsoleRole::Admin
        ));
        let clients = s(&[SCOPE_CLIENTS]);
        assert!(route_allowed(
            &clients,
            &Method::POST,
            "/clients",
            ConsoleRole::Admin
        ));
        assert!(!route_allowed(
            &clients,
            &Method::PUT,
            "/admin/clients/:client_id/branding",
            ConsoleRole::Admin
        ));
        assert!(!route_allowed(
            &clients,
            &Method::GET,
            "/admin/users",
            ConsoleRole::Support
        ));
    }

    #[test]
    fn only_listed_gated_actions_are_ever_open_to_a_key() {
        for purpose in [
            "console_user_delete",
            "console_role_change",
            "console_impersonation_start",
            "console_signing_key_rotate",
            "console_signing_key_revoke",
            "console_log_stream_change",
            "console_users_export",
            "console_mfa_remove",
            "console_user_contact_change",
            "console_user_password_reset",
            "console_org_owner_change",
            "console_org_sso_change",
            "console_authz_repair",
            "console_retention_change",
            "console_management_key_change",
            "account_delete",
        ] {
            assert!(step_up_scopes(purpose).is_empty(), "{purpose}");
        }
        assert_eq!(step_up_scopes("console_client_change"), &[SCOPE_CLIENTS]);
        assert_eq!(
            step_up_scopes("console_branding_change"),
            &[SCOPE_BRANDING, SCOPE_ORGANIZATIONS]
        );
        // Every purpose named in the table is a real one.
        for purpose in [
            "console_client_change",
            "console_client_delete",
            "console_secret_rotate",
            "console_branding_change",
            "console_messaging_change",
            "console_sign_in_experience_change",
            "console_webhook_change",
            "console_upstream_change",
            "console_developer_scope_change",
            "console_access_catalog_change",
            "console_user_ban",
            "console_sessions_revoke_all",
            "console_metadata_change",
            "console_org_mfa_change",
        ] {
            assert!(
                lullaby_common::step_up::valid_step_up_purpose(purpose),
                "{purpose}"
            );
            assert!(!step_up_scopes(purpose).is_empty(), "{purpose}");
        }
    }
}
