//! SSO-bound sessions (enterprise SSO design §A.5).
//!
//! One rule: a session with `sessions.sso_org_id = O` acts only in org O, and only with what the
//! IdP proved. [`SessionBinding`] is how a request, a minter or a claim builder knows which
//! session it is working for and whether that session is bound.

use lullaby_common::{MemberRole, Organization, OrganizationRole, Session};
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

/// The refusal every bound-session check answers: `403 sso_session_org_bound`.
pub const SSO_SESSION_ORG_BOUND: &str = "sso_session_org_bound";

/// Which session a token, code or request belongs to, and the organization whose IdP signed it
/// in (`None`: not bound). `session_id` is `None` only for a machine token or a session that is
/// being created at this moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBinding {
    pub session_id: Option<Uuid>,
    pub sso_org_id: Option<Uuid>,
}

impl SessionBinding {
    /// No session and no binding. Only for machine tokens (client credentials).
    pub fn none() -> Self {
        Self {
            session_id: None,
            sso_org_id: None,
        }
    }

    /// A session that does not exist yet, created by a sign-in that is not an SSO sign-in
    /// (password, code, passkey, social, device grant): never bound. Only the SSO handoff
    /// (phase A8) and a `/token` code that carries `sso_org_id` make a bound session.
    pub fn fresh_sign_in() -> Self {
        Self::none()
    }

    /// An existing session that is not bound.
    pub fn unbound(session_id: Uuid) -> Self {
        Self {
            session_id: Some(session_id),
            sso_org_id: None,
        }
    }

    /// The binding of an existing session.
    pub fn of_session(session: &Session) -> Self {
        Self {
            session_id: Some(session.id),
            sso_org_id: session.sso_org_id,
        }
    }

    /// The binding of the session a cookie request resolved to.
    pub fn of_browser(auth: &crate::web_session::BrowserAuth) -> Self {
        let session_id = auth
            .claims
            .sid
            .as_deref()
            .and_then(|sid| Uuid::parse_str(sid).ok());
        Self {
            session_id,
            sso_org_id: auth.sso_org_id,
        }
    }

    /// A new session that continues a bound one (a `/token` code carrying `sso_org_id`).
    pub fn for_new_session(session_id: Uuid, sso_org_id: Option<Uuid>) -> Self {
        Self {
            session_id: Some(session_id),
            sso_org_id,
        }
    }

    pub fn is_bound(&self) -> bool {
        self.sso_org_id.is_some()
    }

    /// True when this session may act in `org_id`: it is not bound, or it is bound to it.
    pub fn allows_org(&self, org_id: Uuid) -> bool {
        self.sso_org_id.is_none_or(|bound| bound == org_id)
    }
}

tokio::task_local! {
    /// The binding of the request being handled, set by `auth_middleware` next to
    /// `BROWSER_SESSION`; absent anywhere else.
    pub static SSO_BINDING: SessionBinding;
}

/// The binding of the request being handled, for code that cannot take it as an argument.
/// Outside `auth_middleware` it is `None`.
pub fn current() -> Option<SessionBinding> {
    SSO_BINDING.try_with(|b| *b).ok()
}

/// Whether the request being handled belongs to an SSO-bound session. Fails open only outside
/// `auth_middleware`, where there is no session to be bound.
pub fn current_is_bound() -> bool {
    current().is_some_and(|b| b.is_bound())
}

/// `403 sso_session_org_bound`.
pub fn org_bound() -> ApiError {
    ApiError::coded(
        axum::http::StatusCode::FORBIDDEN,
        SSO_SESSION_ORG_BOUND,
        "This session is signed in through your organization's identity provider and cannot do this",
    )
}

/// The deny-by-default check `finish_authenticated` applies to every request behind
/// `auth_middleware` (design §A.5, part 2). Not bound: always `Ok`. Bound, using the route
/// template Axum matched (`matched`, never the raw URI) and the method:
///
/// 1. the template has an `:org_id` segment whose value in `raw_path` is not the bound org:
///    refused;
/// 2. otherwise the route's declared policy decides ([`crate::route_policy::policy_for`]):
///    `Refuse`, no declaration, or no `MatchedPath` is refused.
///
/// A refusal is `403 sso_session_org_bound`.
pub fn check(
    binding: &SessionBinding,
    method: &axum::http::Method,
    matched: Option<&str>,
    raw_path: &str,
) -> Result<(), ApiError> {
    use crate::route_policy::{policy_for, BoundPolicy};

    let Some(org) = binding.sso_org_id else {
        return Ok(());
    };
    let Some(template) = matched else {
        return Err(org_bound());
    };
    if let Some(value) = org_id_segment(template, raw_path) {
        if Uuid::parse_str(value).ok() != Some(org) {
            return Err(org_bound());
        }
    }
    match policy_for(method.as_str(), template) {
        Some(BoundPolicy::Allow | BoundPolicy::AllowBoundView | BoundPolicy::AllowInOrg) => Ok(()),
        Some(BoundPolicy::Refuse) | None => Err(org_bound()),
    }
}

/// The value in `raw_path` of the template's `:org_id` segment, if it has one.
fn org_id_segment<'a>(template: &str, raw_path: &'a str) -> Option<&'a str> {
    let index = template.split('/').position(|seg| seg == ":org_id")?;
    raw_path.split('/').nth(index)
}

/// The binding of the request being handled; not bound outside `auth_middleware` (a handler
/// is only reachable through it).
pub fn current_or_none() -> SessionBinding {
    current().unwrap_or_else(SessionBinding::none)
}

/// `Err(403 sso_session_org_bound)` when the request being handled belongs to a session bound
/// to another organization than `org_id`. Every org-scoped guard calls it before any
/// membership read, so a bound session learns nothing about another organization.
pub fn require_current_org(org_id: Uuid) -> Result<(), ApiError> {
    if current_or_none().allows_org(org_id) {
        Ok(())
    } else {
        Err(org_bound())
    }
}

/// `Err(403 sso_session_org_bound)` when the request being handled belongs to a bound session.
pub fn refuse_current_if_bound() -> Result<(), ApiError> {
    refuse_if_bound(&current_or_none())
}

/// Scopes that make a template role privileged: whoever holds one manages the organization.
const PRIVILEGED_SCOPES: [&str; 3] = [
    "org:members:write",
    "org:settings:write",
    "org:credentials:write",
];

fn has_privileged_scope(scopes: &[String]) -> bool {
    scopes
        .iter()
        .any(|s| PRIVILEGED_SCOPES.contains(&s.as_str()))
}

/// Template roles that are the owner or admin seat.
fn is_seat_role(name: &str) -> bool {
    name == "owner" || name == "admin"
}

/// The people limits of a bound session in its org (design §A.5): it may manage ordinary staff
/// and never hand out, take away or touch the seats that manage the organization, because the
/// IdP proved a person, not the right to promote people. One named refusal,
/// `403 sso_session_org_bound`.
///
/// Refused when the binding is bound and any of: a requested template role is owner or admin
/// or carries `org:members:write` or `org:settings:write`; the requested legacy member role
/// (`legacy_role`) is Owner or Admin; the `target` is the organization's `owner_id` or holds an
/// Owner or Admin seat (legacy member role or template role), or holds a custom role that
/// carries one of those scopes; a requested custom role (`custom_role_ids`) that carries one is
/// refused like a template role. `roles` is empty and `target`
/// `None` for the parts that do not apply. Not bound: always `Ok`.
pub async fn people_limits(
    state: &AppState,
    binding: &SessionBinding,
    org: &Organization,
    target: Option<Uuid>,
    roles: &[OrganizationRole],
    legacy_role: Option<MemberRole>,
    custom_role_ids: &[Uuid],
) -> Result<(), ApiError> {
    if !binding.is_bound() {
        return Ok(());
    }
    if matches!(legacy_role, Some(MemberRole::Owner | MemberRole::Admin)) {
        return Err(org_bound());
    }
    let store = state.storage.organizations();
    if roles.iter().any(|r| is_seat_role(&r.name)) {
        return Err(org_bound());
    }
    if !roles.is_empty() {
        let ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
        let scopes = store.scopes_for_roles(&ids).await?;
        if scopes
            .iter()
            .any(|s| PRIVILEGED_SCOPES.contains(&s.as_str()))
        {
            return Err(org_bound());
        }
    }
    let custom = state.storage.custom_roles();
    // A custom role is only its scopes: one that carries a privileged scope is as much a
    // seat that manages the organization as an admin role is.
    if !custom_role_ids.is_empty() {
        let scopes = custom.scopes_for_roles(org.id, custom_role_ids).await?;
        if has_privileged_scope(&scopes) {
            return Err(org_bound());
        }
    }
    if let Some(user_id) = target {
        if user_id == org.owner_id {
            return Err(org_bound());
        }
        let held: Vec<Uuid> = custom
            .member_roles(org.id, user_id)
            .await?
            .into_iter()
            .map(|r| r.id)
            .collect();
        if !held.is_empty() && has_privileged_scope(&custom.scopes_for_roles(org.id, &held).await?)
        {
            return Err(org_bound());
        }
        let legacy_seat = store
            .get_member(org.id, user_id)
            .await?
            .is_some_and(|m| matches!(m.role, MemberRole::Owner | MemberRole::Admin));
        if legacy_seat
            || store
                .list_member_roles(org.id, user_id)
                .await?
                .iter()
                .any(|r| is_seat_role(&r.name))
        {
            return Err(org_bound());
        }
    }
    Ok(())
}

/// `Err(403 sso_session_org_bound)` when the binding is bound: for an action a bound session may
/// never take.
pub fn refuse_if_bound(binding: &SessionBinding) -> Result<(), ApiError> {
    if binding.is_bound() {
        Err(org_bound())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bound_session_allows_only_its_org() {
        let o = Uuid::new_v4();
        let b = SessionBinding::for_new_session(Uuid::new_v4(), Some(o));
        assert!(b.is_bound());
        assert!(b.allows_org(o));
        assert!(!b.allows_org(Uuid::new_v4()));
        assert_eq!(
            refuse_if_bound(&b).unwrap_err().code(),
            SSO_SESSION_ORG_BOUND
        );
        let u = SessionBinding::unbound(Uuid::new_v4());
        assert!(u.allows_org(o));
        assert!(refuse_if_bound(&u).is_ok());
        assert!(!SessionBinding::none().is_bound());
    }
}
