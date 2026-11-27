//! `GET /admin/console-roles`: the four console roles and what each can do, for the console to
//! show and hide controls with (console team roles design A.8). Any console role may read it.
//!
//! The minimum role of every capability is read from [`CONSOLE_ROUTE_ROLES`] through the route
//! the capability stands for, so the web cannot drift from what the server enforces. A
//! capability of a feature this server does not run (the OpenFGA mirror without `[openfga]`) is
//! left out, which hides its page. The server
//! stays the authority: a control the console shows is still refused to a role that lacks it.

use axum::{extract::State, Extension, Json};
use lullaby_common::ConsoleRole;
use serde::Serialize;
use uuid::Uuid;

use super::console_guard::CONSOLE_ROUTE_ROLES;
use crate::AppState;

/// The wire string of a console role: the stored string, so it is also what the web's
/// `normalizeRole` returns for the profile.
pub const fn role_wire(role: ConsoleRole) -> &'static str {
    match role {
        ConsoleRole::ReadOnly => "read_only",
        ConsoleRole::Support => "support",
        ConsoleRole::Admin => "admin",
        ConsoleRole::Owner => "super_admin",
    }
}

/// A capability and the route that decides it: `(name, method, route template)`. A capability
/// names a page or a control of the console; its minimum is the minimum of that route.
pub const CAPABILITIES: &[(&str, &str, &str)] = &[
    // Pages
    ("stats.read", "GET", "/admin/stats"),
    ("analytics.read", "GET", "/admin/analytics/signups"),
    ("users.read", "GET", "/admin/users"),
    ("organizations.list", "GET", "/admin/organizations"),
    ("organizations.read", "GET", "/admin/organizations/:org_id"),
    ("clients.read", "GET", "/clients"),
    ("audit.read", "GET", "/admin/audit"),
    ("security_events.read", "GET", "/admin/security/events"),
    ("sessions.read", "GET", "/admin/sessions"),
    ("webhooks.read", "GET", "/admin/webhooks"),
    ("providers.read", "GET", "/admin/upstream-providers"),
    ("secrets.read", "GET", "/admin/secrets/status"),
    ("signing_keys.read", "GET", "/admin/signing-keys"),
    ("management_keys.read", "GET", "/admin/management-keys"),
    ("developer_scopes.read", "GET", "/admin/developer-scopes"),
    ("access_catalog.read", "GET", "/admin/organization-roles"),
    ("settings.read", "GET", "/admin/sign-in-experience"),
    ("log_streams.read", "GET", "/admin/log-streams"),
    ("messaging.read", "GET", "/admin/messaging"),
    ("branding.read", "GET", "/admin/branding"),
    ("authz.read", "GET", "/admin/authz/outbox"),
    // Controls on a person
    ("users.unlock", "POST", "/admin/users/:id/unlock"),
    (
        "users.sessions_revoke",
        "POST",
        "/admin/users/:id/sessions/revoke",
    ),
    (
        "users.password_reset",
        "POST",
        "/admin/users/:id/password-reset",
    ),
    (
        "users.sign_in_link",
        "POST",
        "/admin/users/:id/sign-in-link",
    ),
    (
        "users.verification_email",
        "POST",
        "/admin/users/:id/verification-email",
    ),
    ("users.invite", "POST", "/admin/users/:id/invite"),
    ("users.status", "PUT", "/admin/users/:id/status"),
    ("users.contact", "PATCH", "/admin/users/:id"),
    ("users.metadata", "GET", "/admin/users/:id/metadata"),
    ("users.mfa_remove", "DELETE", "/admin/users/:id/mfa/totp"),
    ("users.export", "GET", "/admin/users/export"),
    ("users.role", "PUT", "/admin/users/:id/role"),
    ("users.delete", "DELETE", "/admin/users/:id"),
    ("users.impersonate", "POST", "/admin/impersonate/:user_id"),
    // Other writes
    ("audit.export", "GET", "/admin/audit/export"),
    ("signing_keys.rotate", "POST", "/admin/signing-keys/rotate"),
    ("log_streams.write", "POST", "/admin/log-streams"),
    ("messaging.write", "PUT", "/admin/messaging/:channel"),
    ("branding.write", "PUT", "/admin/branding"),
    ("authz.repair", "POST", "/admin/authz/reconcile"),
    ("access_catalog.write", "POST", "/admin/organization-roles"),
];

/// The minimum console role of `capability`, or `None` for a name this list does not have or a
/// route the table does not know.
pub fn capability_minimum(method: &str, path: &str) -> Option<ConsoleRole> {
    CONSOLE_ROUTE_ROLES
        .iter()
        .find(|(m, p, _)| *m == method && *p == path)
        .map(|(_, _, role)| *role)
}

#[derive(Debug, Serialize)]
pub struct ConsoleRoleView {
    /// `read_only`, `support`, `admin` or `super_admin` (the Owner).
    pub role: &'static str,
    /// What a person reads. The `support` role is "Console support", never "Support" alone: it
    /// is not the platform (global) role of that name.
    pub label: &'static str,
    /// 1 (Read-only) to 4 (Owner); an account with no console role has no rank.
    pub rank: u8,
}

#[derive(Debug, Serialize)]
pub struct ConsoleRolesResponse {
    pub roles: Vec<ConsoleRoleView>,
    /// Capability name to the role that is the minimum for it.
    pub capabilities: std::collections::BTreeMap<&'static str, &'static str>,
}

/// The roles in order of power.
pub fn roles() -> Vec<ConsoleRoleView> {
    [
        (ConsoleRole::ReadOnly, "Read-only"),
        (ConsoleRole::Support, "Console support"),
        (ConsoleRole::Admin, "Admin"),
        (ConsoleRole::Owner, "Owner"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (role, label))| ConsoleRoleView {
        role: role_wire(role),
        label,
        rank: (i + 1) as u8,
    })
    .collect()
}

/// Capabilities of a feature this server does not run: the OpenFGA mirror's page and controls
/// (`authz.*`) without an `[openfga]` section. Left out, so the console hides them.
fn unavailable(state: &AppState, name: &str) -> bool {
    name.starts_with("authz.") && state.openfga.is_none()
}

/// GET /admin/console-roles
pub async fn console_roles(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Json<ConsoleRolesResponse> {
    let capabilities = CAPABILITIES
        .iter()
        .filter(|(name, _, _)| !unavailable(&state, name))
        .map(|(name, method, path)| {
            // A route missing from the table is Admin, as the middleware treats it.
            let minimum = capability_minimum(method, path).unwrap_or(ConsoleRole::Admin);
            (*name, role_wire(minimum))
        })
        .collect();
    Json(ConsoleRolesResponse {
        roles: roles(),
        capabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_capability_names_a_route_in_the_table_and_no_name_repeats() {
        let mut seen = std::collections::BTreeSet::new();
        for (name, method, path) in CAPABILITIES {
            assert!(seen.insert(*name), "{name} repeats");
            assert!(
                capability_minimum(method, path).is_some(),
                "{name}: {method} {path} is not in CONSOLE_ROUTE_ROLES"
            );
        }
    }

    #[test]
    fn roles_run_from_read_only_to_the_owner_and_support_is_labelled_console_support() {
        let r = roles();
        let wire: Vec<_> = r.iter().map(|v| v.role).collect();
        assert_eq!(wire, ["read_only", "support", "admin", "super_admin"]);
        assert_eq!(r[1].label, "Console support");
        assert!(r.iter().all(|v| v.label != "Support"));
        let ranks: Vec<_> = r.iter().map(|v| v.rank).collect();
        assert_eq!(ranks, [1, 2, 3, 4]);
    }
}
