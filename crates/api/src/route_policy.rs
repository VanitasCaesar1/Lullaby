//! The declared route-policy table (enterprise SSO design §A.5, part 2): what a session bound to
//! an organization's IdP may do, route by route. Deny by default.
//!
//! Every route behind `auth_middleware` is declared here once, with a [`BoundPolicy`].
//! `routes.rs` registers every route through a [`ClassedRoutes`] builder, which records each
//! `(class, method, path)`; the `Protected` ones are the routes behind `auth_middleware`. At boot
//! [`verify_declared`] compares those with [`PROTECTED_ROUTES`] and the server refuses to start on any difference, and a test builds the same router and
//! asserts the same equality (axum 0.7 cannot list its routes, so the builder's record is the
//! source). A route added without a declaration therefore stops the server from starting, and a
//! route removed leaves a stale line that does the same. `finish_authenticated` looks the policy
//! up by `(method, MatchedPath)` ([`policy_for`]); a bound session on a route with no
//! declaration, or with no `MatchedPath`, is refused (`sso_binding::check`).

use axum::{handler::Handler, routing::MethodRouter, Router};

use crate::AppState;

/// What a session bound to an organization's IdP may do on a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundPolicy {
    /// Allowed as is: the route carries nothing outside the organization.
    Allow,
    /// Allowed; the handler serves a bound view (redacted, filtered or narrowed).
    AllowBoundView,
    /// Allowed only in the bound organization (an `:org_id` other than it is refused first),
    /// with the handler's own seat checks and, for people management, the people limits.
    AllowInOrg,
    /// Refused: `403 sso_session_org_bound`.
    Refuse,
}

/// One protected route and its policy for a bound session.
#[derive(Debug, Clone, Copy)]
pub struct RouteDecl {
    pub method: &'static str,
    pub path: &'static str,
    pub bound: BoundPolicy,
}

const fn route(method: &'static str, path: &'static str, bound: BoundPolicy) -> RouteDecl {
    RouteDecl {
        method,
        path,
        bound,
    }
}

/// The policy of the route `method` `path` (the route template Axum matched, never the raw URI),
/// or `None` when the route is not declared.
pub fn policy_for(method: &str, path: &str) -> Option<BoundPolicy> {
    PROTECTED_ROUTES
        .iter()
        .find(|r| r.method == method && r.path == path)
        .map(|r| r.bound)
}

/// Every route behind `auth_middleware`. Anything not `Allow`, `AllowBoundView` or `AllowInOrg`
/// is refused for a bound session. The step-up routes serve a bound session only the org-scoped
/// purposes (A13a: the proof carries `sso_org_id`); the account-security, factor, credential,
/// export and group routes are the person's own and stay `Refuse`.
pub static PROTECTED_ROUTES: &[RouteDecl] = &[
    route("POST", "/authorize/consent", BoundPolicy::Allow),
    route("GET", "/profile", BoundPolicy::AllowBoundView),
    route("PUT", "/profile", BoundPolicy::Refuse),
    route("PUT", "/password", BoundPolicy::Refuse),
    route("POST", "/email/verify/send", BoundPolicy::Refuse),
    route("POST", "/email/resend", BoundPolicy::Refuse),
    route("POST", "/2fa/totp/setup", BoundPolicy::Refuse),
    route("POST", "/2fa/totp/enable", BoundPolicy::Refuse),
    route("POST", "/2fa/totp/verify", BoundPolicy::Refuse),
    route("GET", "/2fa/totp/status", BoundPolicy::Refuse),
    route("DELETE", "/2fa/totp", BoundPolicy::Refuse),
    route("POST", "/2fa/passkey/register/start", BoundPolicy::Refuse),
    route("POST", "/2fa/passkey/register/finish", BoundPolicy::Refuse),
    route("GET", "/2fa/passkeys", BoundPolicy::Refuse),
    route("DELETE", "/2fa/passkeys/:id", BoundPolicy::Refuse),
    route("POST", "/2fa/backup/verify", BoundPolicy::Refuse),
    route("POST", "/2fa/backup/regenerate", BoundPolicy::Refuse),
    route("GET", "/2fa/backup/count", BoundPolicy::Refuse),
    route("GET", "/sessions", BoundPolicy::AllowBoundView),
    route("DELETE", "/sessions/:id", BoundPolicy::AllowBoundView),
    route("POST", "/sessions/revoke-all", BoundPolicy::Refuse),
    route(
        "POST",
        "/v1/security/passkey-enrollments",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/v1/security/passkey-enrollments/:transaction_id/complete",
        BoundPolicy::Refuse,
    ),
    route("POST", "/v1/security/step-up", BoundPolicy::Refuse),
    route(
        "POST",
        "/v1/security/step-up/:transaction_id/complete",
        BoundPolicy::Refuse,
    ),
    route("POST", "/v1/security/deletion-otp", BoundPolicy::Refuse),
    route(
        "POST",
        "/v1/security/deletion-otp/:challenge_id/verify",
        BoundPolicy::Refuse,
    ),
    route("GET", "/v1/security/deletion-methods", BoundPolicy::Refuse),
    route(
        "POST",
        "/v1/security/deletion-password",
        BoundPolicy::Refuse,
    ),
    route("GET", "/v1/sessions", BoundPolicy::Refuse),
    route("DELETE", "/v1/sessions/:session_id", BoundPolicy::Refuse),
    route("POST", "/v1/sessions/revoke-others", BoundPolicy::Refuse),
    route("GET", "/security/login-history", BoundPolicy::Refuse),
    route("GET", "/security/activity", BoundPolicy::Refuse),
    route("GET", "/apps", BoundPolicy::Refuse),
    route("DELETE", "/apps/:client_id", BoundPolicy::Refuse),
    route("GET", "/account/export", BoundPolicy::Refuse),
    route("DELETE", "/account", BoundPolicy::Refuse),
    route("GET", "/account/activity", BoundPolicy::Refuse),
    route("POST", "/account/reauth/otp", BoundPolicy::Refuse),
    route("POST", "/account/step-up/otp", BoundPolicy::Refuse),
    // A bound session steps up only for the org-scoped purposes and widening, with an anchored
    // passkey or authenticator app (the proof records the organization): the handlers refuse
    // everything else with `sso_session_org_bound`. The code route stays refused.
    route(
        "POST",
        "/account/step-up/passkey/start",
        BoundPolicy::AllowBoundView,
    ),
    route("POST", "/account/step-up", BoundPolicy::AllowBoundView),
    // IdP re-authentication for the org-scoped purposes (§A.5 part 4).
    route("POST", "/sso/reauth/start", BoundPolicy::Allow),
    route("POST", "/account/step-up/reauth/claim", BoundPolicy::Allow),
    // Lifts the 30-day stop on link proofs for the person's account: an unbound session only.
    route("POST", "/account/sso-links/allow", BoundPolicy::Refuse),
    // The list is the bound view (only the link for the session's organization); removing a link
    // is for an unbound or widened session with an anchored proof.
    route("GET", "/account/sso-links", BoundPolicy::AllowBoundView),
    route("DELETE", "/account/sso-links/:org_id", BoundPolicy::Refuse),
    route("POST", "/account/email/change/otp", BoundPolicy::Refuse),
    route("POST", "/account/email/change", BoundPolicy::Refuse),
    route("POST", "/account/email/change/:token", BoundPolicy::Refuse),
    route("GET", "/account/devices", BoundPolicy::Refuse),
    route("DELETE", "/account/devices/:device_id", BoundPolicy::Refuse),
    route("POST", "/account/devices/revoke-all", BoundPolicy::Refuse),
    route("POST", "/phone/password", BoundPolicy::Refuse),
    route("POST", "/phone/attach/send", BoundPolicy::Refuse),
    route("POST", "/phone/attach/verify", BoundPolicy::Refuse),
    route("GET", "/social/accounts", BoundPolicy::Refuse),
    route("POST", "/social/link", BoundPolicy::Refuse),
    route("DELETE", "/social/accounts/:provider", BoundPolicy::Refuse),
    route("POST", "/switch-org", BoundPolicy::Allow),
    route("GET", "/passkey/promote", BoundPolicy::Refuse),
    route("GET", "/credentials", BoundPolicy::Refuse),
    route("POST", "/credentials", BoundPolicy::Refuse),
    route("DELETE", "/credentials/:id", BoundPolicy::Refuse),
    route("PUT", "/credentials/:id/primary", BoundPolicy::Refuse),
    route("GET", "/security-score", BoundPolicy::Refuse),
    route("GET", "/account/recovery-hold", BoundPolicy::Refuse),
    route("POST", "/account/recovery-hold/cancel", BoundPolicy::Refuse),
    route("GET", "/recovery/contacts", BoundPolicy::Refuse),
    route("POST", "/recovery/contacts", BoundPolicy::Refuse),
    route("DELETE", "/recovery/contacts/:id", BoundPolicy::Refuse),
    route("POST", "/merge/initiate", BoundPolicy::Refuse),
    route("POST", "/merge/confirm", BoundPolicy::Refuse),
    route("POST", "/account/api-keys", BoundPolicy::Refuse),
    route("GET", "/account/api-keys", BoundPolicy::Refuse),
    route("DELETE", "/account/api-keys/:id", BoundPolicy::Refuse),
    route("POST", "/groups", BoundPolicy::Refuse),
    route("GET", "/groups", BoundPolicy::Refuse),
    route("GET", "/groups/:group_id", BoundPolicy::Refuse),
    route("PUT", "/groups/:group_id", BoundPolicy::Refuse),
    route("DELETE", "/groups/:group_id", BoundPolicy::Refuse),
    route("POST", "/groups/:group_id/members", BoundPolicy::Refuse),
    route("GET", "/groups/:group_id/members", BoundPolicy::Refuse),
    route(
        "PUT",
        "/groups/:group_id/members/:user_id",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/groups/:group_id/members/:user_id",
        BoundPolicy::Refuse,
    ),
    route("POST", "/organizations", BoundPolicy::Refuse),
    route("GET", "/organizations", BoundPolicy::AllowBoundView),
    route("GET", "/organizations/:org_id", BoundPolicy::AllowInOrg),
    route("PUT", "/organizations/:org_id", BoundPolicy::Refuse),
    route("DELETE", "/organizations/:org_id", BoundPolicy::Refuse),
    route("GET", "/organizations/:org_id/sso", BoundPolicy::AllowInOrg),
    route(
        "GET",
        "/organizations/:org_id/sso/link-status",
        BoundPolicy::AllowInOrg,
    ),
    route("DELETE", "/organizations/:org_id/sso", BoundPolicy::Refuse),
    route(
        "GET",
        "/organizations/:org_id/sso/draft",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/sso/draft",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/draft/submit",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/draft/approve",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/sso/status",
        BoundPolicy::AllowInOrg,
    ),
    // The IT setup link (phase D): an SSO-bound session never issues, reads or revokes it.
    route(
        "POST",
        "/organizations/:org_id/setup-link",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/setup-link",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/setup-link",
        BoundPolicy::Refuse,
    ),
    // Directory sync (phase E): an SSO-bound session of this organization may read the summary and
    // never change anything.
    route(
        "POST",
        "/organizations/:org_id/directory",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/directory",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "GET",
        "/organizations/:org_id/directory/users",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "GET",
        "/organizations/:org_id/directory/groups",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/directory/dry-run",
        BoundPolicy::Refuse,
    ),
    route(
        "PUT",
        "/organizations/:org_id/directory/state",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/directory/mappings",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "PUT",
        "/organizations/:org_id/directory/mappings",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/directory/mappings/:mapping_id",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/directory/tokens",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/directory/tokens/:token_id",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/key-change/carry-over",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/policy",
        BoundPolicy::AllowInOrg,
    ),
    route("PUT", "/organizations/:org_id/policy", BoundPolicy::Refuse),
    route(
        "GET",
        "/organizations/:org_id/sso/tests",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/tests",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/saml",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/saml/refresh-metadata",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/saml/prepare",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/saml/sp-key/rotate",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/saml/sp-key/promote",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/saml/sp-key/revoke",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/sso/saml/sp-key/next",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/oidc",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/sso/oidc/refresh",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/domains",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/domains",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/domains/:domain_id/verify",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/domains/:domain_id/approve",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/domains/:domain_id",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/members",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/members",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "PUT",
        "/organizations/:org_id/members/:user_id",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/members/:user_id",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/children",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/tree",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "PUT",
        "/organizations/:org_id/members/:user_id/roles",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/invitations",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "GET",
        "/organizations/:org_id/invitations",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/invitations/:invitation_id",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/invitations/bulk",
        BoundPolicy::AllowInOrg,
    ),
    route(
        "POST",
        "/organizations/:org_id/invitations/:invitation_id/resend",
        BoundPolicy::AllowInOrg,
    ),
    route("POST", "/organizations/:org_id/leave", BoundPolicy::Refuse),
    route(
        "POST",
        "/organizations/:org_id/transfer-ownership",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/invitations/:token/accept",
        BoundPolicy::Refuse,
    ),
    route("GET", "/organizations/:org_id/jit", BoundPolicy::Refuse),
    route("PUT", "/organizations/:org_id/jit", BoundPolicy::Refuse),
    route(
        "GET",
        "/organizations/:org_id/scopes",
        BoundPolicy::AllowInOrg,
    ),
    // Custom roles: a session the IdP proved employment for never writes a role (it could give
    // itself power); it reads the roles through the scopes route above.
    route("POST", "/organizations/:org_id/roles", BoundPolicy::Refuse),
    route(
        "PUT",
        "/organizations/:org_id/roles/:role_id",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/roles/:role_id",
        BoundPolicy::Refuse,
    ),
    route("GET", "/organizations/:org_id/audit", BoundPolicy::Refuse),
    route(
        "GET",
        "/organizations/:org_id/audit/export",
        BoundPolicy::Refuse,
    ),
    route("GET", "/organization-scopes", BoundPolicy::Refuse),
    // API keys and machine apps are standing credentials: a session the IdP proved employment
    // for never makes or lists them (Wave 4, T15).
    route(
        "GET",
        "/organizations/:org_id/api-keys",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/api-keys",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/api-keys/:key_id",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/developer/scopes",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/machine-apps",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/machine-apps",
        BoundPolicy::Refuse,
    ),
    route(
        "PATCH",
        "/organizations/:org_id/machine-apps/:client_id",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/machine-apps/:client_id",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/machine-apps/:client_id/credentials",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/machine-apps/:client_id/credentials/:credential_id",
        BoundPolicy::Refuse,
    ),
    // An organization's own webhooks send events to a destination it names: a session the IdP
    // proved employment for never lists, reads or changes them (`org-webhooks.md`).
    route(
        "GET",
        "/organizations/:org_id/webhooks",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/webhooks",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/webhooks/:id",
        BoundPolicy::Refuse,
    ),
    route(
        "PATCH",
        "/organizations/:org_id/webhooks/:id",
        BoundPolicy::Refuse,
    ),
    route(
        "DELETE",
        "/organizations/:org_id/webhooks/:id",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/webhooks/:id/rotate-secret",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/webhooks/:id/test",
        BoundPolicy::Refuse,
    ),
    route(
        "GET",
        "/organizations/:org_id/webhooks/:id/deliveries",
        BoundPolicy::Refuse,
    ),
    route(
        "POST",
        "/organizations/:org_id/webhooks/:id/deliveries/:delivery_id/replay",
        BoundPolicy::Refuse,
    ),
    route("GET", "/account/consents", BoundPolicy::Refuse),
    route("POST", "/account/consents", BoundPolicy::AllowBoundView),
    route("DELETE", "/account/consents/:purpose", BoundPolicy::Refuse),
    route("GET", "/account/legal/pending", BoundPolicy::Allow),
    route("GET", "/account/rights-requests", BoundPolicy::Refuse),
    route("POST", "/account/rights-requests", BoundPolicy::Refuse),
];

/// What guards a route. Only `Protected` routes carry a bound-session policy; the others are
/// recorded so a test can walk every route the router serves (Wave 4, R1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteClass {
    /// Behind `auth_middleware`: declared in [`PROTECTED_ROUTES`].
    Protected,
    /// No credential needed (rate limited); some read a cookie or body of their own.
    Public,
    /// Behind `admin_middleware` (the console's cookie session).
    Admin,
    /// Behind `service_middleware` (`/internal/*`, a first-party machine client).
    Service,
    /// Behind `developer_middleware` (`/developer/v1/*`), outside `auth_middleware`: no policy.
    Developer,
    /// Behind `userinfo_middleware`.
    Userinfo,
    /// The enterprise SSO setup-link portal (`/setup/*`): behind `setup_origin_layer`, and, past
    /// the two public sign-in routes, `setup_middleware` (the setup cookie only).
    Setup,
    /// SCIM 2.0 directory sync (`/scim/v2/:directory_id/*`, phase E): behind `scim_middleware`
    /// (a directory token only), outside `auth_middleware`, so never in [`PROTECTED_ROUTES`].
    Scim,
}

/// A route as a [`ClassedRoutes`] builder recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Recorded {
    pub class: RouteClass,
    pub method: &'static str,
    pub path: &'static str,
}

/// Builder for one group of routes: `.get(path, handler)`, `.post(...)`, `.put(...)`,
/// `.patch(...)`, `.delete(...)`, and the same with a `_with` suffix and a function that wraps the
/// one-method router (a `route_layer`). It registers the route and records its class, method and
/// path, so what is recorded is what is served: there is no separate list to keep in step.
/// Another method on the same path is another call. `routes.rs` registers every route through
/// one of these; a test fails on a raw `.route(` there.
pub struct ClassedRoutes {
    class: RouteClass,
    router: Router<AppState>,
    recorded: Vec<Recorded>,
}

macro_rules! method_builders {
    ($(($method:literal, $plain:ident, $with:ident, $routing:ident)),* $(,)?) => {
        $(
            pub fn $plain<H, T>(self, path: &'static str, handler: H) -> Self
            where
                H: Handler<T, AppState>,
                T: 'static,
            {
                self.add($method, path, axum::routing::$routing(handler))
            }

            /// As the plain method, with `wrap` applied to the one-method router first.
            /// (Not every method has a gated route yet.)
            #[allow(dead_code)]
            pub fn $with<H, T, F>(self, path: &'static str, handler: H, wrap: F) -> Self
            where
                H: Handler<T, AppState>,
                T: 'static,
                F: FnOnce(MethodRouter<AppState>) -> MethodRouter<AppState>,
            {
                self.add($method, path, wrap(axum::routing::$routing(handler)))
            }
        )*
    };
}

impl ClassedRoutes {
    fn with_class(class: RouteClass) -> Self {
        Self {
            class,
            router: Router::new(),
            recorded: Vec::new(),
        }
    }

    pub fn protected() -> Self {
        Self::with_class(RouteClass::Protected)
    }

    pub fn public() -> Self {
        Self::with_class(RouteClass::Public)
    }

    pub fn admin() -> Self {
        Self::with_class(RouteClass::Admin)
    }

    pub fn service() -> Self {
        Self::with_class(RouteClass::Service)
    }

    pub fn userinfo() -> Self {
        Self::with_class(RouteClass::Userinfo)
    }

    pub fn developer() -> Self {
        Self::with_class(RouteClass::Developer)
    }

    pub fn setup() -> Self {
        Self::with_class(RouteClass::Setup)
    }

    pub fn scim() -> Self {
        Self::with_class(RouteClass::Scim)
    }

    /// Every method on `path` (the SCIM catch-alls); recorded with the method `ANY`.
    pub fn any<H, T>(self, path: &'static str, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.add("ANY", path, axum::routing::any(handler))
    }

    fn add(
        mut self,
        method: &'static str,
        path: &'static str,
        handler: MethodRouter<AppState>,
    ) -> Self {
        self.router = self.router.route(path, handler);
        self.recorded.push(Recorded {
            class: self.class,
            method,
            path,
        });
        self
    }

    method_builders!(
        ("GET", get, get_with, get),
        ("POST", post, post_with, post),
        ("PUT", put, put_with, put),
        ("PATCH", patch, patch_with, patch),
        ("DELETE", delete, delete_with, delete),
    );

    /// The router (to layer and merge); the routes recorded are appended to `into`.
    pub fn mount(self, into: &mut Vec<Recorded>) -> Router<AppState> {
        into.extend(self.recorded);
        self.router
    }
}

/// Compare the recorded `Protected` routes with [`PROTECTED_ROUTES`]: `Err` names every route
/// registered but not declared, declared but not registered, and declared twice. Routes of any
/// other class have no declaration and are not looked at.
pub fn verify_declared(recorded: &[Recorded]) -> Result<(), String> {
    use std::collections::BTreeSet;
    let recorded: Vec<(&'static str, &'static str)> = recorded
        .iter()
        .filter(|r| r.class == RouteClass::Protected)
        .map(|r| (r.method, r.path))
        .collect();
    let registered: BTreeSet<(&'static str, &'static str)> = recorded.iter().copied().collect();
    let declared: BTreeSet<(&'static str, &'static str)> = PROTECTED_ROUTES
        .iter()
        .map(|r| (r.method, r.path))
        .collect();
    let mut problems = Vec::new();
    for (method, path) in registered.difference(&declared) {
        problems.push(format!(
            "{method} {path} is registered but has no bound policy"
        ));
    }
    for (method, path) in declared.difference(&registered) {
        problems.push(format!(
            "{method} {path} has a bound policy but is not registered"
        ));
    }
    if registered.len() != recorded.len() {
        problems.push("a protected route is registered twice".to_string());
    }
    if declared.len() != PROTECTED_ROUTES.len() {
        problems.push("a protected route is declared twice".to_string());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_has_no_duplicates_and_every_path_is_absolute() {
        let mut seen = std::collections::BTreeSet::new();
        for r in PROTECTED_ROUTES {
            assert!(r.path.starts_with('/'), "{}", r.path);
            assert!(
                seen.insert((r.method, r.path)),
                "{} {} twice",
                r.method,
                r.path
            );
        }
        // Org-scoped routes are the only AllowInOrg ones, and each has an `:org_id` to check.
        for r in PROTECTED_ROUTES
            .iter()
            .filter(|r| r.bound == BoundPolicy::AllowInOrg)
        {
            assert!(r.path.contains("/:org_id"), "{} {}", r.method, r.path);
        }
    }

    #[test]
    fn verify_declared_names_every_difference() {
        let protected = |method, path| Recorded {
            class: RouteClass::Protected,
            method,
            path,
        };
        let mut recorded: Vec<Recorded> = PROTECTED_ROUTES
            .iter()
            .map(|r| protected(r.method, r.path))
            .collect();
        assert!(verify_declared(&recorded).is_ok());
        recorded.push(protected("GET", "/brand-new-route"));
        let err = verify_declared(&recorded).unwrap_err();
        assert!(
            err.contains("GET /brand-new-route is registered but has no bound policy"),
            "{err}"
        );
        recorded.pop();
        let removed = recorded.pop().unwrap();
        let err = verify_declared(&recorded).unwrap_err();
        assert!(
            err.contains(&format!(
                "{} {} has a bound policy but is not registered",
                removed.method, removed.path
            )),
            "{err}"
        );
        recorded.push(removed);
        recorded.push(removed);
        assert!(verify_declared(&recorded)
            .unwrap_err()
            .contains("registered twice"));
    }

    #[test]
    fn verify_declared_ignores_non_protected_routes() {
        let mut recorded: Vec<Recorded> = PROTECTED_ROUTES
            .iter()
            .map(|r| Recorded {
                class: RouteClass::Protected,
                method: r.method,
                path: r.path,
            })
            .collect();
        for (class, method, path) in [
            (RouteClass::Public, "POST", "/login"),
            (RouteClass::Admin, "GET", "/admin/users"),
            (RouteClass::Service, "POST", "/internal/step-up/consume"),
            (RouteClass::Developer, "GET", "/developer/v1/events"),
            (RouteClass::Userinfo, "GET", "/userinfo"),
            (RouteClass::Setup, "GET", "/setup/state"),
            // The same path and method as a protected route, in another class: still not
            // checked against the table, and not a duplicate of the protected one.
            (RouteClass::Public, "GET", "/profile"),
        ] {
            recorded.push(Recorded {
                class,
                method,
                path,
            });
        }
        assert!(verify_declared(&recorded).is_ok());
        // A protected route with no declaration is still refused.
        recorded.push(Recorded {
            class: RouteClass::Protected,
            method: "GET",
            path: "/brand-new-route",
        });
        assert!(verify_declared(&recorded)
            .unwrap_err()
            .contains("GET /brand-new-route is registered but has no bound policy"));
    }

    #[test]
    fn an_undeclared_route_has_no_policy() {
        assert_eq!(
            policy_for("GET", "/security-score"),
            Some(BoundPolicy::Refuse)
        );
        assert_eq!(policy_for("POST", "/switch-org"), Some(BoundPolicy::Allow));
        assert_eq!(policy_for("GET", "/brand-new-route"), None);
        assert_eq!(policy_for("PATCH", "/profile"), None);
    }
}
