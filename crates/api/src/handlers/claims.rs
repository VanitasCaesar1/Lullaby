//! The one place that builds the `lullaby` block of an access token.
//!
//! Every login, refresh and token-exchange path calls [`build_lullaby_claims_for_session`] so the global
//! roles, the active organization and the `tenants` list cannot drift between them.
//!
//! `lullaby.tenants` lists the user's active organization memberships (at most
//! [`MAX_TENANTS`], first by join date) with their role names and effective scopes (own and
//! inherited from ancestor organizations). It is a convenience for clients and gateways; the
//! organization endpoints in this service still read scopes from the database per request.
//!
//! Size: the encoded claims stay under [`MAX_ENCODED_CLAIMS_BYTES`] (about 4 KB with header
//! and signature). When the block would not fit, scopes are dropped first, from the last tenant
//! toward the first and only as many as needed (roles stay), then tenants from the end of the
//! list; either way `tenants_truncated` is set.

use lullaby_common::jwt_template::{JwtTemplate, RenderInput, MAX_CUSTOM_BYTES};
use lullaby_common::MemberStatus;
use lullaby_core::jwt::LullabyTenant;
use lullaby_core::{LullabyActiveOrg, LullabyClaims};
use lullaby_storage::organizations::UserTenant;
use uuid::Uuid;

use crate::sso_binding::SessionBinding;
use crate::AppState;

/// Memberships listed in `lullaby.tenants`.
pub const MAX_TENANTS: usize = 20;
/// Budget for the base64url-encoded claims segment of the token. With the JWT header and an
/// RS256 signature (about 500 characters) the token stays under 4096 bytes.
pub const MAX_ENCODED_CLAIMS_BYTES: usize = 3500;
/// Encoded bytes kept free for the claims outside `lullaby` (sub, email, name, phone, iss, aud,
/// amr, sid, ...).
const OTHER_CLAIMS_RESERVE_BYTES: usize = 600;

/// What one mint asks the claims builder for: the person, the session's binding, the active
/// organization and the client the token is minted for (a params struct: the builder outgrew
/// five positional arguments).
#[derive(Debug, Clone, Copy)]
pub struct ClaimsRequest<'a> {
    pub user_id: Uuid,
    pub binding: &'a SessionBinding,
    /// The session's active organization, when it has one.
    pub active_org: Option<Uuid>,
    /// The organization type a session already carries (it overrides the type derived from the
    /// member's role).
    pub org_type_hint: Option<&'a str>,
    /// The client the access token is minted for, when it is minted for one. A client with a JWT
    /// template gets `lullaby.custom`; `None` (impersonation, hosted-page sessions, a token that
    /// is not bound to a client, a read that is not a mint) never does.
    pub client_id: Option<&'a str>,
}

impl<'a> ClaimsRequest<'a> {
    pub fn new(user_id: Uuid, binding: &'a SessionBinding) -> Self {
        Self {
            user_id,
            binding,
            active_org: None,
            org_type_hint: None,
            client_id: None,
        }
    }

    pub fn org(mut self, active_org: Option<Uuid>, org_type_hint: Option<&'a str>) -> Self {
        self.active_org = active_org;
        self.org_type_hint = org_type_hint;
        self
    }

    pub fn client(mut self, client_id: Option<&'a str>) -> Self {
        self.client_id = client_id;
        self
    }
}

/// Where `with_template` gets the template from.
#[derive(Clone, Copy)]
enum TemplateSource<'a> {
    /// The stored template of the request's client (every mint).
    Stored,
    /// This one (the console's preview), whatever the client has stored.
    Given(&'a JwtTemplate),
}

/// Build the `lullaby` claims for the session a token is minted for: the only public claim
/// builder (enterprise SSO design §A.5), so a minter cannot forget the binding.
///
/// Not bound: global roles, every active membership as `tenants`, and, when `active_org` is set
/// and the user is an active member of it, the active organization with its permissions (legacy
/// role permissions plus effective scopes). `org_type_hint` is the organization kind a session
/// already carries (it overrides the kind read from the organization).
///
/// Bound (`binding.sso_org_id = O`): no global roles, `tenants` only O (when the seat is
/// active), `active_org` O or none (another organization is dropped), `mfa_enabled` false, and
/// `sso_org = O`. The block is always present, so a gateway can see the binding.
///
/// With a `client_id` that has a JWT template, `lullaby.custom` carries the template's claims
/// (module [`lullaby_common::jwt_template`]). They read the person's public metadata and the
/// session's *active* organization as this function resolved it, so a bound session reads only
/// its bound organization; private metadata is not reachable. They are placed after the public
/// metadata, so they never displace it.
///
/// `None` when the user has no global roles, no tenants and no active organization and is not
/// bound, so a plain user's token has no `lullaby` block, as before. Storage failures are logged
/// and leave the affected part out; they never fail a sign-in.
pub async fn build_lullaby_claims_for_session(
    state: &AppState,
    req: &ClaimsRequest<'_>,
) -> Option<LullabyClaims> {
    match req.binding.sso_org_id {
        None => build_unbound(state, req, TemplateSource::Stored).await,
        Some(org_id) => Some(build_bound(state, req, org_id).await),
    }
}

/// What the console's preview shows: the `lullaby.custom` block a person would get from
/// `template`, as an unbound sign-in with `org_id` active would build it, the size rules
/// included. Nothing is saved and no token is made.
pub(crate) struct Preview {
    pub custom: Option<serde_json::Map<String, serde_json::Value>>,
    pub custom_truncated: bool,
    /// The person is an active member of the organization asked for.
    pub active_org: bool,
}

pub(crate) async fn preview_template(
    state: &AppState,
    user_id: Uuid,
    org_id: Option<Uuid>,
    template: &JwtTemplate,
) -> Preview {
    let binding = SessionBinding::fresh_sign_in();
    let req = ClaimsRequest::new(user_id, &binding).org(org_id, None);
    let claims = build_unbound(state, &req, TemplateSource::Given(template)).await;
    match claims {
        Some(c) => Preview {
            active_org: c.active_org.is_some(),
            custom_truncated: c.custom_truncated,
            custom: c.custom,
        },
        None => Preview {
            custom: None,
            custom_truncated: false,
            active_org: false,
        },
    }
}

async fn build_unbound(
    state: &AppState,
    req: &ClaimsRequest<'_>,
    source: TemplateSource<'_>,
) -> Option<LullabyClaims> {
    let user_id = req.user_id;
    // Global roles from `user_global_roles`. See AppState::resolve_global_roles.
    let global_roles = state.resolve_global_roles(user_id).await;
    let (tenants, more) = load_tenants(state, user_id, MAX_TENANTS).await;
    let active = match req.active_org {
        Some(org_id) => resolve_active_org(state, user_id, org_id, req.org_type_hint).await,
        None => None,
    };
    let claims = assemble(global_roles, tenants, more, active.clone());
    let (claims, user_metadata) = with_user_extras(state, user_id, claims).await;
    with_template(
        state,
        req,
        source,
        claims,
        user_metadata.as_ref(),
        active.as_ref(),
    )
    .await
}

/// Memberships scanned for a bound session, so its organization is found even when the person
/// has more seats than [`MAX_TENANTS`].
const BOUND_TENANT_SCAN: usize = 1000;

async fn build_bound(state: &AppState, req: &ClaimsRequest<'_>, sso_org_id: Uuid) -> LullabyClaims {
    let user_id = req.user_id;
    let (tenants, _) = load_tenants(state, user_id, BOUND_TENANT_SCAN).await;
    let tenants: Vec<UserTenant> = tenants
        .into_iter()
        .filter(|t| t.organization_id == sso_org_id)
        .collect();
    // Only the bound organization is ever the active one, so a template's `org` sources can
    // never read another.
    let active = match req.active_org {
        Some(org_id) if org_id == sso_org_id => {
            resolve_active_org(state, user_id, org_id, req.org_type_hint).await
        }
        _ => None,
    };
    let claims = assemble(Vec::new(), tenants, false, active.clone());
    let (claims, user_metadata) = with_user_extras(state, user_id, claims).await;
    let claims = with_template(
        state,
        req,
        TemplateSource::Stored,
        claims,
        user_metadata.as_ref(),
        active.as_ref(),
    )
    .await;
    let mut claims = claims.unwrap_or_default();
    claims.mfa_enabled = false;
    claims.sso_org = Some(sso_org_id.to_string());
    claims
}

async fn load_tenants(state: &AppState, user_id: Uuid, limit: usize) -> (Vec<UserTenant>, bool) {
    match state
        .storage
        .organizations()
        .user_tenants(user_id, limit)
        .await
    {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(user_id = %user_id, error = %e, "Failed to load tenants for token claims");
            (Vec::new(), false)
        }
    }
}

/// The parts that belong to the person and not to a session's organization: the seat-change
/// version and the public metadata an administrator set for apps. The metadata is returned too
/// (a template reads it whether or not it fit the token).
async fn with_user_extras(
    state: &AppState,
    user_id: Uuid,
    claims: Option<LullabyClaims>,
) -> (Option<LullabyClaims>, Option<serde_json::Value>) {
    let version = match state.storage.authz_outbox().authz_version(user_id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(user_id = %user_id, error = %e, "Failed to read authz_version for token claims");
            0
        }
    };
    let claims = with_authz_version(claims, version);
    let public = match state.storage.user_admin().public_metadata(user_id).await {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(user_id = %user_id, error = %e, "Failed to load public metadata for token claims");
            None
        }
    };
    (with_public_metadata(claims, public.clone()), public)
}

/// Render the JWT template of the client the token is minted for, if it has one, into
/// `lullaby.custom`. One primary-key read per mint with a client id (no cache), and the database
/// is asked for the organization only when the template names it. A read failure, or a stored
/// template that no longer validates (the row was written around the model), leaves the claims
/// as they were and is logged: a mint never fails because of a template.
async fn with_template(
    state: &AppState,
    req: &ClaimsRequest<'_>,
    source: TemplateSource<'_>,
    claims: Option<LullabyClaims>,
    user_metadata: Option<&serde_json::Value>,
    active: Option<&LullabyActiveOrg>,
) -> Option<LullabyClaims> {
    let loaded;
    let template = match source {
        TemplateSource::Given(template) => template,
        TemplateSource::Stored => {
            let Some(client_id) = req.client_id else {
                return claims;
            };
            let stored = match state.storage.jwt_templates().get(client_id).await {
                Ok(Some(stored)) => stored,
                Ok(None) => return claims,
                Err(e) => {
                    tracing::error!(client_id = %client_id, error = %e, "Failed to read the JWT template");
                    return claims;
                }
            };
            loaded = match JwtTemplate::from_stored(&stored.claims) {
                Ok(template) => template,
                Err(e) => {
                    tracing::error!(client_id = %client_id, error = %e, "Stored JWT template is invalid; ignored");
                    return claims;
                }
            };
            &loaded
        }
    };
    let needs = template.needs();
    let org_id = active
        .filter(|_| needs.org)
        .and_then(|a| Uuid::parse_str(&a.id).ok());
    let orgs = state.storage.organizations();
    let record = match org_id.filter(|_| needs.org_record) {
        Some(id) => orgs.get_organization(id).await.unwrap_or_else(|e| {
            tracing::error!(org_id = %id, error = %e, "Failed to read the organization for a JWT template");
            None
        }),
        None => None,
    };
    let org_metadata = match org_id.filter(|_| needs.org_metadata) {
        Some(id) => orgs.public_metadata(id).await.unwrap_or_else(|e| {
            tracing::error!(org_id = %id, error = %e, "Failed to read organization metadata for a JWT template");
            None
        }),
        None => None,
    };
    let roles: Option<Vec<String>> = match org_id.filter(|_| needs.roles) {
        Some(id) => match orgs.list_member_roles(id, req.user_id).await {
            Ok(found) => Some(found.into_iter().map(|r| r.name).collect()),
            Err(e) => {
                tracing::error!(org_id = %id, error = %e, "Failed to read member roles for a JWT template");
                None
            }
        },
        None => None,
    };
    let kind = record.as_ref().map(|o| o.kind.as_str());
    let render_org =
        active
            .zip(org_id)
            .map(|(active, _)| lullaby_common::jwt_template::RenderOrg {
                id: active.id.as_str(),
                slug: record.as_ref().map(|o| o.slug.as_str()),
                kind,
                public_metadata: org_metadata.as_ref(),
                role: Some(active.role.as_str()),
                roles: roles.as_deref(),
            });
    let custom = template.render(&RenderInput {
        user_public_metadata: user_metadata,
        org: render_org,
    });
    with_custom_claims(claims, custom)
}

/// Place the rendered template claims after the public metadata: they ride in `custom` when the
/// block is at most [`MAX_CUSTOM_BYTES`] (compact JSON, the cap `public_metadata` has) and the
/// claims still fit the token's budget with it; otherwise the block is dropped and
/// `custom_truncated` says so, and what the token already carried (metadata, seats) is untouched.
/// Nothing rendered changes nothing.
pub(crate) fn with_custom_claims(
    claims: Option<LullabyClaims>,
    custom: serde_json::Map<String, serde_json::Value>,
) -> Option<LullabyClaims> {
    if custom.is_empty() {
        return claims;
    }
    let size = serde_json::to_vec(&custom).map_or(usize::MAX, |v| v.len());
    let mut claims = claims.unwrap_or_default();
    if size > MAX_CUSTOM_BYTES {
        claims.custom_truncated = true;
        return Some(claims);
    }
    claims.custom = Some(custom);
    if !fits(&claims) {
        claims.custom = None;
        claims.custom_truncated = true;
    }
    Some(claims)
}

/// Add the user's public metadata to the claims when it fits the token's size budget; the
/// tenants were already fitted without it, so metadata never displaces seats. When it does not
/// fit it is left out and `public_metadata_truncated` says so. `None` metadata changes nothing.
pub(crate) fn with_public_metadata(
    claims: Option<LullabyClaims>,
    metadata: Option<serde_json::Value>,
) -> Option<LullabyClaims> {
    let Some(metadata) = metadata else {
        return claims;
    };
    let mut claims = claims.unwrap_or_default();
    claims.public_metadata = Some(metadata);
    if !fits(&claims) {
        claims.public_metadata = None;
        claims.public_metadata_truncated = true;
    }
    Some(claims)
}

/// Carry `version` when there is one to carry; a user who never had a seat change keeps the
/// token shape they had.
pub(crate) fn with_authz_version(
    claims: Option<LullabyClaims>,
    version: i64,
) -> Option<LullabyClaims> {
    if version <= 0 {
        return claims;
    }
    let mut claims = claims.unwrap_or_default();
    claims.authz_version = Some(version);
    Some(claims)
}

/// Mark the claims as belonging to a user with MFA enrolled, creating them if needed.
pub fn with_mfa_enabled(claims: Option<LullabyClaims>, enrolled: bool) -> Option<LullabyClaims> {
    // A bound session carries only what its IdP proved: never an enrolment flag.
    if !enrolled || claims.as_ref().is_some_and(|c| c.sso_org.is_some()) {
        return claims;
    }
    let mut claims = claims.unwrap_or_default();
    claims.mfa_enabled = true;
    Some(claims)
}

async fn resolve_active_org(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
    org_type_hint: Option<&str>,
) -> Option<LullabyActiveOrg> {
    let orgs = state.storage.organizations();
    // Only an active member gets an organization context; a suspended or invited one does not.
    match orgs.get_member(org_id, user_id).await {
        Ok(Some(m)) if m.status == MemberStatus::Active => {}
        _ => return None,
    }
    let rbac = state.storage.rbac();
    let membership = rbac.get_org_membership(user_id, org_id).await.ok()??;
    let mut permissions = rbac
        .resolve_org_permissions(user_id, org_id)
        .await
        .unwrap_or_default();
    permissions.extend(
        orgs.effective_scopes(org_id, user_id)
            .await
            .unwrap_or_default(),
    );
    permissions.sort();
    permissions.dedup();
    Some(LullabyActiveOrg {
        id: org_id.to_string(),
        org_type: org_type_hint
            .map(str::to_string)
            .unwrap_or(membership.org_type),
        role: membership.role,
        permissions,
    })
}

/// Put the pieces together and fit them into the size budget. Pure, so it is unit-tested.
pub(crate) fn assemble(
    global_roles: Vec<String>,
    tenants: Vec<UserTenant>,
    more_than_cap: bool,
    active_org: Option<LullabyActiveOrg>,
) -> Option<LullabyClaims> {
    if global_roles.is_empty() && tenants.is_empty() && active_org.is_none() {
        return None;
    }
    let listed: Vec<LullabyTenant> = tenants
        .into_iter()
        .take(MAX_TENANTS)
        .map(|t| LullabyTenant {
            id: t.organization_id.to_string(),
            kind: t.kind.as_str().to_string(),
            slug: t.slug,
            roles: t.roles,
            scopes: t.scopes,
        })
        .collect();
    let mut claims = LullabyClaims {
        mfa_enabled: false,
        global_roles,
        active_org,
        tenants: if listed.is_empty() {
            None
        } else {
            Some(listed)
        },
        tenants_truncated: more_than_cap,
        authz_version: None,
        public_metadata: None,
        public_metadata_truncated: false,
        custom: None,
        custom_truncated: false,
        sso_org: None,
    };
    fit_to_budget(&mut claims);
    Some(claims)
}

fn encoded_len(claims: &LullabyClaims) -> usize {
    serde_json::to_vec(claims)
        .map(|json| (json.len() * 4).div_ceil(3))
        .unwrap_or(usize::MAX)
}

fn fits(claims: &LullabyClaims) -> bool {
    encoded_len(claims).saturating_add(OTHER_CLAIMS_RESERVE_BYTES) <= MAX_ENCODED_CLAIMS_BYTES
}

/// Shrink `tenants` until the claims fit. First the scopes, from the **last** tenant toward the
/// first: clear one tenant's scopes, check, and stop as soon as the claims fit, so the oldest
/// memberships keep theirs and one organization's wide custom role cannot empty everyone else's
/// scopes (it used to clear every tenant's at once). Only when every tenant's scopes are gone
/// and the claims still do not fit are whole tenants dropped, from the end of the list. Sets
/// `tenants_truncated` when anything was trimmed or dropped (no other flag: a tenant with an
/// empty `scopes` list in a truncated token may have had some). Anything that needs exact scopes
/// reads the database (`require_manage`) or `active_org`, never this list.
pub(crate) fn fit_to_budget(claims: &mut LullabyClaims) {
    if fits(claims) {
        return;
    }
    let count = match claims.tenants.as_ref() {
        Some(tenants) => tenants.len(),
        None => return,
    };
    claims.tenants_truncated = true;
    for i in (0..count).rev() {
        let Some(tenant) = claims.tenants.as_mut().and_then(|t| t.get_mut(i)) else {
            continue;
        };
        if tenant.scopes.is_empty() {
            continue;
        }
        tenant.scopes.clear();
        if fits(claims) {
            return;
        }
    }
    while !fits(claims) {
        let Some(tenants) = claims.tenants.as_mut() else {
            return;
        };
        if tenants.pop().is_none() {
            claims.tenants = None;
            return;
        }
        if tenants.is_empty() {
            claims.tenants = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::OrganizationKind;
    use lullaby_core::JwtService;
    use serde_json::Value;

    #[test]
    fn public_metadata_rides_in_the_lullaby_block_and_nothing_else_does() {
        let meta = serde_json::json!({"plan": "pro", "beta": true});
        // A user with no roles still gets the block when there is metadata.
        let claims = with_public_metadata(None, Some(meta.clone())).unwrap();
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["public_metadata"], meta);
        assert!(json.get("public_metadata_truncated").is_none());
        // No metadata: the token keeps its shape.
        assert!(with_public_metadata(None, None).is_none());
        let plain = assemble(vec!["user".into()], vec![], false, None);
        let json = serde_json::to_value(with_public_metadata(plain, None).unwrap()).unwrap();
        assert!(json.get("public_metadata").is_none());
    }

    #[test]
    fn public_metadata_that_does_not_fit_is_left_out_and_flagged() {
        let heavy: Vec<UserTenant> = (0..20).map(|n| tenant(n, 0)).collect();
        let claims = assemble(vec!["user".into()], heavy, false, None);
        let tenants_before = claims.as_ref().unwrap().tenants.as_ref().unwrap().len();
        let big = serde_json::json!({ "blob": "x".repeat(3000) });
        let claims = with_public_metadata(claims, Some(big)).unwrap();
        assert!(claims.public_metadata.is_none());
        assert!(claims.public_metadata_truncated);
        // The seats were not touched to make room.
        assert_eq!(claims.tenants.unwrap().len(), tenants_before);
    }

    #[test]
    fn authz_version_is_carried_only_once_there_is_one() {
        assert!(with_authz_version(None, 0).is_none());
        let claims = with_authz_version(None, 3).unwrap();
        assert_eq!(claims.authz_version, Some(3));
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["authz_version"], 3);
        let unchanged =
            serde_json::to_value(with_authz_version(Some(LullabyClaims::default()), 0).unwrap())
                .unwrap();
        assert!(unchanged.get("authz_version").is_none());
    }

    fn custom_of(claims: Value) -> serde_json::Map<String, Value> {
        JwtTemplate::parse(&serde_json::json!({ "claims": claims }))
            .unwrap()
            .render(&RenderInput::default())
    }

    /// `n` claims of a literal of `len` characters each.
    fn literals(n: usize, len: usize) -> serde_json::Map<String, Value> {
        let claims: serde_json::Map<String, Value> = (0..n)
            .map(|i| {
                (
                    format!("c{i}"),
                    serde_json::json!({"literal": "x".repeat(len)}),
                )
            })
            .collect();
        custom_of(Value::Object(claims))
    }

    #[test]
    fn custom_cannot_shadow_roles() {
        // Names that are registered claims or Lullaby's own: they are plain keys of `custom`.
        let custom = custom_of(serde_json::json!({
            "roles": {"literal": "shadow"},
            "org_id": {"literal": "shadow"},
            "scope": {"literal": "shadow"},
            "sub": {"literal": "shadow"},
            "global_roles": {"literal": "shadow"},
            "tenants": {"literal": "shadow"},
            "active_org": {"literal": "shadow"},
            "mfa_enabled": {"literal": true},
            "sso_org": {"literal": "shadow"},
        }));
        let claims = assemble(vec!["user".into()], vec![], false, None);
        let json = serde_json::to_value(with_custom_claims(claims, custom).unwrap()).unwrap();
        assert_eq!(json["global_roles"], serde_json::json!(["user"]));
        assert_eq!(json["mfa_enabled"], false);
        for name in [
            "tenants",
            "active_org",
            "sso_org",
            "roles",
            "org_id",
            "scope",
            "sub",
        ] {
            assert!(json.get(name).is_none(), "{name} became a top-level key");
        }
        assert_eq!(json["custom"]["roles"], "shadow");
        assert_eq!(json["custom"]["sub"], "shadow");
        assert_eq!(json["custom"]["mfa_enabled"], true);
        assert_eq!(json["custom"]["global_roles"], "shadow");
    }

    #[test]
    fn custom_rides_in_a_block_of_its_own_when_there_is_none_and_nothing_changes_without_it() {
        let custom = custom_of(serde_json::json!({"tier": {"literal": "gold"}}));
        let json = serde_json::to_value(with_custom_claims(None, custom).unwrap()).unwrap();
        assert_eq!(json["custom"], serde_json::json!({"tier": "gold"}));
        assert!(json.get("custom_truncated").is_none());
        // Nothing rendered: the claims are returned as they came, and no block is made.
        assert!(with_custom_claims(None, serde_json::Map::new()).is_none());
        let plain = assemble(vec!["user".into()], vec![], false, None);
        let json = serde_json::to_value(with_custom_claims(plain, serde_json::Map::new()).unwrap())
            .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"mfa_enabled": false, "global_roles": ["user"]})
        );
    }

    #[test]
    fn oversize_drops_block_and_flags() {
        // Nine literals of 120 characters are over the 1,024-byte cap with their names and
        // quotes; the token is nowhere near its own budget.
        let custom = literals(9, 120);
        let compact = serde_json::to_vec(&custom).unwrap().len();
        assert!(compact > MAX_CUSTOM_BYTES, "{compact}");
        let claims = assemble(vec!["user".into()], vec![], false, None);
        assert!(fits(claims.as_ref().unwrap()));
        let claims = with_custom_claims(claims, custom).unwrap();
        assert!(claims.custom.is_none());
        assert!(claims.custom_truncated);
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["custom_truncated"], true);
        assert!(json.get("custom").is_none());
        assert_eq!(json["global_roles"], serde_json::json!(["user"]));
        // Under the cap it is kept.
        let custom = literals(1, 100);
        assert!(serde_json::to_vec(&custom).unwrap().len() <= MAX_CUSTOM_BYTES);
        let kept =
            with_custom_claims(assemble(vec!["user".into()], vec![], false, None), custom).unwrap();
        assert!(kept.custom.is_some() && !kept.custom_truncated);
    }

    #[test]
    fn custom_dropped_before_public_metadata_when_over_budget() {
        // Public metadata sized to the largest blob that still fits next to the seats.
        let seats: Vec<UserTenant> = (0..5).map(|n| tenant(n, 0)).collect();
        let base = assemble(vec!["user".into()], seats, false, None);
        let with_blob = |n: usize| {
            with_public_metadata(
                base.clone(),
                Some(serde_json::json!({ "blob": "x".repeat(n) })),
            )
            .unwrap()
        };
        let mut n = 0;
        while with_blob(n + 16).public_metadata.is_some() {
            n += 16;
        }
        let claims = with_blob(n);
        assert!(claims.public_metadata.is_some());
        assert!(fits(&claims));
        let seats_before = claims.tenants.as_ref().unwrap().len();

        // A custom block that is under its own cap but does not fit next to the metadata is the
        // one that goes; the metadata and the seats stay.
        let custom = literals(7, 120);
        assert!(serde_json::to_vec(&custom).unwrap().len() <= MAX_CUSTOM_BYTES);
        let claims = with_custom_claims(Some(claims), custom).unwrap();
        assert!(claims.custom.is_none());
        assert!(claims.custom_truncated);
        assert!(claims.public_metadata.is_some());
        assert!(!claims.public_metadata_truncated);
        assert_eq!(claims.tenants.unwrap().len(), seats_before);
        assert!(!claims.tenants_truncated);
    }

    fn tenant(n: usize, scopes: usize) -> UserTenant {
        UserTenant {
            organization_id: Uuid::new_v4(),
            kind: if n.is_multiple_of(2) {
                OrganizationKind::Organization
            } else {
                OrganizationKind::Team
            },
            slug: format!("org-{n:02}"),
            roles: vec!["admin".to_string(), "member".to_string()],
            scopes: (0..scopes)
                .map(|i| format!("org:resource{i:02}:write"))
                .collect(),
        }
    }

    #[test]
    fn user_with_nothing_has_no_claims() {
        assert!(assemble(vec![], vec![], false, None).is_none());
    }

    #[test]
    fn no_memberships_leaves_the_existing_shape() {
        let claims = assemble(vec!["user".into()], vec![], false, None).unwrap();
        assert_eq!(
            serde_json::to_value(&claims).unwrap(),
            serde_json::json!({"mfa_enabled": false, "global_roles": ["user"]})
        );
    }

    #[test]
    fn tenants_carry_id_kind_slug_roles_and_scopes() {
        let t = tenant(0, 3);
        let id = t.organization_id.to_string();
        let claims = assemble(vec!["user".into()], vec![t.clone()], false, None).unwrap();
        assert!(!claims.tenants_truncated);
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(
            json["tenants"],
            serde_json::json!([{
                "id": id,
                "kind": "organization",
                "slug": t.slug,
                "roles": ["admin", "member"],
                "scopes": t.scopes,
            }])
        );
        assert!(json.get("tenants_truncated").is_none());
        // A user with memberships but no global role still gets the block.
        assert!(assemble(vec![], vec![t], false, None).is_some());
    }

    #[test]
    fn twenty_short_tenants_fit_and_more_than_the_cap_is_flagged() {
        let twenty: Vec<UserTenant> = (0..20)
            .map(|n| {
                let mut t = tenant(n, 0);
                t.roles = vec!["admin".to_string()];
                t
            })
            .collect();
        let claims = assemble(vec!["user".into()], twenty.clone(), false, None).unwrap();
        assert_eq!(claims.tenants.as_ref().unwrap().len(), 20);
        assert!(!claims.tenants_truncated);

        // The store reports more memberships than it returned.
        let claims = assemble(vec!["user".into()], twenty.clone(), true, None).unwrap();
        assert_eq!(claims.tenants.as_ref().unwrap().len(), 20);
        assert!(claims.tenants_truncated);
        // Handed more than the cap, the helper lists only the first 20.
        let mut many = twenty;
        many.push(tenant(20, 3));
        let claims = assemble(vec!["user".into()], many, true, None).unwrap();
        assert_eq!(claims.tenants.unwrap().len(), 20);
    }

    #[test]
    fn oversize_claims_drop_scopes_first_then_tenants() {
        // 20 tenants with 40 scopes each: far over budget.
        let heavy: Vec<UserTenant> = (0..20).map(|n| tenant(n, 40)).collect();
        let claims = assemble(vec!["user".into()], heavy, false, None).unwrap();
        assert!(claims.tenants_truncated);
        let tenants = claims.tenants.as_ref().unwrap();
        assert!(tenants.iter().all(|t| t.scopes.is_empty()));
        assert!(tenants.iter().all(|t| t.roles == ["admin", "member"]));
        assert!(fits(&claims));

        // Scopes are only dropped when needed: a lighter set keeps them.
        let light: Vec<UserTenant> = (0..5).map(|n| tenant(n, 4)).collect();
        let claims = assemble(vec!["user".into()], light, false, None).unwrap();
        assert!(!claims.tenants_truncated);
        assert!(claims.tenants.unwrap().iter().all(|t| t.scopes.len() == 4));

        // Even without scopes, long slugs can overflow: whole tenants go from the end.
        let mut long: Vec<UserTenant> = (0..20).map(|n| tenant(n, 0)).collect();
        for t in &mut long {
            t.slug = "s".repeat(200);
            t.roles = (0..8).map(|i| format!("custom-role-name-{i}")).collect();
        }
        let first = long[0].organization_id.to_string();
        let claims = assemble(vec!["user".into()], long, false, None).unwrap();
        assert!(claims.tenants_truncated);
        let kept = claims.tenants.as_ref().unwrap();
        assert!(!kept.is_empty() && kept.len() < 20);
        assert_eq!(kept[0].id, first);
        assert!(fits(&claims));
    }

    /// M5 of the custom roles design. A member of twenty organizations whose newest membership
    /// holds a wide custom role used to lose the scopes of **every** tenant when the token went
    /// over budget. Now the trim starts at the last tenant and stops when the claims fit, so the
    /// oldest memberships keep their scopes. This is a token-shape change for anyone near the
    /// budget: the tenant that is cleared is now the newest one with a long list, not all of
    /// them, and `tenants_truncated` says so.
    #[test]
    fn twenty_tenants_near_the_budget_with_one_wide_custom_role_keep_the_oldest_tenants_scopes() {
        const WIDE: [&str; 10] = [
            "org:billing:write",
            "org:credentials:write",
            "org:documents:read",
            "org:documents:write",
            "org:members:read",
            "org:members:write",
            "org:projects:read",
            "org:projects:write",
            "org:reports:write",
            "org:settings:write",
        ];
        // Twenty tenants: the first `small` hold one scope, the newest holds all ten.
        let build = |small: usize| -> Vec<UserTenant> {
            (0..20)
                .map(|n| {
                    let mut t = tenant(n, 0);
                    t.slug = format!("c{n:02}");
                    t.roles = vec!["member".to_string()];
                    t.scopes = match n {
                        19 => WIDE.iter().map(|s| s.to_string()).collect(),
                        n if n < small => vec!["org:members:read".to_string()],
                        _ => Vec::new(),
                    };
                    t
                })
                .collect()
        };
        let as_claims = |tenants: Vec<UserTenant>| LullabyClaims {
            tenants: Some(
                tenants
                    .into_iter()
                    .map(|t| LullabyTenant {
                        id: t.organization_id.to_string(),
                        kind: t.kind.as_str().to_string(),
                        slug: t.slug,
                        roles: t.roles,
                        scopes: t.scopes,
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        // The most small tenants for which the whole is over budget and the whole without the
        // newest tenant's scopes is within it.
        let small = (1..20)
            .rev()
            .find(|small| {
                let over = as_claims(build(*small));
                let mut last_gone = over.clone();
                if let Some(t) = last_gone.tenants.as_mut() {
                    t[19].scopes.clear();
                }
                // The flag is part of the claims and costs bytes of its own.
                last_gone.tenants_truncated = true;
                !fits(&over) && fits(&last_gone)
            })
            .expect("some mix puts twenty tenants just over the budget");

        let claims = assemble(vec!["user".into()], build(small), false, None).unwrap();
        let tenants = claims.tenants.as_ref().unwrap();
        assert_eq!(tenants.len(), 20, "no tenant is dropped");
        assert!(claims.tenants_truncated);
        assert!(
            tenants[19].scopes.is_empty(),
            "the wide tenant is the one trimmed"
        );
        for t in &tenants[..small] {
            assert_eq!(t.scopes, ["org:members:read"], "{} keeps its scope", t.slug);
        }
        assert!(fits(&claims));

        // Trimming goes on toward the first tenant only while the claims are still too big, and
        // whole tenants go only after every list is gone.
        let heavy: Vec<UserTenant> = (0..20).map(|n| tenant(n, 40)).collect();
        let claims = assemble(vec!["user".into()], heavy, false, None).unwrap();
        assert!(claims.tenants.unwrap().iter().all(|t| t.scopes.is_empty()));
    }

    #[test]
    fn worst_case_token_stays_under_4k() {
        let svc = JwtService::with_secret(
            b"test-secret-key-at-least-32-bytes".to_vec(),
            "https://test.lullaby.test".to_string(),
            900,
            3600,
            3600,
        );
        svc.add_expected_audience("test-native");
        let heavy: Vec<UserTenant> = (0..20).map(|n| tenant(n, 40)).collect();
        let active = LullabyActiveOrg {
            id: Uuid::new_v4().to_string(),
            org_type: "organization".into(),
            role: "admin".into(),
            permissions: (0..9)
                .map(|i| format!("org:resource{i:02}:write"))
                .collect(),
        };
        let claims = assemble(
            vec!["user".into(), "admin".into()],
            heavy,
            true,
            Some(active),
        );
        let token = svc
            .create_access_token_with_rbac(
                Uuid::new_v4(),
                "a-rather-long-address-for-a-test-user@example.invalid",
                Some("A Fairly Long Display Name"),
                Some("+919999999999"),
                Some(true),
                claims,
                Some("test-native"),
            )
            .unwrap();
        // HS256 here; RS256 adds about 300 characters of signature, still under 4096.
        assert!(token.len() + 300 < 4096, "token is {} bytes", token.len());
        let back = svc.verify_access_token(&token).unwrap();
        assert!(back.lullaby.unwrap().tenants_truncated);
    }

    #[test]
    fn mfa_marker_creates_or_updates_claims() {
        assert!(with_mfa_enabled(None, false).is_none());
        let made = with_mfa_enabled(None, true).unwrap();
        assert!(made.mfa_enabled && made.global_roles.is_empty());
        let kept = with_mfa_enabled(assemble(vec!["user".into()], vec![], false, None), true);
        let kept = kept.unwrap();
        assert!(kept.mfa_enabled);
        assert_eq!(kept.global_roles, ["user"]);
    }

    /// DB-backed: returns at once when `LULLABY_TEST_DATABASE_URL` is unset.
    #[tokio::test(flavor = "multi_thread")]
    async fn builder_reads_memberships_roles_and_the_active_org_from_the_database() {
        use crate::test_support::{test_database_url, test_state};
        use lullaby_common::{MemberRole, MemberStatus, Organization, OrganizationMember};

        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let store = state.storage.organizations();
        let new_org = |kind| {
            let tag = Uuid::new_v4().simple().to_string();
            let mut org =
                Organization::new(format!("C {tag}"), format!("claims-{tag}"), Uuid::new_v4());
            org.kind = kind;
            org
        };
        let parent = new_org(OrganizationKind::Organization);
        store.create_organization(&parent).await.unwrap();
        let child = store
            .create_child(parent.id, &new_org(OrganizationKind::Department))
            .await
            .unwrap();
        let user = Uuid::new_v4();
        store
            .add_member(&OrganizationMember::new(
                parent.id,
                user,
                MemberRole::Member,
            ))
            .await
            .unwrap();
        let admin = store
            .resolve_role_names(parent.id, &["admin".to_string()])
            .await
            .unwrap();
        store
            .set_member_roles(parent.id, user, &[admin[0].id], None)
            .await
            .unwrap();

        // No active org: tenants only; the child is not a membership, so it is not listed.
        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(user, &crate::sso_binding::SessionBinding::none()),
        )
        .await
        .unwrap();
        assert!(claims.active_org.is_none());
        assert!(claims.global_roles.is_empty());
        let tenants = claims.tenants.unwrap();
        assert_eq!(tenants.len(), 1);
        assert_eq!(tenants[0].id, parent.id.to_string());
        assert_eq!(tenants[0].kind, "organization");
        assert_eq!(tenants[0].roles, ["admin"]);
        // The four scopes of the admin template role (migration 118).
        assert_eq!(tenants[0].scopes.len(), 4);
        assert!(tenants[0]
            .scopes
            .contains(&"org:credentials:write".to_string()));

        // Active org: its permissions come from effective scopes (a superset of the old set).
        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(user, &crate::sso_binding::SessionBinding::none())
                .org(Some(parent.id), None),
        )
        .await
        .unwrap();
        let active = claims.active_org.unwrap();
        assert_eq!(active.id, parent.id.to_string());
        assert_eq!(active.role, "admin");
        // `org_type` is the organization's kind.
        assert_eq!(active.org_type, "organization");
        assert!(active
            .permissions
            .contains(&"org:members:write".to_string()));
        // The org type a session carries wins over the kind read now.
        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(user, &crate::sso_binding::SessionBinding::none())
                .org(Some(parent.id), Some("team")),
        )
        .await
        .unwrap();
        assert_eq!(claims.active_org.unwrap().org_type, "team");

        // An organization the user does not belong to, or a suspended membership, gives no
        // active org (the tenants list is unaffected).
        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(user, &crate::sso_binding::SessionBinding::none())
                .org(Some(child.id), None),
        )
        .await
        .unwrap();
        assert!(claims.active_org.is_none());
        let other = Uuid::new_v4();
        let mut suspended = OrganizationMember::new(parent.id, other, MemberRole::Admin);
        suspended.status = MemberStatus::Suspended;
        store.add_member(&suspended).await.unwrap();
        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(other, &crate::sso_binding::SessionBinding::none())
                .org(Some(parent.id), None),
        )
        .await;
        assert!(claims.map(|c| c.active_org.is_none()).unwrap_or(true));

        // The token round-trips the new claims.
        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(user, &crate::sso_binding::SessionBinding::none())
                .org(Some(parent.id), None),
        )
        .await;
        let token = state
            .jwt_service
            .create_access_token_with_rbac(
                user,
                "t@example.invalid",
                None,
                None,
                None,
                claims,
                None,
            )
            .unwrap();
        let back = state.jwt_service.verify_access_token(&token).unwrap();
        let lullaby = back.lullaby.unwrap();
        assert_eq!(lullaby.tenants.unwrap()[0].id, parent.id.to_string());
        assert!(!lullaby.tenants_truncated);

        for id in [child.id, parent.id] {
            let _ = store.delete_organization(id).await;
        }
    }

    /// DB-backed: returns at once when `LULLABY_TEST_DATABASE_URL` is unset. A custom role adds
    /// scopes to the token (the tenant's list and the active organization's permissions) and
    /// nothing else: no name in `roles`, no `role` text.
    #[tokio::test(flavor = "multi_thread")]
    async fn active_org_permissions_include_custom_scopes() {
        use crate::test_support::{test_database_url, test_state};
        use lullaby_common::{MemberRole, Organization, OrganizationMember};
        use lullaby_storage::org_custom_roles::NewCustomRole;

        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let store = state.storage.organizations();
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(
            format!("CR {tag}"),
            format!("crclaims-{tag}"),
            Uuid::new_v4(),
        );
        store.create_organization(&org).await.unwrap();
        let user = Uuid::new_v4();
        store
            .add_member(&OrganizationMember::new(org.id, user, MemberRole::Member))
            .await
            .unwrap();
        let plain = store
            .resolve_role_names(org.id, &["member".to_string()])
            .await
            .unwrap();
        store
            .set_member_roles(org.id, user, &[plain[0].id], None)
            .await
            .unwrap();
        let roles = state.storage.custom_roles();
        let scopes = vec![
            "org:billing:write".to_string(),
            "org:members:read".to_string(),
        ];
        let role = roles
            .create(&NewCustomRole {
                organization_id: org.id,
                slug: "front-desk-billing",
                display_name: "Front desk plus billing",
                description: None,
                scopes: &scopes,
                actor: None,
            })
            .await
            .unwrap();
        roles
            .set_member_roles(org.id, user, &[role.id], None)
            .await
            .unwrap();

        let claims = build_lullaby_claims_for_session(
            &state,
            &ClaimsRequest::new(user, &crate::sso_binding::SessionBinding::none())
                .org(Some(org.id), None),
        )
        .await
        .unwrap();
        let active = claims.active_org.as_ref().unwrap();
        assert!(active
            .permissions
            .contains(&"org:billing:write".to_string()));
        assert!(active.permissions.contains(&"org:members:read".to_string()));
        let tenants = claims.tenants.as_ref().unwrap();
        assert_eq!(tenants[0].roles, ["member"]);
        assert!(tenants[0].scopes.contains(&"org:billing:write".to_string()));
        // The custom role is only in the scopes: no name of it anywhere in the claims.
        let json = serde_json::to_string(&claims).unwrap();
        assert!(!json.contains("front-desk-billing") && !json.contains("custom:"));

        let _ = store.delete_organization(org.id).await;
    }
}
