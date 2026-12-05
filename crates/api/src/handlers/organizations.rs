//! Organizations v2: hierarchy, member roles, invitations, auto-join by verified email domain
//! and the organization scope vocabulary ([organizations](site/content/docs/concepts/organizations.mdx)).
//!
//! Every route is behind `auth_middleware`. Authorization is by organization scope, resolved
//! per request from the database (`effective_scopes`), never from the token:
//!
//! - manage routes need `org:members:write` or `org:settings:write` on the target
//!   organization, or a global admin account;
//! - read routes (`tree`, `scopes`, `members`) need an active membership of the organization
//!   or of one of its ancestors (an organization's members can read its departments), or a
//!   global admin;
//! - scopes are inherited downwards: whatever a role grants on an organization, write scopes
//!   included, it grants on every department and team below it (`effective_scopes`);
//! - `POST /organizations/invitations/:token/accept` needs only a signed-in user whose
//!   verified email or phone is the one invited.
//!
//! Nobody can grant roles that carry a scope they do not hold themselves (global admins
//! excepted), and auto-join roles may not carry administrative scopes.
//!
//! Audit events: `OrganizationChildCreated`, `OrganizationMemberRolesChanged`,
//! `OrganizationInvitationCreated/Accepted/Revoked`, `OrganizationJitChanged`. Details carry
//! ids only, never an email address or phone number.

use std::collections::{HashMap, HashSet};

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{
    AuditAction, AuditLog, EmailTemplate, InvitationStatus, InviteeKind, MemberStatus,
    Organization, OrganizationInvitation, OrganizationKind, OrganizationMember, OrganizationRole,
    OrganizationScope, OrganizationStatus, UserStatus,
};
use lullaby_storage::org_custom_roles::AdminRoles;
use lullaby_storage::organizations::{
    AcceptOutcome, InvitationCreate, NewInvitation, RotateOutcome,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

const MANAGE_SCOPES: [&str; 2] = ["org:members:write", "org:settings:write"];
/// Scopes an auto-join role may not carry.
pub(crate) const ADMIN_SCOPES: [&str; 4] = lullaby_storage::org_custom_roles::ADMIN_SCOPE_NAMES;
/// The scope that lets a seat create API keys and machine apps for its organization.
pub(crate) const ORG_CREDENTIALS_SCOPE: &str = "org:credentials:write";
const INVITATION_TTL_DAYS: i64 = 7;
/// Invitations one organization may create per hour.
const INVITATIONS_PER_ORG_PER_HOUR: u32 = 20;
const INVITATION_RATE_WINDOW_SECS: u64 = 3600;
const MAX_ROLES_PER_REQUEST: usize = 20;
/// The wire-name prefix of a custom role (`custom:<slug>`); never accepted as a template name.
pub(crate) const CUSTOM_ROLE_PREFIX: &str = "custom:";
const MAX_JIT_DOMAINS: usize = 20;
const MAX_JSON_BYTES: usize = 16 * 1024;
const INVITATION_NOT_FOUND: &str = "Invitation not found or no longer valid";

/// Mail providers no organization can own. Auto-join on one of these would let anyone with a
/// free mailbox join; verification would stop it, this stops the configuration.
const PUBLIC_MAIL_DOMAINS: [&str; 12] = [
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.in",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "rediffmail.com",
];

// ============================================================================
// Authorization
// ============================================================================

/// What the caller may do in one organization.
pub(crate) struct Access {
    pub scopes: Vec<String>,
    pub is_admin: bool,
}

impl Access {
    fn can_manage(&self) -> bool {
        self.is_admin
            || self
                .scopes
                .iter()
                .any(|s| MANAGE_SCOPES.contains(&s.as_str()))
    }

    pub(crate) fn holds_all(&self, needed: &[String]) -> bool {
        self.is_admin || needed.iter().all(|n| self.scopes.contains(n))
    }
}

async fn access_for(state: &AppState, caller: Uuid, org_id: Uuid) -> Result<Access, ApiError> {
    // A session bound to another organization's IdP is refused before any membership read.
    crate::sso_binding::require_current_org(org_id)?;
    let user = state
        .storage
        .users()
        .get(caller)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "Unauthorized"))?;
    let scopes = state
        .storage
        .organizations()
        .effective_scopes(org_id, caller)
        .await?;
    Ok(Access {
        scopes,
        is_admin: super::console_guard::console_power(state, &user),
    })
}

fn forbidden() -> ApiError {
    ApiError::from_code(
        ErrorCode::InsufficientOrganizationScope,
        "You do not have permission to do that in this organization",
    )
}

/// The caller holds `org:members:write` or `org:settings:write` on `org_id`, or is a global admin.
pub(crate) async fn require_manage(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
) -> Result<Access, ApiError> {
    let access = access_for(state, caller, org_id).await?;
    if access.can_manage() {
        Ok(access)
    } else {
        Err(forbidden())
    }
}

/// The caller holds `org:settings:write` on `org_id` (an organization admin), or is a platform
/// admin by console power. What writing a custom role without administrative scopes needs.
pub(crate) async fn require_settings_write(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
) -> Result<Access, ApiError> {
    let access = access_for(state, caller, org_id).await?;
    if access.is_admin || access.scopes.iter().any(|s| s == "org:settings:write") {
        Ok(access)
    } else {
        Err(forbidden())
    }
}

/// How the caller may act on an organization's API keys and machine apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialAccess {
    /// An active seat held **directly** in the organization with `org:credentials:write`: may
    /// create, change and revoke.
    Seat,
    /// A platform administrator acting by that power: may list, revoke and disable, never create
    /// or rotate (a secret is shown once to the person who made it, who should be the
    /// organization's own).
    Platform,
}

/// Who may manage the organization's API keys and machine apps. A session bound
/// to an organization's IdP never may. Then a direct seat that holds `org:credentials:write`
/// ([`OrganizationStore::direct_scopes`]: no scope inherited from a parent organization, so a
/// parent's administrator cannot create or see a child's credentials), else a platform
/// administrator, else `403`. The same refusal for a stranger, a member without the scope and an
/// organization that does not exist, so the answer says nothing about the organization.
pub(crate) async fn require_credential_admin(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
) -> Result<CredentialAccess, ApiError> {
    crate::sso_binding::refuse_current_if_bound()?;
    let user = state
        .storage
        .users()
        .get(caller)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::SessionUserNotFound, "Unauthorized"))?;
    let held = state
        .storage
        .organizations()
        .direct_scopes(org_id, caller)
        .await?;
    if held.iter().any(|s| s == ORG_CREDENTIALS_SCOPE) {
        return Ok(CredentialAccess::Seat);
    }
    if super::console_guard::console_power(state, &user) {
        return Ok(CredentialAccess::Platform);
    }
    Err(ApiError::from_code(
        ErrorCode::InsufficientOrganizationScope,
        "You do not have permission to do that in this organization",
    ))
}

/// The caller is an active member of `org_id` or of an ancestor of it, or a global admin.
pub(crate) async fn require_member(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
) -> Result<Access, ApiError> {
    let access = access_for(state, caller, org_id).await?;
    if access.is_admin {
        return Ok(access);
    }
    let store = state.storage.organizations();
    match store.get_member(org_id, caller).await? {
        Some(m) if m.status == MemberStatus::Active => Ok(access),
        // A direct membership that is not active (suspended, invited) is decisive.
        Some(_) => Err(forbidden()),
        // No direct membership: an active one on an ancestor organization is enough.
        None if store.is_active_member_in_tree(org_id, caller).await? => Ok(access),
        None => Err(forbidden()),
    }
}

/// Roles may only be handed out (or taken from someone) by a caller who holds every scope
/// they carry.
pub(crate) async fn ensure_can_grant(
    state: &AppState,
    access: &Access,
    role_ids: &[Uuid],
) -> Result<(), ApiError> {
    if access.is_admin {
        return Ok(());
    }
    let needed = state
        .storage
        .organizations()
        .scopes_for_roles(role_ids)
        .await?;
    if access.holds_all(&needed) {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::CannotGrantUnheldScope,
            "You cannot assign roles with permissions you do not hold",
        ))
    }
}

/// [`ensure_can_grant`] for custom roles: a caller who does not hold every
/// scope of the listed custom roles of `org_id` may neither give them out nor take them away.
/// A caller changing a member's roles passes both kinds, so the union of their scopes is what
/// must be held. Ids of other organizations carry no scopes here; the writer refuses them.
pub(crate) async fn ensure_can_grant_custom(
    state: &AppState,
    access: &Access,
    org_id: Uuid,
    custom_role_ids: &[Uuid],
) -> Result<(), ApiError> {
    if access.is_admin || custom_role_ids.is_empty() {
        return Ok(());
    }
    let needed = state
        .storage
        .custom_roles()
        .scopes_for_roles(org_id, custom_role_ids)
        .await?;
    if access.holds_all(&needed) {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::CannotGrantUnheldScope,
            "You cannot assign roles with permissions you do not hold",
        ))
    }
}

pub(crate) async fn load_org(state: &AppState, org_id: Uuid) -> Result<Organization, ApiError> {
    state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::OrganizationNotFound, "Organization not found")
        })
}

/// `load_org`, refusing an organization that is not active: `409 organization_archived` for an
/// archived one (it keeps its members and records but takes no member, role, invitation or
/// ownership writes until a platform admin restores it), `409 organization_not_active` for a
/// suspended one.
pub(crate) async fn load_active_org(
    state: &AppState,
    org_id: Uuid,
) -> Result<Organization, ApiError> {
    let org = load_org(state, org_id).await?;
    match org.status {
        OrganizationStatus::Active => Ok(org),
        OrganizationStatus::Archived => Err(ApiError::from_code(
            ErrorCode::OrganizationArchived,
            "This organization is archived. A platform admin can restore it.",
        )),
        OrganizationStatus::Suspended => Err(ApiError::from_code(
            ErrorCode::OrganizationNotActive,
            "Organization is not active",
        )),
    }
}

/// Single sign-in goes through an active organization only. An archived or suspended one
/// answers like one that does not exist, so a sign-in page cannot tell the two apart.
pub(crate) fn require_active_for_sign_in(org: &Organization) -> Result<(), ApiError> {
    if org.status == OrganizationStatus::Active {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ))
    }
}

pub(crate) async fn record_audit(
    state: &AppState,
    actor: Uuid,
    organization_id: Uuid,
    action: AuditAction,
    details: &str,
) {
    // The legacy columns (`user_id`, `action`, `details`) as before, plus the request context
    // and an `admin` actor when the caller acts by platform-admin power.
    let event = lullaby_common::audit::AuditEvent::from(
        &AuditLog::new(actor, action).with_details(details),
    )
    .actor(lullaby_common::audit::AuditActor::user(actor))
    // The organization the event is about: the events feed, the organization's audit
    // and its webhooks all select by this column.
    .org(organization_id);
    let event = super::console_audit::org_route_event(state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(user_id = %actor, error = %e, "Failed to write organization audit event");
    }
}

// ============================================================================
// Validation and role resolution
// ============================================================================

pub(crate) fn valid_name(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty() && n.chars().count() <= 120 && !n.chars().any(char::is_control)
}

pub(crate) fn valid_slug(slug: &str) -> bool {
    (3..=63).contains(&slug.len())
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
}

pub(crate) fn json_object_ok(v: &serde_json::Value) -> bool {
    v.is_object() && v.to_string().len() <= MAX_JSON_BYTES
}

/// Lowercase email or digits-only E.164 phone, or `None` when it is neither.
pub(crate) fn normalize_identifier(kind: InviteeKind, raw: &str) -> Option<String> {
    let raw = raw.trim();
    match kind {
        InviteeKind::Email => {
            let email = raw.to_lowercase();
            let (local, domain) = email.split_once('@')?;
            let ok = email.len() <= 254
                && !local.is_empty()
                && domain.contains('.')
                && !domain.contains('@')
                && !email.chars().any(|c| c.is_whitespace() || c.is_control());
            ok.then_some(email)
        }
        InviteeKind::Phone => normalize_phone(raw),
    }
}

fn normalize_phone(raw: &str) -> Option<String> {
    let digits: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
        .collect();
    let body = digits.strip_prefix('+')?;
    ((8..=15).contains(&body.len()) && body.chars().all(|c| c.is_ascii_digit())).then_some(digits)
}

fn valid_email_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// Resolve role ids and names to template roles for the organization. Unknown ids or names are a
/// 400, at least one role is required, and the result is de-duplicated.
pub(crate) async fn resolve_roles(
    state: &AppState,
    org_id: Uuid,
    ids: &[Uuid],
    names: &[String],
) -> Result<Vec<OrganizationRole>, ApiError> {
    let roles = resolve_template_roles(state, org_id, ids, names, 0).await?;
    if roles.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::RolesRequired,
            "At least one role is required",
        ));
    }
    Ok(roles)
}

/// [`resolve_roles`] without the "at least one" rule, for a caller that may also name custom
/// roles (`extra` of them count toward the cap of [`MAX_ROLES_PER_REQUEST`]). A name that starts
/// with `custom:` is `400 use_custom_role_ids`: a custom role is given by id only.
pub(crate) async fn resolve_template_roles(
    state: &AppState,
    org_id: Uuid,
    ids: &[Uuid],
    names: &[String],
    extra: usize,
) -> Result<Vec<OrganizationRole>, ApiError> {
    if names.iter().any(|n| n.starts_with(CUSTOM_ROLE_PREFIX)) {
        return Err(ApiError::from_code(
            ErrorCode::UseCustomRoleIds,
            "Custom roles are given by custom_role_ids, not by name",
        ));
    }
    if ids.len() + names.len() + extra > MAX_ROLES_PER_REQUEST {
        return Err(ApiError::from_code(
            ErrorCode::TooManyRoles,
            "Too many roles",
        ));
    }
    let store = state.storage.organizations();
    let unique_names: HashSet<&String> = names.iter().collect();
    let unique_ids: HashSet<&Uuid> = ids.iter().collect();
    let by_name = if names.is_empty() {
        Vec::new()
    } else {
        store.resolve_role_names(org_id, names).await?
    };
    let by_id = if ids.is_empty() {
        Vec::new()
    } else {
        store.roles_by_ids(ids).await?
    };
    if by_name.len() != unique_names.len() || by_id.len() != unique_ids.len() {
        return Err(ApiError::from_code(ErrorCode::UnknownRole, "Unknown role"));
    }
    let mut seen = HashSet::new();
    Ok(by_name
        .into_iter()
        .chain(by_id)
        .filter(|r| seen.insert(r.id))
        .collect())
}

/// The custom roles named by `ids`, all of them roles of `org_id`: `404 role_not_found` when any
/// is not (another organization's role and a missing one are the same answer).
pub(crate) async fn resolve_custom_roles(
    state: &AppState,
    org_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<lullaby_storage::org_custom_roles::CustomRole>, ApiError> {
    let unique: HashSet<&Uuid> = ids.iter().collect();
    if unique.is_empty() {
        return Ok(Vec::new());
    }
    let found = state.storage.custom_roles().get_many(org_id, ids).await?;
    if found.len() != unique.len() {
        return Err(lullaby_storage::org_custom_roles::RoleError::NotFound.into());
    }
    Ok(found)
}

// ============================================================================
// Wire types
// ============================================================================

#[derive(Debug, Serialize)]
pub struct OrganizationSummary {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub kind: OrganizationKind,
    pub status: OrganizationStatus,
    pub parent_id: Option<Uuid>,
}

impl From<&Organization> for OrganizationSummary {
    fn from(o: &Organization) -> Self {
        Self {
            id: o.id,
            name: o.name.clone(),
            slug: o.slug.clone(),
            kind: o.kind,
            status: o.status,
            parent_id: o.parent_id,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ChildResponse {
    #[serde(flatten)]
    pub organization: OrganizationSummary,
    pub path: String,
    pub custom_data: serde_json::Value,
    pub branding: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct TreeNode {
    #[serde(flatten)]
    pub organization: OrganizationSummary,
    pub children: Vec<TreeNode>,
}

#[derive(Debug, Serialize)]
pub struct TreeResponse {
    /// Root first, excluding the organization itself.
    pub ancestors: Vec<OrganizationSummary>,
    pub tree: TreeNode,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RoleResponse {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
}

impl From<OrganizationRole> for RoleResponse {
    fn from(r: OrganizationRole) -> Self {
        Self {
            id: r.id,
            name: r.name,
            display_name: r.display_name,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct InvitationResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub inviter_id: Uuid,
    pub identifier: String,
    pub kind: InviteeKind,
    pub roles: Vec<String>,
    pub role_ids: Vec<Uuid>,
    /// Custom roles the invitation names (additive).
    pub custom_role_ids: Vec<Uuid>,
    pub status: InvitationStatus,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub accepted_user_id: Option<Uuid>,
    /// Present only in the response that creates the invitation. It is not stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Present only in the response that creates the invitation: `"sent"` when the email was
    /// handed to the provider, `"failed"` otherwise (the invitation stays pending; share the
    /// link yourself or revoke and invite again).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<&'static str>,
}

fn invitation_response(
    inv: OrganizationInvitation,
    role_names: &HashMap<Uuid, String>,
    token: Option<String>,
) -> InvitationResponse {
    let mut roles: Vec<String> = inv
        .role_ids
        .iter()
        .filter_map(|id| role_names.get(id).cloned())
        .collect();
    roles.sort();
    InvitationResponse {
        id: inv.id,
        organization_id: inv.organization_id,
        inviter_id: inv.inviter_id,
        // An invitation to a named account shows the account id: the inviter never learns its
        // address.
        identifier: match inv.invitee_user_id {
            Some(id) => id.to_string(),
            None => inv.invitee_identifier,
        },
        kind: inv.invitee_kind,
        roles,
        role_ids: inv.role_ids,
        custom_role_ids: inv.custom_role_ids,
        status: inv.status,
        created_at: inv.created_at,
        expires_at: inv.expires_at,
        accepted_user_id: inv.accepted_user_id,
        token,
        delivery: None,
    }
}

async fn role_name_map(
    state: &AppState,
    invitations: &[OrganizationInvitation],
) -> Result<HashMap<Uuid, String>, ApiError> {
    let ids: Vec<Uuid> = invitations
        .iter()
        .flat_map(|i| i.role_ids.iter().copied())
        .collect();
    let roles = state.storage.organizations().roles_by_ids(&ids).await?;
    Ok(roles.into_iter().map(|r| (r.id, r.name)).collect())
}

// ============================================================================
// Hierarchy
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CreateChildRequest {
    pub name: String,
    pub slug: String,
    pub kind: Option<OrganizationKind>,
    pub custom_data: Option<serde_json::Value>,
    pub branding: Option<serde_json::Value>,
}

/// POST /organizations/:org_id/children
pub async fn create_child_organization(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<CreateChildRequest>,
) -> Result<(StatusCode, Json<ChildResponse>), ApiError> {
    require_manage(&state, caller, org_id).await?;
    let parent = load_active_org(&state, org_id).await?;

    if !valid_name(&req.name) {
        return Err(ApiError::from_code(ErrorCode::InvalidName, "Invalid name"));
    }
    if !valid_slug(&req.slug) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidSlug,
            "Slug must be 3 to 63 lowercase letters, digits or hyphens",
        ));
    }
    let custom_data = req.custom_data.unwrap_or_else(|| serde_json::json!({}));
    let branding = req.branding.unwrap_or_else(|| serde_json::json!({}));
    if !json_object_ok(&custom_data) || !json_object_ok(&branding) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidJson,
            "custom_data and branding must be JSON objects under 16 KB",
        ));
    }

    let store = state.storage.organizations();
    if store.get_organization_by_slug(&req.slug).await?.is_some() {
        return Err(ApiError::from_code(
            ErrorCode::SlugAlreadyTaken,
            "Slug already taken",
        ));
    }

    let mut child = Organization::new(req.name.trim().to_string(), req.slug, caller);
    child.kind = req.kind.unwrap_or(OrganizationKind::Department);
    child.custom_data = custom_data;
    // Only the fields an organization's branding may hold are kept (`org_branding.rs`).
    child.branding = serde_json::to_value(crate::branding_runtime::org_settings(&branding))
        .unwrap_or_else(|_| serde_json::json!({}));
    let child = store.create_child(parent.id, &child).await?;

    // The creator owns the new organization. set_member_roles keeps the legacy role columns,
    // which token claims read, in step.
    store
        .add_member(&OrganizationMember::new(
            child.id,
            caller,
            lullaby_common::MemberRole::Owner,
        ))
        .await?;
    let owner = store
        .resolve_role_names(child.id, &["owner".to_string()])
        .await?;
    let owner_ids: Vec<Uuid> = owner.iter().map(|r| r.id).collect();
    store
        .set_member_roles(child.id, caller, &owner_ids, Some(caller))
        .await?;

    record_audit(
        &state,
        caller,
        child.id,
        AuditAction::OrganizationChildCreated,
        &format!(
            "organization.child.created parent_id={org_id} org_id={}",
            child.id
        ),
    )
    .await;
    tracing::info!(user_id = %caller, parent_id = %org_id, org_id = %child.id, "Child organization created");

    Ok((
        StatusCode::CREATED,
        Json(ChildResponse {
            organization: (&child).into(),
            path: child.path,
            custom_data: child.custom_data,
            branding: child.branding,
            created_at: child.created_at,
        }),
    ))
}

fn build_tree(
    org: &Organization,
    by_parent: &HashMap<Uuid, Vec<&Organization>>,
    depth: usize,
) -> TreeNode {
    // The store caps nesting; the guard keeps a corrupt parent chain from recursing forever.
    let children = if depth > lullaby_storage::organizations::MAX_ORG_DEPTH {
        Vec::new()
    } else {
        by_parent
            .get(&org.id)
            .map(|kids| {
                kids.iter()
                    .map(|k| build_tree(k, by_parent, depth + 1))
                    .collect()
            })
            .unwrap_or_default()
    };
    TreeNode {
        organization: org.into(),
        children,
    }
}

/// GET /organizations/:org_id/tree
pub async fn organization_tree(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<TreeResponse>, ApiError> {
    require_member(&state, caller, org_id).await?;
    let org = load_org(&state, org_id).await?;
    let store = state.storage.organizations();
    let ancestors = store.ancestors(org_id).await?;
    let descendants = store.descendants(org_id).await?;

    let mut by_parent: HashMap<Uuid, Vec<&Organization>> = HashMap::new();
    for d in &descendants {
        if let Some(parent) = d.parent_id {
            by_parent.entry(parent).or_default().push(d);
        }
    }
    Ok(Json(TreeResponse {
        ancestors: ancestors.iter().map(Into::into).collect(),
        tree: build_tree(&org, &by_parent, 0),
    }))
}

// ============================================================================
// Member roles
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct SetMemberRolesRequest {
    #[serde(default)]
    pub role_ids: Vec<Uuid>,
    #[serde(default)]
    pub role_names: Vec<String>,
    /// Custom roles of this organization, by id. Together with the template
    /// roles there must be at least one role of either kind; the cap counts both.
    #[serde(default)]
    pub custom_role_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct MemberRolesResponse {
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub roles: Vec<RoleResponse>,
    /// The member's custom roles (additive), beside `roles` and never inside it.
    pub custom_roles: Vec<super::org_roles::RoleView>,
}

/// PUT /organizations/:org_id/members/:user_id/roles
pub async fn set_member_roles(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path((org_id, user_id)): Path<(Uuid, Uuid)>,
    headers: axum::http::HeaderMap,
    step_up: super::console_guard::StepUp,
    Json(req): Json<SetMemberRolesRequest>,
) -> Result<Json<MemberRolesResponse>, ApiError> {
    let access = require_manage(&state, caller, org_id).await?;
    let org = load_active_org(&state, org_id).await?;
    let store = state.storage.organizations();

    store
        .get_member(org_id, user_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::MemberNotFound, "Member not found"))?;

    let roles = resolve_template_roles(
        &state,
        org_id,
        &req.role_ids,
        &req.role_names,
        req.custom_role_ids.len(),
    )
    .await?;
    let customs = resolve_custom_roles(&state, org_id, &req.custom_role_ids).await?;
    if roles.is_empty() && customs.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::RolesRequired,
            "At least one role is required",
        ));
    }
    let new_ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
    let new_custom: Vec<Uuid> = customs.iter().map(|r| r.id).collect();
    // A bound session neither grants an admin or privileged role nor touches an owner or admin.
    crate::sso_binding::people_limits(
        &state,
        &crate::sso_binding::current_or_none(),
        &org,
        Some(user_id),
        &roles,
        None,
        &new_custom,
    )
    .await?;

    // Neither give out nor take away roles that carry scopes the caller lacks, of either kind.
    ensure_can_grant(&state, &access, &new_ids).await?;
    let current = store.list_member_roles(org_id, user_id).await?;
    let current_ids: Vec<Uuid> = current.iter().map(|r| r.id).collect();
    ensure_can_grant(&state, &access, &current_ids).await?;
    let current_custom: Vec<_> = state
        .storage
        .custom_roles()
        .member_roles(org_id, user_id)
        .await?;
    let current_custom_ids: Vec<Uuid> = current_custom.iter().map(|r| r.id).collect();
    ensure_can_grant_custom(&state, &access, org_id, &new_custom).await?;
    ensure_can_grant_custom(&state, &access, org_id, &current_custom_ids).await?;

    // Giving or taking away a custom role that holds an administrative scope is as much a
    // standing grant of power as writing one: role authority and a proof.
    let changed: Vec<Uuid> = new_custom
        .iter()
        .filter(|id| !current_custom_ids.contains(id))
        .chain(
            current_custom_ids
                .iter()
                .filter(|id| !new_custom.contains(id)),
        )
        .copied()
        .collect();
    let admin_change = if changed.is_empty() {
        false
    } else {
        let scopes = state
            .storage
            .custom_roles()
            .scopes_for_roles(org_id, &changed)
            .await?;
        scopes.iter().any(|s| ADMIN_SCOPES.contains(&s.as_str()))
    };
    // Refusals first, so none of them uses up a proof: an administrative custom role needs role
    // authority, and an owner seat is changed only by the owner or a platform admin.
    if admin_change {
        role_authority_held(&state, caller, &org).await?;
    }
    // Nobody but the owner holds the owner seat by a role change; a co-owner's roles change
    // only by the owner (or a platform admin with a proof).
    if user_id != org.owner_id {
        refuse_owner_seat(&roles).map_err(|_| {
            ApiError::from_code(
                ErrorCode::UseTransferOwnership,
                "Ownership moves with transfer-ownership, not a role change",
            )
        })?;
    }
    let owner_seat = if user_id == org.owner_id
        || current.iter().any(|r| r.name == OWNER_ROLE)
        || holds_owner_seat(&state, org_id, user_id).await?
    {
        Some(owner_authority(&state, caller, &org).await?)
    } else {
        None
    };
    if user_id == org.owner_id && !roles.iter().any(|r| r.name == OWNER_ROLE) {
        return Err(ApiError::from_code(
            ErrorCode::OwnerMustKeepOwnerRole,
            "The organization owner must keep the owner role",
        ));
    }
    // One proof for the request. An administrative change spends `console_org_role_change`, and
    // that proof also covers the owner seat when the caller is the platform admin (the owner
    // needs none for it): a request that is both used to ask for the second from one header.
    if admin_change {
        step_up
            .require(&state, super::console_guard::ConsolePurpose::OrgRoleChange)
            .await?;
    } else if matches!(owner_seat, Some(OwnerAuthority::PlatformAdmin)) {
        step_up
            .require(&state, super::console_guard::ConsolePurpose::OrgOwnerChange)
            .await?;
    }

    store
        .set_member_role_sets(
            org_id,
            user_id,
            &new_ids,
            &new_custom,
            Some(caller),
            // The authority and the proof above were asked for an administrative change only.
            // The store looks again under a lock on the roles: one that became administrative
            // meanwhile is refused, not given.
            if admin_change {
                AdminRoles::Allow
            } else {
                AdminRoles::Refuse
            },
        )
        .await?;

    let mut names: Vec<String> = roles.iter().map(|r| r.name.clone()).collect();
    names.extend(
        customs
            .iter()
            .map(|r| format!("{CUSTOM_ROLE_PREFIX}{}", r.slug)),
    );
    record_audit(
        &state,
        caller,
        org_id,
        AuditAction::OrganizationMemberRolesChanged,
        &format!(
            "organization.member.roles org_id={org_id} user_id={user_id} roles={}",
            names.join(",")
        ),
    )
    .await;
    if admin_change {
        super::security_alert::raise(
            &state,
            &headers,
            super::security_alert::Alert {
                kind: super::security_alert::AlertKind::OrgRoleAdminChanged,
                scope: super::security_alert::Scope::Org(&org),
                user_id: Some(caller),
                method: None,
                email: true,
                extra: Some(serde_json::json!({ "change": "assigned" })),
                actor: Some(lullaby_common::audit::AuditActor::user(caller)),
            },
        )
        .await;
    }
    tracing::info!(user_id = %caller, org_id = %org_id, target_user_id = %user_id, "Member roles changed");

    let mut roles = roles;
    roles.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(MemberRolesResponse {
        organization_id: org_id,
        user_id,
        roles: roles.into_iter().map(Into::into).collect(),
        custom_roles: customs.into_iter().map(Into::into).collect(),
    }))
}

// ============================================================================
// Invitations
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CreateInvitationRequest {
    pub identifier: String,
    pub kind: InviteeKind,
    /// Role names.
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub role_ids: Vec<Uuid>,
    /// Custom roles of this organization, by id. At least one role of either
    /// kind; a role that holds an administrative scope cannot ride an invitation.
    #[serde(default)]
    pub custom_role_ids: Vec<Uuid>,
    /// Lifetime of the invitation in hours, 1 to 720. Default 168 (seven days).
    #[serde(default)]
    pub expires_in_hours: Option<u32>,
}

/// Longest an invitation may live: 30 days.
const MAX_INVITATION_HOURS: u32 = 720;

/// The lifetime of an invitation: `hours` (1 to 720) or the default of seven days.
pub(crate) fn invitation_ttl(hours: Option<u32>) -> Result<Duration, ApiError> {
    match hours {
        None => Ok(Duration::days(INVITATION_TTL_DAYS)),
        Some(h) if (1..=MAX_INVITATION_HOURS).contains(&h) => Ok(Duration::hours(i64::from(h))),
        Some(_) => Err(ApiError::from_code(
            ErrorCode::InvalidExpiry,
            "Expiry must be between 1 and 720 hours",
        )),
    }
}

/// What every invitation route checks before it sends anything: the caller manages the
/// organization, the organization is active, the roles exist and the caller holds every scope
/// they carry.
pub(crate) struct InvitePlan {
    pub org: Organization,
    pub roles: Vec<OrganizationRole>,
    /// Custom roles of the organization the invitation names.
    pub custom_role_ids: Vec<Uuid>,
}

/// The template role that is the organization's owner seat. Ownership moves only with
/// `transfer-ownership`: no invitation, add or role change hands it out.
pub(crate) const OWNER_ROLE: &str = "owner";

fn use_transfer_ownership() -> ApiError {
    ApiError::from_code(
        ErrorCode::UseTransferOwnership,
        "Ownership moves with transfer-ownership, not an invitation",
    )
}

/// Refuse a role set that includes the owner seat.
pub(crate) fn refuse_owner_seat(roles: &[OrganizationRole]) -> Result<(), ApiError> {
    if roles.iter().any(|r| r.name == OWNER_ROLE) {
        return Err(use_transfer_ownership());
    }
    Ok(())
}

/// Whether `user_id` holds an owner seat in the organization: the `owner` role row.
/// `organizations.owner_id` is one holder; co-owners are the others. The legacy `role` text is
/// not read: it mirrors the rows (every writer syncs it), and the directory's exemption
/// (`scim::exempt_sql`) reads the rows alone, so the two cannot disagree.
pub(crate) async fn holds_owner_seat(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(state
        .storage
        .organizations()
        .list_member_roles(org_id, user_id)
        .await?
        .iter()
        .any(|r| r.name == OWNER_ROLE))
}

/// Only the owner (`owner_id`), or a platform admin with a `console_org_owner_change` proof,
/// may remove, demote or change the roles of an owner-seat holder. An org Admin may not.
pub(crate) async fn require_owner_authority(
    state: &AppState,
    caller: Uuid,
    org: &Organization,
    step_up: &super::console_guard::StepUp,
) -> Result<(), ApiError> {
    match owner_authority(state, caller, org).await? {
        OwnerAuthority::Owner => Ok(()),
        OwnerAuthority::PlatformAdmin => {
            step_up
                .require(state, super::console_guard::ConsolePurpose::OrgOwnerChange)
                .await
        }
    }
}

/// Who changes an owner: the half of [`require_owner_authority`] that asks no proof.
pub(crate) enum OwnerAuthority {
    /// The organization's `owner_id`.
    Owner,
    /// A platform admin, who needs a proof.
    PlatformAdmin,
}

/// The caller is the organization's owner or a platform admin, else `403
/// only_the_owner_can_change_an_owner`. Nothing is spent: a request that needs a proof for
/// something else as well (an administrative custom role) is covered by that one proof.
pub(crate) async fn owner_authority(
    state: &AppState,
    caller: Uuid,
    org: &Organization,
) -> Result<OwnerAuthority, ApiError> {
    if org.owner_id == caller {
        return Ok(OwnerAuthority::Owner);
    }
    if super::sso::is_platform_admin(state, caller).await? {
        return Ok(OwnerAuthority::PlatformAdmin);
    }
    Err(ApiError::from_code(
        ErrorCode::OwnerRequired,
        "Only the organization's owner can remove or change another owner",
    ))
}

/// Who may write, give or delete a custom role that holds an administrative scope: the
/// organization's `owner_id`, an **active** holder of the `owner` seat (a co-owner), or a platform
/// admin by console power, and **all three** with a `console_org_role_change` proof, because such
/// a role is a standing grant of power. It is not [`require_owner_authority`], which answers a
/// different question (who may change an owner): that accepts the `owner_id` with no proof,
/// refuses a co-owner and asks a proof of a platform admin only. `403 owner_required` for anyone
/// else, before any proof is asked for.
///
/// This one only **looks** at the proof, for a write that spends it itself in its own transaction
/// (the role routes); `set_member_roles` spends it after its other refusals.
pub(crate) async fn check_role_authority(
    state: &AppState,
    caller: Uuid,
    org: &Organization,
    step_up: &super::console_guard::StepUp,
) -> Result<(), ApiError> {
    role_authority_held(state, caller, org).await?;
    step_up
        .check(state, super::console_guard::ConsolePurpose::OrgRoleChange)
        .await
}

/// The caller is the owner, an active co-owner or a platform admin (`403 owner_required`
/// otherwise): the half of [`check_role_authority`] that asks no proof.
pub(crate) async fn role_authority_held(
    state: &AppState,
    caller: Uuid,
    org: &Organization,
) -> Result<(), ApiError> {
    let authorised = org.owner_id == caller
        || active_owner_seat(state, org.id, caller).await?
        || super::sso::is_platform_admin(state, caller).await?;
    if authorised {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::OwnerRequired,
            "Only an owner of the organization can write a role with these permissions",
        ))
    }
}

/// An active member of the organization who holds the owner seat (the legacy `owner` member
/// role or the `owner` template role).
async fn active_owner_seat(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let Some(member) = state
        .storage
        .organizations()
        .get_member(org_id, user_id)
        .await?
    else {
        return Ok(false);
    };
    Ok(member.status == MemberStatus::Active
        && (matches!(member.role, lullaby_common::MemberRole::Owner)
            || member.roles.iter().any(|r| r == OWNER_ROLE)))
}

pub(crate) async fn plan_invitations(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
    role_ids: &[Uuid],
    role_names: &[String],
) -> Result<InvitePlan, ApiError> {
    plan_invitations_with_custom(state, caller, org_id, role_ids, role_names, &[]).await
}

/// [`plan_invitations`] for an invitation that may also name custom roles. At least one role of
/// either kind; a custom role that holds an administrative scope is refused
/// (`400 administrative_role_not_invitable`): accepting never hands one over (nobody with owner
/// authority is present then), so an invitation carrying one could only mislead; the owner gives
/// it after the person joins.
pub(crate) async fn plan_invitations_with_custom(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
    role_ids: &[Uuid],
    role_names: &[String],
    custom_role_ids: &[Uuid],
) -> Result<InvitePlan, ApiError> {
    let access = require_manage(state, caller, org_id).await?;
    let org = load_active_org(state, org_id).await?;
    let roles =
        resolve_template_roles(state, org_id, role_ids, role_names, custom_role_ids.len()).await?;
    let customs = resolve_custom_roles(state, org_id, custom_role_ids).await?;
    if roles.is_empty() && customs.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::RolesRequired,
            "At least one role is required",
        ));
    }
    // Invitations, bulk invitations and adds never hand out the owner seat.
    refuse_owner_seat(&roles)?;
    if customs
        .iter()
        .any(|r| r.scopes.iter().any(|s| ADMIN_SCOPES.contains(&s.as_str())))
    {
        return Err(ApiError::from_code(
            ErrorCode::AdministrativeRoleNotInvitable,
            "A role with administrative permissions cannot be given by invitation; give it after \
             the person joins",
        ));
    }
    let custom_ids: Vec<Uuid> = customs.iter().map(|r| r.id).collect();
    // A bound session never invites an admin or a role that manages the organization.
    crate::sso_binding::people_limits(
        state,
        &crate::sso_binding::current_or_none(),
        &org,
        None,
        &roles,
        None,
        &custom_ids,
    )
    .await?;
    let ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
    ensure_can_grant(state, &access, &ids).await?;
    ensure_can_grant_custom(state, &access, org_id, &custom_ids).await?;
    Ok(InvitePlan {
        org,
        roles,
        custom_role_ids: custom_ids,
    })
}

/// Ids of the roles named for a member being added: empty when no names were given, else
/// the template roles of the organization, which the caller must hold every scope of.
pub(crate) async fn grantable_role_ids(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
    names: &[String],
) -> Result<Vec<Uuid>, ApiError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let access = require_manage(state, caller, org_id).await?;
    let roles = resolve_roles(state, org_id, &[], names).await?;
    let ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
    ensure_can_grant(state, &access, &ids).await?;
    Ok(ids)
}

/// Count one send against the organization's hourly invitation budget. False when it is spent.
/// Same primitive the OTP sends use (`check_email_rate_limit`, keyed per organization). Every
/// invitation, resend and bulk item takes one.
pub(crate) async fn take_invitation_budget(
    state: &AppState,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(
            &format!("org_invite:{org_id}"),
            INVITATION_RATE_WINDOW_SECS,
            INVITATIONS_PER_ORG_PER_HOUR,
        )
        .await?;
    Ok(allowed)
}

fn rate_limited() -> ApiError {
    ApiError::from_code(
        ErrorCode::RateLimited,
        "Too many invitations from this organization. Try again later.",
    )
    .with_retry_after(INVITATION_RATE_WINDOW_SECS)
}

/// Why one invitation could not be issued.
pub(crate) enum InviteFailure {
    InvalidIdentifier,
    AlreadyPending,
    RateLimited,
    Error(ApiError),
}

impl From<ApiError> for InviteFailure {
    fn from(e: ApiError) -> Self {
        Self::Error(e)
    }
}

impl From<lullaby_common::Error> for InviteFailure {
    fn from(e: lullaby_common::Error) -> Self {
        Self::Error(e.into())
    }
}

impl InviteFailure {
    pub(crate) fn into_api(self) -> ApiError {
        match self {
            Self::InvalidIdentifier => ApiError::from_code(
                ErrorCode::InvalidIdentifier,
                "Invalid email address or phone number",
            ),
            Self::AlreadyPending => ApiError::from_code(
                ErrorCode::InvitationAlreadyPending,
                "This person already has a pending invitation",
            ),
            Self::RateLimited => rate_limited(),
            Self::Error(e) => e,
        }
    }
}

/// Create one invitation, send it and audit it. The response carries the single-use token
/// (it is not stored) and `delivery`. A delivery failure never fails the call.
pub(crate) async fn issue_invitation(
    state: &AppState,
    caller: Uuid,
    plan: &InvitePlan,
    kind: InviteeKind,
    raw_identifier: &str,
    ttl: Duration,
) -> Result<InvitationResponse, InviteFailure> {
    issue_invitation_to(state, caller, plan, kind, raw_identifier, ttl, None).await
}

/// [`issue_invitation`], recording the account the inviter named (`invitee_user_id`) when they
/// named one instead of typing the address: every response then shows that id, never the
/// address.
pub(crate) async fn issue_invitation_to(
    state: &AppState,
    caller: Uuid,
    plan: &InvitePlan,
    kind: InviteeKind,
    raw_identifier: &str,
    ttl: Duration,
    invitee_user_id: Option<Uuid>,
) -> Result<InvitationResponse, InviteFailure> {
    let org_id = plan.org.id;
    let identifier =
        normalize_identifier(kind, raw_identifier).ok_or(InviteFailure::InvalidIdentifier)?;
    if !take_invitation_budget(state, org_id).await? {
        tracing::warn!(user_id = %caller, org_id = %org_id, "Invitation rate limit reached");
        return Err(InviteFailure::RateLimited);
    }
    let role_ids: Vec<Uuid> = plan.roles.iter().map(|r| r.id).collect();
    let outcome = state
        .storage
        .organizations()
        .create_invitation_with_custom(
            &NewInvitation {
                organization_id: org_id,
                inviter_id: caller,
                identifier,
                kind,
                role_ids,
                ttl,
                invitee_user_id,
            },
            &plan.custom_role_ids,
        )
        .await?;
    let created = match outcome {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => return Err(InviteFailure::AlreadyPending),
    };

    let delivered = deliver_invitation(
        state,
        caller,
        &plan.org,
        &created.invitation,
        &created.token,
    )
    .await;
    let delivery = if delivered { "sent" } else { "failed" };

    record_audit(
        state,
        caller,
        org_id,
        AuditAction::OrganizationInvitationCreated,
        &format!(
            "organization.invitation.created org_id={org_id} invitation_id={} kind={} delivery={delivery}",
            created.invitation.id,
            created.invitation.invitee_kind.as_str()
        ),
    )
    .await;
    tracing::info!(user_id = %caller, org_id = %org_id, invitation_id = %created.invitation.id, delivery, "Organization invitation created");

    let names: HashMap<Uuid, String> = plan.roles.iter().map(|r| (r.id, r.name.clone())).collect();
    let mut body = invitation_response(created.invitation, &names, Some(created.token));
    body.delivery = Some(delivery);
    Ok(body)
}

/// POST /organizations/:org_id/invitations
///
/// Creates the invitation and sends it: an email with the accept link `{base_url}/invite/{token}`
/// for an email invitee. SMS has no sender yet (see `send_invitation_sms`), so a phone invitee
/// always reports `delivery: "failed"`. A delivery failure never fails the request: the
/// invitation stays pending and the response says `delivery: "failed"`. The response also
/// carries the single-use token once; it is not stored, so it cannot be shown again. The
/// lifetime is `expires_in_hours` (1 to 720, default 168). At most 20 invitations per
/// organization per hour (429 `rate_limited` beyond that).
pub async fn create_invitation(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<CreateInvitationRequest>,
) -> Result<Response, ApiError> {
    let ttl = invitation_ttl(req.expires_in_hours)?;
    let plan = plan_invitations_with_custom(
        &state,
        caller,
        org_id,
        &req.role_ids,
        &req.roles,
        &req.custom_role_ids,
    )
    .await?;
    let body = issue_invitation(&state, caller, &plan, req.kind, &req.identifier, ttl)
        .await
        .map_err(InviteFailure::into_api)?;
    // The security-headers layer marks every response no-store, token included.
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct BulkInvitationsRequest {
    /// Emails and phone numbers, up to 20. Anything with an `@` is an email, the rest are
    /// phone numbers in international format.
    pub identifiers: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub role_ids: Vec<Uuid>,
    #[serde(default)]
    pub custom_role_ids: Vec<Uuid>,
    #[serde(default)]
    pub expires_in_hours: Option<u32>,
}

/// Most identifiers one bulk request may carry.
const MAX_BULK_INVITATIONS: usize = 20;

#[derive(Debug, Serialize)]
pub struct BulkInvitationResult {
    pub identifier: String,
    pub kind: InviteeKind,
    /// `created`, `already_pending`, `invalid` or `rate_limited`.
    pub status: &'static str,
    /// Present when `status` is `created`. Its `token` is included only when the invitation
    /// could not be delivered (a phone number, or no mail provider), so the inviter can pass
    /// the link on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invitation: Option<InvitationResponse>,
}

#[derive(Debug, Serialize)]
pub struct BulkInvitationsResponse {
    pub results: Vec<BulkInvitationResult>,
    pub created: usize,
    pub failed: usize,
}

/// POST /organizations/:org_id/invitations/bulk
///
/// Several invitations with the same roles and expiry. Each identifier is its own invitation,
/// audited and counted against the organization's 20-per-hour budget; the request as a whole
/// answers 200 with one result per identifier (duplicates after normalisation are dropped).
/// Once the budget is spent the remaining identifiers report `rate_limited`.
pub async fn bulk_create_invitations(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<BulkInvitationsRequest>,
) -> Result<Response, ApiError> {
    if req.identifiers.is_empty() || req.identifiers.len() > MAX_BULK_INVITATIONS {
        return Err(ApiError::from_code(
            ErrorCode::InvalidIdentifiers,
            "Send between 1 and 20 email addresses or phone numbers",
        ));
    }
    let ttl = invitation_ttl(req.expires_in_hours)?;
    let plan = plan_invitations_with_custom(
        &state,
        caller,
        org_id,
        &req.role_ids,
        &req.roles,
        &req.custom_role_ids,
    )
    .await?;

    let mut seen = HashSet::new();
    let mut results = Vec::with_capacity(req.identifiers.len());
    let mut budget_spent = false;
    for raw in &req.identifiers {
        let kind = if raw.contains('@') {
            InviteeKind::Email
        } else {
            InviteeKind::Phone
        };
        let normalized = normalize_identifier(kind, raw);
        if let Some(n) = &normalized {
            if !seen.insert(n.clone()) {
                continue;
            }
        }
        let identifier = raw.trim().to_string();
        let result = if budget_spent {
            BulkInvitationResult {
                identifier,
                kind,
                status: "rate_limited",
                invitation: None,
            }
        } else {
            match issue_invitation(&state, caller, &plan, kind, raw, ttl).await {
                Ok(mut inv) => {
                    if inv.delivery == Some("sent") {
                        inv.token = None;
                    }
                    BulkInvitationResult {
                        identifier,
                        kind,
                        status: "created",
                        invitation: Some(inv),
                    }
                }
                Err(InviteFailure::InvalidIdentifier) => BulkInvitationResult {
                    identifier,
                    kind,
                    status: "invalid",
                    invitation: None,
                },
                Err(InviteFailure::AlreadyPending) => BulkInvitationResult {
                    identifier,
                    kind,
                    status: "already_pending",
                    invitation: None,
                },
                Err(InviteFailure::RateLimited) => {
                    budget_spent = true;
                    BulkInvitationResult {
                        identifier,
                        kind,
                        status: "rate_limited",
                        invitation: None,
                    }
                }
                Err(InviteFailure::Error(e)) => return Err(e),
            }
        };
        results.push(result);
    }
    let created = results.iter().filter(|r| r.status == "created").count();
    let failed = results.len() - created;
    tracing::info!(user_id = %caller, org_id = %org_id, created, failed, "Bulk organization invitations");
    Ok(Json(BulkInvitationsResponse {
        results,
        created,
        failed,
    })
    .into_response())
}

/// Smallest gap between two sends of the same invitation.
const RESEND_MIN_INTERVAL_SECS: i64 = 60;

#[derive(Debug, Default, Deserialize)]
pub struct ResendInvitationRequest {
    /// New lifetime in hours, 1 to 720. Default 168.
    #[serde(default)]
    pub expires_in_hours: Option<u32>,
}

/// POST /organizations/:org_id/invitations/:invitation_id/resend
///
/// Sends a pending or expired invitation again with a new single-use token (the old link
/// stops working) and a new expiry. Once per minute per invitation, and it takes one of the
/// organization's 20 invitations per hour. The response is the invitation with the new token
/// once and `delivery`.
pub async fn resend_invitation(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path((org_id, invitation_id)): Path<(Uuid, Uuid)>,
    body: Option<Json<ResendInvitationRequest>>,
) -> Result<Response, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let ttl = invitation_ttl(req.expires_in_hours)?;
    let access = require_manage(&state, caller, org_id).await?;
    let org = load_active_org(&state, org_id).await?;
    let store = state.storage.organizations();
    // Only an invitation of this organization whose roles the caller may still hand out.
    let current = store
        .list_invitations(org_id)
        .await?
        .into_iter()
        .find(|i| i.id == invitation_id)
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::InvitationNotFound, "No invitation with that id")
        })?;
    ensure_can_grant(&state, &access, &current.role_ids).await?;
    ensure_can_grant_custom(&state, &access, org_id, &current.custom_role_ids).await?;
    // An invitation to the owner seat (made before invitations refused it) is not sent again.
    let invited_roles = store.roles_by_ids(&current.role_ids).await?;
    refuse_owner_seat(&invited_roles)?;
    // A bound session does not resend (the resend returns the token) an admin invitation.
    crate::sso_binding::people_limits(
        &state,
        &crate::sso_binding::current_or_none(),
        &org,
        None,
        &invited_roles,
        None,
        &current.custom_role_ids,
    )
    .await?;
    if !take_invitation_budget(&state, org_id).await? {
        tracing::warn!(user_id = %caller, org_id = %org_id, "Invitation rate limit reached");
        return Err(rate_limited());
    }
    let created = match store
        .rotate_invitation(org_id, invitation_id, ttl, RESEND_MIN_INTERVAL_SECS)
        .await?
    {
        RotateOutcome::Rotated(c) => c,
        RotateOutcome::Closed => {
            return Err(ApiError::from_code(
                ErrorCode::InvitationNotFound,
                "No pending invitation with that id",
            ))
        }
        RotateOutcome::TooSoon => {
            return Err(ApiError::from_code(
                ErrorCode::RateLimited,
                "This invitation was sent a moment ago. Try again in a minute.",
            )
            .with_retry_after(RESEND_MIN_INTERVAL_SECS.unsigned_abs()))
        }
        RotateOutcome::AlreadyPending => {
            return Err(ApiError::from_code(
                ErrorCode::InvitationAlreadyPending,
                "This person already has a pending invitation",
            ))
        }
    };
    let delivered =
        deliver_invitation(&state, caller, &org, &created.invitation, &created.token).await;
    let delivery = if delivered { "sent" } else { "failed" };
    let event = AuditEvent::new(audit_key::ORGANIZATION_INVITATION_RESENT)
        .actor(AuditActor::user(caller))
        .target(AuditTarget::new(
            "organization_invitation",
            created.invitation.id,
        ))
        .org(org_id)
        .metadata(serde_json::json!({
            "kind": created.invitation.invitee_kind.as_str(),
            "delivery": delivery,
        }));
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(user_id = %caller, error = %e, "Failed to audit invitation resend");
    }
    tracing::info!(user_id = %caller, org_id = %org_id, invitation_id = %invitation_id, delivery, "Organization invitation resent");

    let names = role_name_map(&state, std::slice::from_ref(&created.invitation)).await?;
    let mut body = invitation_response(created.invitation, &names, Some(created.token));
    body.delivery = Some(delivery);
    Ok(Json(body).into_response())
}

/// Hours until the invitation expires, rounded up, at least one.
fn hours_left(invitation: &OrganizationInvitation) -> u32 {
    let secs = (invitation.expires_at - Utc::now()).num_seconds().max(0);
    u32::try_from((secs + 3599) / 3600)
        .unwrap_or(u32::MAX)
        .max(1)
}

/// The link in the invitation: `{base_url}/invite/{token}`. The token is the only secret in it.
fn invitation_accept_url(base_url: &str, token: &str) -> String {
    format!("{}/invite/{}", base_url.trim_end_matches('/'), token)
}

/// Send the invitation to its invitee. True when the provider accepted it. Never an error:
/// the caller reports `delivery: "failed"` and the invitation stays pending.
async fn deliver_invitation(
    state: &AppState,
    inviter_id: Uuid,
    org: &Organization,
    invitation: &OrganizationInvitation,
    token: &str,
) -> bool {
    let accept_url = invitation_accept_url(&state.config.email.base_url, token);
    match invitation.invitee_kind {
        InviteeKind::Email => {
            let inviter_name = match state.storage.users().get(inviter_id).await {
                Ok(Some(u)) => u.name.filter(|n| !n.trim().is_empty()),
                _ => None,
            }
            .unwrap_or_else(|| "A Lullaby user".to_string());
            send_invitation_email(
                state,
                &invitation.invitee_identifier,
                org.name.clone(),
                inviter_name,
                accept_url,
                hours_left(invitation),
            )
            .await
        }
        InviteeKind::Phone => send_invitation_sms(state, &invitation.invitee_identifier).await,
    }
}

async fn send_invitation_email(
    state: &AppState,
    to: &str,
    org_name: String,
    inviter_name: String,
    accept_url: String,
    expires_in_hours: u32,
) -> bool {
    // `EmailService::send` reports success when no provider is configured; that is not a delivery.
    if !state.email_service.is_enabled() {
        tracing::warn!("Invitation email not sent: email provider is not configured");
        return false;
    }
    let template = EmailTemplate::OrganizationInvitation {
        org_name,
        inviter_name,
        accept_url,
        expires_in_hours,
    };
    match state.email_service.send(to, None, template).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, "Invitation email failed");
            false
        }
    }
}

/// SMS delivery of an invitation. `SmsService` sends only sign-in codes; it has no invitation
/// text yet (and some providers, such as Message Central, send only their own code messages).
/// Until it gains one, phone invitations report `failed` and the inviter shares the link from
/// the response.
async fn send_invitation_sms(state: &AppState, _phone: &str) -> bool {
    if !state.sms_service.is_enabled() {
        tracing::warn!("Invitation SMS not sent: SMS provider is not configured");
    } else {
        tracing::warn!("Invitation SMS not sent: SMS service has no plain-text send");
    }
    false
}

/// GET /organizations/:org_id/invitations
pub async fn list_invitations(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<InvitationResponse>>, ApiError> {
    require_manage(&state, caller, org_id).await?;
    let invitations = state
        .storage
        .organizations()
        .list_invitations(org_id)
        .await?;
    let names = role_name_map(&state, &invitations).await?;
    Ok(Json(
        invitations
            .into_iter()
            .map(|i| invitation_response(i, &names, None))
            .collect(),
    ))
}

/// DELETE /organizations/:org_id/invitations/:id
pub async fn revoke_invitation(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path((org_id, invitation_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    require_manage(&state, caller, org_id).await?;
    let store = state.storage.organizations();
    // A bound session does not revoke an invitation that carries an admin or privileged role.
    if crate::sso_binding::current_or_none().is_bound() {
        if let Some(invitation) = store
            .list_invitations(org_id)
            .await?
            .into_iter()
            .find(|i| i.id == invitation_id)
        {
            let roles = store.roles_by_ids(&invitation.role_ids).await?;
            let org = load_org(&state, org_id).await?;
            crate::sso_binding::people_limits(
                &state,
                &crate::sso_binding::current_or_none(),
                &org,
                None,
                &roles,
                None,
                &invitation.custom_role_ids,
            )
            .await?;
        }
    }
    let revoked = store.revoke_invitation(org_id, invitation_id).await?;
    if !revoked {
        return Err(ApiError::from_code(
            ErrorCode::InvitationNotFound,
            "No pending invitation with that id",
        ));
    }
    record_audit(
        &state,
        caller,
        org_id,
        AuditAction::OrganizationInvitationRevoked,
        &format!("organization.invitation.revoked org_id={org_id} invitation_id={invitation_id}"),
    )
    .await;
    tracing::info!(user_id = %caller, org_id = %org_id, invitation_id = %invitation_id, "Organization invitation revoked");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AcceptInvitationResponse {
    pub organization_id: Uuid,
    pub roles: Vec<RoleResponse>,
}

/// POST /organizations/invitations/:token/accept
///
/// Signed-in user only. The invited email or phone must be the caller's own, and verified.
/// A token that is unknown, spent, expired or revoked gets one and the same 404.
#[utoipa::path(
    post,
    path = "/organizations/invitations/{token}/accept",
    tag = "Organizations",
    params(("token" = String, Path, description = "The 64-character invitation token")),
    operation_id = "accept_invitation",
    responses(
        (status = 200, description = "The invitation is accepted", body = AcceptInvitationResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 403, description = "The account is not active, or the invitation is for another account", body = crate::openapi::ErrorBody),
        (status = 404, description = "Unknown, spent, expired or revoked invitation", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn accept_invitation(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(token): Path<String>,
) -> Result<Json<AcceptInvitationResponse>, ApiError> {
    // Tokens are 64 hex characters; anything else cannot match and is not worth a query.
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::from_code(
            ErrorCode::InvitationNotFound,
            INVITATION_NOT_FOUND,
        ));
    }
    let user = state.storage.users().get(caller).await?.ok_or_else(|| {
        ApiError::from_code(
            ErrorCode::SessionUserNotFound,
            "The account for this session no longer exists",
        )
    })?;
    if user.status != UserStatus::Active {
        return Err(ApiError::from_code(
            ErrorCode::AccountNotActive,
            "Account is not active",
        ));
    }

    let store = state.storage.organizations();
    let token_hash = store.invitation_token_hash(&token).await?;
    let invitation = store
        .get_by_token_hash(&token_hash)
        .await?
        .filter(|i| i.status == InvitationStatus::Pending)
        .ok_or_else(|| ApiError::from_code(ErrorCode::InvitationNotFound, INVITATION_NOT_FOUND))?;

    // The invitation belongs to whoever owns the invited address; having the token is not enough.
    let matches = match invitation.invitee_kind {
        InviteeKind::Email => {
            user.email_verified && user.email.trim().to_lowercase() == invitation.invitee_identifier
        }
        InviteeKind::Phone => {
            user.phone_verified
                && user.phone.as_deref().and_then(normalize_phone).as_deref()
                    == Some(invitation.invitee_identifier.as_str())
        }
    };
    if !matches {
        tracing::warn!(user_id = %caller, invitation_id = %invitation.id, "Invitation accept by a different account");
        return Err(ApiError::from_code(
            ErrorCode::InvitationForAnotherAccount,
            "This invitation was sent to a different account",
        ));
    }

    let (outcome, skipped_custom_roles) = store
        .accept_invitation_detailed(&token_hash, caller, &invitation.invitee_identifier)
        .await?;
    let accepted = match outcome {
        AcceptOutcome::Accepted(inv) => inv,
        AcceptOutcome::Unavailable => {
            return Err(ApiError::from_code(
                ErrorCode::InvitationNotFound,
                INVITATION_NOT_FOUND,
            ))
        }
        AcceptOutcome::MemberSuspended => {
            return Err(ApiError::from_code(
                ErrorCode::MembershipSuspended,
                "Your membership of this organization is suspended",
            ))
        }
    };

    // A custom role that gained an administrative scope after the invitation was written is not
    // given on accept: its slug is named here so the owner can assign it by hand.
    let mut event = lullaby_common::audit::AuditEvent::from(
        &AuditLog::new(caller, AuditAction::OrganizationInvitationAccepted).with_details(&format!(
            "organization.invitation.accepted org_id={} invitation_id={}",
            accepted.organization_id, accepted.id
        )),
    )
    .actor(lullaby_common::audit::AuditActor::user(caller))
    .org(accepted.organization_id);
    if !skipped_custom_roles.is_empty() {
        event = event.metadata(serde_json::json!({ "skipped_custom_roles": skipped_custom_roles }));
    }
    let event = super::console_audit::org_route_event(&state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(user_id = %caller, error = %e, "Failed to write organization audit event");
    }
    tracing::info!(user_id = %caller, org_id = %accepted.organization_id, invitation_id = %accepted.id, "Organization invitation accepted");

    let roles = store
        .list_member_roles(accepted.organization_id, caller)
        .await?;
    Ok(Json(AcceptInvitationResponse {
        organization_id: accepted.organization_id,
        roles: roles.into_iter().map(Into::into).collect(),
    }))
}

// ============================================================================
// Auto-join (JIT) by verified email domain
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct SetJitRequest {
    #[serde(default)]
    pub email_domains: Vec<String>,
    #[serde(default)]
    pub role_names: Vec<String>,
    /// Refused: auto-join grants template roles only (a custom role is an organization's own
    /// scope bundle, and an automatic path must never widen it). Declared so that it answers
    /// `custom_role_not_allowed` rather than being ignored.
    #[serde(default)]
    pub custom_role_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct JitDomainResponse {
    pub domain: String,
    pub verified: bool,
}

#[derive(Debug, Serialize)]
pub struct JitResponse {
    pub email_domains: Vec<JitDomainResponse>,
    pub roles: Vec<RoleResponse>,
}

async fn jit_response(state: &AppState, org_id: Uuid) -> Result<JitResponse, ApiError> {
    let store = state.storage.organizations();
    Ok(JitResponse {
        email_domains: store
            .jit_domains(org_id)
            .await?
            .into_iter()
            .map(|(domain, verified)| JitDomainResponse { domain, verified })
            .collect(),
        roles: store
            .jit_roles(org_id)
            .await?
            .into_iter()
            .map(Into::into)
            .collect(),
    })
}

/// GET /organizations/:org_id/jit
pub async fn get_jit(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<JitResponse>, ApiError> {
    require_manage(&state, caller, org_id).await?;
    load_org(&state, org_id).await?;
    Ok(Json(jit_response(&state, org_id).await?))
}

/// PUT /organizations/:org_id/jit
///
/// A domain only matches once it is verified (`domain_verifications`); until then it is stored
/// and reported with `verified: false`.
pub async fn set_jit(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<SetJitRequest>,
) -> Result<Json<JitResponse>, ApiError> {
    let access = require_manage(&state, caller, org_id).await?;
    load_active_org(&state, org_id).await?;

    if !req.custom_role_ids.is_empty()
        || req
            .role_names
            .iter()
            .any(|n| n.starts_with(CUSTOM_ROLE_PREFIX))
    {
        return Err(ApiError::from_code(
            ErrorCode::CustomRoleNotAllowed,
            "Auto-join grants template roles only",
        ));
    }
    if req.email_domains.len() > MAX_JIT_DOMAINS {
        return Err(ApiError::from_code(
            ErrorCode::TooManyDomains,
            "Too many domains",
        ));
    }
    let domains: Vec<String> = req
        .email_domains
        .iter()
        .map(|d| d.trim().trim_start_matches('@').to_lowercase())
        .collect();
    if domains.iter().any(|d| !valid_email_domain(d)) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidDomain,
            "Invalid email domain",
        ));
    }
    if domains
        .iter()
        .any(|d| PUBLIC_MAIL_DOMAINS.contains(&d.as_str()))
    {
        return Err(ApiError::from_code(
            ErrorCode::PublicMailDomain,
            "Public mail providers cannot be used for auto-join",
        ));
    }

    // While an authoritative directory decides who has a seat, auto-join may not be (re)set; it
    // can still be cleared.
    if !domains.is_empty() && super::scim_authority::directory_authoritative(&state, org_id).await?
    {
        return Err(super::scim_authority::directory_authoritative_error());
    }

    // No roles clears the role list; the empty set needs no resolution.
    let roles = if req.role_names.is_empty() {
        Vec::new()
    } else {
        resolve_roles(&state, org_id, &[], &req.role_names).await?
    };
    let role_ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
    if !role_ids.is_empty() {
        ensure_can_grant(&state, &access, &role_ids).await?;
        let scopes = state
            .storage
            .organizations()
            .scopes_for_roles(&role_ids)
            .await?;
        if scopes.iter().any(|s| ADMIN_SCOPES.contains(&s.as_str())) {
            return Err(ApiError::from_code(
                ErrorCode::AdministrativeRoleNotAllowed,
                "Auto-join cannot grant administrative roles",
            ));
        }
    }

    let store = state.storage.organizations();
    store.set_jit_domains(org_id, &domains).await?;
    store.set_jit_roles(org_id, &role_ids).await?;

    record_audit(
        &state,
        caller,
        org_id,
        AuditAction::OrganizationJitChanged,
        &format!(
            "organization.jit.changed org_id={org_id} domains={} roles={}",
            domains.len(),
            role_ids.len()
        ),
    )
    .await;
    tracing::info!(user_id = %caller, org_id = %org_id, "Organization auto-join changed");
    Ok(Json(jit_response(&state, org_id).await?))
}

// ============================================================================
// Scopes
// ============================================================================

#[derive(Debug, Serialize)]
pub struct RoleWithScopes {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct OrganizationScopesResponse {
    pub scopes: Vec<OrganizationScope>,
    /// The template roles this organization can assign, with the scopes each carries.
    pub roles: Vec<RoleWithScopes>,
    /// What the caller holds here.
    pub my_scopes: Vec<String>,
    /// The organization's own custom roles (additive). Not in `roles`.
    pub custom_roles: Vec<super::org_roles::RoleView>,
}

/// GET /organizations/:org_id/scopes
pub async fn organization_scopes(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<OrganizationScopesResponse>, ApiError> {
    let access = require_member(&state, caller, org_id).await?;
    let store = state.storage.organizations();
    let template = store.template_for_org(org_id).await?.ok_or_else(|| {
        ApiError::from_code(ErrorCode::OrganizationNotFound, "Organization not found")
    })?;
    let scopes = store.list_scopes().await?;
    let roles = store.list_template_roles(Some(&template)).await?;
    let ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
    let pairs = store.role_scope_pairs(&ids).await?;
    let roles = roles
        .into_iter()
        .map(|r| RoleWithScopes {
            scopes: pairs
                .iter()
                .filter(|(id, _)| *id == r.id)
                .map(|(_, s)| s.clone())
                .collect(),
            id: r.id,
            name: r.name,
            display_name: r.display_name,
        })
        .collect();
    let custom_roles = state
        .storage
        .custom_roles()
        .list(org_id)
        .await?
        .into_iter()
        .map(super::org_roles::RoleView::from)
        .collect();
    Ok(Json(OrganizationScopesResponse {
        scopes,
        roles,
        my_scopes: access.scopes,
        custom_roles,
    }))
}

/// GET /organization-scopes
pub async fn list_organization_scopes(
    State(state): State<AppState>,
) -> Result<Json<Vec<OrganizationScope>>, ApiError> {
    Ok(Json(state.storage.organizations().list_scopes().await?))
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn identifiers_are_normalized() {
        assert_eq!(
            normalize_identifier(InviteeKind::Email, "  Asha.Rao@Acme.IN "),
            Some("asha.rao@acme.in".to_string())
        );
        for bad in ["", "a@b", "@x.com", "a b@x.com", "a@@x.com"] {
            assert_eq!(normalize_identifier(InviteeKind::Email, bad), None, "{bad}");
        }
        assert_eq!(
            normalize_identifier(InviteeKind::Phone, "+91 98765-43210"),
            Some("+919876543210".to_string())
        );
        for bad in ["9876543210", "+12", "+91abc43210", "+1234567890123456"] {
            assert_eq!(normalize_identifier(InviteeKind::Phone, bad), None, "{bad}");
        }
    }

    #[test]
    fn slugs_and_domains_are_checked() {
        assert!(valid_slug("acme-labs-2"));
        for bad in ["ab", "Has-Caps", "-lead", "trail-", "under_score"] {
            assert!(!valid_slug(bad), "{bad}");
        }
        assert!(valid_email_domain("acme.example.in"));
        for bad in ["localhost", "-x.com", "a..com", "UPPER.com", "x.com/"] {
            assert!(!valid_email_domain(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod tests {
    //! In-process API tests with minted bearers. Tests marked "DB-backed" return at once when
    //! `LULLABY_TEST_DATABASE_URL` is unset; the routing test runs either way.

    use axum::{http::Method, Router};
    use lullaby_common::{User, UserRole};
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::authed;
    use crate::test_support::{app_for, request, test_database_url, test_state, test_state_with};

    struct Account {
        user: User,
        token: String,
    }

    async fn account(
        state: &AppState,
        role: UserRole,
        email_verified: bool,
        phone: Option<(String, bool)>,
    ) -> Account {
        let mut user = User::new(
            format!("orgv2-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.role = role;
        user.email_verified = email_verified;
        if let Some((phone, verified)) = phone {
            user.phone = Some(phone);
            user.phone_verified = verified;
        }
        state.storage.users().create(&user).await.unwrap();
        let token = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .unwrap();
        Account { user, token }
    }

    fn unique_phone() -> String {
        format!("+91{:010}", Uuid::new_v4().as_u128() % 10_000_000_000)
    }

    struct Fixture {
        state: AppState,
        app: Router,
        owner: Account,
        org_id: Uuid,
        orgs: Vec<Uuid>,
        users: Vec<Uuid>,
    }

    impl Fixture {
        /// An organization created through `POST /organizations` by its owner.
        async fn new() -> Self {
            Self::with_state(test_state().await).await
        }

        async fn with_state(state: AppState) -> Self {
            let app = app_for(state.clone()).await;
            let owner = account(&state, UserRole::User, true, None).await;
            let slug = format!("orgv2-{}", Uuid::new_v4().simple());
            let res = authed(
                &app,
                Method::POST,
                "/organizations",
                &owner.token,
                Some(&json!({"name": "Org v2 test", "slug": slug})),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let org_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
            Self {
                users: vec![owner.user.id],
                state,
                app,
                owner,
                org_id,
                orgs: vec![org_id],
            }
        }

        async fn user(&mut self, email_verified: bool, phone: Option<(String, bool)>) -> Account {
            let a = account(&self.state, UserRole::User, email_verified, phone).await;
            self.users.push(a.user.id);
            a
        }

        /// Add `user` to the organization with the given template roles, as the owner would.
        async fn member_with(&mut self, user: &Account, role_names: &[&str]) {
            self.state
                .storage
                .organizations()
                .add_member(&OrganizationMember::new(
                    self.org_id,
                    user.user.id,
                    lullaby_common::MemberRole::Member,
                ))
                .await
                .unwrap();
            if !role_names.is_empty() {
                let res = authed(
                    &self.app,
                    Method::PUT,
                    &format!(
                        "/organizations/{}/members/{}/roles",
                        self.org_id, user.user.id
                    ),
                    &self.owner.token,
                    Some(&json!({"role_names": role_names})),
                )
                .await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            }
        }

        async fn call(
            &self,
            method: Method,
            uri: &str,
            who: &Account,
            body: Option<Value>,
        ) -> crate::test_support::TestResponse {
            authed(&self.app, method, uri, &who.token, body.as_ref()).await
        }

        async fn cleanup(self) {
            let store = self.state.storage.organizations();
            for id in self.orgs.iter().rev() {
                let _ = store.delete_organization(*id).await;
            }
            for id in &self.users {
                let _ = self.state.storage.users().delete(*id).await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn routes_exist_and_need_a_bearer() {
        // Runs without a database: the router must build (no route conflicts between
        // /organizations/invitations/:token/accept and /organizations/:org_id/...) and every
        // new route must answer 401 before touching storage.
        let app = app_for(test_state().await).await;
        let id = Uuid::new_v4();
        let token = "a".repeat(64);
        for (method, uri) in [
            (Method::POST, format!("/organizations/{id}/children")),
            (Method::GET, format!("/organizations/{id}/tree")),
            (
                Method::PUT,
                format!("/organizations/{id}/members/{id}/roles"),
            ),
            (Method::POST, format!("/organizations/{id}/invitations")),
            (Method::GET, format!("/organizations/{id}/invitations")),
            (
                Method::DELETE,
                format!("/organizations/{id}/invitations/{id}"),
            ),
            (
                Method::POST,
                format!("/organizations/invitations/{token}/accept"),
            ),
            (Method::GET, format!("/organizations/{id}/jit")),
            (Method::PUT, format!("/organizations/{id}/jit")),
            (Method::GET, format!("/organizations/{id}/scopes")),
            (Method::GET, "/organization-scopes".to_string()),
            (Method::GET, format!("/organizations/{id}/members")),
        ] {
            let res = request(&app, method.clone(), &uri).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn members_without_the_scope_are_refused_and_owners_are_not() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let org = f.org_id;
        let staff = f.user(true, None).await;
        f.member_with(&staff, &["member"]).await;
        let outsider = f.user(true, None).await;
        let invite = json!({"identifier": "new.person@example.invalid", "kind": "email", "roles": ["member"]});

        // A member who can only read the member list cannot manage anything.
        for (method, uri, body) in [
            (
                Method::POST,
                format!("/organizations/{org}/invitations"),
                Some(invite.clone()),
            ),
            (
                Method::GET,
                format!("/organizations/{org}/invitations"),
                None,
            ),
            (
                Method::POST,
                format!("/organizations/{org}/children"),
                Some(json!({"name": "Team", "slug": "team-x1"})),
            ),
            (
                Method::PUT,
                format!("/organizations/{org}/members/{}/roles", staff.user.id),
                Some(json!({"role_names": ["owner"]})),
            ),
            (
                Method::PUT,
                format!("/organizations/{org}/jit"),
                Some(json!({"email_domains": [], "role_names": []})),
            ),
            (Method::GET, format!("/organizations/{org}/jit"), None),
        ] {
            let res = f.call(method.clone(), &uri, &staff, body).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "staff {method} {uri}: {}",
                res.text()
            );
        }
        // Reads need membership; an outsider gets nothing, a member gets the data.
        for uri in [
            format!("/organizations/{org}/tree"),
            format!("/organizations/{org}/scopes"),
            format!("/organizations/{org}/members"),
        ] {
            assert_eq!(
                f.call(Method::GET, &uri, &outsider, None).await.status,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
            assert_eq!(
                f.call(Method::GET, &uri, &staff, None).await.status,
                StatusCode::OK,
                "{uri}"
            );
        }
        // The outsider cannot invite either, and an unknown organization is not revealed.
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{org}/invitations"),
                &outsider,
                Some(invite.clone()),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{}/invitations", Uuid::new_v4()),
                &outsider,
                Some(invite.clone()),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        // The owner can; so can a global admin who is not a member.
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{org}/invitations"),
                &f.owner,
                Some(invite),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let admin = account(&f.state, UserRole::Admin, true, None).await;
        f.users.push(admin.user.id);
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{org}/invitations"),
                &admin,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json().as_array().map(Vec::len), Some(1));
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{}/invitations", Uuid::new_v4()),
                &admin,
                None,
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "no invitations in an unknown org"
        );

        // Members list: additive roles and status, existing fields untouched.
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{org}/members"),
                &staff,
                None,
            )
            .await;
        let members = res.json();
        let me = members
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["user_id"] == json!(staff.user.id))
            .unwrap();
        assert_eq!(me["roles"], json!(["member"]));
        assert_eq!(me["status"], "active");
        for field in ["id", "user_id", "role", "joined_at", "has_sso_identity"] {
            assert!(me.get(field).is_some(), "{field}");
        }
        let owner_row = members
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["user_id"] == json!(f.owner.user.id))
            .unwrap();
        assert_eq!(owner_row["role"], "owner");
        assert_eq!(owner_row["roles"], json!(["owner"]));

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invitation_flow_create_accept_and_wrong_user() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let org = f.org_id;
        let invitee = f.user(true, None).await;
        let wrong = f.user(true, None).await;
        let unverified = f.user(false, None).await;
        // The unverified account has the invited address on it, but never proved it.
        let invited_email = unverified.user.email.clone();

        // Validation and the happy create.
        let uri = format!("/organizations/{org}/invitations");
        for bad in [
            json!({"identifier": "not-an-email", "kind": "email", "roles": ["member"]}),
            json!({"identifier": "x@example.invalid", "kind": "email", "roles": []}),
            json!({"identifier": "x@example.invalid", "kind": "email", "roles": ["no-such-role"]}),
            json!({"identifier": "12345", "kind": "phone", "roles": ["member"]}),
        ] {
            let res = f
                .call(Method::POST, &uri, &f.owner, Some(bad.clone()))
                .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
        }
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(json!({"identifier": invitee.user.email.to_uppercase(), "kind": "email", "roles": ["admin", "member"]})))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert!(res
            .headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-store")));
        let created = res.json();
        let token = created["token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 64);
        assert_eq!(created["status"], "pending");
        assert_eq!(created["identifier"], json!(invitee.user.email));
        assert_eq!(created["roles"], json!(["admin", "member"]));
        let invitation_id = created["id"].as_str().unwrap().to_string();

        // The token is shown once: listing never carries it.
        let res = f.call(Method::GET, &uri, &f.owner, None).await;
        let listed = res.json();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert!(listed[0].get("token").is_none());
        assert!(!res.text().contains(&token));

        // One pending invitation per invitee.
        let res = f
            .call(
                Method::POST,
                &uri,
                &f.owner,
                Some(
                    json!({"identifier": invitee.user.email, "kind": "email", "roles": ["member"]}),
                ),
            )
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT);

        // The wrong user, with the token in hand, is refused and the invitation survives.
        let accept = format!("/organizations/invitations/{token}/accept");
        let res = f.call(Method::POST, &accept, &wrong, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        // Right address but never verified: refused too.
        let res = f
            .call(
                Method::POST,
                &uri,
                &f.owner,
                Some(json!({"identifier": invited_email, "kind": "email", "roles": ["member"]})),
            )
            .await;
        let unverified_token = res.json()["token"].as_str().unwrap().to_string();
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/invitations/{unverified_token}/accept"),
                &unverified,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        // Garbage and unknown tokens: one 404.
        for t in ["short", &"b".repeat(64), &"Z".repeat(64)] {
            let res = f
                .call(
                    Method::POST,
                    &format!("/organizations/invitations/{t}/accept"),
                    &invitee,
                    None,
                )
                .await;
            assert_eq!(res.status, StatusCode::NOT_FOUND, "{t}");
        }
        let store = f.state.storage.organizations();
        assert!(store
            .effective_scopes(org, wrong.user.id)
            .await
            .unwrap()
            .is_empty());
        assert!(store
            .get_member(org, wrong.user.id)
            .await
            .unwrap()
            .is_none());

        // The right user accepts; the roles and scopes land; a replay is a 404.
        let res = f.call(Method::POST, &accept, &invitee, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["organization_id"], json!(org));
        let accepted: Vec<&str> = body["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(accepted, ["admin", "member"]);
        assert!(store
            .effective_scopes(org, invitee.user.id)
            .await
            .unwrap()
            .contains(&"org:settings:write".to_string()));
        let res = f.call(Method::POST, &accept, &invitee, None).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        // Revoking a spent invitation: nothing pending.
        let res = f
            .call(
                Method::DELETE,
                &format!("{uri}/{invitation_id}"),
                &f.owner,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        // A phone invitation matches a verified phone, in any formatting, and nothing else.
        let phone = unique_phone();
        let phone_user = f.user(true, Some((phone.clone(), true))).await;
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(json!({"identifier": format!("{} {}", &phone[..3], &phone[3..]), "kind": "phone", "roles": ["member"]})))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let phone_token = res.json()["token"].as_str().unwrap().to_string();
        let phone_accept = format!("/organizations/invitations/{phone_token}/accept");
        assert_eq!(
            f.call(Method::POST, &phone_accept, &invitee, None)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            f.call(Method::POST, &phone_accept, &phone_user, None)
                .await
                .status,
            StatusCode::OK
        );

        // Revoke a pending one: gone for good.
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(json!({"identifier": "revoked.person@example.invalid", "kind": "email", "roles": ["member"]})))
            .await;
        let revoked = res.json();
        let res = f
            .call(
                Method::DELETE,
                &format!("{uri}/{}", revoked["id"].as_str().unwrap()),
                &f.owner,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);

        // Every step left an audit event for its actor, without the invitee's address in it.
        let audit = f.state.storage.audit();
        let owner_log = audit
            .get_user_audit_logs(f.owner.user.id, 100)
            .await
            .unwrap();
        for action in [
            AuditAction::OrganizationInvitationCreated,
            AuditAction::OrganizationInvitationRevoked,
        ] {
            assert!(owner_log.iter().any(|l| l.action == action), "{action:?}");
        }
        let invitee_log = audit
            .get_user_audit_logs(invitee.user.id, 10)
            .await
            .unwrap();
        assert!(invitee_log
            .iter()
            .any(|l| l.action == AuditAction::OrganizationInvitationAccepted));
        assert!(owner_log.iter().chain(invitee_log.iter()).all(|l| !l
            .details
            .clone()
            .unwrap_or_default()
            .contains("@example.invalid")));

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn managers_cannot_grant_what_they_do_not_hold() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let org = f.org_id;
        // An admin manages members but holds no billing scope. A template role of the test's own
        // carries billing: the admin can neither give it nor take it away.
        let store = f.state.storage.organizations();
        let biller = format!("biller_{}", Uuid::new_v4().simple());
        let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $1, 'Test template role', 'organization', FALSE, FALSE)",
        )
        .bind(&biller)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organization_role_scopes (org_role_id, scope_id) \
             SELECT r.id, s.id FROM roles r JOIN organization_scopes s \
               ON s.name IN ('org:billing:write', 'org:members:read') \
             WHERE r.name = $1 AND r.org_type = 'organization'",
        )
        .bind(&biller)
        .execute(&pool)
        .await
        .unwrap();
        let role_id = |name: String| {
            let store = &store;
            async move { store.resolve_role_names(org, &[name]).await.unwrap()[0].id }
        };
        let biller_id = role_id(biller.clone()).await;
        let manager = f.user(true, None).await;
        let target = f.user(true, None).await;
        f.member_with(&manager, &["admin"]).await;
        f.member_with(&target, &[]).await;
        store
            .set_member_roles(org, target.user.id, &[biller_id], None)
            .await
            .unwrap();
        let target_uri = format!("/organizations/{org}/members/{}/roles", target.user.id);

        // The target holds billing, which the manager lacks: the manager cannot take that role
        // away.
        let res = f
            .call(
                Method::PUT,
                &target_uri,
                &manager,
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        // Once the owner has moved the target to member, the manager can give member (members
        // read): within the manager's own scopes.
        let res = f
            .call(
                Method::PUT,
                &target_uri,
                &f.owner,
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = f
            .call(
                Method::PUT,
                &target_uri,
                &manager,
                Some(json!({"role_ids": [role_id("member".to_string()).await]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        // ...not a role carrying scopes they lack, by name or by id, and not through an
        // invitation either.
        let res = f
            .call(
                Method::PUT,
                &target_uri,
                &manager,
                Some(json!({"role_names": ["owner"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let res = f
            .call(
                Method::PUT,
                &target_uri,
                &manager,
                Some(json!({"role_ids": [biller_id]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{org}/invitations"),
                &manager,
                Some(
                    json!({"identifier": "p@example.invalid", "kind": "email", "roles": [biller]}),
                ),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        // ...and cannot touch the roles of someone who holds more than they do.
        let res = f
            .call(
                Method::PUT,
                &format!("/organizations/{org}/members/{}/roles", f.owner.user.id),
                &manager,
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        // The owner keeps the owner role; unknown members and roles are 4xx.
        let own = format!("/organizations/{org}/members/{}/roles", f.owner.user.id);
        let res = f
            .call(
                Method::PUT,
                &own,
                &f.owner,
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        let res = f
            .call(
                Method::PUT,
                &format!("/organizations/{org}/members/{}/roles", Uuid::new_v4()),
                &f.owner,
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = f
            .call(
                Method::PUT,
                &target_uri,
                &f.owner,
                Some(json!({"role_names": ["nope"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        let res = f
            .call(Method::PUT, &target_uri, &f.owner, Some(json!({})))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // Auto-join: no administrative roles, no public mail providers.
        let jit = format!("/organizations/{org}/jit");
        let res = f
            .call(
                Method::PUT,
                &jit,
                &f.owner,
                Some(json!({"email_domains": ["acme-x.example.invalid"], "role_names": ["admin"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        let res = f
            .call(
                Method::PUT,
                &jit,
                &f.owner,
                Some(json!({"email_domains": ["gmail.com"], "role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        let domain = format!("{}.example.invalid", Uuid::new_v4().simple());
        let res = f
            .call(
                Method::PUT,
                &jit,
                &f.owner,
                Some(json!({"email_domains": [domain.to_uppercase()], "role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(
            body["email_domains"],
            json!([{"domain": domain, "verified": false}])
        );
        assert_eq!(body["roles"][0]["name"], "member");
        let res = f.call(Method::GET, &jit, &f.owner, None).await;
        assert_eq!(res.json(), body);
        let log = f
            .state
            .storage
            .audit()
            .get_user_audit_logs(f.owner.user.id, 100)
            .await
            .unwrap();
        assert!(log
            .iter()
            .any(|l| l.action == AuditAction::OrganizationJitChanged));
        assert!(log
            .iter()
            .any(|l| l.action == AuditAction::OrganizationMemberRolesChanged));

        f.cleanup().await;
        let _ = sqlx::query("DELETE FROM roles WHERE name = $1 AND org_type = 'organization'")
            .bind(&biller)
            .execute(&pool)
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn children_tree_and_scopes() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let org = f.org_id;
        let uri = format!("/organizations/{org}/children");
        let slug = format!("team-{}", Uuid::new_v4().simple());

        for bad in [
            json!({"name": "", "slug": slug}),
            json!({"name": "Team", "slug": "Bad Slug"}),
            json!({"name": "Team", "slug": slug, "custom_data": [1, 2]}),
            json!({"name": "Team", "slug": slug, "kind": "spaceship"}),
        ] {
            let res = f
                .call(Method::POST, &uri, &f.owner, Some(bad.clone()))
                .await;
            assert!(res.status.is_client_error(), "{bad}: {}", res.status);
        }
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(json!({"name": "Cardiology", "slug": slug, "kind": "department", "custom_data": {"floor": 3}, "branding": {"color": "#123456"}})))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let child = res.json();
        let child_id: Uuid = child["id"].as_str().unwrap().parse().unwrap();
        f.orgs.push(child_id);
        assert_eq!(child["parent_id"], json!(org));
        assert_eq!(child["path"], json!(format!("{org}/")));
        assert_eq!(child["kind"], "department");
        assert_eq!(child["custom_data"], json!({"floor": 3}));
        let res = f
            .call(
                Method::POST,
                &uri,
                &f.owner,
                Some(json!({"name": "Again", "slug": slug})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT);

        // The creator owns the child: owner role, full scopes, and the token-claim columns.
        let store = f.state.storage.organizations();
        assert_eq!(
            store
                .effective_scopes(child_id, f.owner.user.id)
                .await
                .unwrap()
                .len(),
            // The owner template's five scopes.
            5
        );
        let (role, roles): (String, serde_json::Value) = sqlx::query_as(
            "SELECT role, roles FROM organization_members WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(child_id)
        .bind(f.owner.user.id)
        .fetch_one(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap())
        .await
        .unwrap();
        assert_eq!((role.as_str(), roles), ("owner", json!(["owner"])));
        // Scopes inherit downwards: an admin of the parent manages the child too; someone
        // outside the tree does not.
        let colleague = f.user(true, None).await;
        f.member_with(&colleague, &["admin"]).await;
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{child_id}/children"),
                &colleague,
                Some(json!({"name": "Sub", "slug": format!("sub-{}", Uuid::new_v4().simple())})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        // Deeper than the child, still below the parent: the sub-organization goes first on cleanup.
        f.orgs
            .push(res.json()["id"].as_str().unwrap().parse().unwrap());
        let outsider = f.user(true, None).await;
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{child_id}/children"),
                &outsider,
                Some(json!({"name": "Sub2", "slug": format!("sub-{}", Uuid::new_v4().simple())})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        // A grandchild, then the tree from the root and from the middle.
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{child_id}/children"),
                &f.owner,
                Some(json!({"name": "ICU", "slug": format!("icu-{}", Uuid::new_v4().simple())})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let grandchild_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
        f.orgs.push(grandchild_id);
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{org}/tree"),
                &f.owner,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
        let tree = res.json();
        assert_eq!(tree["ancestors"], json!([]));
        assert_eq!(tree["tree"]["id"], json!(org));
        assert_eq!(tree["tree"]["children"][0]["id"], json!(child_id));
        // The colleague's "Sub" and the owner's "ICU" are both below the child.
        let below_child: Vec<&Value> = tree["tree"]["children"][0]["children"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| &n["id"])
            .collect();
        assert_eq!(below_child.len(), 2);
        assert!(below_child.contains(&&json!(grandchild_id)));
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{child_id}/tree"),
                &f.owner,
                None,
            )
            .await;
        let mid = res.json();
        assert_eq!(mid["ancestors"][0]["id"], json!(org));
        assert_eq!(mid["tree"]["children"].as_array().unwrap().len(), 2);

        // Scope vocabulary.
        let res = f
            .call(Method::GET, "/organization-scopes", &colleague, None)
            .await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.json().as_array().unwrap().len() >= 5);
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{org}/scopes"),
                &f.owner,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
        let body = res.json();
        assert_eq!(body["my_scopes"].as_array().unwrap().len(), 5);
        let member = body["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "member")
            .unwrap();
        assert_eq!(member["scopes"], json!(["org:members:read"]));
        let log = f
            .state
            .storage
            .audit()
            .get_user_audit_logs(f.owner.user.id, 100)
            .await
            .unwrap();
        assert!(log
            .iter()
            .any(|l| l.action == AuditAction::OrganizationChildCreated));

        f.cleanup().await;
    }

    /// Every audit row an organization route writes names the organization it is about: the
    /// events feed, the organization's audit and its webhooks select by that column. One test
    /// per key, each driving the real handler.
    #[tokio::test(flavor = "multi_thread")]
    async fn membership_updated_names_the_organization() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let staff = f.user(true, None).await;
        f.member_with(&staff, &["member"]).await; // PUT .../members/:user/roles
        assert_eq!(
            crate::test_support::audit_organizations(
                &f.state,
                "Organization.Membership.Updated",
                f.owner.user.id
            )
            .await,
            vec![Some(f.org_id)]
        );
        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invitation_created_names_the_organization() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let f = Fixture::new().await;
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{}/invitations", f.org_id),
                &f.owner,
                Some(json!({"identifier": "scope.person@example.invalid", "kind": "email", "roles": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert_eq!(
            crate::test_support::audit_organizations(
                &f.state,
                "Organization.Invitation.Created",
                f.owner.user.id
            )
            .await,
            vec![Some(f.org_id)]
        );
        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn child_created_names_the_child() {
        // DB-backed. The child's own id: a parent's hook hears it as a descendant's event.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{}/children", f.org_id),
                &f.owner,
                Some(json!({"name": "Team", "slug": format!("team-{}", Uuid::new_v4().simple())})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let child_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
        f.orgs.push(child_id);
        assert_eq!(
            crate::test_support::audit_organizations(
                &f.state,
                "Organization.Child.Created",
                f.owner.user.id
            )
            .await,
            vec![Some(child_id)]
        );
        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn jit_updated_names_the_organization() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let f = Fixture::new().await;
        let domain = format!("scope-{}.example.invalid", Uuid::new_v4().simple());
        let res = f
            .call(
                Method::PUT,
                &format!("/organizations/{}/jit", f.org_id),
                &f.owner,
                Some(json!({"email_domains": [domain], "role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(
            crate::test_support::audit_organizations(
                &f.state,
                "Organization.Jit.Updated",
                f.owner.user.id
            )
            .await,
            vec![Some(f.org_id)]
        );
        f.cleanup().await;
    }

    /// What the stub mail provider received, and the status it answers with.
    #[derive(Clone)]
    struct StubMail {
        status: StatusCode,
        received: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
    }

    /// A local stand-in for the Resend API: records every `POST /emails` body and answers
    /// with `status`. Returns the base URL to put in `email.api_base`.
    async fn stub_mail_provider(stub: StubMail) -> String {
        use axum::{extract::State as AxState, routing::post, Router as AxRouter};
        async fn emails(AxState(stub): AxState<StubMail>, Json(body): Json<Value>) -> StatusCode {
            if let Ok(mut received) = stub.received.lock() {
                received.push(body);
            }
            stub.status
        }
        let app = AxRouter::new()
            .route("/emails", post(emails))
            .with_state(stub);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn invite_body(email: &str) -> Value {
        json!({"identifier": email, "kind": "email", "roles": ["member"]})
    }

    #[test]
    fn accept_link_is_base_url_invite_token() {
        assert_eq!(
            invitation_accept_url("https://auth.example.test/", "abc"),
            "https://auth.example.test/invite/abc"
        );
        assert_eq!(
            invitation_accept_url("https://auth.example.test", "abc"),
            "https://auth.example.test/invite/abc"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invitation_with_email_disabled_is_created_and_reports_failed() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let f = Fixture::new().await;
        assert!(!f.state.email_service.is_enabled());
        let uri = format!("/organizations/{}/invitations", f.org_id);
        let email = format!("undelivered-{}@example.invalid", Uuid::new_v4());
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(invite_body(&email)))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let body = res.json();
        assert_eq!(body["delivery"], "failed");
        assert_eq!(body["status"], "pending");
        assert_eq!(body["token"].as_str().unwrap().len(), 64);

        // Still pending and listed, and the list does not repeat the token or the delivery.
        let listed = f.call(Method::GET, &uri, &f.owner, None).await.json();
        assert_eq!(listed[0]["status"], "pending");
        assert!(listed[0].get("delivery").is_none() && listed[0].get("token").is_none());

        // The audit event records the outcome with ids only.
        let log = f
            .state
            .storage
            .audit()
            .get_user_audit_logs(f.owner.user.id, 50)
            .await
            .unwrap();
        let details = log
            .iter()
            .find(|l| l.action == AuditAction::OrganizationInvitationCreated)
            .and_then(|l| l.details.clone())
            .unwrap();
        assert!(details.contains("delivery=failed"), "{details}");
        assert!(!details.contains("@example.invalid"), "{details}");
        assert!(
            !details.contains(body["token"].as_str().unwrap()),
            "{details}"
        );

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invitation_email_is_sent_through_the_provider_with_the_accept_link() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let stub = StubMail {
            status: StatusCode::OK,
            received: Default::default(),
        };
        let api_base = stub_mail_provider(stub.clone()).await;
        let state = test_state_with(|c| {
            c.email.api_key = "test-key".to_string();
            c.email.api_base = api_base;
            c.email.base_url = "https://auth.example.test".to_string();
        })
        .await;
        let f = Fixture::with_state(state).await;
        let uri = format!("/organizations/{}/invitations", f.org_id);
        let email = format!("delivered-{}@example.invalid", Uuid::new_v4());
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(invite_body(&email)))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let body = res.json();
        assert_eq!(body["delivery"], "sent");
        let token = body["token"].as_str().unwrap();

        let received = stub.received.lock().unwrap().clone();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0]["to"], json!([email]));
        let link = format!("https://auth.example.test/invite/{token}");
        assert!(received[0]["text"].as_str().unwrap().contains(&link));
        assert!(received[0]["html"].as_str().unwrap().contains(&link));
        assert!(received[0]["text"]
            .as_str()
            .unwrap()
            .contains("Org v2 test"));

        let log = f
            .state
            .storage
            .audit()
            .get_user_audit_logs(f.owner.user.id, 50)
            .await
            .unwrap();
        let details = log
            .iter()
            .find(|l| l.action == AuditAction::OrganizationInvitationCreated)
            .and_then(|l| l.details.clone())
            .unwrap();
        assert!(details.contains("delivery=sent"), "{details}");
        assert!(!details.contains(token), "{details}");

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn provider_error_and_phone_invitations_report_failed_but_stay_pending() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let stub = StubMail {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            received: Default::default(),
        };
        let api_base = stub_mail_provider(stub.clone()).await;
        let state = test_state_with(|c| {
            c.email.api_key = "test-key".to_string();
            c.email.api_base = api_base;
        })
        .await;
        let f = Fixture::with_state(state).await;
        let uri = format!("/organizations/{}/invitations", f.org_id);
        let email = format!("bounced-{}@example.invalid", Uuid::new_v4());
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(invite_body(&email)))
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert_eq!(res.json()["delivery"], "failed");
        assert_eq!(stub.received.lock().unwrap().len(), 1);

        let phone = json!({"identifier": unique_phone(), "kind": "phone", "roles": ["member"]});
        let res = f.call(Method::POST, &uri, &f.owner, Some(phone)).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert_eq!(res.json()["delivery"], "failed");
        // No email went out for the phone invitation.
        assert_eq!(stub.received.lock().unwrap().len(), 1);

        let listed = f.call(Method::GET, &uri, &f.owner, None).await.json();
        assert_eq!(listed.as_array().unwrap().len(), 2);
        assert!(listed
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["status"] == "pending"));

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invitations_are_limited_to_twenty_per_organization_per_hour() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let f = Fixture::new().await;
        let uri = format!("/organizations/{}/invitations", f.org_id);
        for n in 0..INVITATIONS_PER_ORG_PER_HOUR {
            let email = format!("bulk-{n}-{}@example.invalid", Uuid::new_v4());
            let res = f
                .call(Method::POST, &uri, &f.owner, Some(invite_body(&email)))
                .await;
            assert_eq!(res.status, StatusCode::CREATED, "#{n}: {}", res.text());
        }
        let email = format!("bulk-over-{}@example.invalid", Uuid::new_v4());
        let res = f
            .call(Method::POST, &uri, &f.owner, Some(invite_body(&email)))
            .await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
        assert_eq!(res.json()["error"], "rate_limited");
        assert!(res.json()["message"]
            .as_str()
            .unwrap()
            .starts_with("Too many invitations"));
        // The refused invitation was not created.
        let listed = f.call(Method::GET, &uri, &f.owner, None).await.json();
        assert_eq!(listed.as_array().unwrap().len(), 20);

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn parent_members_read_and_manage_child_organizations() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let parent = f.org_id;
        // A department below the owner's organization, created through the API.
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{parent}/children"),
                &f.owner,
                Some(json!({"name": "Child department", "slug": format!("child-{}", Uuid::new_v4().simple())})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let child: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
        f.orgs.push(child);

        // The parent's owner is not a member of the child, yet reads and manages it.
        let res = f
            .call(
                Method::GET,
                &format!("/organizations/{child}/tree"),
                &f.owner,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = f
            .call(
                Method::POST,
                &format!("/organizations/{child}/invitations"),
                &f.owner,
                Some(invite_body("inherits@example.invalid")),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

        // A plain member of the parent reads the child but cannot manage it; an outsider does
        // neither.
        let viewer = f.user(true, None).await;
        f.member_with(&viewer, &["member"]).await;
        let outsider = f.user(true, None).await;
        let tree = format!("/organizations/{child}/tree");
        assert_eq!(
            f.call(Method::GET, &tree, &viewer, None).await.status,
            StatusCode::OK
        );
        assert_eq!(
            f.call(Method::GET, &tree, &outsider, None).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            f.call(
                Method::GET,
                &format!("/organizations/{child}/invitations"),
                &viewer,
                None
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn member_list_shows_names_and_masked_contacts_to_members_only() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let mut f = Fixture::new().await;
        let org = f.org_id;
        let phone = unique_phone();
        let staff = f.user(true, Some((phone.clone(), true))).await;
        f.member_with(&staff, &[]).await;
        let mut named = f
            .state
            .storage
            .users()
            .get(staff.user.id)
            .await
            .unwrap()
            .unwrap();
        named.name = Some("Asha Rao".to_string());
        f.state.storage.users().update(&named).await.unwrap();
        let outsider = f.user(true, None).await;
        let uri = format!("/organizations/{org}/members");

        let res = f.call(Method::GET, &uri, &outsider, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert!(!res.text().contains("example.invalid"));

        for viewer in [&f.owner, &staff] {
            let res = f.call(Method::GET, &uri, viewer, None).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let text = res.text();
            // Never the full address or number, whoever asks.
            assert!(!text.contains(&staff.user.email), "{text}");
            assert!(!text.contains(&phone), "{text}");
            let body: Value = res.json();
            let row = body
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["user_id"] == staff.user.id.to_string())
                .expect("staff member listed");
            assert_eq!(row["name"], "Asha Rao");
            assert_eq!(
                row["email_masked"],
                format!("o***@{}", "example.invalid"),
                "{row}"
            );
            let tail = &phone[phone.len() - 4..];
            assert_eq!(row["phone_masked"], format!("***{tail}"), "{row}");
        }

        // The owner has no phone and no name: those keys are absent, email still masked.
        let res = f.call(Method::GET, &uri, &f.owner, None).await;
        let body: Value = res.json();
        let owner_row = body
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["user_id"] == f.owner.user.id.to_string())
            .unwrap();
        assert!(owner_row.get("phone_masked").is_none(), "{owner_row}");
        assert!(owner_row["email_masked"].is_string());

        f.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn organization_response_carries_mfa_requirement_kind_and_parent() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let f = Fixture::new().await;
        let uri = format!("/organizations/{}", f.org_id);
        let res = f.call(Method::GET, &uri, &f.owner, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body: Value = res.json();
        assert_eq!(body["is_mfa_required"], false);
        assert_eq!(body["kind"], "organization");
        assert!(body["parent_id"].is_null(), "{body}");

        f.state
            .storage
            .organizations()
            .set_mfa_required(f.org_id, true)
            .await
            .unwrap();
        let body: Value = f.call(Method::GET, &uri, &f.owner, None).await.json();
        assert_eq!(body["is_mfa_required"], true);

        f.cleanup().await;
    }
    /// DB-backed. A caller may not give out or take away a custom role that carries a scope
    /// they lack, exactly as for template roles; a platform admin by console power may.
    #[tokio::test(flavor = "multi_thread")]
    async fn ensure_can_grant_covers_custom_roles() {
        use lullaby_storage::org_custom_roles::NewCustomRole;

        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let store = state.storage.organizations();
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(format!("CG {tag}"), format!("cgrant-{tag}"), Uuid::new_v4());
        store.create_organization(&org).await.unwrap();
        let roles = state.storage.custom_roles();
        let scopes = vec![
            "org:billing:write".to_string(),
            "org:members:read".to_string(),
        ];
        let role = roles
            .create(&NewCustomRole {
                organization_id: org.id,
                slug: "billing-view",
                display_name: "Billing view",
                description: None,
                scopes: &scopes,
                actor: None,
            })
            .await
            .unwrap();

        let holds = |names: &[&str], is_admin: bool| Access {
            scopes: names.iter().map(|s| s.to_string()).collect(),
            is_admin,
        };
        let ids = [role.id];
        // Holding only one of the two scopes is refused, in both directions of use.
        let err =
            ensure_can_grant_custom(&state, &holds(&["org:members:read"], false), org.id, &ids)
                .await
                .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert_eq!(err.code(), "cannot_grant_unheld_scope");
        // Holding both is enough; so is console power; no custom role needs nothing.
        let both = holds(&["org:members:read", "org:billing:write"], false);
        ensure_can_grant_custom(&state, &both, org.id, &ids)
            .await
            .unwrap();
        ensure_can_grant_custom(&state, &holds(&[], true), org.id, &ids)
            .await
            .unwrap();
        ensure_can_grant_custom(&state, &holds(&[], false), org.id, &[])
            .await
            .unwrap();
        // A role of another organization carries no scopes here, so it is never "granted" by
        // this check (the writer answers 404 for it).
        let other = Uuid::new_v4();
        ensure_can_grant_custom(&state, &holds(&[], false), other, &ids)
            .await
            .unwrap();

        let _ = store.delete_organization(org.id).await;
    }
}
