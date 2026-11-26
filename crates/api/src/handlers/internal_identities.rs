//! The backend's identity routes (placeholder identities, `docs/designs/placeholder-identities.md`
//! A2, A2b, A3). Scope `directory:write`, their own rate-limit bucket (600 a minute per address).
//!
//! - `POST /internal/users` `{id?, phone, given_name, family_name?, registered_by: {clinic_id}}`:
//!   the id a clinic's desk registers a patient under. A verified owner of the phone answers
//!   `200 {id, existing: true, placeholder: false}`; a claimable placeholder holding it
//!   `200 {id, existing: true, placeholder: true}` (nothing changes, whatever `id` was sent); an
//!   `id` that exists `409 id_taken`; otherwise a placeholder is created,
//!   `201 {id, existing: false, placeholder: true}`.
//! - `PUT /internal/users/:id/placeholder-phone` `{phone: string | null, clinic_id}`: the
//!   registering clinic sets, moves or clears an unclaimed placeholder's number.
//! - `GET /internal/users/:id/profile`: what backendgo provisions its `users` row from.
//!
//! Errors are the directory shape `{"error": "<code>", "message": "<fixed text>"}`. Logs and
//! audit events carry ids only, never a phone or a name.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use treato_common::{CredentialType, Error, User};
use treato_storage::placeholders::{MoveOutcome, NewPlaceholder};
use uuid::Uuid;

use super::internal_directory::{
    audit, parse_id, storage_error, DirectoryError, BACKEND_ADMIN_ROLES,
};
use super::otp::{is_valid_phone, phone_input};
use crate::middleware::ServiceClient;
use crate::AppState;

/// Longest given or family name, in characters after trimming.
const MAX_NAME_PART: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePlaceholderRequest {
    #[serde(default)]
    id: Option<Uuid>,
    phone: String,
    given_name: String,
    #[serde(default)]
    family_name: Option<String>,
    registered_by: RegisteredBy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredBy {
    clinic_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MovePlaceholderPhoneRequest {
    #[serde(default)]
    phone: Option<String>,
    clinic_id: Uuid,
}

// Hand-written `Debug`: a phone or a name never reaches a log through `{:?}`.
impl std::fmt::Debug for CreatePlaceholderRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatePlaceholderRequest")
            .field("id", &self.id)
            .field("phone", &"<redacted>")
            .field("given_name", &"<redacted>")
            .field(
                "family_name",
                &self.family_name.as_ref().map(|_| "<redacted>"),
            )
            .field("registered_by", &self.registered_by)
            .finish()
    }
}

impl std::fmt::Debug for MovePlaceholderPhoneRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MovePlaceholderPhoneRequest")
            .field("phone", &self.phone.as_ref().map(|_| "<redacted>"))
            .field("clinic_id", &self.clinic_id)
            .finish()
    }
}

/// A phone as `/otp/send` takes it: `phone_input`, then `is_valid_phone`.
fn checked_phone(raw: &str) -> Result<String, DirectoryError> {
    let phone = phone_input(raw);
    if !is_valid_phone(&phone) {
        return Err(DirectoryError::InvalidRequest(
            "phone must be an E.164 mobile number",
        ));
    }
    Ok(phone)
}

/// A name part: trimmed, at most 100 characters, no control characters.
fn checked_name(raw: &str, message: &'static str) -> Result<String, DirectoryError> {
    let name = raw.trim();
    if name.chars().count() > MAX_NAME_PART || name.chars().any(char::is_control) {
        return Err(DirectoryError::InvalidRequest(message));
    }
    Ok(name.to_string())
}

/// The account that holds `phone` verified (a verified credential, or the legacy column with
/// `phone_verified`).
async fn verified_owner(state: &AppState, phone: &str) -> Result<Option<Uuid>, DirectoryError> {
    state
        .storage
        .placeholders()
        .verified_owner(phone)
        .await
        .map_err(|e| storage_error("find verified owner", e))
}

fn answer(status: StatusCode, id: Uuid, existing: bool, placeholder: bool) -> Response {
    (
        status,
        Json(json!({"id": id, "existing": existing, "placeholder": placeholder})),
    )
        .into_response()
}

/// POST /internal/users
pub async fn create_placeholder(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    body: Result<Json<CreatePlaceholderRequest>, JsonRejection>,
) -> Result<Response, DirectoryError> {
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    let phone = checked_phone(&req.phone)?;
    let given_name = checked_name(&req.given_name, "given_name must be at most 100 characters")?;
    let family_name = req
        .family_name
        .as_deref()
        .map(|f| checked_name(f, "family_name must be at most 100 characters"))
        .transpose()?;
    if req.id.is_some_and(|id| id.is_nil()) || req.registered_by.clinic_id.is_nil() {
        return Err(DirectoryError::InvalidRequest("ids must not be nil"));
    }
    let placeholders = state.storage.placeholders();

    // The table of A2, run again once when a create loses a race (two calls at once, or a
    // sign-up landing between the checks and the insert).
    for attempt in 0..2 {
        if let Some(owner) = verified_owner(&state, &phone).await? {
            tracing::info!(client_id = %client.0, user_id = %owner, "Placeholder create: the phone has a verified owner");
            // The client learned which account owns a number: audited, ids only.
            let mut event = AuditEvent::new(key::USER_PLACEHOLDER_OWNER_ANSWERED)
                .actor(AuditActor::client(&client.0))
                .target(AuditTarget::new("user", owner));
            event.user_id = Some(owner);
            event.metadata = Some(json!({"clinic_id": req.registered_by.clinic_id}));
            audit(&state, &client, &headers, event).await;
            return Ok(answer(StatusCode::OK, owner, true, false));
        }
        if let Some(found) = placeholders
            .find_claimable(&phone)
            .await
            .map_err(|e| storage_error("find placeholder", e))?
        {
            tracing::info!(client_id = %client.0, user_id = %found.id, "Placeholder create: a placeholder holds the phone");
            return Ok(answer(StatusCode::OK, found.id, true, true));
        }
        if let Some(id) = req.id {
            if state
                .storage
                .users()
                .get(id)
                .await
                .map_err(|e| storage_error("read user", e))?
                .is_some()
            {
                return Err(DirectoryError::Conflict(
                    "id_taken",
                    "An account with this id exists",
                ));
            }
        }
        let id = req.id.unwrap_or_else(Uuid::new_v4);
        let created = placeholders
            .create(&NewPlaceholder {
                id,
                phone: &phone,
                given_name: &given_name,
                family_name: family_name.as_deref(),
                clinic_id: req.registered_by.clinic_id,
                client_id: &client.0,
            })
            .await;
        match created {
            Ok(()) => {
                tracing::info!(client_id = %client.0, user_id = %id, "Placeholder created for a clinic desk");
                let mut event = AuditEvent::new(key::USER_PLACEHOLDER_CREATED)
                    .actor(AuditActor::client(&client.0))
                    .target(AuditTarget::new("user", id));
                event.user_id = Some(id);
                event.metadata = Some(json!({"clinic_id": req.registered_by.clinic_id}));
                audit(&state, &client, &headers, event).await;
                return Ok(answer(StatusCode::CREATED, id, false, true));
            }
            Err(Error::UserAlreadyExists) if attempt == 0 => continue,
            // A second unique violation after the table ran again: something holds the number
            // that the table does not answer for (a row the verified-owner lookup skips, such as
            // a suspended owner's, racing another create). Not a server fault.
            Err(Error::UserAlreadyExists) => {
                tracing::info!(client_id = %client.0, "Placeholder create: the phone is still in use after one re-run");
                return Err(phone_in_use());
            }
            Err(e) => return Err(storage_error("create placeholder", e)),
        }
    }
    Err(phone_in_use())
}

fn phone_in_use() -> DirectoryError {
    DirectoryError::Conflict("phone_in_use", "This number belongs to another account")
}

/// PUT /internal/users/:user_id/placeholder-phone
pub async fn move_placeholder_phone(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Result<Json<MovePlaceholderPhoneRequest>, JsonRejection>,
) -> Result<Response, DirectoryError> {
    let user_id = parse_id(&user_id, "user_id must be a UUID")?;
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    let phone = req.phone.as_deref().map(checked_phone).transpose()?;
    let outcome = state
        .storage
        .placeholders()
        .move_phone(user_id, req.clinic_id, phone.as_deref())
        .await
        .map_err(|e| storage_error("move placeholder phone", e))?;
    let (placeholder_phone, changed) = match outcome {
        MoveOutcome::Moved {
            placeholder_phone,
            changed,
        } => (placeholder_phone, changed),
        MoveOutcome::NotFound => {
            return Err(DirectoryError::NotFound(
                "user_not_found",
                "No such identity",
            ))
        }
        MoveOutcome::NotAPlaceholder => {
            return Err(DirectoryError::Conflict(
                "not_a_placeholder",
                "This account is not an unclaimed placeholder",
            ))
        }
        MoveOutcome::NotRegisteringClinic => {
            return Err(DirectoryError::Conflict(
                "not_registering_clinic",
                "Only the clinic that registered this patient may change the number",
            ))
        }
        MoveOutcome::PhoneInUse => return Err(phone_in_use()),
    };
    if changed {
        let op = if placeholder_phone.is_some() {
            "set"
        } else {
            "cleared"
        };
        tracing::info!(client_id = %client.0, user_id = %user_id, op, "Placeholder number changed by its clinic");
        let mut event = AuditEvent::new(key::USER_PLACEHOLDER_PHONE_UPDATED)
            .actor(AuditActor::client(&client.0))
            .target(AuditTarget::new("user", user_id));
        event.user_id = Some(user_id);
        event.metadata = Some(json!({"op": op, "clinic_id": req.clinic_id}));
        audit(&state, &client, &headers, event).await;
    }
    Ok(Json(json!({"id": user_id, "placeholder_phone": placeholder_phone})).into_response())
}

/// An address no mail goes to: a phone-only or placeholder account's `@treato.local`, or the
/// reserved `.invalid` domain (released and erased addresses).
fn reserved_email(email: &str) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return true;
    };
    let domain = domain.to_ascii_lowercase();
    domain == "treato.local" || domain == "invalid" || domain.ends_with(".invalid")
}

/// The profile of `user`, as `GET /internal/users/:id/profile` answers it.
async fn profile_of(state: &AppState, user: &User) -> Result<Value, DirectoryError> {
    let phone = if user.phone_verified && user.phone.is_some() {
        user.phone.clone()
    } else {
        state
            .storage
            .credentials()
            .list_by_user(user.id)
            .await
            .map_err(|e| storage_error("read credentials", e))?
            .into_iter()
            .find(|c| c.credential_type == CredentialType::Phone && c.is_verified)
            .map(|c| c.identifier_normalized)
    };
    let email = (user.email_verified && !reserved_email(&user.email)).then(|| user.email.clone());
    Ok(json!({
        "id": user.id,
        "phone": phone,
        "phone_verified": phone.is_some(),
        "email": email,
        "name": user.name,
        "status": user.status,
        "placeholder": user.registered_by.is_some(),
        "claimed": user.claimed_at.is_some(),
        "phone_disputed": user.phone_disputed_at.is_some(),
        "placeholder_phone": user.placeholder_phone,
    }))
}

/// GET /internal/users/:user_id/profile
pub async fn get_profile(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, DirectoryError> {
    let user_id = parse_id(&user_id, "user_id must be a UUID")?;
    let Some(user) = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| storage_error("read user", e))?
    else {
        return Err(DirectoryError::NotFound(
            "user_not_found",
            "No such identity",
        ));
    };
    // A console or platform staff account is never handed out by this route: its contact
    // details are not the backend's to provision from.
    let global_roles = state
        .storage
        .rbac()
        .get_global_roles(user_id)
        .await
        .map_err(|e| storage_error("read global roles", e))?;
    if holds_staff_role(&user, &global_roles) {
        tracing::info!(client_id = %client.0, user_id = %user_id, "Profile read refused: a console or platform staff account");
        return Err(DirectoryError::Forbidden(
            "This route does not answer for staff accounts",
        ));
    }
    let profile = profile_of(&state, &user).await?;
    tracing::info!(client_id = %client.0, user_id = %user_id, "Profile read by the backend");
    let mut event = AuditEvent::new(key::USER_PROFILE_READ_BY_SERVICE)
        .actor(AuditActor::client(&client.0))
        .target(AuditTarget::new("user", user_id));
    event.user_id = Some(user_id);
    audit(&state, &client, &headers, event).await;
    Ok(Json(profile))
}

/// Whether `user` holds console access (`users.role`, [`User::console_role`]) or one of the
/// platform staff roles the backend's `admin_staff` maps to ([`BACKEND_ADMIN_ROLES`]).
fn holds_staff_role(user: &User, global_roles: &[String]) -> bool {
    user.console_role().is_some()
        || global_roles
            .iter()
            .any(|r| BACKEND_ADMIN_ROLES.contains(&r.as_str()))
}

#[cfg(test)]
mod unit_tests {
    use super::{holds_staff_role, reserved_email};
    use treato_common::{User, UserRole};

    #[test]
    fn staff_accounts_are_recognised_by_console_role_or_platform_role() {
        let mut user = User::new("s@example.invalid".to_string(), String::new());
        assert!(!holds_staff_role(&user, &["doctor".to_string()]));
        for role in ["admin", "super_admin", "support", "compliance_officer"] {
            assert!(holds_staff_role(&user, &[role.to_string()]), "{role}");
        }
        for role in [
            UserRole::ReadOnly,
            UserRole::Support,
            UserRole::Admin,
            UserRole::SuperAdmin,
        ] {
            user.role = role;
            assert!(holds_staff_role(&user, &[]), "{role:?}");
        }
    }

    #[test]
    fn reserved_addresses_are_never_answered() {
        assert!(reserved_email("placeholder-1@treato.local"));
        assert!(reserved_email("phone_919876543210@treato.local"));
        assert!(reserved_email("released-1@unclaimed.invalid"));
        assert!(reserved_email("erased+1@erased.invalid"));
        assert!(reserved_email("no-at-sign"));
        assert!(!reserved_email("asha@example.com"));
    }
}
