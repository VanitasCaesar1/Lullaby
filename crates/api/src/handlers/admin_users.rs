//! Administrators managing users from the console (metadata in
//! `site/content/docs/concepts/user-metadata.mdx`).
//!
//! Every route here sits behind `admin_middleware` and answers `{"error": ...}` through
//! [`ApiError`]. Every write is recorded as an audit event with the acting administrator as
//! actor and the user as target. Events carry field names, counts and outcomes, never an
//! email, phone, name or metadata value.
//!
//! Who may act on whom (`check_target`): an administrator cannot use these routes on their own
//! account for anything that changes how the account is secured (email, phone, verification,
//! factors, password reset, sessions), and only a super admin may act on another administrator
//! or super admin. Otherwise an administrator could take over a peer by changing the email and
//! sending a reset.
//!
//! Metadata: `public_metadata` (at most 1 KiB of JSON) may be put in tokens under
//! `lullaby.public_metadata`; `private_metadata` (4 KiB) is returned only by
//! `GET /admin/users/:id/metadata` and is never selected by any token, userinfo or account
//! query.

use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{ConsoleRole, EmailVerificationToken, PasswordResetToken, User, UserStatus};
use lullaby_core::PasswordService;
use lullaby_storage::{Contact, ExportCursor, ExportRow, UserAdminStore, UserFilter};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::admin::{user_to_view, AdminUserView, ListUsersQuery};
use super::consents::record_event;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Audit keys of this module. Recorded as events only; they fire no webhook.
mod keys {
    pub const USER_METADATA_UPDATED: &str = "User.Metadata.Updated";
    pub const USER_VERIFICATION_UPDATED: &str = "User.Verification.Updated";
    pub const USER_INVITED: &str = "User.Invited";
    pub const USER_PASSWORD_RESET_SENT: &str = "User.PasswordReset.Sent";
    pub const USERS_EXPORTED: &str = "Admin.Users.Exported";
}

const MAX_NAME_CHARS: usize = 100;
const MAX_EMAIL_CHARS: usize = 254;
/// The longest suspension reason, in characters.
pub const MAX_REASON_CHARS: usize = 500;
/// Largest `public_metadata`, as compact JSON text.
pub const MAX_PUBLIC_METADATA_BYTES: usize = 1024;
/// Largest `private_metadata`, as compact JSON text.
pub const MAX_PRIVATE_METADATA_BYTES: usize = 4096;
const MAX_METADATA_DEPTH: usize = 6;
/// Days an invitation link stays good.
const INVITE_DAYS: i64 = 7;
/// Rows the CSV export reads per query.
const EXPORT_PAGE: usize = 500;
/// The export stops here, whatever the filter matches.
const EXPORT_MAX_ROWS: usize = 250_000;

// ── Views ────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct SuspensionView {
    pub reason: String,
    pub set_at: String,
    pub set_by: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InvitationView {
    pub channel: String,
    pub invited_at: String,
    pub invited_by: Option<String>,
    pub last_sent_at: Option<String>,
    pub send_count: i32,
    /// The person has not signed in yet.
    pub pending: bool,
}

/// `GET /admin/users/:id`: the list row plus what the user page needs.
#[derive(Debug, Serialize)]
pub struct UserDetail {
    #[serde(flatten)]
    pub user: AdminUserView,
    /// No real email: the account was made for a phone number.
    pub phone_only: bool,
    /// Why the account is suspended. Present only while it is.
    pub suspension: Option<SuspensionView>,
    pub invitation: Option<InvitationView>,
}

/// Build the detail view of `user`.
pub(super) async fn detail(state: &AppState, user: &User) -> Result<UserDetail, ApiError> {
    let store = state.storage.user_admin();
    let suspension = if user.status == UserStatus::Suspended {
        store.suspension(user.id).await?.map(|s| SuspensionView {
            reason: s.reason,
            set_at: s.set_at.to_rfc3339(),
            set_by: s.set_by.map(|id| id.to_string()),
        })
    } else {
        None
    };
    let invitation = store.invitation(user.id).await?.map(|i| InvitationView {
        channel: i.channel,
        invited_at: i.invited_at.to_rfc3339(),
        invited_by: i.invited_by.map(|id| id.to_string()),
        last_sent_at: i.last_sent_at.map(|t| t.to_rfc3339()),
        send_count: i.send_count,
        pending: user.last_login.is_none(),
    });
    let lockout = state.storage.lockout().get(user.id).await?;
    Ok(UserDetail {
        user: user_to_view(user, lockout.as_ref()),
        phone_only: user.is_phone_only(),
        suspension,
        invitation,
    })
}

/// What happened to an invitation: whether a message went out, and if not, why.
#[derive(Debug, Serialize)]
pub struct Delivery {
    pub channel: &'static str,
    pub sent: bool,
    pub reason: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct UserWithDelivery {
    pub user: UserDetail,
    pub delivery: Option<Delivery>,
}

// ── Shared checks ────────────────────────────────────────────────────────────

fn bad(code: ErrorCode, message: &'static str) -> ApiError {
    ApiError::from_code(code, message)
}

/// The acting admin. A request made with a management key acts as the key's creator capped at
/// the Admin console role (`management_keys.rs`): an Owner's key never has an Owner's power.
pub(super) async fn acting_admin(state: &AppState, admin_id: Uuid) -> Result<User, ApiError> {
    let mut admin = state.storage.users().get(admin_id).await?.ok_or_else(|| {
        ApiError::from_code(
            ErrorCode::ConsoleSessionRequired,
            "A console session is required",
        )
    })?;
    if crate::management_keys::current().is_some()
        && admin.console_role() == Some(lullaby_common::ConsoleRole::Owner)
    {
        admin.role = lullaby_common::UserRole::Admin;
    }
    Ok(admin)
}

async fn load_target(state: &AppState, user_id: Uuid) -> Result<User, ApiError> {
    state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))
}

/// The privilege ceiling. `sensitive` is for changes to how the account is secured.
pub(super) fn check_target(admin: &User, target: &User, sensitive: bool) -> Result<(), ApiError> {
    if target.status == UserStatus::Deleted {
        return Err(ApiError::from_code(
            ErrorCode::AccountErased,
            "This account was erased",
        ));
    }
    // The donor of a completed merge: its sign-in methods belong to the survivor now, so no
    // console write (reactivation above all) may bring it back.
    if target.status == UserStatus::Merged {
        return Err(ApiError::from_code(
            ErrorCode::AccountMerged,
            "This account was merged into another account",
        ));
    }
    if admin.id == target.id {
        return if sensitive {
            Err(ApiError::from_code(
                ErrorCode::OwnAccount,
                "Use your account pages to change your own sign-in details",
            ))
        } else {
            Ok(())
        };
    }
    // A management key acts at most as an Admin, whoever created it (`management_keys.rs`).
    let acting_owner = admin.console_role() == Some(ConsoleRole::Owner)
        && crate::management_keys::current().is_none();
    if target.console_role().is_some() && !acting_owner {
        return Err(ApiError::from_code(
            ErrorCode::SuperAdminRequired,
            "Only a super admin can change another administrator",
        ));
    }
    Ok(())
}

/// Load the acting admin and the target and apply [`check_target`].
pub(super) async fn authorize(
    state: &AppState,
    admin_id: Uuid,
    user_id: Uuid,
    sensitive: bool,
) -> Result<User, ApiError> {
    let admin = acting_admin(state, admin_id).await?;
    let target = load_target(state, user_id).await?;
    check_target(&admin, &target, sensitive)?;
    Ok(target)
}

async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    user_id: Uuid,
    event_key: &str,
    metadata: Value,
) {
    let event = AuditEvent::new(event_key)
        .actor(AuditActor::admin(admin_id))
        .target(AuditTarget::new("user", user_id))
        .user_id(user_id)
        .metadata(metadata);
    record_event(state, super::console_audit::with_request(event, headers)).await;
}

/// Record that an administrator read a person-level view of `user_id` (`Admin.User.Viewed`,
/// metadata `{view}`). Ids only, never a name or an address. `view` is `mfa`, `devices`,
/// `identities`, `login_history`, `memberships` or `sessions`.
pub(super) async fn audit_view(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    user_id: Option<Uuid>,
    view: &'static str,
) {
    let mut event = AuditEvent::new(key::ADMIN_USER_VIEWED)
        .actor(AuditActor::admin(admin_id))
        .metadata(json!({ "view": view }));
    if let Some(user_id) = user_id {
        event = event
            .target(AuditTarget::new("user", user_id))
            .user_id(user_id);
    }
    record_event(state, super::console_audit::with_request(event, headers)).await;
}

/// Delete every session of `user_id` and revoke every stored token, so the account must sign
/// in again. Returns the number of tokens revoked.
async fn end_all_sessions(state: &AppState, user_id: Uuid) -> Result<u64, ApiError> {
    state
        .storage
        .sessions()
        .delete_all_for_user(user_id)
        .await?;
    let revoked = state.storage.tokens().revoke_all_for_user(user_id).await?;
    Ok(revoked as u64)
}

// ── Input rules ──────────────────────────────────────────────────────────────

fn clean_name(raw: &str) -> Result<Option<String>, ApiError> {
    let name = raw.trim();
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(bad(ErrorCode::NameTooLong, "Name is too long"));
    }
    if name.chars().any(char::is_control) {
        return Err(bad(ErrorCode::InvalidName, "Name has invalid characters"));
    }
    Ok((!name.is_empty()).then(|| name.to_string()))
}

pub(crate) fn clean_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();
    let valid = email.len() <= MAX_EMAIL_CHARS
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local.len() <= 64
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
        && !email.ends_with("@lullaby.local");
    if valid {
        Ok(email)
    } else {
        Err(bad(ErrorCode::InvalidEmail, "Enter a valid email address"))
    }
}

fn clean_phone(raw: &str) -> Result<String, ApiError> {
    let phone = super::otp::phone_input(raw);
    if super::otp::is_valid_phone(&phone) {
        Ok(phone)
    } else {
        Err(bad(
            ErrorCode::InvalidPhoneNumber,
            "Enter a phone number with its country code, such as +14155552671",
        ))
    }
}

/// Whether `email`/`phone` belongs to an account other than `except`: the `users` row, or a
/// verified sign-in credential.
async fn contact_taken(
    state: &AppState,
    contact: Contact,
    value: &str,
    except: Option<Uuid>,
) -> Result<bool, ApiError> {
    let (ctype, owner) = match contact {
        Contact::Email => (
            lullaby_common::CredentialType::Email,
            state.storage.users().get_by_email(value).await?,
        ),
        Contact::Phone => (
            lullaby_common::CredentialType::Phone,
            state.storage.users().get_by_phone(value).await?,
        ),
    };
    if owner.is_some_and(|u| Some(u.id) != except) {
        return Ok(true);
    }
    let normalized = match contact {
        Contact::Email => value.to_lowercase(),
        Contact::Phone => value.to_string(),
    };
    let cred = state
        .storage
        .credentials()
        .find_by_identifier(ctype, &normalized)
        .await?;
    Ok(cred.is_some_and(|c| c.is_verified && Some(c.user_id) != except))
}

fn taken() -> ApiError {
    ApiError::from_code(
        ErrorCode::ContactTaken,
        "That email or phone number already belongs to another account",
    )
}

fn json_depth(v: &Value) -> usize {
    match v {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// `v` must be a JSON object within `max_bytes` (compact text) and a sane depth. Returns its
/// size. Error text never echoes the value.
pub fn check_metadata(
    invalid: ErrorCode,
    too_large: ErrorCode,
    what: &'static str,
    v: &Value,
    max_bytes: usize,
) -> Result<usize, ApiError> {
    if !v.is_object() {
        return Err(ApiError::from_code(
            invalid,
            format!("{what} must be a JSON object"),
        ));
    }
    if json_depth(v) > MAX_METADATA_DEPTH {
        return Err(ApiError::from_code(
            invalid,
            format!("{what} is nested too deeply"),
        ));
    }
    let size = serde_json::to_string(v)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    if size > max_bytes {
        return Err(ApiError::from_code(
            too_large,
            format!("{what} is over {max_bytes} bytes"),
        ));
    }
    Ok(size)
}

fn check_public(v: &Value) -> Result<usize, ApiError> {
    check_metadata(
        ErrorCode::InvalidPublicMetadata,
        ErrorCode::PublicMetadataTooLarge,
        "public_metadata",
        v,
        MAX_PUBLIC_METADATA_BYTES,
    )
}

fn check_private(v: &Value) -> Result<usize, ApiError> {
    check_metadata(
        ErrorCode::InvalidPrivateMetadata,
        ErrorCode::PrivateMetadataTooLarge,
        "private_metadata",
        v,
        MAX_PRIVATE_METADATA_BYTES,
    )
}

/// `Some(null)` and an absent field are different in `PATCH`: the first clears.
fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

// ── Create and invite ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub email: Option<String>,
    pub phone: Option<String>,
    pub name: Option<String>,
    /// An initial password. The person must change it at first sign-in. Without one the
    /// account is passwordless (a code, a link or a passkey) until a password is set.
    pub password: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub phone_verified: bool,
    /// Send the invitation: an email with a link to set a password. For a phone-only account
    /// the person signs in with the code sent at sign-in (no message goes out now).
    #[serde(default)]
    pub invite: bool,
    pub public_metadata: Option<Value>,
    pub private_metadata: Option<Value>,
}

/// POST /admin/users: create an account. The role is always `user`.
pub async fn create_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserWithDelivery>), ApiError> {
    let email = req.email.as_deref().filter(|e| !e.trim().is_empty());
    let phone = req.phone.as_deref().filter(|p| !p.trim().is_empty());
    if email.is_none() && phone.is_none() {
        return Err(bad(
            ErrorCode::ContactRequired,
            "Give an email, a phone number, or both",
        ));
    }
    let email = email.map(clean_email).transpose()?;
    let phone = phone.map(clean_phone).transpose()?;
    let name = req.name.as_deref().map(clean_name).transpose()?.flatten();
    if req.password.is_some() && req.invite {
        return Err(bad(
            ErrorCode::PasswordAndInvite,
            "Set a password or send an invitation, not both",
        ));
    }
    if req.invite && email.is_none() && phone.is_none() {
        return Err(bad(
            ErrorCode::ContactRequired,
            "An invitation needs an email or a phone",
        ));
    }
    if req.email_verified && email.is_none() {
        return Err(bad(
            ErrorCode::NoEmail,
            "There is no email to mark verified",
        ));
    }
    if req.phone_verified && phone.is_none() {
        return Err(bad(
            ErrorCode::NoPhone,
            "There is no phone to mark verified",
        ));
    }
    let public = req.public_metadata.as_ref().map(check_public).transpose()?;
    let private = req
        .private_metadata
        .as_ref()
        .map(check_private)
        .transpose()?;

    let admin = acting_admin(&state, admin_id).await?;
    if admin.console_role() < Some(ConsoleRole::Admin) {
        return Err(ApiError::from_code(
            ErrorCode::ConsoleRoleRequired,
            "Your console role is not enough for this",
        ));
    }

    if let Some(e) = &email {
        if contact_taken(&state, Contact::Email, e, None).await? {
            return Err(taken());
        }
    }
    if let Some(p) = &phone {
        if contact_taken(&state, Contact::Phone, p, None).await? {
            return Err(taken());
        }
    }

    let password_hash = match req.password.clone() {
        Some(pw) => {
            super::sign_in_experience::password_policy(&state)
                .await
                .validate(&pw)
                .map_err(|violations| {
                    ApiError::from_code(ErrorCode::PasswordPolicy, violations.join("; "))
                })?;
            super::check_breach(&state, &pw).await?;
            PasswordService::hash_async(pw)
                .await
                .map_err(ApiError::internal_from)?
        }
        None => String::new(),
    };

    let mut user = match (&email, &phone) {
        (Some(e), _) => User::new(e.clone(), password_hash.clone()),
        (None, Some(p)) => User::new_with_phone(p.clone()),
        (None, None) => return Err(bad(ErrorCode::ContactRequired, "Give an email or a phone")),
    };
    user.password_hash = password_hash;
    if user.has_password() {
        // An administrator chose it, so only the person may keep it.
        user.must_reset_password = true;
    }
    user.name = name;
    user.email_verified = email.is_some() && req.email_verified;
    user.phone = phone.clone();
    user.phone_verified = phone.is_some() && req.phone_verified;

    state
        .storage
        .users()
        .create(&user)
        .await
        .map_err(|e| match e {
            lullaby_common::Error::UserAlreadyExists => taken(),
            other => other.into(),
        })?;

    // Past this point a failure removes the half-made account.
    let built = build_account(&state, &user, email.as_deref(), phone.as_deref(), &req).await;
    if let Err(e) = built {
        if let Err(cleanup) = state.storage.users().delete(user.id).await {
            tracing::error!(user_id = %user.id, error = %cleanup, "Could not remove a half-created user");
        }
        return Err(e);
    }

    if public.is_some() || private.is_some() {
        // Validated above; stored once the account exists.
        let stored = state
            .storage
            .user_admin()
            .set_metadata(
                user.id,
                req.public_metadata.as_ref(),
                req.private_metadata.as_ref(),
                admin_id,
            )
            .await;
        if let Err(e) = stored {
            if let Err(cleanup) = state.storage.users().delete(user.id).await {
                tracing::error!(user_id = %user.id, error = %cleanup, "Could not remove a half-created user");
            }
            return Err(e.into());
        }
    }

    audit(
        &state,
        &headers,
        admin_id,
        user.id,
        key::USER_CREATED,
        json!({
            "source": "admin",
            "has_email": email.is_some(),
            "has_phone": phone.is_some(),
            "has_password": user.has_password(),
            "invite": req.invite,
            "public_metadata_bytes": public,
            "private_metadata_bytes": private,
        }),
    )
    .await;

    let delivery = if req.invite {
        Some(send_invitation(&state, &headers, admin_id, &user).await?)
    } else {
        None
    };
    let detail = detail(&state, &user).await?;
    Ok((
        StatusCode::CREATED,
        Json(UserWithDelivery {
            user: detail,
            delivery,
        }),
    ))
}

/// The sign-in credentials of a new account, in step with its `users` row.
async fn build_account(
    state: &AppState,
    user: &User,
    email: Option<&str>,
    phone: Option<&str>,
    req: &CreateUserRequest,
) -> Result<(), ApiError> {
    let store = state.storage.user_admin();
    if let Some(e) = email {
        store
            .add_contact_credential(user.id, Contact::Email, e, req.email_verified)
            .await
            .map_err(contact_error)?;
    }
    if let Some(p) = phone {
        store
            .add_contact_credential(user.id, Contact::Phone, p, req.phone_verified)
            .await
            .map_err(contact_error)?;
    }
    Ok(())
}

fn contact_error(e: lullaby_common::Error) -> ApiError {
    match e {
        lullaby_common::Error::UserAlreadyExists => taken(),
        other => other.into(),
    }
}

/// Send (or re-send) the invitation of `user`, and record it.
async fn send_invitation(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    user: &User,
) -> Result<Delivery, ApiError> {
    let store = state.storage.user_admin();
    let delivery = if !user.is_phone_only() {
        email_invitation(state, user).await?
    } else if user.phone.is_some() {
        // No SMS goes out: an invitation text needs a DLT-registered template. The person
        // signs in with the code sent at sign-in, which finds this account by its phone.
        Delivery {
            channel: "phone",
            sent: false,
            reason: Some("sms_not_sent"),
        }
    } else {
        return Err(bad(
            ErrorCode::ContactRequired,
            "The account has no email or phone",
        ));
    };
    store
        .record_invitation(user.id, delivery.channel, admin_id, delivery.sent)
        .await?;
    audit(
        state,
        headers,
        admin_id,
        user.id,
        keys::USER_INVITED,
        json!({"channel": delivery.channel, "sent": delivery.sent, "reason": delivery.reason}),
    )
    .await;
    Ok(delivery)
}

async fn email_invitation(state: &AppState, user: &User) -> Result<Delivery, ApiError> {
    let mut delivery = Delivery {
        channel: "email",
        sent: false,
        reason: None,
    };
    if !state.email_service.is_enabled() {
        delivery.reason = Some("email_not_configured");
        return Ok(delivery);
    }
    let verification = state.storage.verification();
    verification.invalidate_user_resets(user.id).await?;
    let mut token = PasswordResetToken::new(user.id, &user.email);
    token.expires_at = Utc::now() + chrono::Duration::days(INVITE_DAYS);
    verification.create_password_reset(&token).await?;
    match state
        .email_service
        .send_user_invitation(
            &user.email,
            user.name.as_deref(),
            &token.token,
            INVITE_DAYS as u32,
        )
        .await
    {
        Ok(()) => delivery.sent = true,
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Invitation email failed");
            delivery.reason = Some("send_failed");
        }
    }
    Ok(delivery)
}

/// POST /admin/users/:id/invite: send the invitation again. Only for an account that has not
/// signed in yet.
pub async fn invite_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<UserWithDelivery>, ApiError> {
    let user = authorize(&state, admin_id, user_id, true).await?;
    if user.status != UserStatus::Active {
        return Err(ApiError::from_code(
            ErrorCode::AccountNotActive,
            "Only an active account can be invited",
        ));
    }
    if user.last_login.is_some() {
        return Err(ApiError::from_code(
            ErrorCode::AlreadySignedIn,
            "This person has already signed in",
        ));
    }
    let delivery = send_invitation(&state, &headers, admin_id, &user).await?;
    Ok(Json(UserWithDelivery {
        user: detail(&state, &user).await?,
        delivery: Some(delivery),
    }))
}

// ── Edit profile ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct UpdateProfileRequest {
    /// `null` or empty clears the name.
    #[serde(default, deserialize_with = "double_option")]
    pub name: Option<Option<String>>,
    pub email: Option<String>,
    /// `null` removes the phone, if the account keeps a real email.
    #[serde(default, deserialize_with = "double_option")]
    pub phone: Option<Option<String>>,
    /// Send a verification email to a changed address (default: yes).
    pub send_verification: Option<bool>,
}

/// PATCH /admin/users/:id: name, email, phone. A changed email or phone becomes unverified
/// (mark it verified with `PUT /admin/users/:id/verification`), its old sign-in credential is
/// detached, and the account's sessions and tokens are revoked.
pub async fn update_profile(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    step_up: super::console_guard::StepUp,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<UserDetail>, ApiError> {
    let changes_contact = req.email.is_some() || req.phone.is_some();
    let mut user = authorize(&state, admin_id, user_id, changes_contact).await?;
    let store = state.storage.user_admin();
    let mut fields: Vec<&str> = Vec::new();
    // Organizations whose SSO links an e-mail change deleted.
    let mut unlinked: Vec<Uuid> = Vec::new();

    let name = match &req.name {
        Some(raw) => Some(raw.as_deref().map(clean_name).transpose()?.flatten()),
        None => None,
    };
    let new_email = req.email.as_deref().map(clean_email).transpose()?;
    let new_phone = match &req.phone {
        Some(Some(raw)) => Some(Some(clean_phone(raw)?)),
        Some(None) => Some(None),
        None => None,
    };
    if matches!(new_phone, Some(None)) && user.is_phone_only() {
        return Err(bad(
            ErrorCode::PhoneRequired,
            "This account has no email, so its phone cannot be removed",
        ));
    }
    let email_changed = new_email
        .as_deref()
        .is_some_and(|e| !e.eq_ignore_ascii_case(&user.email));
    let phone_changed = match &new_phone {
        Some(p) => p.as_deref() != user.phone.as_deref(),
        None => false,
    };
    // A new email or phone is a new way to sign in to the account (a code sent there signs in),
    // so it needs a proof, spent before anything is read or written about the new address.
    if email_changed || phone_changed {
        step_up
            .require(
                &state,
                super::console_guard::ConsolePurpose::UserContactChange,
            )
            .await?;
    }
    if email_changed {
        let e = new_email.as_deref().unwrap_or_default();
        if contact_taken(&state, Contact::Email, e, Some(user.id)).await? {
            return Err(taken());
        }
    }
    if phone_changed {
        if let Some(Some(p)) = &new_phone {
            if contact_taken(&state, Contact::Phone, p, Some(user.id)).await? {
                return Err(taken());
            }
        }
    }

    if let Some(name) = name {
        if name != user.name {
            store.set_name(user.id, name.as_deref()).await?;
            user.name = name;
            fields.push("name");
        }
    }
    if email_changed {
        let e = new_email.clone().unwrap_or_default();
        // The old address leaves the account: its SSO links on that domain go in the same
        // transaction.
        unlinked = store
            .change_contact_unlinking(user.id, Contact::Email, Some(&e))
            .await
            .map_err(contact_error)?
            .unwrap_or_default();
        user.email = e;
        user.email_verified = false;
        fields.push("email");
    }
    if phone_changed {
        let p = new_phone.clone().flatten();
        store
            .change_contact(user.id, Contact::Phone, p.as_deref())
            .await
            .map_err(contact_error)?;
        user.phone = p;
        user.phone_verified = false;
        fields.push("phone");
    }

    if fields.is_empty() {
        return Ok(Json(detail(&state, &user).await?));
    }

    if email_changed || phone_changed {
        // The identifiers the person signs in with changed: end what they hold.
        end_all_sessions(&state, user.id).await?;
    }

    audit(
        &state,
        &headers,
        admin_id,
        user.id,
        key::USER_PROFILE_UPDATED,
        json!({"fields": fields}),
    )
    .await;
    if email_changed {
        audit(
            &state,
            &headers,
            admin_id,
            user.id,
            key::USER_EMAIL_CHANGED,
            json!({"by": "admin"}),
        )
        .await;
        super::security_alert::raise_links_deleted(
            &state,
            &headers,
            user.id,
            &unlinked,
            "console_contact_change",
            true,
        )
        .await;
        if req.send_verification.unwrap_or(true) {
            // A failed send is logged inside; the change itself stands.
            let _ = send_verification_email(&state, &user).await;
        }
    }
    if phone_changed {
        audit(
            &state,
            &headers,
            admin_id,
            user.id,
            key::USER_PHONE_CHANGED,
            json!({"by": "admin"}),
        )
        .await;
    }
    Ok(Json(detail(&state, &user).await?))
}

/// Mail a verification link for the current address. `Ok(false)` when nothing was sent
/// (email not configured, a placeholder address, or an address already verified).
async fn send_verification_email(state: &AppState, user: &User) -> Result<bool, ApiError> {
    if user.is_phone_only() || user.email_verified || !state.email_service.is_enabled() {
        return Ok(false);
    }
    let verification = state.storage.verification();
    verification.delete_user_verifications(user.id).await?;
    let token = EmailVerificationToken::new(user.id, &user.email);
    verification.create_email_verification(&token).await?;
    match state
        .email_service
        .send_verification(&user.email, user.name.as_deref(), &token.token)
        .await
    {
        Ok(()) => Ok(true),
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Verification email failed");
            Ok(false)
        }
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct VerificationRequest {
    pub email_verified: Option<bool>,
    pub phone_verified: Option<bool>,
}

/// PUT /admin/users/:id/verification: mark the email and/or phone verified or unverified.
pub async fn set_verification(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<VerificationRequest>,
) -> Result<Json<UserDetail>, ApiError> {
    if req.email_verified.is_none() && req.phone_verified.is_none() {
        return Err(bad(
            ErrorCode::NothingToChange,
            "Send email_verified, phone_verified, or both",
        ));
    }
    let mut user = authorize(&state, admin_id, user_id, true).await?;
    if req.email_verified.is_some() && user.is_phone_only() {
        return Err(bad(ErrorCode::NoEmail, "This account has no email"));
    }
    if req.phone_verified.is_some() && user.phone.is_none() {
        return Err(bad(ErrorCode::NoPhone, "This account has no phone"));
    }
    let store = state.storage.user_admin();
    if let Some(v) = req.email_verified {
        store
            .set_contact_verified(user.id, Contact::Email, v)
            .await
            .map_err(contact_error)?;
        user.email_verified = v;
    }
    if let Some(v) = req.phone_verified {
        store
            .set_contact_verified(user.id, Contact::Phone, v)
            .await
            .map_err(contact_error)?;
        user.phone_verified = v;
    }
    audit(
        &state,
        &headers,
        admin_id,
        user.id,
        keys::USER_VERIFICATION_UPDATED,
        json!({"email_verified": req.email_verified, "phone_verified": req.phone_verified}),
    )
    .await;
    Ok(Json(detail(&state, &user).await?))
}

/// POST /admin/users/:id/verification-email: send the verification link for the current email.
pub async fn send_verification(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let user = authorize(&state, admin_id, user_id, true).await?;
    if user.is_phone_only() {
        return Err(bad(ErrorCode::NoEmail, "This account has no email"));
    }
    if user.email_verified {
        return Err(ApiError::from_code(
            ErrorCode::AlreadyVerified,
            "This email address is already verified",
        ));
    }
    if !state.email_service.is_enabled() {
        return Err(ApiError::from_code(
            ErrorCode::EmailNotConfigured,
            "Email sending is not configured",
        ));
    }
    if !send_verification_email(&state, &user).await? {
        return Err(ApiError::from_code(
            ErrorCode::SendFailed,
            "The email could not be sent",
        ));
    }
    audit(
        &state,
        &headers,
        admin_id,
        user.id,
        key::USER_EMAIL_VERIFICATION_SENT,
        json!({"by": "admin"}),
    )
    .await;
    Ok(Json(json!({"sent": true})))
}

/// POST /admin/users/:id/sign-in-link: mail the person the existing magic link, to their own
/// verified address only (`site/content/docs/clients/machine-clients.mdx`). The link is never shown to the
/// administrator, so this grants no access to the account: it does what the public "email me a
/// sign-in link" button does, for someone who asks support to press it. Support and up; a
/// repair like the verification email, so no step-up.
pub async fn send_sign_in_link(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let admin = acting_admin(&state, admin_id).await?;
    let user = load_target(&state, user_id).await?;
    // Before `check_target`, so a merged or erased account answers with the code a caller of
    // either sign-in-link route expects.
    if user.status != UserStatus::Active {
        return Err(ApiError::from_code(
            ErrorCode::AccountNotActive,
            "This account is not active",
        ));
    }
    check_target(&admin, &user, true)?;
    super::magic_link::send_sign_in_link(&state, &user, None, None).await?;
    audit(
        &state,
        &headers,
        admin_id,
        user.id,
        key::USER_SIGN_IN_LINK_SENT,
        json!({"by": "admin"}),
    )
    .await;
    Ok(Json(json!({"sent": true})))
}

// ── Password reset ───────────────────────────────────────────────────────────

/// POST /admin/users/:id/password-reset: email the person a link to choose a new password
/// (valid one hour, once). The old password keeps working until they use it.
pub async fn send_password_reset(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let user = authorize(&state, admin_id, user_id, true).await?;
    if user.status != UserStatus::Active {
        return Err(ApiError::from_code(
            ErrorCode::AccountNotActive,
            "Only an active account can get a reset link",
        ));
    }
    if user.is_phone_only() {
        return Err(bad(
            ErrorCode::NoEmail,
            "This account has no email. The person can reset with a code sent to their phone",
        ));
    }
    if !state.email_service.is_enabled() {
        return Err(ApiError::from_code(
            ErrorCode::EmailNotConfigured,
            "Email sending is not configured",
        ));
    }
    let verification = state.storage.verification();
    verification.invalidate_user_resets(user.id).await?;
    let token = PasswordResetToken::new(user.id, &user.email);
    verification.create_password_reset(&token).await?;
    state
        .email_service
        .send_password_reset(&user.email, user.name.as_deref(), &token.token)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %user.id, error = %e, "Password reset email failed");
            ApiError::from_code(ErrorCode::SendFailed, "The email could not be sent")
        })?;
    audit(
        &state,
        &headers,
        admin_id,
        user.id,
        keys::USER_PASSWORD_RESET_SENT,
        json!({"channel": "email"}),
    )
    .await;
    Ok(Json(json!({"sent": true, "expires_in_minutes": 60})))
}

// ── Metadata ─────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct MetadataView {
    pub public_metadata: Value,
    pub private_metadata: Value,
    pub updated_at: Option<String>,
    pub updated_by: Option<String>,
    pub max_public_bytes: usize,
    pub max_private_bytes: usize,
}

fn metadata_view(m: lullaby_storage::UserMetadata) -> MetadataView {
    MetadataView {
        public_metadata: m.public_metadata,
        private_metadata: m.private_metadata,
        updated_at: m.updated_at.map(|t| t.to_rfc3339()),
        updated_by: m.updated_by.map(|id| id.to_string()),
        max_public_bytes: MAX_PUBLIC_METADATA_BYTES,
        max_private_bytes: MAX_PRIVATE_METADATA_BYTES,
    }
}

/// GET /admin/users/:id/metadata: both objects. The only route that returns
/// `private_metadata`.
pub async fn get_metadata(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<MetadataView>, ApiError> {
    load_target(&state, user_id).await?;
    Ok(Json(metadata_view(
        state.storage.user_admin().metadata(user_id).await?,
    )))
}

#[derive(Debug, Deserialize)]
pub struct SetMetadataRequest {
    pub public_metadata: Option<Value>,
    pub private_metadata: Option<Value>,
}

/// PUT /admin/users/:id/metadata: replace `public_metadata` and/or `private_metadata` (a field
/// left out keeps what is stored). Tokens issued earlier keep the old public metadata until
/// they are refreshed.
pub async fn set_metadata(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(req): Json<SetMetadataRequest>,
) -> Result<Json<MetadataView>, ApiError> {
    if req.public_metadata.is_none() && req.private_metadata.is_none() {
        return Err(bad(
            ErrorCode::NothingToChange,
            "Send public_metadata, private_metadata, or both",
        ));
    }
    let public = req.public_metadata.as_ref().map(check_public).transpose()?;
    let private = req
        .private_metadata
        .as_ref()
        .map(check_private)
        .transpose()?;
    authorize(&state, admin_id, user_id, false).await?;
    let stored = state
        .storage
        .user_admin()
        .set_metadata(
            user_id,
            req.public_metadata.as_ref(),
            req.private_metadata.as_ref(),
            admin_id,
        )
        .await?;
    audit(
        &state,
        &headers,
        admin_id,
        user_id,
        keys::USER_METADATA_UPDATED,
        json!({"public_bytes": public, "private_bytes": private}),
    )
    .await;
    Ok(Json(metadata_view(stored)))
}

// ── Second factors ───────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct PasskeyView {
    pub id: String,
    pub name: String,
    pub platform: Option<String>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MfaView {
    pub totp_enabled: bool,
    pub backup_codes_remaining: usize,
    pub passkeys: Vec<PasskeyView>,
}

/// GET /admin/users/:id/mfa: the user's second factors. No secret, code or key is returned.
pub async fn get_mfa(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<MfaView>, ApiError> {
    let user = load_target(&state, user_id).await?;
    audit_view(&state, &headers, admin_id, Some(user_id), "mfa").await;
    let passkeys = state.storage.passkeys().list_for_user(user_id).await?;
    Ok(Json(MfaView {
        totp_enabled: user.has_totp(),
        backup_codes_remaining: user.backup_codes.len(),
        passkeys: passkeys
            .into_iter()
            .map(|p| PasskeyView {
                id: p.id.to_string(),
                name: p.name,
                platform: p.platform,
                created_at: p.created_at.to_rfc3339(),
                last_used_at: p.last_used_at.map(|t| t.to_rfc3339()),
            })
            .collect(),
    }))
}

/// DELETE /admin/users/:id/mfa/totp: remove the authenticator app and its backup codes.
pub async fn remove_totp(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let user = authorize(&state, admin_id, user_id, true).await?;
    if !state.storage.user_admin().clear_totp(user_id).await? {
        return Err(ApiError::from_code(
            ErrorCode::TotpNotFound,
            "This account has no authenticator app",
        ));
    }
    audit(
        &state,
        &headers,
        admin_id,
        user_id,
        key::USER_MFA_TOTP_DISABLED,
        json!({"by": "admin"}),
    )
    .await;
    if user.security_alerts.two_factor_changed && !user.is_phone_only() {
        let email_service = state.email_service.clone();
        tokio::spawn(async move {
            let _ = email_service
                .send_2fa_disabled(&user.email, user.name.as_deref())
                .await;
        });
    }
    Ok(Json(json!({"removed": true})))
}

/// DELETE /admin/users/:id/mfa/passkeys/:passkey_id: remove one passkey.
pub async fn remove_passkey(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path((user_id, passkey_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, admin_id, user_id, true).await?;
    if !state.storage.passkeys().delete(user_id, passkey_id).await? {
        return Err(ApiError::from_code(
            ErrorCode::PasskeyNotFound,
            "Passkey not found",
        ));
    }
    audit(
        &state,
        &headers,
        admin_id,
        user_id,
        key::USER_PASSKEY_REMOVED,
        json!({"by": "admin"}),
    )
    .await;
    Ok(Json(json!({"removed": true})))
}

// ── Sessions and devices ─────────────────────────────────────────────────────

/// POST /admin/users/:id/sessions/revoke: sign the user out everywhere (every session and
/// stored token).
pub async fn revoke_sessions(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, admin_id, user_id, true).await?;
    let tokens = end_all_sessions(&state, user_id).await?;
    audit(
        &state,
        &headers,
        admin_id,
        user_id,
        key::SESSION_REVOKED,
        json!({"reason": "admin_sign_out_everywhere", "tokens_revoked": tokens}),
    )
    .await;
    Ok(Json(json!({"revoked": true})))
}

#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub device_name: String,
    pub browser: String,
    pub os: String,
    pub ip_address: String,
    pub trusted_at: String,
    pub last_used: String,
    pub expires_at: String,
}

/// GET /admin/users/:id/devices: the devices the user marked as trusted (they skip the second
/// step for 30 days). Expired ones are left out.
pub async fn list_devices(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    load_target(&state, user_id).await?;
    audit_view(&state, &headers, admin_id, Some(user_id), "devices").await;
    let now = Utc::now();
    let devices: Vec<DeviceView> = super::devices::list_user_devices(&state, user_id)
        .await?
        .into_iter()
        .filter(|d| d.expires_at > now)
        .map(|d| DeviceView {
            id: d.id,
            device_name: d.device_name,
            browser: d.browser,
            os: d.os,
            ip_address: d.ip_address,
            trusted_at: d.trusted_at.to_rfc3339(),
            last_used: d.last_used.to_rfc3339(),
            expires_at: d.expires_at.to_rfc3339(),
        })
        .collect();
    Ok(Json(json!({"devices": devices})))
}

// ── Identities, history, memberships ─────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct IdentityView {
    /// `email`, `phone`, `google`, `apple` or an upstream provider id.
    pub kind: String,
    pub identifier: Option<String>,
    pub name: Option<String>,
    pub verified: Option<bool>,
    pub primary: bool,
    pub added_at: String,
}

/// GET /admin/users/:id/identities: how the user can sign in: email and phone credentials and
/// the outside identities linked to the account.
pub async fn list_identities(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    load_target(&state, user_id).await?;
    audit_view(&state, &headers, admin_id, Some(user_id), "identities").await;
    let mut identities: Vec<IdentityView> = state
        .storage
        .credentials()
        .list_by_user(user_id)
        .await?
        .into_iter()
        .filter(|c| {
            matches!(
                c.credential_type,
                lullaby_common::CredentialType::Email | lullaby_common::CredentialType::Phone
            )
        })
        .map(|c| IdentityView {
            kind: c.credential_type.to_string(),
            identifier: Some(c.identifier),
            name: None,
            verified: Some(c.is_verified),
            primary: c.is_primary,
            added_at: c.created_at.to_rfc3339(),
        })
        .collect();
    identities.extend(
        state
            .storage
            .user_admin()
            .linked_identities(user_id)
            .await?
            .into_iter()
            .map(|l| IdentityView {
                kind: l.provider,
                identifier: l.email,
                name: l.name,
                verified: None,
                primary: false,
                added_at: l.linked_at.to_rfc3339(),
            }),
    );
    Ok(Json(json!({"identities": identities})))
}

#[derive(Debug, Deserialize)]
pub struct LoginHistoryQuery {
    pub limit: Option<usize>,
    /// Only attempts older than this (RFC 3339): the `next_before` of the previous page.
    pub before: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct LoginAttemptView {
    pub id: String,
    pub success: bool,
    pub failure_reason: Option<String>,
    pub login_method: Option<String>,
    pub two_factor_used: Option<String>,
    pub ip_address: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub client_id: Option<String>,
    pub app_source: Option<String>,
    pub user_agent: String,
    pub timestamp: String,
}

fn enum_text<T: Serialize>(v: Option<T>) -> Option<String> {
    v.and_then(|v| serde_json::to_value(v).ok())
        .and_then(|v| v.as_str().map(str::to_string))
}

/// GET /admin/users/:id/login-history: sign-in attempts for this user, newest first.
pub async fn login_history(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Query(q): Query<LoginHistoryQuery>,
) -> Result<Json<Value>, ApiError> {
    load_target(&state, user_id).await?;
    audit_view(&state, &headers, admin_id, Some(user_id), "login_history").await;
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let mut rows = state
        .storage
        .audit()
        .get_user_login_history_page(user_id, q.before, limit + 1)
        .await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next_before = if more {
        rows.last().map(|r| r.timestamp.to_rfc3339())
    } else {
        None
    };
    let attempts: Vec<LoginAttemptView> = rows
        .into_iter()
        .map(|a| LoginAttemptView {
            id: a.id.to_string(),
            success: a.success,
            failure_reason: enum_text(a.failure_reason),
            login_method: enum_text(a.login_method),
            two_factor_used: enum_text(a.two_factor_used),
            ip_address: a.ip_address,
            country: a.country,
            city: a.city,
            client_id: a.client_id,
            app_source: a.app_source,
            user_agent: a.user_agent,
            timestamp: a.timestamp.to_rfc3339(),
        })
        .collect();
    Ok(Json(
        json!({"attempts": attempts, "next_before": next_before}),
    ))
}

#[derive(Debug, Serialize)]
pub struct MembershipView {
    pub organization_id: String,
    pub name: String,
    pub slug: String,
    pub kind: String,
    pub organization_status: String,
    pub status: String,
    pub roles: Vec<String>,
    pub joined_at: String,
}

/// GET /admin/users/:id/memberships: the organizations the user belongs to.
pub async fn list_memberships(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    load_target(&state, user_id).await?;
    audit_view(&state, &headers, admin_id, Some(user_id), "memberships").await;
    let memberships: Vec<MembershipView> = state
        .storage
        .user_admin()
        .memberships(user_id)
        .await?
        .into_iter()
        .map(|m| MembershipView {
            organization_id: m.organization_id.to_string(),
            name: m.name,
            slug: m.slug,
            kind: m.kind,
            organization_status: m.org_status,
            status: m.status,
            roles: m.roles,
            joined_at: m.joined_at.to_rfc3339(),
        })
        .collect();
    Ok(Json(json!({"memberships": memberships})))
}

// ── CSV export ───────────────────────────────────────────────────────────────

const EXPORT_HEADER: &str = "id,email,email_verified,phone,phone_verified,name,status,role,\
two_factor,created_at,last_sign_in\r\n";

/// One CSV field. Quoted when it holds a comma, quote or line break; a leading `=`, `+`, `-`,
/// `@`, tab or carriage return gets a `'` in front so a spreadsheet does not run it as a
/// formula (a phone number in `+digits` form is not one and is left as it is).
fn csv_field(raw: &str, out: &mut String) {
    let phone_like =
        raw.len() > 1 && raw.starts_with('+') && raw[1..].bytes().all(|b| b.is_ascii_digit());
    let guard = !phone_like
        && matches!(
            raw.chars().next(),
            Some('=' | '+' | '-' | '@' | '\t' | '\r')
        );
    let needs_quotes = guard || raw.contains([',', '"', '\n', '\r']);
    if needs_quotes {
        out.push('"');
        if guard {
            out.push('\'');
        }
        for c in raw.chars() {
            if c == '"' {
                out.push('"');
            }
            out.push(c);
        }
        out.push('"');
    } else {
        out.push_str(raw);
    }
}

fn csv_row(row: &ExportRow, out: &mut String) {
    let email = if row.email.ends_with("@lullaby.local") {
        ""
    } else {
        row.email.as_str()
    };
    let cells: [String; 11] = [
        row.id.to_string(),
        email.to_string(),
        row.email_verified.to_string(),
        row.phone.clone().unwrap_or_default(),
        row.phone_verified.to_string(),
        row.name.clone().unwrap_or_default(),
        row.status.clone(),
        row.role.clone(),
        row.has_2fa.to_string(),
        row.created_at.to_rfc3339(),
        row.last_login.map(|t| t.to_rfc3339()).unwrap_or_default(),
    ];
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_field(cell, out);
    }
    out.push_str("\r\n");
}

struct ExportState {
    store: UserAdminStore,
    filter: UserFilter,
    cursor: Option<ExportCursor>,
    sent_header: bool,
    done: bool,
    rows: usize,
}

/// GET /admin/users/export: every user matching the list filters (`q`, `status`, `role`,
/// `mfa`) as CSV, streamed in pages of 500. Columns: id, email, email_verified, phone,
/// phone_verified, name, status, role, two_factor, created_at, last_sign_in. No password
/// hash, secret, token, or metadata. Audited before the first byte is sent, with how many
/// users matched and which filters were on (not the search text).
pub async fn export_users(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Query(query): Query<ListUsersQuery>,
) -> Result<Response, ApiError> {
    let filter = query.filter()?;
    let (_, matched) = state.storage.users().search(&filter, 1, 0).await?;
    let event = AuditEvent::new(keys::USERS_EXPORTED)
        .actor(AuditActor::admin(admin_id))
        .metadata(json!({
            "matched": matched,
            "capped_at": EXPORT_MAX_ROWS,
            "filters": {
                "searched": filter.q.is_some(),
                "status": query.status.as_deref().filter(|s| !s.is_empty()),
                "role": query.role.as_deref().filter(|s| !s.is_empty()),
                "mfa": query.mfa.as_deref().filter(|s| !s.is_empty()),
            },
        }))
        .user_id(admin_id);
    let event = super::console_audit::with_request(event, &headers);
    // Fail closed: no audit row, no export.
    state
        .storage
        .audit()
        .record_event(&event)
        .await
        .map_err(ApiError::internal_from)?;

    let start = ExportState {
        store: state.storage.user_admin(),
        filter,
        cursor: None,
        sent_header: false,
        done: false,
        rows: 0,
    };
    let stream = futures_util::stream::unfold(start, |mut st| async move {
        if st.done {
            return None;
        }
        if !st.sent_header {
            st.sent_header = true;
            return Some((Ok::<Bytes, std::io::Error>(Bytes::from(EXPORT_HEADER)), st));
        }
        let want = EXPORT_PAGE.min(EXPORT_MAX_ROWS - st.rows);
        if want == 0 {
            return None;
        }
        match st.store.export_page(&st.filter, st.cursor, want).await {
            Ok(rows) if rows.is_empty() => None,
            Ok(rows) => {
                let mut chunk = String::with_capacity(rows.len() * 180);
                for row in &rows {
                    csv_row(row, &mut chunk);
                }
                if let Some(last) = rows.last() {
                    st.cursor = Some((last.created_at, last.id));
                }
                st.rows += rows.len();
                if rows.len() < want {
                    st.done = true;
                }
                Some((Ok(Bytes::from(chunk)), st))
            }
            Err(e) => {
                tracing::error!(error = %e, "User export failed part-way");
                st.done = true;
                Some((Err(std::io::Error::other("export failed")), st))
            }
        }
    });

    let filename = format!("lullaby-users-{}.csv", Utc::now().format("%Y%m%d"));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .map_err(ApiError::internal_from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::UserRole;

    #[test]
    fn csv_fields_are_quoted_and_formula_guarded() {
        let enc = |s: &str| {
            let mut out = String::new();
            csv_field(s, &mut out);
            out
        };
        assert_eq!(enc("plain"), "plain");
        assert_eq!(enc("a,b"), "\"a,b\"");
        assert_eq!(enc("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(enc("line\nbreak"), "\"line\nbreak\"");
        // Formula starters get an apostrophe.
        assert_eq!(enc("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(enc("@SUM(1)"), "\"'@SUM(1)\"");
        assert_eq!(enc("-1+1"), "\"'-1+1\"");
        assert_eq!(enc("+cmd"), "\"'+cmd\"");
        // A phone number is not a formula.
        assert_eq!(enc("+919876543210"), "+919876543210");
    }

    #[test]
    fn metadata_limits_and_shape() {
        assert!(check_public(&json!({"plan": "pro"})).is_ok());
        assert!(check_public(&json!([1, 2])).is_err());
        assert!(check_public(&json!("text")).is_err());
        let big = json!({"x": "y".repeat(MAX_PUBLIC_METADATA_BYTES)});
        assert!(check_public(&big).is_err());
        assert!(check_private(&big).is_ok());
        let deep = json!({"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}});
        assert!(check_private(&deep).is_err());
    }

    #[test]
    fn email_and_phone_input_rules() {
        assert_eq!(
            clean_email("  Asha@Example.COM ").unwrap(),
            "asha@example.com"
        );
        assert!(clean_email("no-at-sign").is_err());
        assert!(clean_email("a b@example.com").is_err());
        assert!(clean_email("phone_9198@lullaby.local").is_err());
        assert_eq!(clean_phone("+91 98765-43210").unwrap(), "+919876543210");
        assert!(clean_phone("9876543210").is_err());
        assert!(clean_name(&"n".repeat(MAX_NAME_CHARS + 1)).is_err());
        assert_eq!(clean_name("   ").unwrap(), None);
    }

    #[test]
    fn the_privilege_ceiling() {
        let mut admin = User::new("a@example.invalid".into(), String::new());
        admin.role = UserRole::Admin;
        let mut super_admin = User::new("s@example.invalid".into(), String::new());
        super_admin.role = UserRole::SuperAdmin;
        let plain = User::new("p@example.invalid".into(), String::new());
        // Anyone may act on a plain user; nobody on themselves for sensitive changes.
        assert!(check_target(&admin, &plain, true).is_ok());
        assert!(check_target(&admin, &admin, true).is_err());
        assert!(check_target(&admin, &admin, false).is_ok());
        // An admin cannot touch a peer or a super admin; a super admin can.
        let mut peer = User::new("q@example.invalid".into(), String::new());
        peer.role = UserRole::Admin;
        assert!(check_target(&admin, &peer, false).is_err());
        assert!(check_target(&admin, &super_admin, false).is_err());
        assert!(check_target(&super_admin, &peer, true).is_ok());
        // An erased account is not editable.
        let mut gone = plain.clone();
        gone.status = UserStatus::Deleted;
        assert!(check_target(&super_admin, &gone, false).is_err());
        // Nor is a merged-away account: reactivating it would revive its old password and passkeys.
        let mut merged = plain.clone();
        merged.status = UserStatus::Merged;
        assert!(check_target(&super_admin, &merged, false).is_err());
        assert!(check_target(&super_admin, &merged, true).is_err());
    }
}
