//! The account an organization's identity provider creates for a person (enterprise SSO phase A,
//! shared with SCIM provisioning in phase E): no password, an address nobody verified (the IdP's
//! claim does not verify it, design §A.3, NC3), managed by the organization.
//!
//! Extracted from `sso_flow.rs` so an SSO sign-in and a directory create one kind of account.

use chrono::Utc;
use treato_common::{Credential, CredentialType, User, UserStatus};
use treato_storage::PgConnection;
use uuid::Uuid;

use crate::AppState;

/// A new account for an address: no password (these accounts sign in through the IdP), the
/// address unverified.
pub(super) fn new_user(email: &str, name: Option<String>) -> User {
    let now = Utc::now();
    User {
        id: Uuid::new_v4(),
        email: email.to_string(),
        email_verified: false,
        phone: None,
        phone_verified: false,
        password_hash: String::new(),
        name,
        avatar_url: None,
        created_at: now,
        updated_at: now,
        last_login: Some(now),
        failed_login_attempts: 0,
        locked_until: None,
        status: UserStatus::Active,
        role: treato_common::verification::UserRole::User,
        totp_secret: None,
        totp_enabled: false,
        backup_codes: Vec::new(),
        webauthn_credentials: Vec::new(),
        password_history: Vec::new(),
        password_changed_at: None,
        accepted_terms_at: None,
        accepted_privacy_at: None,
        recovery_email: None,
        recovery_email_verified: false,
        security_alerts: treato_common::user::SecurityAlerts::default(),
        must_reset_password: false,
        is_minor: false,
        guardian_user_id: None,
        erasure_pending: false,
        registered_by: None,
        placeholder_phone: None,
        claimed_at: None,
        phone_disputed_at: None,
    }
}

/// The unverified e-mail credential of a managed account: the address stays unverified (see
/// [`new_user`]), but the account is found by it like any other.
pub(super) fn new_email_credential(user: &User) -> Credential {
    let now = Utc::now();
    Credential {
        id: Uuid::new_v4(),
        user_id: user.id,
        credential_type: CredentialType::Email,
        identifier: user.email.clone(),
        identifier_normalized: user.email.trim().to_lowercase(),
        is_verified: false,
        verified_at: None,
        is_primary: true,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    }
}

/// Create the account, mark it managed by `org_id` and give it its unverified e-mail credential,
/// on the caller's transaction. The caller adds the seat and the link as its flow needs them.
pub(crate) async fn create_in(
    state: &AppState,
    conn: &mut PgConnection,
    org_id: Uuid,
    email: &str,
    name: Option<String>,
) -> treato_common::Result<User> {
    let user = new_user(email, name);
    let users = state.storage.users();
    users.create_in(conn, &user).await?;
    users.set_managed_by_org_in(conn, user.id, org_id).await?;
    state
        .storage
        .credentials()
        .create_in(conn, &new_email_credential(&user))
        .await?;
    Ok(user)
}
