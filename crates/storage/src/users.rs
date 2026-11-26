use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use treato_common::factor::{EnrolmentRecord, TotpProvenance};
use treato_common::{Error, Result, SecretBox, User, UserStatus};
use uuid::Uuid;

use crate::secrets::{aad_backup_codes, aad_totp_secret, crypto_err};

use treato_common::verification::UserRole;

/// Passkey summary for `User::webauthn_credentials`, read from the `passkeys`
/// table (the JSONB column of the same name is no longer read). Only metadata
/// is filled in: `credential_data` is empty. Callers that need the credential
/// itself use `PasskeyStore`; this keeps `has_passkeys`, `has_2fa_enabled` and
/// the passkey counts correct until the field leaves `User`.
const PASSKEY_SUMMARY: &str = "(SELECT COALESCE(jsonb_agg(jsonb_build_object(\
        'id', p.id::text, 'name', p.name, 'credential_data', '', \
        'created_at', p.created_at, 'last_used', p.last_used_at) \
        ORDER BY p.created_at, p.id), '[]'::jsonb) \
     FROM passkeys p WHERE p.user_id = users.id) AS passkey_summary";

/// Columns of `users` that [`UserRow`] reads, in field order. `passkey_summary` is not listed
/// here: it is the [`PASSKEY_SUMMARY`] subquery, appended to each query. Not read: the legacy
/// `webauthn_credentials` column (passkeys live in `passkeys`) and `passkey_count`, which no
/// query reads. A column added to `users` goes into `UserRow`, here, and into
/// `USER_TABLE_COLUMNS` in `crates/storage/tests/users_queries.rs`.
const USER_COLUMNS: &str = "id, email, email_verified, phone, phone_verified, password_hash, \
    name, avatar_url, created_at, updated_at, last_login, failed_login_attempts, locked_until, \
    status, role, totp_secret, totp_enabled, backup_codes, password_history, password_changed_at, \
    accepted_terms_at, accepted_privacy_at, recovery_email, recovery_email_verified, \
    security_alerts, must_reset_password, is_minor, guardian_user_id, erasure_pending, \
    registered_by, placeholder_phone, claimed_at, phone_disputed_at";

/// What the admin user list filters on. Every field is optional; all given conditions apply.
#[derive(Debug, Clone, Default)]
pub struct UserFilter {
    /// Matches email, name or phone as a case-insensitive substring, or an exact user id.
    pub q: Option<String>,
    pub status: Option<UserStatus>,
    pub role: Option<UserRole>,
    /// `Some(true)`: a TOTP app or a passkey is on. `Some(false)`: neither.
    pub two_factor: Option<bool>,
    pub sort: UserSort,
}

/// The order of the admin user list. Ties break on `id` so pages do not overlap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UserSort {
    #[default]
    CreatedDesc,
    CreatedAsc,
    LastLoginDesc,
    LastLoginAsc,
    EmailAsc,
    EmailDesc,
    NameAsc,
    NameDesc,
}

impl UserSort {
    /// Parse the console's `sort` value: a field with an optional leading `-` for descending
    /// (`created_at`, `last_login_at`, `email`, `name`). `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "-created_at" => Self::CreatedDesc,
            "created_at" => Self::CreatedAsc,
            "-last_login_at" | "-last_login" => Self::LastLoginDesc,
            "last_login_at" | "last_login" => Self::LastLoginAsc,
            "email" => Self::EmailAsc,
            "-email" => Self::EmailDesc,
            "name" => Self::NameAsc,
            "-name" => Self::NameDesc,
            _ => return None,
        })
    }

    /// A fixed fragment, never built from input.
    fn order_by(self) -> &'static str {
        match self {
            Self::CreatedDesc => "created_at DESC, id",
            Self::CreatedAsc => "created_at ASC, id",
            Self::LastLoginDesc => "last_login DESC NULLS LAST, id",
            Self::LastLoginAsc => "last_login ASC NULLS LAST, id",
            Self::EmailAsc => "LOWER(email) ASC, id",
            Self::EmailDesc => "LOWER(email) DESC, id",
            Self::NameAsc => "LOWER(name) ASC NULLS LAST, id",
            Self::NameDesc => "LOWER(name) DESC NULLS LAST, id",
        }
    }
}

/// Counts over every user row, computed in the database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserStats {
    pub total: usize,
    pub active: usize,
    pub suspended: usize,
    pub verified_emails: usize,
    pub phone_users: usize,
    pub admins: usize,
    pub with_2fa: usize,
    pub with_totp: usize,
    pub with_passkeys: usize,
    pub registered_since_today: usize,
    pub registered_last_7_days: usize,
    pub registered_last_30_days: usize,
}

/// `\`, `%` and `_` escaped so a search term matches literally in `ILIKE ... ESCAPE '\'`.
fn like_pattern(term: &str) -> String {
    let mut out = String::with_capacity(term.len() + 2);
    out.push('%');
    for c in term.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// The `WHERE` clause (with its binds) shared by the page query and the count.
pub(crate) fn push_user_filter(qb: &mut sqlx::QueryBuilder<'_, sqlx::Postgres>, f: &UserFilter) {
    qb.push(" WHERE TRUE");
    if let Some(q) = f.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        let pattern = like_pattern(q);
        qb.push(" AND (email ILIKE ").push_bind(pattern.clone());
        qb.push(" ESCAPE '\\' OR name ILIKE ")
            .push_bind(pattern.clone());
        qb.push(" ESCAPE '\\' OR phone ILIKE ").push_bind(pattern);
        qb.push(" ESCAPE '\\'");
        if let Ok(id) = Uuid::parse_str(q) {
            qb.push(" OR id = ").push_bind(id);
        }
        qb.push(")");
    }
    if let Some(status) = f.status {
        qb.push(" AND status = ").push_bind(status_to_str(status));
    }
    if let Some(role) = f.role {
        qb.push(" AND role = ").push_bind(role_to_str(role));
    }
    if let Some(on) = f.two_factor {
        let has = "(totp_enabled OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = users.id))";
        qb.push(if on { " AND " } else { " AND NOT " }).push(has);
    }
}

/// What removing an account's second factors took away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorsRemoved {
    /// The authenticator app was on.
    pub authenticator: bool,
    /// Passkeys deleted (what the delete removed, not what was read before it).
    pub passkeys: u64,
}

/// How long a pending authenticator secret (setup done, not yet enabled) works.
pub const PENDING_TOTP_TTL_SECS: i64 = 15 * 60;

/// The answer of [`UserStore::enable_totp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpEnable {
    /// The app is on and the first backup codes are stored.
    Enabled,
    /// The stored secret is not the verified one (removed or replaced since): nothing written.
    SecretChanged,
    /// The pending secret was older than [`PENDING_TOTP_TTL_SECS`]: it was dropped.
    Expired,
    /// The account has a passkey and no `factor_enrol` proof was spent for this secret: nothing
    /// written. The caller spends one and asks again.
    NeedsProof,
}

/// Users. `totp_secret` and `backup_codes` are encrypted with the store's [`SecretBox`] on
/// write and decrypted on read (see `treato_common::crypto`); callers only ever see plaintext
/// values. Rows written before secrets at rest hold plaintext and still read.
pub struct UserStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

impl UserStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    /// The `totp_secret` column value for `secret` of `user_id`.
    fn seal_totp_secret(&self, user_id: Uuid, secret: Option<&str>) -> Result<Option<String>> {
        secret
            .map(|s| self.secrets.encrypt(s, &aad_totp_secret(user_id)))
            .transpose()
            .map_err(crypto_err)
    }

    /// The `backup_codes` column value for `codes` of `user_id`: a JSON array while no keys are
    /// configured or there are no codes, otherwise a JSON string holding the encrypted array.
    fn seal_backup_codes_of(&self, user_id: Uuid, codes: &[String]) -> Result<serde_json::Value> {
        let plain = serde_json::to_value(codes).unwrap_or_default();
        if !self.secrets.is_enabled() || codes.is_empty() {
            return Ok(plain);
        }
        let json = serde_json::to_string(codes)
            .map_err(|e| Error::Storage(format!("Failed to encode backup codes: {e}")))?;
        let blob = self
            .secrets
            .encrypt(&json, &aad_backup_codes(user_id))
            .map_err(crypto_err)?;
        Ok(serde_json::Value::String(blob))
    }

    /// The `totp_secret` column value for `user`.
    fn seal_totp(&self, user: &User) -> Result<Option<String>> {
        self.seal_totp_secret(user.id, user.totp_secret.as_deref())
    }

    /// The `backup_codes` column value for `user`.
    fn seal_backup_codes(&self, user: &User) -> Result<serde_json::Value> {
        self.seal_backup_codes_of(user.id, &user.backup_codes)
    }

    pub async fn create(&self, user: &User) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to create user: {}", e)))?;
        self.create_in(&mut conn, user).await
    }

    /// [`Self::create`] on the caller's connection or transaction (`&mut tx`).
    pub async fn create_in(&self, conn: &mut PgConnection, user: &User) -> Result<()> {
        let totp_secret = self.seal_totp(user)?;
        let backup_codes = self.seal_backup_codes(user)?;
        sqlx::query(
            "INSERT INTO users (id, email, email_verified, phone, phone_verified, password_hash, name, avatar_url, \
                 created_at, updated_at, last_login, failed_login_attempts, locked_until, status, role, \
                 totp_secret, totp_enabled, backup_codes, webauthn_credentials, password_history, \
                 password_changed_at, accepted_terms_at, accepted_privacy_at, recovery_email, \
                 recovery_email_verified, security_alerts, must_reset_password) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)"
        )
        .bind(user.id)
        .bind(&user.email)
        .bind(user.email_verified)
        .bind(&user.phone)
        .bind(user.phone_verified)
        .bind(&user.password_hash)
        .bind(&user.name)
        .bind(&user.avatar_url)
        .bind(user.created_at)
        .bind(user.updated_at)
        .bind(user.last_login)
        .bind(user.failed_login_attempts as i32)
        .bind(user.locked_until)
        .bind(status_to_str(user.status))
        .bind(role_to_str(user.role))
        .bind(&totp_secret)
        .bind(user.totp_enabled)
        .bind(&backup_codes)
        // Passkeys live in the `passkeys` table; the legacy column stays empty.
        .bind(serde_json::json!([]))
        .bind(serde_json::to_value(&user.password_history).unwrap_or_default())
        .bind(user.password_changed_at)
        .bind(user.accepted_terms_at)
        .bind(user.accepted_privacy_at)
        .bind(&user.recovery_email)
        .bind(user.recovery_email_verified)
        .bind(serde_json::to_value(&user.security_alerts).unwrap_or_default())
        .bind(user.must_reset_password)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(ref db_err) = e {
                if db_err.code().as_deref() == Some("23505") {
                    return Error::UserAlreadyExists;
                }
            }
            Error::Storage(format!("Failed to create user: {}", e))
        })?;
        tracing::info!(user_id = %user.id, "User created");
        Ok(())
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(&format!(
            "SELECT {USER_COLUMNS}, {PASSKEY_SUMMARY} FROM users WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user: {}", e)))?;
        row.map(|r| r.into_user(&self.secrets)).transpose()
    }

    pub async fn get_by_email(&self, email: &str) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, UserRow>(&format!(
            "SELECT {USER_COLUMNS}, {PASSKEY_SUMMARY} FROM users WHERE LOWER(email) = LOWER($1)"
        ))
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user by email: {}", e)))?;
        row.map(|r| r.into_user(&self.secrets)).transpose()
    }

    /// Strip an account that never proved any identifier of everything its creator could have
    /// set to get back in, in one transaction: the password, the authenticator app and its backup
    /// codes, passkeys, the recovery address and contacts, social sign-ins, unproven contact
    /// claims and every session (security audit 30 Oct 2026). Called just before the person who
    /// has now proved its address or phone takes it over, so whoever registered it first cannot
    /// sign in to it again.
    pub async fn reset_unproven(&self, user_id: Uuid) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("reset unproven account: {e}"));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query(
            "UPDATE users SET password_hash = '', totp_secret = NULL, totp_enabled = FALSE, \
                 backup_codes = '[]', failed_login_attempts = 0, locked_until = NULL, \
                 recovery_email = NULL, recovery_email_verified = FALSE, \
                 updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        for statement in [
            "DELETE FROM passkeys WHERE user_id = $1",
            "DELETE FROM social_accounts WHERE user_id = $1",
            "UPDATE user_credentials SET detached_at = NOW(), updated_at = NOW() WHERE user_id = $1 AND NOT is_verified AND detached_at IS NULL",
            "UPDATE recovery_contacts SET is_active = FALSE WHERE user_id = $1",
            "UPDATE sessions SET is_revoked = TRUE WHERE user_id = $1 AND NOT is_revoked",
        ] {
            sqlx::query(statement)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(ctx)?;
        }
        tx.commit().await.map_err(ctx)?;
        Ok(())
    }

    pub async fn get_by_phone(&self, phone: &str) -> Result<Option<User>> {
        let normalized = normalize_phone(phone);
        let row = sqlx::query_as::<_, UserRow>(&format!(
            "SELECT {USER_COLUMNS}, {PASSKEY_SUMMARY} FROM users WHERE phone = $1"
        ))
        .bind(&normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user by phone: {}", e)))?;
        row.map(|r| r.into_user(&self.secrets)).transpose()
    }

    /// Accept the authenticator time step `step` for `user_id`: `true` only when it is later
    /// than every step accepted before, in one statement, so each code works once even when two
    /// requests race (RFC 6238 section 5.2).
    pub async fn claim_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE users SET totp_last_step = $2 \
             WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(user_id)
        .bind(step)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to claim authenticator code: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    /// Forget the last accepted step, for a new secret: its first code may fall in the same
    /// step as the old secret's last one.
    pub async fn reset_totp_step(&self, user_id: Uuid) -> Result<()> {
        sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to reset authenticator step: {}", e)))?;
        Ok(())
    }

    /// Mark an account as managed by an organization: its SSO (or, later, SCIM) created it on a
    /// verified domain of that organization (`users.managed_by_org_id`, migration 065). On the
    /// caller's connection or transaction, after [`Self::create_in`]; not a `User` field, so a
    /// full user write can never reset it.
    pub async fn set_managed_by_org_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<()> {
        sqlx::query("UPDATE users SET managed_by_org_id = $2 WHERE id = $1")
            .bind(user_id)
            .bind(organization_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to mark account as managed: {}", e)))?;
        Ok(())
    }

    /// The organization that manages the account, if one does.
    pub async fn managed_by_org(&self, user_id: Uuid) -> Result<Option<Uuid>> {
        let managed: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT managed_by_org_id FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to read managing organization: {}", e))
                })?;
        Ok(managed.flatten())
    }

    /// Record when the authenticator app was enrolled and how: the `amr`, organization binding
    /// and `auth_factor_ref` of the enrolling session (migrations 063 and 067).
    pub async fn record_totp_enrolment(&self, id: Uuid, record: &EnrolmentRecord) -> Result<()> {
        sqlx::query(
            "UPDATE users SET totp_enrolled_at = NOW(), totp_enrolled_amr = $2, \
                 totp_enrolled_sso_org_id = $3, totp_enrolled_via_factor = $4, \
                 totp_enrolled_via_enrol_token = $5 WHERE id = $1",
        )
        .bind(id)
        .bind(record.amr.as_deref())
        .bind(record.sso_org_id)
        .bind(&record.via_factor)
        .bind(record.via_enrol_token)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to record TOTP enrolment: {}", e)))?;
        Ok(())
    }

    /// The authenticator app of `user_id` and how it was enrolled, for the anchoring rules.
    /// `None` when the user does not exist.
    pub async fn totp_provenance(&self, user_id: Uuid) -> Result<Option<TotpProvenance>> {
        #[allow(clippy::type_complexity)]
        let row: Option<(
            bool,
            Option<DateTime<Utc>>,
            Option<Vec<String>>,
            Option<Uuid>,
            Option<String>,
            bool,
        )> = sqlx::query_as(
            "SELECT totp_enabled, totp_enrolled_at, totp_enrolled_amr, totp_enrolled_sso_org_id, \
                 totp_enrolled_via_factor, totp_enrolled_via_enrol_token \
             FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read TOTP provenance: {}", e)))?;
        Ok(row.map(
            |(enabled, enrolled_at, amr, sso_org_id, via_factor, via_enrol_token)| TotpProvenance {
                enabled,
                enrolled_at,
                record: EnrolmentRecord {
                    amr,
                    sso_org_id,
                    via_factor,
                    via_enrol_token,
                },
            },
        ))
    }

    /// Write the profile, contact and sign-in bookkeeping columns of `user`.
    ///
    /// Deliberately not written: `role`, `status`, `password_hash`, `password_history`,
    /// `password_changed_at`, `totp_secret`, `totp_enabled` and `backup_codes`. A caller holds
    /// `user` from an earlier read (a sign-in spends hundreds of milliseconds in Argon2 first),
    /// so writing those back would undo a suspension, a demotion, a password change, the removal
    /// of an authenticator app or the use of a backup code made in between. They have their own
    /// writers: [`Self::set_status_in`], [`Self::set_role_in`], [`Self::set_password_in`],
    /// [`Self::set_totp_secret_in`], [`Self::enable_totp`], [`Self::clear_totp_in`],
    /// [`Self::replace_backup_codes`], [`Self::consume_backup_code`] and [`Self::set_mfa_in`], the
    /// same way `managed_by_org_id` is not a `User` field. The columns still written here are
    /// owned by the flows that call this (profile, contact, consent, alert preferences) or cannot
    /// change an access decision: `failed_login_attempts` and `locked_until` are legacy (every
    /// writer only clears them; the lockout book decides), and `must_reset_password` is set at
    /// creation and cleared by [`Self::set_password_in`], so a stale write can only ask for one
    /// more reset.
    pub async fn update(&self, user: &User) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to update user: {}", e)))?;
        self.update_in(&mut conn, user).await
    }

    /// [`Self::update`] on the caller's connection or transaction (`&mut tx`).
    pub async fn update_in(&self, conn: &mut PgConnection, user: &User) -> Result<()> {
        sqlx::query(
            "UPDATE users SET email=$2, email_verified=$3, phone=$4, phone_verified=$5, \
                 name=$6, avatar_url=$7, updated_at=$8, last_login=$9, \
                 failed_login_attempts=$10, locked_until=$11, \
                 accepted_terms_at=$12, accepted_privacy_at=$13, recovery_email=$14, \
                 recovery_email_verified=$15, security_alerts=$16, must_reset_password=$17 \
             WHERE id=$1",
        )
        .bind(user.id)
        .bind(&user.email)
        .bind(user.email_verified)
        .bind(&user.phone)
        .bind(user.phone_verified)
        .bind(&user.name)
        .bind(&user.avatar_url)
        .bind(user.updated_at)
        .bind(user.last_login)
        .bind(user.failed_login_attempts as i32)
        .bind(user.locked_until)
        .bind(user.accepted_terms_at)
        .bind(user.accepted_privacy_at)
        .bind(&user.recovery_email)
        .bind(user.recovery_email_verified)
        .bind(serde_json::to_value(&user.security_alerts).unwrap_or_default())
        .bind(user.must_reset_password)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update user: {}", e)))?;
        Ok(())
    }

    /// Set the account status and nothing else (plus `updated_at`). The only writer of
    /// `users.status` besides the erasure and merge stores.
    pub async fn set_status_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        status: UserStatus,
    ) -> Result<()> {
        sqlx::query("UPDATE users SET status = $2, updated_at = NOW() WHERE id = $1")
            .bind(user_id)
            .bind(status_to_str(status))
            .execute(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to set user status: {}", e)))?;
        Ok(())
    }

    /// [`Self::set_status_in`] on its own connection.
    pub async fn set_status(&self, user_id: Uuid, status: UserStatus) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to set user status: {}", e)))?;
        self.set_status_in(&mut conn, user_id, status).await
    }

    /// Set the account role and nothing else (plus `updated_at`).
    pub async fn set_role_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        role: UserRole,
    ) -> Result<()> {
        sqlx::query("UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1")
            .bind(user_id)
            .bind(role_to_str(role))
            .execute(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to set user role: {}", e)))?;
        Ok(())
    }

    /// [`Self::set_role_in`] on its own connection.
    pub async fn set_role(&self, user_id: Uuid, role: UserRole) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to set user role: {}", e)))?;
        self.set_role_in(&mut conn, user_id, role).await
    }

    /// Change an account's console role under the last-owner rule (console team roles design A.5).
    ///
    /// One transaction takes the console-owners advisory lock, locks the target row and, when the
    /// target is an active Owner being demoted, counts the other active Owners: none is
    /// [`GuardedWrite::LastOwner`] and nothing is written. The lock serialises this with
    /// [`Self::set_status_guarded`], so two Owners demoting each other, or one demoting while
    /// another is suspended (different rows, so row locks alone would not order them), leave
    /// exactly one. `from` is the role before the change.
    pub async fn change_console_role(
        &self,
        user_id: Uuid,
        new_role: UserRole,
    ) -> Result<RoleChange> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to change console role: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        lock_console_owners(&mut tx).await.map_err(ctx)?;
        let Some((role, status)) = lock_user_row(&mut tx, user_id).await.map_err(ctx)? else {
            return Ok(RoleChange {
                outcome: GuardedWrite::NotFound,
                from: None,
            });
        };
        let from = str_to_role(&role);
        // A promotion is judged on the row as it is now, under the row lock: an account that was
        // suspended, flagged for erasure or put under an organization since the caller looked is
        // refused here.
        if new_role != UserRole::User {
            let (email, email_verified, is_minor, erasure_pending, managed): (
                String,
                bool,
                bool,
                bool,
                Option<Uuid>,
            ) = sqlx::query_as(
                "SELECT email, email_verified, is_minor, erasure_pending, managed_by_org_id \
                 FROM users WHERE id = $1",
            )
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(ctx)?;
            if let Some(why) = console_role_ineligibility(
                &email,
                str_to_status(&status),
                email_verified,
                is_minor,
                erasure_pending,
                managed.is_some(),
            ) {
                return Ok(RoleChange {
                    outcome: GuardedWrite::NotEligible(why),
                    from: Some(from),
                });
            }
        }
        let leaves_owners = from == UserRole::SuperAdmin
            && str_to_status(&status) == UserStatus::Active
            && new_role != UserRole::SuperAdmin;
        if leaves_owners && other_active_owners(&mut tx, user_id).await.map_err(ctx)? == 0 {
            return Ok(RoleChange {
                outcome: GuardedWrite::LastOwner,
                from: Some(from),
            });
        }
        self.set_role_in(&mut tx, user_id, new_role).await?;
        tx.commit().await.map_err(ctx)?;
        Ok(RoleChange {
            outcome: GuardedWrite::Written,
            from: Some(from),
        })
    }

    /// Set the status of `user_ids` under the last-owner rule, in one transaction under one
    /// console-owners advisory lock, in order. An id that is an active Owner and would be
    /// suspended or deleted counts the Owners left after the earlier ids of this call: with none
    /// it is [`GuardedWrite::LastOwner`] and is not written, while the other ids proceed. A
    /// suspension also clears the legacy lock counters of the accounts it writes. Returns one
    /// outcome per id, in the order given. The suspension reason and the end of sessions are the
    /// caller's, after this commits, for the ids that were written.
    pub async fn set_status_guarded(
        &self,
        user_ids: &[Uuid],
        status: UserStatus,
    ) -> Result<Vec<(Uuid, GuardedWrite)>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to change status: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        lock_console_owners(&mut tx).await.map_err(ctx)?;
        let mut outcomes = Vec::with_capacity(user_ids.len());
        for &id in user_ids {
            let Some((role, current)) = lock_user_row(&mut tx, id).await.map_err(ctx)? else {
                outcomes.push((id, GuardedWrite::NotFound));
                continue;
            };
            let removes_an_owner = str_to_role(&role) == UserRole::SuperAdmin
                && str_to_status(&current) == UserStatus::Active
                && status != UserStatus::Active;
            if removes_an_owner && other_active_owners(&mut tx, id).await.map_err(ctx)? == 0 {
                outcomes.push((id, GuardedWrite::LastOwner));
                continue;
            }
            self.set_status_in(&mut tx, id, status).await?;
            if status == UserStatus::Suspended {
                sqlx::query(
                    "UPDATE users SET locked_until = NULL, failed_login_attempts = 0 WHERE id = $1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(ctx)?;
            }
            outcomes.push((id, GuardedWrite::Written));
        }
        tx.commit().await.map_err(ctx)?;
        Ok(outcomes)
    }

    /// Set the password and clear `must_reset_password` (a password the person chose is no
    /// longer owed a change), plus `updated_at`. `history` and `changed_at` replace the stored
    /// `password_history` and `password_changed_at`; `None` leaves that column as stored, for the
    /// flows that never touched it.
    pub async fn set_password_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        password_hash: &str,
        history: Option<&[String]>,
        changed_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let history = history
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| Error::Storage(format!("Failed to encode password history: {}", e)))?;
        sqlx::query(
            "UPDATE users SET password_hash = $2, \
                 password_history = COALESCE($3, password_history), \
                 password_changed_at = COALESCE($4, password_changed_at), \
                 must_reset_password = FALSE, updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(password_hash)
        .bind(history)
        .bind(changed_at)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to set user password: {}", e)))?;
        Ok(())
    }

    /// [`Self::set_password_in`] on its own connection.
    pub async fn set_password(
        &self,
        user_id: Uuid,
        password_hash: &str,
        history: Option<&[String]>,
        changed_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to set user password: {}", e)))?;
        self.set_password_in(&mut conn, user_id, password_hash, history, changed_at)
            .await
    }

    /// [`Self::update_in`] and [`Self::set_password_in`] in one transaction, for a flow that
    /// changes the password together with other columns (lock counters, the authenticator app).
    pub async fn update_and_set_password(
        &self,
        user: &User,
        password_hash: &str,
        history: Option<&[String]>,
        changed_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to change password: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        self.update_in(&mut tx, user).await?;
        self.set_password_in(&mut tx, user.id, password_hash, history, changed_at)
            .await?;
        tx.commit().await.map_err(ctx)?;
        Ok(())
    }

    /// [`Self::update_in`] and [`Self::set_status_in`] in one transaction (a suspension also
    /// clears the lock counters).
    pub async fn update_and_set_status(&self, user: &User, status: UserStatus) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to change status: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        self.update_in(&mut tx, user).await?;
        self.set_status_in(&mut tx, user.id, status).await?;
        tx.commit().await.map_err(ctx)?;
        Ok(())
    }

    /// Store `secret` as the authenticator secret and leave `totp_enabled` alone: a rotated
    /// secret while the app is on, `None` to forget it. It is never a pending secret: that has
    /// [`Self::set_pending_totp_secret`], which dates it and records whether a proof was spent.
    pub async fn set_totp_secret_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        secret: Option<&str>,
    ) -> Result<()> {
        let sealed = self.seal_totp_secret(user_id, secret)?;
        sqlx::query(
            "UPDATE users SET totp_secret = $2, totp_pending_at = NULL, \
                 totp_pending_proven = FALSE, updated_at = NOW() WHERE id = $1",
        )
        .bind(user_id)
        .bind(&sealed)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store authenticator secret: {}", e)))?;
        Ok(())
    }

    /// Store `secret` as a pending authenticator secret (the app is off): dated now, so it works
    /// for [`PENDING_TOTP_TTL_SECS`], and marked `proven` when setup spent a `factor_enrol`
    /// proof for it. [`Self::enable_totp`] needs both.
    pub async fn set_pending_totp_secret(
        &self,
        user_id: Uuid,
        secret: &str,
        proven: bool,
    ) -> Result<()> {
        let sealed = self.seal_totp_secret(user_id, Some(secret))?;
        sqlx::query(
            "UPDATE users SET totp_secret = $2, totp_pending_at = NOW(), \
                 totp_pending_proven = $3, updated_at = NOW() WHERE id = $1",
        )
        .bind(user_id)
        .bind(&sealed)
        .bind(proven)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store authenticator secret: {}", e)))?;
        Ok(())
    }

    /// [`Self::set_totp_secret_in`] on its own connection.
    pub async fn set_totp_secret(&self, user_id: Uuid, secret: Option<&str>) -> Result<()> {
        let mut conn =
            self.pool.acquire().await.map_err(|e| {
                Error::Storage(format!("Failed to store authenticator secret: {}", e))
            })?;
        self.set_totp_secret_in(&mut conn, user_id, secret).await
    }

    /// Turn the authenticator app on with its first backup codes, but only while the stored
    /// secret is still `verified_secret`, the one whose code the caller just checked. The row is
    /// locked while it is compared; see [`TotpEnable`] for the answers. A stale enable cannot
    /// bring back an app the owner removed.
    ///
    /// An app that is already on (a rotation confirmed) needs nothing more. A pending secret
    /// must be younger than [`PENDING_TOTP_TTL_SECS`] (an older one is dropped), and when the
    /// account has a passkey it must be `proven` (setup spent a `factor_enrol` proof) or the
    /// caller must have spent one now (`factor_proof_spent`): a pending secret is a second
    /// factor only for whoever proved they may add one.
    pub async fn enable_totp(
        &self,
        user_id: Uuid,
        verified_secret: &str,
        backup_codes: &[String],
        factor_proof_spent: bool,
    ) -> Result<TotpEnable> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to enable authenticator: {e}"));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let row: Option<(Option<String>, bool, bool, bool, bool)> = sqlx::query_as(
            "SELECT totp_secret, totp_enabled, totp_pending_proven, \
                 COALESCE(totp_pending_at > NOW() - make_interval(secs => $2), FALSE), \
                 EXISTS (SELECT 1 FROM passkeys WHERE user_id = users.id) \
             FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .bind(PENDING_TOTP_TTL_SECS as f64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let Some((stored, enabled, proven, fresh, has_passkey)) = row else {
            return Ok(TotpEnable::SecretChanged);
        };
        let current = stored
            .map(|s| self.secrets.decrypt(&s, &aad_totp_secret(user_id)))
            .transpose()
            .map_err(crypto_err)?;
        let same = current.as_deref().is_some_and(|c| {
            bool::from(subtle::ConstantTimeEq::ct_eq(
                c.as_bytes(),
                verified_secret.as_bytes(),
            ))
        });
        if !same {
            return Ok(TotpEnable::SecretChanged);
        }
        if !enabled {
            if !fresh {
                sqlx::query(
                    "UPDATE users SET totp_secret = NULL, totp_pending_at = NULL, \
                         totp_pending_proven = FALSE, updated_at = NOW() WHERE id = $1",
                )
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(ctx)?;
                tx.commit().await.map_err(ctx)?;
                return Ok(TotpEnable::Expired);
            }
            if has_passkey && !proven && !factor_proof_spent {
                return Ok(TotpEnable::NeedsProof);
            }
        }
        let codes = self.seal_backup_codes_of(user_id, backup_codes)?;
        sqlx::query(
            "UPDATE users SET totp_enabled = TRUE, backup_codes = $2, totp_pending_at = NULL, \
                 totp_pending_proven = FALSE, updated_at = NOW() WHERE id = $1",
        )
        .bind(user_id)
        .bind(&codes)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(TotpEnable::Enabled)
    }

    /// Turn the authenticator app off and drop its secret, backup codes and last accepted step.
    /// `true` when there was something to remove.
    pub async fn clear_totp_in(&self, conn: &mut PgConnection, user_id: Uuid) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE users SET totp_enabled = FALSE, totp_secret = NULL, \
                 backup_codes = '[]'::jsonb, totp_last_step = NULL, totp_pending_at = NULL, \
                 totp_pending_proven = FALSE, updated_at = NOW() \
             WHERE id = $1 AND (totp_enabled OR totp_secret IS NOT NULL)",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to remove authenticator: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    /// [`Self::clear_totp_in`] on its own connection.
    pub async fn clear_totp(&self, user_id: Uuid) -> Result<bool> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to remove authenticator: {}", e)))?;
        self.clear_totp_in(&mut conn, user_id).await
    }

    /// Replace the backup codes with `codes`, but only while the account still has a second
    /// factor (an enabled app or a passkey). `false` when it has none any more, so a stale
    /// regeneration cannot leave usable codes behind a factor that was removed.
    pub async fn replace_backup_codes(&self, user_id: Uuid, codes: &[String]) -> Result<bool> {
        let sealed = self.seal_backup_codes_of(user_id, codes)?;
        let result = sqlx::query(
            "UPDATE users SET backup_codes = $2, updated_at = NOW() \
             WHERE id = $1 AND (totp_enabled OR EXISTS ( \
                 SELECT 1 FROM passkeys p WHERE p.user_id = users.id))",
        )
        .bind(user_id)
        .bind(&sealed)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to replace backup codes: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    /// Spend one backup code: remove the stored hash `stored_hash` (an element of the user's
    /// `backup_codes` as read) from the column. `true` for exactly one of any number of
    /// concurrent calls with the same hash; `false` when it is no longer stored (already spent,
    /// replaced by a regeneration, or removed with the app). The row is locked while the column
    /// is read and rewritten, so two uses of one code cannot both succeed.
    pub async fn consume_backup_code(&self, user_id: Uuid, stored_hash: &str) -> Result<bool> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to spend backup code: {e}"));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let column: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT backup_codes FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        let Some(column) = column else {
            return Ok(false);
        };
        let mut codes = open_backup_codes(&self.secrets, user_id, column)?;
        // Compare against every stored hash, so the time does not say which one matched.
        let mut found = None;
        for (i, code) in codes.iter().enumerate() {
            if code.len() == stored_hash.len()
                && bool::from(subtle::ConstantTimeEq::ct_eq(
                    code.as_bytes(),
                    stored_hash.as_bytes(),
                ))
            {
                found = Some(i);
            }
        }
        let Some(index) = found else {
            return Ok(false);
        };
        codes.remove(index);
        let sealed = self.seal_backup_codes_of(user_id, &codes)?;
        sqlx::query("UPDATE users SET backup_codes = $2, updated_at = NOW() WHERE id = $1")
            .bind(user_id)
            .bind(&sealed)
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(true)
    }

    /// Write the three second-factor columns outright: for provisioning an account with a
    /// known state (setup scripts, tests). Request paths use the narrower writers above.
    pub async fn set_mfa_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        secret: Option<&str>,
        enabled: bool,
        backup_codes: &[String],
    ) -> Result<()> {
        let sealed_secret = self.seal_totp_secret(user_id, secret)?;
        let sealed_codes = self.seal_backup_codes_of(user_id, backup_codes)?;
        sqlx::query(
            "UPDATE users SET totp_secret = $2, totp_enabled = $3, backup_codes = $4, \
                 totp_pending_at = NULL, totp_pending_proven = FALSE, updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(&sealed_secret)
        .bind(enabled)
        .bind(&sealed_codes)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to set second factor: {}", e)))?;
        Ok(())
    }

    /// [`Self::set_mfa_in`] on its own connection.
    pub async fn set_mfa(
        &self,
        user_id: Uuid,
        secret: Option<&str>,
        enabled: bool,
        backup_codes: &[String],
    ) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to set second factor: {}", e)))?;
        self.set_mfa_in(&mut conn, user_id, secret, enabled, backup_codes)
            .await
    }

    /// [`Self::update_in`], [`Self::set_password_in`], [`Self::clear_totp_in`] and the removal of
    /// every passkey in one transaction: an account recovery that sets the new password and
    /// removes the second factors (the authenticator app, the passkeys, the backup codes that
    /// went with them) together or not at all. Returns how many passkeys were removed.
    pub async fn update_set_password_and_clear_second_factors(
        &self,
        user: &User,
        password_hash: &str,
    ) -> Result<u64> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to recover account: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        self.update_in(&mut tx, user).await?;
        self.set_password_in(&mut tx, user.id, password_hash, None, None)
            .await?;
        let removed = self.clear_second_factors_in(&mut tx, user.id).await?;
        tx.commit().await.map_err(ctx)?;
        Ok(removed.passkeys)
    }

    /// Remove every second factor of `user_id` on `conn`: the authenticator app (secret, backup
    /// codes, last step), every passkey and the backup codes that went with them. `authenticator`
    /// is whether the app was on; `passkeys` how many rows the delete removed (what it removed,
    /// not what was read before).
    async fn clear_second_factors_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
    ) -> Result<FactorsRemoved> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to remove second factors: {}", e));
        let authenticator: bool =
            sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(ctx)?
                .unwrap_or(false);
        self.clear_totp_in(&mut *conn, user_id).await?;
        let passkeys = sqlx::query("DELETE FROM passkeys WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(ctx)?
            .rows_affected();
        // Backup codes belong to the second factors: with none left they would be orphans
        // (`clear_totp_in` empties them only when an app was on).
        sqlx::query(
            "UPDATE users SET backup_codes = '[]'::jsonb, updated_at = NOW() \
             WHERE id = $1 AND backup_codes <> '[]'::jsonb",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        Ok(FactorsRemoved {
            authenticator,
            passkeys,
        })
    }

    /// Carry out a due recovery hold (`recovery_factor_holds`): in one transaction mark it
    /// executed, but only if it is still active and `execute_after <= now`, and remove the
    /// account's second factors. `None` when the hold was cancelled, already executed or not
    /// yet due (nothing written): of two workers one wins, and a cancel that lands first wins.
    pub async fn execute_factor_hold(
        &self,
        hold_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Option<(Uuid, FactorsRemoved)>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to execute factor hold: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let claimed: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE recovery_factor_holds SET executed_at = $2 \
             WHERE id = $1 AND cancelled_at IS NULL AND executed_at IS NULL \
               AND execute_after <= $2 \
             RETURNING user_id",
        )
        .bind(hold_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let Some((user_id,)) = claimed else {
            return Ok(None);
        };
        let removed = self.clear_second_factors_in(&mut tx, user_id).await?;
        sqlx::query("DELETE FROM recovery_cancel_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(Some((user_id, removed)))
    }

    pub async fn delete(&self, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete user: {}", e)))?;
        tracing::info!(user_id = %id, "User deleted");
        Ok(())
    }

    pub async fn list_all(&self, limit: usize, offset: usize) -> Result<(Vec<User>, usize)> {
        let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count users: {}", e)))?;

        let rows = sqlx::query_as::<_, UserRow>(&format!(
            "SELECT {USER_COLUMNS}, {PASSKEY_SUMMARY} FROM users ORDER BY created_at DESC LIMIT $1 OFFSET $2"
        ))
        .bind(limit as i64)
        .bind(offset as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list users: {}", e)))?;

        let users = rows
            .into_iter()
            .map(|r| r.into_user(&self.secrets))
            .collect::<Result<Vec<User>>>()?;
        Ok((users, total.0 as usize))
    }

    /// One page of users matching `filter`, in its order, and the number of matches in total.
    pub async fn search(
        &self,
        filter: &UserFilter,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<User>, usize)> {
        let mut count = sqlx::QueryBuilder::new("SELECT COUNT(*) FROM users");
        push_user_filter(&mut count, filter);
        let total: (i64,) = count
            .build_query_as()
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count users: {}", e)))?;

        let mut page = sqlx::QueryBuilder::new(format!(
            "SELECT {USER_COLUMNS}, {PASSKEY_SUMMARY} FROM users"
        ));
        push_user_filter(&mut page, filter);
        page.push(" ORDER BY ").push(filter.sort.order_by());
        page.push(" LIMIT ").push_bind(limit as i64);
        page.push(" OFFSET ").push_bind(offset as i64);
        let rows = page
            .build_query_as::<UserRow>()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to search users: {}", e)))?;
        let users = rows
            .into_iter()
            .map(|r| r.into_user(&self.secrets))
            .collect::<Result<Vec<User>>>()?;
        Ok((users, total.0 as usize))
    }

    /// Totals over every user row (one scan), for the admin dashboard.
    pub async fn stats(&self) -> Result<UserStats> {
        let now = chrono::Utc::now();
        let today = now
            .date_naive()
            .and_hms_opt(0, 0, 0)
            .map(|t| t.and_utc())
            .unwrap_or(now);
        let row: (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
            &format!("SELECT COUNT(*), \
                 COUNT(*) FILTER (WHERE status = 'active'), \
                 COUNT(*) FILTER (WHERE status = 'suspended'), \
                 COUNT(*) FILTER (WHERE email_verified), \
                 COUNT(*) FILTER (WHERE phone IS NOT NULL), \
                 COUNT(*) FILTER (WHERE role IN ({console_roles})), \
                 COUNT(*) FILTER (WHERE totp_enabled \
                     OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = users.id)), \
                 COUNT(*) FILTER (WHERE totp_enabled AND totp_secret IS NOT NULL), \
                 COUNT(*) FILTER (WHERE EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = users.id)), \
                 COUNT(*) FILTER (WHERE created_at >= $1), \
                 COUNT(*) FILTER (WHERE created_at >= $2), \
                 COUNT(*) FILTER (WHERE created_at >= $3) \
             FROM users",
            console_roles = CONSOLE_ROLES_SQL,
        ))
        .bind(today)
        .bind(now - chrono::Duration::days(7))
        .bind(now - chrono::Duration::days(30))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to compute user stats: {}", e)))?;
        let n = |v: i64| v.max(0) as usize;
        Ok(UserStats {
            total: n(row.0),
            active: n(row.1),
            suspended: n(row.2),
            verified_emails: n(row.3),
            phone_users: n(row.4),
            admins: n(row.5),
            with_2fa: n(row.6),
            with_totp: n(row.7),
            with_passkeys: n(row.8),
            registered_since_today: n(row.9),
            registered_last_7_days: n(row.10),
            registered_last_30_days: n(row.11),
        })
    }

    pub async fn count(&self) -> Result<usize> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count users: {}", e)))?;
        Ok(row.0 as usize)
    }
}

// ── Row mapping ─────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    email: String,
    email_verified: bool,
    phone: Option<String>,
    phone_verified: bool,
    password_hash: String,
    name: Option<String>,
    avatar_url: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    last_login: Option<chrono::DateTime<chrono::Utc>>,
    failed_login_attempts: i32,
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
    status: String,
    role: String,
    totp_secret: Option<String>,
    totp_enabled: bool,
    backup_codes: serde_json::Value,
    passkey_summary: serde_json::Value,
    password_history: serde_json::Value,
    password_changed_at: Option<chrono::DateTime<chrono::Utc>>,
    accepted_terms_at: Option<chrono::DateTime<chrono::Utc>>,
    accepted_privacy_at: Option<chrono::DateTime<chrono::Utc>>,
    recovery_email: Option<String>,
    recovery_email_verified: bool,
    security_alerts: serde_json::Value,
    must_reset_password: bool,
    is_minor: bool,
    guardian_user_id: Option<Uuid>,
    erasure_pending: bool,
    registered_by: Option<serde_json::Value>,
    placeholder_phone: Option<String>,
    claimed_at: Option<chrono::DateTime<chrono::Utc>>,
    phone_disputed_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl UserRow {
    fn into_user(self, secrets: &SecretBox) -> Result<User> {
        let id = self.id;
        let totp_secret = self
            .totp_secret
            .map(|s| secrets.decrypt(&s, &aad_totp_secret(id)))
            .transpose()
            .map_err(crypto_err)?;
        let backup_codes = open_backup_codes(secrets, id, self.backup_codes)?;
        Ok(User {
            id: self.id,
            email: self.email,
            email_verified: self.email_verified,
            phone: self.phone,
            phone_verified: self.phone_verified,
            password_hash: self.password_hash,
            name: self.name,
            avatar_url: self.avatar_url,
            created_at: self.created_at,
            updated_at: self.updated_at,
            last_login: self.last_login,
            failed_login_attempts: self.failed_login_attempts as u32,
            locked_until: self.locked_until,
            status: str_to_status(&self.status),
            role: str_to_role(&self.role),
            totp_secret,
            totp_enabled: self.totp_enabled,
            backup_codes,
            webauthn_credentials: serde_json::from_value(self.passkey_summary).unwrap_or_default(),
            password_history: serde_json::from_value(self.password_history).unwrap_or_default(),
            password_changed_at: self.password_changed_at,
            accepted_terms_at: self.accepted_terms_at,
            accepted_privacy_at: self.accepted_privacy_at,
            recovery_email: self.recovery_email,
            recovery_email_verified: self.recovery_email_verified,
            security_alerts: serde_json::from_value(self.security_alerts).unwrap_or_default(),
            must_reset_password: self.must_reset_password,
            is_minor: self.is_minor,
            guardian_user_id: self.guardian_user_id,
            erasure_pending: self.erasure_pending,
            registered_by: self.registered_by,
            placeholder_phone: self.placeholder_phone,
            claimed_at: self.claimed_at,
            phone_disputed_at: self.phone_disputed_at,
        })
    }
}

/// Read the `backup_codes` column: a JSON array (legacy plaintext, or empty) or a JSON string
/// holding the encrypted array.
fn open_backup_codes(
    secrets: &SecretBox,
    user_id: Uuid,
    column: serde_json::Value,
) -> Result<Vec<String>> {
    match column {
        serde_json::Value::String(blob) => {
            let json = secrets
                .decrypt(&blob, &aad_backup_codes(user_id))
                .map_err(crypto_err)?;
            Ok(serde_json::from_str(&json).unwrap_or_default())
        }
        other => Ok(serde_json::from_value(other).unwrap_or_default()),
    }
}

fn status_to_str(s: UserStatus) -> &'static str {
    match s {
        UserStatus::Active => "active",
        UserStatus::Suspended => "suspended",
        UserStatus::Deleted => "deleted",
        UserStatus::Merged => "merged",
    }
}
pub(crate) fn str_to_status(s: &str) -> UserStatus {
    match s {
        "suspended" => UserStatus::Suspended,
        "deleted" => UserStatus::Deleted,
        "merged" => UserStatus::Merged,
        _ => UserStatus::Active,
    }
}
/// What a guarded console write did (see [`UserStore::change_console_role`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedWrite {
    Written,
    /// The account is the last active Owner; nothing was written.
    LastOwner,
    NotFound,
    /// The account cannot hold a console role (the reason is the sentence the console shows);
    /// nothing was written. Only [`UserStore::change_console_role`] answers this.
    NotEligible(&'static str),
}

/// Why an account cannot hold a console role, or `None`: only an active, verified, adult account
/// with a real address, not waiting to be erased and not managed by an organization may join the
/// console team. Demoting to `user` is never refused, so callers ask only for a promotion.
pub fn console_role_ineligibility(
    email: &str,
    status: UserStatus,
    email_verified: bool,
    is_minor: bool,
    erasure_pending: bool,
    managed_by_org: bool,
) -> Option<&'static str> {
    if status != UserStatus::Active {
        return Some("The account is not active");
    }
    if email.ends_with("@treato.local") {
        return Some("The account has no email address, only a phone number");
    }
    if !email_verified {
        return Some("The account's email address is not verified");
    }
    if is_minor {
        return Some("The account belongs to a minor");
    }
    if erasure_pending {
        return Some("The account is waiting to be erased");
    }
    if managed_by_org {
        return Some("The account is managed by an organization");
    }
    None
}

/// Result of [`UserStore::change_console_role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleChange {
    pub outcome: GuardedWrite,
    /// The role before the change; `None` when the account does not exist.
    pub from: Option<UserRole>,
}

/// The advisory-lock key every write that can remove an active Owner takes first.
const CONSOLE_OWNERS_LOCK: &str = "console_owners";

async fn lock_console_owners(conn: &mut PgConnection) -> std::result::Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(CONSOLE_OWNERS_LOCK)
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

async fn lock_user_row(
    conn: &mut PgConnection,
    id: Uuid,
) -> std::result::Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT role, status FROM users WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
}

/// Active Owners other than `except`, as this transaction sees them (its own earlier writes
/// included).
async fn other_active_owners(
    conn: &mut PgConnection,
    except: Uuid,
) -> std::result::Result<i64, sqlx::Error> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND status = 'active' AND id <> $1",
    )
    .bind(except)
    .fetch_one(&mut *conn)
    .await?;
    Ok(n)
}

/// The stored strings of the four console roles, as the SQL list `role IN (...)` takes them.
const CONSOLE_ROLES_SQL: &str = "'read_only', 'support', 'admin', 'super_admin'";
fn role_to_str(r: UserRole) -> &'static str {
    match r {
        UserRole::Admin => "admin",
        UserRole::SuperAdmin => "super_admin",
        UserRole::ReadOnly => "read_only",
        UserRole::Support => "support",
        UserRole::User => "user",
    }
}
fn str_to_role(s: &str) -> UserRole {
    match s {
        "admin" => UserRole::Admin,
        "super_admin" => UserRole::SuperAdmin,
        "read_only" => UserRole::ReadOnly,
        "support" => UserRole::Support,
        _ => UserRole::User,
    }
}
pub(crate) fn normalize_phone(phone: &str) -> String {
    let cleaned: String = phone
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '+')
        .collect();
    if cleaned.starts_with('+') {
        cleaned
    } else {
        format!("+{}", cleaned)
    }
}

#[cfg(test)]
mod role_string_tests {
    use super::*;

    /// The `str_to_role` the deployed build has (pasted from `2e27965`, before the console roles).
    /// The rollback guarantee rests on it: a build that does not know `read_only` or `support`
    /// reads them as an ordinary user, which fails closed. A test against the live function
    /// would prove nothing once it learns the new strings.
    fn deployed_str_to_role(s: &str) -> UserRole {
        match s {
            "admin" => UserRole::Admin,
            "super_admin" => UserRole::SuperAdmin,
            _ => UserRole::User,
        }
    }

    #[test]
    fn stats_count_every_console_role() {
        // `stats().admins` counts `role IN (CONSOLE_ROLES_SQL)`: the list must hold exactly the
        // stored strings of the roles that have a console role, and no other.
        let listed: Vec<&str> = CONSOLE_ROLES_SQL
            .split(',')
            .map(|s| s.trim().trim_matches('\''))
            .collect();
        for role in [
            UserRole::User,
            UserRole::ReadOnly,
            UserRole::Support,
            UserRole::Admin,
            UserRole::SuperAdmin,
        ] {
            let mut u = treato_common::User::new("a@example.invalid".to_string(), String::new());
            u.role = role;
            assert_eq!(
                listed.contains(&role_to_str(role)),
                u.console_role().is_some(),
                "{role:?}"
            );
        }
        assert_eq!(listed.len(), 4);
    }

    #[test]
    fn the_deployed_str_to_role_reads_the_new_strings_as_user() {
        for role in [UserRole::ReadOnly, UserRole::Support] {
            assert_eq!(deployed_str_to_role(role_to_str(role)), UserRole::User);
        }
        // The three old strings round-trip through the deployed reader.
        for role in [UserRole::User, UserRole::Admin, UserRole::SuperAdmin] {
            assert_eq!(deployed_str_to_role(role_to_str(role)), role);
        }
        // The live reader round-trips all five.
        for role in [
            UserRole::User,
            UserRole::ReadOnly,
            UserRole::Support,
            UserRole::Admin,
            UserRole::SuperAdmin,
        ] {
            assert_eq!(str_to_role(role_to_str(role)), role);
        }
        // The Owner keeps its stored string.
        assert_eq!(role_to_str(UserRole::SuperAdmin), "super_admin");
    }
}
