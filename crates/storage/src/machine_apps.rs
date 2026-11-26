//! Machine apps and their credentials (Wave 4 item 3, commit M1; migration 081).
//!
//! An app belongs to one organization and trades a credential for a short-lived JWT. Credentials
//! hold only the SHA-256 digest of the secret and a four-character hint. At most two live
//! credentials per app (so a secret can rotate without downtime) and ten enabled apps per
//! organization are enforced inside transactions that lock the app row or take the
//! per-organization advisory lock.

use chrono::{DateTime, Utc};
use lullaby_common::Error;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Enabled machine apps an organization may hold.
pub const MAX_APPS_PER_ORG: i64 = 10;
/// Live credentials one app may hold.
pub const MAX_LIVE_CREDENTIALS_PER_APP: i64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct MachineApp {
    pub client_id: String,
    pub organization_id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub disabled_at: Option<DateTime<Utc>>,
}

/// A credential without its digest.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct MachineCredential {
    pub id: String,
    pub client_id: String,
    pub hint: String,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// What the token endpoint reads: the credential row with its digest, the app and the status of
/// the organization, found by credential id **and** client id.
#[derive(Clone, sqlx::FromRow)]
pub struct CredentialForToken {
    pub credential_id: String,
    pub client_id: String,
    pub secret_hash: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub app_name: String,
    pub app_scopes: Vec<String>,
    pub app_disabled_at: Option<DateTime<Utc>>,
    pub organization_id: Uuid,
    /// `organizations.status` (`active`, `suspended`, `archived`).
    pub organization_status: String,
}

impl std::fmt::Debug for CredentialForToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialForToken")
            .field("credential_id", &self.credential_id)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl CredentialForToken {
    /// Usable now: credential live and unexpired, app enabled, organization active.
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none()
            && self.expires_at > now
            && self.app_disabled_at.is_none()
            && self.organization_status == "active"
    }
}

/// What the developer middleware reads about the app behind a token: its scopes, whether it is
/// enabled, and its organization with that organization's status.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AppForDeveloper {
    pub client_id: String,
    pub organization_id: Uuid,
    pub scopes: Vec<String>,
    pub disabled_at: Option<DateTime<Utc>>,
    /// `organizations.status` (`active`, `suspended`, `archived`).
    pub organization_status: String,
}

impl AppForDeveloper {
    /// Usable now: enabled and its organization active.
    pub fn is_usable(&self) -> bool {
        self.disabled_at.is_none() && self.organization_status == "active"
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CreateAppError {
    #[error("the organization already holds the most machine apps")]
    LimitReached,
    #[error("unregistered scopes")]
    UnknownScopes(Vec<String>),
    #[error("no such organization")]
    OrganizationNotFound,
    #[error("client id already in use")]
    Duplicate,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateAppError {
    #[error("no such app in that organization")]
    NotFound,
    /// Enabling an app would put the organization over its limit.
    #[error("the organization already holds the most machine apps")]
    LimitReached,
    #[error("unregistered scopes")]
    UnknownScopes(Vec<String>),
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, thiserror::Error)]
pub enum AddCredentialError {
    #[error("no such app in that organization")]
    AppNotFound,
    #[error("the app is disabled")]
    AppDisabled,
    #[error("the app already holds two live credentials")]
    LimitReached,
    #[error("id already in use")]
    Duplicate,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// What `create_app` stores.
pub struct NewMachineApp<'a> {
    pub client_id: &'a str,
    pub organization_id: Uuid,
    pub name: &'a str,
    pub scopes: &'a [String],
    pub created_by: Uuid,
}

/// What `add_credential` stores.
pub struct NewMachineCredential<'a> {
    pub id: &'a str,
    pub secret_hash: [u8; 32],
    pub hint: &'a str,
    pub created_by: Uuid,
    pub expires_at: DateTime<Utc>,
}

const APP_COLUMNS: &str = "client_id, organization_id, name, scopes, created_by, created_at, \
                           disabled_at";
const CRED_COLUMNS: &str = "id, client_id, hint, created_by, created_at, expires_at, \
                            last_used_at, revoked_at";

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

async fn lock_org(conn: &mut PgConnection, organization_id: Uuid) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("org_credentials:{organization_id}"))
        .execute(conn)
        .await
        .map_err(storage("lock an organization's credentials"))?;
    Ok(())
}

/// Revoke every token an app has been issued (`tokens.client_id` is the app's `m2m_` id), in the
/// caller's transaction: a disabled app's tokens stop being active at `/introspect` and in any
/// check of the token record at once, not at their expiry. Revoking one credential does the same
/// (a token row carries no credential id, so it cannot tell which tokens that credential minted):
/// the app asks again with the credential it still has.
async fn revoke_tokens_in(conn: &mut PgConnection, client_id: &str) -> Result<(), Error> {
    sqlx::query("UPDATE tokens SET revoked = TRUE WHERE client_id = $1 AND revoked = FALSE")
        .bind(client_id)
        .execute(conn)
        .await
        .map_err(storage("revoke the tokens of a machine app"))?;
    Ok(())
}

/// Whether an app may still hold a token: it is enabled and its organization is active.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AppStanding {
    pub organization_id: Uuid,
    pub disabled_at: Option<DateTime<Utc>>,
    /// `organizations.status` (`active`, `suspended`, `archived`).
    pub organization_status: String,
}

impl AppStanding {
    pub fn is_in_good_standing(&self) -> bool {
        self.disabled_at.is_none() && self.organization_status == "active"
    }
}

async fn enabled_apps(conn: &mut PgConnection, organization_id: Uuid) -> Result<i64, Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM machine_apps WHERE organization_id = $1 AND disabled_at IS NULL",
    )
    .bind(organization_id)
    .fetch_one(conn)
    .await
    .map_err(storage("count machine apps"))
}

pub struct MachineAppStore {
    pool: PgPool,
}

impl MachineAppStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create an app. Refused with `LimitReached` at ten enabled apps, `UnknownScopes` for a
    /// scope not in the registry or retired, `OrganizationNotFound` for an unknown organization.
    pub async fn create_app(&self, new: NewMachineApp<'_>) -> Result<MachineApp, CreateAppError> {
        let ctx = storage("create a machine app");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        lock_org(&mut tx, new.organization_id).await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1)")
                .bind(new.organization_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(&ctx)?;
        if !exists {
            return Err(CreateAppError::OrganizationNotFound);
        }
        let active = crate::developer_scopes::active_among(&mut *tx, new.scopes).await?;
        let unknown = crate::developer_scopes::unregistered(new.scopes, &active);
        if !unknown.is_empty() {
            return Err(CreateAppError::UnknownScopes(unknown));
        }
        if enabled_apps(&mut tx, new.organization_id).await? >= MAX_APPS_PER_ORG {
            return Err(CreateAppError::LimitReached);
        }
        let inserted = sqlx::query_as(&format!(
            "INSERT INTO machine_apps (client_id, organization_id, name, scopes, created_by) \
             VALUES ($1, $2, $3, $4, $5) RETURNING {APP_COLUMNS}"
        ))
        .bind(new.client_id)
        .bind(new.organization_id)
        .bind(new.name)
        .bind(new.scopes)
        .bind(new.created_by)
        .fetch_one(&mut *tx)
        .await;
        let app = match inserted {
            Ok(app) => app,
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
                return Err(CreateAppError::Duplicate)
            }
            Err(e) => return Err(CreateAppError::Storage(ctx(e))),
        };
        tx.commit().await.map_err(&ctx)?;
        Ok(app)
    }

    /// An app's own organization and whether it is enabled, by client id alone (the caller has a
    /// token record, not an organization). `None` for an unknown app.
    pub async fn standing(&self, client_id: &str) -> Result<Option<AppStanding>, Error> {
        sqlx::query_as(
            "SELECT a.organization_id, a.disabled_at, o.status AS organization_status \
             FROM machine_apps a JOIN organizations o ON o.id = a.organization_id \
             WHERE a.client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read the standing of a machine app"))
    }

    /// Enabled apps of an organization (a read, for a check before a create spends anything).
    pub async fn enabled_count(&self, organization_id: Uuid) -> Result<i64, Error> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(storage("count machine apps"))?;
        enabled_apps(&mut conn, organization_id).await
    }

    /// Live credentials of an app (not revoked, not expired).
    pub async fn live_credential_count(&self, client_id: &str) -> Result<i64, Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM machine_app_credentials \
             WHERE client_id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(client_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage("count machine credentials"))
    }

    /// Every app of an organization, newest first, disabled ones included.
    pub async fn list_apps(&self, organization_id: Uuid) -> Result<Vec<MachineApp>, Error> {
        sqlx::query_as(&format!(
            "SELECT {APP_COLUMNS} FROM machine_apps WHERE organization_id = $1 \
             ORDER BY created_at DESC, client_id"
        ))
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list machine apps"))
    }

    pub async fn get_app(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<Option<MachineApp>, Error> {
        sqlx::query_as(&format!(
            "SELECT {APP_COLUMNS} FROM machine_apps WHERE organization_id = $1 AND client_id = $2"
        ))
        .bind(organization_id)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a machine app"))
    }

    /// Change an app's name, scopes or enabled state. Disabling an enabled app revokes its
    /// credentials in the same transaction; enabling a disabled app counts against the
    /// organization's limit and does not bring back revoked credentials.
    pub async fn update_app(
        &self,
        organization_id: Uuid,
        client_id: &str,
        name: Option<&str>,
        scopes: Option<&[String]>,
        disabled: Option<bool>,
    ) -> Result<MachineApp, UpdateAppError> {
        let ctx = storage("update a machine app");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        lock_org(&mut tx, organization_id).await?;
        let current: Option<MachineApp> = sqlx::query_as(&format!(
            "SELECT {APP_COLUMNS} FROM machine_apps \
             WHERE organization_id = $1 AND client_id = $2 FOR UPDATE"
        ))
        .bind(organization_id)
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(&ctx)?;
        let Some(current) = current else {
            return Err(UpdateAppError::NotFound);
        };
        if let Some(scopes) = scopes {
            let active = crate::developer_scopes::active_among(&mut *tx, scopes).await?;
            let unknown = crate::developer_scopes::unregistered(scopes, &active);
            if !unknown.is_empty() {
                return Err(UpdateAppError::UnknownScopes(unknown));
            }
        }
        if disabled == Some(false)
            && current.disabled_at.is_some()
            && enabled_apps(&mut tx, organization_id).await? >= MAX_APPS_PER_ORG
        {
            return Err(UpdateAppError::LimitReached);
        }
        let app: MachineApp = sqlx::query_as(&format!(
            "UPDATE machine_apps SET name = COALESCE($3, name), scopes = COALESCE($4, scopes), \
                 disabled_at = CASE WHEN $5::boolean IS NULL THEN disabled_at \
                                    WHEN $5 THEN COALESCE(disabled_at, NOW()) ELSE NULL END \
             WHERE organization_id = $1 AND client_id = $2 RETURNING {APP_COLUMNS}"
        ))
        .bind(organization_id)
        .bind(client_id)
        .bind(name)
        .bind(scopes)
        .bind(disabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(&ctx)?;
        // Disabling takes the credentials and the tokens already minted with it, in the same
        // transaction.
        if disabled == Some(true) && current.disabled_at.is_none() {
            sqlx::query(
                "UPDATE machine_app_credentials SET revoked_at = NOW() \
                 WHERE client_id = $1 AND revoked_at IS NULL",
            )
            .bind(client_id)
            .execute(&mut *tx)
            .await
            .map_err(&ctx)?;
            revoke_tokens_in(&mut tx, client_id).await?;
        }
        tx.commit().await.map_err(&ctx)?;
        Ok(app)
    }

    /// Disable an app and revoke all its credentials, in one transaction. `false` for an
    /// unknown app. Disabling a disabled app is a no-op that still returns true.
    pub async fn disable_app(&self, organization_id: Uuid, client_id: &str) -> Result<bool, Error> {
        let ctx = storage("disable a machine app");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        let done = sqlx::query(
            "UPDATE machine_apps SET disabled_at = COALESCE(disabled_at, NOW()) \
             WHERE organization_id = $1 AND client_id = $2",
        )
        .bind(organization_id)
        .bind(client_id)
        .execute(&mut *tx)
        .await
        .map_err(&ctx)?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE machine_app_credentials SET revoked_at = NOW() \
             WHERE client_id = $1 AND revoked_at IS NULL",
        )
        .bind(client_id)
        .execute(&mut *tx)
        .await
        .map_err(&ctx)?;
        revoke_tokens_in(&mut tx, client_id).await?;
        tx.commit().await.map_err(&ctx)?;
        Ok(true)
    }

    /// Credentials of an app of an organization, newest first, revoked and expired included.
    pub async fn list_credentials(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<MachineCredential>, Error> {
        sqlx::query_as(&format!(
            "SELECT {} FROM machine_app_credentials c \
             JOIN machine_apps a ON a.client_id = c.client_id \
             WHERE a.organization_id = $1 AND c.client_id = $2 \
             ORDER BY c.created_at DESC, c.id",
            CRED_COLUMNS
                .split(", ")
                .map(|c| format!("c.{c}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .bind(organization_id)
        .bind(client_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list machine credentials"))
    }

    /// Add a credential to an enabled app, with the app row locked so that of several adders
    /// only two live credentials can exist.
    pub async fn add_credential(
        &self,
        organization_id: Uuid,
        client_id: &str,
        new: NewMachineCredential<'_>,
    ) -> Result<MachineCredential, AddCredentialError> {
        let ctx = storage("add a machine credential");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        let app: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
            "SELECT disabled_at FROM machine_apps \
             WHERE organization_id = $1 AND client_id = $2 FOR UPDATE",
        )
        .bind(organization_id)
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(&ctx)?;
        match app {
            None => return Err(AddCredentialError::AppNotFound),
            Some((Some(_),)) => return Err(AddCredentialError::AppDisabled),
            Some((None,)) => {}
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM machine_app_credentials \
             WHERE client_id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(client_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(&ctx)?;
        if live >= MAX_LIVE_CREDENTIALS_PER_APP {
            return Err(AddCredentialError::LimitReached);
        }
        let inserted = sqlx::query_as(&format!(
            "INSERT INTO machine_app_credentials (id, client_id, secret_hash, hint, created_by, \
                 expires_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING {CRED_COLUMNS}"
        ))
        .bind(new.id)
        .bind(client_id)
        .bind(&new.secret_hash[..])
        .bind(new.hint)
        .bind(new.created_by)
        .bind(new.expires_at)
        .fetch_one(&mut *tx)
        .await;
        let credential = match inserted {
            Ok(c) => c,
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
                return Err(AddCredentialError::Duplicate)
            }
            Err(e) => return Err(AddCredentialError::Storage(ctx(e))),
        };
        tx.commit().await.map_err(&ctx)?;
        Ok(credential)
    }

    /// Revoke one credential of an app of an organization. True when this call revoked it. Every
    /// live token of the app is revoked with it, in the same transaction: a token row does not
    /// say which credential minted it, and a leaked secret must stop working at once, not at the
    /// token's expiry. The app's other credentials mint new tokens as before. A call that
    /// revokes nothing (already revoked, unknown) touches no token.
    pub async fn revoke_credential(
        &self,
        organization_id: Uuid,
        client_id: &str,
        credential_id: &str,
    ) -> Result<bool, Error> {
        let ctx = storage("revoke a machine credential");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        let done = sqlx::query(
            "UPDATE machine_app_credentials c SET revoked_at = NOW() FROM machine_apps a \
             WHERE a.client_id = c.client_id AND a.organization_id = $1 AND c.client_id = $2 \
             AND c.id = $3 AND c.revoked_at IS NULL",
        )
        .bind(organization_id)
        .bind(client_id)
        .bind(credential_id)
        .execute(&mut *tx)
        .await
        .map_err(&ctx)?;
        let revoked = done.rows_affected() > 0;
        if revoked {
            revoke_tokens_in(&mut tx, client_id).await?;
        }
        tx.commit().await.map_err(&ctx)?;
        Ok(revoked)
    }

    /// The credential `credential_id` of the app `client_id`, with its digest, the app and the
    /// status of its organization. Both ids must match: a credential of another app is not
    /// found. `None` for an unknown pair.
    pub async fn credential_for_token(
        &self,
        credential_id: &str,
        client_id: &str,
    ) -> Result<Option<CredentialForToken>, Error> {
        sqlx::query_as(
            "SELECT c.id AS credential_id, c.client_id, c.secret_hash, c.expires_at, \
                    c.revoked_at, a.name AS app_name, a.scopes AS app_scopes, \
                    a.disabled_at AS app_disabled_at, a.organization_id, \
                    o.status AS organization_status \
             FROM machine_app_credentials c \
             JOIN machine_apps a ON a.client_id = c.client_id \
             JOIN organizations o ON o.id = a.organization_id \
             WHERE c.id = $1 AND c.client_id = $2",
        )
        .bind(credential_id)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("look up a machine credential"))
    }

    /// The app `client_id` with its organization's status, for the developer middleware. `None`
    /// for an unknown id.
    pub async fn app_for_developer(
        &self,
        client_id: &str,
    ) -> Result<Option<AppForDeveloper>, Error> {
        sqlx::query_as(
            "SELECT a.client_id, a.organization_id, a.scopes, a.disabled_at, \
                    o.status AS organization_status \
             FROM machine_apps a JOIN organizations o ON o.id = a.organization_id \
             WHERE a.client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a machine app for a developer call"))
    }

    /// Record a use, at most once a minute per credential. True when this call wrote.
    pub async fn touch_credential(&self, credential_id: &str) -> Result<bool, Error> {
        let done = sqlx::query(
            "UPDATE machine_app_credentials SET last_used_at = NOW() WHERE id = $1 \
             AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '1 minute')",
        )
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(storage("record a machine credential use"))?;
        Ok(done.rows_affected() > 0)
    }
}

/// Disable every enabled app of an organization and revoke all their credentials, in the
/// caller's transaction (archiving an organization). Returns the apps disabled.
pub async fn disable_all_for_org_in(
    conn: &mut PgConnection,
    organization_id: Uuid,
) -> Result<u64, Error> {
    let ctx = storage("disable the machine apps of an organization");
    let done = sqlx::query(
        "UPDATE machine_apps SET disabled_at = NOW() \
         WHERE organization_id = $1 AND disabled_at IS NULL",
    )
    .bind(organization_id)
    .execute(&mut *conn)
    .await
    .map_err(&ctx)?;
    sqlx::query(
        "UPDATE machine_app_credentials SET revoked_at = NOW() \
         WHERE revoked_at IS NULL AND client_id IN \
             (SELECT client_id FROM machine_apps WHERE organization_id = $1)",
    )
    .bind(organization_id)
    .execute(&mut *conn)
    .await
    .map_err(&ctx)?;
    sqlx::query(
        "UPDATE tokens SET revoked = TRUE WHERE revoked = FALSE AND client_id IN \
             (SELECT client_id FROM machine_apps WHERE organization_id = $1)",
    )
    .bind(organization_id)
    .execute(conn)
    .await
    .map_err(&ctx)?;
    Ok(done.rows_affected())
}
