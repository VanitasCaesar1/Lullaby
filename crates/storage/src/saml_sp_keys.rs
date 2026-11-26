//! SAML service-provider keys in the database (enterprise SSO phase C, C1; migration 088).
//!
//! The store holds and returns the sealed private half as the string it was given: it never
//! opens it. `crates/storage` cannot depend on `treato-auth-core`, where the key is parsed, so
//! sealing and unsealing (with the trust rules: sealed, authenticated under the row's own
//! organization and id, certificate equal to the key's) live there (`saml_keys`). It refuses to
//! insert anything that is not a sealed `v1.` blob, so a master-key-less server can never write a
//! private key as plaintext through this store.
//!
//! Every change runs in one transaction that first takes `pg_advisory_xact_lock(hashtext(
//! 'saml_sp_keys'))`, bumps `saml_sp_key_epoch` and ends with
//! `pg_notify('saml_sp_keys_changed', <epoch>)`, which Postgres delivers when the transaction
//! commits (the signing keys' scheme, `signing_keys.rs`). A change that touches no row bumps and
//! notifies nothing.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use std::time::Duration;
use treato_common::{Error, Result, SecretBox};
use uuid::Uuid;

/// The channel every change notifies on.
pub const NOTIFY_CHANNEL: &str = "saml_sp_keys_changed";

/// How long a retired key still decrypts before its private half is wiped (design C.6).
pub const RETIRED_KEEP: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Lifecycle of an SP key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpKeyStatus {
    /// Signs, decrypts, is published.
    Active,
    /// Published and decrypts; does not sign yet.
    Next,
    /// Decrypts only, until `wipe_after`.
    Retired,
    /// Private half wiped.
    Revoked,
}

impl SpKeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Next => "next",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "next" => Some(Self::Next),
            "retired" => Some(Self::Retired),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// One `saml_sp_keys` row.
#[derive(Clone, PartialEq)]
pub struct SpKeyRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    /// `None` for a status the database holds that this build does not know (never trusted).
    pub status: Option<SpKeyStatus>,
    /// The `v1.` blob, or whatever the column holds: the loader checks it. `None` once wiped.
    pub private_sealed: Option<String>,
    pub certificate_pem: String,
    pub cert_sha256: String,
    pub not_after: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    pub wipe_after: Option<DateTime<Utc>>,
    pub wiped_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for SpKeyRow {
    /// Never prints the sealed column.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpKeyRow")
            .field("id", &self.id)
            .field("organization_id", &self.organization_id)
            .field("status", &self.status)
            .field("has_private_sealed", &self.private_sealed.is_some())
            .finish_non_exhaustive()
    }
}

/// A key to store. `id` is chosen by the caller because the sealed blob's associated data names
/// it (`secrets::aad_saml_sp_key`).
#[derive(Clone)]
pub struct NewSpKey {
    pub id: Uuid,
    /// A `v1.` SecretBox blob; never a PEM.
    pub private_sealed: String,
    pub certificate_pem: String,
    /// Lower-case hex SHA-256 of the certificate's DER.
    pub cert_sha256: String,
    pub not_after: DateTime<Utc>,
}

impl std::fmt::Debug for NewSpKey {
    /// Never prints the sealed value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSpKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl NewSpKey {
    fn check(&self) -> Result<()> {
        if SecretBox::is_encrypted(&self.private_sealed) {
            Ok(())
        } else {
            Err(Error::Validation(
                "an SP key is stored only as a sealed blob".to_string(),
            ))
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InsertError {
    /// The organization already has a key in this status (the partial unique indexes allow one).
    #[error("the organization already has a key in this status")]
    StatusTaken,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    /// The organization has no `active` key to rotate away from.
    #[error("the organization has no active SP key")]
    NoActiveKey,
    /// A `next` key is already published.
    #[error("a next key already exists")]
    NextExists,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, thiserror::Error)]
pub enum PromoteError {
    /// There is no `next` key to promote.
    #[error("there is no next key")]
    NoNext,
    /// A `retired` key is still unwiped: a second promote would need a second retired key.
    #[error("a retired key is still held")]
    RetiredPending,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// What [`SamlSpKeyStore::promote`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Promoted {
    /// The `next` key that is now `active`.
    pub activated: Uuid,
    /// The key that was `active` and is now `retired`.
    pub retired: Uuid,
    /// When the retired key's private half is wiped.
    pub wipe_after: DateTime<Utc>,
}

type Row = (
    Uuid,
    Uuid,
    String,
    Option<String>,
    String,
    String,
    DateTime<Utc>,
    Option<Uuid>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
);

const COLUMNS: &str = "id, organization_id, status, private_sealed, certificate_pem, cert_sha256, \
                       not_after, created_by, created_at, activated_at, retired_at, wipe_after, \
                       wiped_at";

fn row_of(row: Row) -> SpKeyRow {
    let (
        id,
        organization_id,
        status,
        private_sealed,
        certificate_pem,
        cert_sha256,
        not_after,
        created_by,
        created_at,
        activated_at,
        retired_at,
        wipe_after,
        wiped_at,
    ) = row;
    SpKeyRow {
        id,
        organization_id,
        status: SpKeyStatus::parse(&status),
        private_sealed,
        certificate_pem,
        cert_sha256,
        not_after,
        created_by,
        created_at,
        activated_at,
        retired_at,
        wipe_after,
        wiped_at,
    }
}

fn storage_err(what: &str) -> impl FnOnce(sqlx::Error) -> Error + '_ {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

pub struct SamlSpKeyStore {
    pool: PgPool,
}

impl SamlSpKeyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Every row of one organization: `active` first, then `next`, `retired`, the rest, oldest
    /// first.
    pub async fn list_for_org(&self, organization_id: Uuid) -> Result<Vec<SpKeyRow>> {
        let rows: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM saml_sp_keys WHERE organization_id = $1 \
              ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'next' THEN 1 \
                                   WHEN 'retired' THEN 2 ELSE 3 END, created_at, id"
        ))
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("list the SP keys"))?;
        Ok(rows.into_iter().map(row_of).collect())
    }

    /// Number of rows of one organization, whatever their status.
    pub async fn count_for_org(&self, organization_id: Uuid) -> Result<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM saml_sp_keys WHERE organization_id = $1")
            .bind(organization_id)
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("count the SP keys"))
    }

    /// The change counter every write bumps.
    pub async fn epoch(&self) -> Result<i64> {
        sqlx::query_scalar("SELECT epoch FROM saml_sp_key_epoch WHERE id")
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("read the SP key epoch"))
    }

    /// Insert `key` as the organization's `active` key when it has none. `true` when this call
    /// inserted it, `false` when an `active` row already existed: safe under any number of
    /// concurrent callers (the first save of a SAML connection, `prepare`).
    pub async fn insert_active_if_none(
        &self,
        organization_id: Uuid,
        key: &NewSpKey,
        created_by: Option<Uuid>,
    ) -> Result<bool> {
        key.check()?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the SP key insert"))?;
        lock(&mut tx).await?;
        let done = sqlx::query(
            "INSERT INTO saml_sp_keys (id, organization_id, status, private_sealed, \
                                       certificate_pem, cert_sha256, not_after, created_by, \
                                       activated_at) \
             VALUES ($1, $2, 'active', $3, $4, $5, $6, $7, NOW()) \
             ON CONFLICT (organization_id) WHERE status = 'active' DO NOTHING",
        )
        .bind(key.id)
        .bind(organization_id)
        .bind(&key.private_sealed)
        .bind(&key.certificate_pem)
        .bind(&key.cert_sha256)
        .bind(key.not_after)
        .bind(created_by)
        .execute(&mut *tx)
        .await
        .map_err(storage_err("insert the SP key"))?;
        let inserted = done.rows_affected() > 0;
        if inserted {
            bump_and_notify(&mut tx).await?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit the SP key insert"))?;
        Ok(inserted)
    }

    /// Insert `key` with any non-revoked status. A status the organization already has a row in
    /// is refused by the partial unique index (`StatusTaken`). The rotation commit (C9) builds
    /// its own transitions; this is the general insert the tests of encryption and rotation use
    /// to put a `next` or a `retired` row in place.
    pub async fn insert(
        &self,
        organization_id: Uuid,
        status: SpKeyStatus,
        key: &NewSpKey,
        created_by: Option<Uuid>,
    ) -> std::result::Result<(), InsertError> {
        key.check()?;
        let keep = i64::try_from(RETIRED_KEEP.as_secs()).unwrap_or(i64::MAX);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the SP key insert"))?;
        lock(&mut tx).await?;
        let result = sqlx::query(
            "INSERT INTO saml_sp_keys (id, organization_id, status, private_sealed, \
                                       certificate_pem, cert_sha256, not_after, created_by, \
                                       activated_at, retired_at, wipe_after) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
                     CASE WHEN $3 IN ('active', 'retired') THEN NOW() END, \
                     CASE WHEN $3 = 'retired' THEN NOW() END, \
                     CASE WHEN $3 = 'retired' THEN NOW() + make_interval(secs => $9) END)",
        )
        .bind(key.id)
        .bind(organization_id)
        .bind(status.as_str())
        .bind(&key.private_sealed)
        .bind(&key.certificate_pem)
        .bind(&key.cert_sha256)
        .bind(key.not_after)
        .bind(created_by)
        .bind(keep as f64)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                return Err(InsertError::StatusTaken)
            }
            Err(e) => return Err(storage_err("insert the SP key")(e).into()),
        }
        bump_and_notify(&mut tx).await?;
        tx.commit()
            .await
            .map_err(storage_err("commit the SP key insert"))?;
        Ok(())
    }

    /// Publish `key` as the organization's `next` key, on the caller's transaction (an owner's
    /// anchored proof is spent on it). One at a time: a second is `NextExists`; with no `active`
    /// key there is nothing to rotate away from.
    pub async fn rotate_in(
        conn: &mut PgConnection,
        organization_id: Uuid,
        key: &NewSpKey,
        created_by: Option<Uuid>,
    ) -> std::result::Result<(), RotateError> {
        key.check()?;
        lock(conn).await?;
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM saml_sp_keys \
                             WHERE organization_id = $1 AND status = 'active')",
        )
        .bind(organization_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("read the SP keys"))?;
        if !active {
            return Err(RotateError::NoActiveKey);
        }
        let next: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM saml_sp_keys \
                             WHERE organization_id = $1 AND status = 'next')",
        )
        .bind(organization_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("read the SP keys"))?;
        if next {
            return Err(RotateError::NextExists);
        }
        sqlx::query(
            "INSERT INTO saml_sp_keys (id, organization_id, status, private_sealed, \
                                       certificate_pem, cert_sha256, not_after, created_by) \
             VALUES ($1, $2, 'next', $3, $4, $5, $6, $7)",
        )
        .bind(key.id)
        .bind(organization_id)
        .bind(&key.private_sealed)
        .bind(&key.certificate_pem)
        .bind(&key.cert_sha256)
        .bind(key.not_after)
        .bind(created_by)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("insert the next SP key"))?;
        bump_and_notify(conn).await?;
        Ok(())
    }

    /// Make the `next` key `active` and the old `active` key `retired` for [`RETIRED_KEEP`], on
    /// the caller's transaction. `RetiredPending` while an unwiped `retired` key exists.
    pub async fn promote_in(
        conn: &mut PgConnection,
        organization_id: Uuid,
    ) -> std::result::Result<Promoted, PromoteError> {
        let keep = i64::try_from(RETIRED_KEEP.as_secs()).unwrap_or(i64::MAX) as f64;
        lock(conn).await?;
        let retired_held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM saml_sp_keys \
                             WHERE organization_id = $1 AND status = 'retired')",
        )
        .bind(organization_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("read the SP keys"))?;
        if retired_held {
            return Err(PromoteError::RetiredPending);
        }
        let next: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM saml_sp_keys WHERE organization_id = $1 AND status = 'next' FOR UPDATE",
        )
        .bind(organization_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("read the next SP key"))?;
        let Some(next) = next else {
            return Err(PromoteError::NoNext);
        };
        let retired: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
            "UPDATE saml_sp_keys SET status = 'retired', retired_at = NOW(), \
                    wipe_after = NOW() + make_interval(secs => $2) \
              WHERE organization_id = $1 AND status = 'active' RETURNING id, wipe_after",
        )
        .bind(organization_id)
        .bind(keep)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("retire the active SP key"))?;
        let Some((retired, wipe_after)) = retired else {
            // A `next` with no `active` to replace is not a rotation; the caller rolls back.
            return Err(PromoteError::NoNext);
        };
        sqlx::query(
            "UPDATE saml_sp_keys SET status = 'active', activated_at = NOW() WHERE id = $1",
        )
        .bind(next)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("activate the next SP key"))?;
        bump_and_notify(conn).await?;
        Ok(Promoted {
            activated: next,
            retired,
            wipe_after,
        })
    }

    /// Wipe an unpromoted `next` key, on the caller's transaction. `true` when there was one.
    pub async fn cancel_next_in(conn: &mut PgConnection, organization_id: Uuid) -> Result<bool> {
        lock(conn).await?;
        let done = sqlx::query(
            "UPDATE saml_sp_keys SET status = 'revoked', private_sealed = NULL, wiped_at = NOW() \
              WHERE organization_id = $1 AND status = 'next'",
        )
        .bind(organization_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("wipe the next SP key"))?;
        let changed = done.rows_affected() > 0;
        if changed {
            bump_and_notify(conn).await?;
        }
        Ok(changed)
    }

    /// Wipe **every** unrevoked key of the organization (`active`, `next`, `retired`) and create
    /// `replacement` as the new `active` key, on the caller's transaction: nothing decrypts or
    /// signs with an old key afterwards, and there is never a moment with no key. Returns how
    /// many keys were wiped.
    pub async fn revoke_all_and_replace_in(
        conn: &mut PgConnection,
        organization_id: Uuid,
        replacement: &NewSpKey,
        created_by: Option<Uuid>,
    ) -> Result<u64> {
        replacement.check()?;
        lock(conn).await?;
        let wiped = sqlx::query(
            "UPDATE saml_sp_keys SET status = 'revoked', private_sealed = NULL, wiped_at = NOW() \
              WHERE organization_id = $1 AND status <> 'revoked'",
        )
        .bind(organization_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("wipe the SP keys"))?
        .rows_affected();
        sqlx::query(
            "INSERT INTO saml_sp_keys (id, organization_id, status, private_sealed, \
                                       certificate_pem, cert_sha256, not_after, created_by, \
                                       activated_at) \
             VALUES ($1, $2, 'active', $3, $4, $5, $6, $7, NOW())",
        )
        .bind(replacement.id)
        .bind(organization_id)
        .bind(&replacement.private_sealed)
        .bind(&replacement.certificate_pem)
        .bind(&replacement.cert_sha256)
        .bind(replacement.not_after)
        .bind(created_by)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("insert the replacement SP key"))?;
        bump_and_notify(conn).await?;
        Ok(wiped)
    }

    /// Wipe the private half of every `retired` key whose `wipe_after` has passed, whatever its
    /// organization's connection looks like: `(organization_id, key id)` of each. Nothing changes,
    /// and nothing is bumped, when none is due. The daily wipe task calls this.
    pub async fn wipe_due(&self, now: DateTime<Utc>) -> Result<Vec<(Uuid, Uuid)>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the SP key wipe"))?;
        lock(&mut tx).await?;
        let wiped: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "UPDATE saml_sp_keys SET status = 'revoked', private_sealed = NULL, wiped_at = $1 \
              WHERE status = 'retired' AND wipe_after <= $1 \
          RETURNING organization_id, id",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_err("wipe the retired SP keys"))?;
        if !wiped.is_empty() {
            bump_and_notify(&mut tx).await?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit the SP key wipe"))?;
        Ok(wiped)
    }

    /// `(organization_id, key id)` of the retired keys past `wipe_after`, without changing them.
    pub async fn due_to_wipe(&self, now: DateTime<Utc>) -> Result<Vec<(Uuid, Uuid)>> {
        sqlx::query_as(
            "SELECT organization_id, id FROM saml_sp_keys \
              WHERE status = 'retired' AND wipe_after <= $1 ORDER BY wipe_after",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the SP keys due to wipe"))
    }
}

/// The transaction-level lock every state change takes first.
async fn lock(tx: &mut PgConnection) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('saml_sp_keys'))")
        .execute(&mut *tx)
        .await
        .map_err(storage_err("lock the SP keys"))?;
    Ok(())
}

/// Bump the epoch and send the notification, delivered when the transaction commits.
async fn bump_and_notify(tx: &mut PgConnection) -> Result<()> {
    let epoch: i64 = sqlx::query_scalar(
        "UPDATE saml_sp_key_epoch SET epoch = epoch + 1 WHERE id RETURNING epoch",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(storage_err("bump the SP key epoch"))?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(epoch.to_string())
        .execute(&mut *tx)
        .await
        .map_err(storage_err("notify the SP key change"))?;
    Ok(())
}

/// A dedicated connection subscribed to [`NOTIFY_CHANNEL`]. Needs a direct Postgres connection: a
/// transaction-pooling proxy cannot `LISTEN`.
pub struct ChangeListener {
    inner: sqlx::postgres::PgListener,
}

impl ChangeListener {
    /// Connect and subscribe. `database_url` is the same URL the pool uses.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let mut inner = sqlx::postgres::PgListener::connect(database_url)
            .await
            .map_err(storage_err("open the SP key listener"))?;
        inner
            .listen(NOTIFY_CHANNEL)
            .await
            .map_err(storage_err("listen for SP key changes"))?;
        Ok(Self { inner })
    }

    /// Wait for the next notification; its payload is the new epoch. An error means the
    /// connection is gone: reconnect.
    pub async fn recv(&mut self) -> Result<String> {
        let note = self
            .inner
            .recv()
            .await
            .map_err(storage_err("receive an SP key notification"))?;
        Ok(note.payload().to_string())
    }
}
