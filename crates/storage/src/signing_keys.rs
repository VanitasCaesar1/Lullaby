//! Signing keys in the database (Wave 4 item 1, commit K1; migration 078).
//!
//! The store holds and returns the sealed private half as the string it was given: it never
//! opens it. `crates/storage` cannot depend on `treato-auth-core`, where the key is parsed, and
//! sealing and unsealing (with the trust rules: sealed, authenticated under the row's own `kid`,
//! derived `kid` equal to the row's) live there (`keys::RsaKeyPair::open_sealed`).
//!
//! Every change runs in one transaction that first takes `pg_advisory_xact_lock(hashtext(
//! 'signing_keys'))`, bumps `signing_key_epoch` and ends with
//! `pg_notify('signing_keys_changed', <epoch>)`, which Postgres delivers when the transaction
//! commits. Two instances never interleave and never deadlock on row locks.
//!
//! State changes (K3): [`SigningKeyStore::rotate`] publishes a `pending` key,
//! [`SigningKeyStore::promote_due`] makes a due one `active` and retires the old signer,
//! [`SigningKeyStore::expire_due`] wipes a `retired` key past its `verify_until`, and
//! [`SigningKeyStore::revoke`] wipes a key at once (optionally putting a replacement in its place).
//! Each does nothing, and bumps and notifies nothing, when it changes no row.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use treato_common::{Error, Result, SecretBox};

/// The channel every change notifies on.
pub const NOTIFY_CHANNEL: &str = "signing_keys_changed";

/// How long a new key is published before it signs (design D2: six verifier cache lifetimes).
pub const PENDING_DELAY: Duration = Duration::from_secs(30 * 60);

/// The longest reason a revoke records (the column's check).
pub const MAX_REVOKE_REASON_CHARS: usize = 500;

/// Lifecycle of a key (see the design's state diagram).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// Published in the JWKS, does not sign yet.
    Pending,
    /// The one key that signs.
    Active,
    /// Verifies until `verify_until`, does not sign.
    Retired,
    /// Private half wiped, not in the JWKS.
    Expired,
    /// Private half wiped, not in the JWKS, tokens refused.
    Revoked,
}

impl KeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "retired" => Some(Self::Retired),
            "expired" => Some(Self::Expired),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }

    /// The statuses whose public key is published and trusted for verification.
    pub fn is_published(self) -> bool {
        matches!(self, Self::Pending | Self::Active | Self::Retired)
    }
}

/// One `signing_keys` row.
#[derive(Clone, PartialEq)]
pub struct SigningKeyRow {
    pub kid: String,
    /// `None` for a status the database holds that this build does not know (never trusted).
    pub status: Option<KeyStatus>,
    /// The `v1.` blob, or whatever the column holds: the loader checks it. `None` once wiped.
    pub private_sealed: Option<String>,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<uuid::Uuid>,
    pub activate_at: Option<DateTime<Utc>>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    pub verify_until: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
}

impl std::fmt::Debug for SigningKeyRow {
    /// Never prints the sealed column.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyRow")
            .field("kid", &self.kid)
            .field("status", &self.status)
            .field("has_private_sealed", &self.private_sealed.is_some())
            .finish_non_exhaustive()
    }
}

/// A key to store: the `kid` and its sealed private half (a `v1.` blob; never a PEM).
#[derive(Clone)]
pub struct NewKey {
    pub kid: String,
    pub private_sealed: String,
}

impl std::fmt::Debug for NewKey {
    /// Never prints the sealed value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl NewKey {
    fn check(&self) -> Result<()> {
        if SecretBox::is_encrypted(&self.private_sealed) {
            Ok(())
        } else {
            Err(Error::Validation(
                "a signing key is stored only as a sealed blob".to_string(),
            ))
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    /// A `pending` key already exists: one rotation at a time.
    #[error("a rotation is already in progress")]
    InProgress,
    /// A row with this `kid` exists (whatever its status).
    #[error("a signing key with this id already exists")]
    KeyExists,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, thiserror::Error)]
pub enum RevokeError {
    #[error("no such signing key")]
    NotFound,
    /// Already `expired` or `revoked`: nothing left to revoke.
    #[error("the signing key is already expired or revoked")]
    NotRevocable,
    /// Revoking the `active` key without a replacement would leave no signer.
    #[error("revoking the active key needs a replacement")]
    LastActiveKey,
    /// `replace` was asked, no `pending` key exists and no replacement was supplied.
    #[error("no pending key and no replacement key to activate")]
    ReplacementMissing,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// What [`SigningKeyStore::promote_due`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Promoted {
    /// The `pending` key that is now `active`.
    pub activated: String,
    /// The key that was `active` and is now `retired`, if there was one.
    pub retired: Option<String>,
    /// When the retired key stops verifying.
    pub verify_until: Option<DateTime<Utc>>,
}

/// A revoke.
#[derive(Debug, Clone)]
pub struct RevokeRequest<'a> {
    pub kid: &'a str,
    /// At most [`MAX_REVOKE_REASON_CHARS`] characters.
    pub reason: &'a str,
    /// Revoking the `active` key: put the `pending` key in its place, or, with none, the
    /// `replacement`, in the same transaction.
    pub replace: bool,
    /// Used only when `replace` is set and no `pending` key exists.
    pub replacement: Option<&'a NewKey>,
    /// Who asked; recorded as `created_by` of an inserted replacement.
    pub actor: Option<uuid::Uuid>,
}

impl<'a> RevokeRequest<'a> {
    pub fn new(kid: &'a str, reason: &'a str) -> Self {
        Self {
            kid,
            reason,
            replace: false,
            replacement: None,
            actor: None,
        }
    }
}

/// What [`SigningKeyStore::revoke`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub revoked: String,
    /// The key that became `active` in its place (a promoted `pending` key or the inserted one).
    pub activated: Option<String>,
    /// `activated` was the supplied replacement, not a key that had been published.
    pub replacement_inserted: bool,
}

type Row = (
    String,
    String,
    Option<String>,
    DateTime<Utc>,
    Option<uuid::Uuid>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<String>,
);

const COLUMNS: &str = "kid, status, private_sealed, created_at, created_by, activate_at, \
                       activated_at, retired_at, verify_until, revoked_at, revoked_reason";

fn row_of(row: Row) -> SigningKeyRow {
    let (
        kid,
        status,
        private_sealed,
        created_at,
        created_by,
        activate_at,
        activated_at,
        retired_at,
        verify_until,
        revoked_at,
        revoked_reason,
    ) = row;
    SigningKeyRow {
        kid,
        status: KeyStatus::parse(&status),
        private_sealed,
        created_at,
        created_by,
        activate_at,
        activated_at,
        retired_at,
        verify_until,
        revoked_at,
        revoked_reason,
    }
}

fn storage_err(what: &str) -> impl FnOnce(sqlx::Error) -> Error + '_ {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

pub struct SigningKeyStore {
    pool: PgPool,
}

impl SigningKeyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Every row, the `active` one first, then `pending`, `retired`, the rest, oldest first.
    pub async fn list(&self) -> Result<Vec<SigningKeyRow>> {
        let rows: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM signing_keys \
              ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'pending' THEN 1 \
                                   WHEN 'retired' THEN 2 ELSE 3 END, created_at, kid"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("list the signing keys"))?;
        Ok(rows.into_iter().map(row_of).collect())
    }

    /// Number of rows, whatever their status.
    pub async fn count(&self) -> Result<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM signing_keys")
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("count the signing keys"))
    }

    /// The change counter every write bumps.
    pub async fn epoch(&self) -> Result<i64> {
        sqlx::query_scalar("SELECT epoch FROM signing_key_epoch WHERE id")
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("read the signing key epoch"))
    }

    /// Import the key the process booted with as the `active` key, only when the table is empty
    /// (the boot import). `true` when this call inserted it, `false` when another instance
    /// already had (or the table has rows): safe with several instances booting at once.
    pub async fn import_if_empty(&self, kid: &str, private_sealed: &str) -> Result<bool> {
        self.insert_active(kid, private_sealed, true).await
    }

    /// Insert a new `active` key when no `active` row exists (the loopback "no usable signer"
    /// path). `true` when inserted.
    pub async fn insert_active_if_none(&self, kid: &str, private_sealed: &str) -> Result<bool> {
        self.insert_active(kid, private_sealed, false).await
    }

    /// Publish a new key as `pending`; it signs from `activate_after` on (see
    /// [`PENDING_DELAY`]), once [`promote_due`](Self::promote_due) runs. One rotation at a time.
    pub async fn rotate(
        &self,
        key: &NewKey,
        created_by: Option<uuid::Uuid>,
        activate_after: Duration,
    ) -> std::result::Result<(), RotateError> {
        key.check()?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the signing key rotation"))?;
        lock(&mut tx).await?;
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM signing_keys WHERE status = 'pending')",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(storage_err("check for a pending signing key"))?;
        if pending {
            return Err(RotateError::InProgress);
        }
        let inserted = sqlx::query(
            "INSERT INTO signing_keys (kid, private_sealed, status, created_by, activate_at) \
             VALUES ($1, $2, 'pending', $3, NOW() + ($4::double precision * INTERVAL '1 second')) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&key.kid)
        .bind(&key.private_sealed)
        .bind(created_by)
        .bind(activate_after.as_secs_f64())
        .execute(&mut *tx)
        .await
        .map_err(storage_err("insert the pending signing key"))?
        .rows_affected()
            == 1;
        if !inserted {
            return Err(RotateError::KeyExists);
        }
        bump_and_notify(&mut tx).await?;
        tx.commit()
            .await
            .map_err(storage_err("commit the signing key rotation"))?;
        Ok(())
    }

    /// Make a due `pending` key `active` and retire the old signer for `retire_for` (design D3).
    /// With no due key nothing changes: that guard is what stops a second instance from retiring a
    /// key the first has just activated, since once the first commits there is no due row left.
    /// Only a `pending` row that is a sealed blob is promoted: a planted plaintext row never
    /// becomes the signer.
    pub async fn promote_due(&self, retire_for: Duration) -> Result<Option<Promoted>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the signing key promotion"))?;
        lock(&mut tx).await?;
        let due: Option<String> = sqlx::query_scalar(
            "SELECT kid FROM signing_keys \
              WHERE status = 'pending' AND activate_at <= NOW() \
                AND private_sealed IS NOT NULL AND starts_with(private_sealed, 'v1.') \
              ORDER BY activate_at, kid LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_err("look for a due signing key"))?;
        let Some(due) = due else {
            return Ok(None);
        };
        // Retire first: the partial unique index allows one `active` row.
        let retired: Option<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
            "UPDATE signing_keys SET status = 'retired', retired_at = NOW(), \
                    verify_until = NOW() + ($1::double precision * INTERVAL '1 second') \
              WHERE status = 'active' RETURNING kid, verify_until",
        )
        .bind(retire_for.as_secs_f64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_err("retire the active signing key"))?;
        sqlx::query(
            "UPDATE signing_keys SET status = 'active', activated_at = NOW() \
              WHERE kid = $1 AND status = 'pending'",
        )
        .bind(&due)
        .execute(&mut *tx)
        .await
        .map_err(storage_err("activate the pending signing key"))?;
        bump_and_notify(&mut tx).await?;
        tx.commit()
            .await
            .map_err(storage_err("commit the signing key promotion"))?;
        let (retired, verify_until) = match retired {
            Some((kid, until)) => (Some(kid), until),
            None => (None, None),
        };
        Ok(Some(Promoted {
            activated: due,
            retired,
            verify_until,
        }))
    }

    /// Expire the `retired` keys whose `verify_until` has passed (or was never set: only a
    /// rotation sets it, and the ring never trusts such a row) and wipe their private half.
    /// Returns their `kid`s.
    pub async fn expire_due(&self) -> Result<Vec<String>> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the signing key expiry"))?;
        lock(&mut tx).await?;
        let expired: Vec<String> = sqlx::query_scalar(
            "UPDATE signing_keys SET status = 'expired', private_sealed = NULL \
              WHERE status = 'retired' AND (verify_until IS NULL OR verify_until <= NOW()) \
              RETURNING kid",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_err("expire the retired signing keys"))?;
        if !expired.is_empty() {
            bump_and_notify(&mut tx).await?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit the signing key expiry"))?;
        Ok(expired)
    }

    /// Revoke a `pending`, `active` or `retired` key: its private half is wiped and it leaves the
    /// JWKS. Revoking the `active` key needs `replace`: the `pending` key (published, so verifiers
    /// know it) becomes `active`, or, with none, `replacement` is inserted as `active` at once (the
    /// emergency path). Without `replace` it is [`RevokeError::LastActiveKey`].
    pub async fn revoke(
        &self,
        request: &RevokeRequest<'_>,
    ) -> std::result::Result<Revoked, RevokeError> {
        if request.reason.chars().count() > MAX_REVOKE_REASON_CHARS {
            return Err(Error::Validation("the revoke reason is too long".to_string()).into());
        }
        if let Some(replacement) = request.replacement {
            replacement.check()?;
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the signing key revoke"))?;
        lock(&mut tx).await?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM signing_keys WHERE kid = $1")
                .bind(request.kid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage_err("read the signing key"))?;
        let Some(raw) = status else {
            return Err(RevokeError::NotFound);
        };
        let status = match KeyStatus::parse(&raw) {
            Some(s @ (KeyStatus::Pending | KeyStatus::Active | KeyStatus::Retired)) => s,
            _ => return Err(RevokeError::NotRevocable),
        };
        let is_active = status == KeyStatus::Active;
        if is_active && !request.replace {
            return Err(RevokeError::LastActiveKey);
        }
        let mut pending: Option<String> = None;
        if is_active {
            pending = sqlx::query_scalar(
                "SELECT kid FROM signing_keys WHERE status = 'pending' \
                    AND private_sealed IS NOT NULL AND starts_with(private_sealed, 'v1.')",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_err("look for the pending signing key"))?;
            if pending.is_none() && request.replacement.is_none() {
                return Err(RevokeError::ReplacementMissing);
            }
        }
        // Wipe first: the partial unique index allows one `active` row.
        sqlx::query(
            "UPDATE signing_keys SET status = 'revoked', private_sealed = NULL, \
                    revoked_at = NOW(), revoked_reason = $2 WHERE kid = $1",
        )
        .bind(request.kid)
        .bind(request.reason)
        .execute(&mut *tx)
        .await
        .map_err(storage_err("revoke the signing key"))?;
        let mut activated = None;
        let mut replacement_inserted = false;
        if is_active {
            if let Some(kid) = pending {
                sqlx::query(
                    "UPDATE signing_keys SET status = 'active', activated_at = NOW() \
                      WHERE kid = $1 AND status = 'pending'",
                )
                .bind(&kid)
                .execute(&mut *tx)
                .await
                .map_err(storage_err("activate the pending signing key"))?;
                activated = Some(kid);
            } else if let Some(replacement) = request.replacement {
                let inserted = sqlx::query(
                    "INSERT INTO signing_keys (kid, private_sealed, status, created_by, activated_at) \
                     VALUES ($1, $2, 'active', $3, NOW()) ON CONFLICT DO NOTHING",
                )
                .bind(&replacement.kid)
                .bind(&replacement.private_sealed)
                .bind(request.actor)
                .execute(&mut *tx)
                .await
                .map_err(storage_err("insert the replacement signing key"))?
                .rows_affected()
                    == 1;
                if !inserted {
                    // The transaction rolls back: the revoked key is not left without a signer.
                    return Err(Error::Validation(
                        "a signing key with the replacement's id already exists".to_string(),
                    )
                    .into());
                }
                activated = Some(replacement.kid.clone());
                replacement_inserted = true;
            }
        }
        bump_and_notify(&mut tx).await?;
        tx.commit()
            .await
            .map_err(storage_err("commit the signing key revoke"))?;
        Ok(Revoked {
            revoked: request.kid.to_string(),
            activated,
            replacement_inserted,
        })
    }

    async fn insert_active(
        &self,
        kid: &str,
        private_sealed: &str,
        empty_only: bool,
    ) -> Result<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the signing key import"))?;
        lock(&mut tx).await?;
        let guard = if empty_only {
            "NOT EXISTS (SELECT 1 FROM signing_keys)"
        } else {
            "NOT EXISTS (SELECT 1 FROM signing_keys WHERE status = 'active')"
        };
        let inserted = sqlx::query(&format!(
            "INSERT INTO signing_keys (kid, private_sealed, status, activated_at) \
             SELECT $1, $2, 'active', NOW() WHERE {guard} \
             ON CONFLICT DO NOTHING"
        ))
        .bind(kid)
        .bind(private_sealed)
        .execute(&mut *tx)
        .await
        .map_err(storage_err("insert the signing key"))?
        .rows_affected()
            == 1;
        if inserted {
            bump_and_notify(&mut tx).await?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit the signing key import"))?;
        Ok(inserted)
    }
}

/// The transaction-level lock every state change takes first.
async fn lock(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('signing_keys'))")
        .execute(&mut **tx)
        .await
        .map_err(storage_err("lock the signing keys"))?;
    Ok(())
}

/// Bump the epoch and send the notification, delivered when the transaction commits.
async fn bump_and_notify(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    let epoch: i64 = sqlx::query_scalar(
        "UPDATE signing_key_epoch SET epoch = epoch + 1 WHERE id RETURNING epoch",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(storage_err("bump the signing key epoch"))?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(epoch.to_string())
        .execute(&mut **tx)
        .await
        .map_err(storage_err("notify the signing key change"))?;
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
            .map_err(storage_err("open the signing key listener"))?;
        inner
            .listen(NOTIFY_CHANNEL)
            .await
            .map_err(storage_err("listen for signing key changes"))?;
        Ok(Self { inner })
    }

    /// Wait for the next notification; its payload is the new epoch. An error means the
    /// connection is gone: reconnect.
    pub async fn recv(&mut self) -> Result<String> {
        let note = self
            .inner
            .recv()
            .await
            .map_err(storage_err("receive a signing key notification"))?;
        Ok(note.payload().to_string())
    }
}
