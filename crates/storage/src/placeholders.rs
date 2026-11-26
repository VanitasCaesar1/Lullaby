//! Placeholder identities (migration 110, `docs/designs/placeholder-identities.md`).
//!
//! A clinic's desk registers a patient by phone; the backend asks for an id first and gets a
//! **placeholder**: a `users` row nobody can sign in to. Its number lives in
//! `users.placeholder_phone`, never in `users.phone` or `user_credentials`, so no existing lookup
//! (sign-in, reset, attach, recovery, `/identify`) finds it. Only this store reads that column.
//!
//! - A placeholder is a row with `registered_by` set; it is **unclaimed** while `claimed_at` is
//!   null and **claimable** while `placeholder_phone` is set and the row is active.
//! - [`PlaceholderStore::claim`] hands the number to the placeholder in one transaction when the
//!   person who proved it answered "Yes"; [`PlaceholderStore::decline`] and
//!   [`PlaceholderStore::collide`] take the number off it ("No", or a verified owner).
//! - Claim tickets (`identity_claim_tickets`) are stored hashed and consumed once, like the
//!   magic-link tokens of `one_time_tokens.rs`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use treato_common::email::generate_one_time_token;
use treato_common::factor::PhoneAttachment;
use treato_common::{Credential, CredentialType, Error, Result, User};
use uuid::Uuid;

use crate::users::{normalize_phone, UserStore};

/// SHA-256 hex of the text bind `$1`, computed by Postgres (as `one_time_tokens.rs` does).
const TOKEN_HASH_SQL: &str = "encode(sha256(convert_to($1, 'UTF8')), 'hex')";

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("{what}: {e}"))
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

/// The claimable placeholder holding a number. `Debug` hides the name.
#[derive(Clone)]
pub struct ClaimablePlaceholder {
    pub id: Uuid,
    /// What the desk typed as the given name; empty when it typed none. Shown only after a code.
    pub given_name: String,
}

/// What `create` writes. `Debug` hides the phone and the names.
#[derive(Clone)]
pub struct NewPlaceholder<'a> {
    pub id: Uuid,
    /// The number as `phone_input` gives it (`+` and digits); normalized again here.
    pub phone: &'a str,
    pub given_name: &'a str,
    pub family_name: Option<&'a str>,
    pub clinic_id: Uuid,
    /// The machine client that asked.
    pub client_id: &'a str,
}

/// The outcome of [`PlaceholderStore::claim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// The placeholder now holds the number, verified. `detached`: accounts whose unproven
    /// `users.phone` was cleared; `released`: accounts whose unverified credential row went.
    Claimed {
        detached: Vec<Uuid>,
        released: Vec<Uuid>,
    },
    /// The placeholder no longer holds the number, or a verified owner does. Nothing changed.
    Stale,
}

/// The outcome of [`PlaceholderStore::move_phone`]. `Debug` hides the phone.
#[derive(Clone, PartialEq, Eq)]
pub enum MoveOutcome {
    /// Updated (`changed` false: it already held that number and no dispute was open).
    Moved {
        placeholder_phone: Option<String>,
        changed: bool,
    },
    NotFound,
    /// Claimed, never a placeholder, or not active.
    NotAPlaceholder,
    NotRegisteringClinic,
    PhoneInUse,
}

/// A consumed claim ticket. `Debug` hides the phone.
#[derive(Clone)]
pub struct ClaimTicket {
    /// The placeholder whose name was shown.
    pub user_id: Uuid,
    pub phone: String,
}

const REDACTED: &str = "<redacted>";

impl std::fmt::Debug for ClaimablePlaceholder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimablePlaceholder")
            .field("id", &self.id)
            .field("given_name", &REDACTED)
            .finish()
    }
}

impl std::fmt::Debug for NewPlaceholder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewPlaceholder")
            .field("id", &self.id)
            .field("phone", &REDACTED)
            .field("given_name", &REDACTED)
            .field("family_name", &self.family_name.map(|_| REDACTED))
            .field("clinic_id", &self.clinic_id)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl std::fmt::Debug for MoveOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Moved {
                placeholder_phone,
                changed,
            } => f
                .debug_struct("Moved")
                .field(
                    "placeholder_phone",
                    &placeholder_phone.as_ref().map(|_| REDACTED),
                )
                .field("changed", changed)
                .finish(),
            Self::NotFound => f.write_str("NotFound"),
            Self::NotAPlaceholder => f.write_str("NotAPlaceholder"),
            Self::NotRegisteringClinic => f.write_str("NotRegisteringClinic"),
            Self::PhoneInUse => f.write_str("PhoneInUse"),
        }
    }
}

impl std::fmt::Debug for ClaimTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimTicket")
            .field("user_id", &self.user_id)
            .field("phone", &REDACTED)
            .finish()
    }
}

pub struct PlaceholderStore {
    pool: PgPool,
    users: UserStore,
}

impl PlaceholderStore {
    pub fn new(pool: PgPool, users: UserStore) -> Self {
        Self { pool, users }
    }

    /// The claimable placeholder holding `phone`: unclaimed, active, with that number.
    pub async fn find_claimable(&self, phone: &str) -> Result<Option<ClaimablePlaceholder>> {
        let row: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, COALESCE(registered_by->>'given_name', '') FROM users \
              WHERE placeholder_phone = $1 AND claimed_at IS NULL AND status = 'active'",
        )
        .bind(normalize_phone(phone))
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("find placeholder"))?;
        Ok(row.map(|(id, given_name)| ClaimablePlaceholder { id, given_name }))
    }

    /// Create a placeholder: an active account with no phone, no password and no credential,
    /// email `placeholder-<id>@treato.local`, its number in `placeholder_phone`.
    /// `Error::UserAlreadyExists` on any unique violation (the id, or another placeholder that
    /// took the number since the caller looked).
    pub async fn create(&self, new: &NewPlaceholder<'_>) -> Result<()> {
        let name = [Some(new.given_name), new.family_name]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let mut user = User::new(
            format!("placeholder-{}@treato.local", new.id),
            String::new(),
        );
        user.id = new.id;
        user.password_changed_at = None;
        user.name = (!name.is_empty()).then_some(name);
        let registered_by = json!({
            "clinic_id": new.clinic_id,
            "client_id": new.client_id,
            "at": Utc::now(),
            "given_name": new.given_name.trim(),
        });

        let mut tx = self.pool.begin().await.map_err(storage("begin"))?;
        self.users.create_in(&mut tx, &user).await?;
        sqlx::query("UPDATE users SET registered_by = $2, placeholder_phone = $3 WHERE id = $1")
            .bind(new.id)
            .bind(&registered_by)
            .bind(normalize_phone(new.phone))
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if is_unique_violation(&e) {
                    Error::UserAlreadyExists
                } else {
                    Error::Storage(format!("mark placeholder: {e}"))
                }
            })?;
        tx.commit().await.map_err(storage("commit placeholder"))?;
        Ok(())
    }

    /// The person who proved `phone` answered "Yes" for placeholder `id`, in one transaction:
    /// the placeholder must still hold the number, unclaimed and active, and no verified owner may
    /// hold it; any other account's unproven claim to it (the `users.phone` column, an unverified
    /// credential) is cleared; the placeholder gets the number as its verified phone, `claimed_at`,
    /// `last_login`, the email `phone_<digits>@treato.local` when free, and a verified phone
    /// credential recorded as `attachment` (an SMS sign-up's provenance). The email is written
    /// under a savepoint: when another account holds that address (a unique violation, also one
    /// that lands while this runs) the placeholder keeps its own and the claim still commits.
    pub async fn claim(
        &self,
        id: Uuid,
        phone: &str,
        identifier_normalized: &str,
        attachment: &PhoneAttachment,
    ) -> Result<ClaimOutcome> {
        let phone = normalize_phone(phone);
        let mut tx = self.pool.begin().await.map_err(storage("begin claim"))?;

        let held: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE id = $1 AND placeholder_phone = $2 \
                AND registered_by IS NOT NULL AND claimed_at IS NULL AND status = 'active' \
              FOR UPDATE",
        )
        .bind(id)
        .bind(&phone)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage("lock placeholder"))?;
        if held.is_none() {
            return Ok(ClaimOutcome::Stale);
        }
        if verified_owner_in(&mut tx, &phone, identifier_normalized)
            .await?
            .is_some()
        {
            return Ok(ClaimOutcome::Stale);
        }

        let detached: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE users SET phone = NULL, phone_verified = FALSE, updated_at = NOW() \
              WHERE phone = $1 AND NOT phone_verified AND id <> $2 RETURNING id",
        )
        .bind(&phone)
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage("detach unproven phone"))?;
        let released: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE user_credentials SET detached_at = NOW(), updated_at = NOW() \
              WHERE credential_type = 'phone' AND identifier_normalized = $1 \
                AND NOT is_verified AND detached_at IS NULL AND user_id <> $2 \
            RETURNING user_id",
        )
        .bind(identifier_normalized)
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage("release unproven phone claims"))?;

        sqlx::query(
            "UPDATE users SET placeholder_phone = NULL, phone = $2, phone_verified = TRUE, \
                 claimed_at = NOW(), last_login = NOW(), updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(id)
        .bind(&phone)
        .execute(&mut *tx)
        .await
        .map_err(storage("claim placeholder"))?;

        // The phone-only address, when free. A savepoint, so that a unique violation on the
        // email rolls back only this statement and the claim still commits.
        let phone_email = format!("phone_{}@treato.local", phone.trim_start_matches('+'));
        let mut savepoint = sqlx::Connection::begin(&mut *tx)
            .await
            .map_err(storage("savepoint claim email"))?;
        let email_set = sqlx::query("UPDATE users SET email = $2 WHERE id = $1")
            .bind(id)
            .bind(&phone_email)
            .execute(&mut *savepoint)
            .await;
        match email_set {
            Ok(_) => savepoint
                .commit()
                .await
                .map_err(storage("release claim email savepoint"))?,
            Err(e) if is_unique_violation(&e) => savepoint
                .rollback()
                .await
                .map_err(storage("roll back claim email savepoint"))?,
            Err(e) => return Err(Error::Storage(format!("claim placeholder email: {e}"))),
        }

        let now = Utc::now();
        let credential = Credential {
            id: Uuid::new_v4(),
            user_id: id,
            credential_type: CredentialType::Phone,
            identifier: phone.clone(),
            identifier_normalized: identifier_normalized.to_string(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: true,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        };
        crate::credentials::insert_credential(&mut tx, &credential, Some(attachment)).await?;
        tx.commit().await.map_err(storage("commit claim"))?;
        Ok(ClaimOutcome::Claimed { detached, released })
    }

    /// The person who proved `phone` answered "No" for placeholder `id`: the number leaves it
    /// and `phone_disputed_at` is set, in one statement. `false` (nothing changed) when it no
    /// longer holds the number.
    pub async fn decline(&self, id: Uuid, phone: &str) -> Result<bool> {
        let r = sqlx::query(
            "UPDATE users SET placeholder_phone = NULL, phone_disputed_at = NOW(), updated_at = NOW() \
              WHERE id = $1 AND placeholder_phone = $2 AND claimed_at IS NULL AND status = 'active'",
        )
        .bind(id)
        .bind(normalize_phone(phone))
        .execute(&self.pool)
        .await
        .map_err(storage("decline placeholder"))?;
        Ok(r.rows_affected() == 1)
    }

    /// A verified owner holds `phone`: every placeholder holding it loses it (`collided`). The
    /// placeholders that lost it.
    pub async fn collide(&self, phone: &str) -> Result<Vec<Uuid>> {
        sqlx::query_scalar(
            "UPDATE users SET placeholder_phone = NULL, phone_disputed_at = NOW(), updated_at = NOW() \
              WHERE placeholder_phone = $1 RETURNING id",
        )
        .bind(normalize_phone(phone))
        .fetch_all(&self.pool)
        .await
        .map_err(storage("collide placeholder"))
    }

    /// The active account that holds `phone` verified (a verified credential, else the legacy
    /// column with `phone_verified`), if any: what `POST /internal/users` answers with.
    /// Only an active account answers: a suspended or deleted one is not handed to a clinic.
    pub async fn verified_owner(&self, phone: &str) -> Result<Option<Uuid>> {
        let normalized = normalize_phone(phone);
        let by_credential: Option<Uuid> = sqlx::query_scalar(
            "SELECT c.user_id FROM user_credentials c JOIN users u ON u.id = c.user_id \
              WHERE c.credential_type = 'phone' AND c.identifier_normalized = $1 \
                AND c.is_verified AND c.detached_at IS NULL AND u.status = 'active' LIMIT 1",
        )
        .bind(&normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("find active verified phone credential"))?;
        if by_credential.is_some() {
            return Ok(by_credential);
        }
        sqlx::query_scalar(
            "SELECT id FROM users WHERE phone = $1 AND phone_verified AND status = 'active'",
        )
        .bind(&normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("find active verified phone column"))
    }

    /// Set, move or clear (`None`) an unclaimed placeholder's number for its registering clinic
    /// (A2b), in one transaction with the row locked. Setting a number clears
    /// `phone_disputed_at`.
    pub async fn move_phone(
        &self,
        id: Uuid,
        clinic_id: Uuid,
        phone: Option<&str>,
    ) -> Result<MoveOutcome> {
        let phone = phone.map(normalize_phone);
        let mut tx = self.pool.begin().await.map_err(storage("begin move"))?;
        type Row = (
            Option<serde_json::Value>,
            Option<DateTime<Utc>>,
            String,
            Option<String>,
            Option<DateTime<Utc>>,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT registered_by, claimed_at, status, placeholder_phone, phone_disputed_at \
               FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage("lock placeholder"))?;
        let Some((registered_by, claimed_at, status, current, disputed_at)) = row else {
            return Ok(MoveOutcome::NotFound);
        };
        let Some(registered_by) = registered_by else {
            return Ok(MoveOutcome::NotAPlaceholder);
        };
        if claimed_at.is_some() || status != "active" {
            return Ok(MoveOutcome::NotAPlaceholder);
        }
        let registering = registered_by
            .get("clinic_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok());
        if registering != Some(clinic_id) {
            return Ok(MoveOutcome::NotRegisteringClinic);
        }
        if let Some(p) = &phone {
            if verified_owner_in(&mut tx, p, p).await?.is_some() {
                return Ok(MoveOutcome::PhoneInUse);
            }
            let other: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM users WHERE placeholder_phone = $1 AND id <> $2",
            )
            .bind(p)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage("find other placeholder"))?;
            if other.is_some() {
                return Ok(MoveOutcome::PhoneInUse);
            }
        }
        let changed = current != phone || (phone.is_some() && disputed_at.is_some());
        if changed {
            let r = sqlx::query(
                "UPDATE users SET placeholder_phone = $2, updated_at = NOW(), \
                     phone_disputed_at = CASE WHEN $2::text IS NULL THEN phone_disputed_at \
                                              ELSE NULL END \
                  WHERE id = $1",
            )
            .bind(id)
            .bind(&phone)
            .execute(&mut *tx)
            .await;
            match r {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => return Ok(MoveOutcome::PhoneInUse),
                Err(e) => return Err(Error::Storage(format!("move placeholder phone: {e}"))),
            }
        }
        tx.commit().await.map_err(storage("commit move"))?;
        Ok(MoveOutcome::Moved {
            placeholder_phone: phone,
            changed,
        })
    }

    /// Issue a claim ticket bound to `phone` and placeholder `user_id`, valid for `ttl`. Returns
    /// the value once; only its SHA-256 is stored.
    pub async fn issue_ticket(&self, phone: &str, user_id: Uuid, ttl: Duration) -> Result<String> {
        let token = generate_one_time_token();
        sqlx::query(&format!(
            "INSERT INTO identity_claim_tickets (id, token_hash, phone, user_id, created_at, expires_at) \
             VALUES ($2, {TOKEN_HASH_SQL}, $3, $4, NOW(), NOW() + make_interval(secs => $5))"
        ))
        .bind(&token)
        .bind(Uuid::new_v4())
        .bind(normalize_phone(phone))
        .bind(user_id)
        .bind(ttl.as_secs_f64())
        .execute(&self.pool)
        .await
        .map_err(storage("store claim ticket"))?;
        Ok(token)
    }

    /// Consume a claim ticket for `phone` (single use, one statement): `None` when it is unknown,
    /// used, expired or bound to another number. Of N concurrent calls exactly one gets `Some`.
    pub async fn consume_ticket(&self, token: &str, phone: &str) -> Result<Option<ClaimTicket>> {
        let row: Option<(Uuid, String)> = sqlx::query_as(&format!(
            "UPDATE identity_claim_tickets SET consumed_at = NOW() \
              WHERE token_hash = {TOKEN_HASH_SQL} AND phone = $2 \
                AND consumed_at IS NULL AND expires_at > NOW() \
            RETURNING user_id, phone"
        ))
        .bind(token)
        .bind(normalize_phone(phone))
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("consume claim ticket"))?;
        Ok(row.map(|(user_id, phone)| ClaimTicket { user_id, phone }))
    }

    /// Delete tickets that expired more than a day ago. Returns the number removed.
    pub async fn cleanup_expired_tickets(&self) -> Result<u64> {
        let r = sqlx::query(
            "DELETE FROM identity_claim_tickets WHERE expires_at < NOW() - INTERVAL '1 day'",
        )
        .execute(&self.pool)
        .await
        .map_err(storage("clean up claim tickets"))?;
        Ok(r.rows_affected())
    }
}

/// The account holding the number verified: a verified, live phone credential for
/// `identifier_normalized`, else a `users` row with `phone` = `phone` and `phone_verified`.
async fn verified_owner_in(
    conn: &mut PgConnection,
    phone: &str,
    identifier_normalized: &str,
) -> Result<Option<Uuid>> {
    let by_credential: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM user_credentials WHERE credential_type = 'phone' \
            AND identifier_normalized = $1 AND is_verified AND detached_at IS NULL LIMIT 1",
    )
    .bind(identifier_normalized)
    .fetch_optional(&mut *conn)
    .await
    .map_err(storage("find verified phone credential"))?;
    if by_credential.is_some() {
        return Ok(by_credential);
    }
    sqlx::query_scalar("SELECT id FROM users WHERE phone = $1 AND phone_verified")
        .bind(phone)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage("find verified phone column"))
}
