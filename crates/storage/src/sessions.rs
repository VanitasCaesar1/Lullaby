use lullaby_common::{Error, Result, Session, SessionAssurance};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub struct SessionStore {
    pool: PgPool,
}

/// Parameters for [`SessionStore::rotate_refresh`].
///
/// The store decides the rest from the locked row: the lifetime from the session's class
/// (`Session::native`), and rotation from its client's `rotate_refresh_tokens` setting (a session
/// with no client, or whose client no longer exists, rotates).
#[derive(Debug, Clone)]
pub struct RefreshRotation {
    /// Hash of the freshly minted refresh token (used when the session rotates).
    pub new_refresh_hash: String,
}

/// Result of [`SessionStore::rotate_refresh`].
#[derive(Debug, Clone)]
pub enum RefreshRotationOutcome {
    /// Token claimed; the session now holds `new_refresh_hash`.
    Rotated(Session),
    /// Non-rotating client: refresh token unchanged, expiry/last_used extended.
    Extended(Session),
    /// Unknown token (never issued, or purged).
    Invalid,
    /// Session was already revoked.
    Revoked { session_id: Uuid },
    /// Session idle or past its absolute lifetime (and was deleted).
    Expired,
    /// A previously spent token was presented; the token family was revoked.
    ReuseDetected {
        session_id: Uuid,
        family_id: Option<Uuid>,
    },
}

/// A session found by its browser cookie. How it was signed in is `session.assurance`, the
/// same record every session keeps (the exchange rewrites it from the sign-in token).
#[derive(Debug, Clone)]
pub struct BrowserSession {
    pub session: Session,
}

/// Result of [`SessionStore::convert_to_browser`].
#[derive(Debug, Clone)]
pub enum BrowserExchange {
    /// The sign-in refresh token is spent and the session now answers to the cookie secret.
    Converted(Box<Session>),
    /// Unknown, revoked, expired, native-class or already-converted token. Nothing changed.
    Invalid,
    /// The token was already spent (exchanged or rotated): its session was revoked.
    Replayed { session_id: Uuid },
}

/// The session is no longer usable by a replayed refresh token: revoke its family, or just it.
async fn revoke_for_reuse(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    session_id: Uuid,
    family_id: Option<Uuid>,
) -> Result<()> {
    match family_id {
        Some(family_id) => {
            // Lock in a stable order so concurrent revocations cannot deadlock.
            sqlx::query(
                "UPDATE sessions SET is_revoked = TRUE WHERE id IN ( \
                     SELECT id FROM sessions WHERE family_id = $1 ORDER BY id FOR UPDATE)",
            )
            .bind(family_id)
            .execute(&mut **tx)
            .await
            .map_err(rotate_err)?;
        }
        None => {
            sqlx::query("UPDATE sessions SET is_revoked = TRUE WHERE id = $1")
                .bind(session_id)
                .execute(&mut **tx)
                .await
                .map_err(rotate_err)?;
        }
    }
    Ok(())
}

impl SessionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn store_temp(&self, key: &str, value: &str, ttl_secs: u64) -> Result<()> {
        let expires_at = if ttl_secs == 0 {
            0i64
        } else {
            chrono::Utc::now().timestamp() + ttl_secs as i64
        };
        sqlx::query(
            "INSERT INTO temp_data (key, value, expires_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (key) DO UPDATE SET value = $2, expires_at = $3",
        )
        .bind(key)
        .bind(value)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store temp data: {}", e)))?;
        Ok(())
    }

    pub async fn get_temp(&self, key: &str) -> Result<Option<String>> {
        let row: Option<(String, i64)> =
            sqlx::query_as("SELECT value, expires_at FROM temp_data WHERE key = $1")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to get temp data: {}", e)))?;

        match row {
            Some((value, expires_at)) => {
                if expires_at > 0 && chrono::Utc::now().timestamp() > expires_at {
                    let _ = self.delete_temp(key).await;
                    Ok(None)
                } else {
                    Ok(Some(value))
                }
            }
            None => Ok(None),
        }
    }

    /// Atomically take a temp value: one `DELETE ... RETURNING`, so of N concurrent callers with
    /// the same key exactly one gets `Some`. An expired row is removed and reported as `None`.
    pub async fn consume_temp(&self, key: &str) -> Result<Option<String>> {
        let row: Option<(String, i64)> =
            sqlx::query_as("DELETE FROM temp_data WHERE key = $1 RETURNING value, expires_at")
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to consume temp data: {}", e)))?;
        Ok(row.and_then(|(value, expires_at)| {
            (expires_at == 0 || chrono::Utc::now().timestamp() <= expires_at).then_some(value)
        }))
    }

    pub async fn delete_temp(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM temp_data WHERE key = $1")
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete temp data: {}", e)))?;
        Ok(())
    }

    pub async fn create(&self, session: &Session) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to create session: {}", e)))?;
        self.create_in(&mut conn, session).await
    }

    /// [`Self::create`] on the caller's connection or transaction (`&mut tx`), so a sign-in can
    /// create its session in one transaction with the rest of what it writes.
    ///
    /// The one place a session is stamped with its organization's limits (enterprise SSO design
    /// B7): the organization it acts in (`sso_org_id`, else `org_id`) gives `org_cap_at` (sign-in
    /// plus the cap) and `org_idle_secs`, and `expires_at` is never later than the cap. A session
    /// with no organization, or one without limits, is stored as given.
    pub async fn create_in(&self, conn: &mut PgConnection, session: &Session) -> Result<()> {
        let (cap, idle) = match session.sso_org_id.or(session.org_id) {
            Some(org) => org_session_limits(conn, org).await?,
            None => (None, None),
        };
        let org_cap_at = stricter(session.org_cap_at, cap.map(|c| session.created_at + c));
        let org_idle_secs = stricter(session.org_idle_secs, idle);
        let expires_at = match org_cap_at {
            Some(cap) => session.expires_at.min(cap),
            None => session.expires_at,
        };
        sqlx::query(
            "INSERT INTO sessions (id, user_id, refresh_token_hash, user_agent, ip_address, \
                 created_at, last_used, expires_at, device_fingerprint, family_id, rotated_at, is_revoked, \
                 rotation_count, device_name, device_type, os, browser, country, country_code, city, org_id, org_type, \
                 app_source, client_id, absolute_expires_at, auth_amr, auth_acr, auth_time, sso_org_id, \
                 auth_factor_ref, org_cap_at, org_idle_secs, native) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33)"
        )
        .bind(session.id).bind(session.user_id).bind(&session.refresh_token_hash)
        .bind(&session.user_agent).bind(&session.ip_address)
        .bind(session.created_at).bind(session.last_used).bind(expires_at)
        .bind(&session.device_fingerprint)
        .bind(session.family_id).bind(session.rotated_at).bind(session.is_revoked)
        .bind(session.rotation_count as i32)
        .bind(&session.device_name).bind(&session.device_type)
        .bind(&session.os).bind(&session.browser)
        .bind(&session.country).bind(&session.country_code).bind(&session.city)
        .bind(session.org_id).bind(&session.org_type)
        .bind(&session.app_source).bind(&session.client_id)
        .bind(session.absolute_expires_at)
        .bind(amr_column(&session.assurance))
        .bind(&session.assurance.acr)
        .bind(session.assurance.auth_time)
        .bind(session.sso_org_id)
        .bind(&session.auth_factor_ref)
        .bind(org_cap_at)
        .bind(org_idle_secs)
        .bind(session.native)
        .execute(&mut *conn).await
        .map_err(|e| Error::Storage(format!("Failed to create session: {}", e)))?;
        tracing::debug!(session_id = %session.id, user_id = %session.user_id, "Session created");
        Ok(())
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<Session>> {
        sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get session: {}", e)))
        .map(|r| r.map(|r| r.into()))
    }

    pub async fn get_by_user(&self, user_id: Uuid) -> Result<Vec<Session>> {
        let rows = sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE user_id = $1 ORDER BY created_at DESC"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user sessions: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    pub async fn update(&self, session: &Session) -> Result<()> {
        sqlx::query(
            "UPDATE sessions SET refresh_token_hash=$2, user_agent=$3, ip_address=$4, \
                 last_used=$5, expires_at=$6, device_fingerprint=$7, family_id=$8, \
                 rotated_at=$9, is_revoked=$10, rotation_count=$11, device_name=$12, device_type=$13, \
                 os=$14, browser=$15, country=$16, country_code=$17, city=$18, \
                 org_id=$19, org_type=$20, app_source=$21, client_id=$22, \
                 absolute_expires_at=$23 WHERE id=$1"
        )
        .bind(session.id).bind(&session.refresh_token_hash)
        .bind(&session.user_agent).bind(&session.ip_address)
        .bind(session.last_used).bind(session.expires_at)
        .bind(&session.device_fingerprint)
        .bind(session.family_id).bind(session.rotated_at).bind(session.is_revoked)
        .bind(session.rotation_count as i32)
        .bind(&session.device_name).bind(&session.device_type)
        .bind(&session.os).bind(&session.browser)
        .bind(&session.country).bind(&session.country_code).bind(&session.city)
        .bind(session.org_id).bind(&session.org_type)
        .bind(&session.app_source).bind(&session.client_id)
        .bind(session.absolute_expires_at)
        .execute(&self.pool).await
        .map_err(|e| Error::Storage(format!("Failed to update session: {}", e)))?;
        Ok(())
    }

    /// Find a session by refresh token hash (for token rotation)
    pub async fn get_by_refresh_hash(&self, hash: &str) -> Result<Option<Session>> {
        sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE refresh_token_hash = $1"
        ))
        .bind(hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to find session by hash: {}", e)))
        .map(|r| r.map(|r| r.into()))
    }

    /// Claim a classic refresh token in ONE transaction.
    ///
    /// Locks the session row (`FOR UPDATE`), so concurrent presentations of the
    /// same token serialize: the first rotates, the rest find the hash gone and
    /// hit `session_refresh_spent`, which revokes the family (`ReuseDetected`).
    /// Because the lookup and the spent-row insert share one transaction, a
    /// loser can never observe "hash gone but not yet recorded as spent".
    pub async fn rotate_refresh(
        &self,
        presented_hash: &str,
        rotation: RefreshRotation,
    ) -> Result<RefreshRotationOutcome> {
        let mut tx = self.pool.begin().await.map_err(rotate_err)?;
        let row = sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE refresh_token_hash = $1 FOR UPDATE"
        ))
        .bind(presented_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(rotate_err)?;

        let Some(row) = row else {
            let spent: Option<(Uuid, Option<Uuid>)> = sqlx::query_as(
                "SELECT session_id, family_id FROM session_refresh_spent WHERE token_hash = $1",
            )
            .bind(presented_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(rotate_err)?;
            let Some((session_id, family_id)) = spent else {
                return Ok(RefreshRotationOutcome::Invalid);
            };
            revoke_for_reuse(&mut tx, session_id, family_id).await?;
            tx.commit().await.map_err(rotate_err)?;
            return Ok(RefreshRotationOutcome::ReuseDetected {
                session_id,
                family_id,
            });
        };
        let session: Session = row.into();

        if session.is_revoked {
            return Ok(RefreshRotationOutcome::Revoked {
                session_id: session.id,
            });
        }
        let Some(expires_at) = session.refreshed_expiry(chrono::Utc::now(), session.lifetime())
        else {
            sqlx::query("DELETE FROM sessions WHERE id = $1")
                .bind(session.id)
                .execute(&mut *tx)
                .await
                .map_err(rotate_err)?;
            tx.commit().await.map_err(rotate_err)?;
            return Ok(RefreshRotationOutcome::Expired);
        };

        // The client's setting as it is now; no client, or one since deleted: rotate.
        let rotates = match session.client_id.as_deref() {
            Some(client_id) => sqlx::query_scalar::<_, bool>(
                "SELECT rotate_refresh_tokens FROM oauth_clients WHERE id = $1",
            )
            .bind(client_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(rotate_err)?
            .unwrap_or(true),
            None => true,
        };
        if !rotates {
            let updated = sqlx::query_as::<_, SessionRow>(&format!(
                "UPDATE sessions SET last_used = NOW(), expires_at = $2 \
                     WHERE id = $1 RETURNING {SESSION_COLUMNS}"
            ))
            .bind(session.id)
            .bind(expires_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(rotate_err)?;
            tx.commit().await.map_err(rotate_err)?;
            return Ok(RefreshRotationOutcome::Extended(updated.into()));
        }

        sqlx::query(
            "INSERT INTO session_refresh_spent (token_hash, session_id, family_id) \
                 VALUES ($1, $2, $3) ON CONFLICT (token_hash) DO NOTHING",
        )
        .bind(presented_hash)
        .bind(session.id)
        .bind(session.family_id)
        .execute(&mut *tx)
        .await
        .map_err(rotate_err)?;
        let updated = sqlx::query_as::<_, SessionRow>(&format!(
            "UPDATE sessions SET refresh_token_hash = $2, rotated_at = NOW(), \
                 last_used = NOW(), rotation_count = rotation_count + 1, expires_at = $3 \
                 WHERE id = $1 RETURNING {SESSION_COLUMNS}"
        ))
        .bind(session.id)
        .bind(&rotation.new_refresh_hash)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(rotate_err)?;
        tx.commit().await.map_err(rotate_err)?;
        Ok(RefreshRotationOutcome::Rotated(updated.into()))
    }

    /// Give a live session a new refresh token, on the caller's transaction: the stored hash is
    /// replaced by `new_refresh_hash`, so whatever token the session had before stops working.
    /// For a session this service just created and whose token it has not handed out (the SSO
    /// handoff), so the old hash is not recorded as spent. `None` when the session is unknown or
    /// revoked.
    pub async fn rotate_refresh_in(
        &self,
        conn: &mut PgConnection,
        session_id: Uuid,
        new_refresh_hash: &str,
    ) -> Result<Option<Session>> {
        let row = sqlx::query_as::<_, SessionRow>(&format!(
            "UPDATE sessions SET refresh_token_hash = $2, rotated_at = NOW(), last_used = NOW(), \
                 rotation_count = rotation_count + 1 \
                 WHERE id = $1 AND NOT is_revoked RETURNING {SESSION_COLUMNS}"
        ))
        .bind(session_id)
        .bind(new_refresh_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to rotate refresh token: {}", e)))?;
        Ok(row.map(Into::into))
    }

    /// Turn the session behind a sign-in refresh token into a browser session, in ONE
    /// transaction (row lock, as in [`Self::rotate_refresh`]).
    ///
    /// Single use: the refresh token is recorded as spent and `refresh_token_hash` becomes
    /// `discarded_hash` (a random value nothing knows), so `/refresh` can never use it again;
    /// presenting the spent token a second time revokes the session ([`BrowserExchange::Replayed`]).
    /// Of two concurrent exchanges of one token exactly one converts.
    ///
    /// Refused without any change ([`BrowserExchange::Invalid`]): an unknown token, a revoked or
    /// ended session, a session not created by the hosted Lullaby sign-in
    /// ([`lullaby_common::is_hosted_sign_in_client`]: an app's, a BFF's or a third-party client's
    /// session, native or web), one that is already a browser session, or (when
    /// `expected_session_id` is set) a token that belongs to another session than the access
    /// token the caller presented with it.
    pub async fn convert_to_browser(
        &self,
        presented_hash: &str,
        secret_hash: &str,
        discarded_hash: &str,
        assurance: &SessionAssurance,
        expected_session_id: Option<Uuid>,
    ) -> Result<BrowserExchange> {
        let mut tx = self.pool.begin().await.map_err(rotate_err)?;
        let row = sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE refresh_token_hash = $1 FOR UPDATE"
        ))
        .bind(presented_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(rotate_err)?;

        let Some(row) = row else {
            let spent: Option<(Uuid, Option<Uuid>)> = sqlx::query_as(
                "SELECT session_id, family_id FROM session_refresh_spent WHERE token_hash = $1",
            )
            .bind(presented_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(rotate_err)?;
            let Some((session_id, family_id)) = spent else {
                return Ok(BrowserExchange::Invalid);
            };
            revoke_for_reuse(&mut tx, session_id, family_id).await?;
            tx.commit().await.map_err(rotate_err)?;
            return Ok(BrowserExchange::Replayed { session_id });
        };
        let session: Session = row.into();

        if expected_session_id.is_some_and(|expected| expected != session.id) {
            return Ok(BrowserExchange::Invalid);
        }
        if !lullaby_common::is_hosted_sign_in_client(session.client_id.as_deref()) {
            return Ok(BrowserExchange::Invalid);
        }
        if session.native {
            return Ok(BrowserExchange::Invalid);
        }
        let Some(expires_at) = session.refreshed_expiry(chrono::Utc::now(), session.lifetime())
        else {
            return Ok(BrowserExchange::Invalid);
        };
        let already_browser: bool = sqlx::query_scalar(
            "SELECT browser_secret_hash IS NOT NULL FROM sessions WHERE id = $1",
        )
        .bind(session.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(rotate_err)?;
        if already_browser {
            return Ok(BrowserExchange::Invalid);
        }

        sqlx::query(
            "INSERT INTO session_refresh_spent (token_hash, session_id, family_id) \
                 VALUES ($1, $2, $3) ON CONFLICT (token_hash) DO NOTHING",
        )
        .bind(presented_hash)
        .bind(session.id)
        .bind(session.family_id)
        .execute(&mut *tx)
        .await
        .map_err(rotate_err)?;
        let updated = sqlx::query_as::<_, SessionRow>(&format!(
            "UPDATE sessions SET refresh_token_hash = $2, browser_secret_hash = $3, \
                 auth_amr = $4, auth_acr = $5, auth_time = $6, last_used = NOW(), expires_at = $7 \
                 WHERE id = $1 RETURNING {SESSION_COLUMNS}"
        ))
        .bind(session.id)
        .bind(discarded_hash)
        .bind(secret_hash)
        .bind(amr_column(assurance))
        .bind(&assurance.acr)
        .bind(assurance.auth_time)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(rotate_err)?;
        tx.commit().await.map_err(rotate_err)?;
        Ok(BrowserExchange::Converted(Box::new(updated.into())))
    }

    /// The session whose cookie secret hashes to `secret_hash` (revoked and ended sessions are
    /// returned too; the caller decides).
    pub async fn get_by_browser_secret(&self, secret_hash: &str) -> Result<Option<BrowserSession>> {
        let row = sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions WHERE browser_secret_hash = $1"
        ))
        .bind(secret_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get browser session: {}", e)))?;
        Ok(row.map(|r| BrowserSession { session: r.into() }))
    }

    /// Move a live session's idle deadline to `expires_at` and its `last_used` to `now`, but only
    /// when `last_used` is older than a minute, so a busy page does not write on every call.
    pub async fn touch_browser_session(
        &self,
        id: Uuid,
        now: chrono::DateTime<chrono::Utc>,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE sessions SET last_used = $2, expires_at = $3 \
                 WHERE id = $1 AND is_revoked = FALSE AND last_used < $2 - INTERVAL '60 seconds'",
        )
        .bind(id)
        .bind(now)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to touch browser session: {}", e)))?;
        Ok(())
    }

    /// End one session: its cookie, refresh token and access tokens' `sid` stop working.
    /// `true` when it was live.
    pub async fn revoke_session(&self, id: Uuid) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE WHERE id = $1 AND is_revoked = FALSE",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to revoke session: {}", e)))?;
        Ok(result.rows_affected() > 0)
    }

    /// Widen an SSO-bound session: clear `sso_org_id` and
    /// append `method` (`passkey` or `totp`) to the session's `auth_amr` unless it is already
    /// there, on the caller's transaction so the proof's spend and the widening commit together.
    /// `true` when the session was live and bound; `false` changes nothing.
    pub async fn clear_sso_binding_in(
        &self,
        conn: &mut PgConnection,
        session_id: Uuid,
        method: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE sessions SET sso_org_id = NULL, \
                 auth_amr = CASE WHEN $2 = ANY(COALESCE(auth_amr, '{}')) THEN auth_amr \
                                 ELSE array_append(COALESCE(auth_amr, '{}'), $2) END \
              WHERE id = $1 AND sso_org_id IS NOT NULL AND NOT is_revoked",
        )
        .bind(session_id)
        .bind(method)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to clear the session's SSO binding: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    /// Add `methods` to the `auth_amr` of one live session of `user_id` that is not bound to an
    /// organization's IdP, keeping the `mfa` marker and `auth_acr` as a sign-in with those methods
    /// would have recorded them. Locks the row, so two enrolments in one session both land.
    /// Returns the `amr` now stored, or `None` when the session is not live, not this user's, or
    /// SSO-bound (nothing changes). Never touches another session.
    pub async fn add_session_amr(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        methods: &[String],
    ) -> Result<Option<Vec<String>>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to upgrade session amr: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let row: Option<(Option<Vec<String>>,)> = sqlx::query_as(
            "SELECT auth_amr FROM sessions \
              WHERE id = $1 AND user_id = $2 AND NOT is_revoked AND sso_org_id IS NULL \
              FOR UPDATE",
        )
        .bind(session_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let Some((current,)) = row else {
            return Ok(None);
        };
        let mut amr = current.unwrap_or_default();
        for m in methods {
            if !amr.contains(m) {
                amr.push(m.clone());
            }
        }
        let amr = lullaby_common::amr::with_mfa_marker(&amr);
        let multi = lullaby_common::amr::is_multi_factor(&amr);
        sqlx::query(
            "UPDATE sessions SET auth_amr = $2, \
                 auth_acr = CASE WHEN $3 THEN $4 ELSE auth_acr END \
              WHERE id = $1",
        )
        .bind(session_id)
        .bind(&amr)
        .bind(multi)
        .bind(lullaby_common::ACR_MFA)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(Some(amr))
    }

    /// Record the active organization on a session (what `/refresh` and `GET /profile` read).
    /// The new organization's session limits are stamped, but a limit already on the session is
    /// never relaxed: the stricter of the two stays.
    pub async fn set_org(&self, id: Uuid, org_id: Uuid, org_type: &str) -> Result<()> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to set session organization: {}", e));
        let mut conn = self.pool.acquire().await.map_err(ctx)?;
        let (cap, idle) = org_session_limits(&mut conn, org_id).await?;
        sqlx::query(
            "UPDATE sessions SET org_id = $2, org_type = $3, \
                 org_cap_at = LEAST(org_cap_at, created_at + $4 * INTERVAL '1 second'), \
                 org_idle_secs = LEAST(org_idle_secs, $5), \
                 expires_at = LEAST(expires_at, created_at + $4 * INTERVAL '1 second') \
              WHERE id = $1",
        )
        .bind(id)
        .bind(org_id)
        .bind(org_type)
        .bind(cap.map(|c| c.num_seconds() as f64))
        .bind(idle)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        Ok(())
    }

    /// Stamp every live session acting in `org_id` with its new limits after a policy change:
    /// relaxing is allowed here (an owner chose it), and `expires_at` drops to the cap or the
    /// idle limit at once, so a bearer request of a session over the new cap is refused. On the
    /// caller's transaction. The number of sessions stamped.
    pub async fn restamp_org_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        cap: Option<chrono::Duration>,
        idle_secs: Option<i32>,
    ) -> Result<u64> {
        let done = sqlx::query(
            "UPDATE sessions SET \
                 org_cap_at = created_at + $2 * INTERVAL '1 second', \
                 org_idle_secs = $3, \
                 expires_at = LEAST(expires_at, created_at + $2 * INTERVAL '1 second', \
                                    last_used + $3 * INTERVAL '1 second') \
              WHERE (sso_org_id = $1 OR org_id = $1) AND NOT is_revoked AND expires_at > NOW()",
        )
        .bind(org_id)
        .bind(cap.map(|c| c.num_seconds() as f64))
        .bind(idle_secs)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to restamp sessions: {}", e)))?;
        Ok(done.rows_affected())
    }

    /// Revoke all sessions in a token family (replay detection)
    pub async fn revoke_family(&self, family_id: uuid::Uuid) -> Result<usize> {
        let result = sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE WHERE family_id = $1 AND is_revoked = FALSE",
        )
        .bind(family_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to revoke family: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }

    /// Check if a user has any active session matching the given device fingerprint.
    /// Uses a single indexed query instead of fetching all sessions.
    pub async fn has_session_with_fingerprint(
        &self,
        user_id: Uuid,
        fingerprint: &str,
    ) -> Result<bool> {
        let row: (bool,) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE user_id = $1 \
                 AND device_fingerprint = $2 AND expires_at > NOW() AND is_revoked = FALSE)",
        )
        .bind(user_id)
        .bind(fingerprint)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to check session fingerprint: {}", e)))?;
        Ok(row.0)
    }

    pub async fn delete(&self, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete session: {}", e)))?;
        tracing::debug!(session_id = %id, "Session deleted");
        Ok(())
    }

    /// Delete one session; `true` when a row was there to delete.
    pub async fn remove(&self, id: Uuid) -> Result<bool> {
        let result = sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete session: {}", e)))?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn delete_all_for_user(&self, user_id: Uuid) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete user sessions: {}", e)))?;
        self.delete_all_for_user_in(&mut conn, user_id).await
    }

    /// [`Self::delete_all_for_user`] on the caller's connection.
    pub async fn delete_all_for_user_in(
        &self,
        conn: &mut sqlx::PgConnection,
        user_id: Uuid,
    ) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete user sessions: {}", e)))?;
        tracing::debug!(user_id = %user_id, "All sessions deleted for user");
        Ok(())
    }

    pub async fn cleanup_expired_temp(&self, before_timestamp: i64) -> Result<usize> {
        let mut total: usize = 0;
        loop {
            let result = sqlx::query(
                "DELETE FROM temp_data WHERE ctid IN \
                     (SELECT ctid FROM temp_data WHERE expires_at > 0 AND expires_at < $1 LIMIT 1000)"
            )
            .bind(before_timestamp).execute(&self.pool).await
            .map_err(|e| Error::Storage(format!("Failed to cleanup temp: {}", e)))?;
            let affected = result.rows_affected() as usize;
            total += affected;
            if affected < 1000 {
                break;
            }
        }
        Ok(total)
    }

    pub async fn iter_prefix(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let prefix_str = String::from_utf8_lossy(prefix).to_string();
        let rows: Vec<(String, String, i64)> =
            sqlx::query_as("SELECT key, value, expires_at FROM temp_data WHERE key LIKE $1")
                .bind(format!("{}%", prefix_str))
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();

        let now = chrono::Utc::now().timestamp();
        rows.into_iter()
            .filter(|(_, _, exp)| *exp == 0 || *exp > now)
            .map(|(k, v, _)| (k.into_bytes(), v.into_bytes()))
            .collect()
    }

    /// End the account's live sessions bound to any of `organizations` (an SSO session carries
    /// `sso_org_id`), on the caller's transaction: the link or the IdP session that signed them in
    /// is gone. Returns how many were revoked. Sessions bound to another organization, and the
    /// account's unbound sessions, are untouched.
    pub async fn end_bound_in(
        conn: &mut PgConnection,
        user_id: Uuid,
        organizations: &[Uuid],
    ) -> Result<u64> {
        let done = sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE \
              WHERE user_id = $1 AND sso_org_id = ANY($2) AND NOT is_revoked",
        )
        .bind(user_id)
        .bind(organizations)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            Error::Storage(format!(
                "Failed to end the sessions bound to an organization: {e}"
            ))
        })?;
        Ok(done.rows_affected())
    }

    pub async fn cleanup_expired_sessions(&self, before_timestamp: i64) -> Result<usize> {
        let ts = chrono::DateTime::from_timestamp(before_timestamp, 0).unwrap_or_default();
        let mut total: usize = 0;
        loop {
            let result = sqlx::query(
                "DELETE FROM sessions WHERE ctid IN \
                     (SELECT ctid FROM sessions WHERE expires_at < $1 LIMIT 1000)",
            )
            .bind(ts)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup sessions: {}", e)))?;
            let affected = result.rows_affected() as usize;
            total += affected;
            if affected < 1000 {
                break;
            }
        }
        Ok(total)
    }

    /// The newest `last_used` of `user_id`'s sessions that `factor_ref` signed in (a
    /// `FactorRef` in its stored form, such as `phone:<credential id>`), revoked ones included:
    /// when that factor last kept someone signed in. `None` when no such session is left.
    pub async fn last_used_by_factor(
        &self,
        user_id: Uuid,
        factor_ref: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
        sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT MAX(last_used) FROM sessions WHERE user_id = $1 AND auth_factor_ref = $2",
        )
        .bind(user_id)
        .bind(factor_ref)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read a factor's last use: {}", e)))
    }

    /// Count currently active (non-expired, non-revoked) sessions.
    pub async fn count_active(&self) -> Result<usize> {
        let now = chrono::Utc::now();
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sessions WHERE is_revoked = FALSE AND expires_at > $1",
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count active sessions: {}", e)))?;
        Ok(row.0 as usize)
    }

    /// Count active sessions grouped by login method (for admin stats).
    pub async fn count_by_login_method(&self) -> Result<Vec<(String, i64)>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT COALESCE(browser, 'unknown'), COUNT(*) FROM sessions WHERE is_revoked = FALSE AND expires_at > $1 GROUP BY browser"
        )
        .bind(chrono::Utc::now())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count sessions by method: {}", e)))?;
        Ok(rows)
    }

    /// Count active (non-expired, non-revoked) sessions for a user+app_source combo.
    /// Used for per-app session limit enforcement.
    pub async fn count_active_for_user_app(&self, user_id: Uuid, app_source: &str) -> Result<i64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sessions \
                 WHERE user_id = $1 AND app_source = $2 \
                 AND is_revoked = FALSE AND expires_at > NOW()",
        )
        .bind(user_id)
        .bind(app_source)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count user app sessions: {}", e)))?;
        Ok(row.0)
    }

    /// Revoke the oldest active session(s) for a user+app_source combo (FIFO eviction).
    /// Returns the number of sessions revoked.
    pub async fn revoke_oldest_for_user_app(
        &self,
        user_id: Uuid,
        app_source: &str,
        count: i64,
    ) -> Result<usize> {
        let result = sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE \
                 WHERE id IN ( \
                     SELECT id FROM sessions \
                     WHERE user_id = $1 AND app_source = $2 \
                     AND is_revoked = FALSE AND expires_at > NOW() \
                     ORDER BY created_at ASC \
                     LIMIT $3 \
                 )",
        )
        .bind(user_id)
        .bind(app_source)
        .bind(count)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to revoke oldest sessions: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }

    /// Get all active (non-expired, non-revoked) sessions for a user.
    /// Used by the "Active Sessions" API.
    pub async fn get_active_for_user(&self, user_id: Uuid) -> Result<Vec<Session>> {
        let rows = sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLUMNS} FROM sessions \
                 WHERE user_id = $1 AND is_revoked = FALSE AND expires_at > NOW() \
                 ORDER BY last_used DESC"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get active sessions: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// Revoke all sessions for a user except the specified session ID.
    /// Used by "Sign out everywhere".
    pub async fn revoke_all_except(&self, user_id: Uuid, keep_session_id: Uuid) -> Result<usize> {
        let result = sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE \
                 WHERE user_id = $1 AND id != $2 AND is_revoked = FALSE",
        )
        .bind(user_id)
        .bind(keep_session_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to revoke all except: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }

    /// List all active sessions across all users (admin).
    pub async fn list_all_active(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<Session>, usize)> {
        let (rows, total) = self.list_active_page(None, limit, offset).await?;
        Ok((rows.into_iter().map(|(s, _)| s).collect(), total))
    }

    /// One page of active sessions, newest first, with the owner's email, and the number of
    /// matches in total. `user_id` limits it to one user's sessions.
    pub async fn list_active_page(
        &self,
        user_id: Option<Uuid>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<(Session, Option<String>)>, usize)> {
        let now = chrono::Utc::now();
        let count_row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sessions \
             WHERE is_revoked = FALSE AND expires_at > $1 AND ($2::uuid IS NULL OR user_id = $2)",
        )
        .bind(now)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count sessions: {}", e)))?;

        let columns = SESSION_COLUMNS
            .split(',')
            .map(|c| format!("s.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let rows: Vec<SessionWithEmail> = sqlx::query_as(&format!(
            "SELECT {columns}, u.email AS user_email FROM sessions s \
             LEFT JOIN users u ON u.id = s.user_id \
             WHERE s.is_revoked = FALSE AND s.expires_at > $1 \
               AND ($2::uuid IS NULL OR s.user_id = $2) \
             ORDER BY s.created_at DESC, s.id LIMIT $3 OFFSET $4"
        ))
        .bind(now)
        .bind(user_id)
        .bind(limit as i64)
        .bind(offset as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list sessions: {}", e)))?;

        let sessions = rows
            .into_iter()
            .map(|r| (Session::from(r.row), r.user_email))
            .collect();
        Ok((sessions, count_row.0 as usize))
    }
}

#[derive(sqlx::FromRow)]
struct SessionWithEmail {
    #[sqlx(flatten)]
    row: SessionRow,
    user_email: Option<String>,
}

/// `auth_amr` as stored: NULL for a session that recorded no method.
fn amr_column(assurance: &SessionAssurance) -> Option<&[String]> {
    (!assurance.amr.is_empty()).then_some(&assurance.amr[..])
}

fn rotate_err(e: sqlx::Error) -> Error {
    Error::Storage(format!("Failed to rotate refresh token: {}", e))
}

/// Every `sessions` column that [`SessionRow`] reads, in struct order.
///
/// Used in place of `SELECT *` / `RETURNING *`, so a column added to the table
/// cannot silently change what the store reads. It is a compile-time constant
/// interpolated into SQL; user input is only ever bound as `$n`.
/// `tests/sessions_queries.rs` fails when this list and the table drift apart.
const SESSION_COLUMNS: &str = "id, user_id, refresh_token_hash, user_agent, ip_address, \
     created_at, last_used, expires_at, device_fingerprint, family_id, rotated_at, \
     is_revoked, rotation_count, device_name, device_type, os, browser, country, \
     country_code, city, org_id, org_type, app_source, client_id, absolute_expires_at, \
     auth_amr, auth_acr, auth_time, sso_org_id, auth_factor_ref, org_cap_at, org_idle_secs, \
     native";

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    refresh_token_hash: String,
    user_agent: Option<String>,
    ip_address: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    last_used: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    device_fingerprint: Option<String>,
    family_id: Option<Uuid>,
    rotated_at: Option<chrono::DateTime<chrono::Utc>>,
    is_revoked: bool,
    rotation_count: i32,
    device_name: Option<String>,
    device_type: Option<String>,
    os: Option<String>,
    browser: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    org_id: Option<Uuid>,
    org_type: Option<String>,
    app_source: Option<String>,
    client_id: Option<String>,
    absolute_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    auth_amr: Option<Vec<String>>,
    auth_acr: Option<String>,
    auth_time: Option<chrono::DateTime<chrono::Utc>>,
    sso_org_id: Option<Uuid>,
    auth_factor_ref: Option<String>,
    org_cap_at: Option<chrono::DateTime<chrono::Utc>>,
    org_idle_secs: Option<i32>,
    native: bool,
}

impl From<SessionRow> for Session {
    fn from(r: SessionRow) -> Self {
        Session {
            id: r.id,
            user_id: r.user_id,
            refresh_token_hash: r.refresh_token_hash,
            user_agent: r.user_agent,
            ip_address: r.ip_address,
            created_at: r.created_at,
            last_used: r.last_used,
            expires_at: r.expires_at,
            device_fingerprint: r.device_fingerprint,
            family_id: r.family_id,
            rotated_at: r.rotated_at,
            is_revoked: r.is_revoked,
            rotation_count: r.rotation_count.max(0) as u32,
            device_name: r.device_name,
            device_type: r.device_type,
            os: r.os,
            browser: r.browser,
            country: r.country,
            country_code: r.country_code,
            city: r.city,
            org_id: r.org_id,
            org_type: r.org_type,
            app_source: r.app_source,
            client_id: r.client_id,
            absolute_expires_at: r.absolute_expires_at,
            assurance: SessionAssurance {
                amr: r.auth_amr.unwrap_or_default(),
                acr: r.auth_acr,
                auth_time: r.auth_time,
            },
            sso_org_id: r.sso_org_id,
            auth_factor_ref: r.auth_factor_ref,
            org_cap_at: r.org_cap_at,
            org_idle_secs: r.org_idle_secs,
            native: r.native,
        }
    }
}

/// The session limits of organization `org_id`: its cap and idle limit,
/// `(None, None)` when it sets neither or does not exist.
async fn org_session_limits(
    conn: &mut PgConnection,
    org_id: Uuid,
) -> Result<(Option<chrono::Duration>, Option<i32>)> {
    let settings: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT settings FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to read the session limits: {}", e)))?;
    let settings: lullaby_common::OrganizationSettings = settings
        .and_then(|s| serde_json::from_value(s).ok())
        .unwrap_or_default();
    Ok((settings.session_cap(), settings.session_idle_secs()))
}

/// The stricter of two optional limits (`None` is no limit).
fn stricter<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
