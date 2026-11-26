//! Step-up proofs: a short-lived token a session earns by proving a factor again, spent once by
//! the action it guards (`POST /account/step-up` makes them; console, reauth, SSO linking and
//! factor changes spend them). Only the token's hash is stored.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use treato_common::{Error, Result};
use uuid::Uuid;

/// A step-up proof to store (`POST /account/step-up`): the hash of its token, who and which
/// session it is for, its purpose, and how it was made.
#[derive(Debug, Clone)]
pub struct NewStepUpProof<'a> {
    pub token_hash: &'a str,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub purpose: &'a str,
    pub expires_at: DateTime<Utc>,
    /// `otp`, `passkey`, `totp` or `idp_reauth`; `None` for a proof Health's own flow made.
    pub method: Option<&'a str>,
    /// The organization a proof of an SSO-bound session is for (migration 069).
    pub sso_org_id: Option<Uuid>,
    /// The organization the proving passkey or authenticator app was checked to be anchored for,
    /// when it was checked (the anchored purposes, and every step-up of a bound session;
    /// migration 070).
    pub anchor_org_id: Option<Uuid>,
}

/// What a spent step-up proof said about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentStepUpProof {
    /// How the proof was made, when recorded.
    pub method: Option<String>,
    /// The organization the proof is for, when a bound session made it.
    pub sso_org_id: Option<Uuid>,
    /// The organization the proof's factor was checked to be anchored for, when it was checked.
    pub anchor_org_id: Option<Uuid>,
}

pub struct StepUpProofStore {
    pool: PgPool,
}

impl StepUpProofStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// A proof from the step-up route (`POST /account/step-up`).
    pub async fn insert_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO step_up_proofs (token_hash, user_id, session_id, purpose, expires_at) \
                 VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    /// [`Self::insert_step_up_proof`] with the method the proof was made by.
    pub async fn insert_step_up_proof_with(&self, proof: &NewStepUpProof<'_>) -> Result<()> {
        sqlx::query(
            "INSERT INTO step_up_proofs \
                 (token_hash, user_id, session_id, purpose, expires_at, method, sso_org_id, \
                  anchor_org_id) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(proof.token_hash)
        .bind(proof.user_id)
        .bind(proof.session_id)
        .bind(proof.purpose)
        .bind(proof.expires_at)
        .bind(proof.method)
        .bind(proof.sso_org_id)
        .bind(proof.anchor_org_id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    /// Spend a proof on the caller's transaction (`&mut tx`), so the action it guards commits
    /// with it: one `UPDATE ... RETURNING`, so a proof is spent once. `None` when it is unknown,
    /// spent, expired, or for another user, session or purpose, or when its session is no
    /// longer live or the account is not active: a proof minted just before a sign-out, a
    /// revocation or a suspension is worth nothing after it.
    pub async fn consume_step_up_proof_in(
        &self,
        conn: &mut sqlx::PgConnection,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<Option<SpentStepUpProof>> {
        let row: Option<(Option<String>, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
            "UPDATE step_up_proofs SET used_at = NOW() WHERE token_hash = $1 \
                 AND user_id = $2 AND session_id = $3 AND purpose = $4 \
                 AND used_at IS NULL AND expires_at > NOW() \
                 AND EXISTS (SELECT 1 FROM sessions s WHERE s.id = $3 AND s.user_id = $2 \
                             AND s.is_revoked = FALSE AND s.expires_at > NOW()) \
                 AND EXISTS (SELECT 1 FROM users u WHERE u.id = $2 AND u.status = 'active') \
                 RETURNING method, sso_org_id, anchor_org_id",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_error)?;
        Ok(
            row.map(|(method, sso_org_id, anchor_org_id)| SpentStepUpProof {
                method,
                sso_org_id,
                anchor_org_id,
            }),
        )
    }

    /// What [`Self::consume_step_up_proof_in`] would spend, without spending it: the same
    /// conditions, a `SELECT`. For a handler that must know a proof is good before it does costly
    /// work for the caller; the spend itself stays on the change's own transaction, so a proof
    /// that was spent in between is still refused there.
    pub async fn peek_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<Option<SpentStepUpProof>> {
        let row: Option<(Option<String>, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
            "SELECT p.method, p.sso_org_id, p.anchor_org_id FROM step_up_proofs p \
              WHERE p.token_hash = $1 AND p.user_id = $2 AND p.session_id = $3 \
                AND p.purpose = $4 AND p.used_at IS NULL AND p.expires_at > NOW() \
                AND EXISTS (SELECT 1 FROM sessions s WHERE s.id = $3 AND s.user_id = $2 \
                            AND s.is_revoked = FALSE AND s.expires_at > NOW()) \
                AND EXISTS (SELECT 1 FROM users u WHERE u.id = $2 AND u.status = 'active')",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(
            row.map(|(method, sso_org_id, anchor_org_id)| SpentStepUpProof {
                method,
                sso_org_id,
                anchor_org_id,
            }),
        )
    }

    /// Spend a proof on its own connection and say what it was (`/internal/step-up/consume`
    /// returns the organization it is for). `None` when it is unknown, spent, expired, or for
    /// another user, session or purpose.
    pub async fn consume_step_up_proof_spent(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<Option<SpentStepUpProof>> {
        let mut conn = self.pool.acquire().await.map_err(storage_error)?;
        self.consume_step_up_proof_in(&mut conn, token_hash, user_id, session_id, purpose)
            .await
    }

    /// [`Self::consume_step_up_proof_spent`], answering only whether the proof was spent.
    pub async fn consume_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<bool> {
        Ok(self
            .consume_step_up_proof_spent(token_hash, user_id, session_id, purpose)
            .await?
            .is_some())
    }
}

fn storage_error(error: sqlx::Error) -> Error {
    Error::Storage(format!("Step-up proof storage operation failed: {error}"))
}
