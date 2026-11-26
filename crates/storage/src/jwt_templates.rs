//! JWT templates, one per application (Wave 4 item 2, commit T1; migration 079).
//!
//! The store holds the validated `claims` object as JSON and returns it as it was stored; the
//! model that decides what is valid (`lullaby_common::jwt_template`) sits above it, and every
//! reader validates again, so a row edited by hand is never trusted for being in the table.
//!
//! Writes are optimistic: the caller sends the `version` it read (0 when it saw no template) and
//! the write happens only if the row is still at that version, in one statement.

use chrono::{DateTime, Utc};
use lullaby_common::Error;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// A stored template.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct StoredTemplate {
    pub client_id: String,
    pub claims: Value,
    pub version: i32,
    pub updated_by: Option<Uuid>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    /// The row is not at the version the caller saw. `current` is the version stored now, or
    /// `None` when there is no template.
    #[error("the template changed since it was read")]
    VersionMismatch { current: Option<i32> },
    /// No such client.
    #[error("no such client")]
    ClientNotFound,
    /// The column's 4 KiB check refused the document (the model refuses it first).
    #[error("the template is too large")]
    TooLarge,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    NotFound,
    /// A version was given and the row is at another.
    VersionMismatch,
}

pub struct JwtTemplateStore {
    pool: PgPool,
}

const COLUMNS: &str = "client_id, claims, version, updated_by, updated_at";

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

impl JwtTemplateStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The template of `client_id`, if it has one. Every mint with a client id reads this (one
    /// primary-key lookup, no cache).
    pub async fn get(&self, client_id: &str) -> Result<Option<StoredTemplate>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM jwt_templates WHERE client_id = $1"
        ))
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a JWT template"))
    }

    /// Create (`expected_version` 0) or replace (the version the caller read) the template of a
    /// client, and return it. One statement: an insert that does nothing when a row exists, or an
    /// update that matches only the expected version, so of several writers with the same version
    /// exactly one wins.
    pub async fn save(
        &self,
        client_id: &str,
        claims: &Value,
        expected_version: i32,
        updated_by: Option<Uuid>,
    ) -> Result<StoredTemplate, SaveError> {
        let saved: Result<Option<StoredTemplate>, sqlx::Error> = if expected_version == 0 {
            sqlx::query_as(&format!(
                "INSERT INTO jwt_templates (client_id, claims, updated_by) VALUES ($1, $2, $3) \
                 ON CONFLICT (client_id) DO NOTHING RETURNING {COLUMNS}"
            ))
            .bind(client_id)
            .bind(claims)
            .bind(updated_by)
            .fetch_optional(&self.pool)
            .await
        } else {
            sqlx::query_as(&format!(
                "UPDATE jwt_templates SET claims = $2, version = version + 1, updated_by = $3, \
                 updated_at = NOW() WHERE client_id = $1 AND version = $4 RETURNING {COLUMNS}"
            ))
            .bind(client_id)
            .bind(claims)
            .bind(updated_by)
            .bind(expected_version)
            .fetch_optional(&self.pool)
            .await
        };
        match saved {
            Ok(Some(row)) => Ok(row),
            Ok(None) => {
                let current = self.get(client_id).await?.map(|t| t.version);
                Err(SaveError::VersionMismatch { current })
            }
            Err(sqlx::Error::Database(db)) if db.is_foreign_key_violation() => {
                Err(SaveError::ClientNotFound)
            }
            Err(sqlx::Error::Database(db)) if db.is_check_violation() => Err(SaveError::TooLarge),
            Err(e) => Err(SaveError::Storage(storage("save a JWT template")(e))),
        }
    }

    /// Remove the template, only at `expected_version` when one is given.
    pub async fn delete(
        &self,
        client_id: &str,
        expected_version: Option<i32>,
    ) -> Result<DeleteOutcome, Error> {
        let removed = sqlx::query(
            "DELETE FROM jwt_templates WHERE client_id = $1 \
             AND ($2::int IS NULL OR version = $2)",
        )
        .bind(client_id)
        .bind(expected_version)
        .execute(&self.pool)
        .await
        .map_err(storage("delete a JWT template"))?;
        if removed.rows_affected() > 0 {
            return Ok(DeleteOutcome::Deleted);
        }
        Ok(match (expected_version, self.get(client_id).await?) {
            (Some(_), Some(_)) => DeleteOutcome::VersionMismatch,
            _ => DeleteOutcome::NotFound,
        })
    }
}
