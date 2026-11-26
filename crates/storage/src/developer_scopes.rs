//! The developer scope registry (Wave 4 item 3, commit M1; migration 080).
//!
//! A key or a machine app may hold only scopes named here and not retired. The registry keeps the
//! scopes of the services that verify keys (backendgo) out of Treato ID's code: a platform admin
//! registers them. Retiring a scope stops new credentials from holding it; stored credentials are
//! not rewritten, and every use intersects with the non-retired set (see
//! [`DeveloperScopeStore::active_among`]).

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use treato_common::Error;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DeveloperScope {
    pub name: String,
    pub description: String,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    /// The name does not match the scope pattern (`a:b`, lowercase, up to four segments).
    #[error("invalid scope name")]
    InvalidName,
    #[error("scope already registered")]
    Exists,
    #[error(transparent)]
    Storage(#[from] Error),
}

const COLUMNS: &str = "name, description, created_by, created_at, retired_at";

/// Longest description kept.
pub const MAX_DESCRIPTION_CHARS: usize = 300;

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

/// True for a name the registry accepts: `a:b`, lowercase letters, digits and underscores, the
/// first segment starting with a letter, two to four segments (the column's check, so a caller can
/// refuse before any query).
pub fn is_valid_name(name: &str) -> bool {
    let mut segments = name.split(':');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut chars = first.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_lowercase())
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return false;
    }
    let rest: Vec<&str> = segments.collect();
    (1..=3).contains(&rest.len())
        && rest.iter().all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

pub struct DeveloperScopeStore {
    pool: PgPool,
}

impl DeveloperScopeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Every scope by name, retired ones last when `include_retired`.
    pub async fn list(&self, include_retired: bool) -> Result<Vec<DeveloperScope>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM developer_scopes \
             WHERE ($1 OR retired_at IS NULL) ORDER BY retired_at IS NOT NULL, name"
        ))
        .bind(include_retired)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list developer scopes"))
    }

    pub async fn get(&self, name: &str) -> Result<Option<DeveloperScope>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM developer_scopes WHERE name = $1"
        ))
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a developer scope"))
    }

    pub async fn create(
        &self,
        name: &str,
        description: &str,
        created_by: Uuid,
    ) -> Result<DeveloperScope, ScopeError> {
        let description: String = description.chars().take(MAX_DESCRIPTION_CHARS).collect();
        match sqlx::query_as(&format!(
            "INSERT INTO developer_scopes (name, description, created_by) VALUES ($1, $2, $3) \
             RETURNING {COLUMNS}"
        ))
        .bind(name)
        .bind(description)
        .bind(created_by)
        .fetch_one(&self.pool)
        .await
        {
            Ok(row) => Ok(row),
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Err(ScopeError::Exists),
            Err(sqlx::Error::Database(db)) if db.is_check_violation() => {
                Err(ScopeError::InvalidName)
            }
            Err(e) => Err(ScopeError::Storage(storage("create a developer scope")(e))),
        }
    }

    /// Change a scope's description and whether it is retired (`retired` true sets
    /// `retired_at` when not already set, false clears it). `None` for an unknown scope.
    pub async fn update(
        &self,
        name: &str,
        description: Option<&str>,
        retired: Option<bool>,
    ) -> Result<Option<DeveloperScope>, Error> {
        let description: Option<String> =
            description.map(|d| d.chars().take(MAX_DESCRIPTION_CHARS).collect());
        sqlx::query_as(&format!(
            "UPDATE developer_scopes SET \
                 description = COALESCE($2, description), \
                 retired_at = CASE WHEN $3::boolean IS NULL THEN retired_at \
                                   WHEN $3 THEN COALESCE(retired_at, NOW()) ELSE NULL END \
             WHERE name = $1 RETURNING {COLUMNS}"
        ))
        .bind(name)
        .bind(description)
        .bind(retired)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("update a developer scope"))
    }

    /// The names among `names` that are registered and not retired, in the order given and
    /// without repeats. A caller that needs every name valid compares the length.
    pub async fn active_among(&self, names: &[String]) -> Result<Vec<String>, Error> {
        active_among(&self.pool, names).await
    }
}

/// [`DeveloperScopeStore::active_among`] on any executor, so a credential's own transaction
/// checks the registry in the same snapshot it writes in.
pub(crate) async fn active_among<'e, E>(db: E, names: &[String]) -> Result<Vec<String>, Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let live: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM developer_scopes WHERE name = ANY($1) AND retired_at IS NULL",
    )
    .bind(names)
    .fetch_all(db)
    .await
    .map_err(storage("check developer scopes"))?;
    let live: std::collections::HashSet<String> = live.into_iter().map(|r| r.0).collect();
    let mut seen = std::collections::HashSet::new();
    Ok(names
        .iter()
        .filter(|n| live.contains(*n) && seen.insert(n.as_str()))
        .cloned()
        .collect())
}

/// The names in `wanted` that are not registered or are retired, for an error that names them.
pub(crate) fn unregistered(wanted: &[String], active: &[String]) -> Vec<String> {
    let active: std::collections::HashSet<&str> = active.iter().map(String::as_str).collect();
    let mut seen = std::collections::HashSet::new();
    wanted
        .iter()
        .filter(|n| !active.contains(n.as_str()) && seen.insert(n.as_str()))
        .cloned()
        .collect()
}
