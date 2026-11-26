//! The email and SMS providers saved in the console (`messaging_providers`) and the last delivery
//! outcome per channel (`messaging_delivery_status`). See `lullaby_common::messaging`.
//!
//! A provider's secrets are one JSON object sealed as a whole with the store's `SecretBox`
//! (`messaging_secrets:<channel>:<slot>`, so a blob cannot be moved to another row). Only
//! [`StoredProvider::secrets`] holds them opened, and its `Debug` leaves them out; nothing in this
//! store hands them to a client. [`MessagingStore::fingerprint`] changes on every write: each
//! instance polls it and reloads its providers when it moves.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use lullaby_common::messaging::{Channel, DeliveryFailure, Secrets};
use lullaby_common::{Error, Result, SecretBox};
use sqlx::PgPool;
use uuid::Uuid;

use crate::secrets::crypto_err;

/// Associated data of `messaging_providers.secrets`.
pub fn aad_messaging_secrets(channel: &str, slot: &str) -> String {
    format!("messaging_secrets:{channel}:{slot}")
}

fn db(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

/// A saved provider with its secrets opened. Never returned to a client as it is.
#[derive(Clone)]
pub struct StoredProvider {
    pub channel: Channel,
    pub slot: String,
    /// The provider kind's config name (`resend`, `twilio`, ...).
    pub provider: String,
    pub settings: serde_json::Value,
    pub secrets: Secrets,
    /// The sealed secrets did not open (a master key was dropped too early, or the blob was
    /// moved from another row): `secrets` is empty and the provider must not be used.
    pub secrets_unreadable: bool,
    /// What may be shown of each secret: `{"<name>": {"last4": "abcd"|null, "set_at": "..."}}`.
    pub secret_hints: serde_json::Value,
    pub version: i64,
    pub updated_by: Option<Uuid>,
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for StoredProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredProvider")
            .field("channel", &self.channel)
            .field("slot", &self.slot)
            .field("provider", &self.provider)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    channel: String,
    slot: String,
    provider: String,
    settings: serde_json::Value,
    secrets: String,
    secret_hints: serde_json::Value,
    version: i64,
    updated_by: Option<Uuid>,
    updated_at: DateTime<Utc>,
}

/// What `save` writes. `secrets` is the plaintext map; the store seals it.
pub struct SaveProvider<'a> {
    pub channel: Channel,
    pub slot: &'a str,
    pub provider: &'a str,
    pub settings: serde_json::Value,
    pub secrets: &'a Secrets,
    pub secret_hints: serde_json::Value,
    pub updated_by: Uuid,
}

/// The last delivery outcome of a channel.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DeliveryStatus {
    pub channel: String,
    pub provider: String,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_failure_at: Option<DateTime<Utc>>,
    pub last_error_class: Option<String>,
    pub last_error: Option<String>,
    pub updated_at: DateTime<Utc>,
}

const COLUMNS: &str =
    "channel, slot, provider, settings, secrets, secret_hints, version, updated_by, updated_at";

pub struct MessagingStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

impl MessagingStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    fn open(&self, row: Row) -> Result<StoredProvider> {
        let channel = Channel::parse(&row.channel)
            .ok_or_else(|| Error::Storage("unknown messaging channel".to_string()))?;
        let opened: Option<Secrets> = if row.secrets.is_empty() {
            Some(Secrets::new())
        } else {
            self.secrets
                .decrypt(
                    &row.secrets,
                    &aad_messaging_secrets(&row.channel, &row.slot),
                )
                .ok()
                .and_then(|json| serde_json::from_str(&json).ok())
        };
        let secrets_unreadable = opened.is_none();
        Ok(StoredProvider {
            channel,
            slot: row.slot,
            provider: row.provider,
            settings: row.settings,
            secrets: opened.unwrap_or_default(),
            secrets_unreadable,
            secret_hints: row.secret_hints,
            version: row.version,
            updated_by: row.updated_by,
            updated_at: row.updated_at,
        })
    }

    /// The provider saved for `channel` in `slot`, secrets opened.
    pub async fn get(&self, channel: Channel, slot: &str) -> Result<Option<StoredProvider>> {
        let row: Option<Row> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM messaging_providers WHERE channel = $1 AND slot = $2"
        ))
        .bind(channel.as_str())
        .bind(slot)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read messaging provider"))?;
        row.map(|r| self.open(r)).transpose()
    }

    /// Save (create or replace) the provider of `channel` in `slot`. The secrets are sealed here.
    pub async fn save(&self, p: &SaveProvider<'_>) -> Result<StoredProvider> {
        let channel = p.channel.as_str();
        let plain = serde_json::to_string(p.secrets)
            .map_err(|_| Error::Storage("could not encode the secrets".to_string()))?;
        let sealed = if p.secrets.is_empty() {
            String::new()
        } else {
            self.secrets
                .encrypt(&plain, &aad_messaging_secrets(channel, p.slot))
                .map_err(crypto_err)?
        };
        let row: Row = sqlx::query_as(&format!(
            "INSERT INTO messaging_providers \
                 (channel, slot, provider, settings, secrets, secret_hints, updated_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (channel, slot) DO UPDATE SET \
                 provider = EXCLUDED.provider, settings = EXCLUDED.settings, \
                 secrets = EXCLUDED.secrets, secret_hints = EXCLUDED.secret_hints, \
                 updated_by = EXCLUDED.updated_by, updated_at = now(), \
                 version = nextval('messaging_provider_version_seq') \
             RETURNING {COLUMNS}"
        ))
        .bind(channel)
        .bind(p.slot)
        .bind(p.provider)
        .bind(&p.settings)
        .bind(&sealed)
        .bind(&p.secret_hints)
        .bind(p.updated_by)
        .fetch_one(&self.pool)
        .await
        .map_err(db("save messaging provider"))?;
        self.open(row)
    }

    /// Remove the saved provider of `channel` in `slot`; the channel falls back to the
    /// environment. False when none was saved.
    pub async fn delete(&self, channel: Channel, slot: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM messaging_providers WHERE channel = $1 AND slot = $2")
            .bind(channel.as_str())
            .bind(slot)
            .execute(&self.pool)
            .await
            .map_err(db("delete messaging provider"))?;
        Ok(done.rows_affected() > 0)
    }

    /// `(highest version, row count)`: changes on every save and delete.
    pub async fn fingerprint(&self) -> Result<(i64, i64)> {
        sqlx::query_as("SELECT COALESCE(max(version), 0), count(*) FROM messaging_providers")
            .fetch_one(&self.pool)
            .await
            .map_err(db("read messaging fingerprint"))
    }

    /// `messaging_providers.secrets` exactly as stored. For tests and diagnostics.
    pub async fn raw_secrets(&self, channel: Channel, slot: &str) -> Result<Option<String>> {
        sqlx::query_scalar(
            "SELECT secrets FROM messaging_providers WHERE channel = $1 AND slot = $2",
        )
        .bind(channel.as_str())
        .bind(slot)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read raw messaging secrets"))
    }

    /// Record one delivery attempt of `channel` through `provider`: a success sets
    /// `last_success_at`, a failure `last_failure_at` and its class and reason.
    pub async fn record_delivery(
        &self,
        channel: Channel,
        provider: &str,
        outcome: std::result::Result<(), &DeliveryFailure>,
    ) -> Result<()> {
        let q = match outcome {
            Ok(()) => sqlx::query(
                "INSERT INTO messaging_delivery_status (channel, provider, last_success_at) \
                 VALUES ($1, $2, now()) \
                 ON CONFLICT (channel) DO UPDATE SET provider = EXCLUDED.provider, \
                     last_success_at = now(), updated_at = now()",
            )
            .bind(channel.as_str())
            .bind(provider),
            Err(f) => sqlx::query(
                "INSERT INTO messaging_delivery_status \
                     (channel, provider, last_failure_at, last_error_class, last_error) \
                 VALUES ($1, $2, now(), $3, $4) \
                 ON CONFLICT (channel) DO UPDATE SET provider = EXCLUDED.provider, \
                     last_failure_at = now(), last_error_class = EXCLUDED.last_error_class, \
                     last_error = EXCLUDED.last_error, updated_at = now()",
            )
            .bind(channel.as_str())
            .bind(provider)
            .bind(f.class.as_str())
            .bind(f.detail.chars().take(200).collect::<String>()),
        };
        q.execute(&self.pool)
            .await
            .map_err(db("record messaging delivery"))?;
        Ok(())
    }

    /// The last delivery outcome of `channel`.
    pub async fn delivery_status(&self, channel: Channel) -> Result<Option<DeliveryStatus>> {
        sqlx::query_as(
            "SELECT channel, provider, last_success_at, last_failure_at, last_error_class, \
                    last_error, updated_at \
             FROM messaging_delivery_status WHERE channel = $1",
        )
        .bind(channel.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read messaging delivery status"))
    }
}
