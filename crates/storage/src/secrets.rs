//! Secrets at rest: the associated-data scheme shared by every store that encrypts a column, and
//! the rotation and status queries behind `POST /admin/secrets/rotate` and
//! `GET /admin/secrets/status` (migration 031).
//!
//! Wrapping on write and unwrapping on read live in the stores themselves (`UserStore`,
//! `WebhookStore`, `OrganizationStore`); this module walks the same four columns to move rows
//! onto the active key. A row is rewritten with a compare-and-swap on its old value, so a
//! rotation never overwrites a concurrent change; such a row is counted as `skipped` and the
//! next pass picks it up. A row that cannot be opened (its key was dropped too early) is counted
//! as `failed` and left untouched.

use std::sync::Arc;

use serde::Serialize;
use sqlx::PgPool;
use treato_common::crypto::CryptoError;
use treato_common::{Error, Result, SecretBox};
use uuid::Uuid;

/// Rows rewritten per query.
pub const ROTATE_BATCH: i64 = 500;

pub const STORE_TOTP: &str = "users.totp_secret";
pub const STORE_BACKUP: &str = "users.backup_codes";
pub const STORE_WEBHOOK: &str = "webhooks.secret";
pub const STORE_SSO: &str = "organizations.sso_config";
pub const STORE_SSO_DRAFT: &str = "sso_config_drafts.config";
/// The sealed private half of the signing keys (Wave 4, K5). Counted and re-sealed like the other
/// columns, with one difference: only values that already are `v1.` blobs are ever touched.
pub const STORE_SIGNING_KEY: &str = "signing_keys.private_sealed";
/// The sealed private half of an organization's SAML service-provider key (phase C, C1). Walked
/// like `signing_keys.private_sealed`: only values that already are `v1.` blobs are touched.
pub const STORE_SAML_SP_KEY: &str = "saml_sp_keys.private_sealed";
/// The sealed API key, HEC token or HMAC key of a log stream (Wave 4, E3a). Walked like
/// `webhooks.secret`, paged by id.
pub const STORE_LOG_STREAM: &str = "log_streams.secret";
/// The sealed raw authorization code of a completed Health OTP challenge (migration 104), kept so
/// a repeated verify returns the same code. Walked like `webhooks.secret`, paged by challenge id.
pub const STORE_HEALTH_OTP_CODE: &str = "health_otp_challenges.authorization_code_sealed";
/// The sealed token pair of a Health code exchange for its 120-second recovery window
/// (migration 104). Walked like `webhooks.secret`, paged by the code's hash.
pub const STORE_EXCHANGE_RESPONSE: &str = "authorization_codes.exchange_response_sealed";

/// Associated data of `users.totp_secret`.
pub fn aad_totp_secret(user_id: Uuid) -> String {
    format!("totp_secret:{user_id}")
}

/// Associated data of `users.backup_codes`.
pub fn aad_backup_codes(user_id: Uuid) -> String {
    format!("backup_codes:{user_id}")
}

/// Associated data of `webhooks.secret`.
pub fn aad_webhook_secret(webhook_id: Uuid) -> String {
    format!("webhook_secret:{webhook_id}")
}

/// Prefix of the associated data inside `organizations.sso_config` (`SecretBox::seal_json`
/// appends `:<json key>`).
pub fn aad_sso_config(org_id: Uuid) -> String {
    format!("sso_config:{org_id}")
}

/// Prefix of the associated data inside `sso_config_drafts.config`. It differs from
/// [`aad_sso_config`], so a sealed draft cannot be copied into the live column (or the reverse)
/// without being re-sealed.
pub fn aad_sso_config_draft(org_id: Uuid) -> String {
    format!("sso_config_draft:{org_id}")
}

/// Associated data of `signing_keys.private_sealed`: a blob sealed for one `kid` does not open
/// for another.
pub fn aad_signing_key(kid: &str) -> String {
    format!("signing_key:{kid}")
}

/// Associated data of `saml_sp_keys.private_sealed`: a blob sealed for one organization's key
/// does not open for another organization or another row.
pub fn aad_saml_sp_key(org_id: Uuid, key_id: Uuid) -> String {
    format!("saml_sp_key:{org_id}:{key_id}")
}

/// Associated data of `log_streams.secret`: a blob sealed for one stream does not open for another.
pub fn aad_log_stream_secret(stream_id: Uuid) -> String {
    format!("log_stream_secret:{stream_id}")
}

/// Associated data of `health_otp_challenges.authorization_code_sealed`: a blob sealed for one
/// challenge does not open for another.
pub fn aad_health_otp_code(challenge_id: &str) -> String {
    format!("health_otp_challenges.authorization_code:{challenge_id}")
}

/// Associated data of `authorization_codes.exchange_response_sealed`: `code_hash` is the stored
/// primary key of the code (`sha256_hex` of the code), so a blob sealed for one code does not open
/// for another.
pub fn aad_exchange_response(code_hash: &str) -> String {
    format!("authorization_codes.exchange_response:{code_hash}")
}

/// Storage error for a failed seal or open. The text names no value and no key bytes.
pub fn crypto_err(e: CryptoError) -> Error {
    Error::Storage(format!("Secret encryption failed: {e}"))
}

fn db_err(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

/// What one column holds, counted (never the values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreCounts {
    pub store: &'static str,
    /// Rows holding a secret.
    pub total: i64,
    /// Rows still plaintext (written before secrets at rest).
    pub plaintext: i64,
    /// Rows encrypted under a key id other than the active one.
    pub other_kid: i64,
    /// Rows that hold a value which should be a sealed blob and is not (only `signing_keys`: a
    /// plaintext key or a look-alike planted by someone with write access). Not a straggler: a
    /// rotation never seals it, because sealing would make a planted key look trusted. It is
    /// reported so an operator can look at it, and it keeps `safe_to_drop_old_keys` false.
    pub untrusted: i64,
}

impl StoreCounts {
    /// Rows a rotation would rewrite.
    pub fn stragglers(&self) -> i64 {
        self.plaintext + self.other_kid
    }
}

/// A row of `secret_key_versions`.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct KeyVersion {
    pub kid: String,
    pub activated_at: chrono::DateTime<chrono::Utc>,
    pub retired_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `GET /admin/secrets/status`.
#[derive(Debug, Clone, Serialize)]
pub struct SecretsStatus {
    /// False when `SECRETS_MASTER_KEYS` is unset: values are stored as they are.
    pub enabled: bool,
    pub active_kid: Option<String>,
    /// Every listed key id, active first.
    pub kids: Vec<String>,
    pub stores: Vec<StoreCounts>,
    /// Sum of `plaintext + other_kid`.
    pub stragglers: i64,
    /// Encryption is on and no row is left on another key or plaintext: every key but the
    /// active one can be removed from `SECRETS_MASTER_KEYS`.
    pub safe_to_drop_old_keys: bool,
    /// Key ids seen by a rotation so far.
    pub key_versions: Vec<KeyVersion>,
}

/// What a rotation did to one column.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RotateCounts {
    pub store: &'static str,
    /// Rows rewritten under the active key.
    pub rotated: i64,
    /// Rows that could not be opened with any listed key; left as they were.
    pub failed: i64,
    /// Rows that changed while we worked on them; the next pass takes them.
    pub skipped: i64,
}

/// `POST /admin/secrets/rotate`.
#[derive(Debug, Clone, Serialize)]
pub struct RotationReport {
    pub active_kid: String,
    pub stores: Vec<RotateCounts>,
}

impl RotationReport {
    pub fn rotated(&self) -> i64 {
        self.stores.iter().map(|s| s.rotated).sum()
    }
    pub fn failed(&self) -> i64 {
        self.stores.iter().map(|s| s.failed).sum()
    }
}

pub struct SecretsStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

impl SecretsStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    /// `v1.<active kid>.`, or `v1.` when no keys are configured (so nothing counts as "other").
    fn active_prefix(&self) -> String {
        match self.secrets.active_kid() {
            Some(kid) => format!("v1.{kid}."),
            None => "v1.".to_string(),
        }
    }

    // ---- diagnostics ----

    /// `users.totp_secret` exactly as stored (ciphertext when encryption is on). For tests and
    /// diagnostics; every product path reads through `UserStore`.
    pub async fn raw_totp_secret(&self, user_id: Uuid) -> Result<Option<String>> {
        let row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT totp_secret FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err("read raw totp secret"))?;
        Ok(row.and_then(|r| r.0))
    }

    /// `users.backup_codes` exactly as stored. For tests and diagnostics.
    pub async fn raw_backup_codes(&self, user_id: Uuid) -> Result<Option<serde_json::Value>> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT backup_codes FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err("read raw backup codes"))?;
        Ok(row.map(|r| r.0))
    }

    // ---- status ----

    pub async fn status(&self) -> Result<SecretsStatus> {
        let prefix = self.active_prefix();
        let stores = vec![
            self.count_text(STORE_TOTP, "users", "totp_secret", &prefix)
                .await?,
            self.count_backup_codes(&prefix).await?,
            self.count_text(STORE_WEBHOOK, "webhooks", "secret", &prefix)
                .await?,
            self.count_sso().await?,
            self.count_sso_drafts().await?,
            self.count_signing_keys(&prefix).await?,
            self.count_text(STORE_LOG_STREAM, "log_streams", "secret", &prefix)
                .await?,
            self.count_saml_sp_keys(&prefix).await?,
            self.count_text(
                STORE_HEALTH_OTP_CODE,
                "health_otp_challenges",
                "authorization_code_sealed",
                &prefix,
            )
            .await?,
            self.count_text(
                STORE_EXCHANGE_RESPONSE,
                "authorization_codes",
                "exchange_response_sealed",
                &prefix,
            )
            .await?,
        ];
        let key_versions: Vec<KeyVersion> = sqlx::query_as(
            "SELECT kid, activated_at, retired_at FROM secret_key_versions \
             ORDER BY activated_at, kid",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("read key versions"))?;
        let stragglers: i64 = stores.iter().map(StoreCounts::stragglers).sum();
        let untrusted: i64 = stores.iter().map(|s| s.untrusted).sum();
        Ok(SecretsStatus {
            enabled: self.secrets.is_enabled(),
            active_kid: self.secrets.active_kid().map(str::to_string),
            kids: self
                .secrets
                .kids()
                .into_iter()
                .map(str::to_string)
                .collect(),
            stragglers,
            safe_to_drop_old_keys: self.secrets.is_enabled() && stragglers == 0 && untrusted == 0,
            stores,
            key_versions,
        })
    }

    async fn count_text(
        &self,
        store: &'static str,
        table: &'static str,
        column: &'static str,
        prefix: &str,
    ) -> Result<StoreCounts> {
        // `table` and `column` are constants of this module, never request input.
        let sql = format!(
            "SELECT count(*) FILTER (WHERE {column} IS NOT NULL AND {column} <> ''), \
                    count(*) FILTER (WHERE {column} <> '' AND NOT starts_with({column}, 'v1.')), \
                    count(*) FILTER (WHERE starts_with({column}, 'v1.') \
                                       AND NOT starts_with({column}, $1)) \
             FROM {table}"
        );
        let (total, plaintext, other_kid): (i64, i64, i64) = sqlx::query_as(&sql)
            .bind(prefix)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err("count secrets"))?;
        Ok(StoreCounts {
            store,
            total,
            plaintext,
            other_kid,
            untrusted: 0,
        })
    }

    /// `signing_keys.private_sealed`: rows holding a value are `total`; a value that is not a
    /// `v1.` blob is `untrusted` (never `plaintext`), a blob under another key id is `other_kid`.
    async fn count_signing_keys(&self, prefix: &str) -> Result<StoreCounts> {
        let (total, other_kid, untrusted): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE private_sealed IS NOT NULL AND private_sealed <> ''), \
                    count(*) FILTER (WHERE starts_with(private_sealed, 'v1.') \
                                       AND NOT starts_with(private_sealed, $1)), \
                    count(*) FILTER (WHERE private_sealed <> '' \
                                       AND NOT starts_with(private_sealed, 'v1.')) \
             FROM signing_keys",
        )
        .bind(prefix)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err("count signing keys"))?;
        Ok(StoreCounts {
            store: STORE_SIGNING_KEY,
            total,
            plaintext: 0,
            other_kid,
            untrusted,
        })
    }

    /// `saml_sp_keys.private_sealed`, counted like the signing keys: a value that is not a `v1.`
    /// blob is `untrusted`, a blob under another key id is `other_kid`.
    async fn count_saml_sp_keys(&self, prefix: &str) -> Result<StoreCounts> {
        let (total, other_kid, untrusted): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE private_sealed IS NOT NULL AND private_sealed <> ''), \
                    count(*) FILTER (WHERE starts_with(private_sealed, 'v1.') \
                                       AND NOT starts_with(private_sealed, $1)), \
                    count(*) FILTER (WHERE private_sealed <> '' \
                                       AND NOT starts_with(private_sealed, 'v1.')) \
             FROM saml_sp_keys",
        )
        .bind(prefix)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err("count SAML SP keys"))?;
        Ok(StoreCounts {
            store: STORE_SAML_SP_KEY,
            total,
            plaintext: 0,
            other_kid,
            untrusted,
        })
    }

    async fn count_backup_codes(&self, prefix: &str) -> Result<StoreCounts> {
        let (total, plaintext, other_kid): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE (jsonb_typeof(backup_codes) = 'array' \
                                            AND jsonb_array_length(backup_codes) > 0) \
                                        OR jsonb_typeof(backup_codes) = 'string'), \
                    count(*) FILTER (WHERE jsonb_typeof(backup_codes) = 'array' \
                                       AND jsonb_array_length(backup_codes) > 0), \
                    count(*) FILTER (WHERE jsonb_typeof(backup_codes) = 'string' \
                                       AND NOT starts_with(backup_codes #>> '{}', $1)) \
             FROM users",
        )
        .bind(prefix)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err("count backup codes"))?;
        Ok(StoreCounts {
            store: STORE_BACKUP,
            total,
            plaintext,
            other_kid,
            untrusted: 0,
        })
    }

    /// `sso_config` is counted in Rust: the secrets sit at arbitrary depth in a small table.
    async fn count_sso(&self) -> Result<StoreCounts> {
        self.count_json(STORE_SSO, SsoColumn::Live).await
    }

    /// The drafts of the SSO connections, counted the same way.
    async fn count_sso_drafts(&self) -> Result<StoreCounts> {
        self.count_json(STORE_SSO_DRAFT, SsoColumn::Draft).await
    }

    async fn count_json(&self, store: &'static str, column: SsoColumn) -> Result<StoreCounts> {
        let mut counts = StoreCounts {
            store,
            total: 0,
            plaintext: 0,
            other_kid: 0,
            untrusted: 0,
        };
        let mut last = Uuid::nil();
        loop {
            let page = self.sso_page(column, last).await?;
            for (id, doc) in &page {
                last = *id;
                let (all, plain, other) = self.secrets.json_secret_counts(doc);
                if all > 0 {
                    counts.total += 1;
                }
                if plain > 0 {
                    counts.plaintext += 1;
                } else if other > 0 {
                    counts.other_kid += 1;
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    async fn sso_page(
        &self,
        column: SsoColumn,
        after: Uuid,
    ) -> Result<Vec<(Uuid, serde_json::Value)>> {
        sqlx::query_as(match column {
            SsoColumn::Live => {
                "SELECT id, sso_config FROM organizations \
                 WHERE id > $1 AND sso_config IS NOT NULL ORDER BY id LIMIT $2"
            }
            SsoColumn::Draft => {
                "SELECT organization_id, config FROM sso_config_drafts \
                 WHERE organization_id > $1 ORDER BY organization_id LIMIT $2"
            }
        })
        .bind(after)
        .bind(ROTATE_BATCH)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err("read sso configs"))
    }

    // ---- rotation ----

    /// Move every secret that is plaintext or under another key onto the active key, in batches
    /// of [`ROTATE_BATCH`]. Errors when no keys are configured. Safe to run twice and while the
    /// service is serving requests.
    pub async fn rotate_all(&self) -> Result<RotationReport> {
        let active = self
            .secrets
            .active_kid()
            .ok_or_else(|| Error::Validation("SECRETS_MASTER_KEYS is not set".to_string()))?
            .to_string();
        self.register_keys(&active).await?;
        let stores = vec![
            self.rotate_totp().await?,
            self.rotate_backup_codes().await?,
            self.rotate_webhooks().await?,
            self.rotate_sso().await?,
            self.rotate_sso_drafts().await?,
            self.rotate_signing_keys().await?,
            self.rotate_log_streams().await?,
            self.rotate_saml_sp_keys().await?,
            self.rotate_text_by_key(
                STORE_HEALTH_OTP_CODE,
                TextColumn {
                    table: "health_otp_challenges",
                    key: "id",
                    value: "authorization_code_sealed",
                },
                aad_health_otp_code,
            )
            .await?,
            self.rotate_text_by_key(
                STORE_EXCHANGE_RESPONSE,
                TextColumn {
                    table: "authorization_codes",
                    key: "code",
                    value: "exchange_response_sealed",
                },
                aad_exchange_response,
            )
            .await?,
        ];
        tracing::info!(
            active_kid = %active,
            rotated = stores.iter().map(|s| s.rotated).sum::<i64>(),
            failed = stores.iter().map(|s| s.failed).sum::<i64>(),
            "Secrets rotation finished"
        );
        Ok(RotationReport {
            active_kid: active,
            stores,
        })
    }

    /// Record the configured key ids: the active one live, every other one retired.
    pub async fn register_keys(&self, active: &str) -> Result<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(db_err("begin key registration"))?;
        for kid in self.secrets.kids() {
            sqlx::query("INSERT INTO secret_key_versions (kid) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(kid)
                .execute(&mut *tx)
                .await
                .map_err(db_err("register key id"))?;
        }
        sqlx::query("UPDATE secret_key_versions SET retired_at = NULL WHERE kid = $1")
            .bind(active)
            .execute(&mut *tx)
            .await
            .map_err(db_err("mark active key"))?;
        sqlx::query(
            "UPDATE secret_key_versions SET retired_at = COALESCE(retired_at, NOW()) \
             WHERE kid <> $1",
        )
        .bind(active)
        .execute(&mut *tx)
        .await
        .map_err(db_err("retire old keys"))?;
        tx.commit().await.map_err(db_err("commit key registration"))
    }

    async fn rotate_totp(&self) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let mut counts = RotateCounts {
            store: STORE_TOTP,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, totp_secret FROM users \
                 WHERE id > $1 AND totp_secret IS NOT NULL AND totp_secret <> '' \
                   AND NOT starts_with(totp_secret, $2) ORDER BY id LIMIT $3",
            )
            .bind(last)
            .bind(&prefix)
            .bind(ROTATE_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("read totp secrets"))?;
            for (id, old) in &page {
                last = *id;
                match self.secrets.rotate(old, &aad_totp_secret(*id)) {
                    Ok(new) => {
                        let done = sqlx::query(
                            "UPDATE users SET totp_secret = $3 WHERE id = $1 AND totp_secret = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(&new)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate totp secret"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    async fn rotate_backup_codes(&self) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let mut counts = RotateCounts {
            store: STORE_BACKUP,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page: Vec<(Uuid, serde_json::Value)> = sqlx::query_as(
                "SELECT id, backup_codes FROM users WHERE id > $1 AND \
                   ((jsonb_typeof(backup_codes) = 'array' AND jsonb_array_length(backup_codes) > 0) \
                    OR (jsonb_typeof(backup_codes) = 'string' \
                        AND NOT starts_with(backup_codes #>> '{}', $2))) \
                 ORDER BY id LIMIT $3",
            )
            .bind(last)
            .bind(&prefix)
            .bind(ROTATE_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("read backup codes"))?;
            for (id, old) in &page {
                last = *id;
                let aad = aad_backup_codes(*id);
                let new = match old {
                    serde_json::Value::String(blob) => self.secrets.rotate(blob, &aad),
                    other => self.secrets.encrypt(&other.to_string(), &aad),
                };
                match new {
                    Ok(new) => {
                        let done = sqlx::query(
                            "UPDATE users SET backup_codes = $3 WHERE id = $1 AND backup_codes = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(serde_json::Value::String(new))
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate backup codes"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    async fn rotate_webhooks(&self) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let mut counts = RotateCounts {
            store: STORE_WEBHOOK,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, secret FROM webhooks \
                 WHERE id > $1 AND secret <> '' AND NOT starts_with(secret, $2) \
                 ORDER BY id LIMIT $3",
            )
            .bind(last)
            .bind(&prefix)
            .bind(ROTATE_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("read webhook secrets"))?;
            for (id, old) in &page {
                last = *id;
                match self.secrets.rotate(old, &aad_webhook_secret(*id)) {
                    Ok(new) => {
                        let done = sqlx::query(
                            "UPDATE webhooks SET secret = $3 WHERE id = $1 AND secret = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(&new)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate webhook secret"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    async fn rotate_sso(&self) -> Result<RotateCounts> {
        let mut counts = RotateCounts {
            store: STORE_SSO,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page = self.sso_page(SsoColumn::Live, last).await?;
            for (id, old) in &page {
                last = *id;
                let mut doc = old.clone();
                match self.secrets.rotate_json(&mut doc, &aad_sso_config(*id)) {
                    Ok(false) => {}
                    Ok(true) => {
                        let done = sqlx::query(
                            "UPDATE organizations SET sso_config = $3 \
                             WHERE id = $1 AND sso_config = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(&doc)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate sso config"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    /// `log_streams.secret`, paged by id, like `webhooks.secret`: a plaintext value is sealed, a
    /// blob on another key moves to the active one, and a blob that does not open under its own
    /// stream's associated data is `failed` and left as it was.
    async fn rotate_log_streams(&self) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let mut counts = RotateCounts {
            store: STORE_LOG_STREAM,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, secret FROM log_streams \
                 WHERE id > $1 AND secret <> '' AND NOT starts_with(secret, $2) \
                 ORDER BY id LIMIT $3",
            )
            .bind(last)
            .bind(&prefix)
            .bind(ROTATE_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("read log stream secrets"))?;
            for (id, old) in &page {
                last = *id;
                match self.secrets.rotate(old, &aad_log_stream_secret(*id)) {
                    Ok(new) => {
                        let done = sqlx::query(
                            "UPDATE log_streams SET secret = $3 WHERE id = $1 AND secret = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(&new)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate log stream secret"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    /// A text column sealed under an associated data built from the row's text key
    /// (`health_otp_challenges.authorization_code_sealed` by challenge id,
    /// `authorization_codes.exchange_response_sealed` by the code's hash), paged by that key like
    /// `webhooks.secret`: a plaintext value is sealed, a blob on another key moves to the active
    /// one, and a blob that does not open under its own row's associated data is `failed` and left
    /// as it was.
    async fn rotate_text_by_key(
        &self,
        store: &'static str,
        column: TextColumn,
        aad: fn(&str) -> String,
    ) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let TextColumn { table, key, value } = column;
        let mut counts = RotateCounts {
            store,
            ..Default::default()
        };
        let mut last = String::new();
        // `table`, `key` and `value` are constants of this module, never request input.
        let read = format!(
            "SELECT {key}, {value} FROM {table} \
             WHERE {key} > $1 AND {value} IS NOT NULL AND {value} <> '' \
               AND NOT starts_with({value}, $2) ORDER BY {key} LIMIT $3"
        );
        let swap = format!("UPDATE {table} SET {value} = $3 WHERE {key} = $1 AND {value} = $2");
        loop {
            let page: Vec<(String, String)> = sqlx::query_as(&read)
                .bind(&last)
                .bind(&prefix)
                .bind(ROTATE_BATCH)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err("read sealed one-time values"))?;
            for (row_key, old) in &page {
                last = row_key.clone();
                match self.secrets.rotate(old, &aad(row_key)) {
                    Ok(new) => {
                        let done = sqlx::query(&swap)
                            .bind(row_key)
                            .bind(old)
                            .bind(&new)
                            .execute(&self.pool)
                            .await
                            .map_err(db_err("rotate sealed one-time value"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    /// `signing_keys.private_sealed`, paged by `kid`. Unlike the other columns this walk re-seals
    /// only a value that is already a `v1.` blob (`starts_with 'v1.'`, and the full blob shape), so
    /// a plaintext PEM planted in the column is never sealed by a master-key rotation and so never
    /// becomes a trusted key (design T5). A blob that does not open under its own `kid` (sealed
    /// for another row, or under a key id no longer listed) is `failed` and left as it was.
    /// Wiped rows (NULL) are not touched.
    pub async fn rotate_signing_keys(&self) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let mut counts = RotateCounts {
            store: STORE_SIGNING_KEY,
            ..Default::default()
        };
        let mut last = String::new();
        loop {
            let page: Vec<(String, String)> = sqlx::query_as(
                "SELECT kid, private_sealed FROM signing_keys \
                 WHERE kid > $1 AND private_sealed IS NOT NULL \
                   AND starts_with(private_sealed, 'v1.') \
                   AND NOT starts_with(private_sealed, $2) \
                 ORDER BY kid LIMIT $3",
            )
            .bind(&last)
            .bind(&prefix)
            .bind(ROTATE_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("read signing keys"))?;
            for (kid, old) in &page {
                last = kid.clone();
                if !SecretBox::is_encrypted(old) {
                    // Starts like a blob and is not one: never sealed.
                    counts.failed += 1;
                    continue;
                }
                match self.secrets.rotate(old, &aad_signing_key(kid)) {
                    Ok(new) => {
                        let done = sqlx::query(
                            "UPDATE signing_keys SET private_sealed = $3 \
                             WHERE kid = $1 AND private_sealed = $2",
                        )
                        .bind(kid)
                        .bind(old)
                        .bind(&new)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate signing key"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    /// `saml_sp_keys.private_sealed`, paged by id, with the signing keys' rule: only a value that
    /// is already a full `v1.` blob is re-sealed, so a plaintext PEM planted in the column is
    /// never sealed by a master-key rotation and so never becomes a trusted key. A blob that does
    /// not open under its own organization and row (sealed for another, or under a key id no
    /// longer listed) is `failed` and left as it was. Wiped rows (NULL) are not touched.
    pub async fn rotate_saml_sp_keys(&self) -> Result<RotateCounts> {
        let prefix = self.active_prefix();
        let mut counts = RotateCounts {
            store: STORE_SAML_SP_KEY,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
                "SELECT id, organization_id, private_sealed FROM saml_sp_keys \
                 WHERE id > $1 AND private_sealed IS NOT NULL \
                   AND starts_with(private_sealed, 'v1.') \
                   AND NOT starts_with(private_sealed, $2) \
                 ORDER BY id LIMIT $3",
            )
            .bind(last)
            .bind(&prefix)
            .bind(ROTATE_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err("read SAML SP keys"))?;
            for (id, org, old) in &page {
                last = *id;
                if !SecretBox::is_encrypted(old) {
                    // Starts like a blob and is not one: never sealed.
                    counts.failed += 1;
                    continue;
                }
                match self.secrets.rotate(old, &aad_saml_sp_key(*org, *id)) {
                    Ok(new) => {
                        let done = sqlx::query(
                            "UPDATE saml_sp_keys SET private_sealed = $3 \
                             WHERE id = $1 AND private_sealed = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(&new)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate SAML SP key"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }

    /// `sso_config_drafts.config`, the same pass over the draft column and its own associated
    /// data. A draft written while this runs is skipped (the compare-and-swap) and taken by the
    /// next pass; the version does not change.
    async fn rotate_sso_drafts(&self) -> Result<RotateCounts> {
        let mut counts = RotateCounts {
            store: STORE_SSO_DRAFT,
            ..Default::default()
        };
        let mut last = Uuid::nil();
        loop {
            let page = self.sso_page(SsoColumn::Draft, last).await?;
            for (id, old) in &page {
                last = *id;
                let mut doc = old.clone();
                match self
                    .secrets
                    .rotate_json(&mut doc, &aad_sso_config_draft(*id))
                {
                    Ok(false) => {}
                    Ok(true) => {
                        let done = sqlx::query(
                            "UPDATE sso_config_drafts SET config = $3 \
                             WHERE organization_id = $1 AND config = $2",
                        )
                        .bind(id)
                        .bind(old)
                        .bind(&doc)
                        .execute(&self.pool)
                        .await
                        .map_err(db_err("rotate sso draft"))?;
                        counts.tally(done.rows_affected());
                    }
                    Err(_) => counts.failed += 1,
                }
            }
            if (page.len() as i64) < ROTATE_BATCH {
                return Ok(counts);
            }
        }
    }
}

/// A sealed text column and the text column that keys its rows, for
/// [`SecretsStore::rotate_text_by_key`].
struct TextColumn {
    table: &'static str,
    key: &'static str,
    value: &'static str,
}

/// Which SSO column a page query reads.
#[derive(Clone, Copy)]
enum SsoColumn {
    Live,
    Draft,
}

impl RotateCounts {
    fn tally(&mut self, rows_affected: u64) {
        if rows_affected > 0 {
            self.rotated += 1;
        } else {
            self.skipped += 1;
        }
    }
}
