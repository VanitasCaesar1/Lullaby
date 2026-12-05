//! Webhook subscriptions and the delivery queue (hooks v2).
//!
//! Emission: `AuditStore::record_event` commits the audit row, asks
//! `HookEvent::for_audit_key` whether the key fires a hook, and calls its [`HookDispatcher`].
//! The default dispatcher, [`DbHookDispatcher`], writes one `pending` row into
//! `webhook_deliveries` for every enabled subscription that selects the event. Delivery is
//! somebody else's job: the worker in `lullaby-core` claims due rows with
//! [`WebhookStore::claim_due`], makes the HTTP call and reports back with
//! [`WebhookStore::record_attempt`].
//!
//! Known limit: the delivery rows are written after the audit transaction commits (a webhook
//! must not announce a change that rolled back), so a crash between the two loses that
//! event's hooks. The audit row itself is never lost.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use lullaby_common::audit::AuditEvent;
use lullaby_common::webhook::{
    organization_hook_keys, retry_delay_jittered, HookEvent, WebhookEvent, WebhookPayload,
    MAX_ATTEMPTS, MAX_RESPONSE_BODY_BYTES,
};
use lullaby_common::{Error, Result, SecretBox, WebhookConfig};
use serde::Serialize;
use sqlx::PgPool;

use crate::secrets::{aad_webhook_secret, crypto_err};
use uuid::Uuid;

/// How long a claimed delivery is invisible to other workers. Longer than the 10 s attempt
/// timeout plus the database round trips; a worker that dies mid-attempt gives the row back
/// after this long (the attempt is then repeated, which the receiver dedupes on `webhook-id`).
pub const CLAIM_LEASE_SECS: f64 = 120.0;
/// Webhooks one organization may have (`site/content/docs/clients/webhooks.mdx`).
pub const MAX_ORG_HOOKS: i64 = 5;
/// Failed deliveries in a row after which the worker suspends an organization's webhook.
pub const AUTO_SUSPEND_AFTER: i32 = 50;
/// Deliveries of organizations' webhooks one worker pass takes, after every platform delivery
/// that is due.
pub const ORG_DELIVERIES_PER_PASS: i64 = 10;
/// `suspended_by` of a suspension the worker made.
pub const SUSPENDED_BY_SYSTEM: &str = "system";
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 200;

// ── Dispatcher ──────────────────────────────────────────────────────────

/// Receives the hook event an audit row fired. `AuditStore::record_event` calls it after the
/// row is committed and ignores nothing but the outcome: a dispatcher must not fail the audit
/// write, so it returns nothing and logs its own errors.
///
/// It is a trait object held by [`crate::Storage`] (default [`DbHookDispatcher`]); tests and
/// tools replace it with [`crate::Storage::with_hook_dispatcher`].
pub trait HookDispatcher: Send + Sync {
    fn dispatch<'a>(
        &'a self,
        event: HookEvent,
        audit: &'a AuditEvent,
        created_at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Queues deliveries in `webhook_deliveries`.
pub struct DbHookDispatcher {
    store: WebhookStore,
}

impl DbHookDispatcher {
    pub fn new(pool: PgPool) -> Self {
        Self {
            // Queueing never reads the `secret` column, so no keys are needed here.
            store: WebhookStore::new(pool, Arc::new(SecretBox::disabled())),
        }
    }

    pub fn shared(pool: PgPool) -> Arc<dyn HookDispatcher> {
        Arc::new(Self::new(pool))
    }
}

impl HookDispatcher for DbHookDispatcher {
    fn dispatch<'a>(
        &'a self,
        event: HookEvent,
        audit: &'a AuditEvent,
        created_at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            match self.store.enqueue_event(event, audit, created_at).await {
                Ok(n) => {
                    tracing::debug!(event = event.as_str(), queued = n, "Hook event queued");
                }
                Err(e) => {
                    tracing::error!(event = event.as_str(), error = %e, "Failed to queue hook event");
                }
            }
        })
    }
}

/// Drops every event. For code that records audit rows without wanting hooks.
pub struct NoopHookDispatcher;

impl HookDispatcher for NoopHookDispatcher {
    fn dispatch<'a>(
        &'a self,
        _event: HookEvent,
        _audit: &'a AuditEvent,
        _created_at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

// ── Types ───────────────────────────────────────────────────────────────

/// A subscription as the admin API shows it. The signing secret is not part of it.
#[derive(Debug, Clone, Serialize)]
pub struct Webhook {
    pub id: Uuid,
    pub url: String,
    /// Wire names; empty means every event.
    pub events: Vec<String>,
    pub include_pii: bool,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The organization that owns the hook; `None` for a platform webhook.
    pub organization_id: Option<Uuid>,
    /// Set while the hook is suspended (by a platform administrator or by the worker). Sticky:
    /// nothing is sent, and an organization cannot clear it.
    pub suspended_at: Option<DateTime<Utc>>,
    /// The administrator's user id, or `system`.
    pub suspended_by: Option<String>,
}

impl Webhook {
    /// True when the subscription selects `event` (an empty list selects everything).
    pub fn subscribes_to(&self, event: &str) -> bool {
        subscribed(&self.events, event)
    }
}

fn subscribed(events: &[String], event: &str) -> bool {
    events.is_empty() || events.iter().any(|e| e == event)
}

pub struct NewWebhook<'a> {
    pub id: Uuid,
    pub url: &'a str,
    pub secret: &'a str,
    /// Wire names, already validated against the catalogue.
    pub events: &'a [HookEvent],
    pub include_pii: bool,
    pub enabled: bool,
    pub description: Option<&'a str>,
    pub created_by: Uuid,
}

/// An organization's webhook to create (the secret is generated by the route, never chosen).
pub struct NewOrgWebhook<'a> {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub url: &'a str,
    pub secret: &'a str,
    /// Hook events, already checked against `HookEvent::organization_selectable`; never empty.
    pub events: &'a [HookEvent],
    pub include_pii: bool,
    pub enabled: bool,
    pub description: Option<&'a str>,
    pub created_by: Uuid,
}

/// What [`WebhookStore::create_org_hook`] did.
#[derive(Debug, Clone)]
pub enum CreateOrgHook {
    Created(Webhook),
    /// The organization already has [`MAX_ORG_HOOKS`].
    LimitReached,
    /// No such organization, or it is not `active`.
    OrganizationNotActive,
}

/// What [`WebhookStore::update_org_hook`] did.
#[derive(Debug, Clone)]
pub enum UpdateOrgHook {
    Updated(Webhook),
    /// No such hook in this organization.
    NotFound,
    /// A caller who is not the primary owner tried to switch a hook with `include_pii` back on.
    OwnerRequired,
}

/// What [`WebhookStore::replay_org_delivery`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayOrgDelivery {
    Queued(Uuid),
    /// No such hook in this organization, or the delivery is not its own.
    NotFound,
    /// The audit row the delivery came from is gone (retention), so it cannot be rebuilt.
    AuditGone,
}

/// Fields of `PATCH /admin/webhooks/:id`; `None` leaves the column as it is.
#[derive(Debug, Default, Clone)]
pub struct WebhookUpdate {
    pub url: Option<String>,
    pub events: Option<Vec<HookEvent>>,
    pub enabled: Option<bool>,
    pub include_pii: Option<bool>,
    pub description: Option<String>,
}

/// One delivery as the admin API shows it (no payload, no secret).
#[derive(Debug, Clone, Serialize)]
pub struct WebhookDelivery {
    /// Also the `webhook-id` header: stable across retries, new for a replay.
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event_type: String,
    /// `pending`, `delivered` or `failed`.
    pub status: String,
    /// Attempts made so far.
    pub attempts: i32,
    pub status_code: Option<i32>,
    /// At most 1 KB of the last response.
    pub response_body: Option<String>,
    pub last_error: Option<String>,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub audit_id: Option<Uuid>,
    pub replay_of: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryPage {
    pub deliveries: Vec<WebhookDelivery>,
    pub next_cursor: Option<String>,
}

/// A due delivery taken by a worker: everything needed to make the call.
#[derive(Clone)]
pub struct ClaimedDelivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    /// Attempts made before this one.
    pub attempts: i32,
    pub url: String,
    pub secret: String,
    /// The organization that owns the webhook; `None` for a platform webhook.
    pub organization_id: Option<Uuid>,
}

impl std::fmt::Debug for ClaimedDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedDelivery")
            .field("id", &self.id)
            .field("webhook_id", &self.webhook_id)
            .field("event_type", &self.event_type)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

/// What one HTTP attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// A 2xx answer.
    Delivered {
        status_code: i32,
        response_body: String,
    },
    /// Anything else: a non-2xx answer, a timeout, a connection error.
    Failed {
        status_code: Option<i32>,
        response_body: Option<String>,
        error: String,
    },
}

/// Where a delivery stands after [`WebhookStore::record_attempt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryState {
    Delivered,
    /// Failed; the next attempt is due at this time.
    Retrying {
        next_attempt_at: DateTime<Utc>,
    },
    /// Failed with every attempt used.
    Failed,
    /// Failed with every attempt used, and that was the [`AUTO_SUSPEND_AFTER`]th failed
    /// delivery in a row of an organization's webhook: the webhook is now suspended
    /// (`suspended_by = system`). The worker tells the organization's owners.
    FailedAndSuspended {
        organization_id: Uuid,
        webhook_id: Uuid,
    },
    /// The row was not `pending` at the attempt count the claim saw (someone else recorded
    /// it, or the webhook was deleted). Nothing was written.
    Stale,
}

/// Cut `bytes` to `MAX_RESPONSE_BODY_BYTES`, on a character boundary, without NUL characters
/// (PostgreSQL text cannot hold them).
pub fn clean_response_body(bytes: &[u8]) -> String {
    let take = &bytes[..bytes.len().min(MAX_RESPONSE_BODY_BYTES)];
    let text = String::from_utf8_lossy(take);
    let mut out: String = text.chars().filter(|c| *c != '\0').collect();
    while out.len() > MAX_RESPONSE_BODY_BYTES {
        out.pop();
    }
    out
}

// ── Store ───────────────────────────────────────────────────────────────

/// Webhook subscriptions and deliveries. `webhooks.secret` is encrypted with the store's
/// [`SecretBox`] on write and decrypted on read (`rotate_secret`, `claim_*`, `list`).
pub struct WebhookStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

const HOOK_COLUMNS: &str = "id, url, events, include_pii, enabled, description, created_at, \
     updated_at, organization_id, suspended_at, suspended_by";
const DELIVERY_COLUMNS: &str = "id, webhook_id, event_type, status, attempts, status_code, \
     response_body, last_error, next_attempt_at, last_attempt_at, created_at, delivered_at, \
     audit_id, replay_of";

impl WebhookStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    /// Decrypt the signing secret of webhook `webhook_id` as read from the column.
    fn open_secret(&self, webhook_id: Uuid, column: &str) -> Result<String> {
        self.secrets
            .decrypt(column, &aad_webhook_secret(webhook_id))
            .map_err(crypto_err)
    }

    fn claimed(&self, row: ClaimRow) -> Result<ClaimedDelivery> {
        let secret = self.open_secret(row.webhook_id, &row.secret)?;
        Ok(ClaimedDelivery {
            id: row.id,
            webhook_id: row.webhook_id,
            event_type: row.event_type,
            payload: row.payload,
            attempts: row.attempts,
            url: row.url,
            secret,
            organization_id: row.organization_id,
        })
    }

    /// [`Self::err`] for a transaction that maps several errors.
    fn errf(what: &'static str) -> impl Fn(sqlx::Error) -> Error + Copy {
        move |e| Error::Storage(format!("Failed to {what}: {e}"))
    }

    fn err(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
        move |e| Error::Storage(format!("Failed to {what}: {e}"))
    }

    // ---- subscriptions ----

    pub async fn create_hook(&self, new: &NewWebhook<'_>) -> Result<Webhook> {
        let events = events_json(new.events);
        let secret = self
            .secrets
            .encrypt(new.secret, &aad_webhook_secret(new.id))
            .map_err(crypto_err)?;
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "INSERT INTO webhooks (id, url, secret, events, include_pii, enabled, description, \
                 created_at, updated_at, created_by) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,NOW(),NOW(),$8) RETURNING {HOOK_COLUMNS}"
        ))
        .bind(new.id)
        .bind(new.url)
        .bind(&secret)
        .bind(events)
        .bind(new.include_pii)
        .bind(new.enabled)
        .bind(new.description)
        .bind(new.created_by)
        .fetch_one(&self.pool)
        .await
        .map_err(Self::err("create webhook"))?;
        Ok(row.into())
    }

    pub async fn list_hooks(&self) -> Result<Vec<Webhook>> {
        let rows = sqlx::query_as::<_, HookRow>(&format!(
            "SELECT {HOOK_COLUMNS} FROM webhooks ORDER BY created_at, id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(Self::err("list webhooks"))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn get_hook(&self, id: Uuid) -> Result<Option<Webhook>> {
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "SELECT {HOOK_COLUMNS} FROM webhooks WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("get webhook"))?;
        Ok(row.map(Into::into))
    }

    /// Apply the set fields; `None` when there is no such platform webhook (an organization's
    /// webhook is changed only through [`Self::update_org_hook`]).
    pub async fn update_hook(&self, id: Uuid, upd: &WebhookUpdate) -> Result<Option<Webhook>> {
        let events = upd.events.as_deref().map(events_json);
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "UPDATE webhooks SET url = COALESCE($2, url), events = COALESCE($3, events), \
                 enabled = COALESCE($4, enabled), include_pii = COALESCE($5, include_pii), \
                 description = COALESCE($6, description), updated_at = NOW() \
                 WHERE id = $1 AND organization_id IS NULL RETURNING {HOOK_COLUMNS}"
        ))
        .bind(id)
        .bind(&upd.url)
        .bind(events)
        .bind(upd.enabled)
        .bind(upd.include_pii)
        .bind(&upd.description)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("update webhook"))?;
        Ok(row.map(Into::into))
    }

    /// Store a new signing secret. `false` when there is no such platform webhook. Deliveries already
    /// queued are signed with the new secret when they are next attempted.
    pub async fn rotate_secret(&self, id: Uuid, secret: &str) -> Result<bool> {
        let secret = self
            .secrets
            .encrypt(secret, &aad_webhook_secret(id))
            .map_err(crypto_err)?;
        let done = sqlx::query(
            "UPDATE webhooks SET secret = $2, updated_at = NOW() \
                 WHERE id = $1 AND organization_id IS NULL",
        )
        .bind(id)
        .bind(&secret)
        .execute(&self.pool)
        .await
        .map_err(Self::err("rotate webhook secret"))?;
        Ok(done.rows_affected() > 0)
    }

    /// `false` when the webhook does not exist. Its deliveries go with it (cascade).
    pub async fn delete(&self, id: Uuid) -> Result<bool> {
        let done = sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(Self::err("delete webhook"))?;
        Ok(done.rows_affected() > 0)
    }

    // ---- an organization's own webhooks (`site/content/docs/clients/webhooks.mdx`) ----
    //
    // Every method takes the organization id and puts it in the SQL `WHERE`: another
    // organization's hook id is "not found", whatever the caller checked before.

    /// The organization's hooks, oldest first.
    pub async fn list_org_hooks(&self, organization_id: Uuid) -> Result<Vec<Webhook>> {
        let rows = sqlx::query_as::<_, HookRow>(&format!(
            "SELECT {HOOK_COLUMNS} FROM webhooks WHERE organization_id = $1 \
                 ORDER BY created_at, id"
        ))
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(Self::err("list organization webhooks"))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn get_org_hook(&self, organization_id: Uuid, id: Uuid) -> Result<Option<Webhook>> {
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "SELECT {HOOK_COLUMNS} FROM webhooks WHERE id = $1 AND organization_id = $2"
        ))
        .bind(id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("get organization webhook"))?;
        Ok(row.map(Into::into))
    }

    /// Create an organization's webhook if it has fewer than [`MAX_ORG_HOOKS`], counted under
    /// a per-organization advisory lock in the transaction that inserts, so the cap holds under
    /// concurrent creates. The organization must be `active`.
    pub async fn create_org_hook(&self, new: &NewOrgWebhook<'_>) -> Result<CreateOrgHook> {
        let ctx = Self::errf("create organization webhook");
        let secret = self
            .secrets
            .encrypt(new.secret, &aad_webhook_secret(new.id))
            .map_err(crypto_err)?;
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("org_webhooks:{}", new.organization_id))
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM organizations WHERE id = $1")
                .bind(new.organization_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        if status.as_deref() != Some("active") {
            return Ok(CreateOrgHook::OrganizationNotActive);
        }
        let held: i64 =
            sqlx::query_scalar("SELECT count(*) FROM webhooks WHERE organization_id = $1")
                .bind(new.organization_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(ctx)?;
        if held >= MAX_ORG_HOOKS {
            return Ok(CreateOrgHook::LimitReached);
        }
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "INSERT INTO webhooks (id, url, secret, events, include_pii, enabled, description, \
                 created_at, updated_at, created_by, organization_id) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,NOW(),NOW(),$8,$9) RETURNING {HOOK_COLUMNS}"
        ))
        .bind(new.id)
        .bind(new.url)
        .bind(&secret)
        .bind(events_json(new.events))
        .bind(new.include_pii)
        .bind(new.enabled)
        .bind(new.description)
        .bind(new.created_by)
        .bind(new.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(CreateOrgHook::Created(row.into()))
    }

    /// Apply the set fields to the organization's hook, under a row lock.
    ///
    /// `owner`: the caller is the organization's primary owner. When not: changing the `url` of a
    /// hook that has `include_pii`, or switching such a hook back on, is refused
    /// ([`UpdateOrgHook::OwnerRequired`]) (the route has already refused setting
    /// `include_pii: true`); and a changed `url` on any other hook forces `include_pii` off, in
    /// case the owner switched it on since the route looked. Nothing here clears a suspension.
    pub async fn update_org_hook(
        &self,
        organization_id: Uuid,
        id: Uuid,
        upd: &WebhookUpdate,
        owner: bool,
    ) -> Result<UpdateOrgHook> {
        let ctx = Self::errf("update organization webhook");
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let current: Option<(bool, bool)> = sqlx::query_as(
            "SELECT include_pii, enabled FROM webhooks \
                 WHERE id = $1 AND organization_id = $2 FOR UPDATE",
        )
        .bind(id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let Some((had_pii, was_enabled)) = current else {
            return Ok(UpdateOrgHook::NotFound);
        };
        if !owner && had_pii && (upd.url.is_some() || (!was_enabled && upd.enabled == Some(true))) {
            return Ok(UpdateOrgHook::OwnerRequired);
        }
        let include_pii = if !owner && upd.url.is_some() {
            Some(false)
        } else {
            upd.include_pii
        };
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "UPDATE webhooks SET url = COALESCE($3, url), events = COALESCE($4, events), \
                 enabled = COALESCE($5, enabled), include_pii = COALESCE($6, include_pii), \
                 description = COALESCE($7, description), updated_at = NOW() \
                 WHERE id = $1 AND organization_id = $2 RETURNING {HOOK_COLUMNS}"
        ))
        .bind(id)
        .bind(organization_id)
        .bind(&upd.url)
        .bind(upd.events.as_deref().map(events_json))
        .bind(upd.enabled)
        .bind(include_pii)
        .bind(&upd.description)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(row.map_or(UpdateOrgHook::NotFound, |r| {
            UpdateOrgHook::Updated(r.into())
        }))
    }

    /// Store a new signing secret for the organization's hook. `false` when it is not this
    /// organization's.
    pub async fn rotate_org_secret(
        &self,
        organization_id: Uuid,
        id: Uuid,
        secret: &str,
    ) -> Result<bool> {
        let secret = self
            .secrets
            .encrypt(secret, &aad_webhook_secret(id))
            .map_err(crypto_err)?;
        let done = sqlx::query(
            "UPDATE webhooks SET secret = $3, updated_at = NOW() \
                 WHERE id = $1 AND organization_id = $2",
        )
        .bind(id)
        .bind(organization_id)
        .bind(&secret)
        .execute(&self.pool)
        .await
        .map_err(Self::err("rotate organization webhook secret"))?;
        Ok(done.rows_affected() > 0)
    }

    /// `false` when it is not this organization's. Its deliveries go with it.
    pub async fn delete_org_hook(&self, organization_id: Uuid, id: Uuid) -> Result<bool> {
        let done = sqlx::query("DELETE FROM webhooks WHERE id = $1 AND organization_id = $2")
            .bind(id)
            .bind(organization_id)
            .execute(&self.pool)
            .await
            .map_err(Self::err("delete organization webhook"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Queue a `Test` delivery for the organization's hook when it is enabled and not suspended;
    /// `None` otherwise (the route says which).
    pub async fn enqueue_org_test(
        &self,
        organization_id: Uuid,
        webhook_id: Uuid,
    ) -> Result<Option<Uuid>> {
        let usable: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM webhooks WHERE id = $1 AND organization_id = $2 \
                 AND enabled AND suspended_at IS NULL)",
        )
        .bind(webhook_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(Self::err("read organization webhook"))?;
        if !usable {
            return Ok(None);
        }
        let event = WebhookEvent::test(lullaby_common::audit::now_micros());
        Ok(Some(
            self.insert_delivery(webhook_id, &event, None, None).await?,
        ))
    }

    /// Queue a copy of one of the organization's deliveries. The payload of an event is built
    /// again from its audit row with the hook's **current** `include_pii`, never copied from the
    /// stored delivery (which may hold personal data the hook no longer has the right to). A
    /// `Test` delivery has no audit row and is copied.
    pub async fn replay_org_delivery(
        &self,
        organization_id: Uuid,
        webhook_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<ReplayOrgDelivery> {
        let ctx = Self::errf("replay organization webhook delivery");
        let hook: Option<bool> = sqlx::query_scalar(
            "SELECT include_pii FROM webhooks WHERE id = $1 AND organization_id = $2",
        )
        .bind(webhook_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(ctx)?;
        let Some(include_pii) = hook else {
            return Ok(ReplayOrgDelivery::NotFound);
        };
        let delivery: Option<(String, serde_json::Value, Option<Uuid>)> = sqlx::query_as(
            "SELECT event_type, payload, audit_id FROM webhook_deliveries \
                 WHERE id = $1 AND webhook_id = $2",
        )
        .bind(delivery_id)
        .bind(webhook_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(ctx)?;
        let Some((event_type, stored_payload, audit_id)) = delivery else {
            return Ok(ReplayOrgDelivery::NotFound);
        };
        let payload = match audit_id {
            None => stored_payload,
            Some(audit_id) => {
                let Some(stored) =
                    crate::audit::AuditStore::event_by_id(&self.pool, audit_id).await?
                else {
                    return Ok(ReplayOrgDelivery::AuditGone);
                };
                let Some(event) = HookEvent::parse(&event_type) else {
                    return Ok(ReplayOrgDelivery::NotFound);
                };
                let payload = WebhookPayload::from_audit_scoped(
                    event,
                    &stored.to_event(),
                    stored.timestamp,
                    include_pii,
                    true,
                );
                serde_json::to_value(&payload)
                    .map_err(|e| Error::Storage(format!("Failed to encode webhook payload: {e}")))?
            }
        };
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO webhook_deliveries (id, webhook_id, event_type, payload, status, \
                 attempts, next_attempt_at, audit_id, replay_of, created_at) \
                 VALUES ($1,$2,$3,$4,'pending',0,NOW(),$5,$6,NOW())",
        )
        .bind(id)
        .bind(webhook_id)
        .bind(&event_type)
        .bind(payload)
        .bind(audit_id)
        .bind(delivery_id)
        .execute(&self.pool)
        .await
        .map_err(ctx)?;
        Ok(ReplayOrgDelivery::Queued(id))
    }

    /// One page of the organization's hook's deliveries; `None` when it is not this
    /// organization's.
    pub async fn list_org_deliveries(
        &self,
        organization_id: Uuid,
        webhook_id: Uuid,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Option<DeliveryPage>> {
        if self
            .get_org_hook(organization_id, webhook_id)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        self.list_deliveries(webhook_id, cursor, limit)
            .await
            .map(Some)
    }

    /// Suspend an organization's webhook (a platform administrator's act). `None` when there is
    /// no such organization webhook. Already suspended: unchanged.
    pub async fn suspend_org_hook(&self, id: Uuid, by: &str) -> Result<Option<Webhook>> {
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "UPDATE webhooks SET suspended_at = COALESCE(suspended_at, NOW()), \
                 suspended_by = COALESCE(suspended_by, $2), updated_at = NOW() \
                 WHERE id = $1 AND organization_id IS NOT NULL RETURNING {HOOK_COLUMNS}"
        ))
        .bind(id)
        .bind(by)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("suspend organization webhook"))?;
        Ok(row.map(Into::into))
    }

    /// Lift a suspension and reset the failure count. `None` when there is no such organization
    /// webhook.
    pub async fn unsuspend_org_hook(&self, id: Uuid) -> Result<Option<Webhook>> {
        let row = sqlx::query_as::<_, HookRow>(&format!(
            "UPDATE webhooks SET suspended_at = NULL, suspended_by = NULL, \
                 consecutive_failures = 0, updated_at = NOW() \
                 WHERE id = $1 AND organization_id IS NOT NULL RETURNING {HOOK_COLUMNS}"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("unsuspend organization webhook"))?;
        Ok(row.map(Into::into))
    }

    /// Every subscription with its secret, for the legacy in-memory `WebhookService`
    /// constructor. Hooks v2 does not read it; kept so `main.rs` needs no change.
    pub async fn list(&self) -> Result<Vec<(Uuid, WebhookConfig)>> {
        let rows = sqlx::query_as::<_, LegacyRow>(
            "SELECT id, url, secret, events, enabled, include_pii FROM webhooks ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(Self::err("list webhooks"))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let events: Vec<String> = serde_json::from_value(r.events).unwrap_or_default();
            let cfg = WebhookConfig {
                url: r.url,
                secret: self.open_secret(r.id, &r.secret)?,
                events: events.iter().filter_map(|e| HookEvent::parse(e)).collect(),
                enabled: r.enabled,
                include_pii: r.include_pii,
                ..Default::default()
            };
            out.push((r.id, cfg));
        }
        Ok(out)
    }

    // ---- queueing ----

    /// Queue `event` for every enabled, unsuspended subscription that selects it. Each gets the
    /// payload built for its own `include_pii`. Returns how many deliveries were queued; a
    /// failure on one subscription is logged and does not stop the others.
    ///
    /// A platform hook (no `organization_id`) takes every event it selects. An organization's
    /// hook takes the event only when its key is one of [`organization_hook_keys`], the audit
    /// row names an organization, and the hook's organization is that one or one of its
    /// ancestors (`organizations.path`: the ancestors' ids, root first) and is `active`. All of it
    /// is decided in the one query.
    pub async fn enqueue_event(
        &self,
        event: HookEvent,
        audit: &AuditEvent,
        created_at: DateTime<Utc>,
    ) -> Result<usize> {
        let org_key = organization_hook_keys().contains(&audit.key.as_str());
        let hooks: Vec<(Uuid, serde_json::Value, bool, Option<Uuid>)> = sqlx::query_as(
            "SELECT w.id, w.events, w.include_pii, w.organization_id FROM webhooks w \
                 WHERE w.enabled AND w.suspended_at IS NULL AND ( \
                     w.organization_id IS NULL \
                     OR ($1 AND EXISTS ( \
                         SELECT 1 FROM organizations hook_org, organizations event_org \
                          WHERE hook_org.id = w.organization_id AND hook_org.status = 'active' \
                            AND event_org.id = $2 \
                            AND (hook_org.id = event_org.id \
                                 OR hook_org.id::text = ANY( \
                                        string_to_array(rtrim(event_org.path, '/'), '/')))))) \
                 ORDER BY w.created_at, w.id",
        )
        .bind(org_key)
        .bind(audit.organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(Self::err("read webhooks"))?;
        let mut queued = 0;
        for (hook_id, events, include_pii, organization_id) in hooks {
            let names: Vec<String> = serde_json::from_value(events).unwrap_or_default();
            // An organization's hook with no events selects nothing (the routes refuse it).
            let selected = if organization_id.is_some() {
                names.iter().any(|e| e == event.as_str())
            } else {
                subscribed(&names, event.as_str())
            };
            if !selected {
                continue;
            }
            let payload = WebhookPayload::from_audit_scoped(
                event,
                audit,
                created_at,
                include_pii,
                organization_id.is_some(),
            );
            let queued_event = WebhookEvent::new(event, payload);
            match self
                .insert_delivery(hook_id, &queued_event, Some(audit.id), None)
                .await
            {
                Ok(_) => queued += 1,
                Err(e) => {
                    tracing::error!(webhook_id = %hook_id, error = %e, "Failed to queue delivery");
                }
            }
        }
        Ok(queued)
    }

    /// Queue a `Test` delivery for one platform webhook, enabled or not. `None` when there is no
    /// such platform webhook (an organization's is tested by [`Self::enqueue_org_test`]).
    pub async fn enqueue_test(&self, webhook_id: Uuid) -> Result<Option<Uuid>> {
        match self.get_hook(webhook_id).await? {
            Some(hook) if hook.organization_id.is_none() => {}
            _ => return Ok(None),
        }
        let event = WebhookEvent::test(lullaby_common::audit::now_micros());
        Ok(Some(
            self.insert_delivery(webhook_id, &event, None, None).await?,
        ))
    }

    async fn insert_delivery(
        &self,
        webhook_id: Uuid,
        event: &WebhookEvent,
        audit_id: Option<Uuid>,
        replay_of: Option<Uuid>,
    ) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let payload = serde_json::to_value(&event.payload)
            .map_err(|e| Error::Storage(format!("Failed to encode webhook payload: {e}")))?;
        sqlx::query(
            "INSERT INTO webhook_deliveries (id, webhook_id, event_type, payload, status, \
                 attempts, next_attempt_at, audit_id, replay_of, created_at) \
                 VALUES ($1,$2,$3,$4,'pending',0,NOW(),$5,$6,NOW())",
        )
        .bind(id)
        .bind(webhook_id)
        .bind(&event.event)
        .bind(payload)
        .bind(audit_id)
        .bind(replay_of)
        .execute(&self.pool)
        .await
        .map_err(Self::err("queue webhook delivery"))?;
        Ok(id)
    }

    /// Queue a copy of a delivery (same event and payload, new id, `replay_of` set) so it is
    /// sent again with a new `webhook-id`. `None` when the delivery is not this platform
    /// webhook's (an organization's hook replays through [`Self::replay_org_delivery`], which
    /// rebuilds the payload).
    pub async fn replay_delivery(
        &self,
        webhook_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<Option<Uuid>> {
        let id = Uuid::new_v4();
        let row: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO webhook_deliveries (id, webhook_id, event_type, payload, status, \
                 attempts, next_attempt_at, audit_id, replay_of, created_at) \
                 SELECT $1, webhook_id, event_type, payload, 'pending', 0, NOW(), audit_id, id, NOW() \
                 FROM webhook_deliveries WHERE id = $2 AND webhook_id = $3 \
                   AND EXISTS (SELECT 1 FROM webhooks WHERE id = $3 AND organization_id IS NULL) \
                 RETURNING id",
        )
        .bind(id)
        .bind(delivery_id)
        .bind(webhook_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("replay webhook delivery"))?;
        Ok(row.map(|(id,)| id))
    }

    // ---- worker side ----

    /// Take up to `limit` due deliveries of enabled, unsuspended webhooks (`only`: of one
    /// webhook).
    ///
    /// Platform deliveries first. Then, with what is left of `limit`, at most
    /// [`ORG_DELIVERIES_PER_PASS`] deliveries of organizations' webhooks, one per webhook and none
    /// for a webhook that already has one in flight, so one organization's slow or dead endpoint
    /// cannot use up the pass. A delivery of a webhook whose organization is no longer `active`
    /// is failed (`organization_inactive`) instead.
    ///
    /// One statement selects the platform rows `FOR UPDATE SKIP LOCKED` and moves their
    /// `next_attempt_at` forward by [`CLAIM_LEASE_SECS`], so concurrent workers get disjoint
    /// sets and a worker that dies gives its rows back when the lease runs out. The caller
    /// must answer each with [`WebhookStore::record_attempt`].
    pub async fn claim_due(&self, limit: i64, only: Option<Uuid>) -> Result<Vec<ClaimedDelivery>> {
        self.fail_inactive_organization_deliveries(only).await?;
        let rows = sqlx::query_as::<_, ClaimRow>(
            "WITH due AS ( \
                 SELECT d.id FROM webhook_deliveries d \
                 JOIN webhooks w ON w.id = d.webhook_id \
                 WHERE d.status = 'pending' AND d.next_attempt_at <= NOW() AND w.enabled \
                   AND w.organization_id IS NULL AND w.suspended_at IS NULL \
                   AND ($2::uuid IS NULL OR d.webhook_id = $2) \
                 ORDER BY d.next_attempt_at, d.id LIMIT $1 \
                 FOR UPDATE OF d SKIP LOCKED) \
             UPDATE webhook_deliveries d \
                SET next_attempt_at = NOW() + make_interval(secs => $3) \
               FROM due, webhooks w \
              WHERE d.id = due.id AND w.id = d.webhook_id \
          RETURNING d.id, d.webhook_id, d.event_type, d.payload, d.attempts, w.url, w.secret, \
                    w.organization_id",
        )
        .bind(limit)
        .bind(only)
        .bind(CLAIM_LEASE_SECS)
        .fetch_all(&self.pool)
        .await
        .map_err(Self::err("claim webhook deliveries"))?;
        let mut rows = rows;
        let org_room =
            (limit - i64::try_from(rows.len()).unwrap_or(limit)).clamp(0, ORG_DELIVERIES_PER_PASS);
        if org_room > 0 {
            rows.extend(self.claim_organization_deliveries(org_room, only).await?);
        }
        // A row whose secret cannot be opened (key removed from SECRETS_MASTER_KEYS) keeps its
        // lease and comes back after it runs out; it is logged, not sent unsigned.
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let (id, webhook_id) = (row.id, row.webhook_id);
                match self.claimed(row) {
                    Ok(claimed) => Some(claimed),
                    Err(e) => {
                        tracing::error!(delivery_id = %id, webhook_id = %webhook_id, error = %e, "Cannot open webhook secret");
                        None
                    }
                }
            })
            .collect())
    }

    /// Up to `room` due deliveries of organizations' webhooks, at most one per webhook and none for
    /// a webhook with a delivery in flight (`leased_until` in the future), oldest first.
    ///
    /// Two statements in one transaction. The first locks the webhook rows (`FOR UPDATE SKIP
    /// LOCKED`, so two workers never take the same webhook), the second looks for the in-flight
    /// delivery and takes the lease with a snapshot that is newer than the lock: a worker that
    /// got the lock after another's commit sees that worker's lease.
    async fn claim_organization_deliveries(
        &self,
        room: i64,
        only: Option<Uuid>,
    ) -> Result<Vec<ClaimRow>> {
        let ctx = Self::errf("claim organization webhook deliveries");
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let hooks: Vec<Uuid> = sqlx::query_scalar(
            "SELECT w.id FROM webhooks w \
                 JOIN organizations o ON o.id = w.organization_id \
                 WHERE w.organization_id IS NOT NULL AND w.enabled AND w.suspended_at IS NULL \
                   AND o.status = 'active' AND ($2::uuid IS NULL OR w.id = $2) \
                   AND EXISTS (SELECT 1 FROM webhook_deliveries d WHERE d.webhook_id = w.id \
                                AND d.status = 'pending' AND d.next_attempt_at <= NOW()) \
                 ORDER BY (SELECT min(d.next_attempt_at) FROM webhook_deliveries d \
                            WHERE d.webhook_id = w.id AND d.status = 'pending'), w.id \
                 LIMIT $1 FOR UPDATE OF w SKIP LOCKED",
        )
        .bind(room)
        .bind(only)
        .fetch_all(&mut *tx)
        .await
        .map_err(ctx)?;
        if hooks.is_empty() {
            tx.commit().await.map_err(ctx)?;
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as::<_, ClaimRow>(
            "WITH due AS ( \
                 SELECT DISTINCT ON (d.webhook_id) d.id FROM webhook_deliveries d \
                 WHERE d.webhook_id = ANY($1) AND d.status = 'pending' \
                   AND d.next_attempt_at <= NOW() \
                   AND NOT EXISTS (SELECT 1 FROM webhook_deliveries x \
                                    WHERE x.webhook_id = d.webhook_id AND x.leased_until > NOW()) \
                 ORDER BY d.webhook_id, d.next_attempt_at, d.id) \
             UPDATE webhook_deliveries d \
                SET next_attempt_at = NOW() + make_interval(secs => $2), \
                    leased_until = NOW() + make_interval(secs => $2) \
               FROM due, webhooks w \
              WHERE d.id = due.id AND w.id = d.webhook_id \
          RETURNING d.id, d.webhook_id, d.event_type, d.payload, d.attempts, w.url, w.secret, \
                    w.organization_id",
        )
        .bind(&hooks)
        .bind(CLAIM_LEASE_SECS)
        .fetch_all(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(rows)
    }

    /// Fail the pending deliveries of organizations' webhooks whose organization is not `active`
    /// (archived or suspended): they are not sent, and say why.
    async fn fail_inactive_organization_deliveries(&self, only: Option<Uuid>) -> Result<u64> {
        let res = sqlx::query(
            "UPDATE webhook_deliveries SET status = 'failed', last_error = 'organization_inactive', \
                 last_attempt_at = NOW(), next_attempt_at = NULL, leased_until = NULL \
              WHERE id IN ( \
                 SELECT d.id FROM webhook_deliveries d \
                 JOIN webhooks w ON w.id = d.webhook_id \
                 JOIN organizations o ON o.id = w.organization_id \
                 WHERE d.status = 'pending' AND o.status <> 'active' \
                   AND d.next_attempt_at <= NOW() \
                   AND ($1::uuid IS NULL OR d.webhook_id = $1) \
                 LIMIT 200)",
        )
        .bind(only)
        .execute(&self.pool)
        .await
        .map_err(Self::err("fail inactive organization deliveries"))?;
        Ok(res.rows_affected())
    }

    /// Claim one specific due delivery whether or not its webhook is enabled (the `test`
    /// endpoints), but never one of a suspended webhook, of an organization that is not `active`
    /// (it fails with `organization_inactive`), or of an organization's webhook that has another
    /// delivery in flight. `None` when it is gone, finished, leased by another worker, or not due
    /// yet.
    pub async fn claim_one(&self, delivery_id: Uuid) -> Result<Option<ClaimedDelivery>> {
        let ctx = Self::errf("claim webhook delivery");
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        // The webhook row, locked (not skipped): the in-flight check below must see the
        // lease of whoever held it before.
        let owner: Option<(Uuid, Option<Uuid>, bool, Option<String>)> = sqlx::query_as(
            "SELECT w.id, w.organization_id, w.suspended_at IS NOT NULL, o.status \
                 FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id \
                 LEFT JOIN organizations o ON o.id = w.organization_id \
                 WHERE d.id = $1 FOR UPDATE OF w",
        )
        .bind(delivery_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let Some((_, organization_id, suspended, org_status)) = owner else {
            return Ok(None);
        };
        if suspended {
            return Ok(None);
        }
        if organization_id.is_some() && org_status.as_deref() != Some("active") {
            sqlx::query(
                "UPDATE webhook_deliveries SET status = 'failed', \
                     last_error = 'organization_inactive', last_attempt_at = NOW(), \
                     next_attempt_at = NULL, leased_until = NULL \
                     WHERE id = $1 AND status = 'pending'",
            )
            .bind(delivery_id)
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
            tx.commit().await.map_err(ctx)?;
            return Ok(None);
        }
        let row = sqlx::query_as::<_, ClaimRow>(
            "WITH due AS ( \
                 SELECT d.id FROM webhook_deliveries d \
                 WHERE d.id = $1 AND d.status = 'pending' AND d.next_attempt_at <= NOW() \
                   AND ($3::uuid IS NULL OR NOT EXISTS ( \
                        SELECT 1 FROM webhook_deliveries x \
                         WHERE x.webhook_id = d.webhook_id AND x.leased_until > NOW())) \
                 FOR UPDATE OF d SKIP LOCKED) \
             UPDATE webhook_deliveries d \
                SET next_attempt_at = NOW() + make_interval(secs => $2), \
                    leased_until = CASE WHEN $3::uuid IS NULL THEN NULL \
                                        ELSE NOW() + make_interval(secs => $2) END \
               FROM due, webhooks w \
              WHERE d.id = due.id AND w.id = d.webhook_id \
          RETURNING d.id, d.webhook_id, d.event_type, d.payload, d.attempts, w.url, w.secret, \
                    w.organization_id",
        )
        .bind(delivery_id)
        .bind(CLAIM_LEASE_SECS)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        row.map(|r| self.claimed(r)).transpose()
    }

    /// Record the result of the attempt made for `claim`.
    ///
    /// Success: `delivered`. Failure: `attempts + 1` is stored; if attempts remain the next
    /// one is scheduled by `lullaby_common::webhook::retry_delay_jittered` (1m, 5m, 30m, 2h,
    /// 6h, 24h, each +-20%), otherwise the delivery is `failed` for good. The update only
    /// applies to a `pending` row still at the attempt count the claim saw.
    pub async fn record_attempt(
        &self,
        claim: &ClaimedDelivery,
        outcome: &AttemptOutcome,
    ) -> Result<DeliveryState> {
        let made = claim.attempts + 1;
        let (status_code, response_body, error) = match outcome {
            AttemptOutcome::Delivered {
                status_code,
                response_body,
            } => {
                let body = clean_response_body(response_body.as_bytes());
                let res = sqlx::query(
                    "UPDATE webhook_deliveries SET status = 'delivered', attempts = $3, \
                         status_code = $4, response_body = $5, last_error = NULL, \
                         last_attempt_at = NOW(), delivered_at = NOW(), next_attempt_at = NULL, \
                         leased_until = NULL \
                         WHERE id = $1 AND status = 'pending' AND attempts = $2",
                )
                .bind(claim.id)
                .bind(claim.attempts)
                .bind(made)
                .bind(status_code)
                .bind(body)
                .execute(&self.pool)
                .await
                .map_err(Self::err("record webhook attempt"))?;
                if res.rows_affected() == 0 {
                    return Ok(DeliveryState::Stale);
                }
                if claim.organization_id.is_some() {
                    sqlx::query(
                        "UPDATE webhooks SET consecutive_failures = 0 \
                             WHERE id = $1 AND consecutive_failures > 0",
                    )
                    .bind(claim.webhook_id)
                    .execute(&self.pool)
                    .await
                    .map_err(Self::err("reset webhook failures"))?;
                }
                return Ok(DeliveryState::Delivered);
            }
            AttemptOutcome::Failed {
                status_code,
                response_body,
                error,
            } => (status_code, response_body, error),
        };
        let body = response_body
            .as_deref()
            .map(|b| clean_response_body(b.as_bytes()));
        let error = clean_response_body(error.as_bytes());
        let next = if made >= MAX_ATTEMPTS {
            None
        } else {
            retry_delay_jittered(made).map(|d| Utc::now() + d)
        };
        let status = if next.is_some() { "pending" } else { "failed" };
        let res = sqlx::query(
            "UPDATE webhook_deliveries SET status = $3, attempts = $4, status_code = $5, \
                 response_body = $6, last_error = $7, last_attempt_at = NOW(), \
                 next_attempt_at = $8, leased_until = NULL \
                 WHERE id = $1 AND status = 'pending' AND attempts = $2",
        )
        .bind(claim.id)
        .bind(claim.attempts)
        .bind(status)
        .bind(made)
        .bind(status_code)
        .bind(body)
        .bind(error)
        .bind(next)
        .execute(&self.pool)
        .await
        .map_err(Self::err("record webhook attempt"))?;
        if res.rows_affected() == 0 {
            return Ok(DeliveryState::Stale);
        }
        let Some(at) = next else {
            if let Some(organization_id) = claim.organization_id {
                if self.count_failed_delivery(claim.webhook_id).await? {
                    return Ok(DeliveryState::FailedAndSuspended {
                        organization_id,
                        webhook_id: claim.webhook_id,
                    });
                }
            }
            return Ok(DeliveryState::Failed);
        };
        Ok(DeliveryState::Retrying {
            next_attempt_at: at,
        })
    }

    /// Count one failed delivery against an organization's webhook; suspend it (by `system`) when
    /// that makes [`AUTO_SUSPEND_AFTER`] in a row. True when this call suspended it.
    async fn count_failed_delivery(&self, webhook_id: Uuid) -> Result<bool> {
        let suspended: Option<(bool,)> = sqlx::query_as(
            "UPDATE webhooks w SET consecutive_failures = w.consecutive_failures + 1, \
                 suspended_at = CASE WHEN w.suspended_at IS NULL \
                                      AND w.consecutive_failures + 1 >= $2 \
                                     THEN NOW() ELSE w.suspended_at END, \
                 suspended_by = CASE WHEN w.suspended_at IS NULL \
                                      AND w.consecutive_failures + 1 >= $2 \
                                     THEN $3 ELSE w.suspended_by END \
              FROM (SELECT id, suspended_at FROM webhooks WHERE id = $1 FOR UPDATE) before \
              WHERE w.id = before.id AND w.organization_id IS NOT NULL \
              RETURNING (before.suspended_at IS NULL AND w.suspended_at IS NOT NULL)",
        )
        .bind(webhook_id)
        .bind(AUTO_SUSPEND_AFTER)
        .bind(SUSPENDED_BY_SYSTEM)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("count webhook failure"))?;
        Ok(suspended.is_some_and(|(now,)| now))
    }

    // ---- retention ----

    /// Delete up to `batch` finished deliveries (`delivered` or `failed`) created before
    /// `before`; returns how many went. `pending` rows stay however old they are, so a
    /// delivery still being retried is never dropped. The retention worker calls it until it
    /// returns less than `batch`, which keeps each statement short. `batch` 0 deletes nothing.
    pub async fn prune_deliveries(&self, before: DateTime<Utc>, batch: i64) -> Result<u64> {
        if batch <= 0 {
            return Ok(0);
        }
        let res = sqlx::query(
            "DELETE FROM webhook_deliveries WHERE id IN ( \
                 SELECT id FROM webhook_deliveries \
                 WHERE created_at < $1 AND status <> 'pending' \
                 ORDER BY created_at LIMIT $2)",
        )
        .bind(before)
        .bind(batch)
        .execute(&self.pool)
        .await
        .map_err(Self::err("prune webhook deliveries"))?;
        Ok(res.rows_affected())
    }

    // ---- reads ----

    /// One page of a webhook's deliveries, newest first, keyset-paginated on
    /// `(created_at, id)`. `limit` 0 means 50; at most 200.
    pub async fn list_deliveries(
        &self,
        webhook_id: Uuid,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<DeliveryPage> {
        let limit = if limit == 0 {
            DEFAULT_PAGE
        } else {
            limit.min(MAX_PAGE)
        };
        let (ts, id) = match cursor {
            Some(c) => {
                let (ts, id) = decode_cursor(c)
                    .ok_or_else(|| Error::Validation("invalid cursor".to_string()))?;
                (Some(ts), Some(id))
            }
            None => (None, None),
        };
        let mut rows = sqlx::query_as::<_, DeliveryRow>(&format!(
            "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries WHERE webhook_id = $1 \
                 AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3)) \
                 ORDER BY created_at DESC, id DESC LIMIT $4"
        ))
        .bind(webhook_id)
        .bind(ts)
        .bind(id)
        .bind(i64::try_from(limit + 1).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(Self::err("list webhook deliveries"))?;
        let next_cursor = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().map(|r| encode_cursor(r.created_at, r.id))
        } else {
            None
        };
        Ok(DeliveryPage {
            deliveries: rows.into_iter().map(Into::into).collect(),
            next_cursor,
        })
    }

    pub async fn get_delivery(
        &self,
        webhook_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDelivery>> {
        let row = sqlx::query_as::<_, DeliveryRow>(&format!(
            "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries WHERE id = $1 AND webhook_id = $2"
        ))
        .bind(delivery_id)
        .bind(webhook_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::err("get webhook delivery"))?;
        Ok(row.map(Into::into))
    }
}

fn events_json(events: &[HookEvent]) -> serde_json::Value {
    serde_json::Value::Array(
        events
            .iter()
            .map(|e| serde_json::Value::String(e.as_str().to_string()))
            .collect(),
    )
}

/// Same shape as the audit cursor: `<unix micros>_<uuid>`.
fn encode_cursor(ts: DateTime<Utc>, id: Uuid) -> String {
    format!("{}_{}", ts.timestamp_micros(), id)
}

fn decode_cursor(cursor: &str) -> Option<(DateTime<Utc>, Uuid)> {
    let (micros, id) = cursor.split_once('_')?;
    let ts = DateTime::from_timestamp_micros(micros.parse().ok()?)?;
    Some((ts, Uuid::parse_str(id).ok()?))
}

// ── Rows ────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct HookRow {
    id: Uuid,
    url: String,
    events: serde_json::Value,
    include_pii: bool,
    enabled: bool,
    description: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    organization_id: Option<Uuid>,
    suspended_at: Option<DateTime<Utc>>,
    suspended_by: Option<String>,
}

impl From<HookRow> for Webhook {
    fn from(r: HookRow) -> Self {
        Webhook {
            id: r.id,
            url: r.url,
            events: serde_json::from_value(r.events).unwrap_or_default(),
            include_pii: r.include_pii,
            enabled: r.enabled,
            description: r.description,
            created_at: r.created_at,
            updated_at: r.updated_at,
            organization_id: r.organization_id,
            suspended_at: r.suspended_at,
            suspended_by: r.suspended_by,
        }
    }
}

#[derive(sqlx::FromRow)]
struct LegacyRow {
    id: Uuid,
    url: String,
    secret: String,
    events: serde_json::Value,
    enabled: bool,
    include_pii: bool,
}

#[derive(sqlx::FromRow)]
struct ClaimRow {
    id: Uuid,
    webhook_id: Uuid,
    event_type: String,
    payload: serde_json::Value,
    attempts: i32,
    url: String,
    secret: String,
    organization_id: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
struct DeliveryRow {
    id: Uuid,
    webhook_id: Uuid,
    event_type: String,
    status: String,
    attempts: i32,
    status_code: Option<i32>,
    response_body: Option<String>,
    last_error: Option<String>,
    next_attempt_at: Option<DateTime<Utc>>,
    last_attempt_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    delivered_at: Option<DateTime<Utc>>,
    audit_id: Option<Uuid>,
    replay_of: Option<Uuid>,
}

impl From<DeliveryRow> for WebhookDelivery {
    fn from(r: DeliveryRow) -> Self {
        WebhookDelivery {
            id: r.id,
            webhook_id: r.webhook_id,
            event_type: r.event_type,
            status: r.status,
            attempts: r.attempts,
            status_code: r.status_code,
            response_body: r.response_body,
            last_error: r.last_error,
            next_attempt_at: r.next_attempt_at,
            last_attempt_at: r.last_attempt_at,
            created_at: r.created_at,
            delivered_at: r.delivered_at,
            audit_id: r.audit_id,
            replay_of: r.replay_of,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_body_is_cut_to_1kb_on_a_char_boundary_without_nuls() {
        assert_eq!(clean_response_body(b""), "");
        assert_eq!(clean_response_body(b"ok"), "ok");
        assert_eq!(clean_response_body(b"a\0b"), "ab");
        let long = vec![b'x'; 5000];
        assert_eq!(clean_response_body(&long).len(), MAX_RESPONSE_BODY_BYTES);
        // A multi-byte character straddling the limit is dropped, not split.
        let mut s = "a".repeat(MAX_RESPONSE_BODY_BYTES - 1);
        s.push('é');
        let cut = clean_response_body(s.as_bytes());
        assert!(cut.len() <= MAX_RESPONSE_BODY_BYTES);
        assert!(cut.chars().all(|c| c == 'a' || c == '\u{fffd}'));
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
    }

    #[test]
    fn subscription_filter_empty_means_all() {
        assert!(subscribed(&[], "User.Created"));
        assert!(subscribed(&["User.Created".into()], "User.Created"));
        assert!(!subscribed(&["User.Created".into()], "User.Deleted"));
        assert!(!subscribed(&["user.created".into()], "User.Created"));
    }

    #[test]
    fn cursor_round_trips() {
        let id = Uuid::new_v4();
        let ts = lullaby_common::audit::now_micros();
        assert_eq!(decode_cursor(&encode_cursor(ts, id)), Some((ts, id)));
        assert_eq!(decode_cursor("garbage"), None);
        assert_eq!(decode_cursor("1_notauuid"), None);
    }

    #[test]
    fn claimed_delivery_debug_hides_the_secret() {
        let c = ClaimedDelivery {
            id: Uuid::nil(),
            webhook_id: Uuid::nil(),
            event_type: "Test".into(),
            payload: serde_json::json!({}),
            attempts: 0,
            url: "https://hooks.example.invalid/x?token=abc".into(),
            secret: "whsec_topsecret".into(),
            organization_id: None,
        };
        let dbg = format!("{c:?}");
        assert!(
            !dbg.contains("topsecret") && !dbg.contains("token=abc"),
            "{dbg}"
        );
    }
}
