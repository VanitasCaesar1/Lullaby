//! The seat writer: Treato ID's organization seats, organization links and platform roles,
//! kept in OpenFGA (plan W4.2, §7.3).
//!
//! Triggers (migration 047) queue a dirty key in `authz_outbox` with every change. This worker
//! claims due keys, computes what OpenFGA should hold for each key from the tables, reads what
//! it holds now for the relations Treato ID owns, and writes the difference in one atomic Write
//! (deletes and writes, with `on_duplicate`/`on_missing: ignore`). Recomputing from the tables
//! makes repeats, out-of-order changes and role changes all end in the current state.
//!
//! Off unless `AUTHZ_WRITER_ENABLED=true`; then `OPENFGA_API_URL`, `OPENFGA_STORE_ID`,
//! `OPENFGA_MODEL_ID` and `OPENFGA_WRITE_TOKEN` are required and boot refuses without them.
//! Rows wait in the queue, one per key, while it is off.
//!
//! The reconcile (plan W4.4) is separate from the writer being on: it only queues the keys it
//! finds drifted when `AUTHZ_RECONCILE_APPLY=true` (default off), because converging a key also
//! deletes tuples the tables lack, such as platform roles that were never copied in. With apply
//! off it records what it would write and delete (`authz_reconcile_drift`) and queues nothing.
//! An admin can run it report-only without the writer (`FgaWriter::read_only`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use treato_storage::authz_outbox::{
    run_mode, DirtyKey, DriftAction, DriftKey, DriftTuple, NewReconcileRun, OrgState, OutboxRow,
    RelationCount, SeatState, DRIFT_DETAIL_KEY_CAP,
};
use treato_storage::Storage;
use uuid::Uuid;

/// Relations Treato ID owns on a `clinic` object for a user.
const CLINIC_SEATS: &[&str] = &["owner", "admin", "doctor", "staff", "biller"];
/// Relations Treato ID owns on an `enterprise` object for a user.
const ENTERPRISE_SEATS: &[&str] = &["owner", "admin", "staff"];
/// Relations Treato ID owns on an organization for its links to other objects.
const ORG_LINKS: &[&str] = &["platform", "parent", "enterprise"];
/// Platform roles Treato ID writes on `platform:treato`.
pub const PLATFORM_ROLES: &[&str] = &[
    "doctor",
    "creator",
    "admin",
    "super_admin",
    "support",
    "compliance_officer",
];
pub const PLATFORM_OBJECT: &str = "platform:treato";

/// Retry delays after a failed attempt (as hooks v2); after the last, the row is `failed` and
/// the reconcile job closes the gap.
const RETRY_DELAYS_SECS: [i64; 6] = [60, 300, 1800, 7200, 21600, 86400];

/// One relationship: `object#relation@user`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tuple {
    pub user: String,
    pub relation: String,
    pub object: String,
}

impl Tuple {
    fn new(user: impl Into<String>, relation: &str, object: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            relation: relation.to_string(),
            object: object.into(),
        }
    }

    fn to_json(&self) -> Value {
        json!({"user": self.user, "relation": self.relation, "object": self.object})
    }
}

/// The OpenFGA object type for an organization kind: a company is an enterprise; a clinic, a
/// hospital (D11) and a department are clinics.
pub fn object_type(kind: &str) -> &'static str {
    if kind == "company" {
        "enterprise"
    } else {
        "clinic"
    }
}

/// Seat relations a member holds on the organization's object (§7.3 seat mapping).
pub fn seat_relations(seat: &SeatState) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    if seat.org_status != "active" || seat.member_status != "active" {
        return out;
    }
    let enterprise = object_type(&seat.org_kind) == "enterprise";
    let lead = match seat.member_role.as_str() {
        "owner" => Some("owner"),
        "admin" => Some("admin"),
        _ => None,
    };
    for role in &seat.template_roles {
        match role.as_str() {
            // Owners and admins who practise or bill hold that seat too: the model's
            // clinical rights need the `doctor` tuple itself.
            "doctor" if !enterprise => {
                out.insert("doctor");
            }
            "billing" if !enterprise => {
                out.insert("biller");
            }
            "owner" | "admin" => {}
            // Any other template role is the least seat; an owner or admin is above it.
            _ if lead.is_none() => {
                out.insert("staff");
            }
            _ => {}
        }
    }
    match lead {
        Some(lead) => {
            out.insert(lead);
        }
        // A member with no template role, including a JIT join, gets the least seat.
        None if out.is_empty() => {
            out.insert("staff");
        }
        None => {}
    }
    out
}

/// An organization's links (§7.3 object mapping): to the platform, and to its parent as a
/// department (`parent`) or as a company's child (`enterprise`).
pub fn org_links(id: Uuid, org: &OrgState) -> BTreeSet<Tuple> {
    let mut out = BTreeSet::new();
    if org.status != "active" {
        return out;
    }
    let object = format!("{}:{id}", object_type(&org.kind));
    out.insert(Tuple::new(PLATFORM_OBJECT, "platform", object.clone()));
    if let Some((parent_id, parent_kind)) = &org.parent {
        if object_type(&org.kind) == "clinic" {
            if parent_kind == "company" {
                out.insert(Tuple::new(
                    format!("enterprise:{parent_id}"),
                    "enterprise",
                    object,
                ));
            } else {
                out.insert(Tuple::new(format!("clinic:{parent_id}"), "parent", object));
            }
        }
    }
    out
}

fn type_of(reference: &str) -> &str {
    reference.split(':').next().unwrap_or_default()
}

/// The direct relations of a model (`GET .../authorization-models/{id}` `authorization_model`).
fn model_schema(model: &Value) -> Schema {
    let mut out = Schema::new();
    for def in model["type_definitions"].as_array().into_iter().flatten() {
        let Some(object_type) = def["type"].as_str() else {
            continue;
        };
        let relations = def["metadata"]["relations"].as_object();
        for (relation, meta) in relations.into_iter().flatten() {
            for user in meta["directly_related_user_types"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let Some(user_type) = user["type"].as_str() {
                    out.insert((
                        object_type.to_string(),
                        relation.clone(),
                        user_type.to_string(),
                    ));
                }
            }
        }
    }
    out
}

fn model_allows(schema: &Schema, t: &Tuple) -> bool {
    schema.contains(&(
        type_of(&t.object).to_string(),
        t.relation.clone(),
        type_of(&t.user).to_string(),
    ))
}

/// The writer's settings.
#[derive(Clone)]
pub struct WriterConfig {
    pub api_url: String,
    pub store_id: String,
    pub model_id: String,
    /// Bearer token; empty sends none (a read-only config may have no token).
    pub token: String,
    /// `AUTHZ_RECONCILE_APPLY`: whether the reconcile queues the keys it finds drifted. Off
    /// records the drift and queues nothing.
    pub apply_reconcile: bool,
}

/// `AUTHZ_RECONCILE_APPLY`: unset or empty is off; only `true` or `false` are accepted, so a
/// typo cannot switch deletion on or off by accident.
fn parse_apply(raw: Option<&str>) -> anyhow::Result<bool> {
    match raw.map(str::trim) {
        None | Some("") => Ok(false),
        Some(v) if v.eq_ignore_ascii_case("true") => Ok(true),
        Some(v) if v.eq_ignore_ascii_case("false") => Ok(false),
        Some(_) => Err(anyhow::anyhow!(
            "AUTHZ_RECONCILE_APPLY must be true or false"
        )),
    }
}

/// Whether the environment turns reconcile apply on; anything but a clear `true` is off.
pub fn apply_enabled_from_env() -> bool {
    parse_apply(std::env::var("AUTHZ_RECONCILE_APPLY").ok().as_deref()).unwrap_or(false)
}

impl WriterConfig {
    /// A read-only view of the store with the connection Treato ID already reads with
    /// (`OPENFGA_API_URL`, `OPENFGA_STORE_ID`, `OPENFGA_MODEL_ID`, `OPENFGA_API_TOKEN`), for a
    /// reconcile that writes nothing. Apply is off.
    pub fn for_report(api_url: String, store_id: String, model_id: String, token: String) -> Self {
        Self {
            api_url,
            store_id,
            model_id,
            token,
            apply_reconcile: false,
        }
    }

    /// `Ok(None)` when the writer is off; an error when it is on and incomplete.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let on = std::env::var("AUTHZ_WRITER_ENABLED")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !on {
            return Ok(None);
        }
        let need = |k: &str| -> anyhow::Result<String> {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().trim_end_matches('/').to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| anyhow::anyhow!("AUTHZ_WRITER_ENABLED=true needs {k}"))
        };
        Ok(Some(Self {
            api_url: need("OPENFGA_API_URL")?,
            store_id: need("OPENFGA_STORE_ID")?,
            model_id: need("OPENFGA_MODEL_ID")?,
            token: need("OPENFGA_WRITE_TOKEN")?,
            apply_reconcile: parse_apply(std::env::var("AUTHZ_RECONCILE_APPLY").ok().as_deref())?,
        }))
    }
}

/// What bringing one key in line deletes from and writes to the store.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Changes {
    deletes: Vec<Tuple>,
    writes: Vec<Tuple>,
}

impl Changes {
    fn extend(&mut self, other: Changes) {
        self.deletes.extend(other.deletes);
        self.writes.extend(other.writes);
    }

    fn counts(&self) -> (usize, usize) {
        (self.deletes.len(), self.writes.len())
    }

    fn is_empty(&self) -> bool {
        self.deletes.is_empty() && self.writes.is_empty()
    }
}

/// The (object type, relation, user type) triples the authorization model accepts directly.
type Schema = BTreeSet<(String, String, String)>;

/// The OpenFGA calls the writer makes.
#[derive(Clone)]
pub struct FgaWriter {
    http: reqwest::Client,
    config: WriterConfig,
    /// The model's direct relations, read once from the store.
    schema: Arc<tokio::sync::OnceCell<Schema>>,
    /// A read-only client refuses every write.
    read_only: bool,
}

impl FgaWriter {
    pub fn new(config: WriterConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            config,
            schema: Arc::new(tokio::sync::OnceCell::new()),
            read_only: false,
        }
    }

    /// A client that only reads: `write` fails, and a reconcile through it never applies.
    pub fn read_only(config: WriterConfig) -> Self {
        Self {
            read_only: true,
            ..Self::new(config)
        }
    }

    /// Whether this client's reconcile queues the keys it finds drifted.
    pub fn applies_reconcile(&self) -> bool {
        self.config.apply_reconcile && !self.read_only
    }

    fn authed(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.config.token.is_empty() {
            request
        } else {
            request.bearer_auth(&self.config.token)
        }
    }

    /// The relations `OPENFGA_MODEL_ID` lets a tuple name directly.
    async fn schema(&self) -> Result<&Schema, String> {
        self.schema
            .get_or_try_init(|| async {
                let route = format!("authorization-models/{}", self.config.model_id);
                let res = self
                    .authed(self.http.get(self.url(&route)))
                    .send()
                    .await
                    .map_err(|e| format!("OpenFGA {route}: {e}"))?;
                let status = res.status();
                let body: Value = res.json().await.unwrap_or(Value::Null);
                if !status.is_success() {
                    return Err(format!("OpenFGA {route}: {status}"));
                }
                Ok(model_schema(&body["authorization_model"]))
            })
            .await
    }

    fn url(&self, route: &str) -> String {
        format!(
            "{}/stores/{}/{route}",
            self.config.api_url, self.config.store_id
        )
    }

    async fn post(&self, route: &str, body: Value) -> Result<Value, String> {
        let res = self
            .authed(self.http.post(self.url(route)))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("OpenFGA {route}: {e}"))?;
        let status = res.status();
        let body: Value = res.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let code = body["code"].as_str().unwrap_or("unknown");
            return Err(format!("OpenFGA {route}: {status} {code}"));
        }
        Ok(body)
    }

    /// Tuples on `object` (with `user` when given), every page.
    async fn read(&self, object: &str, user: Option<&str>) -> Result<Vec<Tuple>, String> {
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let mut key = json!({"object": object});
            if let Some(user) = user {
                key["user"] = json!(user);
            }
            let mut body = json!({"tuple_key": key, "page_size": 100});
            if !token.is_empty() {
                body["continuation_token"] = json!(token);
            }
            let page = self.post("read", body).await?;
            for t in page["tuples"].as_array().into_iter().flatten() {
                let k = &t["key"];
                if let (Some(u), Some(r), Some(o)) = (
                    k["user"].as_str(),
                    k["relation"].as_str(),
                    k["object"].as_str(),
                ) {
                    out.push(Tuple::new(u, r, o));
                }
            }
            token = page["continuation_token"]
                .as_str()
                .unwrap_or("")
                .to_string();
            if token.is_empty() {
                return Ok(out);
            }
        }
    }

    /// Deletes then writes, in one atomic request; nothing to do is no request.
    async fn write(&self, deletes: &[Tuple], writes: &[Tuple]) -> Result<(), String> {
        if deletes.is_empty() && writes.is_empty() {
            return Ok(());
        }
        if self.read_only {
            return Err("OpenFGA write refused: read-only client".to_string());
        }
        let mut body = json!({"authorization_model_id": self.config.model_id});
        if !writes.is_empty() {
            body["writes"] = json!({
                "tuple_keys": writes.iter().map(Tuple::to_json).collect::<Vec<_>>(),
                "on_duplicate": "ignore",
            });
        }
        if !deletes.is_empty() {
            body["deletes"] = json!({
                "tuple_keys": deletes.iter().map(Tuple::to_json).collect::<Vec<_>>(),
                "on_missing": "ignore",
            });
        }
        self.post("write", body).await.map(|_| ())
    }

    /// Make the store hold `desired` among the tuples `current` reports for the relations in
    /// `owned`, and nothing else of those. With `write` false, only report what would change.
    async fn converge(
        &self,
        current: Vec<Tuple>,
        owned: &[&str],
        desired: BTreeSet<Tuple>,
        write: bool,
    ) -> Result<Changes, String> {
        let current: BTreeSet<Tuple> = current
            .into_iter()
            .filter(|t| owned.contains(&t.relation.as_str()))
            .collect();
        // A relation the model does not define would fail the whole write, every retry; it
        // is left out until a model that has it is deployed (`biller` and `parent` arrive with
        // model v2, plan W5.3).
        let schema = self.schema().await?;
        let (desired, unknown): (BTreeSet<Tuple>, BTreeSet<Tuple>) =
            desired.into_iter().partition(|t| model_allows(schema, t));
        for t in &unknown {
            tracing::warn!(
                relation = %t.relation,
                object_type = type_of(&t.object),
                "authz writer: the model has no such relation; tuple left out"
            );
        }
        let deletes: Vec<Tuple> = current.difference(&desired).cloned().collect();
        let writes: Vec<Tuple> = desired.difference(&current).cloned().collect();
        if write {
            self.write(&deletes, &writes).await?;
        }
        Ok(Changes { deletes, writes })
    }
}

impl FgaWriter {
    /// Every tuple in the store, every page (the reconcile's view of what OpenFGA holds).
    async fn read_all(&self) -> Result<Vec<Tuple>, String> {
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let mut body = json!({"page_size": 100});
            if !token.is_empty() {
                body["continuation_token"] = json!(token);
            }
            let page = self.post("read", body).await?;
            for t in page["tuples"].as_array().into_iter().flatten() {
                let k = &t["key"];
                if let (Some(u), Some(r), Some(o)) = (
                    k["user"].as_str(),
                    k["relation"].as_str(),
                    k["object"].as_str(),
                ) {
                    out.push(Tuple::new(u, r, o));
                }
            }
            token = page["continuation_token"]
                .as_str()
                .unwrap_or("")
                .to_string();
            if token.is_empty() {
                return Ok(out);
            }
        }
    }
}

/// The dirty key a stored tuple belongs to, when it is one Treato ID owns.
pub fn key_of(t: &Tuple) -> Option<DirtyKey> {
    let (kind, id) = t.object.split_once(':')?;
    let user_id = t
        .user
        .strip_prefix("user:")
        .and_then(|u| Uuid::parse_str(u).ok());
    if t.object == PLATFORM_OBJECT {
        return PLATFORM_ROLES
            .contains(&t.relation.as_str())
            .then_some(())
            .and(user_id)
            .map(|user_id| DirtyKey::Platform { user_id });
    }
    let organization_id = Uuid::parse_str(id).ok()?;
    let seats = match kind {
        "clinic" => CLINIC_SEATS,
        "enterprise" => ENTERPRISE_SEATS,
        _ => return None,
    };
    if ORG_LINKS.contains(&t.relation.as_str()) {
        return Some(DirtyKey::Org { organization_id });
    }
    match user_id {
        Some(user_id) if seats.contains(&t.relation.as_str()) => Some(DirtyKey::Seat {
            organization_id,
            user_id,
        }),
        _ => None,
    }
}

/// What one reconcile found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Keys compared with the store.
    pub checked: u64,
    /// Keys whose tuples differed from the tables.
    pub drifted: u64,
    /// Drifted keys queued for the worker (zero unless apply was on).
    pub enqueued: u64,
    /// Tuples the drifted keys would gain, over every drifted key.
    pub tuples_to_write: u64,
    /// Tuples the drifted keys would lose, over every drifted key.
    pub tuples_to_delete: u64,
    /// What each relation would gain and lose, over every drifted key.
    pub by_relation: BTreeMap<String, RelationCount>,
    /// The tuples of the first [`DRIFT_DETAIL_KEY_CAP`] drifted keys.
    pub detail: Vec<DriftKey>,
}

/// The label a tuple is grouped under in a drift report: the object type and relation
/// (`clinic#owner`), or the object itself on the platform (`platform:treato#doctor`).
fn relation_label(t: &Tuple) -> String {
    if t.object == PLATFORM_OBJECT {
        format!("{}#{}", t.object, t.relation)
    } else {
        format!("{}#{}", type_of(&t.object), t.relation)
    }
}

impl ReconcileOutcome {
    fn add(&mut self, key: DirtyKey, changes: &Changes) {
        self.drifted += 1;
        for (tuples, action) in [
            (&changes.writes, DriftAction::Write),
            (&changes.deletes, DriftAction::Delete),
        ] {
            for t in tuples {
                let count = self.by_relation.entry(relation_label(t)).or_default();
                match action {
                    DriftAction::Write => {
                        count.write += 1;
                        self.tuples_to_write += 1;
                    }
                    DriftAction::Delete => {
                        count.delete += 1;
                        self.tuples_to_delete += 1;
                    }
                }
            }
        }
        // The capped detail keeps keys that would delete before keys that would only write:
        // a delete is what turning the writer on could take away, so it must never be crowded
        // out of the list by writes (6 Nov 2026: a report over every key, queued ones included).
        let has_delete = !changes.deletes.is_empty();
        let slot = if self.detail.len() < DRIFT_DETAIL_KEY_CAP {
            None
        } else if has_delete {
            match self.detail.iter().position(|d| {
                !d.tuples
                    .iter()
                    .any(|t| matches!(t.action, DriftAction::Delete))
            }) {
                Some(i) => Some(i),
                None => return,
            }
        } else {
            return;
        };
        let tuple = |t: &Tuple, action| DriftTuple {
            action,
            relation: t.relation.clone(),
            object: t.object.clone(),
            user: t.user.clone(),
        };
        let mut tuples: Vec<DriftTuple> = changes
            .deletes
            .iter()
            .map(|t| tuple(t, DriftAction::Delete))
            .collect();
        tuples.extend(changes.writes.iter().map(|t| tuple(t, DriftAction::Write)));
        let entry = DriftKey { key, tuples };
        match slot {
            Some(i) => self.detail[i] = entry,
            None => self.detail.push(entry),
        }
    }

    /// Put the keys that would delete first in the detail, in the order they were found.
    fn finish(&mut self) {
        self.detail.sort_by_key(|d| {
            !d.tuples
                .iter()
                .any(|t| matches!(t.action, DriftAction::Delete))
        });
    }
}

/// Reconcile (plan W4.4): compare every key the tables know and every key OpenFGA holds under
/// a relation Treato ID owns with what the tables say. With `apply`, queue the keys that
/// differ; the worker converges them, which repairs missing and stale tuples and removes
/// leftovers for organizations or people the tables no longer have, and also every tuple the
/// tables lack. Without it, only report: nothing is queued or written, and every key is compared,
/// queued or not. When applying, keys already queued are skipped: their change is on its way
/// and is not drift. A read-only client never applies.
pub async fn reconcile(
    storage: &Storage,
    fga: &FgaWriter,
    apply: bool,
) -> Result<ReconcileOutcome, String> {
    let apply = apply && !fga.read_only;
    let store = storage.authz_outbox();
    let db = |e: treato_common::Error| e.to_string();
    let mut keys: BTreeSet<KeyOrd> = store
        .all_keys_from_tables()
        .await
        .map_err(db)?
        .into_iter()
        .map(KeyOrd)
        .collect();
    keys.extend(fga.read_all().await?.iter().filter_map(key_of).map(KeyOrd));
    // Applying skips keys already queued: their change is on its way. A report compares every
    // key, queued or not, because it answers "what would turning the writer on change": a queued
    // change is part of that answer, and after a bulk copy nearly every key is queued (6 Nov
    // 2026: 13,207 queued keys left a report that checked 2).
    let open: BTreeSet<KeyOrd> = if apply {
        store
            .open_keys()
            .await
            .map_err(db)?
            .into_iter()
            .map(KeyOrd)
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut outcome = ReconcileOutcome::default();
    for KeyOrd(key) in keys.difference(&open) {
        outcome.checked += 1;
        let changes = key_changes(storage, fga, *key, false).await?;
        if !changes.is_empty() {
            let (deleted, written) = changes.counts();
            outcome.add(*key, &changes);
            tracing::warn!(key = ?key, deleted, written, apply, "authz reconcile: drift");
            if apply {
                outcome.enqueued += store.enqueue_keys(&[*key]).await.map_err(db)?;
            }
        }
    }
    outcome.finish();
    Ok(outcome)
}

/// Run a reconcile and record it in `authz_reconcile_runs` with its drift detail (`trigger` is
/// `scheduled` or `admin`). Returns the run's id when it was recorded.
pub async fn run_reconcile(
    storage: &Storage,
    fga: &FgaWriter,
    trigger: &str,
    apply: bool,
) -> Option<i64> {
    let apply = apply && !fga.read_only;
    let mode = if apply {
        run_mode::APPLY
    } else if fga.read_only {
        run_mode::DRY_RUN
    } else {
        run_mode::REPORT
    };
    let started_at = chrono::Utc::now();
    let result = reconcile(storage, fga, apply).await;
    let (outcome, error) = match result {
        Ok(o) => (o, None),
        Err(e) => (ReconcileOutcome::default(), Some(e)),
    };
    match &error {
        None => tracing::info!(
            trigger,
            mode,
            checked = outcome.checked,
            drifted = outcome.drifted,
            enqueued = outcome.enqueued,
            to_write = outcome.tuples_to_write,
            to_delete = outcome.tuples_to_delete,
            "authz reconcile: done"
        ),
        Some(e) => tracing::warn!(trigger, mode, error = %e, "authz reconcile failed"),
    }
    let run = NewReconcileRun {
        trigger: trigger.to_string(),
        mode,
        started_at,
        keys_checked: outcome.checked,
        keys_drifted: outcome.drifted,
        tuples_to_write: outcome.tuples_to_write,
        tuples_to_delete: outcome.tuples_to_delete,
        by_relation: outcome.by_relation,
        error,
        detail: outcome.detail,
    };
    match storage.authz_outbox().record_reconcile(&run).await {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::error!(error = %e, "authz reconcile: could not record the run");
            None
        }
    }
}

/// `DirtyKey` in a set.
#[derive(PartialEq, Eq)]
struct KeyOrd(DirtyKey);

impl Ord for KeyOrd {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        format!("{:?}", self.0).cmp(&format!("{:?}", other.0))
    }
}

impl PartialOrd for KeyOrd {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Bring one dirty key in line. Returns (deleted, written).
pub async fn apply_key(
    storage: &Storage,
    fga: &FgaWriter,
    key: DirtyKey,
) -> Result<(usize, usize), String> {
    key_changes(storage, fga, key, true)
        .await
        .map(|c| c.counts())
}

/// What bringing one key in line deletes and writes; with `write` false, nothing is written.
async fn key_changes(
    storage: &Storage,
    fga: &FgaWriter,
    key: DirtyKey,
    write: bool,
) -> Result<Changes, String> {
    let store = storage.authz_outbox();
    let db = |e: treato_common::Error| e.to_string();
    match key {
        DirtyKey::Seat {
            organization_id,
            user_id,
        } => {
            let user = format!("user:{user_id}");
            let seat = store
                .seat_state(organization_id, user_id)
                .await
                .map_err(db)?;
            let mut done = Changes::default();
            // Both object types: a removed membership or a kind change leaves the other one.
            for kind in ["clinic", "enterprise"] {
                let object = format!("{kind}:{organization_id}");
                let owned = if kind == "clinic" {
                    CLINIC_SEATS
                } else {
                    ENTERPRISE_SEATS
                };
                let desired: BTreeSet<Tuple> = match &seat {
                    Some(s) if object_type(&s.org_kind) == kind => seat_relations(s)
                        .into_iter()
                        .map(|r| Tuple::new(user.clone(), r, object.clone()))
                        .collect(),
                    _ => BTreeSet::new(),
                };
                let current = fga.read(&object, Some(&user)).await?;
                done.extend(fga.converge(current, owned, desired, write).await?);
            }
            Ok(done)
        }
        DirtyKey::Org { organization_id } => {
            let org = store.org_state(organization_id).await.map_err(db)?;
            let desired = org
                .as_ref()
                .map(|o| org_links(organization_id, o))
                .unwrap_or_default();
            let mut done = Changes::default();
            for kind in ["clinic", "enterprise"] {
                let object = format!("{kind}:{organization_id}");
                let current: Vec<Tuple> = fga
                    .read(&object, None)
                    .await?
                    .into_iter()
                    .filter(|t| !t.user.starts_with("user:"))
                    .collect();
                let wanted = desired
                    .iter()
                    .filter(|t| t.object == object)
                    .cloned()
                    .collect();
                done.extend(fga.converge(current, ORG_LINKS, wanted, write).await?);
            }
            Ok(done)
        }
        DirtyKey::Platform { user_id } => {
            let user = format!("user:{user_id}");
            let roles = store.platform_roles(user_id).await.map_err(db)?;
            let desired = roles
                .iter()
                .filter_map(|r| PLATFORM_ROLES.iter().find(|p| **p == r.as_str()))
                .map(|r| Tuple::new(user.clone(), r, PLATFORM_OBJECT))
                .collect();
            let current = fga.read(PLATFORM_OBJECT, Some(&user)).await?;
            fga.converge(current, PLATFORM_ROLES, desired, write).await
        }
    }
}

/// Work one claimed row: apply it, or schedule a retry, or give up after the last delay.
pub async fn process(storage: &Storage, fga: &FgaWriter, row: &OutboxRow) {
    let store = storage.authz_outbox();
    match apply_key(storage, fga, row.key).await {
        Ok((deleted, written)) => {
            if let Err(e) = store.mark_applied(row.id).await {
                tracing::error!(id = row.id, error = %e, "authz outbox: could not mark applied");
            }
            if deleted + written > 0 {
                tracing::info!(id = row.id, key = ?row.key, deleted, written, "authz outbox: store updated");
            }
        }
        Err(error) => {
            let attempt = usize::try_from(row.attempts).unwrap_or(1).max(1);
            let outcome = match RETRY_DELAYS_SECS.get(attempt - 1) {
                Some(delay) => {
                    let at = chrono::Utc::now() + chrono::Duration::seconds(*delay);
                    store.mark_retry(row.id, &error, at).await
                }
                None => store.mark_failed(row.id, &error).await,
            };
            tracing::warn!(id = row.id, key = ?row.key, attempt, error = %error, "authz outbox: attempt failed");
            if let Err(e) = outcome {
                tracing::error!(id = row.id, error = %e, "authz outbox: could not record the failure");
            }
        }
    }
}

/// Drain due rows every few seconds until the process stops; purge applied rows after a week.
pub fn spawn_worker(storage: Arc<Storage>, fga: FgaWriter) {
    let apply = fga.applies_reconcile();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut last_purge = std::time::Instant::now();
        // First reconcile a minute after boot, then every 24 h.
        let mut next_reconcile = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            tick.tick().await;
            match storage.authz_outbox().claim_due(50).await {
                Ok(rows) => {
                    for row in &rows {
                        process(&storage, &fga, row).await;
                    }
                }
                Err(e) => tracing::warn!(error = %e, "authz outbox: claim failed"),
            }
            if std::time::Instant::now() >= next_reconcile {
                next_reconcile = std::time::Instant::now() + Duration::from_secs(24 * 3600);
                run_reconcile(&storage, &fga, "scheduled", apply).await;
            }
            if last_purge.elapsed() > Duration::from_secs(3600) {
                last_purge = std::time::Instant::now();
                let cutoff = chrono::Utc::now() - chrono::Duration::days(7);
                if let Err(e) = storage.authz_outbox().purge_applied(cutoff).await {
                    tracing::warn!(error = %e, "authz outbox: purge failed");
                }
                let runs_cutoff = chrono::Utc::now() - chrono::Duration::days(90);
                if let Err(e) = storage
                    .authz_outbox()
                    .purge_reconcile_runs(runs_cutoff)
                    .await
                {
                    tracing::warn!(error = %e, "authz reconcile runs: purge failed");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openfga_test_server::{test_openfga, FgaTuple, TestFga};
    use crate::test_support::{test_database_url, test_state};
    use treato_common::{MemberRole, Organization, OrganizationMember};

    fn writer_for(server: &TestFga) -> FgaWriter {
        FgaWriter::new(WriterConfig {
            api_url: server.base.clone(),
            store_id: server.store_id.clone(),
            model_id: server.model_id.clone(),
            token: server.token.clone(),
            apply_reconcile: true,
        })
    }

    /// Needs the test database. A doctor seat appears, follows a role change, and goes when
    /// the membership goes; a platform role and a department's parent link follow the tables;
    /// tuples another writer owns are left alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_store_follows_the_tables_for_each_key() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(mut server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        let user = treato_common::User::new(
            format!("seat-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();
        let orgs = state.storage.organizations();
        let org = Organization::new(
            "Seat Clinic".into(),
            format!("seat-{}", &Uuid::new_v4().simple().to_string()[..10]),
            user.id,
        );
        orgs.create_organization(&org).await.unwrap();
        let before = state
            .storage
            .authz_outbox()
            .authz_version(user.id)
            .await
            .unwrap();
        let member = OrganizationMember::new(org.id, user.id, MemberRole::Member);
        orgs.add_member(&member).await.unwrap();
        let after = state
            .storage
            .authz_outbox()
            .authz_version(user.id)
            .await
            .unwrap();
        assert!(
            after > before,
            "adding a seat must bump authz_version ({before} -> {after})"
        );
        let doctor: Vec<Uuid> = orgs
            .resolve_role_names(org.id, &["doctor".to_string()])
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        orgs.set_member_roles(org.id, user.id, &doctor, None)
            .await
            .unwrap();
        // A tuple another writer (backendgo) owns, naming the clinic.
        let appointment = FgaTuple::new(
            &format!("clinic:{}", org.id),
            "clinic",
            &format!("appointment:{}", Uuid::new_v4()),
        );
        server.write(std::slice::from_ref(&appointment)).await;

        let seat = DirtyKey::Seat {
            organization_id: org.id,
            user_id: user.id,
        };
        apply_key(&state.storage, &fga, seat).await.unwrap();
        let user_ref = format!("user:{}", user.id);
        let clinic = format!("clinic:{}", org.id);
        assert!(server
            .tuples()
            .await
            .contains(&FgaTuple::new(&user_ref, "doctor", &clinic)));

        // Role change: member -> admin. The person still holds the doctor role, so the doctor
        // seat stays beside admin (the model's clinical rights need the doctor tuple).
        let mut admin = member.clone();
        admin.role = MemberRole::Admin;
        orgs.update_member(&admin).await.unwrap();
        apply_key(&state.storage, &fga, seat).await.unwrap();
        let held: Vec<_> = server
            .tuples()
            .await
            .into_iter()
            .filter(|t| t.user == user_ref)
            .map(|t| t.relation)
            .collect();
        assert_eq!(held, vec!["admin".to_string(), "doctor".to_string()]);
        assert!(
            server.check(&user_ref, "can_prescribe", &clinic).await,
            "an admin who practises may still prescribe"
        );
        assert!(server.check(&user_ref, "can_manage", &clinic).await);

        // Membership gone: no seat left; the other writer's tuple stays.
        orgs.remove_member(org.id, user.id).await.unwrap();
        apply_key(&state.storage, &fga, seat).await.unwrap();
        assert!(server.tuples().await.iter().all(|t| t.user != user_ref));
        assert!(server.tuples().await.contains(&appointment));

        // Organization links.
        apply_key(
            &state.storage,
            &fga,
            DirtyKey::Org {
                organization_id: org.id,
            },
        )
        .await
        .unwrap();
        assert!(server.tuples().await.contains(&FgaTuple::new(
            PLATFORM_OBJECT,
            "platform",
            &clinic
        )));
        let mut dept = Organization::new(
            "Cardiology".into(),
            format!("dept-{}", &Uuid::new_v4().simple().to_string()[..10]),
            user.id,
        );
        dept.kind = treato_common::OrganizationKind::Department;
        let child = orgs.create_child(org.id, &dept).await.unwrap();
        apply_key(
            &state.storage,
            &fga,
            DirtyKey::Org {
                organization_id: child.id,
            },
        )
        .await
        .unwrap();
        // Model v1 has no `clinic#parent`: the link is left out, the platform link written,
        // and the key does not fail.
        let held = server.tuples().await;
        assert!(held.contains(&FgaTuple::new(
            PLATFORM_OBJECT,
            "platform",
            &format!("clinic:{}", child.id)
        )));
        assert!(!held.iter().any(|t| t.relation == "parent"), "{held:?}");

        // Platform role.
        state
            .storage
            .rbac()
            .assign_global_role(user.id, "doctor", None)
            .await
            .unwrap();
        apply_key(
            &state.storage,
            &fga,
            DirtyKey::Platform { user_id: user.id },
        )
        .await
        .unwrap();
        assert!(server.tuples().await.contains(&FgaTuple::new(
            &user_ref,
            "doctor",
            PLATFORM_OBJECT
        )));

        // The triggers queued these keys in the same transactions as the changes.
        let counts = state.storage.authz_outbox().counts().await.unwrap();
        assert!(counts.pending >= 1, "{counts:?}");

        // An outage is an error the caller retries, not a silent skip.
        server.stop();
        assert!(apply_key(&state.storage, &fga, seat).await.is_err());
        // Deleting the account cascades to its memberships; the triggers must not break it.
        state.storage.users().delete(user.id).await.unwrap();
    }

    fn seat(kind: &str, role: &str, templates: &[&str]) -> SeatState {
        SeatState {
            org_kind: kind.into(),
            org_status: "active".into(),
            member_role: role.into(),
            member_status: "active".into(),
            template_roles: templates.iter().map(|t| t.to_string()).collect(),
        }
    }

    fn set(items: &[&'static str]) -> BTreeSet<&'static str> {
        items.iter().copied().collect()
    }

    /// Needs the test database. A seat change queues one pending row; a failed row can be put
    /// back once and is closed when a newer pending row for the key exists; claiming moves a
    /// row to processing with one more attempt.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_queue_moves_rows_through_their_states() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let store = state.storage.authz_outbox();
        let user = treato_common::User::new(
            format!("queue-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();
        let orgs = state.storage.organizations();
        let org = Organization::new(
            "Queue Clinic".into(),
            format!("queue-{}", &Uuid::new_v4().simple().to_string()[..10]),
            user.id,
        );
        orgs.create_organization(&org).await.unwrap();
        orgs.add_member(&OrganizationMember::new(
            org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
        // Two changes before any worker ran: still one pending seat row.
        let doctor: Vec<Uuid> = orgs
            .resolve_role_names(org.id, &["doctor".to_string()])
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        orgs.set_member_roles(org.id, user.id, &doctor, None)
            .await
            .unwrap();
        let rows = store.rows_for_user(user.id).await.unwrap();
        let seats: Vec<_> = rows.iter().filter(|r| r.1 == "seat").collect();
        assert_eq!(seats.len(), 1, "{rows:?}");
        assert_eq!(seats[0].2, "pending");
        let id = seats[0].0;

        store.mark_failed(id, "boom").await.unwrap();
        assert!(store.requeue_failed(id).await.unwrap());
        assert!(
            !store.requeue_failed(id).await.unwrap(),
            "only a failed row goes back"
        );

        // A failed row whose key already has a newer pending row is closed, not requeued.
        store.mark_failed(id, "boom").await.unwrap();
        let mut changed = orgs.get_member(org.id, user.id).await.unwrap().unwrap();
        changed.role = MemberRole::Admin;
        orgs.update_member(&changed).await.unwrap();
        assert!(!store.requeue_failed(id).await.unwrap());
        store
            .mark_retry(id, "boom", chrono::Utc::now())
            .await
            .unwrap();
        let rows = store.rows_for_user(user.id).await.unwrap();
        let statuses: Vec<_> = rows
            .iter()
            .filter(|r| r.1 == "seat")
            .map(|r| r.2.as_str())
            .collect();
        assert!(
            statuses.contains(&"pending") && statuses.contains(&"applied"),
            "{statuses:?}"
        );

        // The claim query runs and hands out processing rows.
        for row in store.claim_due(1).await.unwrap() {
            assert!(row.attempts >= 1);
        }
        // Deleting the account cascades to its memberships; the triggers must not break it.
        state.storage.users().delete(user.id).await.unwrap();
    }

    #[test]
    fn stored_tuples_map_to_the_keys_treato_id_owns() {
        let org = Uuid::new_v4();
        let user = Uuid::new_v4();
        let t = |u: String, r: &str, o: String| Tuple::new(u, r, o);
        assert_eq!(
            key_of(&t(
                format!("user:{user}"),
                "doctor",
                format!("clinic:{org}")
            )),
            Some(DirtyKey::Seat {
                organization_id: org,
                user_id: user
            })
        );
        assert_eq!(
            key_of(&t(
                PLATFORM_OBJECT.into(),
                "platform",
                format!("enterprise:{org}")
            )),
            Some(DirtyKey::Org {
                organization_id: org
            })
        );
        assert_eq!(
            key_of(&t(
                format!("user:{user}"),
                "creator",
                PLATFORM_OBJECT.into()
            )),
            Some(DirtyKey::Platform { user_id: user })
        );
        // Not Treato ID's: clinical tuples, other relations, other types.
        assert_eq!(
            key_of(&t(
                format!("appointment:{org}"),
                "clinic",
                format!("clinic:{org}")
            )),
            None
        );
        assert_eq!(
            key_of(&t(format!("user:{user}"), "member", PLATFORM_OBJECT.into())),
            None
        );
        assert_eq!(
            key_of(&t(
                format!("user:{user}"),
                "self_user",
                format!("patient:{org}")
            )),
            None
        );
        assert_eq!(
            key_of(&t(
                format!("user:{user}"),
                "doctor",
                format!("enterprise:{org}")
            )),
            None
        );
    }

    /// Needs the test database. A seat left in OpenFGA for an organization the tables no
    /// longer have is queued by the reconcile, and the worker removes it.
    #[tokio::test(flavor = "multi_thread")]
    async fn reconcile_finds_and_removes_a_leftover_seat() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        let gone_org = Uuid::new_v4();
        let gone_user = Uuid::new_v4();
        let leftover = FgaTuple::new(
            &format!("user:{gone_user}"),
            "owner",
            &format!("clinic:{gone_org}"),
        );
        server.write(std::slice::from_ref(&leftover)).await;
        let clinical = FgaTuple::new(
            &format!("user:{gone_user}"),
            "self_user",
            &format!("patient:{gone_user}"),
        );
        server.write(std::slice::from_ref(&clinical)).await;

        let outcome = reconcile(&state.storage, &fga, true).await.unwrap();
        assert!(outcome.drifted >= 1, "{outcome:?}");
        assert!(outcome.checked >= outcome.drifted);
        let rows = state
            .storage
            .authz_outbox()
            .rows_for_user(gone_user)
            .await
            .unwrap();
        assert!(
            rows.iter().any(|r| r.1 == "seat" && r.2 == "pending"),
            "{rows:?}"
        );

        apply_key(
            &state.storage,
            &fga,
            DirtyKey::Seat {
                organization_id: gone_org,
                user_id: gone_user,
            },
        )
        .await
        .unwrap();
        assert!(!server.tuples().await.contains(&leftover));
        assert!(
            server.tuples().await.contains(&clinical),
            "a clinical tuple was touched"
        );
    }

    /// Needs the test database. A report compares a key that is already queued (after a bulk copy
    /// nearly every key is); applying leaves it to the queue.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_compares_queued_keys_and_applying_skips_them() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        let user = Uuid::new_v4();
        let role = FgaTuple::new(&format!("user:{user}"), "creator", PLATFORM_OBJECT);
        server.write(std::slice::from_ref(&role)).await;
        let key = DirtyKey::Platform { user_id: user };
        state
            .storage
            .authz_outbox()
            .enqueue_keys(&[key])
            .await
            .unwrap();

        // A report sees the queued key: OpenFGA holds a role the tables do not.
        let report = reconcile(&state.storage, &fga, false).await.unwrap();
        assert!(
            report.detail.iter().any(|d| d.key == key),
            "a report skipped a queued key: {report:?}"
        );
        assert!(report.by_relation["platform:treato#creator"].delete >= 1);

        // Applying leaves it to the queue and does not count it as drift.
        let applied = reconcile(&state.storage, &fga, true).await.unwrap();
        assert!(
            !applied.detail.iter().any(|d| d.key == key),
            "applying counted a queued key: {applied:?}"
        );
    }

    /// Needs the test database. With apply off (the default), a seat left in OpenFGA for an
    /// organization the tables no longer have is reported with the tuple it would delete, grouped
    /// by relation, and is neither queued nor removed.
    #[tokio::test(flavor = "multi_thread")]
    async fn with_apply_off_a_leftover_is_reported_and_not_removed_or_queued() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        let gone_org = Uuid::new_v4();
        let gone_user = Uuid::new_v4();
        let leftover = FgaTuple::new(
            &format!("user:{gone_user}"),
            "owner",
            &format!("clinic:{gone_org}"),
        );
        let role = FgaTuple::new(&format!("user:{gone_user}"), "doctor", PLATFORM_OBJECT);
        server.write(&[leftover.clone(), role.clone()]).await;

        let outcome = reconcile(&state.storage, &fga, false).await.unwrap();
        assert!(outcome.drifted >= 2, "{outcome:?}");
        assert_eq!(outcome.enqueued, 0);
        assert!(outcome.tuples_to_delete >= 2);
        // No assertion on writes: a report compares every key the shared test database holds,
        // and this test's fresh OpenFGA store lacks their tuples.
        assert!(outcome.by_relation["clinic#owner"].delete >= 1);
        assert!(outcome.by_relation["platform:treato#doctor"].delete >= 1);
        let seat = DirtyKey::Seat {
            organization_id: gone_org,
            user_id: gone_user,
        };
        let found = outcome.detail.iter().find(|d| d.key == seat).unwrap();
        assert_eq!(
            found.tuples,
            vec![DriftTuple {
                action: DriftAction::Delete,
                relation: "owner".into(),
                object: format!("clinic:{gone_org}"),
                user: format!("user:{gone_user}"),
            }]
        );
        let rows = state
            .storage
            .authz_outbox()
            .rows_for_user(gone_user)
            .await
            .unwrap();
        assert!(rows.is_empty(), "a report queued {rows:?}");
        let held = server.tuples().await;
        assert!(held.contains(&leftover) && held.contains(&role));

        // The run is recorded as a report, with the tuples it would delete.
        let id = run_reconcile(&state.storage, &fga, "admin", false)
            .await
            .expect("the run is recorded");
        let run = state
            .storage
            .authz_outbox()
            .reconcile_run(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.run.mode, "report");
        assert!(run.run.tuples_to_delete >= 2 && run.run.keys_drifted >= 2);
        assert!(run.detail.iter().any(|d| d.action == "delete"
            && d.relation == "doctor"
            && d.object == PLATFORM_OBJECT
            && d.user == format!("user:{gone_user}")));
        assert!(state
            .storage
            .authz_outbox()
            .rows_for_user(gone_user)
            .await
            .unwrap()
            .is_empty());
        assert!(server.tuples().await.contains(&role));
    }

    /// A read-only client reads and compares, and refuses every write, even with apply asked
    /// for: nothing queued, nothing written.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_only_client_never_writes_or_applies() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(server) = test_openfga().await else {
            return;
        };
        let mut config = WriterConfig::for_report(
            server.base.clone(),
            server.store_id.clone(),
            server.model_id.clone(),
            server.token.clone(),
        );
        config.apply_reconcile = true;
        let fga = FgaWriter::read_only(config);
        assert!(!fga.applies_reconcile());
        let gone_user = Uuid::new_v4();
        let role = FgaTuple::new(&format!("user:{gone_user}"), "creator", PLATFORM_OBJECT);
        server.write(std::slice::from_ref(&role)).await;

        assert!(fga
            .write(
                &[Tuple::new(
                    format!("user:{gone_user}"),
                    "creator",
                    PLATFORM_OBJECT
                )],
                &[]
            )
            .await
            .is_err());
        assert!(apply_key(
            &state.storage,
            &fga,
            DirtyKey::Platform { user_id: gone_user }
        )
        .await
        .is_err());
        let outcome = reconcile(&state.storage, &fga, true).await.unwrap();
        assert_eq!(outcome.enqueued, 0);
        assert!(server.tuples().await.contains(&role));
        assert!(state
            .storage
            .authz_outbox()
            .rows_for_user(gone_user)
            .await
            .unwrap()
            .is_empty());
        let id = run_reconcile(&state.storage, &fga, "admin", true)
            .await
            .unwrap();
        let run = state
            .storage
            .authz_outbox()
            .reconcile_run(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.run.mode, "dry_run");
        assert!(run.by_relation["platform:treato#creator"].delete >= 1);
    }

    /// Needs the test database. A run stores the tuples of at most the first 500 drifted keys
    /// while its totals and per-relation counts cover every key.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_recorded_run_stores_the_capped_detail_and_the_full_totals() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut outcome = ReconcileOutcome::default();
        let total = DRIFT_DETAIL_KEY_CAP + 25;
        for _ in 0..total {
            let user_id = Uuid::new_v4();
            let changes = Changes {
                deletes: vec![Tuple::new(
                    format!("user:{user_id}"),
                    "doctor",
                    PLATFORM_OBJECT,
                )],
                writes: Vec::new(),
            };
            outcome.add(DirtyKey::Platform { user_id }, &changes);
        }
        let run = NewReconcileRun {
            trigger: "admin".into(),
            mode: run_mode::DRY_RUN,
            started_at: chrono::Utc::now(),
            keys_checked: total as u64,
            keys_drifted: outcome.drifted,
            tuples_to_write: outcome.tuples_to_write,
            tuples_to_delete: outcome.tuples_to_delete,
            by_relation: outcome.by_relation,
            error: None,
            detail: outcome.detail,
        };
        let id = state
            .storage
            .authz_outbox()
            .record_reconcile(&run)
            .await
            .unwrap();
        let stored = state
            .storage
            .authz_outbox()
            .reconcile_run(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.detail.len(), DRIFT_DETAIL_KEY_CAP);
        assert_eq!(stored.run.keys_drifted, total as i64);
        assert_eq!(stored.run.tuples_to_delete, total as i64);
        assert_eq!(
            stored.by_relation["platform:treato#doctor"],
            RelationCount {
                write: 0,
                delete: total as u64
            }
        );
        assert!(stored.detail.iter().all(|d| d.key_kind == "platform"
            && d.organization_id.is_none()
            && d.user_id.is_some()));
    }

    #[test]
    fn the_capped_detail_keeps_every_delete_ahead_of_writes() {
        let mut outcome = ReconcileOutcome::default();
        let org = Uuid::new_v4();
        // A full detail of write-only keys, then keys that would delete.
        for _ in 0..DRIFT_DETAIL_KEY_CAP {
            let user_id = Uuid::new_v4();
            let mut changes = Changes::default();
            changes.writes.push(Tuple::new(
                format!("user:{user_id}"),
                "owner",
                format!("clinic:{org}"),
            ));
            outcome.add(DirtyKey::Platform { user_id }, &changes);
        }
        let deleting: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
        for user_id in &deleting {
            let mut changes = Changes::default();
            changes.deletes.push(Tuple::new(
                format!("user:{user_id}"),
                "doctor",
                PLATFORM_OBJECT,
            ));
            outcome.add(DirtyKey::Platform { user_id: *user_id }, &changes);
        }
        outcome.finish();
        assert_eq!(outcome.detail.len(), DRIFT_DETAIL_KEY_CAP);
        for (i, user_id) in deleting.iter().enumerate() {
            assert_eq!(
                outcome.detail[i].key,
                DirtyKey::Platform { user_id: *user_id }
            );
        }
    }

    #[test]
    fn the_drift_report_groups_by_relation_and_caps_the_detail() {
        let mut outcome = ReconcileOutcome::default();
        let org = Uuid::new_v4();
        for i in 0..(DRIFT_DETAIL_KEY_CAP + 3) {
            let user_id = Uuid::new_v4();
            let mut changes = Changes::default();
            changes.deletes.push(Tuple::new(
                format!("user:{user_id}"),
                "doctor",
                PLATFORM_OBJECT,
            ));
            if i % 2 == 0 {
                changes.writes.push(Tuple::new(
                    format!("user:{user_id}"),
                    "owner",
                    format!("clinic:{org}"),
                ));
            }
            outcome.add(DirtyKey::Platform { user_id }, &changes);
        }
        let n = (DRIFT_DETAIL_KEY_CAP + 3) as u64;
        assert_eq!(outcome.drifted, n);
        assert_eq!(outcome.detail.len(), DRIFT_DETAIL_KEY_CAP);
        assert_eq!(outcome.tuples_to_delete, n);
        assert_eq!(outcome.tuples_to_write, n.div_ceil(2));
        assert_eq!(
            outcome.by_relation["platform:treato#doctor"],
            RelationCount {
                write: 0,
                delete: n
            }
        );
        assert_eq!(
            outcome.by_relation["clinic#owner"],
            RelationCount {
                write: n.div_ceil(2),
                delete: 0
            }
        );
        // The ids of the keys beyond the cap are not kept; the totals above still count them.
        assert_eq!(outcome.by_relation.len(), 2);
    }

    #[test]
    fn reconcile_apply_is_off_unless_set_to_true() {
        assert!(!parse_apply(None).unwrap());
        assert!(!parse_apply(Some("")).unwrap());
        assert!(!parse_apply(Some(" false ")).unwrap());
        assert!(parse_apply(Some("true")).unwrap());
        assert!(parse_apply(Some(" TRUE ")).unwrap());
        // A typo refuses to boot rather than guessing.
        for bad in ["1", "yes", "on", "ture"] {
            assert!(parse_apply(Some(bad)).is_err(), "{bad}");
        }
        let config =
            WriterConfig::for_report("http://x".into(), "s".into(), "m".into(), String::new());
        assert!(!config.apply_reconcile);
        assert!(!FgaWriter::new(config).applies_reconcile());
    }

    /// Needs the test database. The reconcile's comparison writes nothing: a seat in line
    /// diffs to nothing, an extra owned tuple diffs to one delete and stays until the worker
    /// applies the key; the run is recorded.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_reconcile_compares_without_writing_and_records_the_run() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        let user = treato_common::User::new(
            format!("drift-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();
        let orgs = state.storage.organizations();
        let org = Organization::new(
            "Drift Clinic".into(),
            format!("drift-{}", &Uuid::new_v4().simple().to_string()[..10]),
            user.id,
        );
        orgs.create_organization(&org).await.unwrap();
        orgs.add_member(&OrganizationMember::new(
            org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
        let seat = DirtyKey::Seat {
            organization_id: org.id,
            user_id: user.id,
        };
        apply_key(&state.storage, &fga, seat).await.unwrap();
        assert_eq!(
            key_changes(&state.storage, &fga, seat, false)
                .await
                .map(|c| c.counts()),
            Ok((0, 0))
        );

        let extra = FgaTuple::new(
            &format!("user:{}", user.id),
            "admin",
            &format!("clinic:{}", org.id),
        );
        server.write(std::slice::from_ref(&extra)).await;
        assert_eq!(
            key_changes(&state.storage, &fga, seat, false)
                .await
                .map(|c| c.counts()),
            Ok((1, 0))
        );
        run_reconcile(&state.storage, &fga, "admin", true).await;
        assert!(
            server.tuples().await.contains(&extra),
            "the reconcile wrote to the store"
        );
        let summary = state
            .storage
            .authz_outbox()
            .reconcile_summary()
            .await
            .unwrap();
        // Other tests record runs too; this one only knows a run exists.
        assert!(summary.last.is_some());
        assert!(summary.first_run_at.is_some());

        // The worker's apply removes it.
        apply_key(&state.storage, &fga, seat).await.unwrap();
        assert!(!server.tuples().await.contains(&extra));

        let _ = orgs.delete_organization(org.id).await;
        let _ = state.storage.users().delete(user.id).await;
    }

    /// Needs the test database. A store that does not answer is a failed run, recorded.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reconcile_against_a_down_store_is_recorded_as_failed() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(mut server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        server.stop();
        let before = chrono::Utc::now();
        run_reconcile(&state.storage, &fga, "scheduled", true).await;
        let summary = state
            .storage
            .authz_outbox()
            .reconcile_summary()
            .await
            .unwrap();
        let unclean = summary
            .last_unclean_at
            .expect("a failed run counts as unclean");
        assert!(unclean >= before - chrono::Duration::seconds(1));
    }

    /// Needs the test database. Model v1 has no `biller`: a billing seat applies (the key does
    /// not fail and retry for ever), writes nothing it lacks, and grants nothing; an owner who
    /// is also a doctor may prescribe.
    #[tokio::test(flavor = "multi_thread")]
    async fn seats_apply_cleanly_against_the_deployed_model() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let Some(server) = test_openfga().await else {
            return;
        };
        let fga = writer_for(&server);
        let orgs = state.storage.organizations();
        let mut people = Vec::new();
        for tag in ["biller", "owner"] {
            let user = treato_common::User::new(
                format!("model-{tag}-{}@example.invalid", Uuid::new_v4()),
                String::new(),
            );
            state.storage.users().create(&user).await.unwrap();
            people.push(user);
        }
        let org = Organization::new(
            "Model Clinic".into(),
            format!("model-{}", &Uuid::new_v4().simple().to_string()[..10]),
            people[1].id,
        );
        orgs.create_organization(&org).await.unwrap();
        let clinic = format!("clinic:{}", org.id);
        let dir = state.storage.directory();
        dir.put_seat(
            org.id,
            people[0].id,
            MemberRole::Member,
            &["billing".into()],
        )
        .await
        .unwrap();
        dir.put_seat(org.id, people[1].id, MemberRole::Owner, &["doctor".into()])
            .await
            .unwrap();

        for person in &people {
            let key = DirtyKey::Seat {
                organization_id: org.id,
                user_id: person.id,
            };
            apply_key(&state.storage, &fga, key)
                .await
                .expect("the key applies against model v1");
        }
        let biller = format!("user:{}", people[0].id);
        let owner = format!("user:{}", people[1].id);
        let held = server.tuples().await;
        assert!(!held.iter().any(|t| t.user == biller), "{held:?}");
        assert!(!server.check(&biller, "can_view_billing", &clinic).await);
        assert!(!server.check(&biller, "can_view_patients", &clinic).await);
        assert!(server.check(&owner, "can_prescribe", &clinic).await);
        assert!(server.check(&owner, "can_manage", &clinic).await);

        let _ = orgs.delete_organization(org.id).await;
        for person in &people {
            let _ = state.storage.users().delete(person.id).await;
        }
    }

    #[test]
    fn the_seat_mapping_matches_the_plan() {
        assert_eq!(
            seat_relations(&seat("clinic", "owner", &[])),
            set(&["owner"])
        );
        // Owners and admins who practise or bill hold that seat too (the model's clinical
        // rights need the doctor tuple); other template roles add nothing above them.
        assert_eq!(
            seat_relations(&seat("clinic", "admin", &["doctor"])),
            set(&["admin", "doctor"])
        );
        assert_eq!(
            seat_relations(&seat(
                "clinic",
                "owner",
                &["owner", "doctor", "receptionist"]
            )),
            set(&["owner", "doctor"])
        );
        assert_eq!(
            seat_relations(&seat("clinic", "owner", &["billing"])),
            set(&["owner", "biller"])
        );
        assert_eq!(
            seat_relations(&seat("company", "owner", &["doctor"])),
            set(&["owner"])
        );
        assert_eq!(
            seat_relations(&seat("clinic", "member", &["doctor"])),
            set(&["doctor"])
        );
        assert_eq!(
            seat_relations(&seat("clinic", "member", &["billing"])),
            set(&["biller"])
        );
        for staff in [
            "staff",
            "receptionist",
            "nurse",
            "lab_tech",
            "pharmacist",
            "viewer",
        ] {
            assert_eq!(
                seat_relations(&seat("clinic", "member", &[staff])),
                set(&["staff"]),
                "{staff}"
            );
        }
        // No template role, as after a JIT join: the least seat.
        assert_eq!(
            seat_relations(&seat("clinic", "member", &[])),
            set(&["staff"])
        );
        assert_eq!(
            seat_relations(&seat("hospital", "member", &["doctor", "receptionist"])),
            set(&["doctor", "staff"])
        );
        // An enterprise has no doctor or biller seats.
        assert_eq!(
            seat_relations(&seat("company", "member", &["doctor", "billing"])),
            set(&["staff"])
        );
    }

    #[test]
    fn inactive_members_and_organizations_hold_no_seat() {
        let mut s = seat("clinic", "owner", &[]);
        s.member_status = "invited".into();
        assert!(seat_relations(&s).is_empty());
        let mut s = seat("clinic", "owner", &[]);
        s.org_status = "suspended".into();
        assert!(seat_relations(&s).is_empty());
    }

    #[test]
    fn organization_links_follow_kind_and_parent() {
        let id = Uuid::new_v4();
        let parent = Uuid::new_v4();
        let org = |kind: &str, parent: Option<(Uuid, &str)>| OrgState {
            kind: kind.into(),
            status: "active".into(),
            parent: parent.map(|(p, k)| (p, k.to_string())),
        };
        let links = org_links(id, &org("clinic", None));
        assert_eq!(
            links,
            [Tuple::new(
                PLATFORM_OBJECT,
                "platform",
                format!("clinic:{id}")
            )]
            .into()
        );
        let links = org_links(id, &org("department", Some((parent, "hospital"))));
        assert!(links.contains(&Tuple::new(
            format!("clinic:{parent}"),
            "parent",
            format!("clinic:{id}")
        )));
        let links = org_links(id, &org("clinic", Some((parent, "company"))));
        assert!(links.contains(&Tuple::new(
            format!("enterprise:{parent}"),
            "enterprise",
            format!("clinic:{id}")
        )));
        let links = org_links(id, &org("company", None));
        assert_eq!(
            links,
            [Tuple::new(
                PLATFORM_OBJECT,
                "platform",
                format!("enterprise:{id}")
            )]
            .into()
        );
        let mut archived = org("clinic", None);
        archived.status = "archived".into();
        assert!(org_links(id, &archived).is_empty());
    }
}
