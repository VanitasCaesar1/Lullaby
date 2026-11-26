//! The OpenFGA mirror (cargo feature `openfga`): Lullaby's organizations, memberships and global
//! roles, kept in an OpenFGA store under a neutral mapping (`docs/src/advanced/openfga.md`).
//!
//! | Lullaby fact                                   | Tuple                                     |
//! |------------------------------------------------|-------------------------------------------|
//! | an active member of an active organization     | `organization:<org>#<role>@user:<user>`   |
//! |   (`<role>` is `owner`, `admin` or `member`)   |                                           |
//! | an active organization with a parent           | `organization:<org>#parent@organization:<parent>` |
//! | an account holding a global role               | `role:<role name>#assignee@user:<user>`   |
//!
//! The type names come from `[openfga.types]`; the relations are fixed. Those relations on those
//! types are Lullaby's: it converges them to its tables and leaves every other tuple alone.
//!
//! While the mirror is on (`write = true`; the boot sets the `authz_mirror` switch), triggers
//! (migrations 047 and 117) queue a dirty key in `authz_outbox` with every change. This worker
//! claims due keys, computes what OpenFGA should hold for each key from the tables, reads what it
//! holds now for the relations Lullaby owns, and writes the difference in one atomic Write
//! (deletes and writes, with `on_duplicate`/`on_missing: ignore`). Recomputing from the tables
//! makes repeats, out-of-order changes and role changes all end in the current state.
//!
//! The reconcile runs a minute after boot and then daily, and an admin can start one. It only
//! queues the keys it finds drifted when `reconcile_apply = true` (default off), because
//! converging a key also deletes tuples the tables lack. With apply off it records what it would
//! write and delete (`authz_reconcile_drift`) and queues nothing. An admin can run it report-only
//! with the connection alone (`write = false`, `FgaWriter::read_only`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use lullaby_common::openfga::{OpenFgaSettings, OpenFgaTypes};
use lullaby_storage::authz_outbox::{
    run_mode, DirtyKey, DriftAction, DriftKey, DriftTuple, MembershipState, NewReconcileRun,
    OrgState, OutboxRow, RelationCount, DRIFT_DETAIL_KEY_CAP,
};
use lullaby_storage::Storage;
use serde_json::{json, Value};
use uuid::Uuid;

/// Relations Lullaby owns on an organization for a user: the member's organization role.
pub const MEMBER_RELATIONS: &[&str] = &["owner", "admin", "member"];
/// Relations Lullaby owns on an organization for its links to other organizations.
pub const ORG_LINKS: &[&str] = &["parent"];
/// Relations Lullaby owns on a role.
pub const ROLE_RELATIONS: &[&str] = &["assignee"];

/// Retry delays after a failed attempt; after the last, the row is `failed` and the reconcile
/// closes the gap.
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

fn type_of(reference: &str) -> &str {
    reference.split(':').next().unwrap_or_default()
}

/// The relation an active member of an active organization holds: their organization role.
pub fn member_relation(state: &MembershipState) -> Option<&'static str> {
    if state.org_status != "active" || state.member_status != "active" {
        return None;
    }
    MEMBER_RELATIONS
        .iter()
        .find(|r| **r == state.member_role)
        .copied()
}

/// A role name usable as an object id: no space and none of `#`, `:`, `@` or `*`, at most 200
/// characters. A role whose name is not is left out (and logged) rather than failing the key.
fn valid_role_id(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '#' | ':' | '@' | '*'))
}

/// The tuple mapping, with the type names from the configuration.
#[derive(Debug, Clone)]
pub struct Mapping {
    types: OpenFgaTypes,
}

impl Mapping {
    pub fn new(types: OpenFgaTypes) -> Self {
        Self { types }
    }

    pub fn user(&self, id: Uuid) -> String {
        format!("{}:{id}", self.types.user)
    }

    pub fn organization(&self, id: Uuid) -> String {
        format!("{}:{id}", self.types.organization)
    }

    pub fn role(&self, name: &str) -> Option<String> {
        valid_role_id(name).then(|| format!("{}:{name}", self.types.role))
    }

    /// What a membership should hold: one tuple, or none.
    pub fn membership_tuples(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
        state: Option<&MembershipState>,
    ) -> BTreeSet<Tuple> {
        state
            .and_then(member_relation)
            .map(|r| Tuple::new(self.user(user_id), r, self.organization(organization_id)))
            .into_iter()
            .collect()
    }

    /// An organization's links: to its parent, while it is active.
    pub fn org_links(&self, id: Uuid, org: &OrgState) -> BTreeSet<Tuple> {
        match org.parent_id {
            Some(parent) if org.status == "active" => [Tuple::new(
                self.organization(parent),
                "parent",
                self.organization(id),
            )]
            .into(),
            _ => BTreeSet::new(),
        }
    }

    /// A user's global roles, by name.
    pub fn role_tuples(&self, user_id: Uuid, names: &[String]) -> BTreeSet<Tuple> {
        let user = self.user(user_id);
        names
            .iter()
            .filter_map(|name| match self.role(name) {
                Some(object) => Some(Tuple::new(user.clone(), "assignee", object)),
                None => {
                    tracing::warn!(
                        "openfga mirror: a role name is not a valid object id; left out"
                    );
                    None
                }
            })
            .collect()
    }

    /// The user id of `<user type>:<uuid>`.
    fn user_id(&self, reference: &str) -> Option<Uuid> {
        let (kind, id) = reference.split_once(':')?;
        (kind == self.types.user)
            .then(|| Uuid::parse_str(id).ok())
            .flatten()
    }

    /// The dirty key a stored tuple belongs to, when it is one Lullaby owns.
    pub fn key_of(&self, t: &Tuple) -> Option<DirtyKey> {
        let (kind, id) = t.object.split_once(':')?;
        let relation = t.relation.as_str();
        if kind == self.types.organization {
            let organization_id = Uuid::parse_str(id).ok()?;
            if MEMBER_RELATIONS.contains(&relation) {
                let user_id = self.user_id(&t.user)?;
                return Some(DirtyKey::Membership {
                    organization_id,
                    user_id,
                });
            }
            if ORG_LINKS.contains(&relation) && type_of(&t.user) == self.types.organization {
                return Some(DirtyKey::Organization { organization_id });
            }
            return None;
        }
        if kind == self.types.role && ROLE_RELATIONS.contains(&relation) {
            let user_id = self.user_id(&t.user)?;
            return Some(DirtyKey::GlobalRoles { user_id });
        }
        None
    }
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

/// What bringing one key in line deletes from and writes to the store.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Changes {
    deletes: Vec<Tuple>,
    writes: Vec<Tuple>,
}

impl Changes {
    fn counts(&self) -> (usize, usize) {
        (self.deletes.len(), self.writes.len())
    }

    fn is_empty(&self) -> bool {
        self.deletes.is_empty() && self.writes.is_empty()
    }
}

/// The (object type, relation, user type) triples the authorization model accepts directly.
type Schema = BTreeSet<(String, String, String)>;

/// The OpenFGA calls the mirror makes.
#[derive(Clone)]
pub struct FgaWriter {
    http: reqwest::Client,
    api_url: String,
    store_id: String,
    model_id: String,
    /// Bearer token; empty sends none.
    token: String,
    apply_reconcile: bool,
    mapping: Mapping,
    /// The model's direct relations, read once from the store.
    schema: Arc<tokio::sync::OnceCell<Schema>>,
    /// A read-only client refuses every write.
    read_only: bool,
}

impl FgaWriter {
    /// A client that writes (the settings must have `write` on for the worker to use it).
    pub fn new(settings: &OpenFgaSettings) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            api_url: settings.api_url.clone(),
            store_id: settings.store_id.clone(),
            model_id: settings.model_id.clone(),
            token: settings.token.clone(),
            apply_reconcile: settings.reconcile_apply,
            mapping: Mapping::new(settings.types.clone()),
            schema: Arc::new(tokio::sync::OnceCell::new()),
            read_only: false,
        }
    }

    /// A client that only reads: `write` fails, and a reconcile through it never applies.
    pub fn read_only(settings: &OpenFgaSettings) -> Self {
        Self {
            read_only: true,
            ..Self::new(settings)
        }
    }

    /// Whether this client's reconcile queues the keys it finds drifted.
    pub fn applies_reconcile(&self) -> bool {
        self.apply_reconcile && !self.read_only
    }

    fn authed(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.token.is_empty() {
            request
        } else {
            request.bearer_auth(&self.token)
        }
    }

    /// The relations the configured model lets a tuple name directly.
    async fn schema(&self) -> Result<&Schema, String> {
        self.schema
            .get_or_try_init(|| async {
                let route = format!("authorization-models/{}", self.model_id);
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
        format!("{}/stores/{}/{route}", self.api_url, self.store_id)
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

    /// Tuples matching `key` (`object`, and `user` when given), every page; no key reads the
    /// whole store. An object of the form `type:` with a user reads that user's tuples on every
    /// object of the type.
    async fn read_matching(&self, key: Option<Value>) -> Result<Vec<Tuple>, String> {
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let mut body = json!({"page_size": 100});
            if let Some(key) = &key {
                body["tuple_key"] = key.clone();
            }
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

    async fn read(&self, object: &str, user: Option<&str>) -> Result<Vec<Tuple>, String> {
        let mut key = json!({"object": object});
        if let Some(user) = user {
            key["user"] = json!(user);
        }
        self.read_matching(Some(key)).await
    }

    /// Every tuple in the store (the reconcile's view of what OpenFGA holds).
    async fn read_all(&self) -> Result<Vec<Tuple>, String> {
        self.read_matching(None).await
    }

    /// Deletes then writes, in one atomic request; nothing to do is no request.
    async fn write(&self, deletes: &[Tuple], writes: &[Tuple]) -> Result<(), String> {
        if deletes.is_empty() && writes.is_empty() {
            return Ok(());
        }
        if self.read_only {
            return Err("OpenFGA write refused: read-only client".to_string());
        }
        let mut body = json!({"authorization_model_id": self.model_id});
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
        // A relation the model does not define would fail the whole write, every retry; it is
        // left out until a model that has it is deployed (a model without `parent`, say).
        let schema = self.schema().await?;
        let (desired, unknown): (BTreeSet<Tuple>, BTreeSet<Tuple>) =
            desired.into_iter().partition(|t| model_allows(schema, t));
        for t in &unknown {
            tracing::warn!(
                relation = %t.relation,
                object_type = type_of(&t.object),
                "openfga mirror: the model has no such relation; tuple left out"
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
/// (`organization#owner`, `role#assignee`).
fn relation_label(t: &Tuple) -> String {
    format!("{}#{}", type_of(&t.object), t.relation)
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
        // The capped detail keeps keys that would delete before keys that would only write: a
        // delete is what applying could take away, so it must never be crowded out by writes.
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

/// Reconcile: compare every key the tables know and every key OpenFGA holds under a relation
/// Lullaby owns with what the tables say. With `apply`, queue the keys that differ; the worker
/// converges them, which repairs missing and stale tuples and removes leftovers for
/// organizations or people the tables no longer have. Without it, only report: nothing is
/// queued or written, and every key is compared, queued or not. When applying, keys already
/// queued are skipped: their change is on its way and is not drift. A read-only client never
/// applies.
pub async fn reconcile(
    storage: &Storage,
    fga: &FgaWriter,
    apply: bool,
) -> Result<ReconcileOutcome, String> {
    let apply = apply && !fga.read_only;
    let store = storage.authz_outbox();
    let db = |e: lullaby_common::Error| e.to_string();
    let mut keys: BTreeSet<KeyOrd> = store
        .all_keys_from_tables()
        .await
        .map_err(db)?
        .into_iter()
        .map(KeyOrd)
        .collect();
    keys.extend(
        fga.read_all()
            .await?
            .iter()
            .filter_map(|t| fga.mapping.key_of(t))
            .map(KeyOrd),
    );
    // Applying skips keys already queued: their change is on its way. A report compares every
    // key, queued or not, because it answers "what would applying change": a queued change is
    // part of that answer, and right after the mirror is switched on nearly every key is queued.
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
            tracing::warn!(key = ?key, deleted, written, apply, "openfga reconcile: drift");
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
            "openfga reconcile: done"
        ),
        Some(e) => tracing::warn!(trigger, mode, error = %e, "openfga reconcile failed"),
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
            tracing::error!(error = %e, "openfga reconcile: could not record the run");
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
    let db = |e: lullaby_common::Error| e.to_string();
    let map = &fga.mapping;
    match key {
        DirtyKey::Membership {
            organization_id,
            user_id,
        } => {
            let state = store
                .membership_state(organization_id, user_id)
                .await
                .map_err(db)?;
            let desired = map.membership_tuples(organization_id, user_id, state.as_ref());
            let current = fga
                .read(&map.organization(organization_id), Some(&map.user(user_id)))
                .await?;
            fga.converge(current, MEMBER_RELATIONS, desired, write)
                .await
        }
        DirtyKey::Organization { organization_id } => {
            let org = store.org_state(organization_id).await.map_err(db)?;
            let desired = org
                .as_ref()
                .map(|o| map.org_links(organization_id, o))
                .unwrap_or_default();
            let current: Vec<Tuple> = fga
                .read(&map.organization(organization_id), None)
                .await?
                .into_iter()
                .filter(|t| type_of(&t.user) == map.types.organization)
                .collect();
            fga.converge(current, ORG_LINKS, desired, write).await
        }
        DirtyKey::GlobalRoles { user_id } => {
            let names = store.global_role_names(user_id).await.map_err(db)?;
            let desired = map.role_tuples(user_id, &names);
            // `role:` with a user reads that user's tuples on every role.
            let current = fga
                .read(&format!("{}:", map.types.role), Some(&map.user(user_id)))
                .await?;
            fga.converge(current, ROLE_RELATIONS, desired, write).await
        }
    }
}

/// Work one claimed row: apply it, or schedule a retry, or give up after the last delay.
pub async fn process(storage: &Storage, fga: &FgaWriter, row: &OutboxRow) {
    let store = storage.authz_outbox();
    match apply_key(storage, fga, row.key).await {
        Ok((deleted, written)) => {
            if let Err(e) = store.mark_applied(row.id).await {
                tracing::error!(id = row.id, error = %e, "openfga mirror: could not mark applied");
            }
            if deleted + written > 0 {
                tracing::info!(id = row.id, key = ?row.key, deleted, written, "openfga mirror: store updated");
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
            tracing::warn!(id = row.id, key = ?row.key, attempt, error = %error, "openfga mirror: attempt failed");
            if let Err(e) = outcome {
                tracing::error!(id = row.id, error = %e, "openfga mirror: could not record the failure");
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
                Err(e) => tracing::warn!(error = %e, "openfga mirror: claim failed"),
            }
            if std::time::Instant::now() >= next_reconcile {
                next_reconcile = std::time::Instant::now() + Duration::from_secs(24 * 3600);
                run_reconcile(&storage, &fga, "scheduled", apply).await;
            }
            if last_purge.elapsed() > Duration::from_secs(3600) {
                last_purge = std::time::Instant::now();
                let cutoff = chrono::Utc::now() - chrono::Duration::days(7);
                if let Err(e) = storage.authz_outbox().purge_applied(cutoff).await {
                    tracing::warn!(error = %e, "openfga mirror: purge failed");
                }
                let runs_cutoff = chrono::Utc::now() - chrono::Duration::days(90);
                if let Err(e) = storage
                    .authz_outbox()
                    .purge_reconcile_runs(runs_cutoff)
                    .await
                {
                    tracing::warn!(error = %e, "openfga reconcile runs: purge failed");
                }
            }
        }
    });
}

#[cfg(test)]
#[path = "authz_sync_tests.rs"]
mod tests;
