//! DB-backed tests for migration 027 and the audit v2 store: `record_event` and its hash
//! chain, `verify_chain`, legacy `record_audit` rows, `list_events` pagination and filters,
//! and the SQL backfill mapping against `AuditAction::key`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise every test is a no-op.
//!
//! The chain is one global sequence, so these tests run one at a time (`SERIAL`) and never
//! delete rows: a deleted row would break the chain for every later verification. Tests that
//! tamper with a row restore it before they finish, and every verification starts at the
//! test's own start time.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditResult, AuditTarget};
use lullaby_common::{AuditAction, AuditLog, Error};
use lullaby_storage::audit::{
    action_to_str, decode_feed_cursor, encode_feed_cursor, AuditEventFilter, ChainReport,
    EventsAfterFilter, MAX_EXPORT,
};
use lullaby_storage::Storage;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn connect(url: &str) -> (Storage, PgPool) {
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    // The raw SQL of these tests tampers with recent audit rows; the trigger of migration 106 lets a
    // maintenance-mode connection do that. `storage` has its own pool and stays guarded.
    let pool = support::audit_maintenance_pool(url, 4).await;
    (storage, pool)
}

/// A window start just before the test's first write.
fn start() -> DateTime<Utc> {
    Utc::now() - Duration::milliseconds(5)
}

async fn assert_chain_ok(storage: &Storage, from: DateTime<Utc>) -> ChainReport {
    let report = storage
        .audit()
        .verify_chain(Some(from), None)
        .await
        .unwrap();
    assert!(report.ok, "chain should verify: {report:?}");
    report
}

#[derive(sqlx::FromRow)]
struct Hashes {
    prev_hash: Option<Vec<u8>>,
    hash: Option<Vec<u8>>,
}

async fn hashes(pool: &PgPool, id: Uuid) -> Hashes {
    sqlx::query_as("SELECT prev_hash, hash FROM audit_logs WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn event(k: &str, actor: &str) -> AuditEvent {
    AuditEvent::new(k)
        .actor(AuditActor::new(
            lullaby_common::audit::AuditActorType::User,
            actor,
        ))
        .target(AuditTarget::new("user", Uuid::new_v4()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_event_chains_each_row_to_the_one_before() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    let actor = Uuid::new_v4().to_string();

    let a = event(key::USER_SUSPENDED, &actor)
        .org(Uuid::new_v4())
        .context_from(Some("10.1.1.1"), Some("test-agent"), Some("req-a"))
        .metadata(json!({"reason": "test", "nested": {"b": 1, "a": [1, 2]}}));
    let b = event(key::USER_REACTIVATED, &actor).error("nope");
    audit.record_event(&a).await.unwrap();
    audit.record_event(&b).await.unwrap();

    let ha = hashes(&pool, a.id).await;
    let hb = hashes(&pool, b.id).await;
    let (ha_hash, hb_hash) = (ha.hash.unwrap(), hb.hash.unwrap());
    assert_eq!(ha_hash.len(), 32);
    assert_eq!(hb.prev_hash.as_deref(), Some(ha_hash.as_slice()));
    assert_ne!(ha_hash, hb_hash);

    let report = assert_chain_ok(&storage, from).await;
    assert!(report.checked >= 2);
    assert_eq!(report.head_matches, Some(true));
    assert_eq!(report.last_hash.as_deref().map(str::len), Some(64));

    // Stored shape.
    let page = audit
        .list_events(&AuditEventFilter {
            actor_id: Some(actor.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.events.len(), 2);
    let stored_b = &page.events[0]; // newest first
    assert_eq!(stored_b.id, b.id);
    assert_eq!(stored_b.result.as_deref(), Some("error"));
    assert_eq!(stored_b.action, "v2_event");
    let stored_a = &page.events[1];
    assert_eq!(stored_a.context.ip.as_deref(), Some("10.1.1.1"));
    assert_eq!(stored_a.context.request_id.as_deref(), Some("req-a"));
    assert_eq!(stored_a.organization_id, a.organization_id);
    assert_eq!(stored_a.targets.len(), 1);
    assert_eq!(stored_a.hash.as_deref().map(str::len), Some(64));
    assert_eq!(
        stored_a.metadata.as_ref().unwrap()["nested"]["a"],
        json!([1, 2])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hash_depends_on_the_previous_hash_and_on_every_field() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    let actor = Uuid::new_v4().to_string();
    let a = event(key::USER_CREATED, &actor);
    let b = event(key::USER_DELETED, &actor);
    audit.record_event(&a).await.unwrap();
    audit.record_event(&b).await.unwrap();
    assert_chain_ok(&storage, from).await;

    // Same row, different previous hash: the stored hash no longer matches.
    let original = hashes(&pool, b.id).await.prev_hash.unwrap();
    sqlx::query("UPDATE audit_logs SET prev_hash = $1 WHERE id = $2")
        .bind(vec![7u8; 32])
        .bind(b.id)
        .execute(&pool)
        .await
        .unwrap();
    let report = storage
        .audit()
        .verify_chain(Some(from), None)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_logs SET prev_hash = $1 WHERE id = $2")
        .bind(&original)
        .bind(b.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!report.ok);
    let brk = report.first_break.unwrap();
    assert_eq!((brk.id, brk.reason.as_str()), (b.id, "hash_mismatch"));
    assert_chain_ok(&storage, from).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_chain_detects_a_tampered_row_and_a_deleted_row() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    let actor = Uuid::new_v4().to_string();
    let events: Vec<AuditEvent> = (0..4)
        .map(|_| event(key::USER_PROFILE_UPDATED, &actor))
        .collect();
    for e in &events {
        audit.record_event(e).await.unwrap();
    }
    assert_chain_ok(&storage, from).await;

    // 1. Content edit: every hashed column counts.
    for (column, value) in [
        ("details", "edited"),
        ("ip_address", "6.6.6.6"),
        ("key", "User.Deleted"),
        ("result", "error"),
    ] {
        let target = events[1].id;
        let before: (Option<String>,) = sqlx::query_as(&format!(
            "SELECT {column}::text FROM audit_logs WHERE id = $1"
        ))
        .bind(target)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(&format!(
            "UPDATE audit_logs SET {column} = $1 WHERE id = $2"
        ))
        .bind(value)
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
        let report = storage
            .audit()
            .verify_chain(Some(from), None)
            .await
            .unwrap();
        sqlx::query(&format!(
            "UPDATE audit_logs SET {column} = $1 WHERE id = $2"
        ))
        .bind(&before.0)
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
        assert!(!report.ok, "{column} edit must be detected");
        let brk = report.first_break.unwrap();
        assert_eq!(
            (brk.id, brk.reason.as_str()),
            (target, "hash_mismatch"),
            "{column}"
        );
    }
    assert_chain_ok(&storage, from).await;

    // 2. Deleted row in the middle: the next row no longer links to its predecessor.
    let victim = events[2].id;
    let saved: (serde_json::Value,) =
        sqlx::query_as("SELECT to_jsonb(a) FROM audit_logs a WHERE a.id = $1")
            .bind(victim)
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(victim)
        .execute(&pool)
        .await
        .unwrap();
    let report = storage
        .audit()
        .verify_chain(Some(from), None)
        .await
        .unwrap();
    sqlx::query("INSERT INTO audit_logs SELECT * FROM jsonb_populate_record(NULL::audit_logs, $1)")
        .bind(&saved.0)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!report.ok);
    let brk = report.first_break.unwrap();
    assert_eq!(
        (brk.id, brk.reason.as_str()),
        (events[3].id, "chain_broken")
    );
    assert_chain_ok(&storage, from).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_chain_detects_a_deleted_tail() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    let actor = Uuid::new_v4().to_string();
    let first = event(key::USER_CREATED, &actor);
    let last = event(key::USER_DELETED, &actor);
    audit.record_event(&first).await.unwrap();
    audit.record_event(&last).await.unwrap();

    let saved: (serde_json::Value,) =
        sqlx::query_as("SELECT to_jsonb(a) FROM audit_logs a WHERE a.id = $1")
            .bind(last.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(last.id)
        .execute(&pool)
        .await
        .unwrap();
    let report = storage
        .audit()
        .verify_chain(Some(from), None)
        .await
        .unwrap();
    sqlx::query("INSERT INTO audit_logs SELECT * FROM jsonb_populate_record(NULL::audit_logs, $1)")
        .bind(&saved.0)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!report.ok);
    assert_eq!(report.head_matches, Some(false));
    assert_eq!(report.first_break.unwrap().reason, "head_mismatch");
    assert_chain_ok(&storage, from).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_record_audit_rows_are_keyed_and_chained() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    let user = Uuid::new_v4();

    let ok = AuditLog::new(user, AuditAction::PasswordChanged)
        .with_request_info("203.0.113.9", "legacy-agent")
        .with_details("changed");
    let failed = AuditLog::new(user, AuditAction::OtpFailed);
    let admin = AuditLog::new(user, AuditAction::RoleChanged);
    for log in [&ok, &failed, &admin] {
        audit.record_audit(log).await.unwrap();
    }

    #[derive(sqlx::FromRow)]
    struct Row {
        key: Option<String>,
        actor: Option<serde_json::Value>,
        context: Option<serde_json::Value>,
        result: Option<String>,
        action: String,
        hash: Option<Vec<u8>>,
        ip_address: String,
        details: Option<String>,
    }
    let fetch = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, Row>(
                "SELECT key, actor, context, result, action, hash, ip_address, details \
                 FROM audit_logs WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let r = fetch(ok.id).await;
    assert_eq!(r.key.as_deref(), Some("User.Password.Updated"));
    assert_eq!(r.action, "password_changed");
    assert_eq!(
        r.actor.unwrap(),
        json!({"type": "user", "id": user.to_string()})
    );
    assert_eq!(
        r.context.unwrap(),
        json!({"ip": "203.0.113.9", "user_agent": "legacy-agent"})
    );
    assert_eq!(
        (r.ip_address.as_str(), r.details.as_deref()),
        ("203.0.113.9", Some("changed"))
    );
    assert_eq!(r.result, None);
    assert!(r.hash.is_some());

    let r = fetch(failed.id).await;
    assert_eq!(
        r.key.as_deref(),
        Some("Interaction.SignIn.Verification.PhoneVerificationCode.Submit")
    );
    assert_eq!(r.result.as_deref(), Some("error"));
    assert_eq!(r.context, None, "no request info, no context");

    let r = fetch(admin.id).await;
    assert_eq!(r.actor.unwrap()["type"], "admin");

    // The legacy readers still see them in the old shape.
    let logs = audit.get_user_audit_logs(user, 10).await.unwrap();
    assert_eq!(logs.len(), 3);
    assert!(logs.iter().any(|l| l.action == AuditAction::OtpFailed));
    assert_chain_ok(&storage, from).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_only_events_do_not_appear_in_the_legacy_readers() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let audit = storage.audit();
    let user = Uuid::new_v4();
    let hidden = AuditEvent::new("Test.Legacy.Hidden").user_id(user);
    audit.record_event(&hidden).await.unwrap();
    audit
        .record_audit(&AuditLog::new(user, AuditAction::Login))
        .await
        .unwrap();
    let logs = audit.get_user_audit_logs(user, 10).await.unwrap();
    assert_eq!(logs.len(), 1);
    assert!(audit
        .list(10_000)
        .await
        .unwrap()
        .iter()
        .all(|l| l.id != hidden.id));
    // list_events sees both.
    let page = audit
        .list_events(&AuditEventFilter {
            key_prefix: Some("Test.Legacy.".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(page
        .events
        .iter()
        .any(|e| e.key == "Test.Legacy.Hidden" && e.user_id == user));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_stay_on_one_chain() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let storage = Arc::new(storage);
    let from = start();
    let actor = Uuid::new_v4().to_string();
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let storage = Arc::clone(&storage);
        let e = event(key::SESSION_REVOKED, &actor);
        tasks.push(tokio::spawn(async move {
            storage.audit().record_event(&e).await
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    let report = assert_chain_ok(&storage, from).await;
    assert!(report.checked >= 24);
    let page = storage
        .audit()
        .list_events(&AuditEventFilter {
            actor_id: Some(actor),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.events.len(), 24);
    // Timestamps are strictly increasing in chain order (newest first here).
    assert!(page
        .events
        .windows(2)
        .all(|w| w[0].timestamp > w[1].timestamp));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_event_rejects_a_malformed_key() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    for bad in ["", "user.suspended", "Single", "Has Space.X", "A..B"] {
        let err = storage.audit().record_event(&AuditEvent::new(bad)).await;
        assert!(matches!(err, Err(Error::Validation(_))), "{bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_events_paginates_and_filters() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let audit = storage.audit();
    let actor = Uuid::new_v4().to_string();
    let other_actor = Uuid::new_v4().to_string();
    let org = Uuid::new_v4();
    let other_org = Uuid::new_v4();
    let target = Uuid::new_v4();

    let mut ids = Vec::new();
    let keys = [
        "Test.Page.One",
        "Test.Page.Two",
        "Test.Other.Three",
        "Test.Page.Four",
        "Test.Other.Five",
    ];
    for (i, k) in keys.iter().enumerate() {
        let mut e = AuditEvent::new(*k)
            .actor(AuditActor::user(Uuid::parse_str(&actor).unwrap()))
            .org(if i % 2 == 0 { org } else { other_org });
        if i == 3 {
            e = e.target(AuditTarget::new("user", target));
        }
        audit.record_event(&e).await.unwrap();
        ids.push(e.id);
    }
    audit
        .record_event(&AuditEvent::new("Test.Page.Six").actor(AuditActor::system(&other_actor)))
        .await
        .unwrap();

    let base = AuditEventFilter {
        actor_id: Some(actor.clone()),
        ..Default::default()
    };

    // Keyset pagination, newest first, no overlap, cursor ends with None.
    let mut seen: Vec<Uuid> = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let page = audit
            .list_events(&AuditEventFilter {
                cursor: cursor.clone(),
                limit: 2,
                ..base.clone()
            })
            .await
            .unwrap();
        pages += 1;
        assert!(page.events.len() <= 2);
        seen.extend(page.events.iter().map(|e| e.id));
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
        assert!(pages < 10, "pagination must terminate");
    }
    assert_eq!(pages, 3);
    let mut expected = ids.clone();
    expected.reverse();
    assert_eq!(seen, expected);

    // Exactly one page when everything fits: no cursor.
    let all = audit
        .list_events(&AuditEventFilter {
            limit: 5,
            ..base.clone()
        })
        .await
        .unwrap();
    assert_eq!(all.events.len(), 5);
    assert!(all.next_cursor.is_none());

    // Filters.
    let count = |f: AuditEventFilter| {
        let audit = storage.audit();
        async move { audit.list_events(&f).await.unwrap().events }
    };
    let by_prefix = count(AuditEventFilter {
        key_prefix: Some("Test.Page.".into()),
        ..base.clone()
    })
    .await;
    assert_eq!(by_prefix.len(), 3);
    assert!(by_prefix.iter().all(|e| e.key.starts_with("Test.Page.")));
    let by_org = count(AuditEventFilter {
        organization_id: Some(org),
        ..base.clone()
    })
    .await;
    assert_eq!(by_org.len(), 3);
    assert!(by_org.iter().all(|e| e.organization_id == Some(org)));
    let by_target = count(AuditEventFilter {
        target_id: Some(target.to_string()),
        ..Default::default()
    })
    .await;
    assert_eq!(by_target.len(), 1);
    assert_eq!(by_target[0].id, ids[3]);
    let by_other_actor = count(AuditEventFilter {
        actor_id: Some(other_actor.clone()),
        ..Default::default()
    })
    .await;
    assert_eq!(by_other_actor.len(), 1);
    assert_eq!(by_other_actor[0].actor.as_ref().unwrap().id, other_actor);

    // since is inclusive, until is exclusive.
    let third = all
        .events
        .iter()
        .find(|e| e.id == ids[2])
        .unwrap()
        .timestamp;
    let since = count(AuditEventFilter {
        since: Some(third),
        ..base.clone()
    })
    .await;
    assert_eq!(since.len(), 3);
    let until = count(AuditEventFilter {
        until: Some(third),
        ..base.clone()
    })
    .await;
    assert_eq!(until.len(), 2);

    // Export: same filter, same order, bounded.
    let exported = audit.export_events(&base).await.unwrap();
    assert_eq!(exported.iter().map(|e| e.id).collect::<Vec<_>>(), expected);
    let capped = audit
        .export_events(&AuditEventFilter {
            limit: usize::MAX,
            ..base.clone()
        })
        .await
        .unwrap();
    assert!(capped.len() <= MAX_EXPORT);

    // Bad input is a validation error, not a query.
    for bad_prefix in ["org%", "Test.Pa_ge", "", "Test'--"] {
        let r = audit
            .list_events(&AuditEventFilter {
                key_prefix: Some(bad_prefix.into()),
                ..Default::default()
            })
            .await;
        assert!(matches!(r, Err(Error::Validation(_))), "{bad_prefix:?}");
    }
    let r = audit
        .list_events(&AuditEventFilter {
            cursor: Some("garbage".into()),
            ..Default::default()
        })
        .await;
    assert!(matches!(r, Err(Error::Validation(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn organization_filter_never_leaks_another_organizations_events() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let audit = storage.audit();
    let (org_a, org_b) = (Uuid::new_v4(), Uuid::new_v4());
    let ea = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED).org(org_a);
    let eb = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
        .org(org_b)
        .result(AuditResult::Success);
    let none = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED);
    for e in [&ea, &eb, &none] {
        audit.record_event(e).await.unwrap();
    }
    for (org, id) in [(org_a, ea.id), (org_b, eb.id)] {
        let page = audit
            .list_events(&AuditEventFilter {
                organization_id: Some(org),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            page.events.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![id]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_backfill_maps_every_action_like_the_rust_table() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (_storage, pool) = connect(&url).await;

    // Rows as a pre-025 binary wrote them: key and the rest NULL.
    let user = Uuid::new_v4();
    let mut rows: Vec<(Uuid, String)> = Vec::new();
    for action in AuditAction::ALL {
        rows.push((Uuid::new_v4(), action_to_str(*action).to_string()));
    }
    rows.push((Uuid::new_v4(), "retired_action".to_string()));
    for (id, action) in &rows {
        sqlx::query(
            "INSERT INTO audit_logs (id, user_id, action, ip_address, user_agent, details) \
             VALUES ($1, $2, $3, '192.0.2.1', '', NULL)",
        )
        .bind(id)
        .bind(user)
        .bind(action)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Re-run the migration (it is idempotent); its UPDATE only touches rows with key NULL.
    sqlx::raw_sql(include_str!("../../../migrations/027_audit_log_v2.sql"))
        .execute(&pool)
        .await
        .unwrap();

    #[derive(sqlx::FromRow)]
    struct Row {
        key: Option<String>,
        result: Option<String>,
        actor: Option<serde_json::Value>,
        context: Option<serde_json::Value>,
        hash: Option<Vec<u8>>,
    }
    for ((id, action), expected) in rows
        .iter()
        .zip(AuditAction::ALL.iter().map(Some).chain([None]))
    {
        let r: Row = sqlx::query_as(
            "SELECT key, result, actor, context, hash FROM audit_logs WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        match expected {
            Some(a) => {
                assert_eq!(r.key.as_deref(), Some(a.key()), "{action}");
                assert_eq!(
                    r.result.as_deref(),
                    a.default_result().map(|x| x.as_str()),
                    "{action}"
                );
                assert_eq!(
                    r.actor.as_ref().unwrap()["type"],
                    a.actor_type().as_str(),
                    "{action}"
                );
            }
            None => assert_eq!(r.key.as_deref(), Some("Legacy.retired_action")),
        }
        assert_eq!(r.actor.as_ref().unwrap()["id"], user.to_string());
        assert_eq!(r.context.unwrap(), json!({"ip": "192.0.2.1"}));
        assert!(r.hash.is_none(), "backfilled rows predate the chain");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unchained_legacy_rows_are_counted_not_failed() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    // A row inserted the pre-025 way, between two chained rows.
    audit
        .record_event(&AuditEvent::new(key::USER_CREATED))
        .await
        .unwrap();
    // The timestamp is bound from this machine's clock, like the chained rows around it and the
    // window start: the column default is the database server's `NOW()`, which can sit seconds
    // behind this machine and put the row before the window.
    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, timestamp) VALUES ($1, $2, 'login', $3)",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(Utc::now())
    .execute(&pool)
    .await
    .unwrap();
    audit
        .record_event(&AuditEvent::new(key::USER_DELETED))
        .await
        .unwrap();
    let report = assert_chain_ok(&storage, from).await;
    assert!(report.unchained >= 1);
}

/// W9.1: a settings write is stored with `metadata.type = "configuration"` (inside the hashed
/// row, so the chain still verifies), the filter returns it and not other events, a row written
/// before the stamp is found by its key, and an unknown type is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configuration_events_are_stamped_and_filterable() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let from = start();
    let audit = storage.audit();
    let actor = Uuid::new_v4().to_string();

    let with_metadata = AuditEvent::new(key::WEBHOOK_UPDATED)
        .actor(AuditActor::admin(Uuid::parse_str(&actor).unwrap()))
        .metadata(json!({ "changed": ["url"] }));
    let without = AuditEvent::new(key::RETENTION_UPDATED)
        .actor(AuditActor::admin(Uuid::parse_str(&actor).unwrap()));
    let other = AuditEvent::new(key::ADMIN_USER_VIEWED)
        .actor(AuditActor::admin(Uuid::parse_str(&actor).unwrap()))
        .metadata(json!({ "view": "detail" }));
    for e in [&with_metadata, &without, &other] {
        audit.record_event(e).await.unwrap();
    }
    // A row from before the stamp: a configuration key, no `type`, no hash.
    let old = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, key, actor, timestamp) \
         VALUES ($1, $2, 'v2_event', $3, $4, $5)",
    )
    .bind(old)
    .bind(Uuid::new_v4())
    .bind(key::WEBHOOK_CREATED)
    .bind(json!({ "type": "admin", "id": actor }))
    .bind(Utc::now())
    .execute(&pool)
    .await
    .unwrap();

    let by_type = |event_type: &str| AuditEventFilter {
        actor_id: Some(actor.clone()),
        event_type: Some(event_type.to_string()),
        ..Default::default()
    };
    let page = audit.list_events(&by_type("configuration")).await.unwrap();
    let mut ids: Vec<Uuid> = page.events.iter().map(|e| e.id).collect();
    ids.sort();
    let mut expected = vec![with_metadata.id, without.id, old];
    expected.sort();
    assert_eq!(ids, expected, "configuration events only, the old row too");
    for e in &page.events {
        if e.id == old {
            assert!(e.metadata.is_none(), "an old row is not rewritten");
        } else {
            assert_eq!(e.metadata.as_ref().unwrap()["type"], "configuration");
        }
    }
    let stamped = page
        .events
        .iter()
        .find(|e| e.id == with_metadata.id)
        .unwrap();
    assert_eq!(
        stamped.metadata.as_ref().unwrap()["changed"],
        json!(["url"])
    );
    let viewed = audit
        .list_events(&AuditEventFilter {
            actor_id: Some(actor.clone()),
            key_prefix: Some("Admin.User.Viewed".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(viewed.events.len(), 1);
    assert!(viewed.events[0]
        .metadata
        .as_ref()
        .unwrap()
        .get("type")
        .is_none());

    assert!(matches!(
        audit.list_events(&by_type("anything")).await,
        Err(Error::Validation(_))
    ));
    // The stamp is part of the hashed row: the chain still verifies.
    assert_chain_ok(&storage, from).await;
}

// ── Events feed (Wave 4, E1): events_after ────────────────────────────

/// A key no other test (or run) writes, so a feed filtered on it sees only this test's rows.
fn feed_key(tag: &str) -> String {
    format!("Test.Feed{tag}{}", Uuid::new_v4().simple())
}

fn feed(keys: &[&str]) -> EventsAfterFilter {
    EventsAfterFilter {
        keys: keys.iter().map(|k| k.to_string()).collect(),
        ..Default::default()
    }
}

/// A time with the microsecond precision a cursor carries.
fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

async fn write(audit: &lullaby_storage::AuditStore, k: &str, n: usize) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for _ in 0..n {
        let e = AuditEvent::new(k).actor(AuditActor::system("feed-test"));
        audit.record_event(&e).await.unwrap();
        ids.push(e.id);
    }
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cursor_pages_without_skip_or_repeat() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let audit = storage.audit();
    let k = feed_key("Paging");
    let from = micros(start());
    let written = write(&audit, &k, 7).await;

    let mut seen: Vec<Uuid> = Vec::new();
    let mut filter = EventsAfterFilter {
        range_start: Some(from),
        ..feed(&[&k])
    };
    let mut sizes = Vec::new();
    loop {
        let page = audit.events_after(&filter, 3).await.unwrap();
        sizes.push(page.events.len());
        seen.extend(page.events.iter().map(|e| e.id));
        // Always present, and always a position this module can read back.
        assert!(decode_feed_cursor(&page.next_cursor).is_some());
        filter.range_start = None;
        filter.cursor = Some(page.next_cursor);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(sizes, vec![3, 3, 1]);
    assert_eq!(seen, written, "every event once, oldest first");

    // Nothing new: an empty page that keeps the position.
    let again = audit.events_after(&filter, 3).await.unwrap();
    assert!(again.events.is_empty() && !again.has_more);
    assert_eq!(Some(again.next_cursor.clone()), filter.cursor);

    // Two more events: exactly those two, none repeated.
    let more = write(&audit, &k, 2).await;
    let page = audit.events_after(&filter, 3).await.unwrap();
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), more);
    assert!(!page.has_more);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interleaved_writers_never_skipped() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let storage = Arc::new(storage);
    let k = feed_key("Interleave");
    let from = micros(start());

    // Four writers commit concurrently while a poller reads between their commits.
    let mut writers = Vec::new();
    for _ in 0..4 {
        let storage = Arc::clone(&storage);
        let k = k.clone();
        writers.push(tokio::spawn(async move {
            write(&storage.audit(), &k, 15).await
        }));
    }
    let audit = storage.audit();
    let mut filter = EventsAfterFilter {
        range_start: Some(from),
        ..feed(&[&k])
    };
    let mut seen: Vec<Uuid> = Vec::new();
    let mut polls = 0;
    while writers.iter().any(|w| !w.is_finished()) {
        let page = audit.events_after(&filter, 5).await.unwrap();
        seen.extend(page.events.iter().map(|e| e.id));
        filter.range_start = None;
        filter.cursor = Some(page.next_cursor);
        polls += 1;
        tokio::task::yield_now().await;
    }
    let mut written: Vec<Uuid> = Vec::new();
    for w in writers {
        written.extend(w.await.unwrap());
    }
    // Drain what is left.
    loop {
        let page = audit.events_after(&filter, 5).await.unwrap();
        seen.extend(page.events.iter().map(|e| e.id));
        filter.range_start = None;
        filter.cursor = Some(page.next_cursor);
        if page.events.is_empty() && !page.has_more {
            break;
        }
    }
    assert!(polls > 0);
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), seen.len(), "an event was returned twice");
    written.sort();
    assert_eq!(unique, written, "a committed event was skipped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_call_starts_at_oldest_retained_row() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let audit = storage.audit();

    // With nothing to return the call still starts at the oldest row: the position is one
    // window after it, or the chain head when that is not yet behind the head.
    let quiet = feed_key("Quiet");
    let oldest: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT min(timestamp) FROM audit_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    let head: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT last_timestamp FROM audit_chain_head WHERE id = TRUE")
            .fetch_one(&pool)
            .await
            .unwrap();
    let page = audit.events_after(&feed(&[&quiet]), 10).await.unwrap();
    assert!(page.events.is_empty());
    let (oldest, head) = (oldest.expect("a row"), head.expect("a head"));
    let window_end = oldest + Duration::days(1);
    let expected = if window_end <= head {
        encode_feed_cursor(window_end, Uuid::max())
    } else {
        encode_feed_cursor(head, Uuid::max())
    };
    assert_eq!(page.next_cursor, expected);
    assert_eq!(page.has_more, window_end < head);

    // Events written now are reached from a call with no position at all, in order, once.
    let k = feed_key("Oldest");
    let written = write(&audit, &k, 3).await;
    let mut filter = feed(&[&k]);
    let mut seen = Vec::new();
    for _ in 0..2_000 {
        let page = audit.events_after(&filter, 2).await.unwrap();
        seen.extend(page.events.iter().map(|e| e.id));
        filter.cursor = Some(page.next_cursor);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(seen, written);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sparse_filter_cursor_advances() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, pool) = connect(&url).await;
    let audit = storage.audit();
    let k = feed_key("Sparse");
    // A window never starts before the oldest row, so this test plants its own row four days
    // back instead of relying on what other tests left in a shared database.
    let floor = write(&audit, &feed_key("SparseFloor"), 1).await;
    sqlx::query("UPDATE audit_logs SET timestamp = NOW() - INTERVAL '4 days' WHERE id = $1")
        .bind(floor[0])
        .execute(&pool)
        .await
        .unwrap();
    // The first window ends before the one event, which is written now.
    let from = micros(Utc::now() - Duration::hours(60));
    let written = write(&audit, &k, 1).await;

    let mut filter = EventsAfterFilter {
        range_start: Some(from),
        ..feed(&[&k])
    };
    let first = audit.events_after(&filter, 10).await.unwrap();
    assert!(first.events.is_empty());
    assert_eq!(
        first.next_cursor,
        encode_feed_cursor(from + Duration::days(1), Uuid::max()),
        "an empty window moves the cursor to its end"
    );
    assert!(first.has_more);

    filter.range_start = None;
    filter.cursor = Some(first.next_cursor.clone());
    let second = audit.events_after(&filter, 10).await.unwrap();
    assert!(second.events.is_empty());
    assert_eq!(
        second.next_cursor,
        encode_feed_cursor(from + Duration::days(2), Uuid::max())
    );
    assert!(second.has_more);

    // The third window reaches the head: the event, and its position.
    filter.cursor = Some(second.next_cursor);
    let third = audit.events_after(&filter, 10).await.unwrap();
    assert_eq!(third.events.len(), 1);
    assert_eq!(third.events[0].id, written[0]);
    assert!(!third.has_more);
    assert_eq!(
        third.next_cursor,
        encode_feed_cursor(third.events[0].timestamp, written[0])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_result_rows_only_for_fires_on_error_events() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let audit = storage.audit();
    let (quiet, loud, other) = (feed_key("Quiet"), feed_key("Loud"), feed_key("Other"));
    let from = micros(start());
    let mut want = Vec::new();
    for (k, fails) in [
        (&quiet, false),
        (&quiet, true),
        (&loud, false),
        (&loud, true),
    ] {
        let mut e = AuditEvent::new(k.as_str()).actor(AuditActor::system("feed-test"));
        if fails {
            e = e.error("boom");
        }
        audit.record_event(&e).await.unwrap();
        // The error row of the quiet key is the one that must not appear.
        if !(k == &quiet && fails) {
            want.push(e.id);
        }
    }
    // A key not on the list never appears, with either result.
    write(&audit, &other, 1).await;

    let filter = EventsAfterFilter {
        keys: vec![quiet.clone(), loud.clone()],
        error_ok_keys: vec![loud.clone()],
        range_start: Some(from),
        ..Default::default()
    };
    let page = audit.events_after(&filter, 50).await.unwrap();
    assert_eq!(page.events.iter().map(|e| e.id).collect::<Vec<_>>(), want);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn organization_filter_and_input_checks() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let (storage, _pool) = connect(&url).await;
    let audit = storage.audit();
    let k = feed_key("Org");
    let from = micros(start());
    let (org, other_org) = (Uuid::new_v4(), Uuid::new_v4());
    let mine = AuditEvent::new(k.as_str()).org(org);
    let theirs = AuditEvent::new(k.as_str()).org(other_org);
    let none = AuditEvent::new(k.as_str());
    for e in [&mine, &theirs, &none] {
        audit.record_event(e).await.unwrap();
    }
    let page = audit
        .events_after(
            &EventsAfterFilter {
                organization_id: Some(org),
                range_start: Some(from),
                ..feed(&[&k])
            },
            50,
        )
        .await
        .unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].id, mine.id);

    // A cursor that is not ours, both starts, and a key that is not a key are refused.
    for bad in [
        "",
        "garbage",
        // The console's cursor is not a feed cursor.
        "1700000000000000_00000000-0000-0000-0000-000000000000",
        "c1.1.x",
        "c2.1.00000000-0000-0000-0000-000000000000",
        "c1.1.00000000-0000-0000-0000-000000000000.extra",
    ] {
        let err = audit
            .events_after(
                &EventsAfterFilter {
                    cursor: Some(bad.to_string()),
                    ..feed(&[&k])
                },
                10,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{bad}: {err:?}");
    }
    let both = EventsAfterFilter {
        cursor: Some(encode_feed_cursor(from, Uuid::nil())),
        range_start: Some(from),
        ..feed(&[&k])
    };
    assert!(matches!(
        audit.events_after(&both, 10).await,
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        audit.events_after(&feed(&["not a key"]), 10).await,
        Err(Error::Validation(_))
    ));
}
