//! DB-backed tests for the setup-link store (enterprise SSO phase D, D3, migration 084): one
//! active link per organization, the progressive lock with its single-statement counter, the
//! portal sessions, and the table's checks.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use lullaby_common::Organization;
use lullaby_storage::setup_links::{IssueError, IssuedByPower, NewSetupLink, RevokeReason};
use lullaby_storage::Storage;
use tokio::sync::Barrier;
use uuid::Uuid;

struct Env {
    storage: Storage,
    raw: sqlx::PgPool,
}

async fn env() -> Option<Env> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let raw = sqlx::PgPool::connect(&url).await.unwrap();
    Some(Env { storage, raw })
}

async fn org(env: &Env) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Links {tag}"),
        format!("links-{tag}"),
        Uuid::new_v4(),
    );
    env.storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

async fn drop_org(env: &Env, org: &Organization) {
    let _ = env
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}

fn new_link<'a>(org: &Organization, hash: &'a str, days: i32) -> NewSetupLink<'a> {
    NewSetupLink {
        organization_id: org.id,
        token_hash: hash,
        contact_email: "it@vendor.example.invalid",
        intents: vec!["domain".into(), "sso".into()],
        issued_by: Uuid::new_v4(),
        power: IssuedByPower::Owner,
        days,
    }
}

fn hash() -> String {
    format!("h{}", Uuid::new_v4().simple())
}

async fn issue(
    env: &Env,
    org: &Organization,
    days: i32,
) -> lullaby_storage::setup_links::SetupLink {
    let h = hash();
    let mut tx = env.storage.begin().await.unwrap();
    let link = env
        .storage
        .setup_links()
        .issue_in(&mut tx, &new_link(org, &h, days))
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    tx.commit().await.unwrap();
    link
}

async fn active_count(env: &Env, org: &Organization) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM setup_links WHERE organization_id = $1 AND revoked_at IS NULL",
    )
    .bind(org.id)
    .fetch_one(&env.raw)
    .await
    .unwrap()
}

async fn counters(env: &Env, link: Uuid) -> (i32, i32, Option<DateTime<Utc>>) {
    sqlx::query_as("SELECT failed_codes, lock_count, locked_until FROM setup_links WHERE id = $1")
        .bind(link)
        .fetch_one(&env.raw)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_issues_leave_one_active_link() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier, org) = (env.storage.clone(), barrier.clone(), org.clone());
        tasks.push(tokio::spawn(async move {
            let h = hash();
            let mut tx = storage.begin().await.unwrap();
            barrier.wait().await;
            let issued = storage
                .setup_links()
                .issue_in(&mut tx, &new_link(&org, &h, 7))
                .await;
            match issued {
                Ok(_) => {
                    tx.commit().await.unwrap();
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }));
    }
    let mut ok = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(()) => ok += 1,
            // The loser lost the unique index and is told so; nothing else is acceptable.
            Err(IssueError::Conflict) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(ok >= 1, "one issue wins");
    assert_eq!(
        active_count(&env, &org).await,
        1,
        "one active link, never two"
    );
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn issue_revokes_the_previous_with_reason_replaced_even_if_expired() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let old = issue(&env, &org, 7).await;
    // The old link expired two days ago and nobody revoked it.
    sqlx::query(
        "UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', \
         expires_at = NOW() - INTERVAL '2 days' WHERE id = $1",
    )
    .bind(old.id)
    .execute(&env.raw)
    .await
    .unwrap();
    let new = issue(&env, &org, 7).await;
    let (reason, at): (Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT revoked_reason, revoked_at FROM setup_links WHERE id = $1")
            .bind(old.id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("replaced"));
    assert!(at.is_some());
    assert_eq!(active_count(&env, &org).await, 1);
    let active = env
        .storage
        .setup_links()
        .active_for_org(org.id)
        .await
        .unwrap();
    assert_eq!(active.map(|l| l.id), Some(new.id));
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn issue_sets_enterprise_started_at_once() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let read = || async {
        sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
            "SELECT enterprise_started_at FROM organizations WHERE id = $1",
        )
        .bind(org.id)
        .fetch_one(&env.raw)
        .await
        .unwrap()
    };
    assert!(read().await.is_none());
    issue(&env, &org, 7).await;
    let first = read().await.expect("set by the first issue");
    issue(&env, &org, 7).await;
    assert_eq!(
        read().await,
        Some(first),
        "a second issue keeps the first moment"
    );
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn issue_for_a_missing_organization_is_told_so() {
    let Some(env) = env().await else { return };
    let ghost = Organization::new(
        "Ghost".into(),
        format!("ghost-{}", Uuid::new_v4().simple()),
        Uuid::new_v4(),
    );
    let h = hash();
    let mut tx = env.storage.begin().await.unwrap();
    let err = env
        .storage
        .setup_links()
        .issue_in(&mut tx, &new_link(&ghost, &h, 7))
        .await
        .expect_err("no such organization");
    assert!(matches!(err, IssueError::OrganizationNotFound), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_failure_statement_runs_and_assigns_each_column_once() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    // A column assigned twice in one UPDATE is a SQL error; this runs the real statement.
    let outcome = wrong_code(&env.storage, link.id).await;
    assert!(outcome.is_none(), "one wrong code starts no lock");
    assert_eq!(counters(&env, link.id).await, (1, 0, None));
    drop_org(&env, &org).await;
}

async fn ten_wrong_codes(env: &Env, link: Uuid) -> lullaby_storage::setup_links::WrongCode {
    let mut last = None;
    for _ in 0..10 {
        last = wrong_code(&env.storage, link).await;
    }
    last.expect("the tenth locks")
}

/// What the portal does for a wrong code: count the guess, then lock if the guesses are spent.
/// `None`: nothing was locked by this call (not spent yet, or the guess was not admitted).
async fn wrong_code(
    storage: &lullaby_storage::Storage,
    link: Uuid,
) -> Option<lullaby_storage::setup_links::WrongCode> {
    if !storage.setup_links().count_guess(link).await.unwrap() {
        return None;
    }
    storage.setup_links().lock_if_spent(link).await.unwrap()
}

fn hours_from_now(at: DateTime<Utc>) -> f64 {
    (at - Utc::now()).num_seconds() as f64 / 3600.0
}

async fn lock_expires(env: &Env, link: Uuid) {
    sqlx::query("UPDATE setup_links SET locked_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .bind(link)
        .execute(&env.raw)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_wrong_codes_lock_for_an_hour_then_six_then_a_day() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    for (n, hours) in [(1, 1.0), (2, 6.0), (3, 24.0), (4, 24.0)] {
        let tenth = ten_wrong_codes(&env, link.id).await;
        assert!(
            tenth.started_lock,
            "lock {n} starts on the tenth wrong code"
        );
        let until = tenth.locked_until.expect("locked");
        assert!(
            (hours_from_now(until) - hours).abs() < 0.05,
            "lock {n} lasts {hours} hours, not {}",
            hours_from_now(until)
        );
        let (failed, count, _) = counters(&env, link.id).await;
        assert_eq!(
            (failed, count),
            (0, n),
            "the counter restarts with each lock"
        );
        // The link is never revoked by a lock.
        let row = env
            .storage
            .setup_links()
            .get(link.id)
            .await
            .unwrap()
            .unwrap();
        assert!(row.revoked_at.is_none());
        lock_expires(&env, link.id).await;
    }
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_link_does_not_count_a_failure() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    ten_wrong_codes(&env, link.id).await;
    let before = counters(&env, link.id).await;
    let admitted = env
        .storage
        .setup_links()
        .count_guess(link.id)
        .await
        .unwrap();
    assert!(!admitted, "the link is already locked");
    assert!(wrong_code(&env.storage, link.id).await.is_none());
    assert_eq!(counters(&env, link.id).await, before);
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn started_lock_is_true_for_exactly_one_of_two_simultaneous_failures() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    sqlx::query("UPDATE setup_links SET failed_codes = 9 WHERE id = $1")
        .bind(link.id)
        .execute(&env.raw)
        .await
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier, id) = (env.storage.clone(), barrier.clone(), link.id);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            wrong_code(&storage, id).await
        }));
    }
    let mut started = 0;
    for task in tasks {
        if task.await.unwrap().is_some_and(|o| o.started_lock) {
            started += 1;
        }
    }
    assert_eq!(started, 1, "the lock starts, and so alerts, exactly once");
    let (failed, count, until) = counters(&env, link.id).await;
    assert_eq!((failed, count), (0, 1));
    assert!(until.is_some());
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_guesses_are_admitted_ten_at_a_time_before_they_are_checked() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    let barrier = Arc::new(Barrier::new(40));
    let mut tasks = Vec::new();
    for _ in 0..40 {
        let (storage, barrier, id) = (env.storage.clone(), barrier.clone(), link.id);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage.setup_links().count_guess(id).await.unwrap()
        }));
    }
    let mut admitted = 0;
    for task in tasks {
        if task.await.unwrap() {
            admitted += 1;
        }
    }
    assert_eq!(admitted, 10, "the cap holds under parallel guesses");
    // Nothing is locked until a wrong answer settles; then it locks once.
    assert_eq!(counters(&env, link.id).await, (10, 0, None));
    assert!(env
        .storage
        .setup_links()
        .lock_if_spent(link.id)
        .await
        .unwrap()
        .is_some_and(|w| w.started_lock));
    assert!(env
        .storage
        .setup_links()
        .lock_if_spent(link.id)
        .await
        .unwrap()
        .is_none());
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refunded_guess_is_given_back_and_never_below_zero() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    let store = env.storage.setup_links();
    assert!(store.count_guess(link.id).await.unwrap());
    store.refund_guess(link.id).await.unwrap();
    assert_eq!(counters(&env, link.id).await, (0, 0, None));
    store.refund_guess(link.id).await.unwrap();
    assert_eq!(counters(&env, link.id).await, (0, 0, None));
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_success_resets_the_counters() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    sqlx::query("UPDATE setup_links SET failed_codes = 7, lock_count = 2 WHERE id = $1")
        .bind(link.id)
        .execute(&env.raw)
        .await
        .unwrap();
    env.storage
        .setup_links()
        .record_success(link.id)
        .await
        .unwrap();
    let row = env
        .storage
        .setup_links()
        .get(link.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.failed_codes, row.lock_count), (0, 0));
    assert!(row.last_verified_at.is_some());
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fourth_session_evicts_the_oldest() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    let store = env.storage.setup_links();
    let hashes: Vec<String> = (0..4).map(|_| hash()).collect();
    for h in &hashes {
        store.create_session(link.id, h).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        store.find_session(&hashes[0]).await.unwrap().is_none(),
        "the oldest is gone"
    );
    for h in &hashes[1..] {
        assert!(store.find_session(h).await.unwrap().is_some());
    }
    let live: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM setup_link_sessions WHERE link_id = $1")
            .bind(link.id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert_eq!(live, 3);
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_when_idle_expired_or_its_link_is_revoked() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    let store = env.storage.setup_links();
    let (idle, absolute, live) = (hash(), hash(), hash());
    let idle_row = store.create_session(link.id, &idle).await.unwrap();
    let absolute_row = store.create_session(link.id, &absolute).await.unwrap();
    store.create_session(link.id, &live).await.unwrap();
    sqlx::query(
        "UPDATE setup_link_sessions SET last_used_at = NOW() - INTERVAL '31 minutes' WHERE id = $1",
    )
    .bind(idle_row.id)
    .execute(&env.raw)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE setup_link_sessions SET expires_at = NOW() - INTERVAL '1 second' WHERE id = $1",
    )
    .bind(absolute_row.id)
    .execute(&env.raw)
    .await
    .unwrap();
    assert!(
        store.find_session(&idle).await.unwrap().is_none(),
        "30 minutes idle"
    );
    assert!(
        store.find_session(&absolute).await.unwrap().is_none(),
        "8 hours absolute"
    );
    let (session, found_link) = store.find_session(&live).await.unwrap().expect("live");
    assert_eq!(found_link.id, link.id);
    // Touching keeps a session alive, and `set_fresh` marks the fresh code.
    store.touch_session(session.id).await.unwrap();
    store.set_fresh(session.id, 300).await.unwrap();
    let (session, _) = store.find_session(&live).await.unwrap().unwrap();
    assert!(session.fresh_until.is_some_and(|t| t > Utc::now()));
    // Revoking the link ends the session at once (the lookup reads the link row).
    let mut tx = env.storage.begin().await.unwrap();
    let revoked = store
        .revoke_in(&mut tx, org.id, Some(Uuid::new_v4()), RevokeReason::Revoked)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(revoked.map(|l| l.id), Some(link.id));
    assert!(
        store.find_session(&live).await.unwrap().is_none(),
        "its sessions end with it"
    );
    let link_now = store.get(link.id).await.unwrap().unwrap();
    assert!(link_now.revoked_at.is_some() && link_now.revoked_reason.as_deref() == Some("revoked"));
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_org_cascades() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    env.storage
        .setup_links()
        .create_session(link.id, &hash())
        .await
        .unwrap();
    drop_org(&env, &org).await;
    for table in ["setup_links WHERE id", "setup_link_sessions WHERE link_id"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} = $1"))
            .bind(link.id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_stored_only_as_a_hash() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let token = format!("tsl_{}", Uuid::new_v4().simple());
    // The store only ever sees the hash; it is what a lookup takes and nothing else finds it.
    let digest = format!("sha-{}", Uuid::new_v4().simple());
    let mut tx = env.storage.begin().await.unwrap();
    let link = env
        .storage
        .setup_links()
        .issue_in(&mut tx, &new_link(&org, &digest, 7))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let store = env.storage.setup_links();
    assert_eq!(
        store.find_by_hash(&digest).await.unwrap().map(|l| l.id),
        Some(link.id)
    );
    assert!(store.find_by_hash(&token).await.unwrap().is_none());
    let row: String = sqlx::query_scalar("SELECT setup_links::text FROM setup_links WHERE id = $1")
        .bind(link.id)
        .fetch_one(&env.raw)
        .await
        .unwrap();
    assert!(!row.contains("tsl_"), "{row}");
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_one_hour_link_and_a_thirty_one_day_link_are_refused_by_the_check() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    // Through the store: 31 days (and 0) break the check.
    for days in [31, 0] {
        let h = hash();
        let mut tx = env.storage.begin().await.unwrap();
        let err = env
            .storage
            .setup_links()
            .issue_in(&mut tx, &new_link(&org, &h, days))
            .await
            .err()
            .unwrap_or_else(|| panic!("{days} days must be refused"));
        assert!(matches!(err, IssueError::Storage(_)), "{err:?}");
    }
    // Straight into the table: one hour is under the floor.
    let err = sqlx::query(
        "INSERT INTO setup_links (organization_id, token_hash, intents, issued_by, issued_by_power, expires_at) \
         VALUES ($1, $2, ARRAY['sso'], $3, 'owner', NOW() + INTERVAL '1 hour')",
    )
    .bind(org.id)
    .bind(hash())
    .bind(Uuid::new_v4())
    .execute(&env.raw)
    .await
    .expect_err("one hour is refused");
    assert!(err.to_string().contains("check"), "{err}");
    assert_eq!(active_count(&env, &org).await, 0);
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_at_without_a_reason_is_refused() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    for statement in [
        "UPDATE setup_links SET revoked_at = NOW() WHERE id = $1",
        "UPDATE setup_links SET revoked_reason = 'revoked' WHERE id = $1",
        "UPDATE setup_links SET revoked_at = NOW(), revoked_reason = 'nonsense' WHERE id = $1",
    ] {
        let err = sqlx::query(statement)
            .bind(link.id)
            .execute(&env.raw)
            .await
            .err()
            .unwrap_or_else(|| panic!("refused: {statement}"));
        assert!(err.to_string().contains("check"), "{err}");
    }
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn intents_outside_the_known_four_are_refused_and_each_known_one_is_accepted() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let mut tx = env.storage.begin().await.unwrap();
    let h = hash();
    let mut bad = new_link(&org, &h, 7);
    bad.intents = vec!["members".into()];
    let err = env
        .storage
        .setup_links()
        .issue_in(&mut tx, &bad)
        .await
        .expect_err("refused");
    assert!(matches!(err, IssueError::Storage(_)), "{err:?}");
    drop(tx);
    let h = hash();
    let mut ok = new_link(&org, &h, 7);
    ok.intents = vec![
        "domain".into(),
        "sso".into(),
        "scim".into(),
        "audit_stream".into(),
    ];
    let mut tx = env.storage.begin().await.unwrap();
    env.storage
        .setup_links()
        .issue_in(&mut tx, &ok)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop_org(&env, &org).await;
}

// ── Domain rows added through a link (D6, migration 085) ────────────────────────

fn domain_row(
    org: &Organization,
    name: &str,
    verified: bool,
) -> lullaby_common::DomainVerification {
    lullaby_common::DomainVerification {
        id: Uuid::new_v4(),
        organization_id: org.id,
        domain: format!("{name}-{}.example.invalid", org.slug),
        verification_method: lullaby_common::VerificationMethod::DnsText,
        verification_token: "token".into(),
        verified,
        verified_at: verified.then(Utc::now),
        created_at: Utc::now(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_row_remembers_its_link_and_only_that_link_deletes_it_while_unverified() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    let other_link = Uuid::new_v4();
    let orgs = env.storage.organizations();

    let (mine, theirs, owners, done) = (
        domain_row(&org, "mine", false),
        domain_row(&org, "theirs", false),
        domain_row(&org, "owners", false),
        domain_row(&org, "done", false),
    );
    orgs.create_domain_verification_via(&mine, Some(link.id))
        .await
        .unwrap();
    orgs.create_domain_verification_via(&theirs, Some(other_link))
        .await
        .unwrap();
    orgs.create_domain_verification(&owners).await.unwrap();
    orgs.create_domain_verification_via(&done, Some(link.id))
        .await
        .unwrap();
    // `done` was verified after it was added.
    sqlx::query(
        "UPDATE domain_verifications SET verified = TRUE, verified_at = NOW() WHERE id = $1",
    )
    .bind(done.id)
    .execute(&env.raw)
    .await
    .unwrap();

    let links = orgs.domain_links(org.id).await.unwrap();
    assert_eq!(links.get(&mine.id), Some(&link.id));
    assert_eq!(links.get(&theirs.id), Some(&other_link));
    assert!(
        !links.contains_key(&owners.id),
        "an owner's row has no link"
    );
    assert_eq!(orgs.count_domains_added_via_link(link.id).await.unwrap(), 2);

    for (row, deleted) in [
        (&theirs, false),
        (&owners, false),
        (&done, false),
        (&mine, true),
    ] {
        let mut tx = env.storage.begin().await.unwrap();
        let gone = orgs
            .delete_unverified_domain_in(&mut tx, org.id, row.id, link.id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(gone.is_some(), deleted, "{}", row.domain);
    }
    // And a row of another organization is out of reach even for its own link id.
    let rest = orgs.list_domain_rows(org.id).await.unwrap();
    assert_eq!(rest.len(), 3);
    drop_org(&env, &org).await;
}

// ── Completion, expiry and the contact's retention (D9, D9a) ────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn completing_revokes_as_completed_ends_the_sessions_and_only_once() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    let link = issue(&env, &org, 7).await;
    let store = env.storage.setup_links();
    let hash = hash();
    store.create_session(link.id, &hash).await.unwrap();
    let done = store
        .complete(link.id)
        .await
        .unwrap()
        .expect("an active link completes");
    assert_eq!(done.revoked_reason.as_deref(), Some("completed"));
    assert!(done.completed_at.is_some() && done.revoked_at.is_some());
    assert!(
        store.find_session(&hash).await.unwrap().is_none(),
        "its sessions end"
    );
    assert!(
        store.complete(link.id).await.unwrap().is_none(),
        "a second completion finds nothing"
    );
    assert!(
        store.active_for_org(org.id).await.unwrap().is_none(),
        "the organization is free"
    );
    // An expired link cannot be completed.
    let other = self::org(&env).await;
    let expired = issue(&env, &other, 7).await;
    sqlx::query("UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', expires_at = NOW() - INTERVAL '1 day' WHERE id = $1")
        .bind(expired.id)
        .execute(&env.raw)
        .await
        .unwrap();
    assert!(store.complete(expired.id).await.unwrap().is_none());
    drop_org(&env, &other).await;
    drop_org(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expire_due_revokes_only_expired_links_ends_their_sessions_and_frees_the_org() {
    let Some(env) = env().await else { return };
    let (expired_org, live_org) = (org(&env).await, org(&env).await);
    let expired = issue(&env, &expired_org, 7).await;
    let live = issue(&env, &live_org, 7).await;
    let store = env.storage.setup_links();
    let hash = hash();
    store.create_session(expired.id, &hash).await.unwrap();
    sqlx::query("UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', expires_at = NOW() - INTERVAL '1 day' WHERE id = $1")
        .bind(expired.id)
        .execute(&env.raw)
        .await
        .unwrap();
    let gone = store.expire_due().await.unwrap();
    assert!(gone.iter().any(|l| l.id == expired.id));
    assert!(
        gone.iter().all(|l| l.id != live.id),
        "a live link is left alone"
    );
    let row = store.get(expired.id).await.unwrap().unwrap();
    assert_eq!(row.revoked_reason.as_deref(), Some("expired"));
    assert!(row.revoked_by.is_none(), "nobody revoked it");
    assert!(store.find_session(&hash).await.unwrap().is_none());
    assert!(store
        .get(live.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none());
    // Run again: nothing is expired twice.
    assert!(store
        .expire_due()
        .await
        .unwrap()
        .iter()
        .all(|l| l.id != expired.id));
    // The organization is free to issue again.
    issue(&env, &expired_org, 7).await;
    drop_org(&env, &expired_org).await;
    drop_org(&env, &live_org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contact_email_is_scrubbed_thirty_days_after_revoke() {
    let Some(env) = env().await else { return };
    let (old_org, recent_org, active_org) = (org(&env).await, org(&env).await, org(&env).await);
    let old = issue(&env, &old_org, 7).await;
    let recent = issue(&env, &recent_org, 7).await;
    let active = issue(&env, &active_org, 7).await;
    for (id, days) in [(old.id, 40), (recent.id, 5)] {
        sqlx::query(&format!(
            "UPDATE setup_links SET revoked_at = NOW() - INTERVAL '{days} days', revoked_reason = 'revoked' WHERE id = $1"
        ))
        .bind(id)
        .execute(&env.raw)
        .await
        .unwrap();
    }
    let cutoff = Utc::now() - chrono::Duration::days(30);
    let n = env
        .storage
        .retention()
        .purge_setup_link_contacts(cutoff)
        .await
        .unwrap();
    assert!(n >= 1);
    let store = env.storage.setup_links();
    let old = store.get(old.id).await.unwrap().unwrap();
    assert!(old.contact_email.is_none() && old.contact_scrubbed_at.is_some());
    // The row, with its ids and counters, stays.
    assert_eq!(old.organization_id, old_org.id);
    for row in [recent.id, active.id] {
        let row = store.get(row).await.unwrap().unwrap();
        assert!(row.contact_email.is_some() && row.contact_scrubbed_at.is_none());
    }
    for o in [&old_org, &recent_org, &active_org] {
        drop_org(&env, o).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scrub_contact_nulls_every_row_with_that_address_in_any_case() {
    let Some(env) = env().await else { return };
    let (a, b) = (org(&env).await, org(&env).await);
    let tag = Uuid::new_v4().simple().to_string();
    let address = format!("Person-{tag}@vendor.example.invalid");
    let store = env.storage.setup_links();
    let lower = address.to_lowercase();
    for o in [&a, &b] {
        let h = hash();
        let mut new = new_link(o, &h, 7);
        new.contact_email = &lower;
        let mut tx = env.storage.begin().await.unwrap();
        store.issue_in(&mut tx, &new).await.unwrap();
        tx.commit().await.unwrap();
    }
    let bystander = issue(&env, &org(&env).await, 7).await;
    let n = store.scrub_contact(&address.to_uppercase()).await.unwrap();
    assert_eq!(n, 2);
    for o in [&a, &b] {
        let row = store.active_for_org(o.id).await.unwrap().unwrap();
        assert!(row.contact_email.is_none() && row.contact_scrubbed_at.is_some());
    }
    assert!(store
        .get(bystander.id)
        .await
        .unwrap()
        .unwrap()
        .contact_email
        .is_some());
    assert_eq!(
        store.scrub_contact(&address).await.unwrap(),
        0,
        "nothing left to scrub"
    );
    drop_org(&env, &a).await;
    drop_org(&env, &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_erasure_leaves_link_rows_to_the_retention_scrub() {
    let Some(env) = env().await else { return };
    let org = org(&env).await;
    // A contact who also has a Lullaby account under that very address.
    let tag = Uuid::new_v4().simple().to_string();
    let email = format!("both-{tag}@vendor.example.invalid");
    let mut user = lullaby_common::User::new(email.clone(), String::new());
    user.email_verified = true;
    env.storage.users().create(&user).await.unwrap();
    let h = hash();
    let mut new = new_link(&org, &h, 7);
    new.contact_email = &email;
    let mut tx = env.storage.begin().await.unwrap();
    let link = env
        .storage
        .setup_links()
        .issue_in(&mut tx, &new)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // The erased tables name no setup link table: erasure is per account and a link has none.
    let erased = format!(
        "{:?} {:?}",
        lullaby_storage::erasure::ERASED_TABLES,
        lullaby_storage::erasure::ERASURE_EXTRA_TABLES
    );
    assert!(!erased.contains("setup_link"), "{erased}");
    // Deleting the account leaves the row with its address for the retention scrub.
    env.storage.users().delete(user.id).await.unwrap();
    let row = env
        .storage
        .setup_links()
        .get(link.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.contact_email.as_deref(), Some(email.as_str()));
    drop_org(&env, &org).await;
}
