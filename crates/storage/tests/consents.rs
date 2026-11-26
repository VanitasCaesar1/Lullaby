//! DB-backed tests for the privacy consent and rights-request stores
//! (`crates/storage/src/{consents,rights_requests}.rs`).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.
//!
//! Every test uses its own purpose (`t_<random>`) and its own users, so the seeded notices and
//! other tests' rows are never touched; `Cleanup` removes what a test made.

mod support;

use std::sync::Arc;

use chrono::Duration;
use lullaby_common::config::DatabaseConfig;
use lullaby_common::consent::{ConsentChannel, RightsKind, RightsStatus};
use lullaby_common::{Error, User};
use lullaby_storage::consents::{GUARDIAN_REQUIRED, NOTICE_NOT_CURRENT};
use lullaby_storage::{
    GrantOutcome, NewConsent, NewNotice, NewRightsRequest, Storage, TransitionOutcome,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

/// A `Storage` and a second pool for raw SQL; `None` (the test is a no-op) when the env var is
/// unset.
async fn setup() -> Option<(Storage, PgPool)> {
    let url = support::test_url()?;
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    Some((storage, pool))
}

/// Removes the rows a test made. A user's consents and rights requests have no foreign key to the
/// user (the consents have none), so they go by user id before the user; then the
/// consents of each purpose and the notices. If a test panics first the rows carry unique markers
/// and are harmless.
#[derive(Default)]
struct Cleanup {
    users: Vec<Uuid>,
    purposes: Vec<String>,
}

impl Cleanup {
    async fn run(self, pool: PgPool) {
        for user in &self.users {
            let _ = sqlx::query("DELETE FROM rights_requests WHERE user_id = $1")
                .bind(user)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM consents WHERE user_id = $1")
                .bind(user)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user)
                .execute(&pool)
                .await;
        }
        for purpose in &self.purposes {
            let _ = sqlx::query("DELETE FROM consents WHERE purpose = $1")
                .bind(purpose)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM consent_notices WHERE purpose = $1")
                .bind(purpose)
                .execute(&pool)
                .await;
        }
        pool.close().await;
    }
}

fn unique_purpose() -> String {
    format!("t_{}", &Uuid::new_v4().simple().to_string()[..12])
}

async fn make_user(storage: &Storage, cleanup: &mut Cleanup) -> User {
    let user = User::new(
        format!("consents-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    cleanup.users.push(user.id);
    user
}

fn notice(purpose: &str, language: &str, version: Option<i32>) -> NewNotice {
    NewNotice {
        purpose: purpose.to_string(),
        version,
        language: language.to_string(),
        title: Some(format!("{purpose} {language}")),
        body_url: format!("/legal/{purpose}/{language}"),
        body_hash: vec![7; 32],
    }
}

fn consent_to(user: &User, purpose: &str, notice_id: Uuid) -> NewConsent {
    NewConsent {
        user_id: user.id,
        purpose: purpose.to_string(),
        notice_id,
        channel: ConsentChannel::Web,
        evidence: serde_json::json!({"request_id": "req-1", "ip_hash": "ab12cd34"}),
        guardian_user_id: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seeded_notices_exist_for_account_and_marketing_only() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let consents = storage.privacy_consents();
    for purpose in ["account", "marketing"] {
        let n = consents
            .current_notice(purpose, "en")
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("no seeded notice for {purpose}"));
        assert!(n.version >= 1, "{purpose}");
        assert!(n.body_url.starts_with('/') || n.body_url.starts_with("https://"));
        assert_eq!(n.body_hash.len(), 32, "{purpose}: sha-256 sized hash");
    }
    let all = consents.current_notices("en").await.unwrap();
    assert!(
        all.iter().all(|n| n.purpose != "health_data"),
        "no industry notice is seeded"
    );
    let account = all.iter().find(|n| n.purpose == "account").unwrap();
    assert!(
        account
            .title
            .as_deref()
            .is_some_and(|t| !t.contains("Lullaby")),
        "{:?}",
        account.title
    );
    for purpose in ["account", "marketing"] {
        assert_eq!(
            all.iter().filter(|n| n.purpose == purpose).count(),
            1,
            "{purpose}: exactly one current notice"
        );
    }
    Cleanup::default().run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_notice_resolves_by_language_with_english_fallback() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let consents = storage.privacy_consents();
    let purpose = unique_purpose();
    let cleanup = Cleanup {
        purposes: vec![purpose.clone()],
        ..Default::default()
    };

    // A purpose starts in English.
    let err = consents
        .publish_notice(&notice(&purpose, "hi", None))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");
    assert!(consents
        .current_notice(&purpose, "en")
        .await
        .unwrap()
        .is_none());

    let en1 = consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();
    assert_eq!(en1.version, 1);
    assert!(en1.retired_at.is_none());
    let hi1 = consents
        .publish_notice(&notice(&purpose, "hi", Some(1)))
        .await
        .unwrap();
    assert_eq!(hi1.version, 1);

    let got = |lang: &'static str| {
        let consents = storage.privacy_consents();
        let purpose = purpose.clone();
        async move { consents.current_notice(&purpose, lang).await.unwrap() }
    };
    assert_eq!(got("hi").await.unwrap().id, hi1.id, "exact language wins");
    assert_eq!(got("en").await.unwrap().id, en1.id);
    assert_eq!(got("ta").await.unwrap().id, en1.id, "falls back to en");

    // The same translation twice, an unknown version: refused.
    for bad in [
        notice(&purpose, "hi", Some(1)),
        notice(&purpose, "hi", Some(5)),
        notice(&purpose, "hi", Some(0)),
        notice(&purpose, "hi", Some(3)),
    ] {
        let err = consents.publish_notice(&bad).await.unwrap_err();
        assert!(
            matches!(err, Error::Validation(_)),
            "{:?}: {err:?}",
            bad.version
        );
    }

    // Version 2 retires version 1 in every language, so Hindi falls back to English v2 until
    // its translation is published at version 2.
    let en2 = consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();
    assert_eq!(en2.version, 2);
    assert_eq!(
        got("hi").await.unwrap().id,
        en2.id,
        "stale translation is not served"
    );
    let err = consents
        .publish_notice(&notice(&purpose, "hi", None))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Validation(_)),
        "a new version starts in English"
    );
    let hi2 = consents
        .publish_notice(&notice(&purpose, "hi", Some(2)))
        .await
        .unwrap();
    assert_eq!(got("hi").await.unwrap().id, hi2.id);
    assert_eq!(got("en").await.unwrap().id, en2.id);

    let current = consents.current_notices("hi").await.unwrap();
    let mine: Vec<_> = current.iter().filter(|n| n.purpose == purpose).collect();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, hi2.id);

    let all = consents.list_notices(Some(&purpose)).await.unwrap();
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].version, 2, "newest version first");
    assert!(all
        .iter()
        .filter(|n| n.version == 1)
        .all(|n| n.retired_at.is_some()));
    assert!(all
        .iter()
        .filter(|n| n.version == 2)
        .all(|n| n.retired_at.is_none()));

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_then_withdraw_then_is_granted_false() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let consents = storage.privacy_consents();
    let mut cleanup = Cleanup::default();
    let purpose = unique_purpose();
    cleanup.purposes.push(purpose.clone());
    let user = make_user(&storage, &mut cleanup).await;
    let n1 = consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();

    assert!(!consents.is_granted(user.id, &purpose).await.unwrap());
    let first = match consents
        .grant(&consent_to(&user, &purpose, n1.id))
        .await
        .unwrap()
    {
        GrantOutcome::Granted(c) => c,
        other => panic!("expected a new grant, got {other:?}"),
    };
    assert!(first.is_active());
    assert_eq!(first.notice_id, Some(n1.id));
    assert_eq!(first.notice_version, Some(1));
    assert_eq!(first.notice_language.as_deref(), Some("en"));
    assert_eq!(first.channel, ConsentChannel::Web);
    assert_eq!(first.evidence["request_id"], "req-1");
    assert_eq!(first.guardian_user_id, None);
    assert!(consents.is_granted(user.id, &purpose).await.unwrap());

    // Granting the same notice again is one record.
    match consents
        .grant(&consent_to(&user, &purpose, n1.id))
        .await
        .unwrap()
    {
        GrantOutcome::AlreadyGranted(c) => assert_eq!(c.id, first.id),
        other => panic!("expected AlreadyGranted, got {other:?}"),
    }
    assert_eq!(consents.list_for_user(user.id).await.unwrap().len(), 1);

    // Another purpose is untouched by a withdrawal.
    let other_purpose = unique_purpose();
    cleanup.purposes.push(other_purpose.clone());
    let other_notice = consents
        .publish_notice(&notice(&other_purpose, "en", None))
        .await
        .unwrap();
    consents
        .grant(&consent_to(&user, &other_purpose, other_notice.id))
        .await
        .unwrap();

    let withdrawn = consents.withdraw(user.id, &purpose).await.unwrap();
    assert_eq!(withdrawn.len(), 1);
    assert_eq!(withdrawn[0].id, first.id);
    assert!(withdrawn[0].withdrawn_at.is_some());
    assert!(!consents.is_granted(user.id, &purpose).await.unwrap());
    assert!(consents.is_granted(user.id, &other_purpose).await.unwrap());
    assert!(consents
        .withdraw(user.id, &purpose)
        .await
        .unwrap()
        .is_empty());

    // The history stays, and a fresh grant is a new row.
    let again = consents
        .grant(&consent_to(&user, &purpose, n1.id))
        .await
        .unwrap();
    assert!(matches!(again, GrantOutcome::Granted(_)));
    let listed = consents.list_for_user(user.id).await.unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(
        listed.iter().filter(|c| c.purpose == purpose).count(),
        2,
        "withdrawn row kept next to the new grant"
    );
    assert!(listed
        .windows(2)
        .all(|w| w[0].granted_at >= w[1].granted_at));
    assert!(consents.is_granted(user.id, &purpose).await.unwrap());

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_refuses_unknown_user_and_notices_that_are_not_current() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let consents = storage.privacy_consents();
    let mut cleanup = Cleanup::default();
    let purpose = unique_purpose();
    cleanup.purposes.push(purpose.clone());
    let user = make_user(&storage, &mut cleanup).await;
    let n1 = consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();

    let ghost = User::new("ghost@example.invalid".into(), String::new());
    let err = consents
        .grant(&consent_to(&ghost, &purpose, n1.id))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UserNotFound), "{err:?}");

    // A notice of another purpose, and a notice id that does not exist.
    let other = unique_purpose();
    cleanup.purposes.push(other.clone());
    let other_notice = consents
        .publish_notice(&notice(&other, "en", None))
        .await
        .unwrap();
    for bad in [other_notice.id, Uuid::new_v4()] {
        let err = consents
            .grant(&consent_to(&user, &purpose, bad))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Validation(m) if m == NOTICE_NOT_CURRENT),
            "{err:?}"
        );
    }

    // A retired notice.
    consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();
    let err = consents
        .grant(&consent_to(&user, &purpose, n1.id))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Validation(m) if m == NOTICE_NOT_CURRENT),
        "{err:?}"
    );
    assert!(consents.list_for_user(user.id).await.unwrap().is_empty());

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn minor_without_guardian_is_refused_and_guardian_is_recorded() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let consents = storage.privacy_consents();
    let mut cleanup = Cleanup::default();
    let purpose = unique_purpose();
    cleanup.purposes.push(purpose.clone());
    let child = make_user(&storage, &mut cleanup).await;
    let parent = make_user(&storage, &mut cleanup).await;
    let n1 = consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();

    assert!(!consents
        .set_minor(Uuid::new_v4(), true, None)
        .await
        .unwrap());
    assert!(consents.set_minor(child.id, true, None).await.unwrap());
    let read = storage.users().get(child.id).await.unwrap().unwrap();
    assert!(read.is_minor);
    assert_eq!(read.guardian_user_id, None);

    let err = consents
        .grant(&consent_to(&child, &purpose, n1.id))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Validation(m) if m == GUARDIAN_REQUIRED),
        "{err:?}"
    );
    assert!(!consents.is_granted(child.id, &purpose).await.unwrap());

    // The guardian on the user is recorded on the consent.
    assert!(consents
        .set_minor(child.id, true, Some(parent.id))
        .await
        .unwrap());
    let read = storage.users().get(child.id).await.unwrap().unwrap();
    assert_eq!(read.guardian_user_id, Some(parent.id));
    let consent = consents
        .grant(&consent_to(&child, &purpose, n1.id))
        .await
        .unwrap()
        .into_consent();
    assert_eq!(consent.guardian_user_id, Some(parent.id));

    // An adult's consent carries no guardian.
    let adult_consent = consents
        .grant(&consent_to(&parent, &purpose, n1.id))
        .await
        .unwrap()
        .into_consent();
    assert_eq!(adult_consent.guardian_user_id, None);

    // Clearing the flag clears the guardian and lifts the rule.
    assert!(consents.set_minor(child.id, false, None).await.unwrap());
    let read = storage.users().get(child.id).await.unwrap().unwrap();
    assert!(!read.is_minor);
    assert_eq!(read.guardian_user_id, None);

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_grants_of_one_notice_make_one_row() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let mut cleanup = Cleanup::default();
    let purpose = unique_purpose();
    cleanup.purposes.push(purpose.clone());
    let user = make_user(&storage, &mut cleanup).await;
    let n1 = storage
        .privacy_consents()
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();

    let storage = Arc::new(storage);
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let storage = Arc::clone(&storage);
        let barrier = Arc::clone(&barrier);
        let new = consent_to(&user, &purpose, n1.id);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage.privacy_consents().grant(&new).await.unwrap()
        }));
    }
    let mut granted = 0;
    for t in tasks {
        if matches!(t.await.unwrap(), GrantOutcome::Granted(_)) {
            granted += 1;
        }
    }
    assert_eq!(granted, 1, "exactly one grant wins");
    let n = storage
        .privacy_consents()
        .list_for_user(user.id)
        .await
        .unwrap()
        .len();
    assert_eq!(n, 1);

    cleanup.run(pool).await;
}

fn new_request(user: &User, kind: RightsKind) -> NewRightsRequest {
    NewRightsRequest {
        user_id: user.id,
        kind,
        details: serde_json::json!({"note": "please"}),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rights_request_is_due_in_ninety_days() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let mut cleanup = Cleanup::default();
    let user = make_user(&storage, &mut cleanup).await;
    let store = storage.rights_requests();

    let r = store
        .create(&new_request(&user, RightsKind::Grievance))
        .await
        .unwrap();
    assert_eq!(r.status, RightsStatus::Received);
    assert_eq!(r.kind, RightsKind::Grievance);
    assert_eq!(r.due_at - r.received_at, Duration::days(30));
    assert!((chrono::Utc::now() - r.received_at).num_seconds().abs() < 60);
    assert_eq!(r.details["note"], "please");
    assert!(r.fulfilled_at.is_none() && r.handled_by.is_none() && r.response.is_none());
    assert_eq!(store.get(r.id).await.unwrap().unwrap(), r);
    assert!(store.get(Uuid::new_v4()).await.unwrap().is_none());

    assert_eq!(store.count_open_for_user(user.id).await.unwrap(), 1);
    let export = Uuid::new_v4();
    assert!(store.attach_export(r.id, export).await.unwrap());
    assert!(!store.attach_export(Uuid::new_v4(), export).await.unwrap());
    assert_eq!(
        store.get(r.id).await.unwrap().unwrap().export_audit_id,
        Some(export)
    );
    assert_eq!(store.list_for_user(user.id).await.unwrap().len(), 1);

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overdue_and_open_listings_are_ordered_by_due_date() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let mut cleanup = Cleanup::default();
    let user = make_user(&storage, &mut cleanup).await;
    let store = storage.rights_requests();
    let admin = Uuid::new_v4();

    let fresh = store
        .create(&new_request(&user, RightsKind::Access))
        .await
        .unwrap();
    let late = store
        .create(&new_request(&user, RightsKind::Erasure))
        .await
        .unwrap();
    let later = store
        .create(&new_request(&user, RightsKind::Correction))
        .await
        .unwrap();
    let closed_late = store
        .create(&new_request(&user, RightsKind::Nomination))
        .await
        .unwrap();
    for (id, days_ago) in [(late.id, 1), (later.id, 5), (closed_late.id, 9)] {
        sqlx::query(
            "UPDATE rights_requests SET due_at = NOW() - make_interval(days => $2) WHERE id = $1",
        )
        .bind(id)
        .bind(days_ago)
        .execute(&pool)
        .await
        .unwrap();
    }
    store
        .transition(closed_late.id, RightsStatus::Fulfilled, admin, Some("done"))
        .await
        .unwrap();

    let overdue = store.overdue(10_000).await.unwrap();
    let ids: Vec<Uuid> = overdue.iter().map(|r| r.id).collect();
    let pos = |id: Uuid| ids.iter().position(|i| *i == id);
    assert!(
        pos(later.id).unwrap() < pos(late.id).unwrap(),
        "most overdue first"
    );
    assert!(pos(fresh.id).is_none(), "not yet due");
    assert!(
        pos(closed_late.id).is_none(),
        "closed requests are never overdue"
    );
    assert!(overdue.windows(2).all(|w| w[0].due_at <= w[1].due_at));

    let open = store.list_open(10_000).await.unwrap();
    let ids: Vec<Uuid> = open.iter().map(|r| r.id).collect();
    let pos = |id: Uuid| ids.iter().position(|i| *i == id);
    assert!(pos(later.id).unwrap() < pos(late.id).unwrap());
    assert!(
        pos(late.id).unwrap() < pos(fresh.id).unwrap(),
        "due date order"
    );
    assert!(pos(closed_late.id).is_none());
    assert!(open.windows(2).all(|w| w[0].due_at <= w[1].due_at));
    assert_eq!(store.list_open(1).await.unwrap().len(), 1, "limit applies");

    let fulfilled = store
        .list(Some(RightsStatus::Fulfilled), false, 10_000)
        .await
        .unwrap();
    assert!(fulfilled.iter().any(|r| r.id == closed_late.id));
    assert!(fulfilled
        .iter()
        .all(|r| r.status == RightsStatus::Fulfilled));

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transitions_move_forward_once_and_closed_requests_stay_closed() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let mut cleanup = Cleanup::default();
    let user = make_user(&storage, &mut cleanup).await;
    let store = storage.rights_requests();
    let admin = Uuid::new_v4();

    let r = store
        .create(&new_request(&user, RightsKind::Access))
        .await
        .unwrap();
    let err = store
        .transition(r.id, RightsStatus::Received, admin, None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");

    let TransitionOutcome::Updated(working) = store
        .transition(r.id, RightsStatus::InProgress, admin, Some("looking"))
        .await
        .unwrap()
    else {
        panic!("expected Updated");
    };
    assert_eq!(working.status, RightsStatus::InProgress);
    assert_eq!(working.handled_by, Some(admin));
    assert_eq!(working.response.as_deref(), Some("looking"));
    assert!(working.fulfilled_at.is_none());

    // No response keeps the previous one.
    let TransitionOutcome::Updated(done) = store
        .transition(r.id, RightsStatus::Fulfilled, admin, None)
        .await
        .unwrap()
    else {
        panic!("expected Updated");
    };
    assert_eq!(done.status, RightsStatus::Fulfilled);
    assert!(done.fulfilled_at.is_some());
    assert_eq!(done.response.as_deref(), Some("looking"));

    match store
        .transition(r.id, RightsStatus::Rejected, admin, Some("late change"))
        .await
        .unwrap()
    {
        TransitionOutcome::AlreadyClosed(c) => assert_eq!(c, done),
        other => panic!("expected AlreadyClosed, got {other:?}"),
    }
    assert_eq!(store.get(r.id).await.unwrap().unwrap(), done, "unchanged");
    assert_eq!(
        store
            .transition(Uuid::new_v4(), RightsStatus::Fulfilled, admin, None)
            .await
            .unwrap(),
        TransitionOutcome::NotFound
    );

    // A rejection closes the request without a fulfilled_at.
    let r2 = store
        .create(&new_request(&user, RightsKind::Correction))
        .await
        .unwrap();
    let TransitionOutcome::Updated(rejected) = store
        .transition(r2.id, RightsStatus::Rejected, admin, Some("not ours"))
        .await
        .unwrap()
    else {
        panic!("expected Updated");
    };
    assert_eq!(rejected.status, RightsStatus::Rejected);
    assert!(rejected.fulfilled_at.is_none());
    assert_eq!(store.count_open_for_user(user.id).await.unwrap(), 0);

    cleanup.run(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_transitions_close_a_request_once() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let mut cleanup = Cleanup::default();
    let user = make_user(&storage, &mut cleanup).await;
    let r = storage
        .rights_requests()
        .create(&new_request(&user, RightsKind::Erasure))
        .await
        .unwrap();

    let storage = Arc::new(storage);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for status in [RightsStatus::Fulfilled, RightsStatus::Rejected] {
        let storage = Arc::clone(&storage);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .rights_requests()
                .transition(r.id, status, Uuid::new_v4(), None)
                .await
                .unwrap()
        }));
    }
    let mut updated = 0;
    let mut closed = 0;
    for t in tasks {
        match t.await.unwrap() {
            TransitionOutcome::Updated(_) => updated += 1,
            TransitionOutcome::AlreadyClosed(_) => closed += 1,
            TransitionOutcome::NotFound => panic!("request vanished"),
        }
    }
    assert_eq!((updated, closed), (1, 1));

    cleanup.run(pool).await;
}

/// Consents do not cascade from the user: the admin hard delete and the tombstone purge delete user
/// rows, and the consent evidence stays (and the notice it points at stays readable).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_rows_survive_a_user_delete() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let consents = storage.privacy_consents();
    let mut cleanup = Cleanup::default();
    let purpose = unique_purpose();
    cleanup.purposes.push(purpose.clone());
    let user = make_user(&storage, &mut cleanup).await;
    let n1 = consents
        .publish_notice(&notice(&purpose, "en", None))
        .await
        .unwrap();
    consents
        .grant(&consent_to(&user, &purpose, n1.id))
        .await
        .unwrap();
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM consents WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 1);

    storage.users().delete(user.id).await.unwrap();
    assert!(storage.users().get(user.id).await.unwrap().is_none());
    assert_eq!(count().await, 1, "the consent outlives the user row");
    assert!(
        consents.is_granted(user.id, &purpose).await.unwrap(),
        "and still reads as granted"
    );

    // The constraint is gone, not just unused.
    let fk: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint \
         WHERE conrelid = 'consents'::regclass AND contype = 'f' AND confrelid = 'users'::regclass",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fk, 0);
    cleanup.run(pool.clone()).await;
}
