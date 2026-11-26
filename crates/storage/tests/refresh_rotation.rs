//! DB-backed tests for `SessionStore::rotate_refresh` and the
//! `session_refresh_spent` table (migration 023).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name
//! starts with `lullaby_test_`; otherwise every test returns early (no-op).

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::{OAuthClient, Session, SessionLifetime};
use lullaby_storage::{
    BrowserExchange, RefreshRotation, RefreshRotationOutcome, SessionStore, Storage,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::Barrier;
use uuid::Uuid;

struct Harness {
    pool: PgPool,
    storage: Storage,
    sessions: SessionStore,
    user_id: Uuid,
    /// A client with the default settings: browser-class sessions that rotate on refresh.
    rotating: String,
    /// A native client that keeps its refresh token (`rotate_refresh_tokens = false`).
    kept: String,
    // Removes the user (and, by cascade, sessions and spent rows); each test calls
    // `h.cleanup.run().await` at the end.
    cleanup: TestCleanup,
}

impl Harness {
    /// Returns `None` (test is a no-op) when `LULLABY_TEST_DATABASE_URL` is unset.
    async fn new() -> Option<Self> {
        let url = support::test_url()?;

        // Connecting through Storage runs the migrations.
        let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();

        let user_id = Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
            .bind(user_id)
            .bind(format!("rotate-{user_id}@example.invalid"))
            .execute(&pool)
            .await
            .unwrap();
        let rotating = format!("rotating-{}", Uuid::new_v4().simple());
        let kept = format!("kept-{}", Uuid::new_v4().simple());
        for client in [
            OAuthClient::new(rotating.clone(), "Rotating".into(), vec![], vec![]),
            OAuthClient::new(kept.clone(), "Kept".into(), vec![], vec![])
                .as_native()
                .without_refresh_rotation(),
        ] {
            storage.clients().upsert(&client).await.unwrap();
        }
        let cleanup = TestCleanup {
            pool: pool.clone(),
            user_id,
            clients: vec![rotating.clone(), kept.clone()],
        };
        Some(Self {
            pool,
            sessions: storage.sessions(),
            storage,
            user_id,
            rotating,
            kept,
            cleanup,
        })
    }

    /// A session of `client_id`, native-class when that is the native client (as sign-in
    /// records it from the client's setting).
    fn session(&self, client_id: &str, family_id: Option<Uuid>) -> Session {
        let mut s = Session::new(
            self.user_id,
            format!("old-{}", Uuid::new_v4()),
            Utc::now() + Duration::days(1),
        )
        .with_native(client_id == self.kept);
        s.client_id = Some(client_id.to_string());
        s.family_id = family_id;
        s
    }

    /// A session of the hosted Lullaby sign-in (no client): the only kind the browser
    /// exchange converts.
    fn hosted_session(&self, family_id: Option<Uuid>) -> Session {
        let mut s = self.session("unused", family_id);
        s.client_id = None;
        s
    }

    fn rotation(&self) -> RefreshRotation {
        RefreshRotation {
            new_refresh_hash: format!("new-{}", Uuid::new_v4()),
        }
    }

    async fn spent_rows(&self, hash: &str) -> Vec<(Uuid, Option<Uuid>)> {
        sqlx::query_as(
            "SELECT session_id, family_id FROM session_refresh_spent WHERE token_hash = $1",
        )
        .bind(hash)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }
}

fn close_to(a: DateTime<Utc>, b: DateTime<Utc>) -> bool {
    (a - b).num_milliseconds().abs() < 1_000
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotating_client_rotates_and_records_spent_hash() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let family = Uuid::new_v4();
    let session = h.session(&h.rotating, Some(family));
    let old_hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let rotation = h.rotation();
    let new_hash = rotation.new_refresh_hash.clone();
    // The new deadline is set while the call runs: bracket it by the clock on each side of the
    // remote round trip (1 s of slack for the database's clock), not one reading before it.
    let earliest = Utc::now() + SessionLifetime::web().idle - chrono::Duration::seconds(1);
    let outcome = h
        .sessions
        .rotate_refresh(&old_hash, rotation)
        .await
        .unwrap();
    let latest = Utc::now() + SessionLifetime::web().idle + chrono::Duration::seconds(1);

    let RefreshRotationOutcome::Rotated(rotated) = outcome else {
        panic!("expected Rotated, got {outcome:?}");
    };
    assert_eq!(rotated.id, session.id);
    assert_eq!(rotated.refresh_token_hash, new_hash);
    assert_eq!(rotated.rotation_count, 1);
    assert!(rotated.rotated_at.is_some());
    assert!(
        (earliest..=latest).contains(&rotated.expires_at),
        "{} not in {earliest}..={latest}",
        rotated.expires_at
    );
    assert!(!rotated.is_revoked);

    let stored = h.sessions.get(session.id).await.unwrap().unwrap();
    assert_eq!(stored.refresh_token_hash, new_hash);
    assert_eq!(stored.rotation_count, 1);
    assert!(!stored.is_revoked);

    let spent = h.spent_rows(&old_hash).await;
    assert_eq!(spent, vec![(session.id, Some(family))]);
    assert!(h.spent_rows(&new_hash).await.is_empty());
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_old_hash_revokes_whole_family() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let family = Uuid::new_v4();
    let session = h.session(&h.rotating, Some(family));
    let sibling = h.session(&h.rotating, Some(family));
    let unrelated = h.session(&h.rotating, Some(Uuid::new_v4()));
    let old_hash = session.refresh_token_hash.clone();
    for s in [&session, &sibling, &unrelated] {
        h.sessions.create(s).await.unwrap();
    }

    let first = h
        .sessions
        .rotate_refresh(&old_hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(first, RefreshRotationOutcome::Rotated(_)),
        "expected Rotated, got {first:?}"
    );

    let replay = h
        .sessions
        .rotate_refresh(&old_hash, h.rotation())
        .await
        .unwrap();
    let RefreshRotationOutcome::ReuseDetected {
        session_id,
        family_id,
    } = replay
    else {
        panic!("expected ReuseDetected, got {replay:?}");
    };
    assert_eq!(session_id, session.id);
    assert_eq!(family_id, Some(family));

    assert!(
        h.sessions
            .get(session.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    assert!(
        h.sessions
            .get(sibling.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    assert!(
        !h.sessions
            .get(unrelated.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );

    // The token minted by the legitimate rotation is now dead too.
    let live_hash = h
        .sessions
        .get(session.id)
        .await
        .unwrap()
        .unwrap()
        .refresh_token_hash;
    let after = h
        .sessions
        .rotate_refresh(&live_hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(after, RefreshRotationOutcome::Revoked { session_id } if session_id == session.id),
        "expected Revoked, got {after:?}"
    );
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_without_family_revokes_only_that_session() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.session(&h.rotating, None);
    let other = h.session(&h.rotating, None);
    let old_hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();
    h.sessions.create(&other).await.unwrap();

    let first = h
        .sessions
        .rotate_refresh(&old_hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(first, RefreshRotationOutcome::Rotated(_)),
        "expected Rotated, got {first:?}"
    );
    let replay = h
        .sessions
        .rotate_refresh(&old_hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(
            replay,
            RefreshRotationOutcome::ReuseDetected { session_id, family_id: None }
                if session_id == session.id
        ),
        "expected ReuseDetected without family, got {replay:?}"
    );
    assert!(
        h.sessions
            .get(session.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    assert!(!h.sessions.get(other.id).await.unwrap().unwrap().is_revoked);
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_rotating_client_is_extended_without_spending() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.session(&h.kept, Some(Uuid::new_v4()));
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let rotation = h.rotation();
    let new_hash = rotation.new_refresh_hash.clone();
    let extended_to = Utc::now() + SessionLifetime::native().idle;
    let outcome = h.sessions.rotate_refresh(&hash, rotation).await.unwrap();

    let RefreshRotationOutcome::Extended(extended) = outcome else {
        panic!("expected Extended, got {outcome:?}");
    };
    assert_eq!(extended.id, session.id);
    assert_eq!(extended.refresh_token_hash, hash);
    assert_eq!(extended.rotation_count, 0);
    assert!(close_to(extended.expires_at, extended_to));

    let stored = h.sessions.get(session.id).await.unwrap().unwrap();
    assert_eq!(stored.refresh_token_hash, hash);
    assert_ne!(stored.refresh_token_hash, new_hash);
    assert!(close_to(stored.expires_at, extended_to));
    assert!(h.spent_rows(&hash).await.is_empty());

    // The same token keeps working.
    let again = h
        .sessions
        .rotate_refresh(&hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(again, RefreshRotationOutcome::Extended(_)),
        "expected Extended on second use, got {again:?}"
    );
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_hash_is_invalid() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let outcome = h
        .sessions
        .rotate_refresh(&format!("never-issued-{}", Uuid::new_v4()), h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(outcome, RefreshRotationOutcome::Invalid),
        "expected Invalid, got {outcome:?}"
    );
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_session_is_deleted() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let mut session = h.session(&h.rotating, Some(Uuid::new_v4()));
    session.expires_at = Utc::now() - Duration::hours(1);
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let outcome = h
        .sessions
        .rotate_refresh(&hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(outcome, RefreshRotationOutcome::Expired),
        "expected Expired, got {outcome:?}"
    );
    assert!(h.sessions.get(session.id).await.unwrap().is_none());
    assert!(h.spent_rows(&hash).await.is_empty());
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_session_is_rejected_and_not_rotated() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let mut session = h.session(&h.rotating, Some(Uuid::new_v4()));
    session.is_revoked = true;
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let outcome = h
        .sessions
        .rotate_refresh(&hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(outcome, RefreshRotationOutcome::Revoked { session_id } if session_id == session.id),
        "expected Revoked, got {outcome:?}"
    );
    let stored = h.sessions.get(session.id).await.unwrap().unwrap();
    assert_eq!(stored.refresh_token_hash, hash);
    assert_eq!(stored.rotation_count, 0);
    assert!(h.spent_rows(&hash).await.is_empty());
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_rotations_do_not_end_a_session() {
    let Some(h) = Harness::new().await else {
        return;
    };
    // A browser tab open all day refreshes every 15 minutes: well over 50 times.
    let mut session = h.session(&h.rotating, Some(Uuid::new_v4()));
    session.rotation_count = 60;
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let outcome = h
        .sessions
        .rotate_refresh(&hash, h.rotation())
        .await
        .unwrap();
    let RefreshRotationOutcome::Rotated(rotated) = outcome else {
        panic!("expected Rotated, got {outcome:?}");
    };
    assert_eq!(rotated.rotation_count, 61);
    assert!(!rotated.is_revoked);
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_past_its_absolute_lifetime_ends() {
    let Some(h) = Harness::new().await else {
        return;
    };
    // Signed in on the website 25 hours ago and used a minute ago: past the 24 h cap.
    let mut session = h.session(&h.rotating, Some(Uuid::new_v4()));
    session.created_at = Utc::now() - Duration::hours(25);
    session.last_used = Utc::now() - Duration::minutes(1);
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let outcome = h
        .sessions
        .rotate_refresh(&hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(outcome, RefreshRotationOutcome::Expired),
        "expected Expired, got {outcome:?}"
    );
    assert!(h.sessions.get(session.id).await.unwrap().is_none());
    assert!(h.spent_rows(&hash).await.is_empty());
    h.cleanup.run().await;
}

/// Two presentations of the same token at the same instant.
///
/// Observed behaviour: the loser blocks on the winner's `FOR UPDATE` row lock;
/// once the winner commits, the loser's `WHERE refresh_token_hash = $1`
/// re-check no longer matches, and the spent row written in the winner's
/// transaction is visible, so the loser gets `ReuseDetected` (never `Invalid`)
/// and the family is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_presentations_rotate_exactly_once() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let family = Uuid::new_v4();
    let session = h.session(&h.rotating, Some(family));
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let sessions = Arc::new(h.sessions);
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let sessions = Arc::clone(&sessions);
        let barrier = Arc::clone(&barrier);
        let hash = hash.clone();
        let rotation = RefreshRotation {
            new_refresh_hash: format!("new-{}", Uuid::new_v4()),
        };
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            sessions.rotate_refresh(&hash, rotation).await.unwrap()
        }));
    }
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }

    let rotated = outcomes
        .iter()
        .filter(|o| matches!(o, RefreshRotationOutcome::Rotated(_)))
        .count();
    let reused = outcomes
        .iter()
        .filter(|o| matches!(o, RefreshRotationOutcome::ReuseDetected { .. }))
        .count();
    assert_eq!(rotated, 1, "exactly one Rotated expected: {outcomes:?}");
    assert_eq!(reused, 1, "the loser must see ReuseDetected: {outcomes:?}");

    let spent: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT session_id, family_id FROM session_refresh_spent WHERE token_hash = $1",
    )
    .bind(&hash)
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(spent, vec![(session.id, Some(family))]);
    // The family (including the freshly rotated session) is revoked by the loser.
    assert!(sessions.get(session.id).await.unwrap().unwrap().is_revoked);
    h.cleanup.run().await;
}

fn assurance() -> lullaby_common::SessionAssurance {
    lullaby_common::SessionAssurance {
        amr: vec!["pwd".into(), "otp".into()],
        acr: Some("urn:lullaby:strong".into()),
        auth_time: Some(Utc::now()),
    }
}

async fn exchange(
    sessions: &SessionStore,
    refresh_hash: &str,
    secret_hash: &str,
) -> BrowserExchange {
    sessions
        .convert_to_browser(
            refresh_hash,
            secret_hash,
            &format!("discarded-{}", Uuid::new_v4()),
            &assurance(),
            None,
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchange_converts_once_and_the_cookie_finds_the_session() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.hosted_session(Some(Uuid::new_v4()));
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let secret = format!("secret-{}", Uuid::new_v4());
    let BrowserExchange::Converted(converted) = exchange(&h.sessions, &hash, &secret).await else {
        panic!("first exchange must convert");
    };
    assert_eq!(converted.id, session.id);
    assert_ne!(
        converted.refresh_token_hash, hash,
        "the refresh hash is discarded"
    );

    let found = h
        .sessions
        .get_by_browser_secret(&secret)
        .await
        .unwrap()
        .expect("found");
    assert_eq!(found.session.id, session.id);
    assert_eq!(
        found.session.assurance.acr.as_deref(),
        Some("urn:lullaby:strong")
    );
    assert_eq!(
        found.session.assurance.amr,
        vec!["pwd".to_string(), "otp".to_string()]
    );
    assert!(h
        .sessions
        .get_by_browser_secret("nope")
        .await
        .unwrap()
        .is_none());
    // The old refresh token can no longer be rotated: it is spent.
    let rotated = h
        .sessions
        .rotate_refresh(&hash, h.rotation())
        .await
        .unwrap();
    assert!(
        matches!(rotated, RefreshRotationOutcome::ReuseDetected { .. }),
        "{rotated:?}"
    );
    assert!(
        h.sessions
            .get(session.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaying_the_exchanged_token_revokes_the_session() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.hosted_session(None);
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();
    let secret = format!("secret-{}", Uuid::new_v4());
    assert!(matches!(
        exchange(&h.sessions, &hash, &secret).await,
        BrowserExchange::Converted(_)
    ));
    let again = exchange(&h.sessions, &hash, &format!("other-{}", Uuid::new_v4())).await;
    assert!(
        matches!(again, BrowserExchange::Replayed { session_id } if session_id == session.id),
        "{again:?}"
    );
    assert!(
        h.sessions
            .get(session.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    );
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchange_refuses_unknown_revoked_native_app_and_ended_sessions_without_changes() {
    let Some(h) = Harness::new().await else {
        return;
    };
    assert!(matches!(
        exchange(&h.sessions, "never-issued", "s0").await,
        BrowserExchange::Invalid
    ));

    let native = h.session(&h.kept, None);
    h.sessions.create(&native).await.unwrap();
    assert!(matches!(
        exchange(&h.sessions, &native.refresh_token_hash, "s1").await,
        BrowserExchange::Invalid
    ));
    assert!(h
        .sessions
        .get_by_browser_secret("s1")
        .await
        .unwrap()
        .is_none());

    let mut revoked = h.hosted_session(None);
    revoked.is_revoked = true;
    h.sessions.create(&revoked).await.unwrap();
    assert!(matches!(
        exchange(&h.sessions, &revoked.refresh_token_hash, "s2").await,
        BrowserExchange::Invalid
    ));

    let mut ended = h.hosted_session(None);
    ended.expires_at = Utc::now() - Duration::minutes(1);
    h.sessions.create(&ended).await.unwrap();
    assert!(matches!(
        exchange(&h.sessions, &ended.refresh_token_hash, "s3").await,
        BrowserExchange::Invalid
    ));
    // An app's web session (here the website BFF's) is not the hosted sign-in's.
    let website = h.session(&h.rotating, None);
    h.sessions.create(&website).await.unwrap();
    assert!(matches!(
        exchange(&h.sessions, &website.refresh_token_hash, "s4").await,
        BrowserExchange::Invalid
    ));
    // A native-class session is refused even with no client: the class is the row's.
    let native_hosted = h.hosted_session(None).with_native(true);
    h.sessions.create(&native_hosted).await.unwrap();
    assert!(matches!(
        exchange(&h.sessions, &native_hosted.refresh_token_hash, "s5").await,
        BrowserExchange::Invalid
    ));
    // Nothing was spent by a refused exchange: the native token still rotates.
    assert!(h.spent_rows(&native.refresh_token_hash).await.is_empty());
    assert!(h.spent_rows(&website.refresh_token_hash).await.is_empty());
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchange_refuses_an_access_token_of_another_session() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.hosted_session(None);
    h.sessions.create(&session).await.unwrap();
    let outcome = h
        .sessions
        .convert_to_browser(
            &session.refresh_token_hash,
            "s9",
            "d9",
            &assurance(),
            Some(Uuid::new_v4()),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, BrowserExchange::Invalid), "{outcome:?}");
    assert!(h
        .sessions
        .get_by_browser_secret("s9")
        .await
        .unwrap()
        .is_none());
    assert!(h.spent_rows(&session.refresh_token_hash).await.is_empty());
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_exchanges_convert_exactly_once() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.hosted_session(Some(Uuid::new_v4()));
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();

    let sessions = Arc::new(h.sessions);
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for i in 0..2 {
        let sessions = Arc::clone(&sessions);
        let barrier = Arc::clone(&barrier);
        let hash = hash.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            exchange(&sessions, &hash, &format!("race-{i}-{}", Uuid::new_v4())).await
        }));
    }
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }
    let converted = outcomes
        .iter()
        .filter(|o| matches!(o, BrowserExchange::Converted(_)))
        .count();
    let replayed = outcomes
        .iter()
        .filter(|o| matches!(o, BrowserExchange::Replayed { .. }))
        .count();
    assert_eq!(converted, 1, "{outcomes:?}");
    assert_eq!(replayed, 1, "the loser sees the spent token: {outcomes:?}");
    assert!(sessions.get(session.id).await.unwrap().unwrap().is_revoked);
    h.cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn touch_is_conditional_and_revoke_ends_the_session() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.hosted_session(None);
    h.sessions.create(&session).await.unwrap();
    let secret = format!("secret-{}", Uuid::new_v4());
    exchange(&h.sessions, &session.refresh_token_hash, &secret).await;

    let before = h.sessions.get(session.id).await.unwrap().unwrap();
    let now = Utc::now();
    h.sessions
        .touch_browser_session(session.id, now, now + Duration::minutes(30))
        .await
        .unwrap();
    let after = h.sessions.get(session.id).await.unwrap().unwrap();
    assert_eq!(
        after.last_used, before.last_used,
        "a touch within a minute writes nothing"
    );

    let later = now + Duration::minutes(5);
    h.sessions
        .touch_browser_session(session.id, later, later + Duration::minutes(30))
        .await
        .unwrap();
    let after = h.sessions.get(session.id).await.unwrap().unwrap();
    assert!(close_to(after.last_used, later));

    assert!(h.sessions.revoke_session(session.id).await.unwrap());
    assert!(!h.sessions.revoke_session(session.id).await.unwrap());
    let found = h
        .sessions
        .get_by_browser_secret(&secret)
        .await
        .unwrap()
        .unwrap();
    assert!(found.session.is_revoked);
    h.cleanup.run().await;
}

/// Rotation follows the session's client as it is set now, and a session whose client is unknown
/// (deleted, or never registered) rotates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_follows_the_clients_current_setting() {
    let Some(h) = Harness::new().await else {
        return;
    };
    let session = h.session(&h.kept, Some(Uuid::new_v4()));
    let hash = session.refresh_token_hash.clone();
    h.sessions.create(&session).await.unwrap();
    assert!(matches!(
        h.sessions
            .rotate_refresh(&hash, h.rotation())
            .await
            .unwrap(),
        RefreshRotationOutcome::Extended(_)
    ));

    // The administrator turns rotation on: the next refresh rotates.
    let mut client = h.storage.clients().get(&h.kept).await.unwrap().unwrap();
    client.rotate_refresh_tokens = true;
    h.storage.clients().upsert(&client).await.unwrap();
    let rotation = h.rotation();
    let new_hash = rotation.new_refresh_hash.clone();
    let RefreshRotationOutcome::Rotated(rotated) =
        h.sessions.rotate_refresh(&hash, rotation).await.unwrap()
    else {
        panic!("expected Rotated once the client rotates");
    };
    assert_eq!(rotated.refresh_token_hash, new_hash);
    assert_eq!(h.spent_rows(&hash).await.len(), 1);
    // The class was recorded at creation and does not follow the client.
    assert!(rotated.native);

    let orphan = h.session(&format!("gone-{}", Uuid::new_v4()), None);
    let orphan_hash = orphan.refresh_token_hash.clone();
    h.sessions.create(&orphan).await.unwrap();
    assert!(matches!(
        h.sessions
            .rotate_refresh(&orphan_hash, h.rotation())
            .await
            .unwrap(),
        RefreshRotationOutcome::Rotated(_)
    ));
    h.cleanup.run().await;
}

struct TestCleanup {
    pool: PgPool,
    user_id: Uuid,
    clients: Vec<String>,
}

impl TestCleanup {
    /// Sessions and session_refresh_spent rows go with ON DELETE CASCADE. If a
    /// test panics before this runs, the rows carry unique markers and are
    /// harmless.
    async fn run(&self) {
        let _ = sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(self.user_id)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("DELETE FROM oauth_clients WHERE id = ANY($1)")
            .bind(&self.clients)
            .execute(&self.pool)
            .await;
        self.pool.close().await;
    }
}
