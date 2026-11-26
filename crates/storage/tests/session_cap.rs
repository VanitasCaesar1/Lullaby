//! DB-backed tests for an organization's session cap (enterprise SSO design, Phase B, B7): the
//! store stamps it at creation from the organization a session acts in, keeps the stricter one on
//! an organization switch, never loses it to `update`, and a restamp ends an over-cap session.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` points at a database
//! whose name starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails.

mod support;

use chrono::{DateTime, Duration, Utc};
use treato_common::{Organization, Session, SessionLifetime, User};
use treato_storage::{RefreshRotation, RefreshRotationOutcome, Storage};
use uuid::Uuid;

fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

async fn org(storage: &Storage, cap_hours: u32, idle_minutes: u32) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let mut org = Organization::new(format!("Cap {tag}"), format!("cap-{tag}"), Uuid::new_v4());
    org.settings.session_cap_hours = cap_hours;
    org.settings.session_idle_minutes = idle_minutes;
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

/// A session of `user` signed in `age` ago, valid for a day, acting in `org` (bound when `bound`).
fn session(user: &User, org: Option<&Organization>, bound: bool, age: Duration) -> Session {
    let now = Utc::now();
    let mut s = Session::new(
        user.id,
        format!("cap-{}", Uuid::new_v4()),
        micros(now + Duration::days(1)),
    );
    s.created_at = micros(now - age);
    s.last_used = micros(now);
    if let Some(org) = org {
        if bound {
            s.sso_org_id = Some(org.id);
        } else {
            s.org_id = Some(org.id);
        }
    }
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cap_is_stamped_kept_and_restamped() {
    let Some(url) = support::test_url() else {
        return;
    };
    let storage = Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let sessions = storage.sessions();
    let user = User::new(
        format!("cap-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    let strict = org(&storage, 8, 30).await;
    let loose = org(&storage, 72, 0).await;
    let none = org(&storage, 0, 0).await;

    // Bound and org-scoped sessions are stamped from their organization; an unbound one is not.
    let bound = session(&user, Some(&strict), true, Duration::minutes(1));
    sessions.create(&bound).await.unwrap();
    let got = sessions.get(bound.id).await.unwrap().unwrap();
    assert_eq!(got.org_cap_at, Some(bound.created_at + Duration::hours(8)));
    assert_eq!(got.org_idle_secs, Some(1800));
    assert_eq!(got.expires_at, bound.created_at + Duration::hours(8));
    let plain = session(&user, None, false, Duration::minutes(1));
    sessions.create(&plain).await.unwrap();
    let got = sessions.get(plain.id).await.unwrap().unwrap();
    assert_eq!((got.org_cap_at, got.org_idle_secs), (None, None));
    assert_eq!(got.expires_at, plain.expires_at);
    let free = session(&user, Some(&none), false, Duration::minutes(1));
    sessions.create(&free).await.unwrap();
    assert_eq!(
        sessions.get(free.id).await.unwrap().unwrap().org_cap_at,
        None
    );

    // Switching into a looser organization keeps the stricter stamps; into a stricter one
    // tightens them.
    let scoped = session(&user, Some(&strict), false, Duration::minutes(1));
    sessions.create(&scoped).await.unwrap();
    sessions
        .set_org(scoped.id, loose.id, "clinic")
        .await
        .unwrap();
    let got = sessions.get(scoped.id).await.unwrap().unwrap();
    assert_eq!(got.org_id, Some(loose.id));
    assert_eq!(got.org_cap_at, Some(scoped.created_at + Duration::hours(8)));
    assert_eq!(got.org_idle_secs, Some(1800));
    sessions
        .set_org(plain.id, strict.id, "clinic")
        .await
        .unwrap();
    let got = sessions.get(plain.id).await.unwrap().unwrap();
    assert_eq!(got.org_cap_at, Some(plain.created_at + Duration::hours(8)));
    assert_eq!(got.expires_at, plain.created_at + Duration::hours(8));

    // A read-modify-write through `update` leaves the stamps alone.
    let mut stale = sessions.get(bound.id).await.unwrap().unwrap();
    stale.org_cap_at = None;
    stale.org_idle_secs = None;
    stale.device_name = Some("Phone".into());
    sessions.update(&stale).await.unwrap();
    let got = sessions.get(bound.id).await.unwrap().unwrap();
    assert_eq!(got.org_cap_at, Some(bound.created_at + Duration::hours(8)));
    assert_eq!(got.org_idle_secs, Some(1800));

    // A session older than a newly tightened cap ends at once.
    let old = session(&user, Some(&strict), true, Duration::hours(5));
    sessions.create(&old).await.unwrap();
    assert!(!sessions.get(old.id).await.unwrap().unwrap().is_expired());
    let mut tx = storage.begin().await.unwrap();
    let stamped = sessions
        .restamp_org_in(&mut tx, strict.id, Some(Duration::hours(1)), None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(stamped >= 2, "{stamped}");
    let got = sessions.get(old.id).await.unwrap().unwrap();
    assert!(got.is_expired(), "{:?}", got.expires_at);
    assert_eq!(
        got.org_idle_secs, None,
        "relaxing the idle limit is allowed here"
    );

    // A refresh of a session past the organization's 8-hour cap is refused and the session
    // deleted.
    let capped = session(&user, Some(&strict), true, Duration::hours(9));
    sessions.create(&capped).await.unwrap();
    let outcome = sessions
        .rotate_refresh(
            &capped.refresh_token_hash,
            RefreshRotation {
                new_refresh_hash: format!("next-{}", Uuid::new_v4()),
                lifetime: |_| SessionLifetime::native(),
                is_non_rotating_client: |_| false,
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, RefreshRotationOutcome::Expired),
        "{outcome:?}"
    );

    for o in [&strict, &loose, &none] {
        let _ = storage.organizations().delete_organization(o.id).await;
    }
    let _ = storage.users().delete(user.id).await;
}
