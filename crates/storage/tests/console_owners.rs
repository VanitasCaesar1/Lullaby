//! DB-backed tests of the last-owner rule (console team roles design A.5): the last active Owner
//! cannot be demoted or suspended, a bulk suspension never leaves zero Owners, and concurrent
//! writes through different rows leave exactly one.
//!
//! The rule counts every Owner in `users`, so these tests run in a schema of their own
//! (`console_owners_test`, created here, migrated on first connect) and one at a time. Skipped
//! (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*`
//! database; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::sync::Arc;

use lullaby_common::config::DatabaseConfig;
use lullaby_common::user::UserStatus;
use lullaby_common::verification::UserRole;
use lullaby_common::User;
use lullaby_storage::test_db::{ensure_schema, url_in_schema};
use lullaby_storage::{GuardedWrite, Storage};
use tokio::sync::{Barrier, Mutex, MutexGuard};
use uuid::Uuid;

const SCHEMA: &str = "console_owners_test";
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

struct Fixture {
    url: String,
    storage: Storage,
    ids: Vec<Uuid>,
    _guard: MutexGuard<'static, ()>,
}

async fn fixture() -> Option<Fixture> {
    let base = support::test_url()?;
    let guard = ONE_AT_A_TIME.lock().await;
    ensure_schema(&base, SCHEMA).await.unwrap();
    let storage = Storage::connect(&url_in_schema(&base, SCHEMA), &DatabaseConfig::default())
        .await
        .unwrap();
    // Nobody from an earlier, failed run is an Owner.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url_in_schema(&base, SCHEMA))
        .await
        .unwrap();
    sqlx::query("UPDATE users SET role = 'user' WHERE role <> 'user'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    Some(Fixture {
        url: url_in_schema(&base, SCHEMA),
        storage,
        ids: Vec::new(),
        _guard: guard,
    })
}

impl Fixture {
    async fn user(&mut self, role: UserRole, status: UserStatus) -> Uuid {
        let mut user = User::new(
            format!("owners-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.role = role;
        user.status = status;
        // A console role goes only to a verified address.
        user.email_verified = true;
        self.storage.users().create(&user).await.unwrap();
        self.ids.push(user.id);
        user.id
    }

    async fn role(&self, id: Uuid) -> UserRole {
        self.storage.users().get(id).await.unwrap().unwrap().role
    }

    async fn status(&self, id: Uuid) -> UserStatus {
        self.storage.users().get(id).await.unwrap().unwrap().status
    }

    async fn active_owners(&self) -> usize {
        let mut n = 0;
        for id in &self.ids {
            let Some(u) = self.storage.users().get(*id).await.unwrap() else {
                continue;
            };
            if u.role == UserRole::SuperAdmin && u.status == UserStatus::Active {
                n += 1;
            }
        }
        n
    }

    /// Write one column of a test account that the `User` constructor cannot set.
    async fn set(&self, id: Uuid, assignment: &str) {
        self.exec(&format!("UPDATE users SET {assignment} WHERE id = $1"), id)
            .await;
    }

    /// Run one statement that takes the account id as `$1`.
    async fn exec(&self, sql: &str, id: Uuid) {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.url)
            .await
            .unwrap();
        sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
        pool.close().await;
    }

    async fn cleanup(self) {
        for id in &self.ids {
            let _ = self.storage.users().delete(*id).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_owner_cannot_be_demoted_or_suspended() {
    let Some(mut f) = fixture().await else { return };
    let only = f.user(UserRole::SuperAdmin, UserStatus::Active).await;

    let change = f
        .storage
        .users()
        .change_console_role(only, UserRole::Admin)
        .await
        .unwrap();
    assert_eq!(change.outcome, GuardedWrite::LastOwner);
    assert_eq!(change.from, Some(UserRole::SuperAdmin));
    let out = f
        .storage
        .users()
        .set_status_guarded(&[only], UserStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(out, vec![(only, GuardedWrite::LastOwner)]);
    assert_eq!(
        (f.role(only).await, f.status(only).await),
        (UserRole::SuperAdmin, UserStatus::Active)
    );

    // A second Owner makes the first one demotable, and then the second is the last.
    let second = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
    let change = f
        .storage
        .users()
        .change_console_role(only, UserRole::Admin)
        .await
        .unwrap();
    assert_eq!(change.outcome, GuardedWrite::Written);
    assert_eq!(f.role(only).await, UserRole::Admin);
    let change = f
        .storage
        .users()
        .change_console_role(second, UserRole::User)
        .await
        .unwrap();
    assert_eq!(change.outcome, GuardedWrite::LastOwner);
    assert_eq!(f.role(second).await, UserRole::SuperAdmin);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_owner_is_not_an_owner_left_and_other_changes_are_not_guarded() {
    let Some(mut f) = fixture().await else { return };
    let active = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
    let suspended = f.user(UserRole::SuperAdmin, UserStatus::Suspended).await;
    // The suspended Owner does not count: the active one is the last.
    assert_eq!(
        f.storage
            .users()
            .change_console_role(active, UserRole::Admin)
            .await
            .unwrap()
            .outcome,
        GuardedWrite::LastOwner
    );
    // Demoting the suspended one removes no active Owner.
    assert_eq!(
        f.storage
            .users()
            .change_console_role(suspended, UserRole::User)
            .await
            .unwrap()
            .outcome,
        GuardedWrite::Written
    );
    // Promoting, and changing anyone who is not an active Owner, is never refused.
    let ordinary = f.user(UserRole::User, UserStatus::Active).await;
    for role in [
        UserRole::Support,
        UserRole::ReadOnly,
        UserRole::Admin,
        UserRole::SuperAdmin,
        UserRole::User,
    ] {
        assert_eq!(
            f.storage
                .users()
                .change_console_role(ordinary, role)
                .await
                .unwrap()
                .outcome,
            GuardedWrite::Written
        );
    }
    let missing = Uuid::new_v4();
    let change = f
        .storage
        .users()
        .change_console_role(missing, UserRole::Admin)
        .await
        .unwrap();
    assert_eq!(
        (change.outcome, change.from),
        (GuardedWrite::NotFound, None)
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_suspend_never_leaves_zero_owners() {
    let Some(mut f) = fixture().await else { return };
    let owners = [
        f.user(UserRole::SuperAdmin, UserStatus::Active).await,
        f.user(UserRole::SuperAdmin, UserStatus::Active).await,
        f.user(UserRole::SuperAdmin, UserStatus::Active).await,
    ];
    let plain = f.user(UserRole::User, UserStatus::Active).await;
    let admin = f.user(UserRole::Admin, UserStatus::Active).await;

    // All three Owners and two others in one request: each Owner counts the Owners left after
    // the earlier ones, so the third is refused while the rest proceed.
    let mut ids = owners.to_vec();
    ids.extend([plain, admin]);
    let out = f
        .storage
        .users()
        .set_status_guarded(&ids, UserStatus::Suspended)
        .await
        .unwrap();
    let outcomes: Vec<GuardedWrite> = out.iter().map(|(_, o)| *o).collect();
    assert_eq!(
        outcomes,
        vec![
            GuardedWrite::Written,
            GuardedWrite::Written,
            GuardedWrite::LastOwner,
            GuardedWrite::Written,
            GuardedWrite::Written
        ]
    );
    assert_eq!(f.active_owners().await, 1);
    assert_eq!(f.status(owners[2]).await, UserStatus::Active);
    assert_eq!(f.status(plain).await, UserStatus::Suspended);

    // Reactivating is never refused.
    let out = f
        .storage
        .users()
        .set_status_guarded(&owners[..2], UserStatus::Active)
        .await
        .unwrap();
    assert!(out.iter().all(|(_, o)| *o == GuardedWrite::Written));
    assert_eq!(f.active_owners().await, 3);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspension_clears_the_lock_counters_of_the_accounts_it_writes_only() {
    let Some(mut f) = fixture().await else { return };
    let id = f.user(UserRole::User, UserStatus::Active).await;
    let mut user = f.storage.users().get(id).await.unwrap().unwrap();
    user.failed_login_attempts = 4;
    user.locked_until = Some(chrono::Utc::now() + chrono::Duration::minutes(10));
    f.storage.users().update(&user).await.unwrap();
    f.storage
        .users()
        .set_status_guarded(&[id], UserStatus::Suspended)
        .await
        .unwrap();
    let after = f.storage.users().get(id).await.unwrap().unwrap();
    assert_eq!(
        (
            after.status,
            after.failed_login_attempts,
            after.locked_until
        ),
        (UserStatus::Suspended, 0, None)
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_owners_demoting_each_other_concurrently_leave_exactly_one() {
    let Some(mut f) = fixture().await else { return };
    for round in 0..8 {
        let a = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
        let b = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
        let barrier = Arc::new(Barrier::new(2));
        let go = |target: Uuid| {
            let (storage, barrier) = (f.storage.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                storage
                    .users()
                    .change_console_role(target, UserRole::Admin)
                    .await
                    .unwrap()
                    .outcome
            })
        };
        let (x, y) = (go(a), go(b));
        let mut outcomes = vec![x.await.unwrap(), y.await.unwrap()];
        outcomes.sort_by_key(|o| format!("{o:?}"));
        assert_eq!(
            outcomes,
            vec![GuardedWrite::LastOwner, GuardedWrite::Written],
            "round {round}"
        );
        assert_eq!(f.active_owners().await, 1, "round {round}");
        // The next round starts with no Owner from this one.
        for id in [a, b] {
            let _ = f.storage.users().delete(id).await;
        }
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_suspended_while_another_is_demoted_leaves_one() {
    // Different rows: a row lock on the target of each write would not order them, so each would
    // see the other Owner still active and both would commit. The advisory lock orders them.
    let Some(mut f) = fixture().await else { return };
    for round in 0..8 {
        let a = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
        let b = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
        let barrier = Arc::new(Barrier::new(2));
        let (s1, b1) = (f.storage.clone(), barrier.clone());
        let suspend = tokio::spawn(async move {
            b1.wait().await;
            s1.users()
                .set_status_guarded(&[a], UserStatus::Suspended)
                .await
                .unwrap()[0]
                .1
        });
        let (s2, b2) = (f.storage.clone(), barrier.clone());
        let demote = tokio::spawn(async move {
            b2.wait().await;
            s2.users()
                .change_console_role(b, UserRole::Admin)
                .await
                .unwrap()
                .outcome
        });
        let (x, y) = (suspend.await.unwrap(), demote.await.unwrap());
        let mut outcomes = vec![x, y];
        outcomes.sort_by_key(|o| format!("{o:?}"));
        assert_eq!(
            outcomes,
            vec![GuardedWrite::LastOwner, GuardedWrite::Written],
            "round {round}"
        );
        assert_eq!(f.active_owners().await, 1, "round {round}");
        for id in [a, b] {
            let _ = f.storage.users().delete(id).await;
        }
    }
    f.cleanup().await;
}

/// The handler checks eligibility before it calls the store, and the account can change in
/// between. The store judges the row it has locked: an account suspended, flagged for erasure,
/// unverified, a minor or under an organization since then gets no console role, and nothing is
/// written. Demoting such an account is never refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_promotion_is_refused_for_an_account_that_stopped_being_eligible() {
    let Some(mut f) = fixture().await else { return };
    let cases: [(&str, &str); 5] = [
        ("status = 'suspended'", "The account is not active"),
        (
            "erasure_pending = TRUE",
            "The account is waiting to be erased",
        ),
        ("is_minor = TRUE", "The account belongs to a minor"),
        (
            "email_verified = FALSE",
            "The account's email address is not verified",
        ),
        (
            "managed_by_org_id = id",
            "The account is managed by an organization",
        ),
    ];
    for (assignment, why) in cases {
        let id = f.user(UserRole::User, UserStatus::Active).await;
        // Fits the handler's check ...
        assert_eq!(f.role(id).await, UserRole::User);
        // ... and then changes before the write.
        if assignment.starts_with("managed_by_org_id") {
            // The organization is the account's own id: the table wants a real one.
            f.exec(
                "INSERT INTO organizations(id,name,slug,owner_id) \
                 VALUES($1,'Console roles test',$1::text,$1)",
                id,
            )
            .await;
        }
        f.set(id, assignment).await;
        for role in [UserRole::ReadOnly, UserRole::Admin, UserRole::SuperAdmin] {
            let change = f
                .storage
                .users()
                .change_console_role(id, role)
                .await
                .unwrap();
            assert_eq!(
                format!("{:?}", change.outcome),
                format!("NotEligible({why:?})"),
                "{assignment} -> {role:?}"
            );
            assert_eq!(f.role(id).await, UserRole::User, "{assignment}");
        }
        // Taking a console role away is not a promotion.
        f.set(id, "role = 'support'").await;
        let change = f
            .storage
            .users()
            .change_console_role(id, UserRole::User)
            .await
            .unwrap();
        assert_eq!(change.outcome, GuardedWrite::Written, "{assignment}");
        assert_eq!(f.role(id).await, UserRole::User);
        f.set(id, "managed_by_org_id = NULL").await;
        f.exec("DELETE FROM organizations WHERE id = $1", id).await;
    }
    f.cleanup().await;
}

/// A merge sets its donor to `merged`; the store refuses that for any account with a console
/// role, so a role granted after the handler's check still cannot retire the last Owner.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_donor_with_a_console_role_is_never_set_to_merged() {
    let Some(mut f) = fixture().await else { return };
    let owner = f.user(UserRole::SuperAdmin, UserStatus::Active).await;
    assert!(!f.storage.merges().deactivate_donor(owner).await.unwrap());
    assert_eq!(
        (f.role(owner).await, f.status(owner).await),
        (UserRole::SuperAdmin, UserStatus::Active)
    );
    let ordinary = f.user(UserRole::User, UserStatus::Active).await;
    assert!(f.storage.merges().deactivate_donor(ordinary).await.unwrap());
    f.cleanup().await;
}
