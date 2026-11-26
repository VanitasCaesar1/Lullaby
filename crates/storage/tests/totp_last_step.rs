//! DB-backed: `UserStore::claim_totp_step` (migration 061) accepts each authenticator time step
//! once and only steps later than the last one, also when requests race.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use lullaby_common::User;
use lullaby_storage::Storage;
use support::test_url;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_step_is_accepted_once_and_only_forwards() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let users = storage.users();
    let user = User::new(
        format!("totp-step-{}@example.invalid", uuid::Uuid::new_v4()),
        String::new(),
    );
    users.create(&user).await.unwrap();

    let step = 58_000_000_i64;
    assert!(users.claim_totp_step(user.id, step).await.unwrap());
    assert!(
        !users.claim_totp_step(user.id, step).await.unwrap(),
        "same step twice"
    );
    assert!(
        !users.claim_totp_step(user.id, step - 1).await.unwrap(),
        "an earlier step"
    );
    assert!(users.claim_totp_step(user.id, step + 1).await.unwrap());

    // Ten requests with the same code at once: exactly one wins.
    let race: Vec<_> = (0..10)
        .map(|_| {
            let users = storage.users();
            let id = user.id;
            tokio::spawn(async move { users.claim_totp_step(id, step + 5).await.unwrap() })
        })
        .collect();
    let mut wins = 0;
    for handle in race {
        if handle.await.unwrap() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);

    // A new secret starts over: an earlier step counts again.
    users.reset_totp_step(user.id).await.unwrap();
    assert!(users.claim_totp_step(user.id, step).await.unwrap());

    users.delete(user.id).await.unwrap();
}
