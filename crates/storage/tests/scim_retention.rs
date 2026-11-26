//! DB-backed tests for the retention and erasure of directory data (enterprise SSO phase E, E9,
//! migration 094): both classes are seeded at 30 days with a legal basis, each purge removes only
//! what is old enough, and erasing an account scrubs every identifying column of its directory
//! rows and lists the table in the proof.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::config::RetentionConfig;
use lullaby_common::{Organization, User};
use lullaby_storage::erasure::{ExecuteOutcome, ERASURE_EXTRA_TABLES};
use lullaby_storage::retention::{class, is_guarded, validate_days};
use lullaby_storage::scim::{NewRequestError, NewScimUser, ScimDirectory, ScimUser};
use lullaby_storage::Storage;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

struct Env {
    storage: Storage,
    raw: PgPool,
}

async fn env() -> Option<Env> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let raw = PgPool::connect(&url).await.unwrap();
    Some(Env { storage, raw })
}

async fn directory(env: &Env) -> (Organization, ScimDirectory) {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Ret {tag}"), format!("ret-{tag}"), Uuid::new_v4());
    env.storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let mut tx = env.storage.begin().await.unwrap();
    let dir = env
        .storage
        .scim()
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (org, dir)
}

async fn scim_user(
    env: &Env,
    dir: &ScimDirectory,
    name: &str,
    account: Option<Uuid>,
    email: Option<&str>,
) -> ScimUser {
    let resource = json!({"userName": name, "emails": [{"type": "work", "value": email}], "name": {"givenName": "Asha"}});
    let mut tx = env.storage.begin().await.unwrap();
    let u = env
        .storage
        .scim()
        .insert_user_in(
            &mut tx,
            &NewScimUser {
                directory_id: dir.id,
                user_id: account,
                user_name: name,
                external_id: Some(&format!("ext-{name}")),
                work_email: email,
                active: true,
                display_name: Some("Asha Rao"),
                link_state: if account.is_some() {
                    "created"
                } else {
                    "pending_link"
                },
                resource: &resource,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    u
}

#[tokio::test]
async fn both_classes_are_seeded_at_thirty_days_with_a_legal_basis_and_are_not_guarded() {
    let Some(env) = env().await else { return };
    let store = env.storage.retention();
    for c in [class::SCIM_DELETED_RESOURCES, class::SCIM_REQUEST_ERRORS] {
        let policy = store
            .get(c)
            .await
            .unwrap()
            .expect("migration 094 seeds the class");
        assert_eq!(policy.retain_days, 30, "{c}");
        assert!(!policy.legal_basis.is_empty(), "{c}");
        assert!(!is_guarded(c));
        validate_days(c, 0).unwrap();
        validate_days(c, 7).unwrap();
        assert!(validate_days(c, 36_501).is_err());
        let schedule = store.schedule(&RetentionConfig::default()).await.unwrap();
        assert_eq!(schedule.days(c), Some(30), "{c}");
        assert!(store
            .get_all()
            .await
            .unwrap()
            .iter()
            .any(|p| p.data_class == c));
    }
}

#[tokio::test]
async fn the_purges_remove_only_what_is_old_enough() {
    let Some(env) = env().await else { return };
    let (org, dir) = directory(&env).await;
    let old = scim_user(&env, &dir, "old", None, None).await;
    let recent = scim_user(&env, &dir, "recent", None, None).await;
    let live = scim_user(&env, &dir, "live", None, None).await;
    let mut tx = env.storage.begin().await.unwrap();
    for u in [&old, &recent] {
        env.storage
            .scim()
            .soft_delete_user_in(&mut tx, dir.id, u.id)
            .await
            .unwrap();
    }
    let group = env
        .storage
        .scim()
        .insert_group_in(&mut tx, dir.id, "G", None, &json!({}))
        .await
        .unwrap();
    env.storage
        .scim()
        .soft_delete_group_in(&mut tx, dir.id, group.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE scim_users SET deleted_at = NOW() - INTERVAL '40 days' WHERE id = $1")
        .bind(old.id)
        .execute(&env.raw)
        .await
        .unwrap();
    sqlx::query("UPDATE scim_groups SET deleted_at = NOW() - INTERVAL '40 days' WHERE id = $1")
        .bind(group.id)
        .execute(&env.raw)
        .await
        .unwrap();

    let cutoff = Utc::now() - Duration::days(30);
    let removed = env
        .storage
        .retention()
        .purge_scim_deleted_resources(cutoff)
        .await
        .unwrap();
    assert!(removed >= 2, "the old user and the old group: {removed}");
    let exists = |id: Uuid| {
        let raw = env.raw.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM scim_users WHERE id = $1)")
                .bind(id)
                .fetch_one(&raw)
                .await
                .unwrap()
        }
    };
    assert!(!exists(old.id).await, "past the cutoff");
    assert!(exists(recent.id).await, "deleted less than 30 days ago");
    assert!(exists(live.id).await, "never deleted");
    let group_left: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM scim_groups WHERE id = $1)")
            .bind(group.id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert!(!group_left);

    // Request errors.
    for _ in 0..2 {
        env.storage
            .scim()
            .record_request_error(&NewRequestError {
                directory_id: dir.id,
                token_id: None,
                method: "POST",
                route: "/Users",
                status: 409,
                scim_type: Some("uniqueness"),
                detail: None,
            })
            .await
            .unwrap();
    }
    sqlx::query("UPDATE scim_request_errors SET at = NOW() - INTERVAL '40 days' WHERE id = (SELECT MIN(id) FROM scim_request_errors WHERE directory_id = $1)")
        .bind(dir.id).execute(&env.raw).await.unwrap();
    env.storage
        .retention()
        .purge_scim_request_errors(cutoff)
        .await
        .unwrap();
    let left = env
        .storage
        .scim()
        .last_request_errors(dir.id, 20)
        .await
        .unwrap();
    assert_eq!(left.len(), 1, "only the recent one stays");
    let _ = env
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}

#[tokio::test]
async fn erasing_an_account_scrubs_every_identifying_column_of_its_directory_rows() {
    let Some(env) = env().await else { return };
    assert!(ERASURE_EXTRA_TABLES.contains(&"scim_users"));
    let (org, dir) = directory(&env).await;
    let email = format!("erase-{}@example.invalid", Uuid::new_v4().simple());
    let mut person = User::new(email.clone(), "hash".into());
    person.email_verified = true;
    person.created_at = Utc::now() - Duration::days(1000);
    env.storage.users().create(&person).await.unwrap();
    let held = scim_user(&env, &dir, "held@x.in", Some(person.id), Some(&email)).await;
    // A row the person does not hold but that carries their address (a pending link).
    let waiting = scim_user(&env, &dir, "waiting@x.in", None, Some(&email)).await;
    let stranger = scim_user(
        &env,
        &dir,
        "stranger@x.in",
        None,
        Some("someone-else@example.invalid"),
    )
    .await;
    let mut tx = env.storage.begin().await.unwrap();
    let group = env
        .storage
        .scim()
        .insert_group_in(&mut tx, dir.id, "G", None, &json!({}))
        .await
        .unwrap();
    for u in [&held, &waiting, &stranger] {
        env.storage
            .scim()
            .add_member_in(&mut tx, dir.id, group.id, u.id)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let erasure = env.storage.erasure();
    let t0 = Utc::now();
    let job = erasure
        .create_job(person.id, t0)
        .await
        .unwrap()
        .expect("a job");
    assert!(erasure
        .mark_notified(job.id, t0 + Duration::minutes(5))
        .await
        .unwrap());
    let ExecuteOutcome::Executed { proof } = erasure
        .execute(job.id, t0 + Duration::hours(49))
        .await
        .unwrap()
    else {
        panic!("the job did not run");
    };
    assert!(
        proof["tables"].get("scim_users").is_some(),
        "the proof lists scim_users"
    );
    assert_eq!(proof["tables"]["scim_users"], 2);

    for u in [&held, &waiting] {
        let row = env
            .storage
            .scim()
            .user(dir.id, u.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.user_name, format!("erased-{}", u.id));
        assert_eq!(
            (
                row.work_email.clone(),
                row.display_name.clone(),
                row.external_id.clone(),
                row.user_id
            ),
            (None, None, None, None)
        );
        assert_eq!(row.resource, json!({}));
        assert!(!row.active);
        assert_eq!(row.link_state, "unlinked");
        assert!(row.deleted_at.is_some());
    }
    let untouched = env
        .storage
        .scim()
        .user(dir.id, stranger.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(untouched.user_name, "stranger@x.in");
    assert!(untouched.deleted_at.is_none());
    assert_eq!(
        env.storage
            .scim()
            .member_ids(dir.id, group.id)
            .await
            .unwrap(),
        vec![stranger.id]
    );
    let _ = env
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}

#[tokio::test]
async fn queue_statistics_count_pending_and_failed_rows_and_the_oldest_deactivation() {
    let Some(env) = env().await else { return };
    let (org, dir) = directory(&env).await;
    let a = scim_user(&env, &dir, "a", None, None).await;
    let b = scim_user(&env, &dir, "b", None, None).await;
    let mut tx = env.storage.begin().await.unwrap();
    env.storage
        .scim()
        .enqueue_in(&mut tx, dir.id, a.id)
        .await
        .unwrap();
    env.storage
        .scim()
        .enqueue_in(&mut tx, dir.id, b.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE scim_recompute_queue SET status = 'failed' WHERE scim_user_id = $1")
        .bind(b.id)
        .execute(&env.raw)
        .await
        .unwrap();
    sqlx::query("UPDATE scim_recompute_queue SET created_at = NOW() - INTERVAL '2 minutes' WHERE scim_user_id = $1").bind(a.id).execute(&env.raw).await.unwrap();
    sqlx::query("UPDATE scim_users SET active = FALSE, deactivated_at = NOW() - INTERVAL '90 seconds' WHERE id = $1").bind(a.id).execute(&env.raw).await.unwrap();
    let stats = env.storage.scim().queue_stats().await.unwrap();
    assert!(stats.pending >= 1 && stats.failed >= 1, "{stats:?}");
    assert!(stats.oldest_pending_secs >= 119, "{stats:?}");
    assert!(stats.oldest_deactivation_waiting_secs >= 89, "{stats:?}");
    let _ = env
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}
