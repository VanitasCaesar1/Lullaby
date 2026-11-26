//! DB-backed tests for custom roles across an account's erasure and an organization's archive
//! (OR5, migration 095): erasing a person removes their custom role holder rows and the proof
//! lists the table; archiving an organization keeps its roles and holders, and restoring it needs
//! nothing more.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::config::DatabaseConfig;
use lullaby_common::{MemberRole, Organization, OrganizationMember, SecretBox, User};
use lullaby_storage::erasure::ExecuteOutcome;
use lullaby_storage::org_custom_roles::NewCustomRole;
use lullaby_storage::Storage;
use sqlx::PgPool;
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn erasing_a_user_removes_their_custom_role_holder_rows_and_the_proof_lists_the_table() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::new(SecretBox::parse(T1).unwrap()));
    let pool = PgPool::connect(&url).await.unwrap();
    let orgs = storage.organizations();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Erase {tag}"),
        format!("cerase-{tag}"),
        Uuid::new_v4(),
    );
    orgs.create_organization(&org).await.unwrap();

    let mut user = User::new(
        format!("erase-{}@example.invalid", Uuid::new_v4()),
        "argon2-hash".into(),
    );
    user.email_verified = true;
    user.created_at = micros(Utc::now() - Duration::days(1000));
    user.updated_at = user.created_at;
    storage.users().create(&user).await.unwrap();
    let bystander = Uuid::new_v4();
    for id in [user.id, bystander] {
        orgs.add_member(&OrganizationMember::new(org.id, id, MemberRole::Member))
            .await
            .unwrap();
    }
    let scopes = vec!["org:members:read".to_string()];
    let role = storage
        .custom_roles()
        .create(&NewCustomRole {
            organization_id: org.id,
            slug: "erase-role",
            display_name: "Erase role",
            description: None,
            scopes: &scopes,
            actor: None,
        })
        .await
        .unwrap();
    for id in [user.id, bystander] {
        storage
            .custom_roles()
            .set_member_roles(org.id, id, &[role.id], None)
            .await
            .unwrap();
    }
    let holders = |who: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM organization_member_custom_roles WHERE user_id = $1",
            )
            .bind(who)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(holders(user.id).await, 1);

    let erasure = storage.erasure();
    let t0 = micros(Utc::now());
    let job = erasure
        .create_job(user.id, t0)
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
        panic!("not executed");
    };
    assert!(erasure.verify_proof(&proof).await.unwrap());
    assert_eq!(
        proof["tables"]["organization_member_custom_roles"], 1,
        "the proof lists the table with its count"
    );
    assert_eq!(holders(user.id).await, 0, "the holder row is gone");
    assert_eq!(holders(bystander).await, 1, "another member's is not");
    assert_eq!(
        storage
            .custom_roles()
            .get(org.id, role.id)
            .await
            .unwrap()
            .unwrap()
            .member_count,
        1,
        "the role itself stays"
    );

    let _ = orgs.delete_organization(org.id).await;
    for sql in [
        "DELETE FROM erasure_jobs WHERE user_id = $1",
        "DELETE FROM users WHERE id = $1",
    ] {
        let _ = sqlx::query(sql).bind(user.id).execute(&pool).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn archiving_an_org_keeps_its_custom_roles_and_restoring_needs_nothing() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap();
    let orgs = storage.organizations();
    let roles = storage.custom_roles();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Archive {tag}"),
        format!("carch-{tag}"),
        Uuid::new_v4(),
    );
    orgs.create_organization(&org).await.unwrap();
    let user = Uuid::new_v4();
    orgs.add_member(&OrganizationMember::new(org.id, user, MemberRole::Member))
        .await
        .unwrap();
    let scopes = vec!["org:members:read".to_string()];
    let role = roles
        .create(&NewCustomRole {
            organization_id: org.id,
            slug: "kept",
            display_name: "Kept",
            description: None,
            scopes: &scopes,
            actor: None,
        })
        .await
        .unwrap();
    roles
        .set_member_roles(org.id, user, &[role.id], None)
        .await
        .unwrap();

    orgs.archive_organization(org.id, Uuid::new_v4())
        .await
        .unwrap();
    let kept = roles
        .get(org.id, role.id)
        .await
        .unwrap()
        .expect("the role is kept");
    assert_eq!(kept.member_count, 1, "the holder row is kept");
    assert_eq!(roles.member_roles(org.id, user).await.unwrap().len(), 1);
    // Nothing reaches a token while the organization is archived (only active organizations are
    // tenants), and nothing needs redoing when it comes back.
    assert!(orgs.user_tenants(user, 20).await.unwrap().0.is_empty());
    orgs.restore_organization(org.id).await.unwrap();
    let (tenants, _) = orgs.user_tenants(user, 20).await.unwrap();
    assert_eq!(tenants[0].scopes, ["org:members:read"]);

    let _ = orgs.delete_organization(org.id).await;
}
