//! DB-backed tests for the authoritative-switch dry run: it must count what the switch and the
//! recompute worker will do, including the accounts and seats of `pending_create` people (people
//! the directory stored while it only observed, who hold no account yet).
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` points at a database
//! whose name starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails.

mod support;

use serde_json::json;
use sqlx::PgPool;
use treato_common::{Organization, User};
use treato_storage::scim::{NewScimUser, ScimDirectory, SeatRule};
use treato_storage::Storage;
use uuid::Uuid;

struct Env {
    storage: Storage,
    raw: PgPool,
    org: Organization,
    dir: ScimDirectory,
    mapped_group: Uuid,
    unmapped_group: Uuid,
    /// The organization's approved domain: the one `pending_create` addresses are on.
    domain: String,
}

async fn env() -> Option<Env> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let raw = PgPool::connect(&url).await.unwrap();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Dry {tag}"), format!("dry-{tag}"), Uuid::new_v4());
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let mut tx = storage.begin().await.unwrap();
    let dir = storage
        .scim()
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    let mapped = storage
        .scim()
        .insert_group_in(&mut tx, dir.id, "Doctors", Some("g-mapped"), &json!({}))
        .await
        .unwrap();
    let unmapped = storage
        .scim()
        .insert_group_in(&mut tx, dir.id, "Others", Some("g-unmapped"), &json!({}))
        .await
        .unwrap();
    let role: Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE name = 'viewer' AND org_type = 'clinic'")
            .fetch_one(&raw)
            .await
            .unwrap();
    storage
        .scim()
        .upsert_mapping_in(&mut tx, org.id, "g-mapped", role, false, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let domain = format!("dry-{tag}.example.invalid");
    sqlx::query(
        "INSERT INTO domain_verifications (organization_id, domain, verification_method, \
         verification_token, verified, verified_at, approved_at) \
         VALUES ($1, $2, 'dns_text', 'x', TRUE, NOW(), NOW())",
    )
    .bind(org.id)
    .bind(&domain)
    .execute(&raw)
    .await
    .unwrap();
    Some(Env {
        storage,
        raw,
        org,
        dir,
        mapped_group: mapped.id,
        unmapped_group: unmapped.id,
        domain,
    })
}

impl Env {
    /// A live directory person; `user_id` makes them hold an account.
    async fn person(
        &self,
        label: &str,
        state: &str,
        active: bool,
        group: Option<Uuid>,
        address: Option<&str>,
        account: Option<Uuid>,
    ) -> Uuid {
        let name = format!("{label}-{}", Uuid::new_v4().simple());
        let resource = json!({"userName": name});
        let mut tx = self.storage.begin().await.unwrap();
        let u = self
            .storage
            .scim()
            .insert_user_in(
                &mut tx,
                &NewScimUser {
                    directory_id: self.dir.id,
                    user_id: account,
                    user_name: &name,
                    external_id: None,
                    work_email: address,
                    active,
                    display_name: None,
                    link_state: state,
                    resource: &resource,
                },
            )
            .await
            .unwrap();
        if let Some(g) = group {
            self.storage
                .scim()
                .add_member_in(&mut tx, self.dir.id, g, u.id)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        u.id
    }

    fn address(&self, label: &str) -> String {
        format!("{label}-{}@{}", Uuid::new_v4().simple(), self.domain)
    }

    async fn dry_run(&self, rule: SeatRule) -> treato_storage::scim::DryRunReport {
        self.storage
            .scim()
            .dry_run(self.org.id, self.dir.id, rule)
            .await
            .unwrap()
    }

    async fn cleanup(&self, users: &[Uuid]) {
        let _ = self
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for id in users {
            let _ = self.storage.users().delete(*id).await;
        }
        self.raw.close().await;
    }
}

async fn account(storage: &Storage, email: String) -> User {
    let user = User::new(email, String::new());
    storage.users().create(&user).await.unwrap();
    user
}

/// Four active `pending_create` people in a mapped group (the live test of 3 Nov 2026), two in a
/// group nobody mapped, one without any group, one inactive in the mapped group, and one whose
/// address an account holds since (the worker would match it again, not create).
#[tokio::test(flavor = "multi_thread")]
async fn the_dry_run_counts_the_accounts_and_seats_the_switch_will_create() {
    let Some(env) = env().await else { return };
    for i in 0..4 {
        let a = env.address(&format!("m{i}"));
        env.person(
            "m",
            "pending_create",
            true,
            Some(env.mapped_group),
            Some(&a),
            None,
        )
        .await;
    }
    for i in 0..2 {
        let a = env.address(&format!("u{i}"));
        env.person(
            "u",
            "pending_create",
            true,
            Some(env.unmapped_group),
            Some(&a),
            None,
        )
        .await;
    }
    let a = env.address("nogroup");
    env.person("n", "pending_create", true, None, Some(&a), None)
        .await;
    let a = env.address("off");
    env.person(
        "off",
        "pending_create",
        false,
        Some(env.mapped_group),
        Some(&a),
        None,
    )
    .await;
    // A person who already holds an account and sits in the mapped group: a seat, no account.
    let holder = account(&env.storage, env.address("held")).await;
    env.person(
        "held",
        "created",
        true,
        Some(env.mapped_group),
        Some(&holder.email),
        Some(holder.id),
    )
    .await;
    // A pending_create person whose address an account holds now: matched again, not created.
    let taken = account(&env.storage, env.address("taken")).await;
    env.person(
        "taken",
        "pending_create",
        true,
        Some(env.mapped_group),
        Some(&taken.email),
        None,
    )
    .await;

    let mapped = env.dry_run(SeatRule::MappedGroups).await;
    assert_eq!(
        (mapped.would_create_seat, mapped.would_create_account),
        (5, 8),
        "mapped_groups: 4 pending + 1 holder get a seat; 4 + 2 + 1 + 1 inactive get an account (8)"
    );
    let all = env.dry_run(SeatRule::All).await;
    assert_eq!(
        (all.would_create_seat, all.would_create_account),
        (8, 8),
        "all: 7 active pending + the holder get a seat; the same 8 accounts"
    );
    env.cleanup(&[holder.id, taken.id]).await;
}
