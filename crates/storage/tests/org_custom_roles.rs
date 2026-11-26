//! DB-backed tests for `CustomRoleStore` (custom roles per organization, row OR1, migration 095):
//! slugs, the scope vocabulary, the 20-role cap under concurrent creates, the composite key that
//! keeps a role inside its organization, deleting a held role, the cascade of an organization
//! delete, and what a holder change does to the seat queue and `users.authz_version`.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use lullaby_common::{MemberRole, Organization, OrganizationKind, OrganizationMember};
use lullaby_storage::org_custom_roles::{
    CustomRole, NewCustomRole, RoleError, UpdateCustomRole, MAX_CUSTOM_ROLES_PER_ORG,
};
use lullaby_storage::Storage;
use sqlx::PgPool;
use uuid::Uuid;

struct Ctx {
    storage: Storage,
    pool: PgPool,
}

async fn ctx() -> Option<Ctx> {
    let url = test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    Some(Ctx { storage, pool })
}

async fn org(c: &Ctx, kind: OrganizationKind) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let mut o = Organization::new(
        format!("Roles {tag}"),
        format!("croles-{tag}"),
        Uuid::new_v4(),
    );
    o.kind = kind;
    c.storage
        .organizations()
        .create_organization(&o)
        .await
        .unwrap();
    o
}

async fn member(c: &Ctx, org: Uuid) -> Uuid {
    let user = Uuid::new_v4();
    c.storage
        .organizations()
        .add_member(&OrganizationMember::new(org, user, MemberRole::Member))
        .await
        .unwrap();
    user
}

fn scopes(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

async fn make(c: &Ctx, org: Uuid, slug: &str, names: &[&str]) -> Result<CustomRole, RoleError> {
    let list = scopes(names);
    c.storage
        .custom_roles()
        .create(&NewCustomRole {
            organization_id: org,
            slug,
            display_name: "Front desk plus",
            description: None,
            scopes: &list,
            actor: None,
        })
        .await
}

async fn authz_version(c: &Ctx, user: Uuid) -> i64 {
    sqlx::query_scalar("SELECT authz_version FROM users WHERE id = $1")
        .bind(user)
        .fetch_optional(&c.pool)
        .await
        .unwrap()
        .unwrap_or(0)
}

/// A real user row, so `authz_version` has something to count on.
async fn user_row(c: &Ctx) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, role, status, created_at, updated_at) \
         VALUES ($1, $2, 'user', 'active', NOW(), NOW())",
    )
    .bind(id)
    .bind(format!("croles-{}@example.invalid", id.simple()))
    .execute(&c.pool)
    .await
    .unwrap();
    id
}

async fn cleanup(c: &Ctx, orgs: &[Uuid], users: &[Uuid]) {
    for o in orgs {
        let _ = c.storage.organizations().delete_organization(*o).await;
    }
    for u in users {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(u)
            .execute(&c.pool)
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn slug_is_unique_per_org_and_reserved_slugs_are_refused() {
    let Some(c) = ctx().await else { return };
    let a = org(&c, OrganizationKind::Organization).await;
    let b = org(&c, OrganizationKind::Organization).await;

    let role = make(&c, a.id, "front-desk-billing", &["org:members:read"])
        .await
        .unwrap();
    assert_eq!(role.slug, "front-desk-billing");
    assert_eq!(role.version, 1);
    assert_eq!(role.scopes, vec!["org:members:read"]);
    assert_eq!(role.member_count, 0);
    assert!(matches!(
        make(&c, a.id, "front-desk-billing", &["org:members:read"]).await,
        Err(RoleError::SlugTaken)
    ));
    // Another organization may use the same slug.
    make(&c, b.id, "front-desk-billing", &["org:members:read"])
        .await
        .unwrap();

    for reserved in [
        "owner",
        "admin",
        "member",
        "custom",
        "custom-team",
        "customer-care",
    ] {
        assert!(
            matches!(
                make(&c, a.id, reserved, &["org:members:read"]).await,
                Err(RoleError::ReservedSlug | RoleError::InvalidSlug)
            ),
            "{reserved}"
        );
    }
    // The shape: 2 to 40 of [a-z0-9] with single inner hyphens.
    for bad in [
        "a",
        "Ward",
        "team_one",
        "-team",
        "team-",
        "team--one",
        &"w".repeat(41),
    ] {
        assert!(
            matches!(
                make(&c, a.id, bad, &["org:members:read"]).await,
                Err(RoleError::InvalidSlug)
            ),
            "{bad}"
        );
    }
    // The wire name is custom:<slug>, so these are fine even though they hold template words.
    make(&c, a.id, "team-lead", &["org:members:read"])
        .await
        .unwrap();
    cleanup(&c, &[a.id, b.id], &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_twenty_first_role_is_refused_under_concurrent_creates() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let store = std::sync::Arc::new(c.storage.custom_roles());
    let mut tasks = Vec::new();
    for i in 0..(MAX_CUSTOM_ROLES_PER_ORG + 6) {
        let store = store.clone();
        let org_id = o.id;
        tasks.push(tokio::spawn(async move {
            let list = vec!["org:members:read".to_string()];
            let slug = format!("role-{i}");
            store
                .create(&NewCustomRole {
                    organization_id: org_id,
                    slug: &slug,
                    display_name: "Role",
                    description: None,
                    scopes: &list,
                    actor: None,
                })
                .await
        }));
    }
    let mut ok = 0;
    let mut limit = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(RoleError::RoleLimit) => limit += 1,
            Err(e) => panic!("unexpected {e}"),
        }
    }
    assert_eq!((ok, limit), (MAX_CUSTOM_ROLES_PER_ORG, 6));
    assert_eq!(
        c.storage.custom_roles().list(o.id).await.unwrap().len(),
        MAX_CUSTOM_ROLES_PER_ORG
    );
    cleanup(&c, &[o.id], &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scope_outside_the_orgs_template_vocabulary_is_refused() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let team = org(&c, OrganizationKind::Team).await;
    let roles = c.storage.custom_roles();

    // The template carries the five management scopes, the Wave 4 credentials scope included,
    // whatever the organization's kind (other tests add `test:` scopes of their own beside them).
    for id in [o.id, team.id] {
        let vocab: Vec<String> = roles
            .vocabulary(id)
            .await
            .unwrap()
            .into_iter()
            .filter(|s| s.starts_with("org:"))
            .collect();
        assert_eq!(
            vocab,
            [
                "org:billing:write",
                "org:credentials:write",
                "org:members:read",
                "org:members:write",
                "org:settings:write"
            ]
        );
    }
    make(&c, o.id, "api-admin", &["org:credentials:write"])
        .await
        .unwrap();
    make(
        &c,
        team.id,
        "keys-and-billing",
        &["org:credentials:write", "org:billing:write"],
    )
    .await
    .unwrap();

    // A registered scope that no template role holds is outside the vocabulary.
    let unheld = format!("test:unheld:{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO organization_scopes (name, description) VALUES ($1, 'test')")
        .bind(&unheld)
        .execute(&c.pool)
        .await
        .unwrap();
    match make(&c, o.id, "unheld", &[unheld.as_str()]).await {
        Err(RoleError::InvalidScope(s)) => assert_eq!(s, unheld),
        other => panic!("{other:?}"),
    }

    // A name that is not a scope at all, none, and too many.
    assert!(matches!(
        make(&c, o.id, "made-up", &["org:nothing:read"]).await,
        Err(RoleError::InvalidScope(_))
    ));
    assert!(matches!(
        make(&c, o.id, "empty", &[]).await,
        Err(RoleError::NoScopes)
    ));
    let many: Vec<String> = (0..13).map(|i| format!("org:made:{i}")).collect();
    assert!(matches!(
        roles
            .create(&NewCustomRole {
                organization_id: o.id,
                slug: "too-many",
                display_name: "Too many",
                description: None,
                scopes: &many,
                actor: None
            })
            .await,
        Err(RoleError::TooManyScopes)
    ));
    // An update is held to the same vocabulary.
    let r = roles.list(team.id).await.unwrap().remove(0);
    let bad = scopes(&[unheld.as_str()]);
    assert!(matches!(
        roles
            .update(
                team.id,
                r.id,
                r.version,
                &UpdateCustomRole {
                    scopes: Some(&bad),
                    ..Default::default()
                }
            )
            .await,
        Err(RoleError::InvalidScope(_))
    ));
    sqlx::query("DELETE FROM organization_scopes WHERE name = $1")
        .bind(&unheld)
        .execute(&c.pool)
        .await
        .unwrap();
    cleanup(&c, &[o.id, team.id], &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_holder_row_for_another_orgs_role_is_refused_by_the_composite_key() {
    let Some(c) = ctx().await else { return };
    let a = org(&c, OrganizationKind::Organization).await;
    let b = org(&c, OrganizationKind::Organization).await;
    let role_b = make(&c, b.id, "b-only", &["org:members:read"])
        .await
        .unwrap();
    let user_a = member(&c, a.id).await;
    let roles = c.storage.custom_roles();

    // The store says not found (a foreign id looks like a missing one).
    assert!(matches!(
        roles
            .set_member_roles(a.id, user_a, &[role_b.id], None)
            .await,
        Err(RoleError::NotFound)
    ));
    // And the database refuses it even when the store is bypassed.
    let raw = sqlx::query(
        "INSERT INTO organization_member_custom_roles (organization_id, user_id, custom_role_id) \
         VALUES ($1, $2, $3)",
    )
    .bind(a.id)
    .bind(user_a)
    .bind(role_b.id)
    .execute(&c.pool)
    .await;
    let code = raw
        .unwrap_err()
        .as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("23503"), "foreign key violation");
    // A non-member cannot hold a role either.
    let role_a = make(&c, a.id, "a-only", &["org:members:read"])
        .await
        .unwrap();
    assert!(matches!(
        roles
            .set_member_roles(a.id, Uuid::new_v4(), &[role_a.id], None)
            .await,
        Err(RoleError::NotAMember)
    ));
    roles
        .set_member_roles(a.id, user_a, &[role_a.id], None)
        .await
        .unwrap();
    assert_eq!(
        roles.member_roles(a.id, user_a).await.unwrap()[0].slug,
        "a-only"
    );
    cleanup(&c, &[a.id, b.id], &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_role_in_use_is_refused() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let roles = c.storage.custom_roles();
    let role = make(&c, o.id, "held-role", &["org:members:read"])
        .await
        .unwrap();
    let (u1, u2) = (member(&c, o.id).await, member(&c, o.id).await);
    for u in [u1, u2] {
        roles
            .set_member_roles(o.id, u, &[role.id], None)
            .await
            .unwrap();
    }
    match roles.delete(o.id, role.id, None).await {
        Err(RoleError::InUse { count }) => assert_eq!(count, 2),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        roles
            .get(o.id, role.id)
            .await
            .unwrap()
            .unwrap()
            .member_count,
        2
    );
    for u in [u1, u2] {
        roles.set_member_roles(o.id, u, &[], None).await.unwrap();
    }
    let gone = roles.delete(o.id, role.id, None).await.unwrap();
    assert_eq!(gone.slug, "held-role");
    assert!(roles.get(o.id, role.id).await.unwrap().is_none());
    assert!(matches!(
        roles.delete(o.id, role.id, None).await,
        Err(RoleError::NotFound)
    ));
    // Another organization's delete of this id is the same not found.
    let other = org(&c, OrganizationKind::Organization).await;
    let kept = make(&c, o.id, "kept-role", &["org:members:read"])
        .await
        .unwrap();
    assert!(matches!(
        roles.delete(other.id, kept.id, None).await,
        Err(RoleError::NotFound)
    ));
    cleanup(&c, &[o.id, other.id], &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_org_with_held_custom_roles_cascades() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let roles = c.storage.custom_roles();
    let role = make(
        &c,
        o.id,
        "cascade-role",
        &["org:members:read", "org:billing:write"],
    )
    .await
    .unwrap();
    let u = member(&c, o.id).await;
    roles
        .set_member_roles(o.id, u, &[role.id], None)
        .await
        .unwrap();

    c.storage
        .organizations()
        .delete_organization(o.id)
        .await
        .unwrap();

    for (table, col) in [
        ("organization_custom_roles", "organization_id"),
        ("organization_member_custom_roles", "organization_id"),
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE {col} = $1"))
            .bind(o.id)
            .fetch_one(&c.pool)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organization_custom_role_scopes WHERE custom_role_id = $1",
    )
    .bind(role.id)
    .fetch_one(&c.pool)
    .await
    .unwrap();
    assert_eq!(n, 0);
}

/// Migration 107 defers the holder key to commit so an organization delete can cascade. A
/// direct delete of a held role, with the store bypassed, must still be refused by the database.
#[tokio::test(flavor = "multi_thread")]
async fn the_database_still_refuses_a_direct_delete_of_a_held_role() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let role = make(&c, o.id, "held-raw", &["org:members:read"])
        .await
        .unwrap();
    let u = member(&c, o.id).await;
    c.storage
        .custom_roles()
        .set_member_roles(o.id, u, &[role.id], None)
        .await
        .unwrap();
    let raw = sqlx::query("DELETE FROM organization_custom_roles WHERE id = $1")
        .bind(role.id)
        .execute(&c.pool)
        .await;
    let code = raw
        .unwrap_err()
        .as_database_error()
        .and_then(|d| d.code().map(|c| c.to_string()));
    assert_eq!(code.as_deref(), Some("23503"));
    assert!(c
        .storage
        .custom_roles()
        .get(o.id, role.id)
        .await
        .unwrap()
        .is_some());
    cleanup(&c, &[o.id], &[u]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_holder_insert_queues_one_seat_row_and_bumps_authz_version() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let roles = c.storage.custom_roles();
    let role = make(&c, o.id, "seat-role", &["org:members:read"])
        .await
        .unwrap();
    let user = user_row(&c).await;
    c.storage
        .organizations()
        .add_member(&OrganizationMember::new(o.id, user, MemberRole::Member))
        .await
        .unwrap();
    // Let the queue forget the membership's own row so the count is the holder's.
    sqlx::query("UPDATE authz_outbox SET status = 'applied' WHERE organization_id = $1")
        .bind(o.id)
        .execute(&c.pool)
        .await
        .unwrap();

    let before = authz_version(&c, user).await;
    roles
        .set_member_roles(o.id, user, &[role.id], None)
        .await
        .unwrap();
    assert_eq!(authz_version(&c, user).await, before + 1);
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM authz_outbox WHERE kind = 'membership' AND organization_id = $1 \
         AND user_id = $2 AND status = 'pending'",
    )
    .bind(o.id)
    .bind(user)
    .fetch_one(&c.pool)
    .await
    .unwrap();
    assert_eq!(pending, 1);

    // Taking it away is a change too.
    let before = authz_version(&c, user).await;
    roles.set_member_roles(o.id, user, &[], None).await.unwrap();
    assert_eq!(authz_version(&c, user).await, before + 1);
    cleanup(&c, &[o.id], &[user]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scope_edit_bumps_every_holders_authz_version_once() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let roles = c.storage.custom_roles();
    let role = make(&c, o.id, "edit-role", &["org:members:read"])
        .await
        .unwrap();
    let mut users = Vec::new();
    for _ in 0..3 {
        let u = user_row(&c).await;
        c.storage
            .organizations()
            .add_member(&OrganizationMember::new(o.id, u, MemberRole::Member))
            .await
            .unwrap();
        roles
            .set_member_roles(o.id, u, &[role.id], None)
            .await
            .unwrap();
        users.push(u);
    }
    let outsider = user_row(&c).await;
    let mut before = Vec::new();
    for u in &users {
        before.push(authz_version(&c, *u).await);
    }
    let outsider_before = authz_version(&c, outsider).await;

    let new_scopes = scopes(&["org:billing:write", "org:members:read"]); // sorted, as stored
    let change = roles
        .update(
            o.id,
            role.id,
            role.version,
            &UpdateCustomRole {
                scopes: Some(&new_scopes),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(change.added, vec!["org:billing:write"]);
    assert!(change.removed.is_empty());
    assert_eq!(change.role.version, role.version + 1);
    assert_eq!(change.role.scopes, new_scopes);
    for (u, b) in users.iter().zip(&before) {
        assert_eq!(authz_version(&c, *u).await, b + 1, "once per holder");
    }
    assert_eq!(authz_version(&c, outsider).await, outsider_before);

    // A rename alone changes no scope, so no token is stale.
    let mid = authz_version(&c, users[0]).await;
    let renamed = roles
        .update(
            o.id,
            role.id,
            change.role.version,
            &UpdateCustomRole {
                display_name: Some("Renamed"),
                description: Some(Some("About it")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.role.display_name, "Renamed");
    assert_eq!(renamed.role.description.as_deref(), Some("About it"));
    assert!(renamed.added.is_empty() && renamed.removed.is_empty());
    assert_eq!(authz_version(&c, users[0]).await, mid);

    // A stale version is refused with the current one.
    match roles
        .update(o.id, role.id, role.version, &UpdateCustomRole::default())
        .await
    {
        Err(RoleError::VersionMismatch { current }) => assert_eq!(current, renamed.role.version),
        other => panic!("{other:?}"),
    }
    cleanup(&c, &[o.id], &[users[0], users[1], users[2], outsider]).await;
}

/// The design leaves one point unmeasured: whether the seat trigger is cheap enough for a bulk
/// assignment. One statement gives a thousand members a role.
#[tokio::test(flavor = "multi_thread")]
async fn a_thousand_holders_are_written_in_one_statement_within_seconds() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, OrganizationKind::Organization).await;
    let role = make(&c, o.id, "bulk-role", &["org:members:read"])
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO organization_members (id, organization_id, user_id, role, status) \
         SELECT gen_random_uuid(), $1, gen_random_uuid(), 'member', 'active' \
           FROM generate_series(1, 1000)",
    )
    .bind(o.id)
    .execute(&c.pool)
    .await
    .unwrap();
    let started = std::time::Instant::now();
    let n = sqlx::query(
        "INSERT INTO organization_member_custom_roles (organization_id, user_id, custom_role_id) \
         SELECT organization_id, user_id, $2 FROM organization_members WHERE organization_id = $1",
    )
    .bind(o.id)
    .bind(role.id)
    .execute(&c.pool)
    .await
    .unwrap()
    .rows_affected();
    let took = started.elapsed();
    eprintln!("1000 holders inserted in {took:?}");
    assert_eq!(n, 1000);
    assert!(took.as_secs() < 30, "{took:?}");
    cleanup(&c, &[o.id], &[]).await;
}
