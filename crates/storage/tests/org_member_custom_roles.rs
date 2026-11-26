//! DB-backed tests for giving a member custom roles next to template roles (OR4, migration 095):
//! `OrganizationStore::set_member_role_sets` writes both kinds in one transaction under the member
//! row lock, accepts an empty template set when a custom role is present, refuses an empty pair,
//! refuses another organization's role without changing anything, and the template-only
//! `set_member_roles` leaves custom roles alone.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` names a database that
//! starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use treato_common::{MemberRole, Organization, OrganizationMember};
use treato_storage::org_custom_roles::{AdminRoles, CustomRole, NewCustomRole, RoleError};
use treato_storage::Storage;
use uuid::Uuid;

struct Ctx {
    storage: Storage,
}

async fn ctx() -> Option<Ctx> {
    let url = test_url()?;
    let storage = Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    Some(Ctx { storage })
}

async fn org(c: &Ctx) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let o = Organization::new(
        format!("Assign {tag}"),
        format!("cassign-{tag}"),
        Uuid::new_v4(),
    );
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

async fn custom(c: &Ctx, org: Uuid, slug: &str, scopes: &[&str]) -> CustomRole {
    let list: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    c.storage
        .custom_roles()
        .create(&NewCustomRole {
            organization_id: org,
            slug,
            display_name: slug,
            description: None,
            scopes: &list,
            actor: None,
        })
        .await
        .unwrap()
}

async fn template(c: &Ctx, org: Uuid, name: &str) -> Uuid {
    c.storage
        .organizations()
        .resolve_role_names(org, &[name.to_string()])
        .await
        .unwrap()[0]
        .id
}

#[tokio::test(flavor = "multi_thread")]
async fn member_roles_accept_template_and_custom_ids_together() {
    let Some(c) = ctx().await else { return };
    let o = org(&c).await;
    let user = member(&c, o.id).await;
    let reception = template(&c, o.id, "receptionist").await;
    let a = custom(&c, o.id, "front-desk-billing", &["org:billing:write"]).await;
    let b = custom(&c, o.id, "ward-view", &["org:patients:read"]).await;
    let orgs = c.storage.organizations();

    orgs.set_member_role_sets(
        o.id,
        user,
        &[reception],
        &[a.id, b.id],
        None,
        AdminRoles::Allow,
    )
    .await
    .unwrap();
    let m = orgs.get_member(o.id, user).await.unwrap().unwrap();
    assert_eq!(m.roles, ["receptionist"]);
    let slugs: Vec<&str> = m.custom_roles.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(slugs, ["front-desk-billing", "ward-view"]);
    assert!(orgs
        .effective_scopes(o.id, user)
        .await
        .unwrap()
        .contains(&"org:billing:write".to_string()));

    // Replacing both sets drops what is not named, of either kind.
    orgs.set_member_role_sets(o.id, user, &[], &[b.id], None, AdminRoles::Allow)
        .await
        .unwrap();
    let m = orgs.get_member(o.id, user).await.unwrap().unwrap();
    assert!(
        m.roles.is_empty(),
        "an empty template set is allowed with a custom role"
    );
    assert_eq!(m.custom_roles.len(), 1);
    assert_eq!(m.custom_roles[0].slug, "ward-view");

    // The template-only writer leaves the custom roles alone.
    orgs.set_member_roles(o.id, user, &[reception], None)
        .await
        .unwrap();
    let m = orgs.get_member(o.id, user).await.unwrap().unwrap();
    assert_eq!(m.roles, ["receptionist"]);
    assert_eq!(
        m.custom_roles.len(),
        1,
        "set_member_roles does not touch custom roles"
    );
    let _ = orgs.delete_organization(o.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_only_member_gets_the_legacy_text_member_and_no_roles_claim() {
    let Some(c) = ctx().await else { return };
    let o = org(&c).await;
    let user = member(&c, o.id).await;
    let admin_role = template(&c, o.id, "admin").await;
    let r = custom(&c, o.id, "only-custom", &["org:patients:read"]).await;
    let orgs = c.storage.organizations();
    // From an admin seat to a custom role alone: the legacy columns the token reads follow.
    orgs.set_member_roles(o.id, user, &[admin_role], None)
        .await
        .unwrap();
    assert_eq!(
        orgs.get_member(o.id, user).await.unwrap().unwrap().role,
        MemberRole::Admin
    );
    orgs.set_member_role_sets(o.id, user, &[], &[r.id], None, AdminRoles::Allow)
        .await
        .unwrap();
    let m = orgs.get_member(o.id, user).await.unwrap().unwrap();
    assert_eq!(m.role, MemberRole::Member, "legacy text `member`");
    assert!(m.roles.is_empty());
    let (tenants, _) = orgs.user_tenants(user, 20).await.unwrap();
    assert!(tenants[0].roles.is_empty(), "no roles claim");
    assert_eq!(tenants[0].scopes, ["org:patients:read"]);
    let _ = orgs.delete_organization(o.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_least_one_role_of_either_kind_is_required() {
    let Some(c) = ctx().await else { return };
    let o = org(&c).await;
    let user = member(&c, o.id).await;
    let staff = template(&c, o.id, "staff").await;
    let orgs = c.storage.organizations();
    orgs.set_member_roles(o.id, user, &[staff], None)
        .await
        .unwrap();
    assert!(matches!(
        orgs.set_member_role_sets(o.id, user, &[], &[], None, AdminRoles::Allow)
            .await,
        Err(RoleError::RolesRequired)
    ));
    // The template-only writer keeps its own refusal.
    assert!(orgs.set_member_roles(o.id, user, &[], None).await.is_err());
    // Nothing changed.
    assert_eq!(
        orgs.get_member(o.id, user).await.unwrap().unwrap().roles,
        ["staff"]
    );
    let _ = orgs.delete_organization(o.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_custom_role_changes_nothing() {
    let Some(c) = ctx().await else { return };
    let (a, b) = (org(&c).await, org(&c).await);
    let user = member(&c, a.id).await;
    let staff = template(&c, a.id, "staff").await;
    let mine = custom(&c, a.id, "mine", &["org:patients:read"]).await;
    let theirs = custom(&c, b.id, "theirs", &["org:patients:read"]).await;
    let orgs = c.storage.organizations();
    orgs.set_member_role_sets(a.id, user, &[staff], &[mine.id], None, AdminRoles::Allow)
        .await
        .unwrap();
    let nurse = template(&c, a.id, "nurse").await;
    assert!(matches!(
        orgs.set_member_role_sets(a.id, user, &[nurse], &[theirs.id], None, AdminRoles::Allow)
            .await,
        Err(RoleError::NotFound)
    ));
    // The whole call rolled back: the template change did not happen either.
    let m = orgs.get_member(a.id, user).await.unwrap().unwrap();
    assert_eq!(m.roles, ["staff"]);
    assert_eq!(m.custom_roles[0].slug, "mine");
    // A user who is not a member is refused.
    assert!(matches!(
        orgs.set_member_role_sets(a.id, Uuid::new_v4(), &[staff], &[], None, AdminRoles::Allow)
            .await,
        Err(RoleError::NotAMember)
    ));
    for o in [a.id, b.id] {
        let _ = orgs.delete_organization(o).await;
    }
}
