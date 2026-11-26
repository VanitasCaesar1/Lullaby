//! DB-backed tests for the scope readers of custom roles (OR2, migration 095): the three
//! statements that turn a member's roles into scope names, `user_tenants` (the only source of
//! `tenants[].scopes` in the token), `effective_scopes` (`active_org.permissions` and
//! `require_manage`) and `direct_scopes` (`require_credential_admin`), union the scopes of
//! custom roles with those of template roles, and a custom role never shows up as a role name
//! or a seat.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` names a database that
//! starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use sqlx::PgPool;
use treato_common::{MemberRole, Organization, OrganizationMember};
use treato_storage::org_custom_roles::{CustomRole, NewCustomRole};
use treato_storage::Storage;
use uuid::Uuid;

struct Ctx {
    storage: Storage,
    pool: PgPool,
}

async fn ctx() -> Option<Ctx> {
    let url = test_url()?;
    let storage = Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    Some(Ctx { storage, pool })
}

async fn org(c: &Ctx, parent: Option<Uuid>) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let o = Organization::new(
        format!("Scopes {tag}"),
        format!("cscopes-{tag}"),
        Uuid::new_v4(),
    );
    match parent {
        None => {
            c.storage
                .organizations()
                .create_organization(&o)
                .await
                .unwrap();
            o
        }
        Some(p) => c.storage.organizations().create_child(p, &o).await.unwrap(),
    }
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
            display_name: "Custom",
            description: None,
            scopes: &list,
            actor: None,
        })
        .await
        .unwrap()
}

async fn give(c: &Ctx, org: Uuid, user: Uuid, role: &CustomRole) {
    c.storage
        .custom_roles()
        .set_member_roles(org, user, &[role.id], None)
        .await
        .unwrap();
}

async fn give_template(c: &Ctx, org: Uuid, user: Uuid, name: &str) {
    let orgs = c.storage.organizations();
    let roles = orgs
        .resolve_role_names(org, &[name.to_string()])
        .await
        .unwrap();
    let ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
    orgs.set_member_roles(org, user, &ids, None).await.unwrap();
}

async fn tenant_scopes(c: &Ctx, user: Uuid, org: Uuid) -> Option<(Vec<String>, Vec<String>)> {
    let (tenants, _) = c
        .storage
        .organizations()
        .user_tenants(user, 20)
        .await
        .unwrap();
    tenants
        .into_iter()
        .find(|t| t.organization_id == org)
        .map(|t| (t.roles, t.scopes))
}

async fn cleanup(c: &Ctx, orgs: &[Uuid]) {
    for o in orgs {
        let _ = c.storage.organizations().delete_organization(*o).await;
    }
}

fn s(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_roles_scopes_appear_in_tenants_scopes_and_the_roles_claim_is_unchanged() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, None).await;
    let kiran = member(&c, o.id).await;
    give_template(&c, o.id, kiran, "receptionist").await;
    let role = custom(
        &c,
        o.id,
        "front-desk-billing",
        &[
            "org:appointments:read",
            "org:appointments:write",
            "org:patients:read",
            "org:billing:write",
        ],
    )
    .await;
    give(&c, o.id, kiran, &role).await;

    let (roles, scopes) = tenant_scopes(&c, kiran, o.id).await.expect("a tenant");
    // The `roles` claim lists template roles only; the custom role is only in the scopes.
    assert_eq!(roles, s(&["receptionist"]));
    assert_eq!(
        scopes,
        s(&[
            "org:appointments:read",
            "org:appointments:write",
            "org:billing:write",
            "org:patients:read"
        ])
    );
    // The member's legacy columns, which the token's role text reads, are untouched.
    let m = c
        .storage
        .organizations()
        .get_member(o.id, kiran)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.roles, s(&["receptionist"]));
    cleanup(&c, &[o.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn user_tenants_and_effective_scopes_agree_for_template_and_custom_roles() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, None).await;
    let role = custom(
        &c,
        o.id,
        "billing-view",
        &["org:billing:write", "org:patients:read"],
    )
    .await;
    let orgs = c.storage.organizations();

    let template_only = member(&c, o.id).await;
    give_template(&c, o.id, template_only, "nurse").await;
    let custom_only = member(&c, o.id).await;
    give(&c, o.id, custom_only, &role).await;
    let both = member(&c, o.id).await;
    give_template(&c, o.id, both, "doctor").await;
    give(&c, o.id, both, &role).await;
    let neither = member(&c, o.id).await;

    for user in [template_only, custom_only, both, neither] {
        let effective = orgs.effective_scopes(o.id, user).await.unwrap();
        let direct = orgs.direct_scopes(o.id, user).await.unwrap();
        let tenant = tenant_scopes(&c, user, o.id).await.expect("a tenant").1;
        assert_eq!(effective, tenant, "effective and tenants for {user}");
        assert_eq!(
            effective, direct,
            "effective and direct on a root for {user}"
        );
    }
    assert_eq!(
        orgs.effective_scopes(o.id, custom_only).await.unwrap(),
        s(&["org:billing:write", "org:patients:read"])
    );
    // Template plus custom is the union, each name once.
    let union = orgs.effective_scopes(o.id, both).await.unwrap();
    assert!(union.contains(&"org:prescriptions:write".to_string()));
    assert!(union.contains(&"org:billing:write".to_string()));
    let mut dedup = union.clone();
    dedup.dedup();
    assert_eq!(union, dedup);
    assert!(orgs
        .effective_scopes(o.id, neither)
        .await
        .unwrap()
        .is_empty());
    cleanup(&c, &[o.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_role_on_a_parent_applies_to_its_children_like_a_template_role() {
    let Some(c) = ctx().await else { return };
    let parent = org(&c, None).await;
    let child = org(&c, Some(parent.id)).await;
    let role = custom(&c, parent.id, "parent-billing", &["org:billing:write"]).await;
    let user = member(&c, parent.id).await;
    give(&c, parent.id, user, &role).await;
    let orgs = c.storage.organizations();

    assert_eq!(
        orgs.effective_scopes(child.id, user).await.unwrap(),
        s(&["org:billing:write"]),
        "inherited on the child"
    );
    // The user is not a member of the child, so the token lists only the parent, and the
    // parent's tenant has the scope.
    assert_eq!(
        tenant_scopes(&c, user, parent.id).await.unwrap().1,
        s(&["org:billing:write"])
    );
    // A child membership gets the ancestor union in the token too, like a template role would.
    let in_child = OrganizationMember::new(child.id, user, MemberRole::Member);
    orgs.add_member(&in_child).await.unwrap();
    assert_eq!(
        tenant_scopes(&c, user, child.id).await.unwrap().1,
        s(&["org:billing:write"])
    );
    // Nothing is held directly on the child, and a child's role does not reach the parent.
    assert!(orgs.direct_scopes(child.id, user).await.unwrap().is_empty());
    let child_role = custom(&c, child.id, "child-only", &["org:patients:read"]).await;
    give(&c, child.id, user, &child_role).await;
    assert!(!orgs
        .effective_scopes(parent.id, user)
        .await
        .unwrap()
        .contains(&"org:patients:read".to_string()));
    cleanup(&c, &[child.id, parent.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_member_gets_no_custom_scopes() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, None).await;
    let role = custom(&c, o.id, "suspended-role", &["org:patients:read"]).await;
    let user = member(&c, o.id).await;
    give(&c, o.id, user, &role).await;
    let orgs = c.storage.organizations();
    assert!(!orgs.effective_scopes(o.id, user).await.unwrap().is_empty());

    sqlx::query(
        "UPDATE organization_members SET status = 'suspended' \
          WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(o.id)
    .bind(user)
    .execute(&c.pool)
    .await
    .unwrap();
    assert!(orgs.effective_scopes(o.id, user).await.unwrap().is_empty());
    assert!(orgs.direct_scopes(o.id, user).await.unwrap().is_empty());
    assert!(
        tenant_scopes(&c, user, o.id).await.is_none(),
        "no tenant at all"
    );
    cleanup(&c, &[o.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_role_of_org_a_grants_nothing_in_org_b() {
    let Some(c) = ctx().await else { return };
    let a = org(&c, None).await;
    let b = org(&c, None).await;
    let role = custom(&c, a.id, "only-in-a", &["org:billing:write"]).await;
    let user = member(&c, a.id).await;
    orgs_add(&c, b.id, user).await;
    give(&c, a.id, user, &role).await;
    let orgs = c.storage.organizations();

    assert_eq!(
        orgs.effective_scopes(a.id, user).await.unwrap(),
        s(&["org:billing:write"])
    );
    assert!(orgs.effective_scopes(b.id, user).await.unwrap().is_empty());
    assert!(orgs.direct_scopes(b.id, user).await.unwrap().is_empty());
    assert_eq!(
        tenant_scopes(&c, user, a.id).await.unwrap().1,
        s(&["org:billing:write"])
    );
    assert!(tenant_scopes(&c, user, b.id).await.unwrap().1.is_empty());
    cleanup(&c, &[a.id, b.id]).await;
}

async fn orgs_add(c: &Ctx, org: Uuid, user: Uuid) {
    c.storage
        .organizations()
        .add_member(&OrganizationMember::new(org, user, MemberRole::Member))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_scopes_includes_custom_scopes_held_directly_not_inherited() {
    let Some(c) = ctx().await else { return };
    let parent = org(&c, None).await;
    let child = org(&c, Some(parent.id)).await;
    let orgs = c.storage.organizations();
    let keys = custom(&c, parent.id, "keys-admin", &["org:credentials:write"]).await;
    let child_keys = custom(&c, child.id, "child-keys", &["org:credentials:write"]).await;

    let parent_holder = member(&c, parent.id).await;
    give(&c, parent.id, parent_holder, &keys).await;
    let child_holder = member(&c, child.id).await;
    give(&c, child.id, child_holder, &child_keys).await;

    // require_credential_admin reads direct_scopes: the custom role now opens it on its own
    // organization...
    assert_eq!(
        orgs.direct_scopes(parent.id, parent_holder).await.unwrap(),
        s(&["org:credentials:write"])
    );
    assert_eq!(
        orgs.direct_scopes(child.id, child_holder).await.unwrap(),
        s(&["org:credentials:write"])
    );
    // ...and never on a child of it: the parent's holder has the scope there by inheritance
    // only.
    assert!(orgs
        .direct_scopes(child.id, parent_holder)
        .await
        .unwrap()
        .is_empty());
    assert!(orgs
        .effective_scopes(child.id, parent_holder)
        .await
        .unwrap()
        .contains(&"org:credentials:write".to_string()));
    cleanup(&c, &[child.id, parent.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn seat_state_of_a_custom_only_member_has_no_template_roles_and_maps_to_staff() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, None).await;
    let role = custom(
        &c,
        o.id,
        "seat-check",
        &["org:billing:write", "org:members:write"],
    )
    .await;
    let user = member(&c, o.id).await;
    give(&c, o.id, user, &role).await;

    let seat = c
        .storage
        .authz_outbox()
        .seat_state(o.id, user)
        .await
        .unwrap()
        .expect("a seat");
    // A custom role is not a seat: the query reads template roles only, so the member is a
    // plain member with none (the pipeline gives that the least seat, `staff`; the mapping is
    // pinned in the api crate by `seat_relations` tests).
    assert!(seat.template_roles.is_empty(), "{:?}", seat.template_roles);
    assert_eq!(seat.member_role, "member");
    cleanup(&c, &[o.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn members_list_custom_roles_beside_role_names_and_never_inside_them() {
    let Some(c) = ctx().await else { return };
    let o = org(&c, None).await;
    let orgs = c.storage.organizations();
    let user = member(&c, o.id).await;
    give_template(&c, o.id, user, "nurse").await;
    let b = custom(&c, o.id, "b-role", &["org:patients:read"]).await;
    let a = custom(&c, o.id, "a-role", &["org:billing:write"]).await;
    c.storage
        .custom_roles()
        .set_member_roles(o.id, user, &[b.id, a.id], None)
        .await
        .unwrap();
    let plain = member(&c, o.id).await;

    let m = orgs.get_member(o.id, user).await.unwrap().unwrap();
    assert_eq!(m.roles, s(&["nurse"]), "role names are template roles only");
    let slugs: Vec<&str> = m.custom_roles.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(slugs, ["a-role", "b-role"], "by slug");
    assert_eq!(m.custom_roles[0].id, a.id);
    assert_eq!(m.custom_roles[0].display_name, "Custom");
    // The list read gives the same, and a member with none has none.
    let listed = orgs.list_organization_members(o.id).await.unwrap();
    let listed_user = listed.iter().find(|m| m.user_id == user).unwrap();
    assert_eq!(listed_user.custom_roles, m.custom_roles);
    assert!(listed
        .iter()
        .find(|m| m.user_id == plain)
        .unwrap()
        .custom_roles
        .is_empty());
    // The legacy columns that the token's roles read are untouched.
    assert_eq!(m.role, MemberRole::Member);
    cleanup(&c, &[o.id]).await;
}
