//! DB-backed tests for custom roles on invitations (OR4, migration 096): the roles are stored with
//! the invitation, and accept writes only those that still exist in the invitation's own
//! organization and hold no administrative scope now (a role can gain one after the invitation
//! was written, and nobody with owner authority is present at accept).
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use chrono::Duration;
use lullaby_common::{InviteeKind, Organization};
use lullaby_storage::org_custom_roles::{CustomRole, NewCustomRole, UpdateCustomRole};
use lullaby_storage::organizations::{AcceptOutcome, InvitationCreate, NewInvitation};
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

async fn org(c: &Ctx) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let o = Organization::new(
        format!("Invite {tag}"),
        format!("cinv-{tag}"),
        Uuid::new_v4(),
    );
    c.storage
        .organizations()
        .create_organization(&o)
        .await
        .unwrap();
    o
}

async fn role(c: &Ctx, org: Uuid, slug: &str, scopes: &[&str]) -> CustomRole {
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

fn invitation(org: Uuid, email: &str, roles: Vec<Uuid>) -> NewInvitation {
    NewInvitation {
        organization_id: org,
        inviter_id: Uuid::new_v4(),
        identifier: email.to_string(),
        kind: InviteeKind::Email,
        role_ids: roles,
        ttl: Duration::days(7),
        invitee_user_id: None,
    }
}

async fn plain_member(c: &Ctx, org: Uuid) -> Uuid {
    c.storage
        .organizations()
        .resolve_role_names(org, &["member".to_string()])
        .await
        .unwrap()[0]
        .id
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_with_a_custom_role_grants_it_on_accept_and_skips_a_deleted_or_foreign_one() {
    let Some(c) = ctx().await else { return };
    let (a, b) = (org(&c).await, org(&c).await);
    let orgs = c.storage.organizations();
    let keep = role(&c, a.id, "keep", &["org:members:read"]).await;
    let doomed = role(&c, a.id, "doomed", &["org:members:read"]).await;
    let foreign = role(&c, b.id, "foreign", &["org:members:read"]).await;
    let email = format!("{}@example.invalid", Uuid::new_v4().simple());

    // A foreign role cannot be put on an invitation in the first place.
    assert!(orgs
        .create_invitation_with_custom(
            &invitation(a.id, &email, vec![plain_member(&c, a.id).await]),
            &[foreign.id]
        )
        .await
        .is_err());
    let created = match orgs
        .create_invitation_with_custom(
            &invitation(a.id, &email, vec![plain_member(&c, a.id).await]),
            &[keep.id, doomed.id],
        )
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("new"),
    };
    assert_eq!(created.invitation.custom_role_ids.len(), 2);
    // Between invite and accept: one role is deleted, and a foreign id is written around the
    // application (the column has no foreign key).
    c.storage
        .custom_roles()
        .delete(a.id, doomed.id, None)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organization_invitations SET custom_role_ids = custom_role_ids || $2::uuid[] \
          WHERE id = $1",
    )
    .bind(created.invitation.id)
    .bind(vec![foreign.id])
    .execute(&c.pool)
    .await
    .unwrap();

    let user = Uuid::new_v4();
    let hash = orgs.invitation_token_hash(&created.token).await.unwrap();
    let (outcome, skipped) = orgs
        .accept_invitation_detailed(&hash, user, &email)
        .await
        .unwrap();
    assert!(matches!(outcome, AcceptOutcome::Accepted(_)));
    assert!(
        skipped.is_empty(),
        "a deleted or foreign role is skipped quietly: {skipped:?}"
    );
    let m = orgs.get_member(a.id, user).await.unwrap().unwrap();
    assert_eq!(m.roles, ["member"]);
    let slugs: Vec<&str> = m.custom_roles.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(slugs, ["keep"]);
    // The foreign role granted nothing in A, and nothing in B.
    assert!(orgs.get_member(b.id, user).await.unwrap().is_none());
    for o in [a.id, b.id] {
        let _ = orgs.delete_organization(o).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_skips_a_custom_role_that_gained_an_administrative_scope_and_names_it() {
    let Some(c) = ctx().await else { return };
    let a = org(&c).await;
    let orgs = c.storage.organizations();
    let grows = role(&c, a.id, "grows", &["org:members:read"]).await;
    let steady = role(&c, a.id, "steady", &["org:members:read"]).await;
    let email = format!("{}@example.invalid", Uuid::new_v4().simple());
    let created = match orgs
        .create_invitation_with_custom(&invitation(a.id, &email, vec![]), &[grows.id, steady.id])
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("new"),
    };
    // After the invitation was written the role gains org:settings:write.
    let more = vec![
        "org:members:read".to_string(),
        "org:settings:write".to_string(),
    ];
    c.storage
        .custom_roles()
        .update(
            a.id,
            grows.id,
            grows.version,
            &UpdateCustomRole {
                scopes: Some(&more),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let user = Uuid::new_v4();
    let hash = orgs.invitation_token_hash(&created.token).await.unwrap();
    let (outcome, skipped) = orgs
        .accept_invitation_detailed(&hash, user, &email)
        .await
        .unwrap();
    assert!(matches!(outcome, AcceptOutcome::Accepted(_)));
    assert_eq!(skipped, ["grows"], "named by slug, for the audit");
    let m = orgs.get_member(a.id, user).await.unwrap().unwrap();
    let slugs: Vec<&str> = m.custom_roles.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(slugs, ["steady"]);
    assert!(!orgs
        .effective_scopes(a.id, user)
        .await
        .unwrap()
        .contains(&"org:settings:write".to_string()));
    let _ = orgs.delete_organization(a.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_needs_a_role_of_either_kind() {
    let Some(c) = ctx().await else { return };
    let a = org(&c).await;
    let orgs = c.storage.organizations();
    let email = format!("{}@example.invalid", Uuid::new_v4().simple());
    assert!(orgs
        .create_invitation_with_custom(&invitation(a.id, &email, vec![]), &[])
        .await
        .is_err());
    // The template-only creator keeps its rule.
    assert!(orgs
        .create_invitation(&invitation(a.id, &email, vec![]))
        .await
        .is_err());
    // A custom role alone is enough.
    let r = role(&c, a.id, "alone", &["org:members:read"]).await;
    assert!(matches!(
        orgs.create_invitation_with_custom(&invitation(a.id, &email, vec![]), &[r.id])
            .await
            .unwrap(),
        InvitationCreate::Created(_)
    ));
    // The plain accept still works for a template-only invitation, with no custom roles.
    let email2 = format!("{}@example.invalid", Uuid::new_v4().simple());
    let plain = match orgs
        .create_invitation(&invitation(
            a.id,
            &email2,
            vec![plain_member(&c, a.id).await],
        ))
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("new"),
    };
    assert!(plain.invitation.custom_role_ids.is_empty());
    let user = Uuid::new_v4();
    let hash = orgs.invitation_token_hash(&plain.token).await.unwrap();
    assert!(matches!(
        orgs.accept_invitation(&hash, user, &email2).await.unwrap(),
        AcceptOutcome::Accepted(_)
    ));
    let _ = orgs.delete_organization(a.id).await;
}
