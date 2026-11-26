//! DB-backed test for the directory seat write and custom roles (OR4, Q-R6 default): a machine client's
//! seat write replaces a member's template roles and cannot grant administrative power, so it must
//! not be unable to take it away: in the same transaction it deletes the member's custom roles
//! that hold an administrative scope, and leaves the other custom roles alone.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use lullaby_common::{MemberRole, Organization, OrganizationMember};
use lullaby_storage::org_custom_roles::NewCustomRole;
use lullaby_storage::{SeatPut, Storage};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_seat_write_deletes_the_members_administrative_custom_roles_and_keeps_the_rest()
{
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let orgs = storage.organizations();
    let roles = storage.custom_roles();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Seat {tag}"),
        format!("cseat-{tag}"),
        Uuid::new_v4(),
    );
    orgs.create_organization(&org).await.unwrap();
    let user = Uuid::new_v4();
    orgs.add_member(&OrganizationMember::new(org.id, user, MemberRole::Member))
        .await
        .unwrap();
    // User row so the directory write finds the account.
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query(
        "INSERT INTO users (id, email, role, status, created_at, updated_at) \
         VALUES ($1, $2, 'user', 'active', NOW(), NOW())",
    )
    .bind(user)
    .bind(format!("seat-{}@example.invalid", user.simple()))
    .execute(&pool)
    .await
    .unwrap();

    let make = |slug: &'static str, scope: &'static str| {
        let roles = &roles;
        let org_id = org.id;
        async move {
            let scopes = vec![scope.to_string()];
            roles
                .create(&NewCustomRole {
                    organization_id: org_id,
                    slug,
                    display_name: slug,
                    description: None,
                    scopes: &scopes,
                    actor: None,
                })
                .await
                .unwrap()
        }
    };
    let admin_one = make("settings-admin", "org:settings:write").await;
    let admin_two = make("keys-admin", "org:credentials:write").await;
    let front_desk = make("front-desk", "org:members:read").await;
    roles
        .set_member_roles(
            org.id,
            user,
            &[admin_one.id, admin_two.id, front_desk.id],
            None,
        )
        .await
        .unwrap();

    // The directory demotes the member to a plain member.
    let put = storage
        .directory()
        .put_seat(org.id, user, MemberRole::Member, &["member".to_string()])
        .await
        .unwrap();
    assert!(matches!(put, SeatPut::Applied { changed: true }), "{put:?}");
    let held = roles.member_roles(org.id, user).await.unwrap();
    let slugs: Vec<&str> = held.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(
        slugs,
        ["front-desk"],
        "administrative roles go, the others stay"
    );
    // The roles themselves are not deleted.
    assert_eq!(roles.list(org.id).await.unwrap().len(), 3);
    // The scopes a token would carry no longer include the administrative ones.
    let scopes = orgs.effective_scopes(org.id, user).await.unwrap();
    assert!(!scopes.contains(&"org:settings:write".to_string()));
    assert!(!scopes.contains(&"org:credentials:write".to_string()));
    assert!(scopes.contains(&"org:members:read".to_string()));

    // A write that changes nothing else still reports a change when it took an admin role away,
    // and a repeat changes nothing.
    roles
        .set_member_roles(org.id, user, &[admin_one.id, front_desk.id], None)
        .await
        .unwrap();
    let put = storage
        .directory()
        .put_seat(org.id, user, MemberRole::Member, &["member".to_string()])
        .await
        .unwrap();
    assert!(matches!(put, SeatPut::Applied { changed: true }), "{put:?}");
    let put = storage
        .directory()
        .put_seat(org.id, user, MemberRole::Member, &["member".to_string()])
        .await
        .unwrap();
    assert!(
        matches!(put, SeatPut::Applied { changed: false }),
        "{put:?}"
    );

    let _ = orgs.delete_organization(org.id).await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await;
}

/// Phase E and Q-R6 together: a person whose seat the SCIM directory manages (an `idp` role row)
/// holds an administrative custom role as well. the directory's seat write takes the administrative
/// custom role away in its transaction, leaves the directory's `idp` row and the harmless custom
/// role, and writes its own `manual` roles beside them.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_seat_write_removes_the_administrative_custom_role_of_a_seat_scim_manages() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let orgs = storage.organizations();
    let roles = storage.custom_roles();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Scim seat {tag}"),
        format!("cscim-{tag}"),
        Uuid::new_v4(),
    );
    orgs.create_organization(&org).await.unwrap();
    let user = Uuid::new_v4();
    orgs.add_member(&OrganizationMember::new(org.id, user, MemberRole::Member))
        .await
        .unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query(
        "INSERT INTO users (id, email, role, status, created_at, updated_at) \
         VALUES ($1, $2, 'user', 'active', NOW(), NOW())",
    )
    .bind(user)
    .bind(format!("scimseat-{}@example.invalid", user.simple()))
    .execute(&pool)
    .await
    .unwrap();
    // A template role of the test's own (no scopes), so the directory's row and the seat
    // write's row are different roles.
    let idp_role = format!("idp_{tag}");
    sqlx::query(
        "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
         VALUES ($1, $1, 'Test template role', 'organization', FALSE, FALSE)",
    )
    .bind(&idp_role)
    .execute(&pool)
    .await
    .unwrap();
    // The directory's row, written by the worker (`granted_via = 'idp'`).
    sqlx::query(
        "INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_via) \
         SELECT $1, $2, r.id, 'idp' FROM roles r \
         WHERE r.name = $3 AND r.org_type = 'organization'",
    )
    .bind(org.id)
    .bind(user)
    .bind(&idp_role)
    .execute(&pool)
    .await
    .unwrap();

    let make = |slug: &'static str, scope: &'static str| {
        let roles = &roles;
        let org_id = org.id;
        async move {
            let scopes = vec![scope.to_string()];
            roles
                .create(&NewCustomRole {
                    organization_id: org_id,
                    slug,
                    display_name: slug,
                    description: None,
                    scopes: &scopes,
                    actor: None,
                })
                .await
                .unwrap()
        }
    };
    let admin = make("members-admin", "org:members:write").await;
    let harmless = make("front-desk", "org:members:read").await;
    roles
        .set_member_roles(org.id, user, &[admin.id, harmless.id], None)
        .await
        .unwrap();

    let put = storage
        .directory()
        .put_seat(org.id, user, MemberRole::Member, &["member".to_string()])
        .await
        .unwrap();
    assert!(matches!(put, SeatPut::Applied { changed: true }), "{put:?}");

    let held = roles.member_roles(org.id, user).await.unwrap();
    let slugs: Vec<&str> = held.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(slugs, ["front-desk"], "only the administrative role goes");
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.name, mr.granted_via FROM organization_member_roles mr \
          JOIN roles r ON r.id = mr.role_id \
         WHERE mr.organization_id = $1 AND mr.user_id = $2 ORDER BY r.name",
    )
    .bind(org.id)
    .bind(user)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (idp_role.clone(), "idp".to_string()),
            ("member".to_string(), "manual".to_string())
        ],
        "the directory's row stays and the seat write's own role is manual"
    );
    let scopes = orgs.effective_scopes(org.id, user).await.unwrap();
    assert!(!scopes.contains(&"org:members:write".to_string()));
    assert!(scopes.contains(&"org:members:read".to_string()));

    let _ = orgs.delete_organization(org.id).await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM roles WHERE name = $1 AND org_type = 'organization'")
        .bind(&idp_role)
        .execute(&pool)
        .await;
}
