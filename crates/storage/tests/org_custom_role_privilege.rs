//! DB-backed test for the classification sites of custom roles (OR2, migration 095): an account
//! whose only power is a custom role holding an administrative scope is privileged wherever the
//! code decides that by role names, so it cannot escape the e-mail-code refusal (SSO linking and
//! auto-join), the link classes of an IdP key change, or the privileged count of a domain
//! enforcement dialog.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use chrono::Utc;
use lullaby_common::{MemberRole, Organization, OrganizationMember};
use lullaby_storage::org_custom_roles::{NewCustomRole, ADMIN_SCOPE_NAMES};
use lullaby_storage::sso_links::{LinkedVia, SsoLink};
use lullaby_storage::Storage;
use sqlx::PgPool;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_admin_holder_is_privileged_for_sso_jit_and_link_classification() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    let orgs = storage.organizations();
    let roles = storage.custom_roles();
    let tag = Uuid::new_v4().simple().to_string();
    let domain = format!("croles-{tag}.example.invalid");

    let org = Organization::new(
        format!("Priv {tag}"),
        format!("cpriv-{tag}"),
        Uuid::new_v4(),
    );
    orgs.create_organization(&org).await.unwrap();

    // One account per case: a plain member, a holder of a role with no administrative scope,
    // and a holder of a role with each administrative scope.
    let mut cases: Vec<(Uuid, &str, bool)> = Vec::new();
    let mut scope_sets: Vec<(String, Vec<String>, bool)> = vec![
        ("plain".into(), vec![], false),
        ("read-only".into(), vec!["org:members:read".into()], false),
    ];
    for scope in ADMIN_SCOPE_NAMES {
        scope_sets.push((
            scope.replace([':', '_'], "-"),
            vec![scope.to_string()],
            true,
        ));
    }
    for (slug, scopes, privileged) in &scope_sets {
        let user = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, email, role, status, created_at, updated_at) \
             VALUES ($1, $2, 'user', 'active', NOW(), NOW())",
        )
        .bind(user)
        .bind(format!("{slug}@{domain}"))
        .execute(&pool)
        .await
        .unwrap();
        orgs.add_member(&OrganizationMember::new(org.id, user, MemberRole::Member))
            .await
            .unwrap();
        if !scopes.is_empty() {
            let role = roles
                .create(&NewCustomRole {
                    organization_id: org.id,
                    slug: &format!("role-{slug}"),
                    display_name: "Role",
                    description: None,
                    scopes,
                    actor: None,
                })
                .await
                .unwrap();
            roles
                .set_member_roles(org.id, user, &[role.id], None)
                .await
                .unwrap();
        }
        storage
            .sso_links()
            .insert_in(
                &mut pool.acquire().await.unwrap(),
                &SsoLink {
                    organization_id: org.id,
                    idp_key: "saml|idp|nameid".into(),
                    subject: format!("sub-{slug}-{tag}"),
                    name_id_format: None,
                    user_id: user,
                    linked_at: Utc::now(),
                    linked_via: LinkedVia::Proof,
                },
            )
            .await
            .unwrap();
        cases.push((user, slug.as_str(), *privileged));
    }

    // The e-mail-code refusal (SSO linking and auto-join ask the same function).
    for (user, slug, privileged) in &cases {
        assert_eq!(
            orgs.is_privileged_account(*user).await.unwrap(),
            *privileged,
            "{slug}"
        );
    }
    // The link classes of an IdP key change: a custom admin is 'privileged' and so is not
    // carried over as an ordinary link.
    let counts = storage
        .sso_links()
        .counts_by_class(org.id, "saml|idp|nameid")
        .await
        .unwrap();
    assert_eq!(counts.privileged, ADMIN_SCOPE_NAMES.len() as i64);
    assert_eq!(counts.other, 2);
    assert_eq!((counts.owner, counts.admin), (0, 0));
    // The domain enforcement dialog's counts: privileged by the same rule, never "staff" (that
    // is a platform or console role).
    let on_domain = orgs
        .accounts_on_domains(std::slice::from_ref(&domain))
        .await
        .unwrap();
    assert_eq!(on_domain.len(), cases.len());
    for (user, privileged, staff) in on_domain {
        let expected = cases.iter().find(|c| c.0 == user).unwrap();
        assert_eq!(privileged, expected.2, "{}", expected.1);
        assert!(!staff);
    }

    let _ = orgs.delete_organization(org.id).await;
    for (user, _, _) in cases {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await;
    }
}
