//! DB-backed tests for role provenance (enterprise SSO phase E, E1b, migration 093): an `idp`
//! role row survives an SSO sign-in and a machine directory seat write untouched, a console or invitation
//! write is `manual` and upgrades an `idp` row with exactly one seat change, and the suspended-seat
//! backfill labels every suspended seat `admin`.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use chrono::Duration;
use lullaby_common::{InviteeKind, MemberRole, Organization, OrganizationMember, User};
use lullaby_storage::organizations::{AcceptOutcome, InvitationCreate, NewInvitation};
use lullaby_storage::{SeatPut, Storage};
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

async fn account(env: &Env) -> User {
    let user = User::new(
        format!("prov-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    env.storage.users().create(&user).await.unwrap();
    user
}

/// Template roles of these tests' own, with no scopes: provenance needs several roles that are
/// neither owner nor admin. Created once; the rows stay for later runs.
const TEST_ROLES: [&str; 3] = ["prov_billing", "prov_staff", "prov_viewer"];

async fn ensure_test_roles(env: &Env) {
    for name in TEST_ROLES {
        sqlx::query(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $1, 'Test template role', 'organization', FALSE, FALSE) \
             ON CONFLICT (name, org_type) DO NOTHING",
        )
        .bind(name)
        .execute(&env.raw)
        .await
        .unwrap();
    }
}

/// An organization whose owner holds the owner seat.
async fn org_with_owner(env: &Env) -> (Organization, User) {
    ensure_test_roles(env).await;
    let owner = account(env).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Prov {tag}"), format!("prov-{tag}"), owner.id);
    let orgs = env.storage.organizations();
    orgs.create_organization(&org).await.unwrap();
    orgs.add_member(&OrganizationMember::new(
        org.id,
        owner.id,
        MemberRole::Owner,
    ))
    .await
    .unwrap();
    (org, owner)
}

async fn role_id(env: &Env, name: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM roles WHERE name = $1 AND org_type = 'organization'")
        .bind(name)
        .fetch_one(&env.raw)
        .await
        .unwrap()
}

/// Give `user` a seat and one `idp` role row, as the directory worker will.
async fn idp_seat(env: &Env, org: &Organization, user: &User, role: &str) {
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    set_idp_role(env, org, user, role).await;
}

async fn set_idp_role(env: &Env, org: &Organization, user: &User, role: &str) {
    let id = role_id(env, role).await;
    sqlx::query(
        "INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_via) \
         VALUES ($1, $2, $3, 'idp')",
    )
    .bind(org.id)
    .bind(user.id)
    .bind(id)
    .execute(&env.raw)
    .await
    .unwrap();
    let mut tx = env.storage.begin().await.unwrap();
    env.storage
        .organizations()
        .sync_legacy_member_columns_in(&mut tx, org.id, user.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    settle(env, org, user).await;
}

/// Clear the outbox so a later count shows only what the next write queued.
async fn settle(env: &Env, org: &Organization, user: &User) {
    sqlx::query("DELETE FROM authz_outbox WHERE organization_id = $1 AND user_id = $2")
        .bind(org.id)
        .bind(user.id)
        .execute(&env.raw)
        .await
        .unwrap();
}

async fn provenance(env: &Env, org: &Organization, user: &User) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT r.name, mr.granted_via FROM organization_member_roles mr \
           JOIN roles r ON r.id = mr.role_id \
          WHERE mr.organization_id = $1 AND mr.user_id = $2 ORDER BY r.name",
    )
    .bind(org.id)
    .bind(user.id)
    .fetch_all(&env.raw)
    .await
    .unwrap()
}

async fn version(env: &Env, user: &User) -> i64 {
    env.storage
        .authz_outbox()
        .authz_version(user.id)
        .await
        .unwrap()
}

async fn pending_seat_rows(env: &Env, org: &Organization, user: &User) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM authz_outbox WHERE kind = 'membership' AND organization_id = $1 \
         AND user_id = $2 AND status = 'pending'",
    )
    .bind(org.id)
    .bind(user.id)
    .fetch_one(&env.raw)
    .await
    .unwrap()
}

async fn cleanup(env: &Env, org: &Organization) {
    let _ = env
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}

fn rel(rows: &[(String, String)]) -> Vec<(&str, &str)> {
    rows.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idp_admins_sso_sign_in_leaves_the_role_row_and_the_seat_key_alone() {
    let Some(env) = env().await else { return };
    let (org, _owner) = org_with_owner(&env).await;
    let person = account(&env).await;
    idp_seat(&env, &org, &person, "admin").await;
    let orgs = env.storage.organizations();
    let before = version(&env, &person).await;

    // The SSO path reads the seat and writes it back with a fresh last_sso_login.
    for _ in 0..2 {
        let mut seat = orgs.get_member(org.id, person.id).await.unwrap().unwrap();
        assert_eq!(seat.role, MemberRole::Admin);
        seat.last_sso_login = Some(chrono::Utc::now());
        let mut tx = env.storage.begin().await.unwrap();
        orgs.update_member_in(&mut tx, &seat).await.unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(
        rel(&provenance(&env, &org, &person).await),
        vec![("admin", "idp")]
    );
    assert_eq!(
        version(&env, &person).await,
        before,
        "no seat change, no new token version"
    );
    assert_eq!(
        pending_seat_rows(&env, &org, &person).await,
        0,
        "nothing queued for the outbox"
    );
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_role_deletes_owner_and_admin_rows_of_any_provenance_and_writes_manual_ones() {
    let Some(env) = env().await else { return };
    let (org, _owner) = org_with_owner(&env).await;
    let person = account(&env).await;
    idp_seat(&env, &org, &person, "admin").await;
    let orgs = env.storage.organizations();

    // A console demotion: the legacy role text changes, so the idp admin row goes.
    let mut seat = orgs.get_member(org.id, person.id).await.unwrap().unwrap();
    seat.role = MemberRole::Member;
    orgs.update_member(&seat).await.unwrap();
    assert!(provenance(&env, &org, &person).await.is_empty());

    // And a promotion writes a manual row.
    seat.role = MemberRole::Admin;
    orgs.update_member(&seat).await.unwrap();
    assert_eq!(
        rel(&provenance(&env, &org, &person).await),
        vec![("admin", "manual")]
    );
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn put_seat_replaces_only_manual_rows_keeps_idp_ones_and_is_idempotent() {
    let Some(env) = env().await else { return };
    let (org, _owner) = org_with_owner(&env).await;
    let person = account(&env).await;
    idp_seat(&env, &org, &person, "prov_billing").await;
    // A manual row beside the idp one.
    sqlx::query(
        "INSERT INTO organization_member_roles (organization_id, user_id, role_id) VALUES ($1, $2, $3)",
    )
    .bind(org.id)
    .bind(person.id)
    .bind(role_id(&env, "prov_viewer").await)
    .execute(&env.raw)
    .await
    .unwrap();
    let dir = env.storage.directory();

    // The directory asks for nothing but "prov_staff": the manual viewer row goes, the idp one
    // stays.
    let out = dir
        .put_seat(
            org.id,
            person.id,
            MemberRole::Member,
            &["prov_staff".to_string()],
        )
        .await
        .unwrap();
    assert!(matches!(out, SeatPut::Applied { changed: true }), "{out:?}");
    assert_eq!(
        rel(&provenance(&env, &org, &person).await),
        vec![("prov_billing", "idp"), ("prov_staff", "manual")]
    );
    // Repeating the call changes nothing.
    settle(&env, &org, &person).await;
    let v = version(&env, &person).await;
    let out = dir
        .put_seat(
            org.id,
            person.id,
            MemberRole::Member,
            &["prov_staff".to_string()],
        )
        .await
        .unwrap();
    assert!(
        matches!(out, SeatPut::Applied { changed: false }),
        "{out:?}"
    );
    assert_eq!(version(&env, &person).await, v);
    assert_eq!(pending_seat_rows(&env, &org, &person).await, 0);

    // Asking for the idp role itself is a manual write: it upgrades the row, once.
    let out = dir
        .put_seat(
            org.id,
            person.id,
            MemberRole::Member,
            &["prov_staff".to_string(), "prov_billing".to_string()],
        )
        .await
        .unwrap();
    assert!(matches!(out, SeatPut::Applied { changed: true }), "{out:?}");
    assert_eq!(
        rel(&provenance(&env, &org, &person).await),
        vec![("prov_billing", "manual"), ("prov_staff", "manual")]
    );
    assert_eq!(
        pending_seat_rows(&env, &org, &person).await,
        1,
        "exactly one outbox row"
    );
    // (A row UPDATE marks the seat for its old and its new values, so the version moves by two.)
    let upgraded = version(&env, &person).await;
    assert!(upgraded > v);
    // A manual write over a manual row touches nothing.
    let out = dir
        .put_seat(
            org.id,
            person.id,
            MemberRole::Member,
            &["prov_staff".to_string(), "prov_billing".to_string()],
        )
        .await
        .unwrap();
    assert!(
        matches!(out, SeatPut::Applied { changed: false }),
        "{out:?}"
    );
    assert_eq!(version(&env, &person).await, upgraded);
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn transfer_ownership_and_console_role_writes_are_manual_and_upgrade_idp_rows() {
    let Some(env) = env().await else { return };
    let (org, owner) = org_with_owner(&env).await;
    let successor = account(&env).await;
    idp_seat(&env, &org, &successor, "admin").await;
    let orgs = env.storage.organizations();

    let out = orgs
        .transfer_ownership(org.id, owner.id, successor.id)
        .await
        .unwrap();
    assert!(matches!(
        out,
        lullaby_storage::organizations::TransferOutcome::Transferred
    ));
    assert_eq!(
        rel(&provenance(&env, &org, &successor).await),
        vec![("owner", "manual")]
    );
    assert_eq!(
        rel(&provenance(&env, &org, &owner).await),
        vec![("admin", "manual")]
    );

    // set_member_roles: an idp row the console keeps becomes manual; one it drops is deleted.
    let other = account(&env).await;
    idp_seat(&env, &org, &other, "prov_billing").await;
    set_idp_role(&env, &org, &other, "prov_viewer").await;
    let before = version(&env, &other).await;
    orgs.set_member_roles(
        org.id,
        other.id,
        &[role_id(&env, "prov_billing").await],
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        rel(&provenance(&env, &org, &other).await),
        vec![("prov_billing", "manual")]
    );
    assert!(version(&env, &other).await > before);
    // The same write again changes nothing.
    settle(&env, &org, &other).await;
    let v = version(&env, &other).await;
    orgs.set_member_roles(
        org.id,
        other.id,
        &[role_id(&env, "prov_billing").await],
        None,
    )
    .await
    .unwrap();
    assert_eq!(version(&env, &other).await, v);
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invitation_accept_and_jit_write_manual_rows() {
    let Some(env) = env().await else { return };
    let (org, owner) = org_with_owner(&env).await;
    let orgs = env.storage.organizations();

    // An invitation accepted by someone who already holds the role through the directory.
    let invitee = account(&env).await;
    idp_seat(&env, &org, &invitee, "prov_billing").await;
    let created = match orgs
        .create_invitation(&NewInvitation {
            organization_id: org.id,
            inviter_id: owner.id,
            identifier: invitee.email.clone(),
            kind: InviteeKind::Email,
            role_ids: vec![
                role_id(&env, "prov_billing").await,
                role_id(&env, "prov_viewer").await,
            ],
            ttl: Duration::days(1),
            invitee_user_id: None,
        })
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("fresh invitation"),
    };
    let hash = orgs.invitation_token_hash(&created.token).await.unwrap();
    let out = orgs
        .accept_invitation(&hash, invitee.id, &invitee.email.clone())
        .await
        .unwrap();
    assert!(matches!(out, AcceptOutcome::Accepted(_)), "{out:?}");
    assert_eq!(
        rel(&provenance(&env, &org, &invitee).await),
        vec![("prov_billing", "manual"), ("prov_viewer", "manual")]
    );

    // JIT: a new seat with the auto-join roles, written manual.
    let jit = account(&env).await;
    sqlx::query("INSERT INTO organization_jit_roles (organization_id, role_id) VALUES ($1, $2)")
        .bind(org.id)
        .bind(role_id(&env, "prov_viewer").await)
        .execute(&env.raw)
        .await
        .unwrap();
    let joined = orgs.join_via_jit(org.id, jit.id, &[]).await.unwrap();
    assert_eq!(joined, Some(vec!["prov_viewer".to_string()]));
    assert_eq!(
        rel(&provenance(&env, &org, &jit).await),
        vec![("prov_viewer", "manual")]
    );
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_legacy_member_columns_still_list_every_role_whatever_its_provenance() {
    let Some(env) = env().await else { return };
    let (org, _owner) = org_with_owner(&env).await;
    let person = account(&env).await;
    idp_seat(&env, &org, &person, "admin").await;
    set_idp_role(&env, &org, &person, "prov_billing").await;
    let seat = env
        .storage
        .organizations()
        .get_member(org.id, person.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seat.role, MemberRole::Admin);
    assert_eq!(
        seat.roles,
        vec!["admin".to_string(), "prov_billing".to_string()]
    );
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_seat_written_before_093_reads_as_admin_suspended() {
    let Some(env) = env().await else { return };
    let (org, _owner) = org_with_owner(&env).await;
    let person = account(&env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            person.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organization_members SET status = 'suspended' WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org.id)
    .bind(person.id)
    .execute(&env.raw)
    .await
    .unwrap();
    // The migration's backfill statement, run again, labels it and queues nothing.
    settle(&env, &org, &person).await;
    sqlx::query(
        "UPDATE organization_members SET suspended_source = 'admin' \
          WHERE status = 'suspended' AND suspended_source IS NULL AND organization_id = $1",
    )
    .bind(org.id)
    .execute(&env.raw)
    .await
    .unwrap();
    let source: Option<String> = sqlx::query_scalar(
        "SELECT suspended_source FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org.id)
    .bind(person.id)
    .fetch_one(&env.raw)
    .await
    .unwrap();
    assert_eq!(source.as_deref(), Some("admin"));
    assert_eq!(
        pending_seat_rows(&env, &org, &person).await,
        0,
        "the label is not a seat change"
    );
    cleanup(&env, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_is_exempt_whatever_administrative_power_a_seat_holds() {
    let Some(env) = env().await else { return };
    let (org, owner) = org_with_owner(&env).await;
    let scim = env.storage.scim();
    // The owner is exempt by owner_id and by its Owner seat.
    assert!(scim.is_exempt(org.id, owner.id).await.unwrap());

    let plain = account(&env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            plain.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    assert!(
        !scim.is_exempt(org.id, plain.id).await.unwrap(),
        "a plain member is not exempt"
    );

    // Founder 2 Nov 2026 (Slack/Okta): an administrator is not exempt, however the row was granted
    // (a console promotion, `manual`, or the directory's own, `idp`).
    let manual = account(&env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            manual.id,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    assert!(
        !scim.is_exempt(org.id, manual.id).await.unwrap(),
        "a manual admin is not exempt"
    );
    let idp = account(&env).await;
    idp_seat(&env, &org, &idp, "admin").await;
    assert!(
        !scim.is_exempt(org.id, idp.id).await.unwrap(),
        "an idp admin is not exempt"
    );
    // A non-admin role of any provenance does not exempt.
    let billing = account(&env).await;
    idp_seat(&env, &org, &billing, "prov_billing").await;
    assert!(!scim.is_exempt(org.id, billing.id).await.unwrap());
    // A custom role carrying an administrative scope does not exempt either.
    let custom = account(&env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            custom.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let ops = env
        .storage
        .custom_roles()
        .create(&lullaby_storage::org_custom_roles::NewCustomRole {
            organization_id: org.id,
            slug: "ops",
            display_name: "Ops",
            description: None,
            scopes: &["org:members:write".to_string()],
            actor: None,
        })
        .await
        .unwrap();
    env.storage
        .custom_roles()
        .set_member_roles(org.id, custom.id, &[ops.id], None)
        .await
        .unwrap();
    assert!(
        !scim.is_exempt(org.id, custom.id).await.unwrap(),
        "an administrative custom role is not exempt"
    );
    // A second owner, by an `owner` role row alone (not `owner_id`), is exempt.
    let co_owner = account(&env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org.id,
            co_owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    assert!(scim.is_exempt(org.id, co_owner.id).await.unwrap());
    // The person's exemption is per organization.
    let (other_org, _) = org_with_owner(&env).await;
    assert!(!scim.is_exempt(other_org.id, co_owner.id).await.unwrap());
    // The suspension source of a seat.
    assert!(!scim
        .seat_suspended_by_directory(org.id, plain.id)
        .await
        .unwrap());
    sqlx::query("UPDATE organization_members SET status = 'suspended', suspended_source = 'directory' WHERE organization_id = $1 AND user_id = $2")
        .bind(org.id).bind(plain.id).execute(&env.raw).await.unwrap();
    assert!(scim
        .seat_suspended_by_directory(org.id, plain.id)
        .await
        .unwrap());
    sqlx::query("UPDATE organization_members SET suspended_source = 'admin' WHERE organization_id = $1 AND user_id = $2")
        .bind(org.id).bind(plain.id).execute(&env.raw).await.unwrap();
    assert!(!scim
        .seat_suspended_by_directory(org.id, plain.id)
        .await
        .unwrap());
    cleanup(&env, &org).await;
    cleanup(&env, &other_org).await;
}
