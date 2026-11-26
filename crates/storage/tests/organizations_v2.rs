//! DB-backed tests for migration 026 and the organizations v2 store methods: hierarchy paths,
//! member roles and effective scopes, invitations (hashing, atomic accept, expiry) and
//! auto-join domains.
//!
//! Runs only when `TREATO_TEST_DATABASE_URL` points at a database whose name starts with
//! `treato_test_`; otherwise each test is a no-op. Every test makes its own organizations
//! with unique slugs and removes them at the end.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::Duration;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::Barrier;
use treato_common::{
    InvitationStatus, InviteeKind, MemberRole, MemberStatus, Organization, OrganizationKind,
    OrganizationMember, OrganizationRole,
};
use treato_storage::organizations::{
    AcceptOutcome, InvitationCreate, NewInvitation, MAX_ORG_DEPTH,
};
use treato_storage::{OrganizationStore, Storage};
use uuid::Uuid;

async fn connect(url: &str) -> (Storage, PgPool) {
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap();
    (storage, pool)
}

fn new_org(kind: OrganizationKind) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let mut org = Organization::new(format!("Org {tag}"), format!("orgv2-{tag}"), Uuid::new_v4());
    org.kind = kind;
    org
}

async fn root(store: &OrganizationStore, kind: OrganizationKind) -> Organization {
    let org = new_org(kind);
    store.create_organization(&org).await.unwrap();
    org
}

async fn member(store: &OrganizationStore, org_id: Uuid) -> Uuid {
    let user_id = Uuid::new_v4();
    store
        .add_member(&OrganizationMember::new(
            org_id,
            user_id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    user_id
}

async fn roles(store: &OrganizationStore, org_id: Uuid, names: &[&str]) -> Vec<OrganizationRole> {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let found = store.resolve_role_names(org_id, &names).await.unwrap();
    assert_eq!(found.len(), names.len(), "seeded roles {names:?}");
    found
}

fn ids(roles: &[OrganizationRole]) -> Vec<Uuid> {
    roles.iter().map(|r| r.id).collect()
}

fn names(roles: &[OrganizationRole]) -> Vec<String> {
    let mut n: Vec<String> = roles.iter().map(|r| r.name.clone()).collect();
    n.sort();
    n
}

/// Delete organizations deepest first (parent_id is ON DELETE RESTRICT). Members, roles,
/// invitations and auto-join rows go with them.
async fn cleanup(pool: &PgPool, org_ids: &[Uuid]) {
    // One level at a time: leaves first.
    for _ in 0..=MAX_ORG_DEPTH {
        let _ = sqlx::query(
            "DELETE FROM organizations o WHERE o.id = ANY($1) AND NOT EXISTS \
             (SELECT 1 FROM organizations c WHERE c.parent_id = o.id)",
        )
        .bind(org_ids)
        .execute(pool)
        .await;
    }
}

fn invitation(org_id: Uuid, identifier: &str, role_ids: Vec<Uuid>, ttl: Duration) -> NewInvitation {
    NewInvitation {
        organization_id: org_id,
        inviter_id: Uuid::new_v4(),
        identifier: identifier.to_string(),
        kind: InviteeKind::Email,
        role_ids,
        ttl,
        invitee_user_id: None,
    }
}

async fn created(store: &OrganizationStore, new: &NewInvitation) -> (Uuid, String) {
    match store.create_invitation(new).await.unwrap() {
        InvitationCreate::Created(c) => (c.invitation.id, c.token),
        InvitationCreate::AlreadyPending => panic!("expected a new invitation"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn migration_seeds_scopes_and_role_sets() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();

    let scopes: Vec<String> = store
        .list_scopes()
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    for want in [
        "org:members:read",
        "org:members:write",
        "org:settings:write",
        "org:billing:write",
        "org:patients:read",
        "org:patients:write",
        "org:appointments:read",
        "org:appointments:write",
        "org:prescriptions:write",
        "org:credentials:write",
    ] {
        assert!(scopes.contains(&want.to_string()), "{want}");
    }

    let org = root(&store, OrganizationKind::Clinic).await;
    let for_role = |name: &'static str| {
        let store = &store;
        async move {
            let r = roles(store, org.id, &[name]).await;
            store.scopes_for_roles(&ids(&r)).await.unwrap()
        }
    };
    // The nine scopes of the clinic template and `org:credentials:write` (migration 080).
    assert_eq!(for_role("owner").await.len(), 10);
    assert_eq!(for_role("admin").await.len(), 10);
    assert_eq!(
        for_role("doctor").await,
        [
            "org:appointments:read",
            "org:appointments:write",
            "org:patients:read",
            "org:patients:write",
            "org:prescriptions:write"
        ]
    );
    assert_eq!(
        for_role("staff").await,
        [
            "org:appointments:read",
            "org:appointments:write",
            "org:patients:read"
        ]
    );
    assert_eq!(
        for_role("viewer").await,
        [
            "org:appointments:read",
            "org:members:read",
            "org:patients:read"
        ]
    );
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hierarchy_maintains_path_ancestors_and_descendants() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();

    let top = root(&store, OrganizationKind::Hospital).await;
    assert_eq!(top.path, "");
    let stored_top = store.get_organization(top.id).await.unwrap().unwrap();
    assert_eq!(stored_top.kind, OrganizationKind::Hospital);
    assert_eq!(stored_top.parent_id, None);
    assert_eq!(stored_top.path, "");

    // The caller's parent_id and path are ignored: the store owns them.
    let mut dept = new_org(OrganizationKind::Department);
    dept.path = "bogus/".to_string();
    dept.parent_id = Some(Uuid::new_v4());
    let dept = store.create_child(top.id, &dept).await.unwrap();
    assert_eq!(dept.parent_id, Some(top.id));
    assert_eq!(dept.path, format!("{}/", top.id));

    let ward = store
        .create_child(dept.id, &new_org(OrganizationKind::Department))
        .await
        .unwrap();
    assert_eq!(ward.path, format!("{}/{}/", top.id, dept.id));
    let sibling = store
        .create_child(top.id, &new_org(OrganizationKind::Clinic))
        .await
        .unwrap();

    // Ancestors: root first, not including the organization itself.
    let anc: Vec<Uuid> = store
        .ancestors(ward.id)
        .await
        .unwrap()
        .iter()
        .map(|o| o.id)
        .collect();
    assert_eq!(anc, [top.id, dept.id]);
    assert!(store.ancestors(top.id).await.unwrap().is_empty());

    // Descendants: everything below, not the organization itself, nothing from elsewhere.
    let mut below: Vec<Uuid> = store
        .descendants(top.id)
        .await
        .unwrap()
        .iter()
        .map(|o| o.id)
        .collect();
    below.sort();
    let mut want = vec![dept.id, ward.id, sibling.id];
    want.sort();
    assert_eq!(below, want);
    let below_dept: Vec<Uuid> = store
        .descendants(dept.id)
        .await
        .unwrap()
        .iter()
        .map(|o| o.id)
        .collect();
    assert_eq!(below_dept, [ward.id]);
    assert!(store.descendants(ward.id).await.unwrap().is_empty());

    // Errors: unknown parent, taken slug, parent is protected from deletion while it has children.
    let err = store
        .create_child(Uuid::new_v4(), &new_org(OrganizationKind::Clinic))
        .await
        .unwrap_err();
    assert!(matches!(err, treato_common::Error::Validation(_)), "{err}");
    let mut dup = new_org(OrganizationKind::Clinic);
    dup.slug = dept.slug.clone();
    let err = store.create_child(top.id, &dup).await.unwrap_err();
    assert!(matches!(err, treato_common::Error::Validation(_)), "{err}");
    assert!(store.delete_organization(top.id).await.is_err());

    // Depth cap.
    let mut parent = ward;
    let mut made = vec![top.id, dept.id, parent.id, sibling.id];
    loop {
        let depth = parent.path.matches('/').count();
        match store
            .create_child(parent.id, &new_org(OrganizationKind::Department))
            .await
        {
            Ok(next) => {
                assert!(depth < MAX_ORG_DEPTH);
                made.push(next.id);
                parent = next;
            }
            Err(e) => {
                assert!(matches!(e, treato_common::Error::Validation(_)), "{e}");
                assert_eq!(depth, MAX_ORG_DEPTH);
                break;
            }
        }
    }
    cleanup(&pool, &made).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn member_roles_drive_effective_scopes_and_legacy_columns() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let org = root(&store, OrganizationKind::Clinic).await;
    let user = member(&store, org.id).await;

    // A plain member holds no organization scopes.
    assert!(store
        .effective_scopes(org.id, user)
        .await
        .unwrap()
        .is_empty());

    let doctor = roles(&store, org.id, &["doctor"]).await;
    store
        .set_member_roles(org.id, user, &ids(&doctor), None)
        .await
        .unwrap();
    assert!(store
        .effective_scopes(org.id, user)
        .await
        .unwrap()
        .contains(&"org:prescriptions:write".to_string()));

    // Several roles: the union of their scopes; replacing drops the old ones.
    let both = roles(&store, org.id, &["staff", "viewer"]).await;
    store
        .set_member_roles(org.id, user, &ids(&both), Some(Uuid::new_v4()))
        .await
        .unwrap();
    let scopes = store.effective_scopes(org.id, user).await.unwrap();
    assert_eq!(
        scopes,
        [
            "org:appointments:read",
            "org:appointments:write",
            "org:members:read",
            "org:patients:read"
        ]
    );
    assert_eq!(
        names(&store.list_member_roles(org.id, user).await.unwrap()),
        ["staff", "viewer"]
    );

    // Members list carries the role names and status.
    let listed = store.list_organization_members(org.id).await.unwrap();
    let me = listed.iter().find(|m| m.user_id == user).unwrap();
    assert_eq!(me.roles, ["staff", "viewer"]);
    assert_eq!(me.status, MemberStatus::Active);

    // Token claims read organization_members.roles: it follows, owner/admin first.
    let admin_and_doctor = roles(&store, org.id, &["doctor", "admin"]).await;
    store
        .set_member_roles(org.id, user, &ids(&admin_and_doctor), None)
        .await
        .unwrap();
    let (role_text, roles_json): (String, serde_json::Value) = sqlx::query_as(
        "SELECT role, roles FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org.id)
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(role_text, "admin");
    assert_eq!(roles_json, serde_json::json!(["admin", "doctor"]));
    // ...and the existing permission resolution (used by switch-org) sees the new roles.
    let perms = storage
        .rbac()
        .resolve_org_permissions(user, org.id)
        .await
        .unwrap();
    assert!(
        perms.contains(&"clinic:members:read".to_string()),
        "{perms:?}"
    );

    // Rejected: empty set, non-member, global role id, unknown id. Nothing changes.
    let before = store.list_member_roles(org.id, user).await.unwrap().len();
    let global_doctor: (Uuid,) =
        sqlx::query_as("SELECT id FROM roles WHERE name = 'doctor' AND org_type IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    for bad in [vec![], vec![global_doctor.0], vec![Uuid::new_v4()]] {
        let err = store
            .set_member_roles(org.id, user, &bad, None)
            .await
            .unwrap_err();
        assert!(matches!(err, treato_common::Error::Validation(_)), "{err}");
    }
    let err = store
        .set_member_roles(org.id, Uuid::new_v4(), &ids(&doctor), None)
        .await
        .unwrap_err();
    assert!(matches!(err, treato_common::Error::Validation(_)), "{err}");
    assert_eq!(
        store.list_member_roles(org.id, user).await.unwrap().len(),
        before
    );

    // A suspended member has no scopes; removing the member removes the role rows.
    sqlx::query("UPDATE organization_members SET status = 'suspended' WHERE organization_id = $1 AND user_id = $2")
        .bind(org.id)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    assert!(store
        .effective_scopes(org.id, user)
        .await
        .unwrap()
        .is_empty());
    store.remove_member(org.id, user).await.unwrap();
    assert!(store
        .list_member_roles(org.id, user)
        .await
        .unwrap()
        .is_empty());

    // The legacy add_member path mirrors owner into the new table.
    let owner_user = Uuid::new_v4();
    store
        .add_member(&OrganizationMember::new(
            org.id,
            owner_user,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    assert_eq!(
        names(&store.list_member_roles(org.id, owner_user).await.unwrap()),
        ["owner"]
    );
    assert_eq!(
        store
            .effective_scopes(org.id, owner_user)
            .await
            .unwrap()
            .len(),
        10
    );
    // ...and demoting through update_member takes it away again.
    let mut m = store.get_member(org.id, owner_user).await.unwrap().unwrap();
    m.role = MemberRole::Member;
    store.update_member(&m).await.unwrap();
    assert!(store
        .effective_scopes(org.id, owner_user)
        .await
        .unwrap()
        .is_empty());

    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invitation_stores_only_a_hash_and_enforces_one_pending_per_invitee() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let org = root(&store, OrganizationKind::Clinic).await;
    let role_ids = ids(&roles(&store, org.id, &["doctor"]).await);
    let email = format!("invitee-{}@example.invalid", Uuid::new_v4());

    let new = invitation(org.id, &email, role_ids.clone(), Duration::days(7));
    let (id, token) = created(&store, &new).await;
    assert_eq!(token.len(), 64);

    let stored: (String,) =
        sqlx::query_as("SELECT token_hash FROM organization_invitations WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(stored.0, token);
    assert_eq!(stored.0.len(), 64);
    assert_eq!(stored.0, store.invitation_token_hash(&token).await.unwrap());
    // The plaintext is nowhere in the row.
    let leaked: (bool,) = sqlx::query_as(
        "SELECT organization_invitations::text LIKE '%' || $2 || '%' \
         FROM organization_invitations WHERE id = $1",
    )
    .bind(id)
    .bind(&token)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!leaked.0);

    let got = store.get_by_token_hash(&stored.0).await.unwrap().unwrap();
    assert_eq!(got.id, id);
    assert_eq!(got.status, InvitationStatus::Pending);
    assert_eq!(got.role_ids, role_ids);
    assert!(store
        .get_by_token_hash("0".repeat(64).as_str())
        .await
        .unwrap()
        .is_none());

    // A second pending invitation to the same invitee is refused; another invitee is fine.
    assert!(matches!(
        store.create_invitation(&new).await.unwrap(),
        InvitationCreate::AlreadyPending
    ));
    let other = invitation(
        org.id,
        "someone-else@example.invalid",
        role_ids.clone(),
        Duration::days(7),
    );
    created(&store, &other).await;
    assert_eq!(store.list_invitations(org.id).await.unwrap().len(), 2);

    // Revoking frees the slot and the token stops working.
    assert!(store.revoke_invitation(org.id, id).await.unwrap());
    assert!(!store.revoke_invitation(org.id, id).await.unwrap());
    assert!(!store.revoke_invitation(Uuid::new_v4(), id).await.unwrap());
    let user = Uuid::new_v4();
    assert!(matches!(
        store
            .accept_invitation(&stored.0, user, &email)
            .await
            .unwrap(),
        AcceptOutcome::Unavailable
    ));
    created(&store, &new).await;

    // Unknown roles are refused.
    let bad = invitation(
        org.id,
        "x@example.invalid",
        vec![Uuid::new_v4()],
        Duration::days(1),
    );
    assert!(store.create_invitation(&bad).await.is_err());

    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_accepts_make_exactly_one_member() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let org = root(&store, OrganizationKind::Clinic).await;
    let doctor = roles(&store, org.id, &["doctor", "staff"]).await;
    let email = format!("race-{}@example.invalid", Uuid::new_v4());
    let (id, token) = created(
        &store,
        &invitation(org.id, &email, ids(&doctor), Duration::days(1)),
    )
    .await;
    let hash = store.invitation_token_hash(&token).await.unwrap();

    let user = Uuid::new_v4();
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let storage = storage.clone();
        let barrier = Arc::clone(&barrier);
        let (hash, email) = (hash.clone(), email.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .organizations()
                .accept_invitation(&hash, user, &email)
                .await
                .unwrap()
        }));
    }
    let mut accepted = 0;
    let mut unavailable = 0;
    for t in tasks {
        match t.await.unwrap() {
            AcceptOutcome::Accepted(inv) => {
                accepted += 1;
                assert_eq!(inv.id, id);
                assert_eq!(inv.status, InvitationStatus::Accepted);
                assert_eq!(inv.accepted_user_id, Some(user));
            }
            AcceptOutcome::Unavailable => unavailable += 1,
            AcceptOutcome::MemberSuspended => panic!("not suspended"),
        }
    }
    assert_eq!((accepted, unavailable), (1, 1));

    // The member and both roles landed with the acceptance, and the scopes follow.
    let m = store.get_member(org.id, user).await.unwrap().unwrap();
    assert_eq!(m.status, MemberStatus::Active);
    assert_eq!(m.roles, ["doctor", "staff"]);
    assert!(store
        .effective_scopes(org.id, user)
        .await
        .unwrap()
        .contains(&"org:prescriptions:write".to_string()));
    let n: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org.id)
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n.0, 1);
    // A replay of the spent token does nothing.
    assert!(matches!(
        store.accept_invitation(&hash, user, &email).await.unwrap(),
        AcceptOutcome::Unavailable
    ));

    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_checks_identifier_expiry_and_suspension() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let org = root(&store, OrganizationKind::Clinic).await;
    let role_ids = ids(&roles(&store, org.id, &["viewer"]).await);

    // Wrong identifier: the invitation is not consumed.
    let email = format!("who-{}@example.invalid", Uuid::new_v4());
    let (_, token) = created(
        &store,
        &invitation(org.id, &email, role_ids.clone(), Duration::days(1)),
    )
    .await;
    let hash = store.invitation_token_hash(&token).await.unwrap();
    let user = Uuid::new_v4();
    assert!(matches!(
        store
            .accept_invitation(&hash, user, "other@example.invalid")
            .await
            .unwrap(),
        AcceptOutcome::Unavailable
    ));
    assert_eq!(
        store
            .get_by_token_hash(&hash)
            .await
            .unwrap()
            .unwrap()
            .status,
        InvitationStatus::Pending
    );

    // Suspended members cannot use an invitation to come back; it stays pending.
    sqlx::query("INSERT INTO organization_members (organization_id, user_id, role, status) VALUES ($1, $2, 'member', 'suspended')")
        .bind(org.id)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        store.accept_invitation(&hash, user, &email).await.unwrap(),
        AcceptOutcome::MemberSuspended
    ));
    assert_eq!(
        store
            .get_by_token_hash(&hash)
            .await
            .unwrap()
            .unwrap()
            .status,
        InvitationStatus::Pending
    );
    assert!(store
        .list_member_roles(org.id, user)
        .await
        .unwrap()
        .is_empty());

    // An invited member becomes active and keeps one membership row.
    sqlx::query("UPDATE organization_members SET status = 'invited' WHERE organization_id = $1 AND user_id = $2")
        .bind(org.id)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        store.accept_invitation(&hash, user, &email).await.unwrap(),
        AcceptOutcome::Accepted(_)
    ));
    let m = store.get_member(org.id, user).await.unwrap().unwrap();
    assert_eq!(
        (m.status, m.roles),
        (MemberStatus::Active, vec!["viewer".to_string()])
    );

    // Expiry: a lapsed invitation reads as expired, cannot be accepted, and does not block a
    // new invitation to the same invitee.
    let late = format!("late-{}@example.invalid", Uuid::new_v4());
    let (lapsed_id, lapsed_token) = created(
        &store,
        &invitation(org.id, &late, role_ids.clone(), Duration::seconds(-5)),
    )
    .await;
    let lapsed_hash = store.invitation_token_hash(&lapsed_token).await.unwrap();
    assert_eq!(
        store
            .get_by_token_hash(&lapsed_hash)
            .await
            .unwrap()
            .unwrap()
            .status,
        InvitationStatus::Expired
    );
    assert!(matches!(
        store
            .accept_invitation(&lapsed_hash, Uuid::new_v4(), &late)
            .await
            .unwrap(),
        AcceptOutcome::Unavailable
    ));
    assert!(!store.revoke_invitation(org.id, lapsed_id).await.unwrap());
    assert!(store.expire_due().await.unwrap() >= 1);
    let status: (String,) =
        sqlx::query_as("SELECT status FROM organization_invitations WHERE id = $1")
            .bind(lapsed_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status.0, "expired");
    let (fresh_id, _) = created(
        &store,
        &invitation(org.id, &late, role_ids.clone(), Duration::days(1)),
    )
    .await;
    assert_ne!(fresh_id, lapsed_id);

    // create_invitation also tidies a lapsed pending row for the same invitee.
    let again = format!("again-{}@example.invalid", Uuid::new_v4());
    created(
        &store,
        &invitation(org.id, &again, role_ids.clone(), Duration::seconds(-5)),
    )
    .await;
    created(
        &store,
        &invitation(org.id, &again, role_ids, Duration::days(1)),
    )
    .await;

    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn jit_domains_match_only_when_verified() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let org = root(&store, OrganizationKind::Hospital).await;
    let other = root(&store, OrganizationKind::Hospital).await;
    let tag = Uuid::new_v4().simple().to_string();
    let verified = format!("verified-{tag}.example.invalid");
    let unverified = format!("pending-{tag}.example.invalid");

    // Unverified: stored and listed, never matched.
    store
        .set_jit_domains(
            org.id,
            &[
                verified.to_uppercase(),
                unverified.clone(),
                unverified.clone(),
            ],
        )
        .await
        .unwrap();
    let listed = store.jit_domains(org.id).await.unwrap();
    assert_eq!(
        listed,
        [(unverified.clone(), false), (verified.clone(), false)]
    );
    assert_eq!(
        store.jit_org_for_email_domain(&verified).await.unwrap(),
        None
    );

    // A verified domain_verifications row turns it on when the list is saved again.
    sqlx::query(
        "INSERT INTO domain_verifications (organization_id, domain, verification_method, \
         verification_token, verified, verified_at) VALUES ($1, $2, 'dns_text', 'x', TRUE, NOW())",
    )
    .bind(org.id)
    .bind(&verified)
    .execute(&pool)
    .await
    .unwrap();
    store
        .set_jit_domains(org.id, &[verified.clone(), unverified.clone()])
        .await
        .unwrap();
    // Verified is not enough: a domain governs auto-join once it is approved (B3b).
    assert_eq!(
        store.jit_org_for_email_domain(&verified).await.unwrap(),
        None
    );
    sqlx::query(
        "UPDATE domain_verifications SET approved_at = NOW() \
          WHERE organization_id = $1 AND domain = $2",
    )
    .bind(org.id)
    .bind(&verified)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        store.jit_org_for_email_domain(&verified).await.unwrap(),
        Some(org.id)
    );
    assert_eq!(
        store
            .jit_org_for_email_domain(&verified.to_uppercase())
            .await
            .unwrap(),
        Some(org.id)
    );
    assert_eq!(
        store.jit_org_for_email_domain(&unverified).await.unwrap(),
        None
    );
    assert_eq!(
        store
            .jit_org_for_email_domain("nobody.example.invalid")
            .await
            .unwrap(),
        None
    );

    // Another organization cannot also hold the domain as verified: since migration 039 the
    // database refuses the second verified row, so it can only keep an unverified claim, and
    // its auto-join entry for the domain stays unverified and never matches.
    let refused = sqlx::query(
        "INSERT INTO domain_verifications (organization_id, domain, verification_method, \
         verification_token, verified, verified_at) VALUES ($1, $2, 'dns_text', 'y', TRUE, NOW())",
    )
    .bind(other.id)
    .bind(&verified)
    .execute(&pool)
    .await;
    assert!(refused.is_err());
    sqlx::query(
        "INSERT INTO domain_verifications (organization_id, domain, verification_method, \
         verification_token, verified) VALUES ($1, $2, 'dns_text', 'y', FALSE)",
    )
    .bind(other.id)
    .bind(&verified)
    .execute(&pool)
    .await
    .unwrap();
    store
        .set_jit_domains(other.id, std::slice::from_ref(&verified))
        .await
        .unwrap();
    assert_eq!(
        store.jit_domains(other.id).await.unwrap(),
        vec![(verified.clone(), false)]
    );
    assert_eq!(
        store.jit_org_for_email_domain(&verified).await.unwrap(),
        Some(org.id)
    );

    // Roles: replaced as a set, template roles only.
    let r = roles(&store, org.id, &["staff", "viewer"]).await;
    store.set_jit_roles(org.id, &ids(&r)).await.unwrap();
    assert_eq!(
        names(&store.jit_roles(org.id).await.unwrap()),
        ["staff", "viewer"]
    );
    let viewer = roles(&store, org.id, &["viewer"]).await;
    store.set_jit_roles(org.id, &ids(&viewer)).await.unwrap();
    assert_eq!(names(&store.jit_roles(org.id).await.unwrap()), ["viewer"]);
    assert!(store
        .set_jit_roles(org.id, &[Uuid::new_v4()])
        .await
        .is_err());
    store.set_jit_roles(org.id, &[]).await.unwrap();
    assert!(store.jit_roles(org.id).await.unwrap().is_empty());

    // Dropping a domain from the list removes it; a suspended organization does not match.
    store.set_jit_domains(org.id, &[unverified]).await.unwrap();
    assert_eq!(
        store.jit_org_for_email_domain(&verified).await.unwrap(),
        None
    );
    store
        .set_jit_domains(org.id, std::slice::from_ref(&verified))
        .await
        .unwrap();
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(org.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store.jit_org_for_email_domain(&verified).await.unwrap(),
        None
    );

    cleanup(&pool, &[org.id, other.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn effective_scopes_inherit_from_every_ancestor() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let hospital = root(&store, OrganizationKind::Hospital).await;
    let clinic = store
        .create_child(hospital.id, &new_org(OrganizationKind::Clinic))
        .await
        .unwrap();
    let dept = store
        .create_child(clinic.id, &new_org(OrganizationKind::Department))
        .await
        .unwrap();
    let other_hospital = root(&store, OrganizationKind::Hospital).await;

    // Admin at the hospital: every scope, write scopes included, on all levels below it.
    let boss = member(&store, hospital.id).await;
    let admin = roles(&store, hospital.id, &["admin"]).await;
    store
        .set_member_roles(hospital.id, boss, &ids(&admin), None)
        .await
        .unwrap();
    for org in [hospital.id, clinic.id, dept.id] {
        let scopes = store.effective_scopes(org, boss).await.unwrap();
        assert_eq!(scopes.len(), 10, "admin scopes on {org}");
        assert!(scopes.contains(&"org:members:write".to_string()));
        assert!(store.is_active_member_in_tree(org, boss).await.unwrap());
    }
    // ...and nothing on an unrelated tree.
    assert!(store
        .effective_scopes(other_hospital.id, boss)
        .await
        .unwrap()
        .is_empty());
    assert!(!store
        .is_active_member_in_tree(other_hospital.id, boss)
        .await
        .unwrap());

    // The union of own and inherited: a viewer at the hospital who is a doctor at the clinic
    // holds both sets at the clinic and the department, but only the viewer set above it.
    let user = member(&store, hospital.id).await;
    let viewer = roles(&store, hospital.id, &["viewer"]).await;
    store
        .set_member_roles(hospital.id, user, &ids(&viewer), None)
        .await
        .unwrap();
    store
        .add_member(&OrganizationMember::new(
            clinic.id,
            user,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let doctor = roles(&store, clinic.id, &["doctor"]).await;
    store
        .set_member_roles(clinic.id, user, &ids(&doctor), None)
        .await
        .unwrap();
    let at_hospital = store.effective_scopes(hospital.id, user).await.unwrap();
    assert_eq!(
        at_hospital,
        [
            "org:appointments:read",
            "org:members:read",
            "org:patients:read"
        ]
    );
    let at_clinic = store.effective_scopes(clinic.id, user).await.unwrap();
    assert_eq!(
        at_clinic,
        [
            "org:appointments:read",
            "org:appointments:write",
            "org:members:read",
            "org:patients:read",
            "org:patients:write",
            "org:prescriptions:write"
        ]
    );
    // A department inherits the clinic's and the hospital's scopes without a membership.
    assert_eq!(
        store.effective_scopes(dept.id, user).await.unwrap(),
        at_clinic
    );

    // A membership on a child grants nothing on its parent.
    let clinic_only = Uuid::new_v4();
    store
        .add_member(&OrganizationMember::new(
            clinic.id,
            clinic_only,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    assert_eq!(
        store
            .effective_scopes(clinic.id, clinic_only)
            .await
            .unwrap()
            .len(),
        10
    );
    assert!(store
        .effective_scopes(hospital.id, clinic_only)
        .await
        .unwrap()
        .is_empty());
    assert!(!store
        .is_active_member_in_tree(hospital.id, clinic_only)
        .await
        .unwrap());

    // A suspended membership on the parent stops inheriting.
    sqlx::query(
        "UPDATE organization_members SET status = 'suspended' \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(hospital.id)
    .bind(boss)
    .execute(&pool)
    .await
    .unwrap();
    assert!(store
        .effective_scopes(dept.id, boss)
        .await
        .unwrap()
        .is_empty());
    assert!(!store.is_active_member_in_tree(dept.id, boss).await.unwrap());

    cleanup(&pool, &[hospital.id, clinic.id, dept.id, other_hospital.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn user_tenants_lists_active_memberships_with_roles_and_inherited_scopes() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let hospital = root(&store, OrganizationKind::Hospital).await;
    let clinic = store
        .create_child(hospital.id, &new_org(OrganizationKind::Clinic))
        .await
        .unwrap();
    let archived = root(&store, OrganizationKind::Company).await;
    let user = member(&store, hospital.id).await;
    let admin = roles(&store, hospital.id, &["admin", "doctor"]).await;
    store
        .set_member_roles(hospital.id, user, &ids(&admin), None)
        .await
        .unwrap();
    store
        .add_member(&OrganizationMember::new(
            clinic.id,
            user,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    store
        .add_member(&OrganizationMember::new(
            archived.id,
            user,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    sqlx::query("UPDATE organizations SET status = 'archived' WHERE id = $1")
        .bind(archived.id)
        .execute(&pool)
        .await
        .unwrap();
    // Make the join order deterministic.
    for (org, hours) in [(hospital.id, 3), (clinic.id, 2), (archived.id, 1)] {
        sqlx::query(
            "UPDATE organization_members SET joined_at = NOW() - make_interval(hours => $3) \
             WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(org)
        .bind(user)
        .bind(hours)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (tenants, truncated) = store.user_tenants(user, 20).await.unwrap();
    assert!(!truncated);
    // The archived organization is left out; hospital first (oldest membership).
    assert_eq!(tenants.len(), 2);
    assert_eq!(tenants[0].organization_id, hospital.id);
    assert_eq!(tenants[0].kind, OrganizationKind::Hospital);
    assert_eq!(tenants[0].slug, hospital.slug);
    assert_eq!(tenants[0].roles, ["admin", "doctor"]);
    // A membership with no roles still lists, with the scopes it inherits from the hospital.
    assert_eq!(tenants[1].organization_id, clinic.id);
    assert!(tenants[1].roles.is_empty());
    // The scopes are exactly what effective_scopes answers for the same organization.
    for t in &tenants {
        assert_eq!(
            t.scopes,
            store
                .effective_scopes(t.organization_id, user)
                .await
                .unwrap()
        );
    }
    assert_eq!(tenants[1].scopes.len(), 10);

    // The limit cuts the list and says so.
    let (first, truncated) = store.user_tenants(user, 1).await.unwrap();
    assert!(truncated);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].organization_id, hospital.id);
    // A user with nothing gets nothing.
    let (none, truncated) = store.user_tenants(Uuid::new_v4(), 20).await.unwrap();
    assert!(none.is_empty() && !truncated);

    cleanup(&pool, &[hospital.id, clinic.id, archived.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn join_via_jit_adds_a_member_once_with_the_jit_roles() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let org = root(&store, OrganizationKind::Clinic).await;
    let deny: Vec<String> = [
        "org:members:write",
        "org:settings:write",
        "org:billing:write",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // viewer is configured; admin sneaks in through the database and must not be granted.
    let viewer = roles(&store, org.id, &["viewer"]).await;
    store.set_jit_roles(org.id, &ids(&viewer)).await.unwrap();
    let admin = roles(&store, org.id, &["admin"]).await;
    sqlx::query("INSERT INTO organization_jit_roles (organization_id, role_id) VALUES ($1, $2)")
        .bind(org.id)
        .bind(admin[0].id)
        .execute(&pool)
        .await
        .unwrap();

    let user = Uuid::new_v4();
    let granted = store
        .join_via_jit(org.id, user, &deny)
        .await
        .unwrap()
        .expect("joined");
    assert_eq!(granted, ["viewer"]);
    let m = store.get_member(org.id, user).await.unwrap().unwrap();
    assert_eq!(m.status, MemberStatus::Active);
    assert_eq!(m.roles, ["viewer"]);
    assert_eq!(
        store.effective_scopes(org.id, user).await.unwrap(),
        [
            "org:appointments:read",
            "org:members:read",
            "org:patients:read"
        ]
    );
    // Second time: already a member, nothing changes.
    assert_eq!(store.join_via_jit(org.id, user, &deny).await.unwrap(), None);

    // A suspended member is not re-admitted.
    let held = Uuid::new_v4();
    store
        .add_member(&OrganizationMember::new(org.id, held, MemberRole::Member))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organization_members SET status = 'suspended' \
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(org.id)
    .bind(held)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(store.join_via_jit(org.id, held, &deny).await.unwrap(), None);
    assert_eq!(
        store
            .get_member(org.id, held)
            .await
            .unwrap()
            .unwrap()
            .status,
        MemberStatus::Suspended
    );

    cleanup(&pool, &[org.id]).await;
}
