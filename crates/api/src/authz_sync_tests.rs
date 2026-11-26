//! The OpenFGA mirror: the mapping (no database), and the worker and reconcile against the test
//! database and a real OpenFGA (`openfga_test_server`) loaded with the documented model. The
//! database tests return at once without `LULLABY_TEST_DATABASE_URL`, and the store tests without
//! an `openfga` binary.

use super::*;
use crate::openfga_test_server::{test_openfga, FgaTuple, TestFga};
use crate::test_support::{test_database_url, test_state};
use crate::AppState;
use lullaby_common::{MemberRole, Organization, OrganizationMember};

fn settings_for(server: &TestFga, apply: bool) -> OpenFgaSettings {
    OpenFgaSettings {
        api_url: server.base.clone(),
        store_id: server.store_id.clone(),
        model_id: server.model_id.clone(),
        token: server.token.clone(),
        write: true,
        reconcile_apply: apply,
        types: OpenFgaTypes::default(),
    }
}

fn writer_for(server: &TestFga) -> FgaWriter {
    FgaWriter::new(&settings_for(server, true))
}

fn mapping() -> Mapping {
    Mapping::new(OpenFgaTypes::default())
}

fn membership(role: &str) -> MembershipState {
    MembershipState {
        org_status: "active".into(),
        member_role: role.into(),
        member_status: "active".into(),
    }
}

async fn person(state: &AppState, tag: &str) -> lullaby_common::User {
    let user = lullaby_common::User::new(
        format!("mirror-{tag}-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    state.storage.users().create(&user).await.unwrap();
    user
}

fn new_org(tag: &str, owner: Uuid) -> Organization {
    Organization::new(
        format!("Mirror {tag}"),
        format!(
            "mirror-{tag}-{}",
            &Uuid::new_v4().simple().to_string()[..10]
        ),
        owner,
    )
}

async fn pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

/// A global role of this test's own, so the test does not depend on the seeded names.
async fn global_role() -> String {
    let name = format!("mirror_role_{}", &Uuid::new_v4().simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO roles (id, name, display_name, org_type, is_default, is_system) \
         VALUES (gen_random_uuid(), $1, $1, NULL, FALSE, FALSE)",
    )
    .bind(&name)
    .execute(&pool().await)
    .await
    .unwrap();
    name
}

// ── The mapping ─────────────────────────────────────────────────────────────

#[test]
fn a_member_holds_their_organization_role_and_nothing_else() {
    for role in ["owner", "admin", "member"] {
        assert_eq!(member_relation(&membership(role)), Some(role));
    }
    assert_eq!(member_relation(&membership("guest")), None);
    let mut invited = membership("owner");
    invited.member_status = "invited".into();
    assert_eq!(member_relation(&invited), None);
    let mut suspended_org = membership("owner");
    suspended_org.org_status = "suspended".into();
    assert_eq!(member_relation(&suspended_org), None);

    let (org, user) = (Uuid::new_v4(), Uuid::new_v4());
    let m = mapping();
    assert_eq!(
        m.membership_tuples(org, user, Some(&membership("admin"))),
        [Tuple::new(
            format!("user:{user}"),
            "admin",
            format!("organization:{org}")
        )]
        .into()
    );
    assert!(m.membership_tuples(org, user, None).is_empty());
}

#[test]
fn an_active_child_organization_links_to_its_parent() {
    let (id, parent) = (Uuid::new_v4(), Uuid::new_v4());
    let m = mapping();
    let org = |status: &str, parent_id| OrgState {
        status: status.into(),
        parent_id,
    };
    assert_eq!(
        m.org_links(id, &org("active", Some(parent))),
        [Tuple::new(
            format!("organization:{parent}"),
            "parent",
            format!("organization:{id}")
        )]
        .into()
    );
    assert!(m.org_links(id, &org("active", None)).is_empty());
    assert!(m.org_links(id, &org("archived", Some(parent))).is_empty());
}

#[test]
fn global_roles_are_role_objects_by_name_and_unusable_names_are_left_out() {
    let user = Uuid::new_v4();
    let names: Vec<String> = ["auditor", "bad name", "a#b", "x:y", ""]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        mapping().role_tuples(user, &names),
        [Tuple::new(
            format!("user:{user}"),
            "assignee",
            "role:auditor"
        )]
        .into()
    );
}

#[test]
fn type_names_come_from_the_configuration() {
    let m = Mapping::new(OpenFgaTypes {
        user: "account".into(),
        organization: "tenant".into(),
        role: "group".into(),
    });
    let (org, user) = (Uuid::new_v4(), Uuid::new_v4());
    assert_eq!(
        m.membership_tuples(org, user, Some(&membership("member"))),
        [Tuple::new(
            format!("account:{user}"),
            "member",
            format!("tenant:{org}")
        )]
        .into()
    );
    assert_eq!(m.role("ops").as_deref(), Some("group:ops"));
    // Under these names, the default ones are not Lullaby's.
    assert_eq!(
        m.key_of(&Tuple::new(
            format!("user:{user}"),
            "member",
            format!("organization:{org}")
        )),
        None
    );
    assert_eq!(
        m.key_of(&Tuple::new(
            format!("account:{user}"),
            "member",
            format!("tenant:{org}")
        )),
        Some(DirtyKey::Membership {
            organization_id: org,
            user_id: user
        })
    );
}

#[test]
fn stored_tuples_map_to_the_keys_lullaby_owns_and_no_others() {
    let (org, user) = (Uuid::new_v4(), Uuid::new_v4());
    let m = mapping();
    let t = |u: String, r: &str, o: String| Tuple::new(u, r, o);
    assert_eq!(
        m.key_of(&t(
            format!("user:{user}"),
            "owner",
            format!("organization:{org}")
        )),
        Some(DirtyKey::Membership {
            organization_id: org,
            user_id: user
        })
    );
    assert_eq!(
        m.key_of(&t(
            format!("organization:{user}"),
            "parent",
            format!("organization:{org}")
        )),
        Some(DirtyKey::Organization {
            organization_id: org
        })
    );
    assert_eq!(
        m.key_of(&t(
            format!("user:{user}"),
            "assignee",
            "role:auditor".into()
        )),
        Some(DirtyKey::GlobalRoles { user_id: user })
    );
    // Not Lullaby's: other types, other relations, other user types, non-uuid ids.
    for other in [
        t(
            format!("organization:{org}"),
            "organization",
            format!("document:{org}"),
        ),
        t(
            format!("user:{user}"),
            "viewer",
            format!("organization:{org}"),
        ),
        t(
            format!("team:{user}#member"),
            "member",
            format!("organization:{org}"),
        ),
        t(format!("user:{user}"), "member", "organization:acme".into()),
        t(format!("user:{user}"), "owner", "role:auditor".into()),
        t("user:someone".into(), "assignee", "role:auditor".into()),
    ] {
        assert_eq!(m.key_of(&other), None, "{other:?}");
    }
}

#[test]
fn the_capped_detail_keeps_every_delete_ahead_of_writes() {
    let mut outcome = ReconcileOutcome::default();
    let org = Uuid::new_v4();
    // A full detail of write-only keys, then keys that would delete.
    for _ in 0..DRIFT_DETAIL_KEY_CAP {
        let user_id = Uuid::new_v4();
        let mut changes = Changes::default();
        changes.writes.push(Tuple::new(
            format!("user:{user_id}"),
            "member",
            format!("organization:{org}"),
        ));
        outcome.add(DirtyKey::GlobalRoles { user_id }, &changes);
    }
    let deleting: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    for user_id in &deleting {
        let mut changes = Changes::default();
        changes.deletes.push(Tuple::new(
            format!("user:{user_id}"),
            "assignee",
            "role:auditor",
        ));
        outcome.add(DirtyKey::GlobalRoles { user_id: *user_id }, &changes);
    }
    outcome.finish();
    assert_eq!(outcome.detail.len(), DRIFT_DETAIL_KEY_CAP);
    for (i, user_id) in deleting.iter().enumerate() {
        assert_eq!(
            outcome.detail[i].key,
            DirtyKey::GlobalRoles { user_id: *user_id }
        );
    }
}

#[test]
fn the_drift_report_groups_by_type_and_relation_and_caps_the_detail() {
    let mut outcome = ReconcileOutcome::default();
    let org = Uuid::new_v4();
    for i in 0..(DRIFT_DETAIL_KEY_CAP + 3) {
        let user_id = Uuid::new_v4();
        let mut changes = Changes::default();
        changes.deletes.push(Tuple::new(
            format!("user:{user_id}"),
            "assignee",
            "role:auditor",
        ));
        if i % 2 == 0 {
            changes.writes.push(Tuple::new(
                format!("user:{user_id}"),
                "owner",
                format!("organization:{org}"),
            ));
        }
        outcome.add(DirtyKey::GlobalRoles { user_id }, &changes);
    }
    let n = (DRIFT_DETAIL_KEY_CAP + 3) as u64;
    assert_eq!(outcome.drifted, n);
    assert_eq!(outcome.detail.len(), DRIFT_DETAIL_KEY_CAP);
    assert_eq!(outcome.tuples_to_delete, n);
    assert_eq!(outcome.tuples_to_write, n.div_ceil(2));
    assert_eq!(
        outcome.by_relation["role#assignee"],
        RelationCount {
            write: 0,
            delete: n
        }
    );
    assert_eq!(
        outcome.by_relation["organization#owner"],
        RelationCount {
            write: n.div_ceil(2),
            delete: 0
        }
    );
    assert_eq!(outcome.by_relation.len(), 2);
}

#[test]
fn a_read_only_client_never_applies_and_apply_is_off_by_default() {
    let settings = OpenFgaSettings {
        api_url: "http://127.0.0.1:1".into(),
        store_id: "s".into(),
        model_id: "m".into(),
        token: String::new(),
        write: true,
        reconcile_apply: false,
        types: OpenFgaTypes::default(),
    };
    assert!(!FgaWriter::new(&settings).applies_reconcile());
    let apply = OpenFgaSettings {
        reconcile_apply: true,
        ..settings
    };
    assert!(FgaWriter::new(&apply).applies_reconcile());
    assert!(!FgaWriter::read_only(&apply).applies_reconcile());
}

// ── Against the test database and a real OpenFGA ────────────────────────────

/// A membership appears under its organization role and follows a role change; a child
/// organization links to its parent; a global role becomes a role assignment; a tuple of the
/// customer's own type is left alone; and the model then answers from what was mirrored. When the
/// membership, the role and the parent link go, so do their tuples.
#[tokio::test(flavor = "multi_thread")]
async fn the_store_follows_the_tables_for_each_key() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    let fga = writer_for(&server);
    let owner = person(&state, "owner").await;
    let member = person(&state, "member").await;
    let orgs = state.storage.organizations();
    let parent = new_org("parent", owner.id);
    orgs.create_organization(&parent).await.unwrap();
    let child = orgs
        .create_child(parent.id, &new_org("child", owner.id))
        .await
        .unwrap();
    orgs.add_member(&OrganizationMember::new(
        parent.id,
        owner.id,
        MemberRole::Admin,
    ))
    .await
    .unwrap();
    orgs.add_member(&OrganizationMember::new(
        child.id,
        member.id,
        MemberRole::Member,
    ))
    .await
    .unwrap();
    let role = global_role().await;
    state
        .storage
        .rbac()
        .assign_global_role(member.id, &role, None)
        .await
        .unwrap();
    // The customer's own tuple, naming the child organization.
    let doc = format!("document:{}", Uuid::new_v4());
    let theirs = FgaTuple::new(&format!("organization:{}", child.id), "organization", &doc);
    server.write(std::slice::from_ref(&theirs)).await;

    let keys = [
        DirtyKey::Membership {
            organization_id: parent.id,
            user_id: owner.id,
        },
        DirtyKey::Membership {
            organization_id: child.id,
            user_id: member.id,
        },
        DirtyKey::Organization {
            organization_id: child.id,
        },
        DirtyKey::GlobalRoles { user_id: member.id },
    ];
    for key in keys {
        apply_key(&state.storage, &fga, key).await.unwrap();
    }
    let owner_ref = format!("user:{}", owner.id);
    let member_ref = format!("user:{}", member.id);
    let parent_ref = format!("organization:{}", parent.id);
    let child_ref = format!("organization:{}", child.id);
    let role_ref = format!("role:{role}");
    let held = server.tuples().await;
    for want in [
        FgaTuple::new(&owner_ref, "admin", &parent_ref),
        FgaTuple::new(&member_ref, "member", &child_ref),
        FgaTuple::new(&parent_ref, "parent", &child_ref),
        FgaTuple::new(&member_ref, "assignee", &role_ref),
        theirs.clone(),
    ] {
        assert!(held.contains(&want), "{want:?} missing from {held:?}");
    }
    // The model answers from the mirrored facts: a member reads, a parent's admin edits.
    assert!(server.check(&member_ref, "reader", &doc).await);
    assert!(!server.check(&member_ref, "editor", &doc).await);
    assert!(server.check(&owner_ref, "editor", &doc).await);
    // Applying again changes nothing.
    for key in keys {
        assert_eq!(
            apply_key(&state.storage, &fga, key).await.unwrap(),
            (0, 0),
            "{key:?}"
        );
    }

    // A role change replaces the relation.
    let mut changed = orgs.get_member(child.id, member.id).await.unwrap().unwrap();
    changed.role = MemberRole::Admin;
    orgs.update_member(&changed).await.unwrap();
    apply_key(&state.storage, &fga, keys[1]).await.unwrap();
    let held = server.tuples().await;
    assert!(held.contains(&FgaTuple::new(&member_ref, "admin", &child_ref)));
    assert!(!held.contains(&FgaTuple::new(&member_ref, "member", &child_ref)));

    // Removing the membership, the role and the organization removes their tuples, and only
    // theirs.
    orgs.remove_member(child.id, member.id).await.unwrap();
    sqlx::query("DELETE FROM user_global_roles WHERE user_id = $1")
        .bind(member.id)
        .execute(&pool().await)
        .await
        .unwrap();
    orgs.delete_organization(child.id).await.unwrap();
    for key in &keys[1..] {
        apply_key(&state.storage, &fga, *key).await.unwrap();
    }
    let held = server.tuples().await;
    assert!(!held.iter().any(|t| t.user == member_ref), "{held:?}");
    assert!(!held.iter().any(|t| t.relation == "parent"), "{held:?}");
    assert!(held.contains(&theirs), "the customer's tuple was touched");
    assert!(held.contains(&FgaTuple::new(&owner_ref, "admin", &parent_ref)));

    let _ = orgs.delete_organization(parent.id).await;
    for who in [&owner, &member] {
        let _ = state.storage.users().delete(who.id).await;
    }
    let _ = sqlx::query("DELETE FROM roles WHERE name = $1")
        .bind(&role)
        .execute(&pool().await)
        .await;
}

/// A membership left in OpenFGA for an organization the tables no longer have is queued by an
/// applying reconcile, and the worker removes it, leaving the customer's tuples alone.
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_finds_and_removes_a_leftover_membership() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    let fga = writer_for(&server);
    let (gone_org, gone_user) = (Uuid::new_v4(), Uuid::new_v4());
    let leftover = FgaTuple::new(
        &format!("user:{gone_user}"),
        "owner",
        &format!("organization:{gone_org}"),
    );
    let theirs = FgaTuple::new(
        &format!("organization:{gone_org}"),
        "organization",
        &format!("document:{gone_user}"),
    );
    server.write(&[leftover.clone(), theirs.clone()]).await;

    let outcome = reconcile(&state.storage, &fga, true).await.unwrap();
    assert!(outcome.drifted >= 1, "{outcome:?}");
    assert!(outcome.checked >= outcome.drifted);
    let rows = state
        .storage
        .authz_outbox()
        .rows_for_user(gone_user)
        .await
        .unwrap();
    assert!(
        rows.iter().any(|r| r.1 == "membership" && r.2 == "pending"),
        "{rows:?}"
    );

    apply_key(
        &state.storage,
        &fga,
        DirtyKey::Membership {
            organization_id: gone_org,
            user_id: gone_user,
        },
    )
    .await
    .unwrap();
    let held = server.tuples().await;
    assert!(!held.contains(&leftover));
    assert!(held.contains(&theirs), "the customer's tuple was touched");
}

/// A report compares a key that is already queued (right after switching the mirror on nearly
/// every key is); applying leaves it to the queue.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_compares_queued_keys_and_applying_skips_them() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    let fga = writer_for(&server);
    let user = Uuid::new_v4();
    let held = FgaTuple::new(&format!("user:{user}"), "assignee", "role:auditor");
    server.write(std::slice::from_ref(&held)).await;
    let key = DirtyKey::GlobalRoles { user_id: user };
    state
        .storage
        .authz_outbox()
        .enqueue_keys(&[key])
        .await
        .unwrap();

    let report = reconcile(&state.storage, &fga, false).await.unwrap();
    assert!(
        report.detail.iter().any(|d| d.key == key),
        "a report skipped a queued key: {report:?}"
    );
    assert!(report.by_relation["role#assignee"].delete >= 1);

    let applied = reconcile(&state.storage, &fga, true).await.unwrap();
    assert!(
        !applied.detail.iter().any(|d| d.key == key),
        "applying counted a queued key: {applied:?}"
    );
}

/// With apply off (the default) leftovers are reported with the tuples they would delete,
/// grouped by relation, and are neither queued nor removed; the run is recorded as a report.
#[tokio::test(flavor = "multi_thread")]
async fn with_apply_off_a_leftover_is_reported_and_not_removed_or_queued() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    let fga = FgaWriter::new(&settings_for(&server, false));
    let (gone_org, gone_user) = (Uuid::new_v4(), Uuid::new_v4());
    let leftover = FgaTuple::new(
        &format!("user:{gone_user}"),
        "owner",
        &format!("organization:{gone_org}"),
    );
    let role = FgaTuple::new(&format!("user:{gone_user}"), "assignee", "role:auditor");
    server.write(&[leftover.clone(), role.clone()]).await;

    let outcome = reconcile(&state.storage, &fga, false).await.unwrap();
    assert!(outcome.drifted >= 2, "{outcome:?}");
    assert_eq!(outcome.enqueued, 0);
    assert!(outcome.tuples_to_delete >= 2);
    assert!(outcome.by_relation["organization#owner"].delete >= 1);
    assert!(outcome.by_relation["role#assignee"].delete >= 1);
    let key = DirtyKey::Membership {
        organization_id: gone_org,
        user_id: gone_user,
    };
    let found = outcome.detail.iter().find(|d| d.key == key).unwrap();
    assert_eq!(
        found.tuples,
        vec![DriftTuple {
            action: DriftAction::Delete,
            relation: "owner".into(),
            object: format!("organization:{gone_org}"),
            user: format!("user:{gone_user}"),
        }]
    );
    let store = state.storage.authz_outbox();
    assert!(store.rows_for_user(gone_user).await.unwrap().is_empty());
    let held = server.tuples().await;
    assert!(held.contains(&leftover) && held.contains(&role));

    let id = run_reconcile(&state.storage, &fga, "admin", fga.applies_reconcile())
        .await
        .expect("the run is recorded");
    let run = store.reconcile_run(id).await.unwrap().unwrap();
    assert_eq!(run.run.mode, "report");
    assert!(run.run.tuples_to_delete >= 2 && run.run.keys_drifted >= 2);
    assert!(run.detail.iter().any(|d| d.action == "delete"
        && d.key_kind == "global_roles"
        && d.relation == "assignee"
        && d.object == "role:auditor"
        && d.user == format!("user:{gone_user}")));
    assert!(store.rows_for_user(gone_user).await.unwrap().is_empty());
    assert!(server.tuples().await.contains(&role));
}

/// A read-only client reads and compares, and refuses every write, even with apply asked for:
/// nothing queued, nothing written; its run is a dry run.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_client_never_writes_or_applies() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    let fga = FgaWriter::read_only(&settings_for(&server, true));
    let gone_user = Uuid::new_v4();
    let role = FgaTuple::new(&format!("user:{gone_user}"), "assignee", "role:auditor");
    server.write(std::slice::from_ref(&role)).await;

    assert!(fga
        .write(
            &[Tuple::new(
                format!("user:{gone_user}"),
                "assignee",
                "role:auditor"
            )],
            &[]
        )
        .await
        .is_err());
    assert!(apply_key(
        &state.storage,
        &fga,
        DirtyKey::GlobalRoles { user_id: gone_user }
    )
    .await
    .is_err());
    let outcome = reconcile(&state.storage, &fga, true).await.unwrap();
    assert_eq!(outcome.enqueued, 0);
    assert!(server.tuples().await.contains(&role));
    let store = state.storage.authz_outbox();
    assert!(store.rows_for_user(gone_user).await.unwrap().is_empty());
    let id = run_reconcile(&state.storage, &fga, "admin", true)
        .await
        .unwrap();
    let run = store.reconcile_run(id).await.unwrap().unwrap();
    assert_eq!(run.run.mode, "dry_run");
    assert!(run.by_relation["role#assignee"].delete >= 1);
}

/// A run stores the tuples of at most the first 500 drifted keys while its totals and
/// per-relation counts cover every key.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_run_stores_the_capped_detail_and_the_full_totals() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let mut outcome = ReconcileOutcome::default();
    let total = DRIFT_DETAIL_KEY_CAP + 25;
    for _ in 0..total {
        let user_id = Uuid::new_v4();
        let changes = Changes {
            deletes: vec![Tuple::new(
                format!("user:{user_id}"),
                "assignee",
                "role:auditor",
            )],
            writes: Vec::new(),
        };
        outcome.add(DirtyKey::GlobalRoles { user_id }, &changes);
    }
    let run = NewReconcileRun {
        trigger: "admin".into(),
        mode: run_mode::DRY_RUN,
        started_at: chrono::Utc::now(),
        keys_checked: total as u64,
        keys_drifted: outcome.drifted,
        tuples_to_write: outcome.tuples_to_write,
        tuples_to_delete: outcome.tuples_to_delete,
        by_relation: outcome.by_relation,
        error: None,
        detail: outcome.detail,
    };
    let store = state.storage.authz_outbox();
    let id = store.record_reconcile(&run).await.unwrap();
    let stored = store.reconcile_run(id).await.unwrap().unwrap();
    assert_eq!(stored.detail.len(), DRIFT_DETAIL_KEY_CAP);
    assert_eq!(stored.run.keys_drifted, total as i64);
    assert_eq!(stored.run.tuples_to_delete, total as i64);
    assert_eq!(
        stored.by_relation["role#assignee"],
        RelationCount {
            write: 0,
            delete: total as u64
        }
    );
    assert!(stored.detail.iter().all(|d| d.key_kind == "global_roles"
        && d.organization_id.is_none()
        && d.user_id.is_some()));
}

/// The reconcile's comparison writes nothing: a membership in line diffs to nothing, an extra
/// owned tuple diffs to one delete and stays until the worker applies the key.
#[tokio::test(flavor = "multi_thread")]
async fn the_reconcile_compares_without_writing_and_records_the_run() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    let fga = FgaWriter::new(&settings_for(&server, false));
    let user = person(&state, "drift").await;
    let orgs = state.storage.organizations();
    let org = new_org("drift", user.id);
    orgs.create_organization(&org).await.unwrap();
    orgs.add_member(&OrganizationMember::new(
        org.id,
        user.id,
        MemberRole::Member,
    ))
    .await
    .unwrap();
    let key = DirtyKey::Membership {
        organization_id: org.id,
        user_id: user.id,
    };
    apply_key(&state.storage, &fga, key).await.unwrap();
    assert_eq!(
        key_changes(&state.storage, &fga, key, false)
            .await
            .map(|c| c.counts()),
        Ok((0, 0))
    );

    let extra = FgaTuple::new(
        &format!("user:{}", user.id),
        "admin",
        &format!("organization:{}", org.id),
    );
    server.write(std::slice::from_ref(&extra)).await;
    assert_eq!(
        key_changes(&state.storage, &fga, key, false)
            .await
            .map(|c| c.counts()),
        Ok((1, 0))
    );
    run_reconcile(&state.storage, &fga, "admin", fga.applies_reconcile()).await;
    assert!(
        server.tuples().await.contains(&extra),
        "the reconcile wrote to the store"
    );
    let summary = state
        .storage
        .authz_outbox()
        .reconcile_summary()
        .await
        .unwrap();
    assert!(summary.last.is_some());
    assert!(summary.first_run_at.is_some());

    apply_key(&state.storage, &fga, key).await.unwrap();
    assert!(!server.tuples().await.contains(&extra));

    let _ = orgs.delete_organization(org.id).await;
    let _ = state.storage.users().delete(user.id).await;
}

/// A store that does not answer is a failed run, recorded as unclean.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_against_a_down_store_is_recorded_as_failed() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(mut server) = test_openfga().await else {
        return;
    };
    let fga = writer_for(&server);
    server.stop();
    let before = chrono::Utc::now();
    run_reconcile(&state.storage, &fga, "scheduled", true).await;
    let summary = state
        .storage
        .authz_outbox()
        .reconcile_summary()
        .await
        .unwrap();
    let unclean = summary
        .last_unclean_at
        .expect("a failed run counts as unclean");
    assert!(unclean >= before - chrono::Duration::seconds(1));
}

/// A model without `parent` (a customer's own) does not fail the key for ever: the link is left
/// out and the rest applies.
#[tokio::test(flavor = "multi_thread")]
async fn a_relation_the_model_lacks_is_left_out_and_the_key_still_applies() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let Some(server) = test_openfga().await else {
        return;
    };
    // A second model in the same store, without `parent`.
    let model = serde_json::json!({
        "schema_version": "1.1",
        "type_definitions": [
            {"type": "user"},
            {"type": "organization", "relations": {"member": {"this": {}}},
             "metadata": {"relations": {"member": {"directly_related_user_types": [{"type": "user"}]}}}}
        ]
    });
    let written: Value = reqwest::Client::new()
        .post(format!(
            "{}/stores/{}/authorization-models",
            server.base, server.store_id
        ))
        .bearer_auth(&server.token)
        .json(&model)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut settings = settings_for(&server, false);
    settings.model_id = written["authorization_model_id"]
        .as_str()
        .unwrap()
        .to_string();
    let fga = FgaWriter::new(&settings);

    let owner = person(&state, "nolink").await;
    let orgs = state.storage.organizations();
    let parent = new_org("nolink-parent", owner.id);
    orgs.create_organization(&parent).await.unwrap();
    let child = orgs
        .create_child(parent.id, &new_org("nolink-child", owner.id))
        .await
        .unwrap();
    let key = DirtyKey::Organization {
        organization_id: child.id,
    };
    assert_eq!(apply_key(&state.storage, &fga, key).await, Ok((0, 0)));
    assert!(!server.tuples().await.iter().any(|t| t.relation == "parent"));

    let _ = orgs.delete_organization(child.id).await;
    let _ = orgs.delete_organization(parent.id).await;
    let _ = state.storage.users().delete(owner.id).await;
}
