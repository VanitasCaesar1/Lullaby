//! E7b: the recompute worker against a database (see `middleware_tests`). Each test runs the worker
//! for its own directory only (`run_once(.., Some(directory))`), so tests that share a database do
//! not claim each other's rows.

use axum::http::{Method, StatusCode};
use chrono::{Duration, Utc};
use lullaby_common::{MemberRole, OrganizationMember};
use lullaby_storage::scim::DirectoryState;
use serde_json::{json, Value};
use uuid::Uuid;

use super::middleware_tests::{fx, Fx};
use super::users_write_tests::{pool, sso_link};
use crate::scim_worker::run_once;

const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

fn doc(name: &str, email: &str) -> Value {
    json!({"userName": name, "emails": [{"type": "work", "value": email}], "active": true})
}

async fn make(f: &Fx, name: &str) -> (String, Uuid) {
    let res = f.post_user(doc(name, &f.email(name))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["id"].as_str().unwrap().to_string();
    let account = f
        .row(&id)
        .await
        .user_id
        .expect("an authoritative create makes the account");
    (id, account)
}

async fn seat_status(f: &Fx, account: Uuid) -> Option<(String, Option<String>)> {
    sqlx::query_as("SELECT status, suspended_source FROM organization_members WHERE organization_id = $1 AND user_id = $2")
        .bind(f.org.id).bind(account).fetch_optional(&pool().await).await.unwrap()
}

/// The error the worker stored on the person's newest queue row, if any.
async fn queue_error(scim_user_id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT last_error FROM scim_recompute_queue WHERE scim_user_id = $1 ORDER BY id DESC LIMIT 1")
        .bind(Uuid::parse_str(scim_user_id).unwrap())
        .fetch_optional(&pool().await)
        .await
        .unwrap()
        .flatten()
}

async fn tick(f: &Fx) -> crate::scim_worker::Tick {
    run_once(&f.state, Utc::now() + Duration::seconds(1), Some(f.dir.id)).await
}

pub(super) async fn group_with(f: &Fx, name: &str, external: &str, members: &[&str]) -> String {
    let res = f
        .write(
            Method::POST,
            "/Groups",
            Some(json!({"displayName": name, "externalId": external,
        "members": members.iter().map(|m| json!({"value": m})).collect::<Vec<_>>()})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    res.json()["id"].as_str().unwrap().to_string()
}

pub(super) async fn map_group(f: &Fx, key: &str) {
    let role: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'member' AND org_type = 'organization'",
    )
    .fetch_one(&pool().await)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO org_idp_group_roles (organization_id, group_key, role_id) VALUES ($1, $2, $3)",
    )
    .bind(f.org.id)
    .bind(key)
    .bind(role)
    .execute(&pool().await)
    .await
    .unwrap();
}

async fn setup() -> Option<Fx> {
    let f = fx().await?;
    f.approve_domain().await;
    f.set_state("authoritative").await;
    Some(f)
}

#[tokio::test(flavor = "multi_thread")]
async fn under_seat_rule_all_every_active_person_gets_a_seat_and_an_inactive_one_does_not() {
    let Some(f) = setup().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let (_, a) = make(&f, "a").await;
    let (off_id, b) = make(&f, "b").await;
    f.write(Method::PATCH, &format!("/Users/{off_id}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"replace","path":"active","value":false}]}))).await;
    let t = tick(&f).await;
    assert!(t.claimed >= 2 && t.failed == 0, "{t:?}");
    assert_eq!(seat_status(&f, a).await, Some(("active".into(), None)));
    assert_eq!(
        seat_status(&f, b).await,
        None,
        "an inactive person gets no seat"
    );
    // A second tick has nothing left.
    assert_eq!(tick(&f).await.claimed, 0);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn under_mapped_groups_only_a_person_in_a_mapped_group_has_a_seat_and_leaving_it_suspends_the_seat(
) {
    let Some(f) = setup().await else { return };
    let (a_id, a) = make(&f, "a").await;
    let (b_id, b) = make(&f, "b").await;
    let g = group_with(&f, "Engineers", "g-docs", &[&a_id]).await;
    group_with(&f, "Others", "g-others", &[&b_id]).await;
    map_group(&f, "g-docs").await;
    tick(&f).await;
    assert_eq!(seat_status(&f, a).await, Some(("active".into(), None)));
    assert_eq!(seat_status(&f, b).await, None, "b's group is not mapped");

    // Fixed clock: removing a from the group, one tick later the seat is suspended and its key is
    // queued for the outbox.
    sqlx::query("DELETE FROM authz_outbox WHERE organization_id = $1")
        .bind(f.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let res = f.write(Method::PATCH, &format!("/Groups/{g}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"remove","path":format!("members[value eq \"{a_id}\"]")}]}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let t = tick(&f).await;
    assert_eq!(t.claimed, 1);
    assert_eq!(
        seat_status(&f, a).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM authz_outbox WHERE kind = 'membership' AND organization_id = $1 AND user_id = $2 AND status = 'pending'")
        .bind(f.org.id).bind(a).fetch_one(&pool().await).await.unwrap();
    assert_eq!(
        queued, 1,
        "the seat loss reaches the outbox within one tick"
    );
    // Joining again brings the seat back (the directory's own suspension is lifted).
    f.write(Method::PATCH, &format!("/Groups/{g}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"add","path":"members","value":[{"value": a_id}]}]}))).await;
    tick(&f).await;
    assert_eq!(seat_status(&f, a).await, Some(("active".into(), None)));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exempt_person_and_an_admin_suspended_seat_are_skipped() {
    let Some(f) = setup().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let (owner_id, owner) = make(&f, "owner").await;
    let (susp_id, susp) = make(&f, "susp").await;
    // The first holds an owner seat; the second's seat an administrator suspended.
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(f.org.id, owner, MemberRole::Owner))
        .await
        .unwrap();
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(f.org.id, susp, MemberRole::Member))
        .await
        .unwrap();
    sqlx::query("UPDATE organization_members SET status = 'suspended', suspended_source = 'admin' WHERE organization_id = $1 AND user_id = $2").bind(f.org.id).bind(susp).execute(&pool().await).await.unwrap();
    for id in [&owner_id, &susp_id] {
        f.write(Method::PATCH, &format!("/Users/{id}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"replace","path":"displayName","value":"x"}]}))).await;
    }
    sqlx::query("INSERT INTO scim_recompute_queue (directory_id, scim_user_id) SELECT directory_id, id FROM scim_users WHERE id = ANY($1::uuid[]) ON CONFLICT DO NOTHING")
        .bind(vec![Uuid::parse_str(&owner_id).unwrap(), Uuid::parse_str(&susp_id).unwrap()]).execute(&pool().await).await.unwrap();
    let before_owner = seat_status(&f, owner).await;
    tick(&f).await;
    assert_eq!(
        seat_status(&f, owner).await,
        before_owner,
        "the owner's seat is not touched"
    );
    assert_eq!(
        seat_status(&f, susp).await,
        Some(("suspended".into(), Some("admin".into()))),
        "an administrator's suspension stays"
    );
    f.done().await;
}

/// Decision: only owners are exempt. A manual admin and a holder of an administrative
/// custom role are suspended once the directory no longer wants them.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_admin_and_an_administrative_custom_role_holder_lose_the_seat_the_directory_withdraws(
) {
    let Some(f) = setup().await else { return };
    let (admin_id, admin) = make(&f, "boss").await;
    let (ops_id, ops) = make(&f, "ops").await;
    let (keep_id, keep) = make(&f, "keep").await;
    // Everyone has a seat the directory wants (all in a mapped group), the admin's console-made.
    let g = group_with(&f, "Engineers", "g-docs", &[&admin_id, &ops_id, &keep_id]).await;
    map_group(&f, "g-docs").await;
    for (account, role) in [
        (admin, MemberRole::Admin),
        (ops, MemberRole::Member),
        (keep, MemberRole::Member),
    ] {
        f.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(f.org.id, account, role))
            .await
            .unwrap();
    }
    let role = f
        .state
        .storage
        .custom_roles()
        .create(&lullaby_storage::org_custom_roles::NewCustomRole {
            organization_id: f.org.id,
            slug: "ops",
            display_name: "Ops",
            description: None,
            scopes: &["org:settings:write".to_string()],
            actor: None,
        })
        .await
        .unwrap();
    f.state
        .storage
        .custom_roles()
        .set_member_roles(f.org.id, ops, &[role.id], None)
        .await
        .unwrap();
    tick(&f).await;
    for account in [admin, ops, keep] {
        assert_eq!(
            seat_status(&f, account).await,
            Some(("active".into(), None))
        );
    }
    // The directory takes all three out of the group.
    for id in [&admin_id, &ops_id, &keep_id] {
        let res = f.write(Method::PATCH, &format!("/Groups/{g}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"remove","path":format!("members[value eq \"{id}\"]")}]}))).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    tick(&f).await;
    for account in [admin, ops, keep] {
        assert_eq!(
            seat_status(&f, account).await,
            Some(("suspended".into(), Some("directory".into()))),
            "{account}: nobody but an owner is spared"
        );
    }
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_stored_while_observing_gets_their_account_when_the_directory_turns_authoritative()
{
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let address = f.email("later");
    let res = f.post_user(doc("later", &address)).await;
    let id = res.json()["id"].as_str().unwrap().to_string();
    assert_eq!(f.row(&id).await.link_state, "pending_create");
    // The switch queues everyone (E5a does it in its own transaction; here by hand).
    f.set_state("authoritative").await;
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_all_in(&mut tx, f.dir.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    let row = f.row(&id).await;
    assert_eq!(row.link_state, "created");
    let account = row.user_id.expect("the worker made the account");
    assert_eq!(
        f.state
            .storage
            .users()
            .managed_by_org(account)
            .await
            .unwrap(),
        Some(f.org.id)
    );
    assert_eq!(
        seat_status(&f, account).await,
        Some(("active".into(), None))
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_retries_on_the_schedule_fails_after_the_last_attempt_alerts_and_the_daily_pass_puts_it_back(
) {
    let Some(f) = setup().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let (_, account) = make(&f, "a").await;
    // Seat creation fails (a trigger), whatever the attempt.
    sqlx::query("CREATE OR REPLACE FUNCTION scim_seat_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no seats'; END $$").execute(&pool().await).await.unwrap();
    let trigger = format!("scim_seat_{}", f.org.id.simple());
    sqlx::query(&format!("CREATE TRIGGER {trigger} BEFORE INSERT ON organization_members FOR EACH ROW WHEN (NEW.organization_id = '{}') EXECUTE FUNCTION scim_seat_fail()", f.org.id)).execute(&pool().await).await.unwrap();

    let mut now = Utc::now() + Duration::seconds(1);
    let delays = lullaby_common::webhook::RETRY_DELAYS_SECS;
    for (n, delay) in delays.iter().enumerate() {
        let t = run_once(&f.state, now, Some(f.dir.id)).await;
        assert_eq!(
            (t.claimed, t.retried, t.failed),
            (1, 1, 0),
            "attempt {}",
            n + 1
        );
        // Not due before its delay (jitter is at most 20%), due after it.
        let early = now + Duration::seconds((*delay as f64 * 0.7) as i64);
        assert_eq!(
            run_once(&f.state, early, Some(f.dir.id)).await.claimed,
            0,
            "not due before {delay}s"
        );
        now += Duration::seconds((*delay as f64 * 1.3) as i64);
    }
    let t = run_once(&f.state, now, Some(f.dir.id)).await;
    assert_eq!(
        (t.claimed, t.retried, t.failed),
        (1, 0, 1),
        "marked failed after the last attempt"
    );
    assert_eq!(
        f.state.storage.scim().failed_count(f.dir.id).await.unwrap(),
        1,
        "the console count"
    );
    let alerts = f
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(f.org.id),
            key_prefix: Some("Directory.Sync.Failed".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(alerts.len(), 1, "the owners were alerted");
    assert_eq!(seat_status(&f, account).await, None);

    // The fault clears; the daily pass puts the person back and the next tick makes the seat.
    sqlx::query(&format!("DROP TRIGGER {trigger} ON organization_members"))
        .execute(&pool().await)
        .await
        .unwrap();
    assert_eq!(f.state.storage.scim().requeue_failed().await.unwrap(), 1);
    assert_eq!(
        f.state.storage.scim().failed_count(f.dir.id).await.unwrap(),
        0
    );
    let t = run_once(&f.state, now + Duration::seconds(5), Some(f.dir.id)).await;
    assert_eq!((t.done, t.failed), (1, 0));
    assert_eq!(
        seat_status(&f, account).await,
        Some(("active".into(), None))
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_that_stopped_being_authoritative_after_the_claim_does_nothing() {
    let Some(f) = setup().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let (_, account) = make(&f, "a").await;
    let claimed = f
        .state
        .storage
        .scim()
        .claim_due(Utc::now() + Duration::seconds(1), 100, Some(f.dir.id))
        .await
        .unwrap();
    assert!(!claimed.is_empty());
    f.set_state("observing").await;
    for row in &claimed {
        // The worker's recompute for a claimed row of a directory that is observing now.
        assert!(crate::scim_worker::recompute_for_tests(&f.state, row)
            .await
            .is_ok());
    }
    assert_eq!(seat_status(&f, account).await, None);
    assert_eq!(
        f.state
            .storage
            .scim()
            .directory(f.dir.id)
            .await
            .unwrap()
            .unwrap()
            .state(),
        DirectoryState::Observing
    );
    f.done().await;
}

// ---- E8: the roles a group gives ------------------------------------------------------------

async fn role_rows(f: &Fx, account: Uuid) -> Vec<(String, String)> {
    sqlx::query_as("SELECT r.name, mr.granted_via FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id WHERE mr.organization_id = $1 AND mr.user_id = $2 ORDER BY r.name")
        .bind(f.org.id).bind(account).fetch_all(&pool().await).await.unwrap()
}

async fn map_role(f: &Fx, key: &str, role: &str, grants_admin: bool) {
    crate::test_support::ensure_test_vocabulary().await;
    let id: Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE name = $1 AND org_type = 'organization'")
            .bind(role)
            .fetch_one(&pool().await)
            .await
            .unwrap();
    sqlx::query("INSERT INTO org_idp_group_roles (organization_id, group_key, role_id, grants_admin) VALUES ($1, $2, $3, $4)")
        .bind(f.org.id).bind(key).bind(id).bind(grants_admin).execute(&pool().await).await.unwrap();
}

async fn legacy(f: &Fx, account: Uuid) -> (String, Value) {
    sqlx::query_as(
        "SELECT role, roles FROM organization_members WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(f.org.id)
    .bind(account)
    .fetch_one(&pool().await)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_gives_idp_roles_only_never_over_a_manual_row_and_the_legacy_columns_follow() {
    let Some(f) = setup().await else { return };
    let (a_id, a) = make(&f, "a").await;
    group_with(&f, "Viewers", "g-view", &[&a_id]).await;
    map_role(&f, "g-view", "test_reader", false).await;
    map_role(&f, "g-view", "member", false).await;
    // The person already holds `member` by hand (the console) once the seat exists.
    tick(&f).await;
    assert_eq!(
        role_rows(&f, a).await,
        vec![
            ("member".into(), "idp".into()),
            ("test_reader".into(), "idp".into())
        ]
    );
    let (role, roles) = legacy(&f, a).await;
    assert_eq!(role, "member");
    assert_eq!(
        roles,
        json!(["member", "test_reader"]),
        "the legacy roles column follows"
    );
    // A console grant of `member` upgrades the row to manual; the directory never takes it back.
    let member_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'member' AND org_type = 'organization'",
    )
    .fetch_one(&pool().await)
    .await
    .unwrap();
    let reader_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'test_reader' AND org_type = 'organization'",
    )
    .fetch_one(&pool().await)
    .await
    .unwrap();
    f.state
        .storage
        .organizations()
        .set_member_roles(f.org.id, a, &[member_id, reader_id], None)
        .await
        .unwrap();
    assert_eq!(
        role_rows(&f, a).await,
        vec![
            ("member".into(), "manual".into()),
            ("test_reader".into(), "manual".into())
        ]
    );
    // Dropping the mapping and recomputing removes only idp rows: here none are left.
    sqlx::query("DELETE FROM org_idp_group_roles WHERE organization_id = $1")
        .bind(f.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&a_id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    assert_eq!(role_rows(&f, a).await.len(), 2, "manual rows stay");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mapping_that_no_longer_gives_a_role_removes_the_idp_row_and_under_mapped_groups_suspends_the_seat(
) {
    let Some(f) = setup().await else { return };
    let (a_id, a) = make(&f, "a").await;
    let g = group_with(&f, "Viewers", "g-view", &[&a_id]).await;
    map_role(&f, "g-view", "test_reader", false).await;
    tick(&f).await;
    assert_eq!(
        role_rows(&f, a).await,
        vec![("test_reader".into(), "idp".into())]
    );
    // The mapping is deleted but the group stays: no mapped group, so no seat is wanted.
    sqlx::query("DELETE FROM org_idp_group_roles WHERE organization_id = $1")
        .bind(f.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&a_id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    assert_eq!(
        seat_status(&f, a).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    assert!(
        role_rows(&f, a).await.is_empty(),
        "the directory's roles went with the seat"
    );
    let _ = g;
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grants_admin_group_makes_an_idp_admin_who_is_not_exempt_and_an_exempt_person_gets_no_rows(
) {
    let Some(f) = setup().await else { return };
    let (a_id, a) = make(&f, "a").await;
    let (o_id, owner) = make(&f, "owner").await;
    group_with(&f, "Admins", "g-admin", &[&a_id, &o_id]).await;
    map_role(&f, "g-admin", "admin", true).await;
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(f.org.id, owner, MemberRole::Owner))
        .await
        .unwrap();
    tick(&f).await;
    assert_eq!(role_rows(&f, a).await, vec![("admin".into(), "idp".into())]);
    assert_eq!(legacy(&f, a).await.0, "admin", "the legacy role follows");
    assert!(
        !f.state.storage.scim().is_exempt(f.org.id, a).await.unwrap(),
        "a directory admin is not exempt"
    );
    assert!(
        role_rows(&f, owner)
            .await
            .iter()
            .all(|(_, via)| via == "manual"),
        "an exempt person gets no directory rows"
    );
    // Without grants_admin on the row an `admin` mapping gives nothing (defence in depth).
    sqlx::query("UPDATE org_idp_group_roles SET grants_admin = FALSE WHERE organization_id = $1")
        .bind(f.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&a_id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    assert!(role_rows(&f, a).await.is_empty());
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_link_person_whose_account_got_an_sso_link_here_is_settled_at_the_switch() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let person = f.account(&f.email("waiting"), true).await;
    // Stored while the account had no link here: `pending_link`.
    let res = f.post_user(doc("waiting", &person.email)).await;
    let id = res.json()["id"].as_str().unwrap().to_string();
    assert_eq!(f.row(&id).await.link_state, "pending_link");
    // The account is then linked by a path that does not settle directory rows, and the owner
    // switches: the worker matches the waiting person again and gives them their seat.
    sso_link(&f, f.org.id, person.id).await;
    f.set_state("authoritative").await;
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_all_in(&mut tx, f.dir.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    let row = f.row(&id).await;
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("linked", Some(person.id))
    );
    assert_eq!(
        seat_status(&f, person.id).await,
        Some(("active".into(), None))
    );
    f.done().await;
}

/// Both emitters of a directory seat loss (the worker for a group, the request for one person's
/// deactivation) send the same payload, except ids and times: the operator's backend reads one shape.
#[tokio::test(flavor = "multi_thread")]
async fn a_one_person_deactivation_sends_the_payload_the_worker_sends_for_a_group_seat_loss() {
    let Some(mut f) = setup().await else { return };
    let hooks = super::deactivation_tests::record_hooks(&mut f).await;
    let (a_id, a) = make(&f, "a").await;
    let (b_id, b) = make(&f, "b").await;
    let g = group_with(&f, "Engineers", "g-docs", &[&a_id, &b_id]).await;
    map_group(&f, "g-docs").await;
    tick(&f).await;
    for account in [a, b] {
        assert_eq!(
            seat_status(&f, account).await,
            Some(("active".into(), None))
        );
    }
    let before = hooks.membership().len();
    // a leaves the group: the worker suspends the seat.
    let res = f.write(Method::PATCH, &format!("/Groups/{g}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"remove","path":format!("members[value eq \"{a_id}\"]")}]}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    tick(&f).await;
    // b is deactivated in the request.
    let res = f.write(Method::PATCH, &format!("/Users/{b_id}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"replace","path":"active","value":false}]}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let sent = hooks.membership();
    assert_eq!(sent.len() - before, 2, "one hook each");
    let (from_worker, from_request) = (&sent[before], &sent[before + 1]);
    assert_eq!(from_worker.targets[0].id, a.to_string());
    assert_eq!(from_request.targets[0].id, b.to_string());
    // Equal field by field once the ids and times are set aside.
    let normal = |e: &lullaby_common::audit::AuditEvent| {
        let mut v = serde_json::to_value(e).unwrap();
        let o = v.as_object_mut().unwrap();
        for k in ["id", "timestamp", "user_id"] {
            o.remove(k);
        }
        o["targets"][0]["id"] = json!("<user>");
        v
    };
    assert_eq!(normal(from_worker), normal(from_request));
    assert_eq!(from_worker.user_id, Some(a));
    assert_eq!(from_request.user_id, Some(b));
    assert_eq!(
        from_worker.metadata.as_ref().unwrap()["change"],
        "directory_seat_suspended"
    );
    f.done().await;
}

async fn deactivate(f: &Fx, id: &str) {
    let res = f.write(Method::PATCH, &format!("/Users/{id}"), Some(json!({"schemas":[PATCH_OP],"Operations":[{"op":"replace","path":"active","value":false}]}))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

async fn seat_for(f: &Fx, account: Uuid, role: MemberRole) {
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(f.org.id, account, role))
        .await
        .unwrap();
}

/// 3 Nov 2026: the directory skips an owner, so a deactivation sent while they were one is never
/// carried out; when they stop being one (a transfer of ownership) the worker must look at them.
#[tokio::test(flavor = "multi_thread")]
async fn a_former_owner_the_directory_deactivated_loses_the_seat_after_a_transfer_of_ownership() {
    let Some(mut f) = setup().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let hooks = super::deactivation_tests::record_hooks(&mut f).await;
    let (old_id, old) = make(&f, "old-owner").await;
    let (_, new) = make(&f, "new-owner").await;
    sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
        .bind(f.org.id)
        .bind(old)
        .execute(&pool().await)
        .await
        .unwrap();
    seat_for(&f, old, MemberRole::Owner).await;
    seat_for(&f, new, MemberRole::Member).await;
    deactivate(&f, &old_id).await;
    tick(&f).await;
    assert_eq!(
        seat_status(&f, old).await,
        Some(("active".into(), None)),
        "an owner is exempt"
    );

    let out = f
        .state
        .storage
        .organizations()
        .transfer_ownership(f.org.id, old, new)
        .await
        .unwrap();
    assert_eq!(
        out,
        lullaby_storage::organizations::TransferOutcome::Transferred
    );
    let t = tick(&f).await;
    assert!(t.claimed >= 1 && t.failed == 0, "{t:?}");
    assert_eq!(
        seat_status(&f, old).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    assert_eq!(
        seat_status(&f, new).await,
        Some(("active".into(), None)),
        "the new owner is exempt"
    );
    assert_eq!(hooks.changes(), vec!["directory_seat_suspended"]);
    f.done().await;
}

/// The same for a provisioning API seat write that takes the `owner` row away from a co-owner.
#[tokio::test(flavor = "multi_thread")]
async fn a_co_owner_demoted_by_a_seat_write_is_recomputed() {
    let Some(f) = setup().await else { return };
    let (id, co) = make(&f, "co-owner").await;
    seat_for(&f, co, MemberRole::Owner).await;
    deactivate(&f, &id).await;
    tick(&f).await;
    assert_eq!(seat_status(&f, co).await, Some(("active".into(), None)));
    let out = f
        .state
        .storage
        .directory()
        .put_seat(f.org.id, co, MemberRole::Admin, &[])
        .await
        .unwrap();
    assert!(
        matches!(out, lullaby_storage::SeatPut::Applied { changed: true }),
        "{out:?}"
    );
    tick(&f).await;
    assert_eq!(
        seat_status(&f, co).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    f.done().await;
}

/// An owner the directory DELETEd keeps the seat (exempt) and has no live directory row; once they
/// are not an owner the queue row of the deleted person must still suspend the seat.
#[tokio::test(flavor = "multi_thread")]
async fn a_former_owner_deleted_while_exempt_loses_the_seat_through_the_deleted_row() {
    let Some(f) = setup().await else { return };
    let (id, co) = make(&f, "gone").await;
    seat_for(&f, co, MemberRole::Owner).await;
    assert_eq!(
        f.write(Method::DELETE, &format!("/Users/{id}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    tick(&f).await;
    assert_eq!(seat_status(&f, co).await, Some(("active".into(), None)));

    // Worker alone: the person is not an owner any more and somebody queued the deleted row.
    sqlx::query("DELETE FROM organization_member_roles mr USING roles r WHERE mr.role_id = r.id AND mr.organization_id = $1 AND mr.user_id = $2 AND r.name = 'owner'")
        .bind(f.org.id).bind(co).execute(&pool().await).await.unwrap();
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let t = tick(&f).await;
    // A recompute that hit a database error is retried, not failed, and leaves the seat as it
    // was; name that, with the stored error, instead of a bare seat mismatch.
    assert!(
        t.claimed == 1 && t.done == 1 && t.retried == 0 && t.failed == 0,
        "{t:?}; last error of the queue row: {:?}",
        queue_error(&id).await
    );
    assert_eq!(
        seat_status(&f, co).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    // Still an owner: the same row changes nothing.
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_row_of_an_owner_changes_nothing() {
    let Some(f) = setup().await else { return };
    let (id, owner) = make(&f, "still-owner").await;
    seat_for(&f, owner, MemberRole::Owner).await;
    f.write(Method::DELETE, &format!("/Users/{id}"), None).await;
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    assert_eq!(
        seat_status(&f, owner).await,
        Some(("active".into(), None)),
        "exempt"
    );
    f.done().await;
}

/// New-1 (re-check of 82a8309): a co-owner the directory deactivated while exempt is demoted in
/// the console (the member-roles editor, `write_member_roles`). Nothing queued them, so they kept
/// the seat until the daily pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_co_owner_demoted_in_the_console_is_recomputed() {
    let Some(f) = setup().await else { return };
    let (id, co) = make(&f, "console-co-owner").await;
    seat_for(&f, co, MemberRole::Owner).await;
    deactivate(&f, &id).await;
    tick(&f).await;
    assert_eq!(seat_status(&f, co).await, Some(("active".into(), None)));
    let viewer: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'member' AND org_type = 'organization'",
    )
    .fetch_one(&pool().await)
    .await
    .unwrap();
    f.state
        .storage
        .organizations()
        .set_member_role_sets(
            f.org.id,
            co,
            &[viewer],
            &[],
            None,
            lullaby_storage::org_custom_roles::AdminRoles::Refuse,
        )
        .await
        .unwrap();
    let t = tick(&f).await;
    assert!(t.claimed >= 1 && t.failed == 0, "{t:?}");
    assert_eq!(
        seat_status(&f, co).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    f.done().await;
}

/// New-1: the same through the SSO console's role change (`update_member`, the legacy `role` text).
#[tokio::test(flavor = "multi_thread")]
async fn a_co_owner_demoted_by_an_sso_role_change_is_recomputed() {
    let Some(f) = setup().await else { return };
    let (id, co) = make(&f, "sso-co-owner").await;
    seat_for(&f, co, MemberRole::Owner).await;
    deactivate(&f, &id).await;
    tick(&f).await;
    assert_eq!(seat_status(&f, co).await, Some(("active".into(), None)));
    let orgs = f.state.storage.organizations();
    let mut member = orgs.get_member(f.org.id, co).await.unwrap().unwrap();
    member.role = MemberRole::Member;
    orgs.update_member(&member).await.unwrap();
    let t = tick(&f).await;
    assert!(t.claimed >= 1 && t.failed == 0, "{t:?}");
    assert_eq!(
        seat_status(&f, co).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    f.done().await;
}

async fn live_sessions_of(account: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND NOT is_revoked")
        .bind(account)
        .fetch_one(&pool().await)
        .await
        .unwrap()
}

async fn account_status(f: &Fx, account: Uuid) -> lullaby_common::UserStatus {
    f.state
        .storage
        .users()
        .get(account)
        .await
        .unwrap()
        .unwrap()
        .status
}

async fn deactivated_rows(f: &Fx) -> usize {
    f.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(f.org.id),
            key_prefix: Some("Directory.User.Deactivated".to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .len()
}

/// New-5: a person the directory deactivated while exempt is deactivated by the WORKER once they
/// stop being exempt. It must do what the request path does (E6b): end the organization's
/// sessions, suspend the account under Q1, record the directory's row, and tell the operator's backend once.
#[tokio::test(flavor = "multi_thread")]
async fn the_worker_deactivates_a_former_owner_as_the_request_path_does() {
    let Some(mut f) = setup().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let hooks = super::deactivation_tests::record_hooks(&mut f).await;
    let (id, co) = make(&f, "late").await;
    seat_for(&f, co, MemberRole::Owner).await;
    for sso_org in [Some(f.org.id), None] {
        sqlx::query("INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at, sso_org_id) VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4)")
            .bind(Uuid::new_v4()).bind(co).bind(format!("h{}", Uuid::new_v4())).bind(sso_org)
            .execute(&pool().await).await.unwrap();
    }
    deactivate(&f, &id).await;
    tick(&f).await;
    assert_eq!(seat_status(&f, co).await, Some(("active".into(), None)));
    assert_eq!(live_sessions_of(co).await, 2, "an owner is not touched");
    assert_eq!(
        deactivated_rows(&f).await,
        0,
        "the request recorded nothing for an exempt person"
    );

    sqlx::query("DELETE FROM organization_member_roles mr USING roles r WHERE mr.role_id = r.id AND mr.organization_id = $1 AND mr.user_id = $2 AND r.name = 'owner'")
        .bind(f.org.id).bind(co).execute(&pool().await).await.unwrap();
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let t = tick(&f).await;
    assert!(t.claimed >= 1 && t.failed == 0, "{t:?}");
    assert_eq!(
        seat_status(&f, co).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    assert_eq!(
        live_sessions_of(co).await,
        0,
        "every session ends with the account"
    );
    assert_eq!(
        account_status(&f, co).await,
        lullaby_common::UserStatus::Suspended,
        "managed here, no other door (Q1)"
    );
    assert_eq!(deactivated_rows(&f).await, 1);
    assert_eq!(
        hooks.changes(),
        vec!["directory_seat_suspended"],
        "one hook"
    );

    // Looked at again (the daily pass): nothing more is recorded or sent.
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_in(&mut tx, f.dir.id, Uuid::parse_str(&id).unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tick(&f).await;
    assert_eq!(deactivated_rows(&f).await, 1);
    assert_eq!(hooks.changes().len(), 1);
    f.done().await;
}

/// New-5: a person the directory deleted while exempt gets the same through their deleted row.
#[tokio::test(flavor = "multi_thread")]
async fn the_worker_ends_the_sessions_of_a_former_owner_the_directory_deleted() {
    let Some(f) = setup().await else { return };
    let (id, co) = make(&f, "late-gone").await;
    seat_for(&f, co, MemberRole::Owner).await;
    sqlx::query("INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at, sso_org_id) VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4)")
        .bind(Uuid::new_v4()).bind(co).bind(format!("h{}", Uuid::new_v4())).bind(f.org.id)
        .execute(&pool().await).await.unwrap();
    f.write(Method::DELETE, &format!("/Users/{id}"), None).await;
    tick(&f).await;
    assert_eq!(seat_status(&f, co).await, Some(("active".into(), None)));
    sqlx::query("DELETE FROM organization_member_roles mr USING roles r WHERE mr.role_id = r.id AND mr.organization_id = $1 AND mr.user_id = $2 AND r.name = 'owner'")
        .bind(f.org.id).bind(co).execute(&pool().await).await.unwrap();
    tick(&f).await;
    assert_eq!(
        seat_status(&f, co).await,
        Some(("suspended".into(), Some("directory".into())))
    );
    assert_eq!(live_sessions_of(co).await, 0);
    assert_eq!(
        account_status(&f, co).await,
        lullaby_common::UserStatus::Suspended
    );
    f.done().await;
}

/// The dry run says what the switch does: people stored while observing (`pending_create`) in a
/// mapped group, in a group nobody mapped and in none, and what the worker then makes of them.
#[tokio::test(flavor = "multi_thread")]
async fn the_dry_run_counts_what_the_worker_then_creates() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let mut mapped = Vec::new();
    let mut others = Vec::new();
    let mut ids = Vec::new();
    for i in 0..6 {
        let name = format!("p{i}");
        let res = f.post_user(doc(&name, &f.email(&name))).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let id = res.json()["id"].as_str().unwrap().to_string();
        assert_eq!(f.row(&id).await.link_state, "pending_create");
        // Four in the mapped group, two in a group nobody mapped.
        if i < 4 {
            mapped.push(id.clone());
        } else {
            others.push(id.clone());
        }
        ids.push(id);
    }
    let m: Vec<&str> = mapped.iter().map(String::as_str).collect();
    let o: Vec<&str> = others.iter().map(String::as_str).collect();
    group_with(&f, "Engineers", "g-docs", &m).await;
    group_with(&f, "Others", "g-others", &o).await;
    map_group(&f, "g-docs").await;

    let report = f
        .state
        .storage
        .scim()
        .dry_run(
            f.org.id,
            f.dir.id,
            lullaby_storage::scim::SeatRule::MappedGroups,
        )
        .await
        .unwrap();
    assert_eq!(
        (report.would_create_account, report.would_create_seat),
        (6, 4)
    );

    // The switch queues everyone (here by hand) and the worker does it.
    f.set_state("authoritative").await;
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .enqueue_all_in(&mut tx, f.dir.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let t = tick(&f).await;
    assert!(t.claimed >= 6 && t.failed == 0, "{t:?}");
    let mut accounts = 0;
    let mut seats = 0;
    for id in &ids {
        if let Some(account) = f.row(id).await.user_id {
            accounts += 1;
            if seat_status(&f, account)
                .await
                .is_some_and(|(s, _)| s == "active")
            {
                seats += 1;
            }
        }
    }
    assert_eq!(
        (accounts, seats),
        (report.would_create_account, report.would_create_seat),
        "the worker made what the dry run said"
    );
    f.done().await;
}
