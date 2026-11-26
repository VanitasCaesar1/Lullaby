//! E6b: a directory deactivating and reactivating a person, in the request's own transaction, in
//! process on a database and a real Redis (see `middleware_tests`).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use treato_common::audit::AuditEvent;
use treato_common::webhook::HookEvent;
use treato_common::{MemberRole, OrganizationMember, UserStatus};
use treato_storage::webhooks::HookDispatcher;
use uuid::Uuid;

use super::middleware_tests::{fx, Fx};
use super::users_write_tests::pool;
use super::worker_tests::{group_with, map_group};

const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

struct Person {
    /// The directory user's id.
    id: String,
    account: Uuid,
}

fn doc(name: &str, email: &str) -> Value {
    json!({"userName": name, "emails": [{"type": "work", "value": email}], "active": true})
}

/// An authoritative directory with an approved domain and one person: a managed account made by the
/// POST, a seat, and one session through the IdP and one plain session.
async fn setup() -> Option<(Fx, Person)> {
    let f = fx().await?;
    f.approve_domain().await;
    f.set_state("authoritative").await;
    // Everyone listed has a seat: a reactivation lifts what the deactivation took. The tests of
    // the `mapped_groups` rule set it themselves.
    set_seat_rule(&f, "all").await;
    let p = person(&f, "ann").await;
    Some((f, p))
}

async fn set_seat_rule(f: &Fx, rule: &str) {
    sqlx::query("UPDATE scim_directories SET seat_rule = $2 WHERE id = $1")
        .bind(f.dir.id)
        .bind(rule)
        .execute(&pool().await)
        .await
        .unwrap();
}

async fn person(f: &Fx, name: &str) -> Person {
    person_as(f, name, MemberRole::Member).await
}

async fn person_as(f: &Fx, name: &str, role: MemberRole) -> Person {
    let address = f.email(name);
    let res = f.post_user(doc(name, &address)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["id"].as_str().unwrap().to_string();
    let account = f.row(&id).await.user_id.expect("an account");
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(f.org.id, account, role))
        .await
        .unwrap();
    for sso_org in [Some(f.org.id), None] {
        sqlx::query("INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at, sso_org_id) VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4)")
            .bind(Uuid::new_v4()).bind(account).bind(format!("h{}", Uuid::new_v4())).bind(sso_org)
            .execute(&pool().await).await.unwrap();
    }
    Person { id, account }
}

async fn set_active(f: &Fx, id: &str, active: bool) -> crate::test_support::TestResponse {
    f.write(
        Method::PATCH,
        &format!("/Users/{id}"),
        Some(json!({"schemas": [PATCH_OP], "Operations": [{"op": "Replace", "path": "active", "value": active}]})),
    )
    .await
}

async fn seat(f: &Fx, p: &Person) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, suspended_source FROM organization_members WHERE organization_id = $1 AND user_id = $2")
        .bind(f.org.id).bind(p.account).fetch_one(&pool().await).await.unwrap()
}

async fn live_sessions(f: &Fx, p: &Person) -> (i64, i64) {
    let q = |filter: &'static str| {
        let (org, account) = (f.org.id, p.account);
        async move {
            sqlx::query_scalar::<_, i64>(&format!(
                "SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND NOT is_revoked AND {filter}"
            ))
            .bind(account)
            .bind(org)
            .fetch_one(&pool().await)
            .await
            .unwrap()
        }
    };
    (
        q("sso_org_id = $2").await,
        q("sso_org_id IS DISTINCT FROM $2").await,
    )
}

async fn status(f: &Fx, p: &Person) -> UserStatus {
    f.state
        .storage
        .users()
        .get(p.account)
        .await
        .unwrap()
        .unwrap()
        .status
}

async fn suspension(f: &Fx, p: &Person) -> Option<(String, Option<Uuid>)> {
    let _ = f;
    sqlx::query_as("SELECT source, org_id FROM user_suspensions WHERE user_id = $1")
        .bind(p.account)
        .fetch_optional(&pool().await)
        .await
        .unwrap()
}

async fn events(f: &Fx, key: &str) -> usize {
    f.state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            organization_id: Some(f.org.id),
            key_prefix: Some(key.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .len()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deactivation_suspends_the_seat_ends_sessions_suspends_the_account_and_queues_the_seat_key(
) {
    let Some((f, p)) = setup().await else { return };
    sqlx::query("DELETE FROM authz_outbox WHERE organization_id = $1")
        .bind(f.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let res = set_active(&f, &p.id, false).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!f.row(&p.id).await.active);
    assert_eq!(
        seat(&f, &p).await,
        ("suspended".into(), Some("directory".into()))
    );
    assert_eq!(
        status(&f, &p).await,
        UserStatus::Suspended,
        "managed here, no other door"
    );
    assert_eq!(
        suspension(&f, &p).await,
        Some(("directory".into(), Some(f.org.id)))
    );
    assert_eq!(
        live_sessions(&f, &p).await,
        (0, 0),
        "every grant ends with the account"
    );
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM authz_outbox WHERE kind = 'membership' AND organization_id = $1 AND user_id = $2 AND status = 'pending'")
        .bind(f.org.id).bind(p.account).fetch_one(&pool().await).await.unwrap();
    assert_eq!(queued, 1, "the seat key is queued");
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 1);

    // Reactivation lifts what the directory made, and only that.
    let res = set_active(&f, &p.id, true).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(seat(&f, &p).await, ("active".into(), None));
    assert_eq!(status(&f, &p).await, UserStatus::Active);
    assert_eq!(suspension(&f, &p).await, None);
    assert_eq!(events(&f, "Directory.User.Reactivated").await, 1);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrators_suspension_is_never_relabelled_or_lifted_by_the_directory() {
    let Some((f, p)) = setup().await else { return };
    // A platform admin suspended the account first.
    f.state
        .storage
        .users()
        .set_status(p.account, UserStatus::Suspended)
        .await
        .unwrap();
    f.state
        .storage
        .user_admin()
        .set_suspension(p.account, "abuse", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(status(&f, &p).await, UserStatus::Suspended);
    assert_eq!(
        suspension(&f, &p).await,
        Some(("admin".into(), None)),
        "still the administrator's"
    );
    // And a later `active: true` does not lift it.
    assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    assert_eq!(status(&f, &p).await, UserStatus::Suspended);
    assert_eq!(suspension(&f, &p).await, Some(("admin".into(), None)));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_suspended_seat_is_not_lifted_and_a_suspended_account_with_no_row_is_never_reactivated(
) {
    let Some((f, p)) = setup().await else { return };
    sqlx::query("UPDATE organization_members SET status = 'suspended', suspended_source = 'admin' WHERE organization_id = $1 AND user_id = $2")
        .bind(f.org.id).bind(p.account).execute(&pool().await).await.unwrap();
    f.state
        .storage
        .users()
        .set_status(p.account, UserStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(
        seat(&f, &p).await,
        ("suspended".into(), Some("admin".into()))
    );
    assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    assert_eq!(
        seat(&f, &p).await,
        ("suspended".into(), Some("admin".into())),
        "an administrator's seat suspension stays"
    );
    assert_eq!(
        status(&f, &p).await,
        UserStatus::Suspended,
        "no row, so never reactivated"
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn each_miss_of_the_account_rule_keeps_the_account_active_and_the_seat_suspended() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    f.set_state("authoritative").await;
    let other_org = {
        let tag = Uuid::new_v4().simple().to_string();
        let o = treato_common::Organization::new(
            format!("O {tag}"),
            format!("o-{tag}"),
            Uuid::new_v4(),
        );
        f.state
            .storage
            .organizations()
            .create_organization(&o)
            .await
            .unwrap();
        o
    };
    for miss in ["not_managed", "other_seat", "phone", "health"] {
        let p = person(&f, miss).await;
        match miss {
            "not_managed" => {
                sqlx::query("UPDATE users SET managed_by_org_id = NULL WHERE id = $1")
                    .bind(p.account)
                    .execute(&pool().await)
                    .await
                    .unwrap();
            }
            "other_seat" => {
                f.state
                    .storage
                    .organizations()
                    .add_member(&OrganizationMember::new(
                        other_org.id,
                        p.account,
                        MemberRole::Member,
                    ))
                    .await
                    .unwrap();
            }
            "phone" => {
                sqlx::query("UPDATE users SET phone = $2 WHERE id = $1")
                    .bind(p.account)
                    .bind(format!(
                        "+9198{}",
                        &Uuid::new_v4().as_u128().to_string()[..8]
                    ))
                    .execute(&pool().await)
                    .await
                    .unwrap();
            }
            _ => {
                sqlx::query("INSERT INTO consents (id, user_id, purpose, granted_at, channel) VALUES ($1, $2, 'account', NOW(), 'health_app')").bind(Uuid::new_v4()).bind(p.account).execute(&pool().await).await.unwrap();
            }
        }
        assert_eq!(
            set_active(&f, &p.id, false).await.status,
            StatusCode::OK,
            "{miss}"
        );
        assert_eq!(
            status(&f, &p).await,
            UserStatus::Active,
            "{miss}: the account stays active"
        );
        assert_eq!(
            seat(&f, &p).await,
            ("suspended".into(), Some("directory".into())),
            "{miss}"
        );
        assert_eq!(
            live_sessions(&f, &p).await.0,
            0,
            "{miss}: the organization's sessions ended"
        );
        assert_eq!(
            live_sessions(&f, &p).await.1,
            1,
            "{miss}: the other session stays"
        );
    }
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(other_org.id)
        .await;
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exempt_person_is_untouched_and_the_owners_are_told() {
    let Some((f, p)) = setup().await else { return };
    // The person becomes an owner of the organization.
    sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
        .bind(f.org.id)
        .bind(p.account)
        .execute(&pool().await)
        .await
        .unwrap();
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert!(
        !f.row(&p.id).await.active,
        "the directory's own row is recorded"
    );
    assert_eq!(seat(&f, &p).await, ("active".into(), None));
    assert_eq!(status(&f, &p).await, UserStatus::Active);
    assert_eq!(live_sessions(&f, &p).await, (1, 1), "nothing was ended");
    assert_eq!(
        events(&f, "Directory.Exempt.Deactivated").await,
        1,
        "the owners are alerted"
    );
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 0);
    f.done().await;
}

/// Founder 2 Nov 2026 ("do what MNCs do", as Slack and Okta): the directory deactivates everyone
/// but the owners, whatever administrative power the seat holds and however it was granted.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_admin_is_deactivated_like_anyone_else() {
    let Some((f, _)) = setup().await else { return };
    let p = person_as(&f, "boss", MemberRole::Admin).await;
    let via: Vec<String> = sqlx::query_scalar("SELECT granted_via FROM organization_member_roles WHERE organization_id = $1 AND user_id = $2")
        .bind(f.org.id).bind(p.account).fetch_all(&pool().await).await.unwrap();
    assert_eq!(via, vec!["manual".to_string()], "a console-style admin row");
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(
        seat(&f, &p).await,
        ("suspended".into(), Some("directory".into()))
    );
    assert_eq!(status(&f, &p).await, UserStatus::Suspended);
    assert_eq!(live_sessions(&f, &p).await, (0, 0));
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 1);
    assert_eq!(
        events(&f, "Directory.Exempt.Deactivated").await,
        0,
        "no owner is told about an administrator: nothing was refused"
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_whose_only_power_is_an_administrative_custom_role_is_deactivated() {
    let Some((f, p)) = setup().await else { return };
    let role = f
        .state
        .storage
        .custom_roles()
        .create(&treato_storage::org_custom_roles::NewCustomRole {
            organization_id: f.org.id,
            slug: "ops",
            display_name: "Ops",
            description: None,
            scopes: &["org:members:write".to_string()],
            actor: None,
        })
        .await
        .unwrap();
    f.state
        .storage
        .custom_roles()
        .set_member_roles(f.org.id, p.account, &[role.id], None)
        .await
        .unwrap();
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(
        seat(&f, &p).await,
        ("suspended".into(), Some("directory".into()))
    );
    assert_eq!(status(&f, &p).await, UserStatus::Suspended);
    assert_eq!(events(&f, "Directory.Exempt.Deactivated").await, 0);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_seat_without_owner_id_is_exempt_too() {
    let Some((f, _)) = setup().await else { return };
    // `organizations.owner_id` is somebody else; this person holds an `owner` role row.
    let p = person_as(&f, "co-owner", MemberRole::Owner).await;
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(seat(&f, &p).await, ("active".into(), None));
    assert_eq!(status(&f, &p).await, UserStatus::Active);
    assert_eq!(events(&f, "Directory.Exempt.Deactivated").await, 1);
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 0);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn observing_records_only() {
    let Some((f, p)) = setup().await else { return };
    f.set_state("observing").await;
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert!(!f.row(&p.id).await.active);
    assert_eq!(seat(&f, &p).await, ("active".into(), None));
    assert_eq!(status(&f, &p).await, UserStatus::Active);
    assert_eq!(live_sessions(&f, &p).await, (1, 1));
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 0);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_midway_leaves_nothing() {
    let Some((f, p)) = setup().await else { return };
    // The account suspension fails: the seat, the sessions and the directory row must all stay.
    sqlx::query("CREATE OR REPLACE FUNCTION scim_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fail'; END $$")
        .execute(&pool().await).await.unwrap();
    let trigger = format!("scim_fail_{}", p.account.simple());
    sqlx::query(&format!("CREATE TRIGGER {trigger} BEFORE INSERT ON user_suspensions FOR EACH ROW WHEN (NEW.user_id = '{}') EXECUTE FUNCTION scim_test_fail()", p.account))
        .execute(&pool().await).await.unwrap();
    let res = set_active(&f, &p.id, false).await;
    assert_eq!(
        res.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        res.text()
    );
    sqlx::query(&format!("DROP TRIGGER {trigger} ON user_suspensions"))
        .execute(&pool().await)
        .await
        .unwrap();
    assert!(
        f.row(&p.id).await.active,
        "the directory row did not change"
    );
    assert_eq!(seat(&f, &p).await, ("active".into(), None));
    assert_eq!(status(&f, &p).await, UserStatus::Active);
    assert_eq!(live_sessions(&f, &p).await, (1, 1));
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 0);
    // The same request again, with the fault gone, goes through.
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_and_a_delete_deactivate_too() {
    let Some((f, p)) = setup().await else { return };
    let row = f.row(&p.id).await;
    let mut off = doc(&row.user_name, row.work_email.as_deref().unwrap());
    off["active"] = json!(false);
    assert_eq!(
        f.write(Method::PUT, &format!("/Users/{}", p.id), Some(off))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(seat(&f, &p).await.0, "suspended");
    assert_eq!(status(&f, &p).await, UserStatus::Suspended);

    let q = person(&f, "bob").await;
    assert_eq!(
        f.write(Method::DELETE, &format!("/Users/{}", q.id), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        seat(&f, &q).await,
        ("suspended".into(), Some("directory".into()))
    );
    assert_eq!(status(&f, &q).await, UserStatus::Suspended);
    f.done().await;
}

/// Remembers every audit event the store dispatched to hooks (after a commit only).
#[derive(Default)]
pub(super) struct Recorder(Mutex<Vec<AuditEvent>>);

impl HookDispatcher for Recorder {
    fn dispatch<'a>(
        &'a self,
        _event: HookEvent,
        audit: &'a AuditEvent,
        _created_at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(audit.clone());
        })
    }
}

impl Recorder {
    /// The `Organization.Membership.Updated` events dispatched so far.
    pub(super) fn membership(&self) -> Vec<AuditEvent> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.key == "Organization.Membership.Updated")
            .cloned()
            .collect()
    }

    pub(super) fn changes(&self) -> Vec<String> {
        self.membership()
            .iter()
            .map(|e| {
                e.metadata.as_ref().unwrap()["change"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }
}

/// Put a recording hook dispatcher under the fixture's state and rebuild its router.
pub(super) async fn record_hooks(f: &mut Fx) -> Arc<Recorder> {
    let recorder = Arc::new(Recorder::default());
    let storage = (*f.state.storage)
        .clone()
        .with_hook_dispatcher(recorder.clone());
    f.state.storage = Arc::new(storage);
    f.app = crate::test_support::app_for(f.state.clone()).await;
    recorder
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deactivation_announces_the_seat_loss_to_backendgo_and_a_reactivation_the_return() {
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    let sent = hooks.membership();
    assert_eq!(sent.len(), 1, "exactly one hook for the seat loss");
    let e = &sent[0];
    assert_eq!(
        e.metadata.as_ref().unwrap()["change"],
        "directory_seat_suspended"
    );
    assert_eq!(e.targets.len(), 1);
    assert_eq!(e.targets[0].kind, "user");
    assert_eq!(e.targets[0].id, p.account.to_string());
    assert_eq!(e.organization_id, Some(f.org.id));
    assert_eq!(e.user_id, Some(p.account));
    assert_eq!(e.actor.as_ref().unwrap().id, format!("scim:{}", f.dir.id));

    assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    assert_eq!(
        hooks.changes(),
        vec!["directory_seat_suspended", "directory_seat_lifted"]
    );
    let lifted = &hooks.membership()[1];
    assert_eq!(lifted.targets[0].id, p.account.to_string());
    assert_eq!(lifted.organization_id, Some(f.org.id));
    // The audit log holds the same two rows.
    assert_eq!(events(&f, "Organization.Membership.Updated").await, 2);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_and_a_delete_announce_the_seat_loss_too() {
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    let row = f.row(&p.id).await;
    let mut off = doc(&row.user_name, row.work_email.as_deref().unwrap());
    off["active"] = json!(false);
    assert_eq!(
        f.write(Method::PUT, &format!("/Users/{}", p.id), Some(off))
            .await
            .status,
        StatusCode::OK
    );
    let q = person(&f, "bob").await;
    assert_eq!(
        f.write(Method::DELETE, &format!("/Users/{}", q.id), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let sent = hooks.membership();
    assert_eq!(sent.len(), 2);
    let targets: Vec<_> = sent.iter().map(|e| e.targets[0].id.clone()).collect();
    assert!(targets.contains(&p.account.to_string()) && targets.contains(&q.account.to_string()));
    assert_eq!(hooks.changes(), vec!["directory_seat_suspended"; 2]);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_announced_when_no_seat_changed() {
    // Observing: the directory only records.
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    f.set_state("observing").await;
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    assert!(
        hooks.membership().is_empty(),
        "observing: {:?}",
        hooks.changes()
    );
    f.done().await;

    // An owner is exempt.
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
        .bind(f.org.id)
        .bind(p.account)
        .execute(&pool().await)
        .await
        .unwrap();
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    assert!(
        hooks.membership().is_empty(),
        "exempt: {:?}",
        hooks.changes()
    );
    f.done().await;

    // An administrator's seat suspension: the directory neither changes nor lifts it.
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    sqlx::query("UPDATE organization_members SET status = 'suspended', suspended_source = 'admin' WHERE organization_id = $1 AND user_id = $2")
        .bind(f.org.id).bind(p.account).execute(&pool().await).await.unwrap();
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    assert!(
        hooks.membership().is_empty(),
        "admin seat: {:?}",
        hooks.changes()
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_deactivation_and_a_repeated_reactivation_announce_nothing_more() {
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    for _ in 0..3 {
        assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    }
    assert_eq!(hooks.changes(), vec!["directory_seat_suspended"]);
    for _ in 0..3 {
        assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    }
    assert_eq!(
        hooks.changes(),
        vec!["directory_seat_suspended", "directory_seat_lifted"]
    );
    f.done().await;
}

/// The failure comes at the COMMIT, after the seat event was recorded (a deferred constraint
/// trigger on the audit table for that key and this organization), so the hook the row fired must
/// not be dispatched and nothing of the request may remain.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_deactivation_announces_nothing() {
    let Some((mut f, p)) = setup().await else {
        return;
    };
    let hooks = record_hooks(&mut f).await;
    sqlx::query("CREATE OR REPLACE FUNCTION scim_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fail'; END $$")
        .execute(&pool().await).await.unwrap();
    let trigger = format!("scim_hook_fail_{}", f.org.id.simple());
    sqlx::query(&format!("CREATE CONSTRAINT TRIGGER {trigger} AFTER INSERT ON audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.key = 'Organization.Membership.Updated' AND NEW.organization_id = '{}') EXECUTE FUNCTION scim_test_fail()", f.org.id))
        .execute(&pool().await).await.unwrap();
    let res = set_active(&f, &p.id, false).await;
    assert_eq!(
        res.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        res.text()
    );
    sqlx::query(&format!("DROP TRIGGER {trigger} ON audit_logs"))
        .execute(&pool().await)
        .await
        .unwrap();
    assert!(
        hooks.membership().is_empty(),
        "no hook for a rolled-back row"
    );
    assert_eq!(events(&f, "Organization.Membership.Updated").await, 0);
    // The whole request went: the directory row, the seat, the account and the other audit row.
    assert!(f.row(&p.id).await.active);
    assert_eq!(seat(&f, &p).await, ("active".into(), None));
    assert_eq!(status(&f, &p).await, UserStatus::Active);
    assert_eq!(events(&f, "Directory.User.Deactivated").await, 0);
    f.done().await;
}

/// M1 (3 Nov 2026): under `mapped_groups` a person the directory does not give a seat must not get
/// one back from a reactivation. The request lifts the directory's suspension only when the seat
/// rule wants the person; otherwise the worker decides, and nothing reaches backendgo meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_reactivation_outside_every_mapped_group_does_not_lift_the_seat() {
    let Some((mut f, ann)) = setup().await else {
        return;
    };
    let bob = person(&f, "bob").await;
    group_with(&f, "Doctors", "g-docs", &[bob.id.as_str()]).await;
    map_group(&f, "g-docs").await;
    set_seat_rule(&f, "mapped_groups").await;
    let hooks = record_hooks(&mut f).await;

    for p in [&ann, &bob] {
        assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    }
    assert_eq!(hooks.changes(), vec!["directory_seat_suspended"; 2]);
    for p in [&ann, &bob] {
        assert_eq!(set_active(&f, &p.id, true).await.status, StatusCode::OK);
    }
    assert_eq!(
        seat(&f, &ann).await,
        ("suspended".into(), Some("directory".into())),
        "ann is in no mapped group: the seat stays suspended"
    );
    assert_eq!(
        seat(&f, &bob).await,
        ("active".into(), None),
        "bob is in one: the seat is back"
    );
    let lifted: Vec<_> = hooks
        .membership()
        .into_iter()
        .filter(|e| e.metadata.as_ref().unwrap()["change"] == "directory_seat_lifted")
        .map(|e| e.targets[0].id.clone())
        .collect();
    assert_eq!(lifted, vec![bob.account.to_string()], "no `lifted` for ann");
    // The reactivation was still recorded, and the row is queued for the worker.
    assert!(f.row(&ann.id).await.active);
    f.done().await;
}

/// Minor 1: the exemption is read on the request's own transaction, after the organization row is
/// locked, so an ownership change in flight is waited for and then seen. (Before, it was read on
/// the pool, outside the transaction: a deactivation could suspend a person the very transfer in
/// flight was making an owner.)
#[tokio::test(flavor = "multi_thread")]
async fn a_deactivation_waits_for_an_ownership_change_in_flight_and_then_leaves_the_new_owner_alone(
) {
    let Some((f, p)) = setup().await else { return };
    let db = pool().await;
    let mut tx = db.begin().await.unwrap();
    sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
        .bind(f.org.id)
        .bind(p.account)
        .execute(&mut *tx)
        .await
        .unwrap();
    {
        let request = set_active(&f, &p.id, false);
        tokio::pin!(request);
        tokio::select! {
            res = &mut request => panic!("the request did not wait for the ownership change: {}", res.text()),
            _ = tokio::time::sleep(std::time::Duration::from_millis(700)) => {}
        }
        tx.commit().await.unwrap();
        assert_eq!(request.await.status, StatusCode::OK);
    }
    assert_eq!(
        seat(&f, &p).await,
        ("active".into(), None),
        "the new owner is exempt"
    );
    assert_eq!(events(&f, "Directory.Exempt.Deactivated").await, 1);
    f.done().await;
}

async fn pending_rows(id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM scim_recompute_queue WHERE scim_user_id = $1 AND status = 'pending'",
    )
    .bind(Uuid::parse_str(id).unwrap())
    .fetch_one(&pool().await)
    .await
    .unwrap()
}

/// New-3: `scim_enqueue_account` (migration 099) skips a directory row somebody holds locked (`SKIP LOCKED`), on the
/// word that the holder queues the person. A profile-only PATCH changed neither `active` nor the
/// link and queued nobody. In an authoritative directory a write to a person always queues them.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_only_patch_in_an_authoritative_directory_queues_the_person() {
    let Some((f, p)) = setup().await else { return };
    sqlx::query("UPDATE scim_recompute_queue SET status = 'done' WHERE directory_id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    assert_eq!(pending_rows(&p.id).await, 0);
    let res = f
        .write(
            Method::PATCH,
            &format!("/Users/{}", p.id),
            Some(json!({"schemas": [PATCH_OP], "Operations": [{"op": "Replace", "path": "displayName", "value": "Ann B."}]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(pending_rows(&p.id).await, 1);
    f.done().await;
}

/// New-2: the seat rule is read WITHOUT a lock by a reactivation. A seat-rule change holds the
/// directory row `FOR UPDATE` and then queues every person (waiting on a request's pending row);
/// a request that holds its person and waits for the directory row closes a cycle.
#[tokio::test(flavor = "multi_thread")]
async fn a_reactivation_does_not_wait_for_a_seat_rule_change_in_flight() {
    let Some((f, p)) = setup().await else { return };
    assert_eq!(set_active(&f, &p.id, false).await.status, StatusCode::OK);
    let db = pool().await;
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM scim_directories WHERE id = $1 FOR UPDATE")
        .bind(f.dir.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        set_active(&f, &p.id, true),
    )
    .await;
    tx.rollback().await.unwrap();
    let res = res.expect("the reactivation waited for the directory row (a lock cycle)");
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.done().await;
}
