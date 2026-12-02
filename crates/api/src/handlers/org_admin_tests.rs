//! Organization routes through the real router: add by email or phone, invitations with
//! expiry, resend and bulk, leave, ownership transfer, edit and delete, metadata, the platform
//! list filters and the full contact in the member list for platform admins.
//!
//! DB-backed: each test returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

use axum::{http::Method, Router};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::{
    OidcClaimMapping, OidcConfig, Organization, OrganizationMember, SsoConfig, User, UserRole,
};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, test_database_url, test_state, TestResponse};
use crate::AppState;
use axum::http::StatusCode;

struct Who {
    user: User,
    token: String,
}

struct Fixture {
    state: AppState,
    app: Router,
    owner: Who,
    org_id: Uuid,
    orgs: Vec<Uuid>,
    users: Vec<Uuid>,
}

async fn who(state: &AppState, role: UserRole) -> Who {
    let (user, token) = user_with_token(state, role).await;
    Who { user, token }
}

impl Fixture {
    /// An organization created through `POST /organizations` by its owner.
    async fn new() -> Self {
        Self::new_with(test_state().await).await
    }

    /// [`Fixture::new`] over a caller-built state.
    async fn new_with(state: AppState) -> Self {
        let app = app_for(state.clone()).await;
        let owner = who(&state, UserRole::User).await;
        let slug = format!("w2-{}", Uuid::new_v4().simple());
        let res = authed(
            &app,
            Method::POST,
            "/organizations",
            &owner.token,
            Some(&json!({"name": "Wave 2 test", "slug": slug})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let org_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
        Self {
            users: vec![owner.user.id],
            state,
            app,
            owner,
            org_id,
            orgs: vec![org_id],
        }
    }

    async fn user(&mut self, role: UserRole) -> Who {
        let w = who(&self.state, role).await;
        self.users.push(w.user.id);
        w
    }

    /// A plain member added straight through the store.
    async fn member(&mut self) -> Who {
        let w = self.user(UserRole::User).await;
        self.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(
                self.org_id,
                w.user.id,
                lullaby_common::MemberRole::Member,
            ))
            .await
            .unwrap();
        w
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        as_: &Who,
        body: Option<Value>,
    ) -> TestResponse {
        authed(&self.app, method, uri, &as_.token, body.as_ref()).await
    }

    fn uri(&self, rest: &str) -> String {
        format!("/organizations/{}{rest}", self.org_id)
    }

    async fn events(&self, prefix: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(prefix.to_string()),
                organization_id: Some(self.org_id),
                limit: 200,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn cleanup(self) {
        let store = self.state.storage.organizations();
        for id in self.orgs.iter().rev() {
            let _ = store.delete_organization(*id).await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }
}

fn phone() -> String {
    format!("+91{:010}", Uuid::new_v4().as_u128() % 10_000_000_000)
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

/// The wire error is `{"error": "<code>", "message": "<English>"}`.
fn assert_error(res: &TestResponse, contains: &str) {
    let msg = res.json()["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        msg.contains(contains),
        "{msg:?} should contain {contains:?}"
    );
}

macro_rules! db_only {
    () => {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
    };
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_admin_adds_by_email_or_phone_and_learns_when_there_is_no_account() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let by_email = f.user(UserRole::User).await;
    let by_phone = f.user(UserRole::User).await;
    let number = phone();
    let mut stored = f
        .state
        .storage
        .users()
        .get(by_phone.user.id)
        .await
        .unwrap()
        .unwrap();
    stored.phone = Some(number.clone());
    f.state.storage.users().update(&stored).await.unwrap();

    // Email, in the caller's own casing.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"email": by_email.user.email.to_uppercase(), "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["user_id"], by_email.user.id.to_string());
    assert_eq!(res.json()["roles"], json!(["member"]));
    // Phone.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"phone": number})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["user_id"], by_phone.user.id.to_string());
    // Already a member.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"email": by_email.user.email})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    // Nobody has this address: a platform admin may be told.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"email": format!("nobody-{}@example.invalid", Uuid::new_v4())})),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_error(&res, "No account has that");
    // A bad address, a bad role (nobody is added), and two selectors at once.
    for body in [
        json!({"email": "not-an-email"}),
        json!({"user_id": by_email.user.id, "email": by_email.user.email}),
        json!({}),
    ] {
        let res = f
            .call(Method::POST, &f.uri("/members"), &admin, Some(body))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let late = f.user(UserRole::User).await;
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"email": late.user.email, "roles": ["no-such-role"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org_id, late.user.id)
        .await
        .unwrap()
        .is_none());
    // Added by user id still works, as before.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"user_id": late.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Every add is audited with the actor.
    let added: Vec<_> = f
        .events("Organization.Membership")
        .await
        .into_iter()
        .filter(|e| {
            e.metadata
                .as_ref()
                .is_some_and(|m| m["change"] == "member_added")
        })
        .collect();
    assert_eq!(added.len(), 3);
    assert!(added.iter().all(|e| e
        .actor
        .as_ref()
        .is_some_and(|a| a.id == admin.user.id.to_string())));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_org_owner_adding_by_email_always_invites_and_never_reveals_an_account() {
    db_only!();
    let mut f = Fixture::new().await;
    let existing = f.user(UserRole::User).await;
    let unknown = format!("nobody-{}@example.invalid", Uuid::new_v4());

    let known = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(json!({"email": existing.user.email, "roles": ["member"]})),
        )
        .await;
    let missing = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(json!({"email": unknown, "roles": ["member"]})),
        )
        .await;
    // Same status, same shape, whether or not the address has an account.
    assert_eq!(known.status, StatusCode::ACCEPTED, "{}", known.text());
    assert_eq!(missing.status, StatusCode::ACCEPTED, "{}", missing.text());
    assert_eq!(known.json()["result"], "invited");
    assert_eq!(missing.json()["result"], "invited");
    let keys = |v: &Value| {
        let mut k: Vec<String> = v["invitation"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        k.sort();
        k
    };
    assert_eq!(keys(&known.json()), keys(&missing.json()));
    // The account was not added behind its back.
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org_id, existing.user.id)
        .await
        .unwrap()
        .is_none());
    // A second try for the same address is the same conflict either way.
    let again = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(json!({"email": existing.user.email, "roles": ["member"]})),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    // Roles are needed, and ownership does not go by invitation.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(json!({"email": "x@example.invalid"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(json!({"email": "y@example.invalid", "role": "owner", "roles": ["owner"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_member_cannot_add_anyone() {
    db_only!();
    let mut f = Fixture::new().await;
    let member = f.member().await;
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &member,
            Some(json!({"email": "z@example.invalid", "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    f.cleanup().await;
}

fn parse_time(v: &Value) -> DateTime<Utc> {
    v.as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn invitations_take_a_custom_expiry_within_limits() {
    db_only!();
    let f = Fixture::new().await;
    let invite = |email: &str, hours: Value| json!({"identifier": email, "kind": "email", "roles": ["member"], "expires_in_hours": hours});
    let before = Utc::now();
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations"),
            &f.owner,
            Some(invite(
                &format!("a-{}@example.invalid", Uuid::new_v4()),
                json!(24),
            )),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let expires = parse_time(&res.json()["expires_at"]);
    assert!(expires > before + Duration::hours(23) && expires < before + Duration::hours(25));
    // The default is still seven days.
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations"),
            &f.owner,
            Some(json!({"identifier": format!("b-{}@example.invalid", Uuid::new_v4()), "kind": "email", "roles": ["member"]})),
        )
        .await;
    let expires = parse_time(&res.json()["expires_at"]);
    assert!(expires > before + Duration::days(6));
    for bad in [json!(0), json!(721)] {
        let res = f
            .call(
                Method::POST,
                &f.uri("/invitations"),
                &f.owner,
                Some(invite(
                    &format!("c-{}@example.invalid", Uuid::new_v4()),
                    bad,
                )),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert_error(&res, "between 1 and 720");
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn resend_gives_a_new_link_waits_a_minute_and_is_audited() {
    db_only!();
    let mut f = Fixture::new().await;
    let invitee = f.user(UserRole::User).await;
    let mut stored = f
        .state
        .storage
        .users()
        .get(invitee.user.id)
        .await
        .unwrap()
        .unwrap();
    stored.email_verified = true;
    f.state.storage.users().update(&stored).await.unwrap();

    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations"),
            &f.owner,
            Some(json!({"identifier": invitee.user.email, "kind": "email", "roles": ["member"]})),
        )
        .await;
    let inv_id = res.json()["id"].as_str().unwrap().to_string();
    let old_token = res.json()["token"].as_str().unwrap().to_string();
    let uri = f.uri(&format!("/invitations/{inv_id}/resend"));

    // Sent a moment ago.
    let res = f.call(Method::POST, &uri, &f.owner, None).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_error(&res, "a minute");

    sqlx::query("UPDATE organization_invitations SET updated_at = NOW() - interval '2 minutes' WHERE id = $1")
        .bind(inv_id.parse::<Uuid>().unwrap())
        .execute(&pool().await)
        .await
        .unwrap();
    let res = f
        .call(
            Method::POST,
            &uri,
            &f.owner,
            Some(json!({"expires_in_hours": 48})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let new_token = body["token"].as_str().unwrap().to_string();
    assert_ne!(new_token, old_token);
    assert_eq!(body["id"], inv_id);
    assert!(parse_time(&body["expires_at"]) < Utc::now() + Duration::hours(49));
    assert!(body["delivery"].is_string());

    // The old link is dead; the new one lets the invited account in.
    let res = f
        .call(
            Method::POST,
            &format!("/organizations/invitations/{old_token}/accept"),
            &invitee,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let res = f
        .call(
            Method::POST,
            &format!("/organizations/invitations/{new_token}/accept"),
            &invitee,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // Audited with the actor; the event carries no address and no token.
    let resent = f.events("Organization.Invitation.Resent").await;
    assert_eq!(resent.len(), 1);
    assert_eq!(
        resent[0].actor.as_ref().unwrap().id,
        f.owner.user.id.to_string()
    );
    let text = serde_json::to_string(&resent[0]).unwrap();
    assert!(
        !text.contains("@example.invalid") && !text.contains(&new_token),
        "{text}"
    );

    // An accepted invitation cannot be sent again; an unknown id is a 404.
    let res = f.call(Method::POST, &uri, &f.owner, None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = f
        .call(
            Method::POST,
            &f.uri(&format!("/invitations/{}/resend", Uuid::new_v4())),
            &f.owner,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn resend_needs_the_right_to_manage_members() {
    db_only!();
    let mut f = Fixture::new().await;
    let member = f.member().await;
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations"),
            &f.owner,
            Some(json!({"identifier": "someone@example.invalid", "kind": "email", "roles": ["member"]})),
        )
        .await;
    let inv_id = res.json()["id"].as_str().unwrap().to_string();
    let res = f
        .call(
            Method::POST,
            &f.uri(&format!("/invitations/{inv_id}/resend")),
            &member,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_invitations_report_each_identifier_and_share_the_hourly_budget() {
    db_only!();
    let f = Fixture::new().await;
    let number = phone();
    let email = format!("bulk-{}@example.invalid", Uuid::new_v4());
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({
                "identifiers": [email, email.to_uppercase(), number, "not-valid", "12"],
                "roles": ["member"],
                "expires_in_hours": 72,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let statuses: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["status"].as_str().unwrap())
        .collect();
    // The upper-case duplicate is dropped; the two malformed ones are reported, not fatal.
    assert_eq!(
        statuses,
        vec!["created", "created", "invalid", "invalid"],
        "{body}"
    );
    assert_eq!(
        (body["created"].as_u64(), body["failed"].as_u64()),
        (Some(2), Some(2))
    );
    let phone_result = &body["results"][1];
    assert_eq!(phone_result["kind"], "phone");
    // SMS is not available, so the inviter gets the link for a phone invitation.
    assert_eq!(phone_result["invitation"]["delivery"], "failed");
    assert_eq!(
        phone_result["invitation"]["token"].as_str().unwrap().len(),
        64
    );
    assert!(
        parse_time(&phone_result["invitation"]["expires_at"]) < Utc::now() + Duration::hours(73)
    );

    // Inviting the same address again is reported, not an error for the whole request.
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({"identifiers": [email], "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.json()["results"][0]["status"], "already_pending");

    // Two were created above, the first of the repeat counted as well: 18 left of 20.
    let many: Vec<String> = (0..20)
        .map(|i| format!("m{i}-{}@example.invalid", Uuid::new_v4()))
        .collect();
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({"identifiers": many, "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["created"], 17, "{body}");
    assert_eq!(body["results"][19]["status"], "rate_limited");
    // The single route shares the budget.
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations"),
            &f.owner,
            Some(json!({"identifier": "after@example.invalid", "kind": "email", "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);

    // Size limits and permissions.
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({"identifiers": [], "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let twenty_one: Vec<String> = (0..21).map(|i| format!("n{i}@example.invalid")).collect();
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({"identifiers": twenty_one, "roles": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_invitations_need_manage_rights_and_grantable_roles() {
    db_only!();
    let mut f = Fixture::new().await;
    let member = f.member().await;
    let body = json!({"identifiers": ["q@example.invalid"], "roles": ["member"]});
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &member,
            Some(body),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({"identifiers": ["q@example.invalid"], "roles": ["no-such-role"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn members_leave_and_the_owner_has_to_transfer_first() {
    db_only!();
    let mut f = Fixture::new().await;
    let member = f.member().await;

    let res = f.call(Method::POST, &f.uri("/leave"), &member, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org_id, member.user.id)
        .await
        .unwrap()
        .is_none());
    // The account itself is untouched.
    assert!(f
        .state
        .storage
        .users()
        .get(member.user.id)
        .await
        .unwrap()
        .is_some());
    // Not a member any more.
    let res = f.call(Method::POST, &f.uri("/leave"), &member, None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // The owner cannot leave.
    let res = f.call(Method::POST, &f.uri("/leave"), &f.owner, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_error(&res, "Transfer ownership");
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org_id, f.owner.user.id)
        .await
        .unwrap()
        .is_some());
    // Needs a token.
    let res = crate::test_support::request(&f.app, Method::POST, &f.uri("/leave")).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let left = f
        .events("Organization.Membership")
        .await
        .into_iter()
        .filter(|e| {
            e.metadata
                .as_ref()
                .is_some_and(|m| m["change"] == "member_left")
        })
        .count();
    assert_eq!(left, 1);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ownership_transfers_then_the_old_owner_can_leave() {
    db_only!();
    let mut f = Fixture::new().await;
    let next = f.member().await;
    let outsider = f.user(UserRole::User).await;
    let other = f.member().await;

    // Only the owner (or a platform admin) may transfer.
    let res = f
        .call(
            Method::POST,
            &f.uri("/transfer-ownership"),
            &other,
            Some(json!({"user_id": other.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // The new owner has to be an active member, and not the owner already.
    let res = f
        .call(
            Method::POST,
            &f.uri("/transfer-ownership"),
            &f.owner,
            Some(json!({"user_id": outsider.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_error(&res, "active member");
    let res = f
        .call(
            Method::POST,
            &f.uri("/transfer-ownership"),
            &f.owner,
            Some(json!({"user_id": f.owner.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    let res = f
        .call(
            Method::POST,
            &f.uri("/transfer-ownership"),
            &f.owner,
            Some(json!({"user_id": next.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["owner_id"], next.user.id.to_string());
    let org = f
        .state
        .storage
        .organizations()
        .get_organization(f.org_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.owner_id, next.user.id);

    // The new owner is bound by the same rule; the old owner is an admin who may leave.
    let res = f.call(Method::POST, &f.uri("/leave"), &next, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    let res = f.call(Method::POST, &f.uri("/leave"), &f.owner, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    // The old owner can no longer transfer.
    let res = f
        .call(
            Method::POST,
            &f.uri("/transfer-ownership"),
            &f.owner,
            Some(json!({"user_id": other.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    let moved: Vec<_> = f
        .events("Organization.Membership")
        .await
        .into_iter()
        .filter(|e| {
            e.metadata
                .as_ref()
                .is_some_and(|m| m["change"] == "ownership_transferred")
        })
        .collect();
    assert_eq!(moved.len(), 1);
    assert_eq!(
        moved[0].actor.as_ref().unwrap().id,
        f.owner.user.id.to_string()
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_can_transfer_ownership_of_any_organization() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let next = f.member().await;
    let res = f
        .call(
            Method::POST,
            &f.uri("/transfer-ownership"),
            &admin,
            Some(json!({"user_id": next.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let org = f
        .state
        .storage
        .organizations()
        .get_organization(f.org_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.owner_id, next.user.id);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_cannot_be_removed_or_demoted_through_the_member_routes() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let res = f
        .call(
            Method::DELETE,
            &f.uri(&format!("/members/{}", f.owner.user.id)),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = f
        .call(
            Method::PUT,
            &f.uri(&format!("/members/{}", f.owner.user.id)),
            &admin,
            Some(json!("member")),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_error(&res, "keep the owner role");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_name_and_slug_with_validation_and_an_audit_event() {
    db_only!();
    let mut f = Fixture::new().await;
    let member = f.member().await;
    let new_slug = format!("renamed-{}", Uuid::new_v4().simple());

    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            &f.owner,
            Some(json!({"name": "  New name  ", "slug": new_slug})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["name"], "New name");
    assert_eq!(res.json()["slug"], new_slug);
    let events = f.events("Organization.Data").await;
    assert!(events.iter().any(|e| e
        .metadata
        .as_ref()
        .is_some_and(|m| m["fields"] == json!(["name", "slug"]))));
    let text = serde_json::to_string(&events).unwrap();
    assert!(
        !text.contains("New name") && !text.contains(&new_slug),
        "values stay out of the event"
    );

    // A slug another organization holds, a malformed slug and a blank name are refused.
    let other = Fixture::new().await;
    let other_slug = other
        .state
        .storage
        .organizations()
        .get_organization(other.org_id)
        .await
        .unwrap()
        .unwrap()
        .slug;
    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            &f.owner,
            Some(json!({"slug": other_slug})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_error(&res, "Slug already taken");
    for bad in [
        json!({"slug": "Bad Slug"}),
        json!({"slug": "ab"}),
        json!({"name": "   "}),
    ] {
        let res = f.call(Method::PUT, &f.uri(""), &f.owner, Some(bad)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    // A plain member cannot edit.
    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            &member,
            Some(json!({"name": "Mine"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    other.cleanup().await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_slug_is_locked_while_sso_is_configured() {
    db_only!();
    let f = Fixture::new().await;
    let store = f.state.storage.organizations();
    let mut org = store.get_organization(f.org_id).await.unwrap().unwrap();
    org.sso_config = Some(SsoConfig::Oidc(OidcConfig {
        issuer: "https://idp.example.test".into(),
        client_id: "client".into(),
        client_secret: "secret".into(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".into()],
        claim_mapping: OidcClaimMapping::default(),
        idp_enforces_mfa: false,
    }));
    store.update_organization(&org).await.unwrap();

    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            &f.owner,
            Some(json!({"slug": format!("moved-{}", Uuid::new_v4().simple())})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_error(&res, "single sign-on");
    // The name is still editable, and sending the same slug is not a change.
    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            &f.owner,
            Some(json!({"name": "Still editable", "slug": org.slug})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_archives_for_owner_or_platform_admin_refuses_a_live_parent_and_is_audited() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let member = f.member().await;

    // A member cannot, and an organization with a child that is not archived cannot be archived.
    let res = f.call(Method::DELETE, &f.uri(""), &member, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let child_slug = format!("child-{}", Uuid::new_v4().simple());
    let res = f
        .call(
            Method::POST,
            &f.uri("/children"),
            &f.owner,
            Some(json!({"name": "Child", "slug": child_slug})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let child_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
    let res = f.call(Method::DELETE, &f.uri(""), &f.owner, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_error(&res, "child organizations");

    // A platform admin who is not a member archives the child, then the parent.
    let res = f
        .call(
            Method::DELETE,
            &format!("/organizations/{child_id}"),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f.call(Method::DELETE, &f.uri(""), &admin, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    // Nothing was deleted: the row is there, archived, with who and when.
    let store = f.state.storage.organizations();
    let org = store.get_organization(f.org_id).await.unwrap().unwrap();
    assert_eq!(org.status, lullaby_common::OrganizationStatus::Archived);
    let info = store.archive_info(f.org_id).await.unwrap().unwrap();
    assert_eq!(info.archived_by, Some(admin.user.id));
    assert!(info.archived_at.is_some());
    // Again: the same 204, and no second audit row.
    let res = f.call(Method::DELETE, &f.uri(""), &admin, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    // An organization that never existed is still a 404.
    let res = f
        .call(
            Method::DELETE,
            &format!("/organizations/{}", Uuid::new_v4()),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    let events = f
        .state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("Organization.Archived".into()),
            target_id: Some(f.org_id.to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].actor.as_ref().unwrap().id,
        admin.user.id.to_string()
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_public_is_readable_by_members_private_by_platform_admins_only() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;

    let res = f
        .call(
            Method::PUT,
            &format!("/admin/organizations/{}/metadata", f.org_id),
            &admin,
            Some(json!({"public_metadata": {"plan": "pro"}, "private_metadata": {"crm_id": "c-9", "note": "VIP"}})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["private_metadata"]["crm_id"], "c-9");

    // A member reads the public object with the organization, and never the private one.
    let res = f.call(Method::GET, &f.uri(""), &f.owner, None).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["public_metadata"], json!({"plan": "pro"}));
    let raw = res.text();
    assert!(
        !raw.contains("private") && !raw.contains("crm_id") && !raw.contains("VIP"),
        "{raw}"
    );
    // Other organization routes carry no private metadata either.
    let res = f.call(Method::GET, "/organizations", &f.owner, None).await;
    assert!(!res.text().contains("crm_id"));

    // The platform admin view has both.
    let res = f
        .call(
            Method::GET,
            &format!("/admin/organizations/{}", f.org_id),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["public_metadata"], json!({"plan": "pro"}));
    assert_eq!(body["private_metadata"]["note"], "VIP");
    assert_eq!(body["owner"]["user_id"], f.owner.user.id.to_string());
    assert_eq!(body["member_count"], 1);

    // Setting one object leaves the other.
    let res = f
        .call(
            Method::PUT,
            &format!("/admin/organizations/{}/metadata", f.org_id),
            &admin,
            Some(json!({"public_metadata": {}})),
        )
        .await;
    assert_eq!(res.json()["private_metadata"]["crm_id"], "c-9");
    assert_eq!(res.json()["public_metadata"], json!({}));

    // The audit event names the objects, never their contents.
    let events = f.events("Organization.Metadata").await;
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0].actor.as_ref().unwrap().id,
        admin.user.id.to_string()
    );
    let text = serde_json::to_string(&events).unwrap();
    assert!(!text.contains("crm_id") && !text.contains("VIP"), "{text}");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_routes_are_for_platform_admins_and_validate_the_body() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let uri = format!("/admin/organizations/{}/metadata", f.org_id);

    // The organization's own owner is not a platform admin.
    let res = f
        .call(
            Method::PUT,
            &uri,
            &f.owner,
            Some(json!({"public_metadata": {"a": 1}})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = f
        .call(
            Method::GET,
            &format!("/admin/organizations/{}", f.org_id),
            &f.owner,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = crate::test_support::request(
        &f.app,
        Method::GET,
        &format!("/admin/organizations/{}", f.org_id),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    let big = "x".repeat(17 * 1024);
    for bad in [
        json!({}),
        json!({"public_metadata": [1, 2]}),
        json!({"private_metadata": "text"}),
        json!({"public_metadata": {"big": big}}),
    ] {
        let res = f.call(Method::PUT, &uri, &admin, Some(bad)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let res = f
        .call(
            Method::PUT,
            &format!("/admin/organizations/{}/metadata", Uuid::new_v4()),
            &admin,
            Some(json!({"public_metadata": {}})),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_list_searches_filters_and_sorts() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let tag = Uuid::new_v4().simple().to_string();
    let store = f.state.storage.organizations();
    for (name, kind) in [
        ("Zeta", lullaby_common::OrganizationKind::Team),
        ("Alpha", lullaby_common::OrganizationKind::Organization),
    ] {
        let mut org = Organization::new(
            format!("{name} {tag}"),
            format!("{}-{tag}", name.to_lowercase()),
            f.owner.user.id,
        );
        org.kind = kind;
        store.create_organization(&org).await.unwrap();
        f.orgs.push(org.id);
    }
    let list = |query: String| {
        let (app, token) = (f.app.clone(), admin.token.clone());
        async move {
            let res = authed(
                &app,
                Method::GET,
                &format!("/admin/organizations?{query}"),
                &token,
                None,
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            res.json()
        }
    };
    let body = list(format!("q={tag}&sort=name")).await;
    let names: Vec<&str> = body["organizations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec![format!("Alpha {tag}"), format!("Zeta {tag}")]);
    assert_eq!(body["total"], 2);
    let body = list(format!("q={tag}&kind=team")).await;
    assert_eq!(body["total"], 1);
    assert_eq!(body["organizations"][0]["name"], format!("Zeta {tag}"));
    for bad in ["kind=spaceship", "sort=chaos"] {
        let res = authed(
            &f.app,
            Method::GET,
            &format!("/admin/organizations?{bad}"),
            &admin.token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_platform_admins_see_full_contacts_in_the_member_list() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let member = f.member().await;

    let res = f.call(Method::GET, &f.uri("/members"), &admin, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let row = res
        .json()
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user_id"] == member.user.id.to_string())
        .unwrap()
        .clone();
    assert_eq!(row["email"], member.user.email);
    assert!(row["email_masked"].is_string());

    // The organization's own owner still gets only the masked form.
    let res = f
        .call(Method::GET, &f.uri("/members"), &f.owner, None)
        .await;
    let raw = res.text();
    assert!(!raw.contains(&member.user.email), "{raw}");
    f.cleanup().await;
}

/// An org owner (no platform power) adding by `user_id` gets the same `202 {"result":"invited"}`
/// whatever the id names, and nobody is added directly. A real account with an email gets an
/// invitation that shows the account id, never its address.
#[tokio::test(flavor = "multi_thread")]
async fn adding_by_user_id_without_platform_power_invites_and_reveals_nothing() {
    db_only!();
    let mut f = Fixture::new().await;
    let existing = f.user(UserRole::User).await;
    let add = |id: Uuid| json!({"user_id": id, "roles": ["member"]});

    let known = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(add(existing.user.id)),
        )
        .await;
    let missing = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(add(Uuid::new_v4())),
        )
        .await;
    for res in [&known, &missing] {
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
        assert_eq!(res.json(), json!({"result": "invited"}));
    }
    // A second try for the same account is still the same answer (the invitation is pending).
    let again = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(add(existing.user.id)),
        )
        .await;
    assert_eq!(again.status, StatusCode::ACCEPTED, "{}", again.text());
    assert_eq!(again.json(), json!({"result": "invited"}));

    // Not added behind the account's back; invited instead, and the listing shows the id only.
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org_id, existing.user.id)
        .await
        .unwrap()
        .is_none());
    let list = f
        .call(Method::GET, &f.uri("/invitations"), &f.owner, None)
        .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text());
    let text = list.text();
    assert!(
        !text.contains(&existing.user.email),
        "the address leaked: {text}"
    );
    let shown: Vec<Value> = list
        .json()
        .as_array()
        .cloned()
        .or_else(|| list.json()["invitations"].as_array().cloned())
        .unwrap_or_default();
    assert_eq!(
        shown.len(),
        1,
        "one invitation, for the real account: {text}"
    );
    assert_eq!(shown[0]["identifier"], existing.user.id.to_string());

    // `owner` is refused on this path too.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &f.owner,
            Some(json!({"user_id": existing.user.id, "role": "owner"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    f.cleanup().await;
}

/// A platform admin adding an account directly cannot make it the owner.
#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_cannot_add_an_owner() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = f.user(UserRole::Admin).await;
    let target = f.user(UserRole::User).await;
    for body in [
        json!({"user_id": target.user.id, "role": "owner"}),
        json!({"email": target.user.email, "role": "owner"}),
    ] {
        let res = f
            .call(Method::POST, &f.uri("/members"), &admin, Some(body.clone()))
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
        assert!(res.text().contains("transfer-ownership"), "{}", res.text());
    }
    // As a plain member it works, directly.
    let res = f
        .call(
            Method::POST,
            &f.uri("/members"),
            &admin,
            Some(json!({"user_id": target.user.id})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

/// Ownership is `organizations.owner_id`. A member holding the `owner` member role (set straight
/// in the store, as an old add could leave it) can neither archive the organization nor change
/// roles; the real owner can change roles; nobody is given the `owner` role by a role change.
#[tokio::test(flavor = "multi_thread")]
async fn ownership_checks_read_owner_id_not_the_member_role() {
    db_only!();
    let mut f = Fixture::new().await;
    let pseudo = f.user(UserRole::User).await;
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            f.org_id,
            pseudo.user.id,
            lullaby_common::MemberRole::Owner,
        ))
        .await
        .unwrap();
    let plain = f.member().await;

    let role_uri = f.uri(&format!("/members/{}", plain.user.id));
    let res = f
        .call(Method::PUT, &role_uri, &pseudo, Some(json!("admin")))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = f
        .call(
            Method::DELETE,
            &format!("/organizations/{}", f.org_id),
            &pseudo,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

    let res = f
        .call(Method::PUT, &role_uri, &f.owner, Some(json!("admin")))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .call(Method::PUT, &role_uri, &f.owner, Some(json!("owner")))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(res.text().contains("transfer-ownership"));

    // The organization is still there and still the owner's.
    let org = f
        .state
        .storage
        .organizations()
        .get_organization(f.org_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.owner_id, f.owner.user.id);
    assert_eq!(org.status, lullaby_common::OrganizationStatus::Active);
    f.cleanup().await;
}

/// A member made an org Admin (admin template role, which manages members) through the store.
async fn org_admin(f: &mut Fixture) -> Who {
    let w = f.user(UserRole::User).await;
    let store = f.state.storage.organizations();
    store
        .add_member(&OrganizationMember::new(
            f.org_id,
            w.user.id,
            lullaby_common::MemberRole::Admin,
        ))
        .await
        .unwrap();
    let ids: Vec<Uuid> = store
        .resolve_role_names(f.org_id, &["admin".to_string()])
        .await
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    store
        .set_member_roles(f.org_id, w.user.id, &ids, None)
        .await
        .unwrap();
    w
}

/// A co-owner: an owner seat (legacy role and template role) that is not `owner_id`.
async fn co_owner(f: &mut Fixture) -> Who {
    let w = f.user(UserRole::User).await;
    let store = f.state.storage.organizations();
    store
        .add_member(&OrganizationMember::new(
            f.org_id,
            w.user.id,
            lullaby_common::MemberRole::Owner,
        ))
        .await
        .unwrap();
    let ids: Vec<Uuid> = store
        .resolve_role_names(f.org_id, &["owner".to_string()])
        .await
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    store
        .set_member_roles(f.org_id, w.user.id, &ids, None)
        .await
        .unwrap();
    w
}

/// The owner seat is never handed out by an invitation, a bulk invitation, a resend or a role
/// change, whoever asks; ownership moves only with transfer-ownership.
#[tokio::test(flavor = "multi_thread")]
async fn no_invitation_or_role_change_hands_out_the_owner_seat() {
    db_only!();
    let mut f = Fixture::new().await;
    let member = f.member().await;
    let owner_uri = f.uri("/invitations");
    let res = f
        .call(
            Method::POST,
            &owner_uri,
            &f.owner,
            Some(
                json!({"identifier": "seat@example.invalid", "kind": "email", "roles": ["owner"]}),
            ),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(res.text().contains("transfer-ownership"), "{}", res.text());
    let res = f
        .call(
            Method::POST,
            &f.uri("/invitations/bulk"),
            &f.owner,
            Some(json!({"identifiers": ["seat2@example.invalid"], "roles": ["owner"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // An owner-seat invitation made before the rule is not sent again.
    let store = f.state.storage.organizations();
    let owner_ids: Vec<Uuid> = store
        .resolve_role_names(f.org_id, &["owner".to_string()])
        .await
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    let created = store
        .create_invitation(&lullaby_storage::organizations::NewInvitation {
            organization_id: f.org_id,
            inviter_id: f.owner.user.id,
            identifier: "old-seat@example.invalid".into(),
            kind: lullaby_common::InviteeKind::Email,
            role_ids: owner_ids,
            ttl: Duration::days(1),
            invitee_user_id: None,
        })
        .await
        .unwrap();
    let lullaby_storage::organizations::InvitationCreate::Created(created) = created else {
        panic!("invitation not created");
    };
    let res = f
        .call(
            Method::POST,
            &f.uri(&format!("/invitations/{}/resend", created.invitation.id)),
            &f.owner,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // Granting the owner template role to a member is refused.
    let res = f
        .call(
            Method::PUT,
            &f.uri(&format!("/members/{}/roles", member.user.id)),
            &f.owner,
            Some(json!({"role_names": ["owner"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    f.cleanup().await;
}

/// An org Admin cannot remove, demote or change the roles of a co-owner; the owner can.
#[tokio::test(flavor = "multi_thread")]
async fn an_org_admin_cannot_touch_a_co_owner_but_the_owner_can() {
    db_only!();
    let mut f = Fixture::new().await;
    let admin = org_admin(&mut f).await;
    let co = co_owner(&mut f).await;
    let member_uri = f.uri(&format!("/members/{}", co.user.id));
    let roles_uri = f.uri(&format!("/members/{}/roles", co.user.id));

    let res = f.call(Method::DELETE, &member_uri, &admin, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "remove: {}", res.text());
    let res = f
        .call(
            Method::PUT,
            &roles_uri,
            &admin,
            Some(json!({"role_names": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "roles: {}", res.text());
    let res = f
        .call(Method::PUT, &member_uri, &admin, Some(json!("member")))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "demote: {}", res.text());
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org_id, co.user.id)
        .await
        .unwrap()
        .is_some());

    // The owner demotes the co-owner's roles, then removes them.
    let res = f
        .call(
            Method::PUT,
            &roles_uri,
            &f.owner,
            Some(json!({"role_names": ["member"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f.call(Method::DELETE, &member_uri, &f.owner, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    f.cleanup().await;
}

/// A platform admin touching a co-owner needs a `console_org_owner_change` proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_needs_a_proof_to_remove_a_co_owner() {
    db_only!();
    let state =
        crate::test_support::test_state_with(|c| c.security.console_step_up_required = true).await;
    let mut f = Fixture::new_with(state).await;
    let co = co_owner(&mut f).await;
    let admin = make_admin_with_session(&f.state).await;
    f.users.push(admin.0.id);
    let member_uri = f.uri(&format!("/members/{}", co.user.id));
    let res = authed(&f.app, Method::DELETE, &member_uri, &admin.1, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({
            "error": "step_up_required",
            "message": crate::handlers::console_guard::STEP_UP_MESSAGE,
        })
    );

    let proof = format!("spt_{}", Uuid::new_v4());
    f.state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &lullaby_core::JwtService::hash_refresh_token(&proof),
            admin.0.id,
            admin.2,
            "console_org_owner_change",
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    let req = axum::http::Request::builder()
        .method(Method::DELETE)
        .uri(&member_uri)
        .header("authorization", format!("Bearer {}", admin.1))
        .header("x-lullaby-step-up", proof)
        .body(axum::body::Body::empty())
        .unwrap();
    let res = crate::test_support::send(&f.app, req).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    f.cleanup().await;
}

/// A platform admin (console role Admin) with a session-bound token: (user, token, session).
async fn make_admin_with_session(state: &AppState) -> (User, String, Uuid) {
    let user = crate::middleware::suspension_tests::make_user(
        state,
        lullaby_common::UserStatus::Active,
        UserRole::Admin,
    )
    .await;
    let (token, session) = crate::middleware::suspension_tests::session_token(state, &user).await;
    (user, token, session)
}
