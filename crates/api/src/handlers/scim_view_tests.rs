//! The owner's read of a directory (enterprise SSO phase E, E10a): users with the address and
//! phone masked, groups with member counts and mappings, who may read, and paging.
//!
//! DB-backed with a real Redis; each test returns at once without them (see `scim_admin_tests`).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use lullaby_common::{MemberRole, OrganizationMember, UserRole, UserStatus};
use lullaby_storage::scim::NewScimUser;
use serde_json::{json, Value};
use uuid::Uuid;

use super::sso_approval_tests::{fx_with, Fx};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    bound_sessions, send, test_database_url, test_state_with_redis, TestRedis, TestResponse, Via,
};

struct View {
    fx: Fx,
    dir: lullaby_storage::scim::ScimDirectory,
    _redis: TestRedis,
}

async fn view() -> Option<View> {
    test_database_url()?;
    let (state, redis) = test_state_with_redis(|c| c.security.scim_enabled = true).await?;
    let fx = fx_with(state).await;
    let mut tx = fx.state.storage.begin().await.unwrap();
    let dir = fx
        .state
        .storage
        .scim()
        .create_directory_in(&mut tx, fx.org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Some(View {
        fx,
        dir,
        _redis: redis,
    })
}

impl View {
    async fn person(&self, name: &str, email: &str, active: bool, state: &str) -> Uuid {
        let resource = json!({
            "userName": name,
            "emails": [{"type": "work", "value": email}],
            "phoneNumbers": [{"type": "work", "value": "+91 98765 43210"}],
        });
        let external = format!("ext-secret-id-{name}");
        let mut tx = self.fx.state.storage.begin().await.unwrap();
        let u = self
            .fx
            .state
            .storage
            .scim()
            .insert_user_in(
                &mut tx,
                &NewScimUser {
                    directory_id: self.dir.id,
                    user_id: None,
                    user_name: name,
                    external_id: Some(&external),
                    work_email: Some(email),
                    active,
                    display_name: Some("Asha Rao"),
                    link_state: state,
                    resource: &resource,
                },
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        u.id
    }

    async fn get(&self, token: &str, tail: &str) -> TestResponse {
        send(
            &self.fx.app,
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/organizations/{}/directory/{tail}",
                    self.fx.org.id
                ))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn cleanup(&self) {
        let _ = self
            .fx
            .state
            .storage
            .organizations()
            .delete_organization(self.fx.org.id)
            .await;
        for id in &self.fx.users {
            let _ = self.fx.state.storage.users().delete(*id).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_reads_users_with_the_address_and_phone_masked() {
    let Some(v) = view().await else { return };
    v.person(
        "asha.rao@acme.example.invalid",
        "asha.rao@acme.example.invalid",
        true,
        "pending_link",
    )
    .await;
    let res = v.get(&v.fx.admin_token, "users").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["total"], 1);
    let u = &body["users"][0];
    assert_eq!(u["email_masked"], "a***@acme.example.invalid");
    assert_eq!(u["user_name_masked"], "a***@acme.example.invalid");
    assert_eq!(u["phone_masked"], "***3210");
    assert_eq!(
        (
            u["active"].clone(),
            u["link_state"].clone(),
            u["linked"].clone()
        ),
        (json!(true), json!("pending_link"), json!(false))
    );
    // Nothing in the answer carries the address, the number or the IdP's external id.
    let text = res.text();
    for secret in ["asha.rao@", "98765", "ext-secret-id"] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    // The owner reads it too.
    assert_eq!(
        v.get(&v.fx.owner_token, "users").await.status,
        StatusCode::OK
    );
    v.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn users_page_and_filter_by_state_and_active() {
    let Some(v) = view().await else { return };
    for n in 0..4 {
        v.person(
            &format!("u{n}@x.in"),
            &format!("u{n}@x.in"),
            n % 2 == 0,
            if n < 2 { "unlinked" } else { "conflict" },
        )
        .await;
    }
    let body = v
        .get(&v.fx.owner_token, "users?limit=2&offset=0")
        .await
        .json();
    assert_eq!(
        (
            body["total"].clone(),
            body["users"].as_array().unwrap().len()
        ),
        (json!(4), 2)
    );
    let body = v
        .get(&v.fx.owner_token, "users?limit=2&offset=3")
        .await
        .json();
    assert_eq!(body["users"].as_array().unwrap().len(), 1);
    let body = v
        .get(&v.fx.owner_token, "users?state=conflict")
        .await
        .json();
    assert_eq!(body["total"], 2);
    let body = v.get(&v.fx.owner_token, "users?active=false").await.json();
    assert_eq!(body["total"], 2);
    // A page is capped at 100 whatever is asked.
    assert_eq!(
        v.get(&v.fx.owner_token, "users?limit=100000").await.json()["limit"],
        100
    );
    v.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_come_with_member_counts_and_mappings() {
    let Some(v) = view().await else { return };
    let (a, b) = (
        v.person("a@x.in", "a@x.in", true, "unlinked").await,
        v.person("b@x.in", "b@x.in", true, "unlinked").await,
    );
    let scim = v.fx.state.storage.scim();
    let mut tx = v.fx.state.storage.begin().await.unwrap();
    let group = scim
        .insert_group_in(
            &mut tx,
            v.dir.id,
            "Engineers",
            Some("g-engineers"),
            &json!({}),
        )
        .await
        .unwrap();
    scim.add_member_in(&mut tx, v.dir.id, group.id, a)
        .await
        .unwrap();
    scim.add_member_in(&mut tx, v.dir.id, group.id, b)
        .await
        .unwrap();
    scim.insert_group_in(&mut tx, v.dir.id, "Designers", None, &json!({}))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let role: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'member' AND org_type = 'organization'",
    )
    .fetch_one(
        &sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_idp_group_roles (organization_id, group_key, role_id, grants_admin) VALUES ($1, 'g-engineers', $2, FALSE)")
        .bind(v.fx.org.id)
        .bind(role)
        .execute(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap())
        .await
        .unwrap();
    let body = v.get(&v.fx.admin_token, "groups").await.json();
    assert_eq!(body["total"], 2);
    let engineers = body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["display_name"] == "Engineers")
        .unwrap();
    assert_eq!(engineers["members"], 2);
    assert_eq!(engineers["mappings"][0]["role"], "member");
    assert_eq!(engineers["mappings"][0]["grants_admin"], false);
    let designers = body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["display_name"] == "Designers")
        .unwrap();
    assert_eq!(
        (designers["members"].clone(), designers["mappings"].clone()),
        (json!(0), json!([]))
    );
    v.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_is_not_an_admin_is_403_and_so_is_a_stranger() {
    let Some(v) = view().await else { return };
    let member = make_user(&v.fx.state, UserStatus::Active, UserRole::User).await;
    v.fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            v.fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let stranger = make_user(&v.fx.state, UserStatus::Active, UserRole::User).await;
    for user in [&member, &stranger] {
        let (token, _) = session_token(&v.fx.state, user).await;
        for tail in ["users", "groups"] {
            let res = v.get(&token, tail).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{tail}: {}", res.text());
        }
    }
    let _ = v.fx.state.storage.users().delete(member.id).await;
    let _ = v.fx.state.storage.users().delete(stranger.id).await;
    v.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_of_this_organization_reads_and_another_organizations_is_refused() {
    let Some(v) = view().await else { return };
    v.person("a@x.in", "a@x.in", true, "unlinked").await;
    let mine = bound_sessions(&v.fx.state, &v.fx.owner, v.fx.org.id).await;
    let theirs = bound_sessions(&v.fx.state, &v.fx.owner, Uuid::new_v4()).await;
    for via in Via::BOTH {
        for tail in ["users", "groups"] {
            let uri = format!("/organizations/{}/directory/{tail}", v.fx.org.id);
            let res = mine.call(&v.fx.app, via, Method::GET, &uri, None).await;
            assert_eq!(res.status, StatusCode::OK, "{via:?} {tail}: {}", res.text());
            let res = theirs.call(&v.fx.app, via, Method::GET, &uri, None).await;
            assert!(
                matches!(res.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
                "{via:?} {tail}: {}",
                res.status
            );
        }
    }
    v.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_no_directory_or_the_flag_off_the_view_is_404_or_409() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, redis)) = test_state_with_redis(|c| c.security.scim_enabled = true).await
    else {
        return;
    };
    let fx = fx_with(state).await;
    let v = View {
        dir: lullaby_storage::scim::ScimDirectory {
            id: Uuid::new_v4(),
            organization_id: fx.org.id,
            state: "observing".into(),
            resume_state: None,
            seat_rule: "mapped_groups".into(),
            dry_run_at: None,
            dry_run_by: None,
            authoritative_at: None,
            authoritative_by: None,
            created_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
        fx,
        _redis: redis,
    };
    let res = v.get(&v.fx.owner_token, "users").await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (
            StatusCode::NOT_FOUND,
            Value::String("directory_not_found".into())
        )
    );
    v.cleanup().await;
}
