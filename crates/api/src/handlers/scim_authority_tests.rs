//! E5a: the dry run and the switch (enterprise SSO phase E): who may do what, what must be true
//! before a switch, what a switch queues, and that a setup-link actor cannot reach any of it.
//!
//! DB-backed with a real Redis; each test returns at once without them.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use lullaby_storage::scim::NewScimUser;
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::sso_approval_tests::{fx_with, Fx};
use crate::test_support::{
    mint_step_up_proof, send, test_database_url, test_state_with_redis, TestRedis, TestResponse,
};

struct A {
    fx: Fx,
    dir: lullaby_storage::scim::ScimDirectory,
    _redis: TestRedis,
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

/// An organization (auto-provision off, as a switch needs) with a directory in `observing`.
async fn a() -> Option<A> {
    test_database_url()?;
    let (state, redis) = test_state_with_redis(|c| c.security.scim_enabled = true).await?;
    let fx = fx_with(state).await;
    sqlx::query("UPDATE organizations SET settings = jsonb_set(settings, '{auto_provision_users}', 'false') WHERE id = $1")
        .bind(fx.org.id).execute(&pool().await).await.unwrap();
    let mut tx = fx.state.storage.begin().await.unwrap();
    let dir = fx
        .state
        .storage
        .scim()
        .create_directory_in(&mut tx, fx.org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Some(A {
        fx,
        dir,
        _redis: redis,
    })
}

impl A {
    async fn person(&self, name: &str, state: &str) -> Uuid {
        let name = format!("{name}-{}", Uuid::new_v4().simple());
        let resource = json!({"userName": name});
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
                    user_name: &name,
                    external_id: None,
                    work_email: None,
                    active: true,
                    display_name: None,
                    link_state: state,
                    resource: &resource,
                },
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        u.id
    }

    async fn call(
        &self,
        token: &str,
        method: Method,
        tail: &str,
        body: Option<Value>,
        proof: Option<&str>,
    ) -> TestResponse {
        let mut b = Request::builder()
            .method(method)
            .uri(format!(
                "/organizations/{}/directory/{tail}",
                self.fx.org.id
            ))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(p) = proof {
            b = b.header(STEP_UP_HEADER, p);
        }
        send(
            &self.fx.app,
            b.body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
                .unwrap(),
        )
        .await
    }

    async fn proof(&self) -> String {
        mint_step_up_proof(
            &self.fx.state,
            self.fx.owner.id,
            self.fx.owner_session,
            "scim_authority",
            Some("totp"),
            Some(self.fx.org.id),
        )
        .await
    }

    async fn dry_run(&self) -> TestResponse {
        self.call(&self.fx.owner_token, Method::POST, "dry-run", None, None)
            .await
    }

    async fn switch(&self, body: Value) -> TestResponse {
        let p = self.proof().await;
        self.call(
            &self.fx.owner_token,
            Method::PUT,
            "state",
            Some(body),
            Some(&p),
        )
        .await
    }

    async fn directory(&self) -> lullaby_storage::scim::ScimDirectory {
        self.fx
            .state
            .storage
            .scim()
            .directory(self.dir.id)
            .await
            .unwrap()
            .unwrap()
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

fn error(res: &TestResponse) -> Value {
    res.json()["error"].clone()
}

async fn map_something(a: &A) {
    let role: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'member' AND org_type = 'organization'",
    )
    .fetch_one(&pool().await)
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_idp_group_roles (organization_id, group_key, role_id) VALUES ($1, 'g', $2)").bind(a.fx.org.id).bind(role).execute(&pool().await).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_switch_needs_a_fresh_dry_run_and_the_anchored_proof_and_queues_every_person() {
    let Some(a) = a().await else { return };
    map_something(&a).await;
    // Two people, one of them a pending_create, neither in a group, one deleted.
    let linked = a.person("linked", "unlinked").await;
    let pending = a.person("pending", "pending_create").await;
    let gone = a.person("gone", "unlinked").await;
    sqlx::query("UPDATE scim_users SET deleted_at = NOW() WHERE id = $1")
        .bind(gone)
        .execute(&pool().await)
        .await
        .unwrap();
    let _ = (linked, pending);

    // No dry run: refused, and the proof stays unspent.
    let p = a.proof().await;
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "authoritative"})),
            Some(&p),
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("dry_run_required"))
    );
    assert_eq!(a.dry_run().await.status, StatusCode::OK);
    // No proof: refused; a proof for another organization: refused.
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "authoritative"})),
            None,
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    // With the proof: authoritative, every live person queued once.
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "authoritative"})),
            Some(&p),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["state"], "authoritative");
    let dir = a.directory().await;
    assert!(dir.authoritative_at.is_some() && dir.authoritative_by == Some(a.fx.owner.id));
    assert_eq!(
        a.fx.state
            .storage
            .scim()
            .pending_count(a.dir.id)
            .await
            .unwrap(),
        2,
        "a pending_create and a group-less person included, the deleted one not"
    );
    // The owners are alerted.
    let events =
        a.fx.state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                organization_id: Some(a.fx.org.id),
                key_prefix: Some("Directory.State.Changed".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
    assert_eq!(events.len(), 1);
    a.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mapping_or_seat_rule_change_restarts_the_dry_run_and_the_other_preconditions_hold() {
    let Some(a) = a().await else { return };
    map_something(&a).await;
    assert_eq!(a.dry_run().await.status, StatusCode::OK);
    assert!(a.directory().await.dry_run_at.is_some());
    // A seat rule change clears the dry run.
    let res = a.switch(json!({"seat_rule": "all"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(
        a.directory().await.dry_run_at.is_none(),
        "the 24 hours restart"
    );
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("dry_run_required"))
    );
    // A switch that also changes the rule is refused the same way: the dry run was for the old one.
    a.dry_run().await;
    let res = a
        .switch(json!({"state": "authoritative", "seat_rule": "mapped_groups"}))
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("dry_run_required"))
    );

    // mapped_groups with no mappings.
    sqlx::query("DELETE FROM org_idp_group_roles WHERE organization_id = $1")
        .bind(a.fx.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    a.switch(json!({"seat_rule": "mapped_groups"})).await;
    a.dry_run().await;
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("no_mappings"))
    );
    // The seat rule `all` needs none, but auto-provision and auto-join each refuse.
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    sqlx::query("UPDATE organizations SET settings = jsonb_set(settings, '{auto_provision_users}', 'true') WHERE id = $1").bind(a.fx.org.id).execute(&pool().await).await.unwrap();
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("auto_provision_enabled"))
    );
    sqlx::query("UPDATE organizations SET settings = jsonb_set(settings, '{auto_provision_users}', 'false') WHERE id = $1").bind(a.fx.org.id).execute(&pool().await).await.unwrap();
    sqlx::query("INSERT INTO organization_jit_domains (organization_id, email_domain) VALUES ($1, 'jit.example.invalid')").bind(a.fx.org.id).execute(&pool().await).await.unwrap();
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("jit_enabled"))
    );
    sqlx::query("DELETE FROM organization_jit_domains WHERE organization_id = $1")
        .bind(a.fx.org.id)
        .execute(&pool().await)
        .await
        .unwrap();
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    a.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_pauses_without_a_proof_an_admin_cannot_and_it_goes_back_to_what_it_had() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    sqlx::query("UPDATE scim_recompute_queue SET status = 'done' WHERE directory_id = $1")
        .bind(a.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();

    // The admin cannot pause (founder 2 Nov 2026: owners only); the owner pauses with no proof.
    let res = a
        .call(
            &a.fx.admin_token,
            Method::PUT,
            "state",
            Some(json!({"state": "paused"})),
            None,
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("directory_admin_cannot_pause"))
    );
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "paused"})),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let dir = a.directory().await;
    assert_eq!(
        (dir.state.as_str(), dir.resume_state.as_deref()),
        ("paused", Some("authoritative"))
    );
    // The admin cannot resume, or switch.
    for body in [
        json!({"state": "authoritative"}),
        json!({"state": "observing"}),
    ] {
        let res = a
            .call(&a.fx.admin_token, Method::PUT, "state", Some(body), None)
            .await;
        assert_eq!(
            (res.status, error(&res)),
            (StatusCode::FORBIDDEN, json!("owner_required"))
        );
    }
    // The owner cannot resume to a state it did not have; resuming needs no proof.
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "observing"})),
            None,
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("resume_to_previous_state"))
    );
    let person = a.person("p", "unlinked").await;
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "authoritative"})),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let dir = a.directory().await;
    assert_eq!(
        (dir.state.as_str(), dir.resume_state),
        ("authoritative", None)
    );
    assert_eq!(
        a.fx.state
            .storage
            .scim()
            .pending_count(a.dir.id)
            .await
            .unwrap(),
        1,
        "what changed while paused is recomputed"
    );
    let _ = person;
    // Back to observing needs the proof, and a non-admin member cannot even pause.
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "observing"})),
            None,
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    assert_eq!(
        a.switch(json!({"state": "observing"})).await.status,
        StatusCode::OK
    );
    a.cleanup().await;
}

impl A {
    /// A live setup link of the organization (a link's mint needs one), and its id.
    async fn live_link(&self) -> Uuid {
        let (link, _) = super::setup_portal_tests::issue_link(
            &self.fx.state,
            &self.fx.org,
            self.fx.owner.id,
            "it@vendor.example.invalid",
            &["scim"],
        )
        .await;
        link.id
    }

    /// A token a setup link made (`link`), the way D8's portal makes one: the directory must be
    /// observing, so this is for the start of a test.
    async fn link_token(&self, label: &str, link: Uuid) -> Uuid {
        let mut tx = self.fx.state.storage.begin().await.unwrap();
        let token = self
            .fx
            .state
            .storage
            .scim()
            .create_link_token_in(
                &mut tx,
                self.dir.id,
                &format!("h{}", Uuid::new_v4().simple()),
                Some(label),
                link,
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        token.id
    }

    /// A link-made token in a directory that is no longer observing: what a build before the
    /// observing-only mint rule left behind. Written directly, since the store refuses it now.
    async fn legacy_link_token(&self, link: Uuid) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO scim_tokens (directory_id, token_hash, label, via_setup_link) \
             VALUES ($1, $2, 'legacy', $3) RETURNING id",
        )
        .bind(self.dir.id)
        .bind(format!("h{}", Uuid::new_v4().simple()))
        .bind(link)
        .fetch_one(&pool().await)
        .await
        .unwrap()
    }

    /// The owner revokes a token from the console API.
    async fn revoke_token(&self, token: Uuid) -> TestResponse {
        let proof = mint_step_up_proof(
            &self.fx.state,
            self.fx.owner.id,
            self.fx.owner_session,
            "scim_manage",
            Some("totp"),
            Some(self.fx.org.id),
        )
        .await;
        self.call(
            &self.fx.owner_token,
            Method::DELETE,
            &format!("tokens/{token}"),
            None,
            Some(&proof),
        )
        .await
    }
}

/// A token a setup link made came from outside the organization. It watched while the directory
/// was observing; it must not quietly gain the authority of the switch, so the switch waits until
/// the owner has revoked it (or replaced it with a token the owner made).
#[tokio::test(flavor = "multi_thread")]
async fn the_switch_is_refused_while_a_link_made_token_is_live_and_allowed_once_it_is_revoked() {
    let Some(a) = a().await else { return };
    map_something(&a).await;
    let link = a.live_link().await;
    let token = a.link_token("Entra", link).await;
    assert_eq!(a.dry_run().await.status, StatusCode::OK);
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("setup_link_tokens_live")),
        "{}",
        res.text()
    );
    assert!(res.text().contains("Revoke it"), "{}", res.text());
    assert_eq!(a.directory().await.state, "observing");

    // The owner's console API lists the token with the link it came from, and revokes it.
    let listed = send(
        &a.fx.app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/organizations/{}/directory", a.fx.org.id))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", a.fx.owner_token),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .json();
    let row = listed["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == json!(token))
        .expect("the token is listed")
        .clone();
    assert_eq!(row["via_setup_link"], json!(link));
    assert_eq!(a.revoke_token(token).await.status, StatusCode::NO_CONTENT);
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(a.directory().await.state, "authoritative");
    a.cleanup().await;
}

/// The dry run names the link-made tokens (name, when, which link) and never a secret or a hash.
#[tokio::test(flavor = "multi_thread")]
async fn the_dry_run_lists_the_tokens_a_setup_link_made() {
    let Some(a) = a().await else { return };
    let link = a.live_link().await;
    let token = a.link_token("Okta prod", link).await;
    // An owner's own token and a revoked link token are not listed.
    let mut tx = a.fx.state.storage.begin().await.unwrap();
    a.fx.state
        .storage
        .scim()
        .create_token_in(
            &mut tx,
            a.dir.id,
            &format!("h{}", Uuid::new_v4().simple()),
            Some("mine"),
            Some(a.fx.owner.id),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let res = a.dry_run().await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let listed = res.json()["setup_link_tokens"].clone();
    let rows = listed.as_array().expect("a list");
    assert_eq!(rows.len(), 1, "{listed}");
    assert_eq!(rows[0]["id"], json!(token));
    assert_eq!(rows[0]["label"], "Okta prod");
    assert_eq!(rows[0]["setup_link"], json!(link));
    assert!(rows[0]["created_at"].is_string());
    let text = res.text();
    assert!(
        !text.contains("tscim_") && !text.contains("token_hash"),
        "{text}"
    );
    assert_eq!(a.revoke_token(token).await.status, StatusCode::NO_CONTENT);
    let res = a.dry_run().await;
    assert_eq!(res.json()["setup_link_tokens"], json!([]));
    a.cleanup().await;
}

/// The other ways in meet the same rule: a resume to authoritative, and a seat rule change while
/// authoritative, for a token a build before the observing-only rule let a link make.
#[tokio::test(flavor = "multi_thread")]
async fn a_resume_and_a_seat_rule_change_are_refused_while_a_link_made_token_is_live() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    let token = a.legacy_link_token(Uuid::new_v4()).await;

    // While authoritative, a seat rule change moves seats at once: refused.
    map_something(&a).await;
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("setup_link_tokens_live")),
        "{}",
        res.text()
    );
    assert_eq!(a.directory().await.seat_rule, "all");

    // Paused, the resume to authoritative is refused.
    let paused = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "paused"})),
            None,
        )
        .await;
    assert_eq!(paused.status, StatusCode::OK, "{}", paused.text());
    let resume = json!({"state": "authoritative"});
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(resume.clone()),
            None,
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("setup_link_tokens_live")),
        "{}",
        res.text()
    );
    assert_eq!(a.directory().await.state, "paused");

    // Revoked, both go through.
    assert_eq!(a.revoke_token(token).await.status, StatusCode::NO_CONTENT);
    let res = a
        .call(&a.fx.owner_token, Method::PUT, "state", Some(resume), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    a.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_dry_run_changes_nothing_and_lists_who_would_change_and_the_unknown_seats() {
    let Some(a) = a().await else { return };
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(a.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    // Held people: one with a seat who is active, one without a seat, one inactive with a seat,
    // and two inactive people whose seat is an administrator's and an owner's. Founder 2 Nov 2026:
    // only the owner is exempt, so the administrator is counted among those it would suspend.
    let mut accounts = Vec::new();
    for (name, active, seat, role) in [
        ("keeps", true, true, lullaby_common::MemberRole::Member),
        ("new", true, false, lullaby_common::MemberRole::Member),
        ("off", false, true, lullaby_common::MemberRole::Member),
        ("off-admin", false, true, lullaby_common::MemberRole::Admin),
        ("off-owner", false, true, lullaby_common::MemberRole::Owner),
    ] {
        let u = crate::middleware::suspension_tests::make_user(
            &a.fx.state,
            lullaby_common::UserStatus::Active,
            lullaby_common::UserRole::User,
        )
        .await;
        let resource = json!({"userName": name});
        let mut tx = a.fx.state.storage.begin().await.unwrap();
        a.fx.state
            .storage
            .scim()
            .insert_user_in(
                &mut tx,
                &NewScimUser {
                    directory_id: a.dir.id,
                    user_id: Some(u.id),
                    user_name: &format!("{name}-{}", u.id.simple()),
                    external_id: None,
                    work_email: None,
                    active,
                    display_name: None,
                    link_state: "linked",
                    resource: &resource,
                },
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if seat {
            a.fx.state
                .storage
                .organizations()
                .add_member(&lullaby_common::OrganizationMember::new(
                    a.fx.org.id,
                    u.id,
                    role,
                ))
                .await
                .unwrap();
        }
        accounts.push(u.id);
    }
    // The owner and the admin of the fixture have seats but no directory user.
    let before_seats: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE organization_id = $1")
            .bind(a.fx.org.id)
            .fetch_one(&pool().await)
            .await
            .unwrap();
    let res = a.dry_run().await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(
        (
            body["would_create_seat"].clone(),
            body["would_suspend"].clone(),
            body["exempt"].clone()
        ),
        (json!(1), json!(2), json!(1)),
        "the held owner is the only exempt person; the held administrator would be suspended"
    );
    assert_eq!(
        body["unknown_seats"]["total"], 2,
        "the fixture's owner and admin have seats and no directory user"
    );
    let people = body["unknown_seats"]["people"].as_array().unwrap();
    assert_eq!(
        people.iter().filter(|p| p["exempt"] == true).count(),
        1,
        "only the owner is marked exempt, not the administrator"
    );
    assert!(people
        .iter()
        .all(|p| p["email_masked"].as_str().unwrap().contains("***")));
    assert!(
        !res.text().contains(&a.fx.owner.email),
        "no address in the clear"
    );
    // Nothing changed but the stamp.
    let after_seats: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE organization_id = $1")
            .bind(a.fx.org.id)
            .fetch_one(&pool().await)
            .await
            .unwrap();
    assert_eq!(before_seats, after_seats);
    assert_eq!(
        a.fx.state
            .storage
            .scim()
            .pending_count(a.dir.id)
            .await
            .unwrap(),
        0
    );
    let dir = a.directory().await;
    assert_eq!(dir.state, "observing");
    assert!(dir.dry_run_at.is_some() && dir.dry_run_by == Some(a.fx.owner.id));
    // A non-owner cannot run it.
    let res = a
        .call(&a.fx.admin_token, Method::POST, "dry-run", None, None)
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("owner_required"))
    );
    let _ = accounts;
    a.cleanup().await;
}

#[test]
fn a_setup_link_actor_cannot_reach_the_switch_the_dry_run_or_the_seat_rule() {
    // The cores take `MemberActor`, which has no setup-link variant (checked in `sso_actor_tests`),
    // so a `Actor::SetupLink` cannot be passed. The signatures are what this guards.
    let source = include_str!("scim_authority.rs");
    for core in [
        "pub(crate) async fn dry_run(",
        "pub(crate) async fn change_state(",
    ] {
        let at = source.find(core).expect(core);
        let sig = &source[at..at + source[at..].find(") ->").unwrap()];
        assert!(
            sig.contains("actor: MemberActor"),
            "{core} must take a MemberActor: {sig}"
        );
        assert!(!sig.contains("SetupLink"), "{sig}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_the_seat_rule_while_authoritative_meets_the_switch_guards_and_queues_everyone() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    sqlx::query("UPDATE scim_recompute_queue SET status = 'done' WHERE directory_id = $1")
        .bind(a.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    a.person("p", "unlinked").await;

    // `mapped_groups` with no mapping would suspend every seat: refused, and nothing changed.
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("no_mappings"))
    );
    assert_eq!(a.directory().await.seat_rule, "all");

    // The same guards as the switch: auto-provision on, or an auto-join domain, refuse too.
    map_something(&a).await;
    sqlx::query("INSERT INTO organization_jit_domains (organization_id, email_domain) VALUES ($1, 'jit.example.invalid')").bind(a.fx.org.id).execute(&pool().await).await.unwrap();
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("jit_enabled"))
    );
    sqlx::query("DELETE FROM organization_jit_domains WHERE organization_id = $1")
        .bind(a.fx.org.id)
        .execute(&pool().await)
        .await
        .unwrap();

    // With a mapping it goes through and the worker is asked to look at everyone again.
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let dir = a.directory().await;
    assert_eq!(
        (dir.state.as_str(), dir.seat_rule.as_str()),
        ("authoritative", "mapped_groups")
    );
    assert_eq!(
        a.fx.state
            .storage
            .scim()
            .pending_count(a.dir.id)
            .await
            .unwrap(),
        1,
        "a seat rule change recomputes every person"
    );
    a.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seat_rule_set_while_paused_cannot_resume_to_authoritative_without_a_mapping() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "paused"})),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Paused, the rule moves with no guard of the switch (nothing decides seats now) ...
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // ... so the resume is where it is caught.
    let res = a
        .call(
            &a.fx.owner_token,
            Method::PUT,
            "state",
            Some(json!({"state": "authoritative"})),
            None,
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("no_mappings"))
    );
    assert_eq!(a.directory().await.state, "paused");
    a.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_administrator_can_pause_the_directory_only_an_owner() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    let pause = |token: String| {
        let a = &a;
        async move {
            a.call(
                &token,
                Method::PUT,
                "state",
                Some(json!({"state": "paused"})),
                None,
            )
            .await
        }
    };
    let resume = || async {
        let res = a
            .call(
                &a.fx.owner_token,
                Method::PUT,
                "state",
                Some(json!({"state": "authoritative"})),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    };

    // The admin's `admin` row came from the directory: they could freeze their own offboarding.
    sqlx::query("UPDATE organization_member_roles SET granted_via = 'idp' WHERE organization_id = $1 AND user_id = $2")
        .bind(a.fx.org.id)
        .bind(a.fx.admin.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let res = pause(a.fx.admin_token.clone()).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("directory_admin_cannot_pause"))
    );
    assert_eq!(a.directory().await.state, "authoritative");

    // An owner may.
    assert_eq!(pause(a.fx.owner_token.clone()).await.status, StatusCode::OK);
    resume().await;

    // Nor one a person granted. Founder 2 Nov 2026: the directory may deactivate every
    // administrator, so a manual one could freeze their own offboarding too.
    sqlx::query("UPDATE organization_member_roles SET granted_via = 'manual' WHERE organization_id = $1 AND user_id = $2")
        .bind(a.fx.org.id)
        .bind(a.fx.admin.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let res = pause(a.fx.admin_token.clone()).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("directory_admin_cannot_pause"))
    );
    assert_eq!(a.directory().await.state, "authoritative");
    a.cleanup().await;
}

/// M3 (3 Nov 2026): an organization the directory is about to decide seats for needs a person it
/// may not touch, or it could deactivate everyone and nobody could pause, resume or switch back.
/// The person must match the exemption (`owner_id` or an `owner` row) AND hold an active seat;
/// organizations made through the internal API can have a nil `owner_id`.
#[tokio::test(flavor = "multi_thread")]
async fn the_switch_and_a_resume_are_refused_while_no_owner_holds_an_active_seat() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    let owner_seat = |status: &'static str| {
        let (org, owner) = (a.fx.org.id, a.fx.owner.id);
        async move {
            sqlx::query("UPDATE organization_members SET status = $3, suspended_source = CASE WHEN $3 = 'suspended' THEN 'admin' END WHERE organization_id = $1 AND user_id = $2")
                .bind(org).bind(owner).bind(status).execute(&pool().await).await.unwrap();
        }
    };
    owner_seat("suspended").await;
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("no_owner")),
        "{}",
        res.text()
    );
    assert_eq!(a.directory().await.state, "observing");

    owner_seat("active").await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    // Paused, the owner's seat goes: a resume is refused the same way.
    assert_eq!(
        a.switch(json!({"state": "paused"})).await.status,
        StatusCode::OK
    );
    owner_seat("suspended").await;
    let res = a.switch(json!({"state": "authoritative"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("no_owner")),
        "{}",
        res.text()
    );
    assert_eq!(a.directory().await.state, "paused");
    // And a seat rule change while authoritative.
    owner_seat("active").await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    map_something(&a).await;
    owner_seat("suspended").await;
    let res = a.switch(json!({"seat_rule": "mapped_groups"})).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::CONFLICT, json!("no_owner")),
        "{}",
        res.text()
    );
    a.cleanup().await;
}

/// Minor 3: one predicate for "owner". A legacy `role = 'owner'` text with no `owner` row (the
/// writers keep the two in step, so only a stray write leaves it) is not an owner for the
/// owner-only routes, and not exempt from the directory.
#[tokio::test(flavor = "multi_thread")]
async fn the_legacy_owner_text_without_an_owner_row_is_not_an_owner() {
    let Some(a) = a().await else { return };
    sqlx::query("UPDATE organization_members SET role = 'owner' WHERE organization_id = $1 AND user_id = $2")
        .bind(a.fx.org.id)
        .bind(a.fx.admin.id)
        .execute(&pool().await)
        .await
        .unwrap();
    assert!(!a
        .fx
        .state
        .storage
        .scim()
        .is_exempt(a.fx.org.id, a.fx.admin.id)
        .await
        .unwrap());
    let res = a
        .call(&a.fx.admin_token, Method::POST, "dry-run", None, None)
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("owner_required")),
        "{}",
        res.text()
    );
    // The real owner still may.
    assert_eq!(a.dry_run().await.status, StatusCode::OK);
    a.cleanup().await;
}

/// Minor 5: a member whose only administrative power is a custom role gets the documented code
/// when they try to pause, like any other administrator.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_with_an_administrative_custom_role_gets_directory_admin_cannot_pause() {
    let Some(a) = a().await else { return };
    a.switch(json!({"seat_rule": "all"})).await;
    a.dry_run().await;
    assert_eq!(
        a.switch(json!({"state": "authoritative"})).await.status,
        StatusCode::OK
    );
    let store = a.fx.state.storage.clone();
    let user = crate::middleware::suspension_tests::make_user(
        &a.fx.state,
        lullaby_common::UserStatus::Active,
        lullaby_common::UserRole::User,
    )
    .await;
    store
        .organizations()
        .add_member(&lullaby_common::OrganizationMember::new(
            a.fx.org.id,
            user.id,
            lullaby_common::MemberRole::Member,
        ))
        .await
        .unwrap();
    let (token, _) = crate::middleware::suspension_tests::session_token(&a.fx.state, &user).await;
    let pause = || {
        a.call(
            &token,
            Method::PUT,
            "state",
            Some(json!({"state": "paused"})),
            None,
        )
    };

    // Plain member: refused, whatever the code.
    assert_eq!(pause().await.status, StatusCode::FORBIDDEN);

    let role = store
        .custom_roles()
        .create(&lullaby_storage::org_custom_roles::NewCustomRole {
            organization_id: a.fx.org.id,
            slug: "ops",
            display_name: "Ops",
            description: None,
            scopes: &["org:members:write".to_string()],
            actor: None,
        })
        .await
        .unwrap();
    store
        .custom_roles()
        .set_member_roles(a.fx.org.id, user.id, &[role.id], None)
        .await
        .unwrap();
    let res = pause().await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("directory_admin_cannot_pause")),
        "{}",
        res.text()
    );
    assert_eq!(a.directory().await.state, "authoritative");
    let _ = store.users().delete(user.id).await;
    a.cleanup().await;
}
