//! Group-to-role mappings (enterprise SSO phase E, E8): what may be mapped, who may map, how a
//! mapping is keyed and deleted, and what a change does to the dry run and the queue.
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

struct M {
    fx: Fx,
    dir: lullaby_storage::scim::ScimDirectory,
    group: lullaby_storage::scim::ScimGroup,
    _redis: TestRedis,
}

async fn m() -> Option<M> {
    test_database_url()?;
    let (state, redis) = test_state_with_redis(|c| c.security.scim_enabled = true).await?;
    let fx = fx_with(state).await;
    let scim = fx.state.storage.scim();
    let mut tx = fx.state.storage.begin().await.unwrap();
    let dir = scim
        .create_directory_in(&mut tx, fx.org.id, None)
        .await
        .unwrap();
    let group = scim
        .insert_group_in(
            &mut tx,
            dir.id,
            "Engineers",
            Some("g-engineers"),
            &json!({}),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Some(M {
        fx,
        dir,
        group,
        _redis: redis,
    })
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

impl M {
    async fn role(&self, name: &str) -> Uuid {
        sqlx::query_scalar("SELECT id FROM roles WHERE name = $1 AND org_type = 'organization'")
            .bind(name)
            .fetch_one(&pool().await)
            .await
            .unwrap()
    }

    fn uri(&self, tail: &str) -> String {
        format!("/organizations/{}/directory/mappings{tail}", self.fx.org.id)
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
            .uri(self.uri(tail))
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
            "scim_group_map",
            Some("totp"),
            Some(self.fx.org.id),
        )
        .await
    }

    async fn put(&self, role: Uuid, grants_admin: bool) -> TestResponse {
        let proof = self.proof().await;
        self.call(
            &self.fx.owner_token,
            Method::PUT,
            "",
            Some(json!({"group_id": self.group.id, "role_id": role, "grants_admin": grants_admin})),
            Some(&proof),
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

fn error(res: &TestResponse) -> Value {
    res.json()["error"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_what_the_rules_allow_can_be_mapped() {
    let Some(m) = m().await else { return };
    // An ordinary role maps; the same call again changes nothing.
    let viewer = m.role("member").await;
    let res = m.put(viewer, false).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["role"], "member");
    assert_eq!(
        res.json()["group_key"],
        "g-engineers",
        "keyed by the group's external id"
    );
    assert_eq!(m.put(viewer, false).await.status, StatusCode::OK);
    assert_eq!(
        m.fx.state
            .storage
            .scim()
            .mappings(m.fx.org.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // An administrative role needs grants_admin; grants_admin allows exactly the admin role.
    let admin = m.role("admin").await;
    let res = m.put(admin, false).await;
    assert_eq!(
        (res.status, error(&res)),
        (
            StatusCode::BAD_REQUEST,
            json!("administrative_role_not_allowed")
        )
    );
    assert_eq!(m.put(admin, true).await.status, StatusCode::OK);
    let res = m.put(viewer, true).await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::BAD_REQUEST, json!("invalid_grants_admin"))
    );

    // The owner role is never mappable, with or without grants_admin.
    let owner = m.role("owner").await;
    for grants in [false, true] {
        let res = m.put(owner, grants).await;
        assert_eq!(
            (res.status, error(&res)),
            (StatusCode::BAD_REQUEST, json!("owner_mapping_not_allowed")),
            "{grants}"
        );
    }
    // A role of another template (one an operator added) and an unknown role are refused.
    let other_template = format!("other_{}", Uuid::new_v4().simple());
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
         VALUES ('member', 'Member', 'test', $1, FALSE, FALSE) RETURNING id",
    )
    .bind(&other_template)
    .fetch_one(&pool().await)
    .await
    .unwrap();
    for role in [other, Uuid::new_v4()] {
        let res = m.put(role, false).await;
        assert_eq!(
            (res.status, error(&res)),
            (StatusCode::BAD_REQUEST, json!("invalid_role")),
            "{role}"
        );
    }
    sqlx::query("DELETE FROM roles WHERE org_type = $1")
        .bind(&other_template)
        .execute(&pool().await)
        .await
        .unwrap();
    // A group of another directory (or none) is 404.
    let proof = m.proof().await;
    let res = m
        .call(
            &m.fx.owner_token,
            Method::PUT,
            "",
            Some(json!({"group_id": Uuid::new_v4(), "role_id": viewer})),
            Some(&proof),
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::NOT_FOUND, json!("group_not_found"))
    );
    m.cleanup().await;
}

/// A custom role is not a template role, so a group can never give it: the mapping route refuses
/// its id as an unknown role (the lookup reads `roles` only), and the table's foreign key to `roles`
/// refuses it even for a writer that skipped the route.
#[tokio::test(flavor = "multi_thread")]
async fn scim_mapping_refuses_a_custom_role() {
    let Some(m) = m().await else { return };
    let scopes = vec!["org:members:read".to_string()];
    let custom =
        m.fx.state
            .storage
            .custom_roles()
            .create(&lullaby_storage::org_custom_roles::NewCustomRole {
                organization_id: m.fx.org.id,
                slug: "front-desk",
                display_name: "Front desk",
                description: None,
                scopes: &scopes,
                actor: None,
            })
            .await
            .unwrap();
    for grants_admin in [false, true] {
        let res = m.put(custom.id, grants_admin).await;
        assert_eq!(
            (res.status, error(&res)),
            (StatusCode::BAD_REQUEST, json!("invalid_role")),
            "{grants_admin}"
        );
    }
    let mappings = m.fx.state.storage.scim().mappings(m.fx.org.id).await;
    assert!(mappings.unwrap().is_empty(), "nothing was stored");

    let raw = sqlx::query(
        "INSERT INTO org_idp_group_roles (organization_id, group_key, role_id) VALUES ($1, 'g', $2)",
    )
    .bind(m.fx.org.id)
    .bind(custom.id)
    .execute(&pool().await)
    .await;
    assert!(
        raw.is_err(),
        "the foreign key to roles refuses a custom role id"
    );
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_with_the_anchored_proof_maps_and_a_mapping_without_an_external_id_is_keyed_by_id(
) {
    let Some(m) = m().await else { return };
    let viewer = m.role("member").await;
    let body = json!({"group_id": m.group.id, "role_id": viewer});
    // An admin who is not an owner, and an owner with no proof or another organization's.
    let admin_proof = mint_step_up_proof(
        &m.fx.state,
        m.fx.admin.id,
        m.fx.admin_session,
        "scim_group_map",
        Some("totp"),
        Some(m.fx.org.id),
    )
    .await;
    let res = m
        .call(
            &m.fx.admin_token,
            Method::PUT,
            "",
            Some(body.clone()),
            Some(&admin_proof),
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("owner_required"))
    );
    let res = m
        .call(&m.fx.owner_token, Method::PUT, "", Some(body.clone()), None)
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    let elsewhere = mint_step_up_proof(
        &m.fx.state,
        m.fx.owner.id,
        m.fx.owner_session,
        "scim_group_map",
        Some("totp"),
        Some(Uuid::new_v4()),
    )
    .await;
    let res = m
        .call(
            &m.fx.owner_token,
            Method::PUT,
            "",
            Some(body.clone()),
            Some(&elsewhere),
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    // An admin reads the list; with no external id the key is the group's own id.
    let scim = m.fx.state.storage.scim();
    let mut tx = m.fx.state.storage.begin().await.unwrap();
    let plain = scim
        .insert_group_in(&mut tx, m.dir.id, "Plain", None, &json!({}))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let proof = m.proof().await;
    let res = m
        .call(
            &m.fx.owner_token,
            Method::PUT,
            "",
            Some(json!({"group_id": plain.id, "role_id": viewer})),
            Some(&proof),
        )
        .await;
    assert_eq!(res.json()["group_key"], plain.id.to_string());
    let list = m.call(&m.fx.admin_token, Method::GET, "", None, None).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()["mappings"].as_array().unwrap().len(), 1);
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mapping_is_deleted_by_id_and_a_change_clears_the_dry_run_and_queues_the_group() {
    let Some(m) = m().await else { return };
    let scim = m.fx.state.storage.scim();
    // Two people in the group, and a dry run on record.
    let mut tx = m.fx.state.storage.begin().await.unwrap();
    let mut ids = Vec::new();
    for n in 0..2 {
        let name = format!("p{n}-{}", Uuid::new_v4().simple());
        let resource = json!({"userName": name});
        let u = scim
            .insert_user_in(
                &mut tx,
                &NewScimUser {
                    directory_id: m.dir.id,
                    user_id: None,
                    user_name: &name,
                    external_id: None,
                    work_email: None,
                    active: true,
                    display_name: None,
                    link_state: "unlinked",
                    resource: &resource,
                },
            )
            .await
            .unwrap();
        scim.add_member_in(&mut tx, m.dir.id, m.group.id, u.id)
            .await
            .unwrap();
        ids.push(u.id);
    }
    tx.commit().await.unwrap();
    sqlx::query("UPDATE scim_directories SET dry_run_at = NOW() WHERE id = $1")
        .bind(m.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();

    let viewer = m.role("member").await;
    let res = m.put(viewer, false).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let id = res.json()["id"].as_str().unwrap().to_string();
    assert!(
        scim.directory(m.dir.id)
            .await
            .unwrap()
            .unwrap()
            .dry_run_at
            .is_none(),
        "the dry run starts over"
    );
    assert_eq!(
        scim.pending_count(m.dir.id).await.unwrap(),
        2,
        "the group's people were queued"
    );

    sqlx::query("UPDATE scim_directories SET dry_run_at = NOW() WHERE id = $1")
        .bind(m.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    sqlx::query("UPDATE scim_recompute_queue SET status = 'done' WHERE directory_id = $1")
        .bind(m.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let proof = m.proof().await;
    let res = m
        .call(
            &m.fx.owner_token,
            Method::DELETE,
            &format!("/{}", Uuid::new_v4()),
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(
        (res.status, error(&res)),
        (StatusCode::NOT_FOUND, json!("mapping_not_found"))
    );
    let res = m
        .call(
            &m.fx.owner_token,
            Method::DELETE,
            &format!("/{id}"),
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(scim.mappings(m.fx.org.id).await.unwrap().is_empty());
    assert!(scim
        .directory(m.dir.id)
        .await
        .unwrap()
        .unwrap()
        .dry_run_at
        .is_none());
    assert_eq!(scim.pending_count(m.dir.id).await.unwrap(), 2);
    // The owners are alerted, with no group key or person in the event.
    let events =
        m.fx.state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                organization_id: Some(m.fx.org.id),
                key_prefix: Some("Directory.Mapping.Changed".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
    assert_eq!(events.len(), 2);
    assert!(!format!("{events:?}").contains("g-engineers"));
    m.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_may_read_mappings_and_never_change_them() {
    let Some(m) = m().await else { return };
    let bound = crate::test_support::bound_sessions(&m.fx.state, &m.fx.owner, m.fx.org.id).await;
    for via in crate::test_support::Via::BOTH {
        let read = bound
            .call(&m.fx.app, via, Method::GET, &m.uri(""), None)
            .await;
        assert_eq!(read.status, StatusCode::OK, "{via:?}: {}", read.text());
        let write = bound
            .call(
                &m.fx.app,
                via,
                Method::PUT,
                &m.uri(""),
                Some(json!({"group_id": m.group.id, "role_id": Uuid::new_v4()})),
            )
            .await;
        assert!(
            matches!(
                write.status,
                StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED
            ),
            "{via:?}: {}",
            write.status
        );
    }
    m.cleanup().await;
}
