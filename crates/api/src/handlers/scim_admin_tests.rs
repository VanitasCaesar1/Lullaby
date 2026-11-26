//! The owner's side of directory sync (enterprise SSO phase E, E2b): who may create a directory
//! and its tokens, the anchored `scim_manage` proof spent on the change's transaction, the token
//! shown once and stored only as a hash, the cap of two live tokens, the bound-session rule, and
//! `409 scim_unavailable` while `SCIM_ENABLED` is off.
//!
//! DB-backed with a real Redis; each test returns at once without `TREATO_TEST_DATABASE_URL` or
//! a `redis-server`, and fails under `TREATO_REQUIRE_DB=1` / `TREATO_REQUIRE_REDIS=1`.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    Extension, Json,
};
use serde_json::{json, Value};
use treato_auth_core::{JwtService, TotpService};
use treato_common::{MemberRole, OrganizationMember, UserRole, UserStatus};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::sso_approval_tests::{fx_with, oidc, Fx};
use super::step_up::{complete_step_up, StepUpMethod, StepUpRequest};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    bound_sessions, mint_step_up_proof, send, test_database_url, test_state_with_redis, TestRedis,
    TestResponse, Via,
};

const PURPOSE: &str = "scim_manage";

struct Scim {
    fx: Fx,
    _redis: TestRedis,
}

async fn scim() -> Option<Scim> {
    test_database_url()?;
    let (state, redis) = test_state_with_redis(|c| c.security.scim_enabled = true).await?;
    Some(Scim {
        fx: fx_with(state).await,
        _redis: redis,
    })
}

impl Scim {
    fn uri(&self, tail: &str) -> String {
        format!("/organizations/{}/directory{tail}", self.fx.org.id)
    }

    async fn proof_for(&self, org: Uuid) -> String {
        mint_step_up_proof(
            &self.fx.state,
            self.fx.owner.id,
            self.fx.owner_session,
            PURPOSE,
            Some("totp"),
            Some(org),
        )
        .await
    }

    async fn proof(&self) -> String {
        self.proof_for(self.fx.org.id).await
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
            .header("x-real-ip", "49.36.10.41");
        if let Some(p) = proof {
            b = b.header(STEP_UP_HEADER, p);
        }
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        send(&self.fx.app, b.body(body).unwrap()).await
    }

    async fn create(&self) -> TestResponse {
        let proof = self.proof().await;
        self.call(&self.fx.owner_token, Method::POST, "", None, Some(&proof))
            .await
    }

    async fn make_token(&self, label: &str) -> TestResponse {
        let proof = self.proof().await;
        self.call(
            &self.fx.owner_token,
            Method::POST,
            "/tokens",
            Some(json!({ "label": label })),
            Some(&proof),
        )
        .await
    }

    async fn events(&self, key: &str) -> Vec<treato_common::audit::StoredAuditEvent> {
        self.fx
            .state
            .storage
            .audit()
            .list_events(&treato_storage::audit::AuditEventFilter {
                organization_id: Some(self.fx.org.id),
                key_prefix: Some(key.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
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
async fn with_the_flag_off_every_management_route_is_409_scim_unavailable() {
    if test_database_url().is_none() {
        return;
    }
    let state = crate::test_support::test_state().await;
    assert!(!state.config.security.scim_enabled);
    let fx = fx_with(state).await;
    let s = Scim {
        fx,
        _redis: match crate::test_support::test_redis().await {
            Some(r) => r,
            None => return,
        },
    };
    let proof = s.proof().await;
    let token_id = Uuid::new_v4().to_string();
    for (method, tail) in [
        (Method::POST, String::new()),
        (Method::GET, String::new()),
        (Method::POST, "/tokens".to_string()),
        (Method::DELETE, format!("/tokens/{token_id}")),
    ] {
        let res = s
            .call(&s.fx.owner_token, method.clone(), &tail, None, Some(&proof))
            .await;
        assert_eq!(
            res.status,
            StatusCode::CONFLICT,
            "{method} {tail}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "scim_unavailable");
    }
    s.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_creates_a_directory_and_an_admin_or_owner_reads_it() {
    let Some(s) = scim().await else { return };
    let member = make_user(&s.fx.state, UserStatus::Active, UserRole::User).await;
    s.fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            s.fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let (member_token, _) = session_token(&s.fx.state, &member).await;

    // An admin (not an owner) is refused, with the proof or without it.
    let proof = mint_step_up_proof(
        &s.fx.state,
        s.fx.admin.id,
        s.fx.admin_session,
        PURPOSE,
        Some("totp"),
        Some(s.fx.org.id),
    )
    .await;
    let res = s
        .call(&s.fx.admin_token, Method::POST, "", None, Some(&proof))
        .await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::FORBIDDEN, json!("owner_required"))
    );

    // Nothing to read yet.
    let res = s.call(&s.fx.owner_token, Method::GET, "", None, None).await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::NOT_FOUND, json!("directory_not_found"))
    );

    assert_eq!(s.create().await.status, StatusCode::CREATED);
    // The owner and the admin read the summary; a plain member does not.
    for token in [&s.fx.owner_token, &s.fx.admin_token] {
        let res = s.call(token, Method::GET, "", None, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["state"], "observing");
        assert_eq!(body["seat_rule"], "mapped_groups");
        assert_eq!(body["queue"], json!({"pending": 0, "failed": 0}));
        assert_eq!(body["counts"]["users"], 0);
        assert!(body["last_errors"].as_array().unwrap().is_empty());
    }
    let res = s.call(&member_token, Method::GET, "", None, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    s.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_a_directory_needs_an_anchored_proof_for_this_organization_and_a_second_is_409() {
    let Some(s) = scim().await else { return };
    // No proof, and a proof anchored to another organization: both `step_up_required`.
    let res = s
        .call(&s.fx.owner_token, Method::POST, "", None, None)
        .await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    let elsewhere = s.proof_for(Uuid::new_v4()).await;
    let res = s
        .call(&s.fx.owner_token, Method::POST, "", None, Some(&elsewhere))
        .await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    assert!(s
        .fx
        .state
        .storage
        .scim()
        .directory_for_org(s.fx.org.id)
        .await
        .unwrap()
        .is_none());

    // With one: 201, the base URL, an audit event naming the owner, and the proof is spent.
    let proof = s.proof().await;
    let res = s
        .call(&s.fx.owner_token, Method::POST, "", None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let body = res.json();
    let dir =
        s.fx.state
            .storage
            .scim()
            .directory_for_org(s.fx.org.id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(body["id"], dir.id.to_string());
    assert_eq!(
        body["base_url"],
        format!("http://localhost:3005/scim/v2/{}", dir.id)
    );
    assert_eq!(dir.created_by, Some(s.fx.owner.id));
    // The proof was spent by the change: it opens nothing again.
    let again = s
        .call(
            &s.fx.owner_token,
            Method::POST,
            "/tokens",
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(
        again.status,
        StatusCode::FORBIDDEN,
        "a spent proof is spent"
    );
    let events = s.events("Directory.Created").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        events[0].actor.as_ref().unwrap().id,
        s.fx.owner.id.to_string()
    );

    // A second directory: 409, and the proof is not spent by the refusal.
    let proof = s.proof().await;
    let res = s
        .call(&s.fx.owner_token, Method::POST, "", None, Some(&proof))
        .await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::CONFLICT, json!("directory_exists"))
    );
    let res = s
        .call(
            &s.fx.owner_token,
            Method::POST,
            "/tokens",
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(
        res.status,
        StatusCode::CREATED,
        "the refused call left the proof unspent: {}",
        res.text()
    );
    s.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_shown_once_stored_only_as_a_hash_and_two_is_the_cap() {
    let Some(s) = scim().await else { return };
    assert_eq!(s.create().await.status, StatusCode::CREATED);
    let dir =
        s.fx.state
            .storage
            .scim()
            .directory_for_org(s.fx.org.id)
            .await
            .unwrap()
            .unwrap();

    let res = s.make_token("Entra").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert!(res
        .headers
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let body = res.json();
    let token = body["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("tscim_") && token.len() == 49, "{token}");
    assert_eq!(body["label"], "Entra");

    // Only the hash is stored; the plain token is nowhere in the table or in the summary.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT token_hash FROM scim_tokens WHERE directory_id = $1")
            .bind(dir.id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(stored, vec![JwtService::hash_refresh_token(&token)]);
    assert!(!stored.iter().any(|h| h.contains(&token)));
    let summary = s.call(&s.fx.owner_token, Method::GET, "", None, None).await;
    assert!(!summary.text().contains(&token));
    assert_eq!(summary.json()["tokens"][0]["label"], "Entra");
    assert_eq!(s.events("Directory.Token.Created").await.len(), 1);
    assert!(!format!("{:?}", s.events("Directory.Token.Created").await).contains(&token));

    // The second token works; a third is 409 and its proof is unspent.
    let second = s.make_token("Okta").await;
    assert_eq!(second.status, StatusCode::CREATED);
    let proof = s.proof().await;
    let third = s
        .call(
            &s.fx.owner_token,
            Method::POST,
            "/tokens",
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(
        (third.status, third.json()["error"].clone()),
        (StatusCode::CONFLICT, json!("token_limit"))
    );

    // Revoke the first with the unspent proof; another directory's or an unknown id is 404.
    let first_id = body["id"].as_str().unwrap();
    let res = s
        .call(
            &s.fx.owner_token,
            Method::DELETE,
            &format!("/tokens/{}", Uuid::new_v4()),
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(
        (res.status, res.json()["error"].clone()),
        (StatusCode::NOT_FOUND, json!("token_not_found"))
    );
    let res = s
        .call(
            &s.fx.owner_token,
            Method::DELETE,
            &format!("/tokens/{first_id}"),
            None,
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(s
        .fx
        .state
        .storage
        .scim()
        .find_live_token(&JwtService::hash_refresh_token(&token))
        .await
        .unwrap()
        .is_none());
    assert_eq!(s.events("Directory.Token.Revoked").await.len(), 1);
    // The freed slot can be used again.
    assert_eq!(s.make_token("Again").await.status, StatusCode::CREATED);
    s.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_bound_to_the_organization_reads_the_directory_and_changes_nothing() {
    let Some(s) = scim().await else { return };
    assert_eq!(s.create().await.status, StatusCode::CREATED);
    let bound = bound_sessions(&s.fx.state, &s.fx.owner, s.fx.org.id).await;
    for via in Via::BOTH {
        let read = bound
            .call(&s.fx.app, via, Method::GET, &s.uri(""), None)
            .await;
        assert_eq!(read.status, StatusCode::OK, "{via:?}: {}", read.text());
        for (method, tail) in [
            (Method::POST, "".to_string()),
            (Method::POST, "/tokens".to_string()),
            (Method::DELETE, format!("/tokens/{}", Uuid::new_v4())),
        ] {
            let res = bound
                .call(&s.fx.app, via, method.clone(), &s.uri(&tail), None)
                .await;
            assert!(
                matches!(res.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
                "{via:?} {method} {tail}: {} {}",
                res.status,
                res.text()
            );
        }
    }
    // A bound session of another organization is refused the read too.
    let other = bound_sessions(&s.fx.state, &s.fx.owner, Uuid::new_v4()).await;
    let res = other
        .call(&s.fx.app, Via::Bearer, Method::GET, &s.uri(""), None)
        .await;
    assert!(
        matches!(res.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
        "{}",
        res.text()
    );
    s.cleanup().await;
}

/// The mint route, which the list of anchored purposes drives: the three directory purposes are
/// minted only by a passkey or the app that is anchored for the organization.
#[tokio::test(flavor = "multi_thread")]
async fn the_directory_proofs_are_minted_only_by_an_anchored_factor() {
    let Some(s) = scim().await else { return };
    let fx = &s.fx;
    // The organization's enterprise clock starts with its first draft.
    match fx
        .state
        .storage
        .sso_drafts()
        .save(fx.org.id, None, &oidc("c"), Some(fx.admin.id))
        .await
        .unwrap()
    {
        treato_storage::SaveOutcome::Saved(_) => {}
        other => panic!("{other:?}"),
    }
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE users SET totp_last_step = NULL, totp_enrolled_at = NOW() + interval '1 hour', \
                totp_enrolled_amr = ARRAY['sso'] WHERE id = $1",
    )
    .bind(fx.owner.id)
    .execute(&pool)
    .await
    .unwrap();
    for purpose in ["scim_manage", "scim_authority", "scim_group_map"] {
        sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
            .bind(fx.owner.id)
            .execute(&pool)
            .await
            .unwrap();
        for (method, expected) in [
            (StepUpMethod::Otp, "factor_proof_required"),
            (StepUpMethod::Totp, "factor_not_anchored"),
        ] {
            let token = fx
                .state
                .jwt_service
                .create_access_token_with_session(
                    fx.owner.id,
                    &fx.owner.email,
                    None,
                    None,
                    None,
                    None,
                    None,
                    fx.owner_session,
                )
                .unwrap();
            let claims = fx.state.jwt_service.verify_access_token(&token).unwrap();
            let refused = complete_step_up(
                State(fx.state.clone()),
                Extension(fx.owner.id),
                Extension(claims),
                Json(StepUpRequest {
                    purpose: purpose.into(),
                    method,
                    request_id: None,
                    otp: None,
                    challenge_id: None,
                    credential: None,
                    code: Some(
                        TotpService::generate_current(
                            &fx.owner_secret,
                            &fx.owner.email,
                            "Treato ID",
                        )
                        .unwrap(),
                    ),
                    organization_id: Some(fx.org.id),
                }),
            )
            .await
            .expect_err("refused");
            assert_eq!(refused.code(), expected, "{purpose}");
            assert_eq!(
                refused.status(),
                if expected == "factor_proof_required" {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::FORBIDDEN
                }
            );
        }
    }
    s.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cores_take_a_setup_link_actor_and_write_no_user_id() {
    use super::sso_draft::Actor;
    let Some(s) = scim().await else { return };
    let org = super::scim_admin::org_of(&s.fx.state, s.fx.org.id)
        .await
        .unwrap();
    // A link's mint needs a live link of the organization.
    let (live, _) = super::setup_portal_tests::issue_link(
        &s.fx.state,
        &org,
        s.fx.owner.id,
        "it@vendor.example.invalid",
        &["scim"],
    )
    .await;
    let link = live.id;
    let mut tx = s.fx.state.storage.begin().await.unwrap();
    let (dir, change) =
        super::scim_admin::create_directory(&s.fx.state, &mut tx, Actor::SetupLink(link), org.id)
            .await
            .unwrap_or_else(|e| panic!("{}", e.message()));
    let (made, _) = super::scim_admin::create_token(
        &s.fx.state,
        &mut tx,
        Actor::SetupLink(link),
        dir.id,
        Some("via link"),
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    tx.commit().await.unwrap();
    super::scim_admin::announce(
        &s.fx.state,
        &axum::http::HeaderMap::new(),
        &org,
        Actor::SetupLink(link),
        None,
        change,
    )
    .await;
    // Neither row carries the link's id as a user.
    assert_eq!(dir.created_by, None);
    assert_eq!(made.token.created_by, None);
    let events = s.events("Directory.Created").await;
    assert_eq!(events.len(), 1);
    let actor = events[0].actor.as_ref().unwrap();
    assert_eq!(
        (actor.kind.as_str(), actor.id.as_str()),
        ("setup_link", link.to_string().as_str())
    );
    s.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cores_scope_a_link_actor_to_the_tokens_it_made() {
    use super::sso_draft::Actor;
    let Some(s) = scim().await else { return };
    let org = super::scim_admin::org_of(&s.fx.state, s.fx.org.id)
        .await
        .unwrap();
    let (live, _) = super::setup_portal_tests::issue_link(
        &s.fx.state,
        &org,
        s.fx.owner.id,
        "it@vendor.example.invalid",
        &["scim"],
    )
    .await;
    let (link, other) = (live.id, Uuid::new_v4());
    let mut tx = s.fx.state.storage.begin().await.unwrap();
    let (dir, _) = super::scim_admin::create_directory(
        &s.fx.state,
        &mut tx,
        Actor::User(s.fx.owner.id),
        org.id,
    )
    .await
    .unwrap();
    let (owners, _) = super::scim_admin::create_token(
        &s.fx.state,
        &mut tx,
        Actor::User(s.fx.owner.id),
        dir.id,
        Some("owner"),
    )
    .await
    .unwrap();
    let (mine, _) = super::scim_admin::create_token(
        &s.fx.state,
        &mut tx,
        Actor::SetupLink(link),
        dir.id,
        Some("link"),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // The token names the link, not a user, and an owner's names no link.
    assert_eq!(mine.token.via_setup_link, Some(link));
    assert_eq!(mine.token.created_by, None);
    assert_eq!(owners.token.via_setup_link, None);

    let revoke = |actor: Actor, token: Uuid| {
        let state = s.fx.state.clone();
        async move {
            let mut tx = state.storage.begin().await.unwrap();
            let r = super::scim_admin::revoke_token(&state, &mut tx, actor, dir.id, token).await;
            tx.commit().await.unwrap();
            r.map(|_| ()).map_err(|e| e.message().to_string())
        }
    };
    // A link cannot revoke an owner's token, or another link's; an owner can revoke any.
    assert!(revoke(Actor::SetupLink(link), owners.token.id)
        .await
        .is_err());
    assert!(revoke(Actor::SetupLink(other), mine.token.id)
        .await
        .is_err());
    assert!(revoke(Actor::SetupLink(link), mine.token.id).await.is_ok());
    assert!(revoke(Actor::User(s.fx.owner.id), owners.token.id)
        .await
        .is_ok());
    s.cleanup().await;
}
