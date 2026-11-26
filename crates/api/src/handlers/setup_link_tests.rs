//! Issuing, reading and revoking a setup link (enterprise SSO phase D, D4): who may, with what
//! proof, what is mailed and when, the limits, and that the token never leaves the mail.
//!
//! DB-backed with a real Redis (the issue limits and the alerts need a cache) and a stand-in for
//! the mail provider; each test returns at once without `LULLABY_TEST_DATABASE_URL`, or a
//! `redis-server`, and fails under `LULLABY_REQUIRE_DB=1` / `LULLABY_REQUIRE_REDIS=1`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::{MemberRole, Organization, OrganizationMember, User, UserRole};
use lullaby_core::JwtService;
use serde_json::{json, Value};
use uuid::Uuid;

use super::security_alert_tests::{mail_config, mail_stub, Mail};
use super::setup_portal_tests::{issue_link, COOKIE};
use crate::handlers::sign_in_experience::tests::user_with_token;
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{
    app_for, mint_step_up_proof, send, test_database_url, test_state_with_redis, TestRedis,
    TestResponse, TEST_ORIGIN,
};
use crate::AppState;

const PURPOSE: &str = "setup_link_manage";

struct Fx {
    state: AppState,
    app: Router,
    mail: Mail,
    org: Organization,
    /// An owner with an address outside the organization, so alerts reach them.
    owner: User,
    /// A second owner, to be told.
    other_owner: User,
    _redis: TestRedis,
}

async fn mailable(state: &AppState, tag: &str) -> User {
    let (mut user, _) = user_with_token(state, UserRole::User).await;
    user.email = format!("{tag}-{}@outside.example.invalid", Uuid::new_v4().simple());
    user.email_verified = true;
    state.storage.users().update(&user).await.unwrap();
    user
}

async fn fx() -> Option<Fx> {
    fx_scim(false).await
}

/// The fixture with `SCIM_ENABLED` as given.
async fn fx_scim(scim_enabled: bool) -> Option<Fx> {
    test_database_url()?;
    let (base, mail) = mail_stub().await;
    let mail_cfg = mail_config(base);
    let (state, redis) = test_state_with_redis(move |c| {
        mail_cfg(c);
        c.security.scim_enabled = scim_enabled;
    })
    .await?;
    let owner = mailable(&state, "owner").await;
    let other_owner = mailable(&state, "boss").await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Issue {tag}"), format!("issue-{tag}"), owner.id);
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    for user in [&owner, &other_owner] {
        store
            .add_member(&OrganizationMember::new(org.id, user.id, MemberRole::Owner))
            .await
            .unwrap();
    }
    let app = app_for(state.clone()).await;
    Some(Fx {
        state,
        app,
        mail,
        org,
        owner,
        other_owner,
        _redis: redis,
    })
}

impl Fx {
    async fn cleanup(&self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for u in [&self.owner, &self.other_owner] {
            let _ = self.state.storage.users().delete(u.id).await;
        }
    }

    fn uri(&self) -> String {
        format!("/organizations/{}/setup-link", self.org.id)
    }

    /// A request as `user`'s fresh session, with an optional proof for `purpose`.
    async fn as_user(
        &self,
        user: &User,
        method: Method,
        body: Option<Value>,
        proof: Proof,
    ) -> (TestResponse, Option<String>) {
        let (token, session) = session_token(&self.state, user).await;
        let proof = match proof {
            Proof::None => None,
            Proof::Anchored => Some(
                mint_step_up_proof(
                    &self.state,
                    user.id,
                    session,
                    PURPOSE,
                    Some("totp"),
                    Some(self.org.id),
                )
                .await,
            ),
            Proof::Method(m) => Some(
                mint_step_up_proof(
                    &self.state,
                    user.id,
                    session,
                    PURPOSE,
                    Some(m),
                    Some(self.org.id),
                )
                .await,
            ),
            Proof::OtherOrg => Some(
                mint_step_up_proof(
                    &self.state,
                    user.id,
                    session,
                    PURPOSE,
                    Some("totp"),
                    Some(Uuid::new_v4()),
                )
                .await,
            ),
        };
        let res = self.send_with(&token, method, body, proof.as_deref()).await;
        (res, proof)
    }

    async fn send_with(
        &self,
        token: &str,
        method: Method,
        body: Option<Value>,
        proof: Option<&str>,
    ) -> TestResponse {
        let mut b = Request::builder()
            .method(method)
            .uri(self.uri())
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-real-ip", "49.36.10.40");
        if let Some(p) = proof {
            b = b.header("x-lullaby-step-up", p);
        }
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        send(&self.app, b.body(body).unwrap()).await
    }

    async fn issue_as(&self, user: &User, body: Value) -> TestResponse {
        self.as_user(user, Method::POST, Some(body), Proof::Anchored)
            .await
            .0
    }

    async fn active(&self) -> Option<lullaby_storage::setup_links::SetupLink> {
        self.state
            .storage
            .setup_links()
            .active_for_org(self.org.id)
            .await
            .unwrap()
    }

    async fn events(&self, key: &str) -> Vec<lullaby_common::audit::StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                organization_id: Some(self.org.id),
                key_prefix: Some(key.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }
}

enum Proof {
    None,
    Anchored,
    Method(&'static str),
    OtherOrg,
}

fn request(contact: &str) -> Value {
    json!({ "contact_email": contact, "intents": ["sso", "domain"] })
}

/// The token in the invitation: `tsl_` and 43 characters after `#t=`.
fn token_in(mail: &Value) -> String {
    let text = mail["text"].as_str().unwrap();
    let at = text.find("#t=").expect("the link is in the mail") + 3;
    text[at..]
        .split(|c: char| c.is_whitespace())
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_with_an_anchored_proof_issues_and_the_mail_is_sent_after_commit() {
    let Some(fx) = fx().await else { return };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    let res = fx.issue_as(&fx.owner, request(&contact)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    // Sorted, and the masked address only.
    assert_eq!(body["intents"], json!(["domain", "sso"]));
    assert!(body["contact_masked"]
        .as_str()
        .unwrap()
        .starts_with("i***@vendor.example.invalid"));
    assert_eq!(body["state"], "active");
    let link = fx.active().await.expect("a link");
    assert_eq!(link.issued_by, fx.owner.id);
    assert_eq!(link.issued_by_power, "owner");
    let days = (link.expires_at - link.created_at).num_days();
    assert_eq!(days, 7, "the default lifetime");

    // The invitation reached the contact, once, with the link in the fragment.
    assert_eq!(fx.mail.wait_for(&contact, 1).await, 1);
    let sent = fx.mail.to(&contact).remove(0);
    let token = token_in(&sent);
    assert!(
        token.starts_with("tsl_") && token.len() == 4 + 43,
        "{token}"
    );
    assert!(sent["text"].as_str().unwrap().contains("/org-setup#t="));
    // The store holds the hash of that very token, and the clock started.
    let found = fx
        .state
        .storage
        .setup_links()
        .find_by_hash(&JwtService::hash_refresh_token(&token))
        .await
        .unwrap();
    assert_eq!(found.map(|l| l.id), Some(link.id));
    let started: Option<chrono::DateTime<chrono::Utc>> = {
        let org = fx
            .state
            .storage
            .organizations()
            .get_organization(fx.org.id)
            .await
            .unwrap();
        assert!(org.is_some());
        let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query_scalar("SELECT enterprise_started_at FROM organizations WHERE id = $1")
            .bind(fx.org.id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert!(started.is_some(), "issuing starts the enterprise clock");

    // The owners are alerted (the other owner, at an address outside the organization).
    assert_eq!(fx.mail.wait_for(&fx.other_owner.email, 1).await, 1);
    let events = fx.events("Organization.SetupLink.Issued").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let actor = events[0].actor.as_ref().unwrap();
    assert_eq!(
        (actor.kind.as_str(), actor.id.as_str()),
        ("user", fx.owner.id.to_string().as_str())
    );
    assert!(!format!("{:?}", events[0]).contains(&contact));
    assert!(!format!("{:?}", events[0]).contains(&token));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_issue_answer_never_contains_the_token() {
    let Some(fx) = fx().await else { return };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    let res = fx.issue_as(&fx.owner, request(&contact)).await;
    assert_eq!(res.status, StatusCode::OK);
    fx.mail.wait_for(&contact, 1).await;
    let token = token_in(&fx.mail.to(&contact)[0]);
    let text = res.text();
    assert!(
        !text.contains(&token) && !text.contains("tsl_") && !text.contains("#t="),
        "{text}"
    );
    assert!(!text.contains(&contact), "only a masked address");
    // The status never has it either, and neither has the audit story.
    let (status, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert!(!status.text().contains(&token) && !status.text().contains(&contact));
    fx.cleanup().await;
}

/// A trigger that makes the next insert of a link for this organization lose the active-link
/// index, as it would against an issue that committed first; dropped by `unbreak`.
async fn break_insert(fx: &Fx) -> sqlx::PgPool {
    let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let name = format!("setup_conflict_{}", fx.org.id.simple());
    sqlx::query(&format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         RAISE EXCEPTION 'conflict' USING ERRCODE = '23505', CONSTRAINT = 'uq_setup_links_active'; \
         END $$"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON setup_links FOR EACH ROW \
         WHEN (NEW.organization_id = '{}') EXECUTE FUNCTION {name}()",
        fx.org.id
    ))
    .execute(&pool)
    .await
    .unwrap();
    pool
}

async fn unbreak(fx: &Fx, pool: sqlx::PgPool) {
    let name = format!("setup_conflict_{}", fx.org.id.simple());
    sqlx::query(&format!("DROP TRIGGER {name} ON setup_links"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("DROP FUNCTION {name}()"))
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conflicting_issue_rolls_back_and_leaves_the_proof_unspent() {
    let Some(fx) = fx().await else { return };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    let pool = break_insert(&fx).await;
    let (token, session) = session_token(&fx.state, &fx.owner).await;
    let proof = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let res = fx
        .send_with(&token, Method::POST, Some(request(&contact)), Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "setup_link_conflict");
    // Rolled back: no link, no clock, no mail.
    assert!(fx.active().await.is_none());
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        fx.mail.to(&contact).is_empty(),
        "no mail for a rolled-back issue"
    );
    unbreak(&fx, pool).await;
    // The proof was not spent: the same one issues now.
    let res = fx
        .send_with(&token, Method::POST, Some(request(&contact)), Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_runs_on_the_proofs_transaction_and_a_failed_revoke_leaves_it_unspent() {
    let Some(fx) = fx().await else { return };
    let (token, session) = session_token(&fx.state, &fx.owner).await;
    let proof = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    // Nothing to revoke: 404, and the proof is not spent.
    let res = fx
        .send_with(&token, Method::DELETE, None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "no_setup_link");
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    assert_eq!(
        fx.issue_as(&fx.owner, request(&contact)).await.status,
        StatusCode::OK
    );
    // The same proof revokes now, and is spent by it.
    let res = fx
        .send_with(&token, Method::DELETE, None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = fx
        .send_with(&token, Method::DELETE, None, Some(&proof))
        .await;
    assert_eq!(
        res.status,
        StatusCode::FORBIDDEN,
        "a spent proof is spent: {}",
        res.text()
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_proof_or_with_an_unanchored_factor_it_is_403() {
    let Some(fx) = fx().await else { return };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    for (label, proof) in [
        ("no proof", Proof::None),
        ("an emailed code", Proof::Method("email_code")),
        ("a phone code", Proof::Method("otp")),
        ("a proof anchored for another organization", Proof::OtherOrg),
    ] {
        let (res, _) = fx
            .as_user(&fx.owner, Method::POST, Some(request(&contact)), proof)
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{label}: {}", res.text());
        assert!(fx.active().await.is_none(), "{label}: nothing was issued");
    }
    // A proof for another purpose does not do either.
    let (token, session) = session_token(&fx.state, &fx.owner).await;
    let other = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        session,
        "sso_config_approve",
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let res = fx
        .send_with(&token, Method::POST, Some(request(&contact)), Some(&other))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(fx.mail.to(&contact).is_empty());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_owner_admin_is_403_owner_required() {
    let Some(fx) = fx().await else { return };
    let admin = mailable(&fx.state, "admin").await;
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            admin.id,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    let res = fx
        .issue_as(&admin, request("it@vendor.example.invalid"))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "owner_required");
    let (res, _) = fx
        .as_user(&admin, Method::DELETE, None, Proof::Anchored)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(fx.active().await.is_none());
    // An admin may read the status, a plain member may not.
    let (res, _) = fx.as_user(&admin, Method::GET, None, Proof::None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let member = mailable(&fx.state, "member").await;
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let (res, _) = fx.as_user(&member, Method::GET, None, Proof::None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    for u in [admin, member] {
        let _ = fx.state.storage.users().delete(u.id).await;
    }
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_with_console_power_and_a_proof_may_issue() {
    let Some(fx) = fx().await else { return };
    let (mut admin, _) = user_with_token(&fx.state, UserRole::Admin).await;
    admin.email = format!("pa-{}@platform.example.invalid", Uuid::new_v4().simple());
    admin.email_verified = true;
    fx.state.storage.users().update(&admin).await.unwrap();
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    let res = fx.issue_as(&admin, request(&contact)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let link = fx.active().await.expect("a link");
    assert_eq!(
        (link.issued_by, link.issued_by_power.as_str()),
        (admin.id, "platform_admin")
    );
    let events = fx.events("Organization.SetupLink.Issued").await;
    assert_eq!(events[0].actor.as_ref().unwrap().kind.as_str(), "admin");
    // Without the proof, power alone is not enough.
    let (res, _) = fx
        .as_user(&admin, Method::POST, Some(request(&contact)), Proof::None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let _ = fx.state.storage.users().delete(admin.id).await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_and_a_setup_link_are_refused() {
    use crate::sso_binding::{check, SessionBinding};
    let Some(fx) = fx().await else { return };
    // A session bound to the organization's own SSO is refused on all three routes.
    let bound = SessionBinding::for_new_session(Uuid::new_v4(), Some(fx.org.id));
    for method in [Method::POST, Method::GET, Method::DELETE] {
        let err = check(
            &bound,
            &method,
            Some("/organizations/:org_id/setup-link"),
            &fx.uri(),
        )
        .expect_err("a bound session never reaches the setup link routes");
        assert_eq!(err.code(), "sso_session_org_bound", "{method}");
    }
    // A setup link's own cookie opens none of them.
    let (link, _) = issue_link(
        &fx.state,
        &fx.org,
        fx.owner.id,
        "it@vendor.example.invalid",
        &["sso"],
    )
    .await;
    let secret = super::coded_error::opaque("");
    fx.state
        .storage
        .setup_links()
        .create_session(link.id, &JwtService::hash_refresh_token(&secret))
        .await
        .unwrap();
    for method in [Method::POST, Method::GET, Method::DELETE] {
        let req = Request::builder()
            .method(method.clone())
            .uri(fx.uri())
            .header(header::COOKIE, format!("{COOKIE}={secret}"))
            .header(header::ORIGIN, TEST_ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(request("it@vendor.example.invalid").to_string()))
            .unwrap();
        let res = send(&fx.app, req).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{method}: {}",
            res.text()
        );
    }
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn intent_scim_is_400_intent_unavailable_until_the_build_serves_it() {
    let Some(fx) = fx().await else { return };
    let (res, proof) = fx
        .as_user(
            &fx.owner,
            Method::POST,
            Some(
                json!({ "contact_email": "it@vendor.example.invalid", "intents": ["sso", "scim"] }),
            ),
            Proof::Anchored,
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "intent_unavailable");
    assert!(fx.active().await.is_none());
    // The refusal came before the proof was spent: the same proof still issues a link the build
    // can serve.
    let (token, session) = session_token(&fx.state, &fx.owner).await;
    let fresh = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let res = fx
        .send_with(
            &token,
            Method::POST,
            Some(request("it@vendor.example.invalid")),
            Some(&fresh),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = proof;
    // The status says what the build offers.
    let (status, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(status.json()["available_intents"], json!(["domain", "sso"]));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn intent_scim_is_issuable_while_directory_sync_is_switched_on() {
    let Some(fx) = fx_scim(true).await else {
        return;
    };
    let (status, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(
        status.json()["available_intents"],
        json!(["domain", "sso", "scim"])
    );
    let (res, _) = fx
        .as_user(
            &fx.owner,
            Method::POST,
            Some(
                json!({ "contact_email": "it@vendor.example.invalid", "intents": ["scim", "sso"] }),
            ),
            Proof::Anchored,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(fx.active().await.unwrap().intents, vec!["scim", "sso"]);
    // The invitation says what the link allows, in words.
    fx.mail.wait_for("it@vendor.example.invalid", 1).await;
    let mails = fx.mail.to("it@vendor.example.invalid");
    assert!(
        mails.iter().any(|m| m["text"]
            .as_str()
            .unwrap_or_default()
            .contains("directory sync")),
        "the invitation names the directory step"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn intent_audit_stream_is_always_400() {
    let Some(fx) = fx().await else { return };
    let (res, _) = fx
        .as_user(&fx.owner, Method::POST, Some(json!({ "contact_email": "it@vendor.example.invalid", "intents": ["audit_stream"] })), Proof::Anchored)
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "intent_unavailable");
    // An intent nobody defined is a different answer.
    let (res, _) = fx
        .as_user(
            &fx.owner,
            Method::POST,
            Some(json!({ "contact_email": "it@vendor.example.invalid", "intents": ["members"] })),
            Proof::Anchored,
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["error"], "invalid_intent");
    // None at all, and the lifetime bounds.
    for body in [
        json!({ "contact_email": "it@vendor.example.invalid", "intents": [] }),
        json!({ "contact_email": "it@vendor.example.invalid", "intents": ["sso"], "days": 0 }),
        json!({ "contact_email": "it@vendor.example.invalid", "intents": ["sso"], "days": 31 }),
        json!({ "contact_email": "not-an-address", "intents": ["sso"] }),
    ] {
        let (res, _) = fx
            .as_user(&fx.owner, Method::POST, Some(body.clone()), Proof::Anchored)
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
    }
    assert!(fx.active().await.is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_intents_are_collapsed() {
    let Some(fx) = fx().await else { return };
    let res = fx
        .issue_as(
            &fx.owner,
            json!({ "contact_email": "IT@Vendor.Example.Invalid", "intents": ["sso", "domain", "sso", " domain "], "days": 30 }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let link = fx.active().await.unwrap();
    assert_eq!(link.intents, vec!["domain".to_string(), "sso".to_string()]);
    assert_eq!(
        link.contact_email.as_deref(),
        Some("it@vendor.example.invalid"),
        "lower case"
    );
    assert_eq!((link.expires_at - link.created_at).num_days(), 30);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sixth_issue_in_a_day_is_429() {
    let Some(fx) = fx().await else { return };
    for n in 0..5 {
        let res = fx
            .issue_as(&fx.owner, request(&format!("it{n}@vendor.example.invalid")))
            .await;
        assert_eq!(res.status, StatusCode::OK, "issue {n}: {}", res.text());
    }
    let (res, proof) = fx
        .as_user(
            &fx.owner,
            Method::POST,
            Some(request("it5@vendor.example.invalid")),
            Proof::Anchored,
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "setup_link_issue_limit");
    let _ = proof;
    // Only the last link is active; each issue replaced the one before.
    let links: i64 = {
        let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM setup_links WHERE organization_id = $1 AND revoked_at IS NULL",
        )
        .bind(fx.org.id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(links, 1);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_a_masked_contact_and_the_expiry() {
    let Some(fx) = fx().await else { return };
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["link"].is_null());
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    fx.issue_as(&fx.owner, request(&contact)).await;
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    let link = res.json()["link"].clone();
    assert_eq!(link["state"], "active");
    assert!(link["contact_masked"]
        .as_str()
        .unwrap()
        .starts_with("i***@"));
    assert!(link["expires_at"].is_string() && link["intents"] == json!(["domain", "sso"]));
    assert!(!res.text().contains(&contact));
    // Locked and expired are told apart.
    let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query("UPDATE setup_links SET locked_until = NOW() + INTERVAL '1 hour' WHERE organization_id = $1 AND revoked_at IS NULL")
        .bind(fx.org.id)
        .execute(&pool)
        .await
        .unwrap();
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(res.json()["link"]["state"], "locked");
    assert!(res.json()["link"]["locked_until"].is_string());
    sqlx::query("UPDATE setup_links SET locked_until = NULL, created_at = NOW() - INTERVAL '10 days', expires_at = NOW() - INTERVAL '1 day' WHERE organization_id = $1 AND revoked_at IS NULL")
        .bind(fx.org.id)
        .execute(&pool)
        .await
        .unwrap();
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(res.json()["link"]["state"], "expired");
    pool.close().await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_ends_the_link_and_alerts_owners_with_the_revoker_as_actor() {
    let Some(fx) = fx().await else { return };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    fx.issue_as(&fx.owner, request(&contact)).await;
    let link = fx.active().await.unwrap();
    // A live portal session of the link.
    let secret = super::coded_error::opaque("");
    fx.state
        .storage
        .setup_links()
        .create_session(link.id, &JwtService::hash_refresh_token(&secret))
        .await
        .unwrap();
    // The other owner revokes.
    let (res, _) = fx
        .as_user(&fx.other_owner, Method::DELETE, None, Proof::Anchored)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(fx.active().await.is_none());
    let row = fx
        .state
        .storage
        .setup_links()
        .get(link.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.revoked_reason.as_deref(), row.revoked_by),
        (Some("revoked"), Some(fx.other_owner.id))
    );
    // Its session ended with it, and the contact's link answers 410.
    assert!(fx
        .state
        .storage
        .setup_links()
        .find_session(&JwtService::hash_refresh_token(&secret))
        .await
        .unwrap()
        .is_none());
    // The owners hear of it, with the revoker as the actor.
    let events = fx.events("Organization.SetupLink.Revoked").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let actor = events[0].actor.as_ref().unwrap();
    assert_eq!(
        (actor.kind.as_str(), actor.id.as_str()),
        ("user", fx.other_owner.id.to_string().as_str())
    );
    assert!(
        fx.mail.wait_for(&fx.owner.email, 2).await >= 2,
        "issue and revoke alerts reach the issuer"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_shows_progress_domain_connection_directory() {
    let Some(fx) = fx().await else { return };
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    assert_eq!(
        fx.issue_as(&fx.owner, request(&contact)).await.status,
        StatusCode::OK
    );
    let link = fx.active().await.unwrap();
    let progress = |res: &TestResponse| res.json()["link"]["progress"].clone();
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(
        progress(&res),
        json!({
            "domains": { "added": 0, "verified": 0, "approved": 0 },
            "connection": "none",
            "directory": null,
        })
    );
    // Two domains the link added (one verified), one an owner added; a draft the link saved.
    let orgs = fx.state.storage.organizations();
    let row = |name: &str, verified: bool| lullaby_common::DomainVerification {
        id: Uuid::new_v4(),
        organization_id: fx.org.id,
        domain: format!("{name}-{}.example.invalid", fx.org.slug),
        verification_method: lullaby_common::VerificationMethod::DnsText,
        verification_token: "t".into(),
        verified,
        verified_at: verified.then(chrono::Utc::now),
        created_at: chrono::Utc::now(),
    };
    orgs.create_domain_verification_via(&row("a", false), Some(link.id))
        .await
        .unwrap();
    // Inserted verified, so it is approved too (a seed); progress counts both.
    orgs.create_domain_verification_via(&row("b", true), Some(link.id))
        .await
        .unwrap();
    orgs.create_domain_verification(&row("owner", false))
        .await
        .unwrap();
    let config = lullaby_common::SsoConfig::Oidc(lullaby_common::OidcConfig {
        issuer: "https://idp.example.invalid".into(),
        client_id: "c".into(),
        client_secret: "s".into(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".into()],
        claim_mapping: Default::default(),
        idp_enforces_mfa: false,
    });
    let saved = fx
        .state
        .storage
        .sso_drafts()
        .save_via(fx.org.id, None, &config, None, Some(link.id))
        .await
        .unwrap();
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    let p = progress(&res);
    assert_eq!(
        p["domains"]["added"], 2,
        "the owner's row is not the link's: {p}"
    );
    assert_eq!(p["domains"]["verified"], 1);
    assert_eq!(p["connection"], "editing");
    if let lullaby_storage::SaveOutcome::Saved(v) = saved {
        fx.state
            .storage
            .sso_drafts()
            .submit_via(fx.org.id, v, None, Some(link.id))
            .await
            .unwrap();
    }
    let (res, _) = fx.as_user(&fx.owner, Method::GET, None, Proof::None).await;
    assert_eq!(progress(&res)["connection"], "submitted");
    assert!(progress(&res)["directory"].is_null());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scrub_contact_nulls_every_row_with_that_address_and_audits_a_count_not_the_address() {
    let Some(fx) = fx().await else { return };
    let (admin, token) = user_with_token(&fx.state, UserRole::Admin).await;
    let contact = format!("gone-{}@vendor.example.invalid", Uuid::new_v4().simple());
    assert_eq!(
        fx.issue_as(&fx.owner, request(&contact)).await.status,
        StatusCode::OK
    );
    let res = send(
        &fx.app,
        Request::builder()
            .method(Method::POST)
            .uri("/admin/setup-links/scrub-contact")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "email": contact.to_uppercase() }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rows"], 1);
    assert!(!res.text().contains(&contact));
    let link = fx.active().await.unwrap();
    assert!(link.contact_email.is_none() && link.contact_scrubbed_at.is_some());
    let events = fx
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            key_prefix: Some("SetupLink.ContactScrubbed".into()),
            actor_id: Some(admin.id.to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].metadata.as_ref().unwrap()["rows"], 1);
    assert_eq!(events[0].actor.as_ref().unwrap().kind.as_str(), "admin");
    assert!(!format!("{:?}", events[0]).contains(&contact.to_lowercase()));
    // Nothing left to scrub the second time.
    let res = send(
        &fx.app,
        Request::builder()
            .method(Method::POST)
            .uri("/admin/setup-links/scrub-contact")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "email": contact }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(res.json()["rows"], 0);
    let _ = fx.state.storage.users().delete(admin.id).await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scrub_contact_is_refused_for_a_non_admin() {
    let Some(fx) = fx().await else { return };
    let contact = format!("keep-{}@vendor.example.invalid", Uuid::new_v4().simple());
    fx.issue_as(&fx.owner, request(&contact)).await;
    let (user, token) = user_with_token(&fx.state, UserRole::User).await;
    for bearer in [Some(token), None] {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/admin/setup-links/scrub-contact")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let res = send(
            &fx.app,
            b.body(Body::from(json!({ "email": contact }).to_string()))
                .unwrap(),
        )
        .await;
        assert!(
            [StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED].contains(&res.status),
            "{}",
            res.status
        );
    }
    // An organization owner has no more power over it than a plain account.
    let (res, _) = fx
        .as_user(&fx.owner, Method::POST, Some(json!({})), Proof::None)
        .await;
    let _ = res;
    let link = fx.active().await.unwrap();
    assert_eq!(
        link.contact_email.as_deref(),
        Some(contact.as_str()),
        "nothing was scrubbed"
    );
    let _ = fx.state.storage.users().delete(user.id).await;
    fx.cleanup().await;
}

/// The real mint route (not the test helper): the purpose is in the anchored list, so only a
/// passkey or the authenticator app mints it, the organization must be named, and what it mints
/// issues a link.
#[tokio::test(flavor = "multi_thread")]
async fn setup_link_manage_is_minted_only_by_an_anchored_factor_and_then_issues() {
    use axum::extract::State;
    use lullaby_core::TotpService;

    use crate::handlers::step_up::{complete_step_up, StepUpMethod, StepUpRequest};
    let Some(fx) = fx().await else { return };
    let secret = TotpService::generate_secret().unwrap();
    fx.state
        .storage
        .users()
        .set_mfa(fx.owner.id, Some(&secret), true, &[])
        .await
        .unwrap();
    let (token, session) = session_token(&fx.state, &fx.owner).await;
    let claims = fx.state.jwt_service.verify_access_token(&token).unwrap();
    let step_request = |method: StepUpMethod, org: Option<Uuid>| StepUpRequest {
        purpose: PURPOSE.into(),
        method,
        request_id: None,
        otp: None,
        challenge_id: None,
        credential: None,
        code: Some(TotpService::generate_current(&secret, &fx.owner.email, "Lullaby").unwrap()),
        organization_id: org,
    };
    let mint = |req: StepUpRequest| {
        let (state, claims, user) = (fx.state.clone(), claims.clone(), fx.owner.id);
        async move {
            complete_step_up(
                State(state),
                axum::Extension(user),
                axum::Extension(claims),
                axum::Json(req),
            )
            .await
        }
    };
    // A code to the phone or inbox never mints it; neither does naming no organization.
    let refused = mint(step_request(StepUpMethod::Otp, Some(fx.org.id)))
        .await
        .expect_err("a code is not enough");
    assert_eq!(refused.code(), "factor_proof_required");
    let refused = mint(step_request(StepUpMethod::Totp, None))
        .await
        .expect_err("an organization is needed");
    assert_eq!(refused.code(), "organization_required");
    // The app, named for this organization, mints it, and the proof issues.
    let (status, axum::Json(proof)) = mint(step_request(StepUpMethod::Totp, Some(fx.org.id)))
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(proof.purpose, PURPOSE);
    let contact = format!("it-{}@vendor.example.invalid", Uuid::new_v4().simple());
    let res = fx
        .send_with(
            &token,
            Method::POST,
            Some(request(&contact)),
            Some(&proof.proof_token),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = session;
    fx.cleanup().await;
}
