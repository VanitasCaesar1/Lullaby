//! The setup-link portal's front door: a code to the contact, a
//! cookie, a lock that never revokes, and the middleware that keeps the setup cookie and Lullaby's
//! own credentials apart.
//!
//! DB-backed, most with a real Redis for the codes and budgets and a stand-in for the mail
//! provider (`security_alert_tests::mail_stub`). Each test returns at once without
//! `LULLABY_TEST_DATABASE_URL` or, where it needs one, a `redis-server`; both fail under
//! `LULLABY_REQUIRE_DB=1` / `LULLABY_REQUIRE_REDIS=1`.
//!
//! Error bodies of the portal are coded: `{"error": "<code>", "message": "<text>"}`.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::{MemberRole, Organization, OrganizationMember, User, UserRole};
use lullaby_core::JwtService;
use lullaby_storage::setup_links::{IssuedByPower, NewSetupLink, RevokeReason, SetupLink};
use serde_json::{json, Value};
use tokio::sync::Barrier;
use uuid::Uuid;

use super::security_alert_tests::{mail_config, mail_stub, Mail};
use crate::handlers::sign_in_experience::tests::user_with_token;
use crate::test_support::{
    app_for, send, test_database_url, test_state_with, test_state_with_redis, FakeProbe, TestRedis,
    TestResponse, TEST_ORIGIN,
};
use crate::AppState;

pub(crate) const COOKIE: &str = "__Host-lullaby_setup";

pub(super) struct Fx {
    pub state: AppState,
    pub app: Router,
    pub mail: Mail,
    pub org: Organization,
    pub owner: User,
    /// The issuer: an owner of the organization, with an address of their own.
    pub contact: String,
    pub link: SetupLink,
    pub token: String,
    /// Answers the domain-verification lookups.
    pub probe: Arc<FakeProbe>,
    pub _redis: Option<TestRedis>,
}

/// A state with a mail stub and a live cache, or `None` (skip) without a database or Redis.
pub(super) async fn state_with_cache() -> Option<(AppState, Mail, TestRedis)> {
    test_database_url()?;
    let (base, mail) = mail_stub().await;
    let (state, redis) = test_state_with_redis(mail_config(base)).await?;
    Some((state, mail, redis))
}

/// An organization with one owner, no SSO, and an active link for `intents` (7 days).
pub(super) async fn seed(
    state: AppState,
    mail: Mail,
    redis: Option<TestRedis>,
    intents: &[&str],
) -> Fx {
    let mut state = state;
    let probe = Arc::new(FakeProbe::default());
    state.domain_probe = probe.clone();
    let (owner, _) = user_with_token(&state, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Setup {tag}"), format!("setup-{tag}"), owner.id);
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(
            org.id,
            owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    let contact = format!("it-{tag}@vendor.example.invalid");
    let (link, token) = issue_link(&state, &org, owner.id, &contact, intents).await;
    let app = app_for(state.clone()).await;
    Fx {
        state,
        app,
        mail,
        org,
        owner,
        contact,
        link,
        token,
        probe,
        _redis: redis,
    }
}

/// Issue a link through the store, as the issue route will, and return it with its token.
pub(super) async fn issue_link(
    state: &AppState,
    org: &Organization,
    issuer: Uuid,
    contact: &str,
    intents: &[&str],
) -> (SetupLink, String) {
    let token = super::coded_error::opaque("lsl_");
    let hash = JwtService::hash_refresh_token(&token);
    let mut tx = state.storage.begin().await.unwrap();
    let link = state
        .storage
        .setup_links()
        .issue_in(
            &mut tx,
            &NewSetupLink {
                organization_id: org.id,
                token_hash: &hash,
                contact_email: contact,
                intents: intents.iter().map(|s| s.to_string()).collect(),
                issued_by: issuer,
                power: IssuedByPower::Owner,
                days: 7,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    tx.commit().await.unwrap();
    (link, token)
}

impl Fx {
    pub async fn cleanup(&self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        let _ = self.state.storage.users().delete(self.owner.id).await;
    }

    /// A request to the portal from the issuer origin.
    pub async fn call(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        self.call_from(method, uri, cookie, body, Some(TEST_ORIGIN), "49.36.10.21")
            .await
    }

    pub async fn call_from(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
        origin: Option<&str>,
        ip: &str,
    ) -> TestResponse {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-real-ip", ip)
            .header(header::USER_AGENT, "setup-test/1");
        if let Some(origin) = origin {
            b = b.header(header::ORIGIN, origin);
        }
        if let Some(cookie) = cookie {
            b = b.header(header::COOKIE, format!("{COOKIE}={cookie}"));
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

    pub async fn open(&self) -> TestResponse {
        self.open_with(&self.token).await
    }

    pub async fn open_with(&self, token: &str) -> TestResponse {
        self.call(
            Method::POST,
            "/setup/open",
            None,
            Some(json!({ "token": token })),
        )
        .await
    }

    /// Ask for a code and return `(request_id, the six digits mailed)`.
    pub async fn code(&self) -> (String, String) {
        let before = self.mail.to(&self.contact).len();
        let res = self.open().await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let request_id = res.json()["request_id"].as_str().unwrap().to_string();
        (request_id, self.mailed_code(before).await)
    }

    /// The code in the mail to the contact that arrived after `before` mails.
    pub async fn mailed_code(&self, before: usize) -> String {
        assert!(
            self.mail.wait_for(&self.contact, before + 1).await > before,
            "no code was mailed to the contact"
        );
        let mails = self.mail.to(&self.contact);
        six_digits(mails.last().unwrap()["text"].as_str().unwrap()).expect("a code in the mail")
    }

    pub async fn verify(&self, request_id: &str, code: &str) -> TestResponse {
        self.verify_token(&self.token, request_id, code).await
    }

    pub async fn verify_token(&self, token: &str, request_id: &str, code: &str) -> TestResponse {
        self.call(
            Method::POST,
            "/setup/verify",
            None,
            Some(json!({ "token": token, "request_id": request_id, "code": code })),
        )
        .await
    }

    /// Open, read the code and verify: the cookie secret of a live portal session.
    pub async fn session(&self) -> String {
        let (request_id, code) = self.code().await;
        let res = self.verify(&request_id, &code).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        cookie_secret(&res).expect("a setup cookie")
    }

    pub async fn link_now(&self) -> SetupLink {
        self.state
            .storage
            .setup_links()
            .get(self.link.id)
            .await
            .unwrap()
            .unwrap()
    }

    pub async fn events(&self, key: &str) -> Vec<lullaby_common::audit::StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                organization_id: Some(self.org.id),
                key_prefix: Some(key.to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    pub async fn raw_sql(&self, sql: &str) {
        let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query(sql)
            .bind(self.link.id)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }
}

pub(crate) fn six_digits(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start == 6 {
                return Some(text[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

/// The secret of the setup cookie a response sets.
pub(crate) fn cookie_secret(res: &TestResponse) -> Option<String> {
    res.headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix(&format!("{COOKIE}=")))
        .and_then(|rest| rest.split(';').next())
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

fn error_code(res: &TestResponse) -> String {
    res.json()["error"].as_str().unwrap_or_default().to_string()
}

fn wrong(code: &str) -> String {
    if code == "000000" { "111111" } else { "000000" }.to_string()
}

// ── Opening and the code ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_link_shows_only_a_masked_address() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain", "sso"]).await;
    let res = fx.open().await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let masked = body["contact_masked"].as_str().unwrap();
    assert!(
        masked.starts_with("i***@vendor.example.invalid"),
        "{masked}"
    );
    assert!(
        !res.text().contains(&fx.contact),
        "the address is never shown"
    );
    // Only these two fields: no organization, intents or expiry before the code verifies.
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["contact_masked", "request_id"], "{body}");
    assert!(!res.text().contains(&fx.org.name));
    assert!(res
        .headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("no-store")));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_org_name_appears_only_after_the_code_verifies() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain", "sso"]).await;
    let (request_id, code) = fx.code().await;

    // Without the cookie the state is refused and says nothing of the organization.
    let res = fx.call(Method::GET, "/setup/state", None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(!res.text().contains(&fx.org.name));
    // A wrong code reveals nothing either.
    let res = fx.verify(&request_id, &wrong(&code)).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(!res.text().contains(&fx.org.name));

    let res = fx.verify(&request_id, &code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["org"]["name"], fx.org.name);
    assert_eq!(body["org"]["slug"], fx.org.slug);
    assert!(body["org"]["kind"].is_string(), "{body}");
    assert_eq!(body["intents"], json!(["domain", "sso"]));
    assert!(body["expires_at"].is_string());
    let cookie = cookie_secret(&res).expect("the cookie");
    let state = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(state.status, StatusCode::OK, "{}", state.text());
    assert_eq!(state.json()["org"]["name"], fx.org.name);
    assert_eq!(state.json()["fresh"], false);
    // The success is recorded: the link's last verification, and no address in the audit row.
    assert!(fx.link_now().await.last_verified_at.is_some());
    let events = fx.events("Organization.SetupLink.Verified").await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].actor.as_ref().unwrap().kind.as_str(),
        "setup_link"
    );
    assert!(!format!("{:?}", events[0]).contains(&fx.contact));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_expired_or_unknown_token_is_410() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let unknown = fx.open_with(&super::coded_error::opaque("lsl_")).await;
    assert_eq!(unknown.status, StatusCode::GONE, "{}", unknown.text());
    assert_eq!(error_code(&unknown), "setup_link_unavailable");

    // Expired: past its expiry, not revoked.
    fx.raw_sql(
        "UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', \
         expires_at = NOW() - INTERVAL '1 day' WHERE id = $1",
    )
    .await;
    let expired = fx.open().await;
    assert_eq!(expired.status, StatusCode::GONE);
    let verify = fx.verify(&Uuid::new_v4().to_string(), "123456").await;
    assert_eq!(verify.status, StatusCode::GONE);

    // Revoked.
    let fx2 = seed(fx.state.clone(), fx.mail.clone(), None, &["domain"]).await;
    let mut tx = fx2.state.storage.begin().await.unwrap();
    fx2.state
        .storage
        .setup_links()
        .revoke_in(&mut tx, fx2.org.id, None, RevokeReason::Revoked)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let revoked = fx2.open().await;
    assert_eq!(revoked.status, StatusCode::GONE);

    // The three answers are the same, so a revoked link cannot be told from a made-up one.
    assert_eq!(unknown.json(), expired.json());
    assert_eq!(unknown.json(), revoked.json());
    assert!(fx.mail.to(&fx.contact).is_empty() && fx.mail.to(&fx2.contact).is_empty());
    fx2.cleanup().await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_counts_and_an_expired_unknown_or_foreign_one_does_not() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let (request_id, code) = fx.code().await;

    let res = fx.verify(&request_id, &wrong(&code)).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&res), "setup_code_invalid");
    assert_eq!(fx.link_now().await.failed_codes, 1, "a wrong code counts");

    // An unknown request id: refused, not counted.
    let res = fx.verify(&Uuid::new_v4().to_string(), &code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // A malformed one too.
    let res = fx.verify("not-a-uuid", &code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // An expired code: its keys are gone, the bound id is still the link's.
    fx.state
        .cache
        .delete(&format!("email_otp:{request_id}"))
        .await
        .unwrap();
    let res = fx.verify(&request_id, &code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(fx.link_now().await.failed_codes, 1, "none of those counted");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_mailed_for_another_link_or_an_older_code_is_refused_and_not_counted() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let a = seed(state, mail, Some(redis), &["domain"]).await;
    // A second organization whose link names the same contact.
    let b = seed(a.state.clone(), a.mail.clone(), None, &["domain"]).await;
    let (link_b, token_b) = {
        let mut tx = a.state.storage.begin().await.unwrap();
        a.state
            .storage
            .setup_links()
            .revoke_in(&mut tx, b.org.id, None, RevokeReason::Revoked)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        issue_link(&a.state, &b.org, b.owner.id, &a.contact, &["domain"]).await
    };

    let (id_a, code_a) = a.code().await;
    // Link B's code request, for the same address.
    let before = a.mail.to(&a.contact).len();
    let res = b.open_with(&token_b).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let id_b = res.json()["request_id"].as_str().unwrap().to_string();
    let code_b = a.mailed_code(before).await;

    // A's code (and request id) at link B, and B's at A: refused, uncounted.
    for (token, id, code) in [(&token_b, &id_a, &code_a), (&a.token, &id_b, &code_b)] {
        let res = a.verify_token(token, id, code).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    assert_eq!(a.link_now().await.failed_codes, 0);
    assert_eq!(
        a.state
            .storage
            .setup_links()
            .get(link_b.id)
            .await
            .unwrap()
            .unwrap()
            .failed_codes,
        0
    );

    // An older code at the same link: a second request supersedes the first.
    let (id_new, code_new) = a.code().await;
    let res = a.verify(&id_a, &code_a).await;
    assert_eq!(
        res.status,
        StatusCode::UNAUTHORIZED,
        "the older code is refused"
    );
    assert_eq!(a.link_now().await.failed_codes, 0, "and not counted");
    assert_eq!(a.verify(&id_new, &code_new).await.status, StatusCode::OK);
    b.cleanup().await;
    a.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_down_refuses_open_and_verify() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    // The default test cache is disabled.
    let state = test_state_with(mail_config(base)).await;
    let fx = seed(state, mail, None, &["domain"]).await;
    let res = fx.open().await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    let res = fx.verify(&Uuid::new_v4().to_string(), "123456").await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert!(fx.mail.to(&fx.contact).is_empty());
    assert_eq!(fx.link_now().await.failed_codes, 0);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_simultaneous_verifies_one_wins_and_the_loser_is_503_and_uncounted() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = Arc::new(seed(state, mail, Some(redis), &["domain"]).await);
    let (request_id, code) = fx.code().await;
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (fx, barrier, id, code) = (
            fx.clone(),
            barrier.clone(),
            request_id.clone(),
            code.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            fx.verify(&id, &code).await
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap().status);
    }
    statuses.sort();
    // One session; the loser either saw the code gone (401) or failed to consume it (503): never
    // a second session and never a count.
    assert_eq!(statuses[0], StatusCode::OK, "{statuses:?}");
    assert!(
        [StatusCode::UNAUTHORIZED, StatusCode::SERVICE_UNAVAILABLE].contains(&statuses[1]),
        "{statuses:?}"
    );
    assert_eq!(
        fx.link_now().await.failed_codes,
        0,
        "the loser is not counted"
    );
    fx.cleanup().await;
}

// ── The lock ────────────────────────────────────────────────────────────────────

async fn ten_wrong(fx: &Fx) -> Vec<StatusCode> {
    let mut statuses = Vec::new();
    // A code takes five guesses, so two codes make ten wrong ones.
    for _ in 0..2 {
        let (request_id, code) = fx.code().await;
        for _ in 0..5 {
            statuses.push(fx.verify(&request_id, &wrong(&code)).await.status);
        }
    }
    statuses
}

#[tokio::test(flavor = "multi_thread")]
async fn ten_wrong_codes_lock_and_never_revoke() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let statuses = ten_wrong(&fx).await;
    assert_eq!(statuses[..9], [StatusCode::UNAUTHORIZED; 9], "{statuses:?}");
    assert_eq!(
        statuses[9],
        StatusCode::TOO_MANY_REQUESTS,
        "the tenth locks"
    );
    let link = fx.link_now().await;
    assert!(link.locked_until.is_some_and(|t| t > chrono::Utc::now()));
    assert_eq!(link.lock_count, 1);
    assert!(link.revoked_at.is_none(), "a lock never revokes");
    let res = fx.open().await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error_code(&res), "setup_link_locked");
    assert!(
        res.headers.get(header::RETRY_AFTER).is_some(),
        "Retry-After names the end"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lock_alerts_the_issuer_and_owners_exactly_once_under_simultaneous_failures() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = Arc::new(seed(state, mail, Some(redis), &["domain"]).await);
    // Give the issuer (the owner) an address that is not the organization's.
    let mut owner = fx.owner.clone();
    owner.email = format!("issuer-{}@example.invalid", Uuid::new_v4().simple());
    owner.email_verified = true;
    fx.state.storage.users().update(&owner).await.unwrap();
    let (request_id, code) = fx.code().await;
    fx.raw_sql("UPDATE setup_links SET failed_codes = 9 WHERE id = $1")
        .await;
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (fx, barrier, id, code) = (
            fx.clone(),
            barrier.clone(),
            request_id.clone(),
            wrong(&code),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            fx.verify(&id, &code).await.status
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(fx.mail.wait_for(&owner.email, 1).await, 1);
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    assert_eq!(
        fx.mail.to(&owner.email).len(),
        1,
        "one mail to the issuer, who is the owner"
    );
    let events = fx.events("Organization.SetupLink.Locked").await;
    assert_eq!(events.len(), 1, "one lock event: {events:?}");
    let actor = events[0].actor.as_ref().expect("the link is the actor");
    assert_eq!(actor.kind.as_str(), "setup_link");
    assert_eq!(actor.id, fx.link.id.to_string());
    assert!(!format!("{:?}", events[0]).contains(&fx.contact));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_link_sends_no_code_and_verifies_no_code() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let (request_id, code) = fx.code().await;
    let mails = fx.mail.to(&fx.contact).len();
    fx.raw_sql("UPDATE setup_links SET locked_until = NOW() + INTERVAL '1 hour', lock_count = 1 WHERE id = $1").await;

    let res = fx.open().await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    // The right code, while locked: refused first, no guess made, no session.
    let res = fx.verify(&request_id, &code).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(error_code(&res), "setup_link_locked");
    assert!(cookie_secret(&res).is_none());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(fx.mail.to(&fx.contact).len(), mails, "no code was sent");
    assert_eq!(fx.link_now().await.failed_codes, 0);
    // The code was not consumed: once the lock ends, it still verifies.
    fx.raw_sql("UPDATE setup_links SET locked_until = NOW() - INTERVAL '1 second' WHERE id = $1")
        .await;
    assert_eq!(fx.verify(&request_id, &code).await.status, StatusCode::OK);
    fx.cleanup().await;
}

/// Ten guesses have been counted and not all of them answered, so the lock has not landed yet.
/// A right code that arrives now was made after the cap: it opens nothing (finding m1).
#[tokio::test(flavor = "multi_thread")]
async fn a_guess_past_the_cap_is_refused_even_before_the_lock_lands() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let (request_id, code) = fx.code().await;
    fx.raw_sql("UPDATE setup_links SET failed_codes = 10 WHERE id = $1")
        .await;
    let res = fx.verify(&request_id, &code).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(cookie_secret(&res).is_none(), "no session");
    // Not consumed: after the window it still verifies.
    fx.raw_sql("UPDATE setup_links SET failed_codes = 0 WHERE id = $1")
        .await;
    assert_eq!(fx.verify(&request_id, &code).await.status, StatusCode::OK);
    fx.cleanup().await;
}

/// Many guesses at once: the link admits only what is left of its ten, and once the lock lands the
/// right code gets no session.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_wrong_guesses_past_the_cap_leave_no_way_in() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = Arc::new(seed(state, mail, Some(redis), &["domain"]).await);
    let (request_id, code) = fx.code().await;
    // Five wrong codes already counted (only the newest code answers, and takes five guesses).
    fx.raw_sql("UPDATE setup_links SET failed_codes = 5 WHERE id = $1")
        .await;
    let barrier = Arc::new(Barrier::new(15));
    let mut tasks = Vec::new();
    for _ in 0..15 {
        let (fx, barrier, id, code) = (
            fx.clone(),
            barrier.clone(),
            request_id.clone(),
            wrong(&code),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            fx.verify(&id, &code).await.status
        }));
    }
    let mut unauthorized = 0;
    for t in tasks {
        if t.await.unwrap() == StatusCode::UNAUTHORIZED {
            unauthorized += 1;
        }
    }
    assert!(
        unauthorized <= 4,
        "{unauthorized} guesses were checked past the cap"
    );
    assert!(fx.link_now().await.is_locked(chrono::Utc::now()));
    let res = fx.verify(&request_id, &code).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(cookie_secret(&res).is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_does_not_end_a_live_session() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    ten_wrong(&fx).await;
    assert!(fx.link_now().await.is_locked(chrono::Utc::now()));
    let res = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a lock refuses sign-ins, not sessions: {}",
        res.text()
    );
    fx.cleanup().await;
}

// ── Sessions, origin and the two kinds of credential ────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_cross_origin_open_verify_get_and_logout_are_origin_refused() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let evil = Some("https://evil.example");
    for (method, uri, body) in [
        (
            Method::POST,
            "/setup/open",
            Some(json!({ "token": fx.token })),
        ),
        (
            Method::POST,
            "/setup/verify",
            Some(json!({ "token": fx.token, "request_id": Uuid::new_v4(), "code": "123456" })),
        ),
        (Method::GET, "/setup/state", None),
        (Method::DELETE, "/setup/session", None),
    ] {
        let res = fx
            .call_from(
                method.clone(),
                uri,
                Some(&cookie),
                body.clone(),
                evil,
                "49.36.10.22",
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {uri}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "origin_refused", "{method} {uri}");
        // No Origin on a write is refused too (browsers always send one).
        if method != Method::GET {
            let res = fx
                .call_from(
                    method.clone(),
                    uri,
                    Some(&cookie),
                    body,
                    None,
                    "49.36.10.22",
                )
                .await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{method} {uri} without Origin"
            );
        }
    }
    // The session survived all of that.
    let res = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(
        fx.mail.to(&fx.contact).len() == 1,
        "no code was sent by a refused open"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_link_stops_the_session_on_its_next_request() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    assert_eq!(
        fx.call(Method::GET, "/setup/state", Some(&cookie), None)
            .await
            .status,
        StatusCode::OK
    );
    let mut tx = fx.state.storage.begin().await.unwrap();
    fx.state
        .storage
        .setup_links()
        .revoke_in(&mut tx, fx.org.id, Some(fx.owner.id), RevokeReason::Revoked)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let res = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // A link that merely expired (its sessions still exist) stops a session just as hard.
    let fx2 = seed(fx.state.clone(), fx.mail.clone(), None, &["domain"]).await;
    let cookie2 = fx2.session().await;
    fx2.raw_sql(
        "UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', \
         expires_at = NOW() - INTERVAL '1 day' WHERE id = $1",
    )
    .await;
    let res = fx2
        .call(Method::GET, "/setup/state", Some(&cookie2), None)
        .await;
    assert_eq!(res.status, StatusCode::GONE);
    assert_eq!(error_code(&res), "setup_link_unavailable");
    fx2.cleanup().await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lullaby_jwt_never_opens_a_setup_route_and_the_setup_cookie_never_opens_another() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let (user, jwt) = user_with_token(&fx.state, UserRole::User).await;

    // A Lullaby bearer (even a real one) on a setup route.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/setup/state")
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(header::ORIGIN, TEST_ORIGIN)
        .body(Body::empty())
        .unwrap();
    let res = send(&fx.app, req).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&res), "setup_session_required");
    // The setup cookie next to an Authorization header is refused as well.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/setup/state")
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(header::COOKIE, format!("{COOKIE}={cookie}"))
        .header(header::ORIGIN, TEST_ORIGIN)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&fx.app, req).await.status, StatusCode::UNAUTHORIZED);

    // The setup cookie on routes of every other class.
    for (method, uri) in [
        (Method::GET, "/profile".to_string()),
        (Method::GET, "/admin/users".to_string()),
        (Method::GET, format!("/organizations/{}/sso", fx.org.id)),
        (
            Method::GET,
            format!("/organizations/{}/sso/draft", fx.org.id),
        ),
        (Method::GET, "/userinfo".to_string()),
    ] {
        let res = fx.call(method.clone(), &uri, Some(&cookie), None).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}: {}",
            res.text()
        );
    }
    // And the cookie is a different one from the console's.
    assert_ne!(COOKIE, crate::cookies::SESSION_COOKIE);
    let _ = fx.state.storage.users().delete(user.id).await;
    fx.cleanup().await;
}

#[test]
fn no_setup_path_is_in_protected_routes() {
    for route in crate::route_policy::PROTECTED_ROUTES {
        assert!(
            !route.path.starts_with("/setup"),
            "{} {} is a protected route under /setup",
            route.method,
            route.path
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_routes_are_recorded_as_their_own_class() {
    use crate::route_policy::RouteClass;
    let (_, recorded) =
        crate::routes::create_router_recorded(crate::test_support::test_state().await);
    for (method, path) in [
        ("POST", "/setup/open"),
        ("POST", "/setup/verify"),
        ("GET", "/setup/state"),
        ("DELETE", "/setup/session"),
        ("POST", "/setup/fresh-code"),
        ("POST", "/setup/fresh-code/verify"),
    ] {
        assert!(
            recorded
                .iter()
                .any(|r| r.class == RouteClass::Setup && r.method == method && r.path == path),
            "{method} {path} is not recorded as Setup"
        );
    }
    assert!(
        recorded
            .iter()
            .filter(|r| r.path.starts_with("/setup"))
            .all(|r| r.class == RouteClass::Setup),
        "every /setup route is class Setup"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_setup_cookie_is_host_prefixed_secure_with_a_max_age() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let (request_id, code) = fx.code().await;
    let res = fx.verify(&request_id, &code).await;
    let cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|c| c.starts_with(COOKIE))
        .expect("a setup cookie");
    assert!(cookie.starts_with("__Host-lullaby_setup="), "{cookie}");
    for part in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(part), "{cookie} lacks {part}");
    }
    assert!(!cookie.contains("Domain"), "{cookie}");
    let max_age: i64 = cookie
        .split("Max-Age=")
        .nth(1)
        .and_then(|r| r.split(';').next())
        .and_then(|n| n.parse().ok())
        .expect("Max-Age");
    assert!((8 * 3600 - 60..=8 * 3600).contains(&max_age), "{max_age}");
    // Only the hash is stored: the secret is not in the table.
    let secret = cookie_secret(&res).unwrap();
    assert!(secret.len() >= 43, "256 bits of base64url");
    assert!(fx
        .state
        .storage
        .setup_links()
        .find_session(&secret)
        .await
        .unwrap()
        .is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_ends_the_session_and_clears_the_cookie() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let res = fx
        .call(Method::DELETE, "/setup/session", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let cleared = res.headers.get_all(header::SET_COOKIE).iter().any(|v| {
        v.to_str().unwrap().starts_with("__Host-lullaby_setup=;")
            && v.to_str().unwrap().contains("Max-Age=0")
    });
    assert!(cleared, "{:?}", res.headers);
    let res = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // The link itself is untouched: the contact can sign in again.
    assert!(fx.link_now().await.revoked_at.is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_event_from_a_setup_route_carries_the_request_address() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let ip = "49.36.10.77";
    let res = fx
        .call_from(
            Method::POST,
            "/setup/open",
            None,
            Some(json!({ "token": fx.token })),
            Some(TEST_ORIGIN),
            ip,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let events = fx.events("Organization.SetupLink.Opened").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].context.ip.as_deref(), Some(ip));
    assert_eq!(
        events[0].context.user_agent.as_deref(),
        Some("setup-test/1")
    );
    assert_eq!(
        events[0].actor.as_ref().unwrap().kind.as_str(),
        "setup_link"
    );
    assert_eq!(events[0].actor.as_ref().unwrap().name, None);
    fx.cleanup().await;
}

// ── Fresh codes ─────────────────────────────────────────────────────────────────

impl Fx {
    pub(super) async fn fresh_code(&self, cookie: &str) -> (String, String) {
        let before = self.mail.to(&self.contact).len();
        let res = self
            .call(Method::POST, "/setup/fresh-code", Some(cookie), None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let id = res.json()["request_id"].as_str().unwrap().to_string();
        (id, self.mailed_code(before).await)
    }

    pub(super) async fn fresh_verify(&self, cookie: &str, id: &str, code: &str) -> TestResponse {
        self.call(
            Method::POST,
            "/setup/fresh-code/verify",
            Some(cookie),
            Some(json!({ "request_id": id, "code": code })),
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_code_is_not_a_fresh_code_and_the_reverse() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let (open_id, open_code) = fx.code().await;
    // The open code at the fresh route needs a session: sign in with another code first.
    let cookie = fx.session().await;
    let res = fx.fresh_verify(&cookie, &open_id, &open_code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    let (fresh_id, fresh_code) = fx.fresh_code(&cookie).await;
    // A fresh code at /setup/verify is refused and not counted against the link.
    let res = fx.verify(&fresh_id, &fresh_code).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(fx.link_now().await.failed_codes, 0);
    // And it still works where it belongs.
    let res = fx.fresh_verify(&cookie, &fresh_id, &fresh_code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A second fresh request supersedes the first.
    let (first_id, first_code) = fx.fresh_code(&cookie).await;
    let (second_id, second_code) = fx.fresh_code(&cookie).await;
    assert_eq!(
        fx.fresh_verify(&cookie, &first_id, &first_code)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fx.fresh_verify(&cookie, &second_id, &second_code)
            .await
            .status,
        StatusCode::OK
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_fresh_codes_never_lock_the_link_and_stop_at_ten_an_hour() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let mut statuses = Vec::new();
    for _ in 0..2 {
        let (id, code) = fx.fresh_code(&cookie).await;
        for _ in 0..5 {
            statuses.push(fx.fresh_verify(&cookie, &id, &wrong(&code)).await.status);
        }
    }
    assert_eq!(statuses[..9], [StatusCode::UNAUTHORIZED; 9], "{statuses:?}");
    assert_eq!(
        statuses[9],
        StatusCode::TOO_MANY_REQUESTS,
        "the tenth wrong fresh code stops it"
    );
    // Not one of them touched the link's lock counters.
    let link = fx.link_now().await;
    assert_eq!((link.failed_codes, link.lock_count), (0, 0));
    assert!(link.locked_until.is_none());
    // Until the hour passes even a new fresh code is refused.
    let res = fx
        .call(Method::POST, "/setup/fresh-code", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error_code(&res), "setup_fresh_locked");
    // And the link's own sign-in is unaffected.
    assert_eq!(fx.open().await.status, StatusCode::OK);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_until_expires_after_five_minutes() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let (id, code) = fx.fresh_code(&cookie).await;
    let res = fx.fresh_verify(&cookie, &id, &code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let state = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(state.json()["fresh"], true);
    let until: chrono::DateTime<chrono::Utc> =
        res.json()["fresh_until"].as_str().unwrap().parse().unwrap();
    let left = (until - chrono::Utc::now()).num_seconds();
    assert!(
        (280..=300).contains(&left),
        "five minutes, not {left} seconds"
    );
    // Five minutes on, the session is no longer fresh.
    let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query("UPDATE setup_link_sessions SET fresh_until = NOW() - INTERVAL '1 second' WHERE link_id = $1")
        .bind(fx.link.id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let state = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(state.json()["fresh"], false);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_send_budgets_stop_a_link_at_five_codes_an_hour() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    for _ in 0..5 {
        assert_eq!(fx.open().await.status, StatusCode::OK);
    }
    let res = fx.open().await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(error_code(&res), "rate_limited");
    assert_eq!(fx.mail.to(&fx.contact).len(), 5);
    fx.cleanup().await;
}

// ── The domain step ────────────────────────────────────────────────────────

fn txt_name(domain: &str) -> String {
    format!("_lullaby-verification.{domain}")
}

impl Fx {
    fn domain(&self, label: &str) -> String {
        format!("{label}-{}.example.invalid", self.org.slug)
    }

    async fn add_domain(&self, cookie: &str, domain: &str) -> TestResponse {
        self.call(
            Method::POST,
            "/setup/domains",
            Some(cookie),
            Some(json!({ "domain": domain })),
        )
        .await
    }

    async fn state_of(&self, cookie: &str) -> Value {
        let res = self
            .call(Method::GET, "/setup/state", Some(cookie), None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()
    }

    async fn domain_rows(&self) -> Vec<lullaby_storage::organizations::DomainRow> {
        self.state
            .storage
            .organizations()
            .list_domain_rows(self.org.id)
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_with_intent_domain_adds_a_domain_through_the_core_and_audits_setup_link() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let domain = fx.domain("added");
    let res = fx.add_domain(&cookie, &domain).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["domain"], domain);
    assert_eq!(body["verified"], false);
    assert!(body["verification_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));
    let links = fx
        .state
        .storage
        .organizations()
        .domain_links(fx.org.id)
        .await
        .unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links.values().next(),
        Some(&fx.link.id),
        "the row remembers the link"
    );

    let events = fx.events("Organization.Domain.Added").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let actor = events[0].actor.as_ref().unwrap();
    assert_eq!(actor.kind.as_str(), "setup_link");
    assert_eq!(actor.id, fx.link.id.to_string());
    assert_eq!(actor.name, None);
    // The route's middleware scoped the request, so the core's row carries its address.
    assert_eq!(events[0].context.ip.as_deref(), Some("49.36.10.21"));
    assert_eq!(
        events[0].context.user_agent.as_deref(),
        Some("setup-test/1")
    );
    assert!(!format!("{:?}", events[0])
        .contains(&body["verification_token"].as_str().unwrap().to_string()));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_domain_intent_it_is_403() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["sso"]).await;
    let cookie = fx.session().await;
    let domain = fx.domain("nope");
    let res = fx.add_domain(&cookie, &domain).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(error_code(&res), "intent_not_allowed");
    let row = fx
        .call(
            Method::DELETE,
            &format!("/setup/domains/{}", Uuid::new_v4()),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(row.status, StatusCode::FORBIDDEN);
    let verify = fx
        .call(
            Method::POST,
            &format!("/setup/domains/{}/verify", Uuid::new_v4()),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(verify.status, StatusCode::FORBIDDEN);
    assert!(fx.domain_rows().await.is_empty());
    // The state does not list domains for a link without the intent.
    assert!(fx.state_of(&cookie).await.get("domains").is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_verified_through_a_link_waits_for_owner_approval() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let domain = fx.domain("waits");
    let body = fx.add_domain(&cookie, &domain).await.json();
    let id = body["id"].as_str().unwrap().to_string();
    // Not published yet: pending.
    let res = fx
        .call(
            Method::POST,
            &format!("/setup/domains/{id}/verify"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["verified"], false);
    // Published: the cooldown is forgotten and the probe finds it.
    fx.state
        .cache
        .delete(&format!("domain_verify:{id}"))
        .await
        .unwrap();
    fx.probe.set_txt(
        &txt_name(&domain),
        Ok(vec![body["verification_token"]
            .as_str()
            .unwrap()
            .to_string()]),
    );
    let res = fx
        .call(
            Method::POST,
            &format!("/setup/domains/{id}/verify"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.json()["verified"], true, "{}", res.text());
    // Verified, but not approved: the enterprise clock started when the link was issued, so an
    // owner approves it before it governs a single sign-in.
    let rows = fx.domain_rows().await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].verification.verified);
    assert!(
        rows[0].approval.approved_at.is_none(),
        "an owner must approve it"
    );
    let listed = fx.state_of(&cookie).await["domains"][0].clone();
    assert_eq!(listed["verified"], true);
    assert_eq!(listed["approved"], false);
    let events = fx.events("Organization.Domain.Verified").await;
    assert_eq!(
        events[0].actor.as_ref().unwrap().kind.as_str(),
        "setup_link"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_verification_token_is_shown_only_for_an_unverified_row() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let (pending, done) = (fx.domain("pending"), fx.domain("done"));
    let _ = fx.add_domain(&cookie, &pending).await;
    let body = fx.add_domain(&cookie, &done).await.json();
    let id = body["id"].as_str().unwrap();
    fx.probe.set_txt(
        &txt_name(&done),
        Ok(vec![body["verification_token"]
            .as_str()
            .unwrap()
            .to_string()]),
    );
    let verified = fx
        .call(
            Method::POST,
            &format!("/setup/domains/{id}/verify"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(verified.json()["verified"], true);

    let domains = fx.state_of(&cookie).await["domains"].clone();
    let row = |name: &str| {
        domains
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["domain"] == name)
            .unwrap()
            .clone()
    };
    assert!(row(&pending)["verification_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));
    assert!(row(&pending)["instructions"].is_string());
    let done_row = row(&done);
    assert!(done_row.get("verification_token").is_none(), "{done_row}");
    assert!(done_row.get("instructions").is_none(), "{done_row}");
    // Nor does it show anywhere in the verified row's text.
    assert!(!done_row
        .to_string()
        .contains(body["verification_token"].as_str().unwrap()));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_eleventh_domain_is_refused() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    for n in 0..10 {
        let res = fx.add_domain(&cookie, &fx.domain(&format!("d{n}"))).await;
        assert_eq!(res.status, StatusCode::OK, "domain {n}: {}", res.text());
    }
    let res = fx.add_domain(&cookie, &fx.domain("d10")).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(error_code(&res), "setup_domain_limit");
    assert_eq!(fx.domain_rows().await.len(), 10);
    fx.cleanup().await;
}

/// Add and delete cannot loop past the ten: the count only goes up (finding m2).
#[tokio::test(flavor = "multi_thread")]
async fn adding_and_deleting_in_a_loop_stops_at_ten() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    for n in 0..10 {
        let res = fx.add_domain(&cookie, &fx.domain(&format!("d{n}"))).await;
        assert_eq!(res.status, StatusCode::OK, "domain {n}: {}", res.text());
        let id = res.json()["id"].as_str().unwrap().to_string();
        let res = fx
            .call(
                Method::DELETE,
                &format!("/setup/domains/{id}"),
                Some(&cookie),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    }
    assert!(fx.domain_rows().await.is_empty());
    let res = fx.add_domain(&cookie, &fx.domain("d10")).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(error_code(&res), "setup_domain_limit");
    assert!(fx.domain_rows().await.is_empty());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_adds_cannot_pass_ten() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = Arc::new(seed(state, mail, Some(redis), &["domain"]).await);
    let cookie = fx.session().await;
    let barrier = Arc::new(Barrier::new(16));
    let mut tasks = Vec::new();
    for n in 0..16 {
        let (fx, barrier, cookie) = (fx.clone(), barrier.clone(), cookie.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            fx.add_domain(&cookie, &fx.domain(&format!("p{n}")))
                .await
                .status
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            StatusCode::OK => ok += 1,
            StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS => {}
            other => panic!("{other}"),
        }
    }
    assert_eq!(ok, 10);
    assert_eq!(fx.domain_rows().await.len(), 10);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_cannot_delete_a_verified_or_an_owner_added_domain() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    // An owner added this one (through the core, as a user).
    let owner_row = crate::handlers::sso::add_domain_core(
        &fx.state,
        crate::handlers::sso_draft::Actor::User(fx.owner.id),
        fx.org.id,
        &fx.domain("owner"),
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    // The link added this one and verified it.
    let mine = fx.add_domain(&cookie, &fx.domain("mine")).await.json();
    let mine_id = mine["id"].as_str().unwrap().to_string();
    fx.probe.set_txt(
        &txt_name(&fx.domain("mine")),
        Ok(vec![mine["verification_token"]
            .as_str()
            .unwrap()
            .to_string()]),
    );
    fx.call(
        Method::POST,
        &format!("/setup/domains/{mine_id}/verify"),
        Some(&cookie),
        None,
    )
    .await;
    // And this one is its own and still unverified.
    let open = fx.add_domain(&cookie, &fx.domain("open")).await.json();

    for id in [owner_row.id.to_string(), mine_id.clone()] {
        let res = fx
            .call(
                Method::DELETE,
                &format!("/setup/domains/{id}"),
                Some(&cookie),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{id}: {}", res.text());
        assert_eq!(error_code(&res), "domain_not_removable");
    }
    // A row that is not this organization's at all is not found.
    let res = fx
        .call(
            Method::DELETE,
            &format!("/setup/domains/{}", Uuid::new_v4()),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(fx.domain_rows().await.len(), 3);

    let open_id = open["id"].as_str().unwrap();
    let res = fx
        .call(
            Method::DELETE,
            &format!("/setup/domains/{open_id}"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(fx.domain_rows().await.len(), 2);
    let events = fx.events("Organization.Domain.Removed").await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].actor.as_ref().unwrap().kind.as_str(),
        "setup_link"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_unverified_row_also_removes_its_jit_entry() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    let domain = fx.domain("jit");
    let body = fx.add_domain(&cookie, &domain).await.json();
    // The organization has an auto-join entry for the domain (set in its settings).
    let url = std::env::var("LULLABY_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query("INSERT INTO organization_jit_domains (organization_id, email_domain, verified) VALUES ($1, $2, FALSE)")
        .bind(fx.org.id)
        .bind(&domain)
        .execute(&pool)
        .await
        .unwrap();
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM organization_jit_domains WHERE organization_id = $1 AND email_domain = $2")
            .bind(fx.org.id)
            .bind(&domain)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 1);
    let id = body["id"].as_str().unwrap();
    let res = fx
        .call(
            Method::DELETE,
            &format!("/setup/domains/{id}"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(count().await, 0, "the auto-join entry went with the row");
    pool.close().await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn claimed_elsewhere_uses_the_neutral_answer() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let other = seed(fx.state.clone(), fx.mail.clone(), None, &["domain"]).await;
    let cookie = fx.session().await;
    let shared = fx.domain("shared");
    // The other organization verified it first.
    other
        .state
        .storage
        .organizations()
        .create_domain_verification(&lullaby_common::DomainVerification {
            id: Uuid::new_v4(),
            organization_id: other.org.id,
            domain: shared.clone(),
            verification_method: lullaby_common::VerificationMethod::DnsText,
            verification_token: "t".into(),
            verified: true,
            verified_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    let res = fx.add_domain(&cookie, &shared).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "domain_claimed_elsewhere");
    assert_eq!(
        res.json()["message"],
        "This domain is already verified by another organization"
    );
    // The answer names nothing of the other organization.
    assert!(!res.text().contains(&other.org.name) && !res.text().contains(&other.org.slug));
    other.cleanup().await;
    fx.cleanup().await;
}

/// A domain that another organization lists (not yet verified there) is refused to a link with the
/// same answer as one that is verified elsewhere: the link's holder learns nothing more about the
/// other organization (finding m4). The console keeps its own answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_domain_listed_by_another_organization_gets_the_neutral_answer_for_a_link() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let other = seed(fx.state.clone(), fx.mail.clone(), None, &["domain"]).await;
    let cookie = fx.session().await;
    let listed = fx.domain("listed");
    let mut listing = other.org.clone();
    listing.domains.push(listed.clone());
    other
        .state
        .storage
        .organizations()
        .update_organization(&listing)
        .await
        .unwrap();
    let verified = fx.domain("verified");
    other
        .state
        .storage
        .organizations()
        .create_domain_verification(&lullaby_common::DomainVerification {
            id: Uuid::new_v4(),
            organization_id: other.org.id,
            domain: verified.clone(),
            verification_method: lullaby_common::VerificationMethod::DnsText,
            verification_token: "t".into(),
            verified: true,
            verified_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    let neutral = fx.add_domain(&cookie, &verified).await;
    let res = fx.add_domain(&cookie, &listed).await;
    assert_eq!(res.status, neutral.status, "{}", res.text());
    assert_eq!(res.text(), neutral.text(), "the same words for both");
    assert!(!res.text().contains(&other.org.name) && !res.text().contains(&other.org.slug));
    assert!(fx.domain_rows().await.is_empty());
    other.cleanup().await;
    fx.cleanup().await;
}

// ── Finishing and expiry ───────────────────────────────────────────────────

impl Fx {
    /// Give the organization's owner an address outside it, so owner mail reaches them.
    async fn owner_address(&self) -> String {
        let mut owner = self.owner.clone();
        owner.email = format!("owner-{}@outside.example.invalid", Uuid::new_v4().simple());
        owner.email_verified = true;
        self.state.storage.users().update(&owner).await.unwrap();
        owner.email
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn complete_revokes_the_link_deletes_sessions_and_mails_owners_a_summary_without_secrets() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain", "sso"]).await;
    let owner_email = fx.owner_address().await;
    let cookie = fx.session().await;
    let second = fx.session().await; // a second live session of the same link
                                     // One domain, added and verified.
    let domain = fx.domain("done");
    let body = fx.add_domain(&cookie, &domain).await.json();
    let id = body["id"].as_str().unwrap().to_string();
    fx.probe.set_txt(
        &txt_name(&domain),
        Ok(vec![body["verification_token"]
            .as_str()
            .unwrap()
            .to_string()]),
    );
    fx.call(
        Method::POST,
        &format!("/setup/domains/{id}/verify"),
        Some(&cookie),
        None,
    )
    .await;

    let res = fx
        .call(Method::POST, "/setup/complete", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["completed"], true);
    assert_eq!(res.json()["summary"]["domains"]["verified"], 1);
    let cleared = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap().starts_with("__Host-lullaby_setup=;"));
    assert!(cleared, "the cookie is cleared");

    let link = fx.link_now().await;
    assert_eq!(link.revoked_reason.as_deref(), Some("completed"));
    assert!(link.completed_at.is_some());
    // Every session of the link ended, and the link is gone for the public routes.
    for c in [&cookie, &second] {
        let res = fx.call(Method::GET, "/setup/state", Some(c), None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    assert_eq!(fx.open().await.status, StatusCode::GONE);
    // The owner got a summary of counts and words, and nothing secret.
    assert_eq!(fx.mail.wait_for(&owner_email, 1).await, 1);
    let sent = fx.mail.to(&owner_email).remove(0);
    let text = sent["text"].as_str().unwrap();
    assert!(text.contains("verified: 1"), "{text}");
    assert!(text.contains("Single sign-on: not set up"), "{text}");
    for secret in [
        fx.token.as_str(),
        fx.contact.as_str(),
        cookie.as_str(),
        "lsl_",
        "lullaby-verification",
    ] {
        assert!(
            !sent.to_string().contains(secret),
            "{secret} in the owner mail"
        );
    }
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn completion_records_completed_and_no_revoked_event() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let owner_email = fx.owner_address().await;
    let cookie = fx.session().await;
    let res = fx
        .call(Method::POST, "/setup/complete", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let completed = fx.events("Organization.SetupLink.Completed").await;
    assert_eq!(completed.len(), 1, "{completed:?}");
    let actor = completed[0].actor.as_ref().unwrap();
    assert_eq!(
        (actor.kind.as_str(), actor.id.as_str()),
        ("setup_link", fx.link.id.to_string().as_str())
    );
    assert_eq!(
        completed[0].metadata.as_ref().unwrap()["revoked_reason"],
        "completed"
    );
    assert!(
        fx.events("Organization.SetupLink.Revoked").await.is_empty(),
        "no Revoked beside it"
    );
    // One mail to the owner (the summary), not an alert too.
    assert_eq!(fx.mail.wait_for(&owner_email, 1).await, 1);
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    assert_eq!(fx.mail.to(&owner_email).len(), 1);
    // A second completion finds nothing.
    let again = fx
        .call(Method::POST, "/setup/complete", Some(&cookie), None)
        .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_link_is_revoked_by_the_daily_task_and_frees_the_org() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let cookie = fx.session().await;
    fx.raw_sql("UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', expires_at = NOW() - INTERVAL '1 day' WHERE id = $1").await;
    let live = seed(fx.state.clone(), fx.mail.clone(), None, &["sso"]).await;
    let n = crate::handlers::setup_link::expire_due(&fx.state)
        .await
        .unwrap();
    assert!(n >= 1);
    let link = fx.link_now().await;
    assert_eq!(link.revoked_reason.as_deref(), Some("expired"));
    assert!(link.revoked_by.is_none());
    assert_eq!(
        fx.call(Method::GET, "/setup/state", Some(&cookie), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        live.link_now().await.revoked_at.is_none(),
        "a live link is untouched"
    );
    // The organization can have a new link.
    let (fresh, _) = issue_link(&fx.state, &fx.org, fx.owner.id, &fx.contact, &["domain"]).await;
    assert_ne!(fresh.id, fx.link.id);
    live.cleanup().await;
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expiry_records_a_system_revoked_event_and_no_alert() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let fx = seed(state, mail, Some(redis), &["domain"]).await;
    let owner_email = fx.owner_address().await;
    fx.raw_sql("UPDATE setup_links SET created_at = NOW() - INTERVAL '10 days', expires_at = NOW() - INTERVAL '1 day' WHERE id = $1").await;
    crate::handlers::setup_link::expire_due(&fx.state)
        .await
        .unwrap();
    // The event: `system` actor, this link; recorded under its own key so it fires no hook.
    let events = fx.events("Organization.SetupLink.Expired").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let actor = events[0].actor.as_ref().unwrap();
    assert_eq!(actor.kind.as_str(), "system");
    assert_eq!(
        events[0].metadata.as_ref().unwrap()["revoked_reason"],
        "expired"
    );
    assert!(fx.events("Organization.SetupLink.Revoked").await.is_empty());
    assert!(
        lullaby_common::webhook::HookEvent::for_audit_key("Organization.SetupLink.Expired")
            .is_none()
    );
    // And nobody was mailed.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    assert!(fx.mail.to(&owner_email).is_empty(), "{:?}", fx.mail.sent);
    // Running it again records nothing more.
    crate::handlers::setup_link::expire_due(&fx.state)
        .await
        .unwrap();
    assert_eq!(fx.events("Organization.SetupLink.Expired").await.len(), 1);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_retention_worker_runs_the_setup_link_step() {
    let Some((state, mail, redis)) = state_with_cache().await else {
        return;
    };
    let old = seed(state, mail, Some(redis), &["domain"]).await;
    let recent = seed(old.state.clone(), old.mail.clone(), None, &["domain"]).await;
    for (fx, days) in [(&old, 40), (&recent, 5)] {
        fx.raw_sql(&format!("UPDATE setup_links SET revoked_at = NOW() - INTERVAL '{days} days', revoked_reason = 'revoked' WHERE id = $1")).await;
    }
    crate::handlers::retention_admin::run_contact_data_retention(
        &old.state.storage,
        &lullaby_common::config::RetentionConfig::default(),
    )
    .await;
    let scrubbed = old.link_now().await;
    assert!(scrubbed.contact_email.is_none() && scrubbed.contact_scrubbed_at.is_some());
    assert_eq!(
        recent.link_now().await.contact_email.as_deref(),
        Some(recent.contact.as_str())
    );
    recent.cleanup().await;
    old.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_org_setup_page_sends_referrer_policy_no_referrer() {
    // The page is the SPA fallback and needs no database or cache.
    let app = crate::test_support::test_app().await;
    for path in [
        "/org-setup",
        "/org-setup/test",
        "/setup/state",
        // The recovery "this was not me" page: its address carries the cancel token.
        "/recover/cancel",
    ] {
        let res = send(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            res.headers
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "{path} ({})",
            res.status
        );
        assert!(
            res.headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("no-store")),
            "{path} is not cached"
        );
    }
    // The hosted sign-in page (it may carry a login hint) and the emailed link's page (its address
    // carries the link's token) never leak their address either.
    for path in ["/universal-login", "/magic/abc123"] {
        let res = send(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            res.headers
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "{path} ({})",
            res.status
        );
    }
    // Everything else keeps the cross-origin default.
    for path in [
        "/health",
        "/organizations/x",
        "/universal-loginx",
        "/magical",
    ] {
        let res = send(
            &app,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            res.headers
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("strict-origin-when-cross-origin"),
            "{path}"
        );
    }
}
