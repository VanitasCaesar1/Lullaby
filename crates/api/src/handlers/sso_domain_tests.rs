//! Organization domain verification through the real router: add, list and verify a domain.
//!
//! The network is faked: `test_support::FakeProbe` answers every DNS and HTTP lookup.
//!
//! Skipped (each test returns at once) without `LULLABY_TEST_DATABASE_URL`. The tests that reach
//! the 30-second rate limit also need Redis: `LULLABY_TEST_REDIS_URL`, or a `redis-server` on
//! `PATH` (`test_support::test_redis` starts one). Without either they are skipped too.
//!
//! Errors reach a client as `{"error": "<message>"}`, so the assertions compare messages.

use std::sync::Arc;

use axum::{http::Method, http::StatusCode, Router};
use lullaby_common::{
    MemberRole, Organization, OrganizationMember, User, UserRole, VerificationMethod,
};
use lullaby_core::ProbeError;
use serde_json::json;
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{
    app_for, test_database_url, test_redis, test_state_with_cache, FakeProbe, TestRedis,
    TestResponse,
};
use crate::AppState;

const MSG_NOT_ADMIN: &str = "Only owners and admins can manage domains";
const MSG_NOT_MEMBER: &str = "Not a member of this organization";
const MSG_CLAIMED: &str = "This domain is already verified by another organization";
const MSG_RATE: &str = "This domain was checked a moment ago; wait 30 seconds and try again";
/// The operator's CNAME zone (`[domain_verification] cname_zone`) in these tests.
const CNAME_ZONE: &str = "verify.example.test";

struct Env {
    state: AppState,
    app: Router,
    probe: Arc<FakeProbe>,
    _redis: Option<TestRedis>,
}

/// `None` (skip) without a database, or, when the test needs the rate limit's cache, without
/// Redis.
async fn env(with_cache: bool) -> Option<Env> {
    test_database_url()?;
    let (cache, redis) = if with_cache {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return None;
        };
        (redis.cache.clone(), Some(redis))
    } else {
        let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
            enabled: false,
            ..lullaby_common::CacheConfig::default()
        })
        .await;
        (cache, None)
    };
    let mut state = test_state_with_cache(cache, |c| {
        c.domain_verification.cname_zone = Some(CNAME_ZONE.to_string());
    })
    .await;
    let probe = Arc::new(FakeProbe::default());
    state.domain_probe = probe.clone();
    let app = app_for(state.clone()).await;
    Some(Env {
        state,
        app,
        probe,
        _redis: redis,
    })
}

struct Person {
    user: User,
    token: String,
}

/// An organization with an owner, a plain member and an outsider.
struct Org {
    org: Organization,
    owner: Person,
    member: Person,
    outsider: Person,
    tag: String,
}

async fn person(env: &Env) -> Person {
    let (user, token) = user_with_token(&env.state, UserRole::User).await;
    Person { user, token }
}

async fn org(env: &Env) -> Org {
    let tag = Uuid::new_v4().simple().to_string();
    let owner = person(env).await;
    let member = person(env).await;
    let outsider = person(env).await;
    let org = Organization::new(format!("Dom {tag}"), format!("dom-{tag}"), owner.user.id);
    let store = env.state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    for (p, role) in [(&owner, MemberRole::Owner), (&member, MemberRole::Member)] {
        store
            .add_member(&OrganizationMember::new(org.id, p.user.id, role))
            .await
            .unwrap();
    }
    Org {
        org,
        owner,
        member,
        outsider,
        tag,
    }
}

impl Org {
    /// A domain no other test uses.
    fn domain(&self, label: &str) -> String {
        format!("{label}-{}.example.invalid", self.tag)
    }

    async fn cleanup(&self, env: &Env) {
        let _ = env
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for p in [&self.owner, &self.member, &self.outsider] {
            let _ = env.state.storage.users().delete(p.user.id).await;
        }
    }
}

async fn add(
    env: &Env,
    who: &Person,
    org: &Org,
    domain: &str,
    method: Option<&str>,
) -> TestResponse {
    let mut body = json!({ "domain": domain });
    if let Some(m) = method {
        body["verification_method"] = json!(m);
    }
    authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/domains", org.org.id),
        &who.token,
        Some(&body),
    )
    .await
}

/// Add a domain as the owner and return `(row id, token)`.
async fn added(env: &Env, org: &Org, domain: &str, method: &str) -> (String, String) {
    let res = add(env, &org.owner, org, domain, Some(method)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["verified"], false);
    (
        body["id"].as_str().unwrap().to_string(),
        body["verification_token"].as_str().unwrap().to_string(),
    )
}

async fn verify(env: &Env, who: &Person, org: &Org, id: &str) -> TestResponse {
    authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/domains/{id}/verify", org.org.id),
        &who.token,
        None,
    )
    .await
}

async fn list(env: &Env, who: &Person, org: &Org) -> TestResponse {
    authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/domains", org.org.id),
        &who.token,
        None,
    )
    .await
}

fn assert_error(res: &TestResponse, status: StatusCode, message: &str) {
    assert_eq!(res.status, status, "{}", res.text());
    // The wire body is `{"error": "<code>", "message": "<English>"}`.
    assert_eq!(res.json()["message"], message, "{}", res.text());
    let code = res.json()["error"].as_str().unwrap_or_default().to_string();
    assert!(
        !code.is_empty() && !code.contains(' '),
        "error should be a code: {}",
        res.text()
    );
}

fn assert_pending(res: &TestResponse, detail: &str) {
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["verified"], false, "{body}");
    assert_eq!(body["status"], "pending_verification", "{body}");
    assert_eq!(body["detail"], detail, "{body}");
    assert!(body["checked_at"].as_str().is_some(), "{body}");
}

async fn row_verified(env: &Env, id: &str) -> bool {
    env.state
        .storage
        .organizations()
        .get_domain_verification(id.parse().unwrap())
        .await
        .unwrap()
        .unwrap()
        .verified
}

/// The `Organization.Domain.Verified` events of an organization.
async fn domain_events(env: &Env, org: &Org) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    events_with_prefix(env, org, "Organization.Domain.Verified").await
}

async fn events_with_prefix(
    env: &Env,
    org: &Org,
    prefix: &str,
) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    env.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(org.org.id),
            key_prefix: Some(prefix.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

fn txt_name(domain: &str) -> String {
    format!("_lullaby-verification.{domain}")
}

// ── Who may do what ─────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn only_owners_and_admins_manage_domains() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let domain = o.domain("who");
    let (id, token) = added(&env, &o, &domain, "dns_text").await;
    env.probe
        .set_txt(&txt_name(&domain), Ok(vec![token.clone()]));

    // A plain member and an outsider are refused on all three endpoints; nothing is probed.
    let res = verify(&env, &o.member, &o, &id).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_ADMIN);
    let res = verify(&env, &o.outsider, &o, &id).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_MEMBER);
    let res = add(&env, &o.member, &o, &o.domain("m"), None).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_ADMIN);
    let res = add(&env, &o.outsider, &o, &o.domain("x"), None).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_MEMBER);
    let res = list(&env, &o.member, &o).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_ADMIN);
    let res = list(&env, &o.outsider, &o).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_MEMBER);
    assert_eq!(env.probe.lookups(), 0);
    assert!(!row_verified(&env, &id).await);

    // No token at all.
    let res = crate::test_support::request(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/domains/{id}/verify", o.org.id),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // An admin of another organization cannot verify this organization's row through their own
    // organization's URL: the row is "not found" there.
    let other = org(&env).await;
    let res = verify(&env, &other.owner, &other, &id).await;
    assert_error(&res, StatusCode::NOT_FOUND, "Domain verification not found");
    assert_eq!(env.probe.lookups(), 0);

    // The owner's list shows the exact record to publish.
    let res = list(&env, &o.owner, &o).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json()[0]["instructions"],
        format!("Add TXT record: _lullaby-verification.{domain} = {token}")
    );
    other.cleanup(&env).await;
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_admin_may_not_verify() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let (id, _) = added(&env, &o, &o.domain("sus"), "dns_text").await;
    let admin = person(&env).await;
    let mut m = OrganizationMember::new(o.org.id, admin.user.id, MemberRole::Admin);
    m.status = lullaby_common::MemberStatus::Suspended;
    env.state
        .storage
        .organizations()
        .add_member(&m)
        .await
        .unwrap();
    let res = verify(&env, &admin, &o, &id).await;
    assert_error(&res, StatusCode::FORBIDDEN, MSG_NOT_ADMIN);
    let _ = env.state.storage.users().delete(admin.user.id).await;
    o.cleanup(&env).await;
}

// ── TXT ─────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_txt_record_with_the_token_verifies_and_is_audited() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let domain = o.domain("txt");
    let (id, token) = added(&env, &o, &domain, "dns_text").await;
    env.probe.set_txt(
        &txt_name(&domain),
        Ok(vec!["v=spf1 -all".into(), token.clone()]),
    );

    let res = verify(&env, &o.owner, &o, &id).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["verified"], true, "{body}");
    assert_eq!(body["domain"], domain);
    assert!(body["verified_at"].as_str().is_some(), "{body}");
    assert!(row_verified(&env, &id).await);
    assert_eq!(env.probe.lookups(), 1);

    // The audit row names the actor, the organization and the domain, and not the token.
    let events = domain_events(&env, &o).await;
    let event = events
        .iter()
        .find(|e| e.key == "Organization.Domain.Verified")
        .expect("verification audited");
    assert_eq!(event.organization_id, Some(o.org.id));
    assert_eq!(
        event.actor.as_ref().map(|a| a.id.clone()),
        Some(o.owner.user.id.to_string())
    );
    assert_eq!(event.metadata.as_ref().unwrap()["domain"], json!(domain));
    assert!(!serde_json::to_string(&events).unwrap().contains(&token));

    // Asking again answers from the row: no probe, no rate limit, no second audit row.
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["verified"], true);
    assert_eq!(env.probe.lookups(), 1);
    assert_eq!(domain_events(&env, &o).await.len(), 1);

    // The listing shows it verified.
    let res = list(&env, &o.owner, &o).await;
    assert_eq!(res.json()[0]["verified"], true);
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_a_domain_is_audited_without_the_token() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let domain = o.domain("audit");
    let res = authed_with_request_id(&env, &o, &domain, "req-add-1").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let token = res.json()["verification_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(token.len() >= 32);

    let events = events_with_prefix(&env, &o, "Organization.Domain.Added").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.organization_id, Some(o.org.id));
    assert_eq!(
        event.actor.as_ref().map(|a| a.id.clone()),
        Some(o.owner.user.id.to_string())
    );
    assert_eq!(event.targets.len(), 1);
    assert_eq!(event.targets[0].id, o.org.id.to_string());
    // The request-id middleware sets the header; the event carries what it set.
    assert!(
        event
            .context
            .request_id
            .as_deref()
            .is_some_and(|r| !r.is_empty()),
        "{event:?}"
    );
    let meta = event.metadata.as_ref().unwrap();
    assert_eq!(meta["domain"], json!(domain));
    assert_eq!(meta["method"], "dns_cname");
    assert!(!serde_json::to_string(&events).unwrap().contains(&token));

    // A refused add (a member may not) leaves no row, and neither does a duplicate.
    let res = add(&env, &o.member, &o, &o.domain("nope"), None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = add(&env, &o.owner, &o, &domain, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(
        events_with_prefix(&env, &o, "Organization.Domain.Added")
            .await
            .len(),
        1
    );
    o.cleanup(&env).await;
}

/// `POST /organizations/:id/domains` as the owner with a CNAME method and an `X-Request-Id`.
async fn authed_with_request_id(
    env: &Env,
    org: &Org,
    domain: &str,
    request_id: &str,
) -> TestResponse {
    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri(format!("/organizations/{}/domains", org.org.id))
        .header(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", org.owner.token),
        )
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header("x-request-id", request_id)
        .body(axum::body::Body::from(
            json!({ "domain": domain, "verification_method": "dns_cname" }).to_string(),
        ))
        .unwrap();
    crate::test_support::send(&env.app, req).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_txt_record_stays_pending() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let (id, _) = added(&env, &o, &o.domain("none"), "dns_text").await;
    let res = verify(&env, &o.owner, &o, &id).await; // the fake answers NXDOMAIN
    assert_pending(&res, "txt_not_found");
    assert!(!row_verified(&env, &id).await);
    assert!(domain_events(&env, &o).await.is_empty());

    // A name that exists without a TXT record is the same answer.
    let domain = o.domain("empty");
    let (id, _) = added(&env, &o, &domain, "dns_text").await;
    env.probe.set_txt(&txt_name(&domain), Ok(vec![]));
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_pending(&res, "txt_not_found");
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_txt_record_with_another_value_is_a_mismatch() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let domain = o.domain("wrong");
    let (id, token) = added(&env, &o, &domain, "dns_text").await;
    // Another token, and the right token in the wrong case: neither counts.
    env.probe.set_txt(
        &txt_name(&domain),
        Ok(vec!["not-the-token".into(), token.to_uppercase()]),
    );
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_pending(&res, "txt_mismatch");
    assert!(!row_verified(&env, &id).await);
    o.cleanup(&env).await;
}

// ── CNAME ───────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn cname_method_happy_and_sad() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;

    let good = o.domain("cn-ok");
    let (id, token) = added(&env, &o, &good, "dns_cname").await;
    env.probe.set_cname(
        &txt_name(&good),
        Ok(Some(format!("{token}.verify.example.test."))),
    );
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_eq!(res.json()["verified"], true, "{}", res.text());
    assert!(row_verified(&env, &id).await);

    let wrong = o.domain("cn-bad");
    let (id, token) = added(&env, &o, &wrong, "dns_cname").await;
    env.probe.set_cname(
        &txt_name(&wrong),
        Ok(Some(format!("{token}.verify.example.test.evil.test."))),
    );
    assert_pending(&verify(&env, &o.owner, &o, &id).await, "cname_mismatch");

    let absent = o.domain("cn-none");
    let (id, _) = added(&env, &o, &absent, "dns_cname").await;
    env.probe.set_cname(&txt_name(&absent), Ok(None));
    assert_pending(&verify(&env, &o.owner, &o, &id).await, "cname_not_found");
    o.cleanup(&env).await;
}

/// With no `cname_zone` configured the CNAME method is refused, and no row is written.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_cname_zone_the_cname_method_is_refused() {
    let Some(env) = env(false).await else { return };
    let o = org(&env).await;
    // The default test configuration has no zone.
    let app = app_for(crate::test_support::test_state_with(|_| {}).await).await;
    let domain = o.domain("cn-off");
    let res = authed(
        &app,
        Method::POST,
        &format!("/organizations/{}/domains", o.org.id),
        &o.owner.token,
        Some(&json!({ "domain": domain, "verification_method": "dns_cname" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(
        res.json()["error"],
        "cname_verification_unavailable",
        "{}",
        res.text()
    );
    assert!(env
        .state
        .storage
        .organizations()
        .get_domain_verification_by_domain(o.org.id, &domain)
        .await
        .unwrap()
        .is_none());
    // The configured zone is what the instructions name.
    let res = add(&env, &o.owner, &o, &o.domain("cn-on"), Some("dns_cname")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let token = res.json()["verification_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        res.json()["instructions"]
            .as_str()
            .unwrap()
            .ends_with(&format!("-> {token}.{CNAME_ZONE}")),
        "{}",
        res.text()
    );
    assert_eq!(res.json()["cname_target"], format!("{token}.{CNAME_ZONE}"));
    o.cleanup(&env).await;
}

// ── HTTP file ───────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn http_file_method_happy_and_sad() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;

    let good = o.domain("h-ok");
    let (id, token) = added(&env, &o, &good, "http_file").await;
    env.probe.set_http(&good, Ok(Some(token)));
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_eq!(res.json()["verified"], true, "{}", res.text());
    assert!(row_verified(&env, &id).await);

    let wrong = o.domain("h-bad");
    let (id, _) = added(&env, &o, &wrong, "http_file").await;
    env.probe
        .set_http(&wrong, Ok(Some("<html>welcome</html>".into())));
    assert_pending(&verify(&env, &o.owner, &o, &id).await, "http_mismatch");

    let absent = o.domain("h-none");
    let (id, _) = added(&env, &o, &absent, "http_file").await;
    assert_pending(&verify(&env, &o.owner, &o, &id).await, "http_not_found");

    let broken = o.domain("h-err");
    let (id, _) = added(&env, &o, &broken, "http_file").await;
    env.probe.set_http(&broken, Err(ProbeError::Other));
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_pending(&res, "http_error");
    o.cleanup(&env).await;
}

// ── Errors, limits, races ───────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_probe_error_is_pending_and_leaks_nothing() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    for (label, err) in [("t", ProbeError::Timeout), ("o", ProbeError::Other)] {
        let domain = o.domain(label);
        let (id, _) = added(&env, &o, &domain, "dns_text").await;
        env.probe.set_txt(&txt_name(&domain), Err(err));
        let res = verify(&env, &o.owner, &o, &id).await;
        assert_pending(&res, "dns_error");
        assert!(!res.text().contains("timed out"), "{}", res.text());
        assert!(!row_verified(&env, &id).await);
    }
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_is_probed_at_most_once_every_thirty_seconds() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let (id, _) = added(&env, &o, &o.domain("rate"), "dns_text").await;
    assert_pending(&verify(&env, &o.owner, &o, &id).await, "txt_not_found");
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_error(&res, StatusCode::TOO_MANY_REQUESTS, MSG_RATE);
    assert_eq!(env.probe.lookups(), 1);

    // Another row is not held back by it.
    let (other, _) = added(&env, &o, &o.domain("rate2"), "dns_text").await;
    assert_pending(&verify(&env, &o.owner, &o, &other).await, "txt_not_found");
    assert_eq!(env.probe.lookups(), 2);
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_cache_verification_is_a_503_and_probes_nothing() {
    let Some(env) = env(false).await else { return };
    let o = org(&env).await;
    let (id, _) = added(&env, &o, &o.domain("nocache"), "dns_text").await;
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_error(
        &res,
        StatusCode::SERVICE_UNAVAILABLE,
        "Domain verification is temporarily unavailable",
    );
    assert_eq!(env.probe.lookups(), 0);
    assert!(!row_verified(&env, &id).await);
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_verified_by_one_organization_cannot_be_verified_by_another() {
    let Some(env) = env(true).await else { return };
    let a = org(&env).await;
    let b = org(&env).await;
    let domain = a.domain("shared");
    let store = env.state.storage.organizations();

    // B got its pending row first (it could still add the domain: nobody had verified it).
    let (b_id, b_token) = added(&env, &b, &domain, "dns_text").await;
    let (a_id, a_token) = added(&env, &a, &domain, "dns_text").await;
    env.probe
        .set_txt(&txt_name(&domain), Ok(vec![a_token, b_token]));

    // A verifies first.
    let res = verify(&env, &a.owner, &a, &a_id).await;
    assert_eq!(res.json()["verified"], true, "{}", res.text());

    // B's token is published too, but the domain is taken: 409 and B's row stays unverified.
    let res = verify(&env, &b.owner, &b, &b_id).await;
    assert_error(&res, StatusCode::CONFLICT, MSG_CLAIMED);
    assert!(!row_verified(&env, &b_id).await);
    assert_eq!(
        store.verified_domain_owner(&domain).await.unwrap(),
        Some(a.org.id)
    );
    assert!(domain_events(&env, &b).await.is_empty());

    // And B cannot add it afresh any more.
    let res = add(&env, &b.owner, &b, &domain, None).await;
    assert_error(&res, StatusCode::CONFLICT, MSG_CLAIMED);
    b.cleanup(&env).await;
    a.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_organizations_verifying_at_once_leave_exactly_one_owner() {
    let Some(env) = env(true).await else { return };
    let a = org(&env).await;
    let b = org(&env).await;
    let domain = a.domain("race");
    let (b_id, b_token) = added(&env, &b, &domain, "dns_text").await;
    let (a_id, a_token) = added(&env, &a, &domain, "dns_text").await;
    env.probe
        .set_txt(&txt_name(&domain), Ok(vec![a_token, b_token]));
    let (ra, rb) = tokio::join!(
        verify(&env, &a.owner, &a, &a_id),
        verify(&env, &b.owner, &b, &b_id)
    );
    let mut statuses = [ra.status, rb.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let owner = env
        .state
        .storage
        .organizations()
        .verified_domain_owner(&domain)
        .await
        .unwrap();
    assert!(owner == Some(a.org.id) || owner == Some(b.org.id));
    b.cleanup(&env).await;
    a.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verifying_marks_the_organizations_auto_join_domain_verified() {
    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let domain = o.domain("jit");
    let store = env.state.storage.organizations();
    let (id, token) = added(&env, &o, &domain, "dns_text").await;
    store
        .set_jit_domains(o.org.id, std::slice::from_ref(&domain))
        .await
        .unwrap();
    assert_eq!(store.jit_org_for_email_domain(&domain).await.unwrap(), None);
    env.probe.set_txt(&txt_name(&domain), Ok(vec![token]));
    let res = verify(&env, &o.owner, &o, &id).await;
    assert_eq!(res.json()["verified"], true, "{}", res.text());
    assert_eq!(
        store.jit_org_for_email_domain(&domain).await.unwrap(),
        Some(o.org.id)
    );
    o.cleanup(&env).await;
}

// ── add_domain ──────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn add_domain_refuses_what_nobody_can_own() {
    let Some(env) = env(false).await else { return };
    let o = org(&env).await;
    let provider = "This is a shared mailbox provider; enter a domain your organization owns";
    let suffix = "This is a public suffix or a single label; enter a domain your organization owns";
    for (domain, message) in [
        ("gmail.com", provider),
        ("  Gmail.COM ", provider),
        ("mail.outlook.com", provider),
        ("rediffmail.com", provider),
        ("com", suffix),
        ("co.uk", suffix),
        ("localhost", suffix),
    ] {
        let res = add(&env, &o.owner, &o, domain, None).await;
        assert_error(&res, StatusCode::BAD_REQUEST, message);
    }
    for bad in ["", "a b.com", "a@b.com", "127.0.0.1", "https://example.com"] {
        let res = add(&env, &o.owner, &o, bad, None).await;
        assert_error(
            &res,
            StatusCode::BAD_REQUEST,
            "Enter a domain name such as example.com",
        );
    }
    let rows = env
        .state
        .storage
        .organizations()
        .list_domain_verifications(o.org.id)
        .await
        .unwrap();
    assert!(rows.is_empty());
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn add_domain_stores_the_ascii_lower_case_form_once() {
    let Some(env) = env(false).await else { return };
    let o = org(&env).await;
    let unicode = format!("  Bücher{}.Example.INVALID. ", o.tag);
    let res = add(&env, &o.owner, &o, &unicode, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let ascii = res.json()["domain"].as_str().unwrap().to_string();
    assert!(ascii.is_ascii() && ascii.starts_with("xn--"), "{ascii}");
    assert!(ascii.contains(&format!("bcher{}", o.tag)), "{ascii}");
    assert!(ascii.ends_with(".example.invalid"), "{ascii}");
    assert_eq!(ascii, ascii.to_lowercase());
    let rows = env
        .state
        .storage
        .organizations()
        .list_domain_verifications(o.org.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].domain, ascii);
    assert!(matches!(
        rows[0].verification_method,
        VerificationMethod::DnsText
    ));

    // The same domain again, in any spelling, is refused.
    let res = add(&env, &o.owner, &o, &ascii.to_uppercase(), None).await;
    assert_error(
        &res,
        StatusCode::CONFLICT,
        "This domain is already on your organization",
    );
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn add_domain_refuses_a_domain_another_organization_verified() {
    let Some(env) = env(true).await else { return };
    let a = org(&env).await;
    let b = org(&env).await;
    let domain = a.domain("taken");
    let (id, token) = added(&env, &a, &domain, "dns_text").await;
    env.probe.set_txt(&txt_name(&domain), Ok(vec![token]));
    assert_eq!(
        verify(&env, &a.owner, &a, &id).await.json()["verified"],
        true
    );

    let res = add(&env, &b.owner, &b, &domain, None).await;
    assert_error(&res, StatusCode::CONFLICT, MSG_CLAIMED);
    let res = add(&env, &b.owner, &b, &domain.to_uppercase(), None).await;
    assert_error(&res, StatusCode::CONFLICT, MSG_CLAIMED);
    assert!(env
        .state
        .storage
        .organizations()
        .list_domain_verifications(b.org.id)
        .await
        .unwrap()
        .is_empty());
    b.cleanup(&env).await;
    a.cleanup(&env).await;
}

// ── The cores ─────────────────────────────────────────────────────

/// The `actor.type` of the one `Organization.Domain.<kind>` event of `org` that names `domain`.
async fn domain_event_actor(env: &Env, org: &Org, kind: &str, domain: &str) -> String {
    let events = env
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(org.org.id),
            key_prefix: Some(format!("Organization.Domain.{kind}")),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    let found: Vec<_> = events
        .iter()
        .filter(|e| {
            e.metadata
                .as_ref()
                .is_some_and(|m| m["domain"] == json!(domain))
        })
        .collect();
    assert_eq!(found.len(), 1, "one {kind} event for {domain}: {events:?}");
    let actor = found[0].actor.as_ref().expect("an actor");
    actor.kind.as_str().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn add_domain_core_audits_the_actor_it_is_given() {
    use crate::handlers::sso::add_domain_core;
    use crate::handlers::sso_draft::Actor;

    let Some(env) = env(false).await else { return };
    let o = org(&env).await;
    let (admin, _) = user_with_token(&env.state, UserRole::Admin).await;
    let (by_admin, by_user) = (o.domain("by-admin"), o.domain("by-user"));

    let body = add_domain_core(
        &env.state,
        Actor::PlatformAdmin(admin.id),
        o.org.id,
        &by_admin,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert!(!body.verified && !body.verification_token.is_empty());
    add_domain_core(
        &env.state,
        Actor::User(o.owner.user.id),
        o.org.id,
        &by_user,
        Some(VerificationMethod::HttpFile),
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));

    assert_eq!(
        domain_event_actor(&env, &o, "Added", &by_admin).await,
        "admin"
    );
    assert_eq!(
        domain_event_actor(&env, &o, "Added", &by_user).await,
        "user"
    );
    let _ = env.state.storage.users().delete(admin.id).await;
    o.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_domain_core_probes_once_per_thirty_seconds() {
    use crate::handlers::sso::{add_domain_core, verify_domain_core};
    use crate::handlers::sso_draft::Actor;

    let Some(env) = env(true).await else { return };
    let o = org(&env).await;
    let actor = Actor::User(o.owner.user.id);
    let domain = o.domain("core-rate");
    let row = add_domain_core(&env.state, actor, o.org.id, &domain, None)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));

    // The first call probes (nothing is published yet); the second, inside the window, does not.
    let first = verify_domain_core(&env.state, actor, o.org.id, row.id)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(first.0["verified"], false);
    let probed = env.probe.lookups();
    assert!(probed > 0, "the first call looked the record up");
    let err = verify_domain_core(&env.state, actor, o.org.id, row.id)
        .await
        .expect_err("the second call is refused");
    assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err.message(), MSG_RATE);
    assert_eq!(env.probe.lookups(), probed, "a refused call probes nothing");

    // Published, and after the cooldown key is forgotten, it verifies and audits the actor given.
    env.cache_forget(&format!("domain_verify:{}", row.id)).await;
    env.probe
        .set_txt(&txt_name(&domain), Ok(vec![row.verification_token.clone()]));
    let done = verify_domain_core(
        &env.state,
        Actor::PlatformAdmin(o.owner.user.id),
        o.org.id,
        row.id,
    )
    .await
    .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(done.0["verified"], true);
    assert_eq!(
        domain_event_actor(&env, &o, "Verified", &domain).await,
        "admin"
    );
    o.cleanup(&env).await;
}

impl Env {
    async fn cache_forget(&self, key: &str) {
        self.state.cache.delete(key).await.unwrap();
    }
}
