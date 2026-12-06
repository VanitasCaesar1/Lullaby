//! Credential-stuffing and device-rate signals: the counters, the pre-check and
//! what the routes do with them.
//!
//! These need a real Redis (a throwaway local `redis-server`, or `LULLABY_TEST_REDIS_URL`): each
//! returns at once without one, and fails under `LULLABY_REQUIRE_REDIS=1`. The tests that go
//! through a route also need `LULLABY_TEST_DATABASE_URL` (`LULLABY_REQUIRE_DB=1` makes a missing one
//! fail). One client is one IPv6 /64, so the per-address rate limit of each request still sees a
//! different address while the signals see one client.

use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use lullaby_common::protection::{Decision, Level, Surface, WINDOW_SECS};
use lullaby_common::User;
use lullaby_core::PasswordService;
use serde_json::json;
use uuid::Uuid;

use crate::client_ip::{CLIENT_IP_HEADER, CLIENT_IP_SOURCE_HEADER};
use crate::protection::{self, Ctx, Who};
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_state, test_state_with_redis,
};
use crate::AppState;

const PASSWORD: &str = "Correct-Horse-Battery-4711!";

/// Headers of a request from an attributed client address.
fn edge(ip: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(CLIENT_IP_HEADER, HeaderValue::from_str(ip).unwrap());
    h.insert(CLIENT_IP_SOURCE_HEADER, HeaderValue::from_static("edge"));
    h
}

/// A client's context: one /64 per `net`, any host part.
fn ctx(state: &AppState, net: u16, host: u16, fingerprint: Option<&str>) -> Ctx {
    Ctx::new(
        state,
        &edge(&format!("2001:db8:{net:x}:1::{host:x}")),
        fingerprint,
    )
}

/// A /64 no other test uses.
fn fresh_net() -> u16 {
    (Uuid::new_v4().as_u128() % 0xff00) as u16 + 0x100
}

fn ident(n: usize) -> String {
    format!("someone-{n}-{}@example.invalid", Uuid::new_v4())
}

/// Distinct members of the set at `key` seen in the last hour.
async fn seen(redis: &crate::test_support::TestRedis, key: &str) -> Option<u64> {
    let now = protection::Now::current().secs();
    redis
        .cache
        .recent_count(key, now, WINDOW_SECS)
        .await
        .unwrap()
}

async fn redis_state() -> Option<(AppState, crate::test_support::TestRedis)> {
    test_state_with_redis(|c| c.security.progressive_lockout = true).await
}

// ── Without a cache ─────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn cache_down_fails_open() {
    // The default test state has no cache connected.
    let state = test_state().await;
    let c = ctx(&state, 1, 1, Some("fp"));
    for surface in [
        Surface::Password,
        Surface::SecondFactor,
        Surface::CodeVerify,
        Surface::Other,
    ] {
        let pre = protection::precheck(&state, &c, surface).await;
        assert_eq!(pre.decision(), Decision::Allow, "{surface:?}");
        assert_eq!(pre.refusal(false), None);
    }
    // Recording against no cache is a no-op, not a panic or an error.
    for n in 0..30 {
        let who = Who::Identifier("someone@example.invalid");
        protection::password_failed(&state, &c, who).await;
        protection::second_factor_failed(&state, &c, who, true).await;
        protection::code_failed(&state, &c, who).await;
        protection::password_correct(&state, &c).await;
        let _ = n;
    }
    let pre = protection::precheck_send(&state, Who::Identifier("someone@example.invalid")).await;
    assert_eq!(pre.decision(), Decision::Allow);
}

// ── Who is counted ──────────────────────────────────────────────────

#[tokio::test]
async fn unattributed_address_builds_no_ip_key() {
    let state = test_state().await;
    let none = Ctx::new(&state, &HeaderMap::new(), None);
    assert_eq!(none.ip_key(), None);

    for (source, attributed) in [
        ("edge", true),
        ("forwarded_user", true),
        ("peer", false),
        ("forwarder_no_user", false),
        ("garbage", false),
    ] {
        let mut h = HeaderMap::new();
        h.insert(CLIENT_IP_HEADER, HeaderValue::from_static("203.0.113.5"));
        h.insert(
            CLIENT_IP_SOURCE_HEADER,
            HeaderValue::from_str(source).unwrap(),
        );
        let c = Ctx::new(&state, &h, None);
        assert_eq!(c.ip_key().is_some(), attributed, "{source}");
    }
    // An unparsable address is no key either.
    let mut h = HeaderMap::new();
    h.insert(CLIENT_IP_HEADER, HeaderValue::from_static("not-an-ip"));
    h.insert(CLIENT_IP_SOURCE_HEADER, HeaderValue::from_static("edge"));
    assert_eq!(Ctx::new(&state, &h, None).ip_key(), None);

    // The device key comes from the body field first, then the header; blank is none.
    let mut h = edge("203.0.113.5");
    assert!(Ctx::new(&state, &h, None).device_key().is_none());
    h.insert(
        "x-device-fingerprint",
        HeaderValue::from_static("from-header"),
    );
    let from_header = Ctx::new(&state, &h, None).device_key().map(str::to_string);
    assert!(from_header.is_some());
    let from_body = Ctx::new(&state, &h, Some("from-body"));
    assert!(from_body.device_key().is_some());
    assert_ne!(from_body.device_key().map(str::to_string), from_header);
    assert!(
        Ctx::new(&state, &h, Some("  ")).device_key().is_some(),
        "blank body falls back to the header"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unattributed_client_writes_no_address_counters() {
    let Some((state, redis)) = redis_state().await else {
        return;
    };
    // A BFF with no forwarder key: the TCP peer, no address key. It still has a device.
    let mut h = HeaderMap::new();
    h.insert(CLIENT_IP_HEADER, HeaderValue::from_static("172.18.0.9"));
    h.insert(CLIENT_IP_SOURCE_HEADER, HeaderValue::from_static("peer"));
    let c = Ctx::new(&state, &h, Some("device-of-a-bff-user"));
    for n in 0..8 {
        protection::password_failed(&state, &c, Who::Identifier(&ident(n))).await;
    }
    let ip = state.protection_key.ip_key("172.18.0.9".parse().unwrap());
    let w = protection::window_index();
    assert_eq!(
        seen(&redis, &protection::set_key("ip_acct", &ip)).await,
        Some(0)
    );
    for kind in ["ip_fail", "ip_ok"] {
        let key = protection::counter_key(kind, &ip, w);
        assert_eq!(redis.cache.get_count(&key).await.unwrap(), None, "{kind}");
    }
    // The device counters did record.
    let dev = state
        .protection_key
        .device_key("device-of-a-bff-user")
        .unwrap();
    let key = protection::set_key("dev_acct", &dev);
    assert_eq!(seen(&redis, &key).await, Some(8));
    // And no address means S1 never reads: a spray from the BFF peer is never delayed by it.
    let pre = protection::precheck(&state, &Ctx::new(&state, &h, None), Surface::Password).await;
    assert_eq!(pre.decision(), Decision::Allow);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_identifiers_count_like_known_ones() {
    let Some((state, redis)) = redis_state().await else {
        return;
    };
    let net = fresh_net();
    let c = ctx(&state, net, 1, None);
    for n in 0..3 {
        protection::password_failed(&state, &c, Who::Account(Uuid::new_v4())).await;
        protection::password_failed(&state, &c, Who::Identifier(&ident(n))).await;
    }
    let ip = c.ip_key().unwrap().to_string();
    let w = protection::window_index();
    let accounts = protection::set_key("ip_acct", &ip);
    assert_eq!(seen(&redis, &accounts).await, Some(6));
    let fails = protection::counter_key("ip_fail", &ip, w);
    assert_eq!(redis.cache.get_count(&fails).await.unwrap(), Some(6));
    // The same unknown identifier again (any spelling) is not a new account.
    let same = ident(99);
    protection::password_failed(&state, &c, Who::Identifier(&same)).await;
    protection::password_failed(&state, &c, Who::Identifier(&same.to_uppercase())).await;
    assert_eq!(seen(&redis, &accounts).await, Some(7));
    // S2: an unknown identifier has an account key, so it counts the addresses against it.
    let acct = state.protection_key.account_key(&same);
    let spread = protection::set_key("acct_ips", &acct);
    assert_eq!(seen(&redis, &spread).await, Some(1));
}

// ── The levels, read before the check ───────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn spray_gets_delay_at_five_and_429_for_failing_requests_at_fifteen_with_the_ratio() {
    let Some((state, _redis)) = redis_state().await else {
        return;
    };
    let net = fresh_net();
    for request in 1..=16usize {
        let c = ctx(&state, net, request as u16, None);
        let pre = protection::precheck(&state, &c, Surface::Password).await;
        // The request reads what the earlier requests recorded: request n sees n-1 accounts.
        let expected = match request - 1 {
            0..=4 => Decision::Allow,
            5..=14 => Decision::Delay,
            _ => Decision::RefuseIfFailing,
        };
        assert_eq!(pre.decision(), expected, "request {request}");
        protection::password_failed(&state, &c, Who::Identifier(&ident(request))).await;
        // A failing request is refused only at hard; the correct one never is.
        assert_eq!(
            pre.refusal(false).is_some(),
            expected == Decision::RefuseIfFailing,
            "request {request}"
        );
        assert_eq!(pre.refusal(true), None, "request {request}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn office_crowd_with_mostly_successes_never_trips() {
    let Some((state, _redis)) = redis_state().await else {
        return;
    };
    let net = fresh_net();
    // 40 staff at shift change behind one address: 40 correct sign-ins and a few typos.
    let mut typos = 0;
    for staff in 0..40usize {
        let c = ctx(&state, net, staff as u16, None);
        let pre = protection::precheck(&state, &c, Surface::Password).await;
        assert_eq!(pre.decision(), Decision::Allow, "staff {staff}");
        if staff % 5 == 0 {
            protection::password_failed(&state, &c, Who::Account(Uuid::new_v4())).await;
            typos += 1;
        }
        protection::password_correct(&state, &c).await;
    }
    assert_eq!(typos, 8);
    // Even with 15 distinct accounts having failed once, successes keep the level at none.
    for n in 0..8 {
        let c = ctx(&state, net, 100 + n, None);
        protection::password_failed(&state, &c, Who::Account(Uuid::new_v4())).await;
    }
    let pre = protection::precheck(&state, &ctx(&state, net, 7, None), Surface::Password).await;
    assert_eq!(pre.decision(), Decision::Allow);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_cycles_accounts_is_delayed_from_four() {
    let Some((state, _redis)) = redis_state().await else {
        return;
    };
    let fp = format!("device-{}", Uuid::new_v4());
    // Four distinct accounts from four different clients, one device.
    for n in 0..4u16 {
        let c = ctx(&state, fresh_net(), 1, Some(&fp));
        let pre = protection::precheck(&state, &c, Surface::Password).await;
        assert_eq!(pre.decision(), Decision::Allow, "attempt {n}");
        protection::password_failed(&state, &c, Who::Identifier(&ident(n.into()))).await;
    }
    let c = ctx(&state, fresh_net(), 1, Some(&fp));
    assert_eq!(
        protection::precheck(&state, &c, Surface::Password)
            .await
            .decision(),
        Decision::Delay
    );
    // The second factor reads only the device, and only delays.
    assert_eq!(
        protection::precheck(&state, &c, Surface::SecondFactor)
            .await
            .decision(),
        Decision::Delay
    );
    // A client with no device and a quiet address is untouched.
    let quiet = ctx(&state, fresh_net(), 1, None);
    assert_eq!(
        protection::precheck(&state, &quiet, Surface::Password)
            .await
            .decision(),
        Decision::Allow
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn second_factor_failures_count_to_s1_only_for_password_first_challenges() {
    let Some((state, redis)) = redis_state().await else {
        return;
    };
    let net = fresh_net();
    let c = ctx(&state, net, 1, None);
    let accounts = protection::set_key("ip_acct", c.ip_key().unwrap());
    for _ in 0..3 {
        protection::second_factor_failed(&state, &c, Who::Account(Uuid::new_v4()), false).await;
    }
    assert_eq!(seen(&redis, &accounts).await, Some(0));
    for _ in 0..3 {
        protection::second_factor_failed(&state, &c, Who::Account(Uuid::new_v4()), true).await;
    }
    assert_eq!(seen(&redis, &accounts).await, Some(3));
    // S2 counts every second-factor failure: the address against each account.
    let victim = Uuid::new_v4();
    for host in 0..4u16 {
        let other = ctx(&state, fresh_net(), host, None);
        protection::second_factor_failed(&state, &other, Who::Account(victim), false).await;
    }
    let spread = protection::set_key("acct_ips", &victim.to_string());
    assert_eq!(seen(&redis, &spread).await, Some(4));
}

// ── The last hour, not the clock hour ──────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn failures_59_minutes_old_still_count_and_61_minutes_old_do_not() {
    let Some((state, _redis)) = redis_state().await else {
        return;
    };
    let now = protection::Now::current().secs();
    // Whatever the time of the hour, 59 minutes ago is inside the last hour and may be in the
    // previous clock hour: S1 (five accounts from one address) and S2 (four addresses against one
    // account) still count it.
    for (age, counts) in [(59 * 60, true), (61 * 60, false)] {
        let at = protection::Now::at(now - age);
        let net = fresh_net();
        let victim = Uuid::new_v4();
        for n in 0..5u16 {
            let c = ctx(&state, net, n, None);
            protection::password_failed_at(&state, &c, Who::Identifier(&ident(n.into())), at).await;
            let elsewhere = ctx(&state, fresh_net(), n, None);
            protection::password_failed_at(&state, &elsewhere, Who::Account(victim), at).await;
        }
        let pre = protection::precheck(&state, &ctx(&state, net, 9, None), Surface::Password).await;
        let (s1, s2) = if counts {
            (Decision::Delay, Level::Soft)
        } else {
            (Decision::Allow, Level::None)
        };
        assert_eq!(pre.decision(), s1, "S1 at {age}s");
        assert_eq!(
            protection::account_level(&state, victim).await,
            s2,
            "S2 at {age}s"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_codes_in_the_previous_window_still_count() {
    let Some((state, redis)) = redis_state().await else {
        return;
    };
    let phone = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let previous = protection::window_index() - 1;
    let key = protection::counter_key(
        "otp_fail",
        &state.protection_key.account_key(&phone),
        previous,
    );
    // Enough that the share of the previous window still inside the last hour reaches S4 at any
    // time of the hour (the weight is at least 1/3600).
    redis
        .cache
        .incr_by_with_ttl(&key, 10 * WINDOW_SECS, 2 * WINDOW_SECS)
        .await
        .unwrap();
    let pre = protection::precheck_send(&state, Who::Identifier(&phone)).await;
    assert_eq!(pre.decision(), Decision::Delay);
}

// ── Code verifies and sends ─────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn otp_verify_never_reads_s1() {
    let Some((state, redis)) = redis_state().await else {
        return;
    };
    let net = fresh_net();
    // Bring the address to S1 hard with password failures.
    for n in 0..16usize {
        let c = ctx(&state, net, n as u16, None);
        protection::password_failed(&state, &c, Who::Identifier(&ident(n))).await;
    }
    let c = ctx(&state, net, 1, None);
    assert_eq!(
        protection::precheck(&state, &c, Surface::Password)
            .await
            .decision(),
        Decision::RefuseIfFailing
    );
    // A code verify from the same address reads no level: allowed, never refused.
    let pre = protection::precheck(&state, &c, Surface::CodeVerify).await;
    assert_eq!(pre.decision(), Decision::Allow);
    assert_eq!(pre.refusal(false), None);
    // And wrong codes never feed S1: the account set of a fresh address stays empty.
    let other = ctx(&state, fresh_net(), 1, None);
    for n in 0..20usize {
        protection::code_failed(&state, &other, Who::Identifier(&ident(n))).await;
    }
    let accounts = protection::set_key("ip_acct", other.ip_key().unwrap());
    assert_eq!(seen(&redis, &accounts).await, Some(0));
    assert_eq!(
        protection::precheck(&state, &other, Surface::Password)
            .await
            .decision(),
        Decision::Allow
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn s4_never_refuses_a_send_or_verify() {
    let Some((state, redis)) = redis_state().await else {
        return;
    };
    let phone = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let who = Who::Identifier(&phone);
    let c = ctx(&state, fresh_net(), 1, None);
    for _ in 0..9 {
        protection::code_failed(&state, &c, who).await;
    }
    assert_eq!(
        protection::precheck_send(&state, who).await.decision(),
        Decision::Allow
    );
    protection::code_failed(&state, &c, who).await;
    // Ten wrong codes: the next send waits. It is never refused, for any outcome.
    for _ in 0..40 {
        protection::code_failed(&state, &c, who).await;
    }
    let pre = protection::precheck_send(&state, who).await;
    assert_eq!(pre.decision(), Decision::Delay);
    assert_eq!(pre.refusal(false), None);
    assert_eq!(pre.refusal(true), None);
    // A verify for the same account is untouched.
    let verify = protection::precheck(&state, &c, Surface::CodeVerify).await;
    assert_eq!(verify.decision(), Decision::Allow);
    // The count is per account: another number's send is allowed.
    let other = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    assert_eq!(
        protection::precheck_send(&state, Who::Identifier(&other))
            .await
            .decision(),
        Decision::Allow
    );
    let _ = redis;
}

// ── Through the routes ──────────────────────────────────────────────

async fn make_user(state: &AppState) -> User {
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(format!("protect-{}@example.invalid", Uuid::new_v4()), hash);
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    user
}

fn v6(net: u16, host: usize) -> String {
    format!("2001:db8:{net:x}:1::{host:x}")
}

async fn login(
    app: &axum::Router,
    net: u16,
    host: usize,
    email: &str,
    password: &str,
) -> crate::test_support::TestResponse {
    request_json_with(
        app,
        Method::POST,
        "/login",
        &json!({ "email": email, "password": password }),
        &[("x-real-ip", v6(net, host).as_str())],
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spray_over_login_is_answered_429_only_at_hard_and_only_when_failing() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) = redis_state().await else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    let net = fresh_net();

    // Fifteen distinct unknown identifiers fail with the ordinary answer.
    for n in 1..=15usize {
        let res = login(&app, net, n, &ident(n), "wrong-password-1").await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "request {n}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "invalid_credentials");
    }
    // Hard now: a failing request is answered 429 with Retry-After, known account or not.
    let res = login(&app, net, 16, &ident(16), "wrong-password-1").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    let wait: u64 = res
        .headers
        .get(header::RETRY_AFTER)
        .expect("Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    // The hard level lasts until the distinct count drops: at most an hour after the latest failure.
    assert_eq!(wait, 3600);
    let res = login(&app, net, 17, &user.email, "wrong-password-2").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    // The failure was still recorded in the lockout book.
    let book = state.storage.lockout().get(user.id).await.unwrap();
    assert_eq!(book.map(|b| b.total_failed_attempts), Some(1));

    // The right password from the same client is never refused by a signal.
    let res = login(&app, net, 18, &user.email, PASSWORD).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["access_token"].is_string());

    // Another client (another /64) is untouched.
    let res = login(&app, fresh_net(), 1, &ident(1), "wrong-password-1").await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn correct_password_is_never_refused_at_hard() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) = redis_state().await else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    let net = fresh_net();
    // Drive the client to hard straight through the counters.
    for n in 0..20usize {
        let c = ctx(&state, net, n as u16, None);
        protection::password_failed(&state, &c, Who::Identifier(&ident(n))).await;
    }
    for host in 0..3usize {
        let res = login(&app, net, 100 + host, &user.email, PASSWORD).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_at_a_verify_route_counts_to_s4_and_s2_and_never_to_s1() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = crate::test_support::test_redis().await else {
        return;
    };
    let state = crate::test_support::test_state_with_cache(redis.cache.clone(), |c| {
        c.sms.enabled = true;
        c.sms.provider = Some(lullaby_common::SmsProviderKind::Log);
    })
    .await;
    let app = app_for(state.clone()).await;
    let phone = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let net = fresh_net();
    for n in 0..3usize {
        // A malformed code is a wrong code: refused before the provider.
        let res = request_json_with(
            &app,
            Method::POST,
            "/phone/otp/verify",
            &json!({ "request_id": Uuid::new_v4().to_string(), "phone": phone, "otp": "12" }),
            &[("x-real-ip", v6(net, n).as_str())],
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let w = protection::window_index();
    let acct = state.protection_key.account_key(&phone);
    let otp = protection::counter_key("otp_fail", &acct, w);
    assert_eq!(redis.cache.get_count(&otp).await.unwrap(), Some(3));
    let spread = protection::set_key("acct_ips", &acct);
    assert_eq!(seen(&redis, &spread).await, Some(1));
    let ip = state.protection_key.ip_key(v6(net, 0).parse().unwrap());
    let accounts = protection::set_key("ip_acct", &ip);
    assert_eq!(seen(&redis, &accounts).await, Some(0));
}
