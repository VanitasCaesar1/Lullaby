//! The SSO rate tier and the per-organization pending cap (enterprise SSO design §A.16, commit
//! A18), through the real router and the in-process stub IdP.
//!
//! Children of `sso_oidc_tests` for its fixture. The rate test needs a database; the cap tests
//! also need a Redis (the pending counter is a key in the cache) and return at once without
//! either.

use super::*;

use crate::handlers::metrics::sso_start_capped;
use crate::handlers::sso_capacity::{bucket_of, pending_key, PENDING_CAP};

/// A client address no other request of this process used, so the per-IP limit is the test's own.
fn ip() -> String {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("198.18.{}.{}", (n / 250) % 250, n % 250 + 1)
}

async fn get_login(env: &Env, slug: &str, ip: &str) -> TestResponse {
    request_with(
        env,
        Method::GET,
        &format!("/sso/{slug}/login"),
        &[("x-real-ip", ip)],
        None,
    )
    .await
}

async fn start_from(env: &Env, slug: &str, ip: &str) -> TestResponse {
    request_with(
        env,
        Method::POST,
        &format!("/sso/{slug}/start"),
        &[("x-real-ip", ip)],
        Some(json!({ "flow_id": FLOW })),
    )
    .await
}

/// Set the pending counter of `org_id` to `count` in the current bucket and the next one (a
/// test that crosses a bucket boundary still meets it).
async fn seed_pending(env: &Env, org_id: Uuid, count: u64) {
    let bucket = bucket_of(Utc::now().timestamp());
    for b in [bucket, bucket + 1] {
        env.state
            .cache
            .set(&pending_key(org_id, b), &count.to_string(), 600)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_starts_a_minute_from_one_address_pass_and_the_sso_tier_ends_at_a_hundred_and_twenty()
{
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let addr = ip();

    // The old `/login` path sat in the `auth` tier (10 a minute): 50 navigations could not pass.
    for i in 0..50 {
        let res = get_login(&env, &fx.slug, &addr).await;
        assert_eq!(
            res.status,
            StatusCode::SEE_OTHER,
            "start {i}: {}",
            res.text()
        );
        assert!(
            location(&res).starts_with(&format!("{}/authorize?", env.stub.base)),
            "start {i}: {}",
            location(&res)
        );
    }
    // POST start shares the tier: 70 more reach 120.
    for i in 50..120 {
        let res = start_from(&env, &fx.slug, &addr).await;
        assert_eq!(res.status, StatusCode::OK, "start {i}: {}", res.text());
    }
    let res = start_from(&env, &fx.slug, &addr).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    // Another address is not affected.
    let res = start_from(&env, &fx.slug, &ip()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn over_twenty_thousand_pending_answers_sso_busy_and_counts_the_metric() {
    let Some(env) = env_with_cache().await else {
        return;
    };
    let fx = fixture(&env, verified()).await;
    let other = fixture(&env, verified()).await;

    // One below the cap: this start is the 20,000th and passes; the next is over.
    seed_pending(&env, fx.org.id, PENDING_CAP - 1).await;
    let res = start_from(&env, &fx.slug, &ip()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(sso_start_capped(fx.org.id), 0);

    // POST: a coded 503 and no binding cookie.
    let res = start_from(&env, &fx.slug, &ip()).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert_eq!(res.json()["error"], "sso_busy");
    assert!(bind_cookie_pair(&res).is_none());
    assert_eq!(sso_start_capped(fx.org.id), 1);

    // GET: a navigation, so a 303 to the page with the public code.
    let res = get_login(&env, &fx.slug, &ip()).await;
    assert_refused(&res, "sso_busy");
    assert!(bind_cookie_pair(&res).is_none());
    assert_eq!(sso_start_capped(fx.org.id), 2);

    // The cap is the organization's: another organization starts as usual.
    let res = start_from(&env, &other.slug, &ip()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(sso_start_capped(other.org.id), 0);

    // No platform address is set in the test config, so no notice was claimed.
    let notice = format!("sso_busy_notice:{}", fx.org.id);
    assert!(!env.state.cache.exists(&notice).await.unwrap());
    fx.cleanup(&env).await;
    other.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_platform_team_is_told_once_an_hour_per_organization() {
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.security.platform_alert_email = "platform@example.invalid".to_string();
    })
    .await;
    let stub = spawn_stub(crate::test_support::stub_idp_key()).await;
    let app = app_for(state.clone()).await;
    let env = Env {
        state,
        app,
        stub,
        _redis: Some(redis),
    };
    let fx = fixture(&env, verified()).await;
    seed_pending(&env, fx.org.id, PENDING_CAP).await;

    let notice = format!("sso_busy_notice:{}", fx.org.id);
    assert!(!env.state.cache.exists(&notice).await.unwrap());
    let res = start_from(&env, &fx.slug, &ip()).await;
    assert_eq!(res.json()["error"], "sso_busy", "{}", res.text());
    // The first capped start claimed the hour; the TTL is an hour, not a day.
    assert!(env.state.cache.exists(&notice).await.unwrap());
    let ttl = env.state.cache.ttl(&notice).await.unwrap().unwrap();
    assert!((3500..=3600).contains(&ttl), "{ttl}");
    // The second capped start does not claim it again (the key keeps its remaining time).
    let res = start_from(&env, &fx.slug, &ip()).await;
    assert_eq!(res.json()["error"], "sso_busy", "{}", res.text());
    assert_eq!(sso_start_capped(fx.org.id), 2);
    fx.cleanup(&env).await;
}
