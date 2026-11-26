//! Prometheus text for directory sync (E9). Request counters are process-local (the pattern of
//! `render_sso_start_capped`); the queue depth and the ages are read from the database at scrape.
//!
//! | Metric | Kind | Meaning |
//! |---|---|---|
//! | `treato_id_scim_requests_total{outcome}` | counter | SCIM requests by outcome: `ok`, `client_error`, `auth_failed` (401), `rate_limited` (429), `server_error` |
//! | `treato_id_scim_queue_pending` | gauge | recompute rows waiting or running, all directories |
//! | `treato_id_scim_queue_failed` | gauge | recompute rows that failed after every retry |
//! | `treato_id_scim_queue_oldest_pending_seconds` | gauge | age of the oldest waiting row |
//! | `treato_id_scim_deprovision_waiting_seconds` | gauge | how long the oldest deactivation has waited for its seat change |
//!
//! Nothing here names an organization, a directory, a person or an address.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::StatusCode;

use crate::AppState;

static OK: AtomicU64 = AtomicU64::new(0);
static CLIENT_ERROR: AtomicU64 = AtomicU64::new(0);
static AUTH_FAILED: AtomicU64 = AtomicU64::new(0);
static RATE_LIMITED: AtomicU64 = AtomicU64::new(0);
static SERVER_ERROR: AtomicU64 = AtomicU64::new(0);

/// Count one answered SCIM request.
pub fn count(status: StatusCode) {
    let counter = match status.as_u16() {
        401 => &AUTH_FAILED,
        429 => &RATE_LIMITED,
        400..=499 => &CLIENT_ERROR,
        500..=599 => &SERVER_ERROR,
        _ => &OK,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// The counters as Prometheus text (no database).
pub fn render_counters(out: &mut String) {
    out.push_str("# HELP treato_id_scim_requests_total SCIM requests by outcome\n");
    out.push_str("# TYPE treato_id_scim_requests_total counter\n");
    for (outcome, counter) in [
        ("ok", &OK),
        ("client_error", &CLIENT_ERROR),
        ("auth_failed", &AUTH_FAILED),
        ("rate_limited", &RATE_LIMITED),
        ("server_error", &SERVER_ERROR),
    ] {
        out.push_str(&format!(
            "treato_id_scim_requests_total{{outcome=\"{outcome}\"}} {}\n",
            counter.load(Ordering::Relaxed)
        ));
    }
    out.push('\n');
}

/// The counters and, when the database answers, the queue gauges.
pub async fn render(state: &AppState, out: &mut String) {
    render_counters(out);
    match state.storage.scim().queue_stats().await {
        Ok(stats) => {
            for (name, help, value) in [
                (
                    "treato_id_scim_queue_pending",
                    "Directory recompute rows waiting or running",
                    stats.pending,
                ),
                (
                    "treato_id_scim_queue_failed",
                    "Directory recompute rows that failed after every retry",
                    stats.failed,
                ),
                (
                    "treato_id_scim_queue_oldest_pending_seconds",
                    "Seconds the oldest waiting directory recompute row has waited",
                    stats.oldest_pending_secs,
                ),
                (
                    "treato_id_scim_deprovision_waiting_seconds",
                    "Seconds the oldest directory deactivation has waited for its seat change",
                    stats.oldest_deactivation_waiting_secs,
                ),
            ] {
                out.push_str(&format!(
                    "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n\n"
                ));
            }
        }
        Err(e) => tracing::warn!(error = %e, "SCIM queue gauges unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_render_by_outcome() {
        count(StatusCode::OK);
        count(StatusCode::UNAUTHORIZED);
        count(StatusCode::TOO_MANY_REQUESTS);
        count(StatusCode::BAD_REQUEST);
        count(StatusCode::INTERNAL_SERVER_ERROR);
        let mut out = String::new();
        render_counters(&mut out);
        for outcome in [
            "ok",
            "client_error",
            "auth_failed",
            "rate_limited",
            "server_error",
        ] {
            let line = out
                .lines()
                .find(|l| {
                    l.starts_with(&format!(
                        "treato_id_scim_requests_total{{outcome=\"{outcome}\"}}"
                    ))
                })
                .unwrap_or_else(|| panic!("{outcome}: {out}"));
            let n: u64 = line.rsplit(' ').next().unwrap().parse().unwrap();
            assert!(n >= 1, "{line}");
        }
        assert!(out.contains("# TYPE treato_id_scim_requests_total counter"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_metrics_route_renders_the_directory_gauges() {
        use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
        use crate::test_support::{app_for, test_database_url, test_state};
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, treato_common::UserRole::SuperAdmin).await;
        let res = authed(&app, axum::http::Method::GET, "/metrics", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let text = res.text();
        for line in [
            "treato_id_scim_requests_total{outcome=\"ok\"}",
            "treato_id_scim_queue_pending ",
            "treato_id_scim_queue_failed ",
            "treato_id_scim_queue_oldest_pending_seconds ",
            "treato_id_scim_deprovision_waiting_seconds ",
        ] {
            assert!(text.contains(line), "{line} missing from the metrics");
        }
        let _ = state.storage.users().delete(admin.id).await;
    }
}
