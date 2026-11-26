//! Prometheus-compatible metrics endpoint.
//!
//! Exposes key operational metrics for monitoring Treato ID health,
//! authentication activity, and security posture.

use std::collections::BTreeMap;
use std::sync::Mutex;

use axum::{extract::State, http::StatusCode, response::IntoResponse};
use uuid::Uuid;

use crate::AppState;

/// `treato_id_sso_start_capped_total{org}`: SSO starts refused because the organization's pending
/// sign-ins were over the cap (design §A.16). Counted in this process since it started, like any
/// Prometheus counter; one series per organization that was ever capped.
static SSO_START_CAPPED: Mutex<BTreeMap<Uuid, u64>> = Mutex::new(BTreeMap::new());

/// Count one capped start of `org_id`.
pub(crate) fn count_sso_start_capped(org_id: Uuid) {
    // A poisoned lock only means another thread panicked while counting; the numbers are intact.
    let mut counts = SSO_START_CAPPED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *counts.entry(org_id).or_insert(0) += 1;
}

/// The capped starts counted for `org_id` so far.
#[cfg(test)]
pub(crate) fn sso_start_capped(org_id: Uuid) -> u64 {
    let counts = SSO_START_CAPPED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    counts.get(&org_id).copied().unwrap_or(0)
}

/// The counter as Prometheus text; empty until a start was capped.
fn render_sso_start_capped(out: &mut String) {
    let counts = SSO_START_CAPPED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if counts.is_empty() {
        return;
    }
    out.push_str(
        "# HELP treato_id_sso_start_capped_total SSO starts refused with sso_busy, by organization\n",
    );
    out.push_str("# TYPE treato_id_sso_start_capped_total counter\n");
    for (org, count) in counts.iter() {
        out.push_str(&format!(
            "treato_id_sso_start_capped_total{{org=\"{org}\"}} {count}\n"
        ));
    }
    out.push('\n');
}

/// GET /metrics — Prometheus metrics endpoint
pub async fn prometheus_metrics(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, StatusCode> {
    let mut output = String::with_capacity(4096);

    // ── User metrics ──────────────────────────────────────────────────────
    let user_count = state.storage.users().count().await.unwrap_or(0);
    let client_count = state
        .storage
        .clients()
        .list()
        .await
        .map(|c| c.len())
        .unwrap_or(0);

    // H9: Use bounded sample instead of loading all 100K users into memory.
    // For metrics, a bounded sample gives accurate enough percentages.
    let (active, suspended, with_2fa, with_passkeys, with_totp, verified_emails, phone_users) = {
        let (users, _) = state
            .storage
            .users()
            .list_all(5000, 0)
            .await
            .unwrap_or_default();
        let mut active = 0u64;
        let mut suspended = 0u64;
        let mut mfa = 0u64;
        let mut passkeys = 0u64;
        let mut totp = 0u64;
        let mut verified = 0u64;
        let mut phone = 0u64;
        for u in &users {
            match u.status {
                treato_common::UserStatus::Active => active += 1,
                treato_common::UserStatus::Suspended => suspended += 1,
                treato_common::UserStatus::Deleted | treato_common::UserStatus::Merged => {}
            }
            if u.has_2fa_enabled() {
                mfa += 1;
            }
            if u.has_passkeys() {
                passkeys += 1;
            }
            if u.has_totp() {
                totp += 1;
            }
            if u.email_verified {
                verified += 1;
            }
            if u.phone.is_some() {
                phone += 1;
            }
        }
        (active, suspended, mfa, passkeys, totp, verified, phone)
    };

    prom_gauge(
        &mut output,
        "treato_id_users_total",
        "Total registered users",
        user_count as f64,
    );
    prom_gauge_labeled(
        &mut output,
        "treato_id_users",
        "Users by status",
        &[
            ("status", "active", active as f64),
            ("status", "suspended", suspended as f64),
        ],
    );
    prom_gauge(
        &mut output,
        "treato_id_users_email_verified",
        "Users with verified email",
        verified_emails as f64,
    );
    prom_gauge(
        &mut output,
        "treato_id_users_phone",
        "Users with phone number",
        phone_users as f64,
    );

    // ── 2FA adoption metrics ──────────────────────────────────────────────
    prom_gauge(
        &mut output,
        "treato_id_mfa_enabled_total",
        "Users with any 2FA enabled",
        with_2fa as f64,
    );
    prom_gauge_labeled(
        &mut output,
        "treato_id_mfa_method",
        "Users by 2FA method",
        &[
            ("method", "totp", with_totp as f64),
            ("method", "passkey", with_passkeys as f64),
        ],
    );

    // ── OAuth client metrics ──────────────────────────────────────────────
    prom_gauge(
        &mut output,
        "treato_id_oauth_clients_total",
        "Total registered OAuth clients",
        client_count as f64,
    );

    // ── Session metrics ───────────────────────────────────────────────────
    let active_sessions = state.storage.sessions().count_active().await.map_err(|e| {
        tracing::error!(error = %e, "Failed to count active sessions for metrics");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    prom_gauge(
        &mut output,
        "treato_id_sessions_active",
        "Currently active sessions",
        active_sessions as f64,
    );

    // ── Cache metrics ─────────────────────────────────────────────────────
    let cache_available = state.cache.is_available().await;
    prom_gauge(
        &mut output,
        "treato_id_cache_available",
        "Whether cache (Dragonfly) is connected",
        if cache_available { 1.0 } else { 0.0 },
    );

    // ── Server info ───────────────────────────────────────────────────────
    output.push_str("# HELP treato_id_info Treato ID server information\n");
    output.push_str("# TYPE treato_id_info gauge\n");
    output.push_str("treato_id_info{version=\"1.0.0\"} 1\n\n");

    // ── Login metrics (last 24h) ──────────────────────────────────────────
    if let Ok(login_stats) = state.storage.audit().login_stats_24h().await {
        prom_gauge(
            &mut output,
            "treato_id_logins_success_24h",
            "Successful logins in last 24 hours",
            login_stats.success as f64,
        );
        prom_gauge(
            &mut output,
            "treato_id_logins_failed_24h",
            "Failed logins in last 24 hours",
            login_stats.failed as f64,
        );

        if !login_stats.by_method.is_empty() {
            output.push_str("# HELP treato_id_logins_by_method_24h Successful logins by method in last 24 hours\n");
            output.push_str("# TYPE treato_id_logins_by_method_24h gauge\n");
            for (method, count) in &login_stats.by_method {
                output.push_str(&format!(
                    "treato_id_logins_by_method_24h{{method=\"{}\"}} {}\n",
                    method, count
                ));
            }
            output.push('\n');
        }

        if !login_stats.by_failure_reason.is_empty() {
            output.push_str("# HELP treato_id_login_failures_by_reason_24h Failed logins by reason in last 24 hours\n");
            output.push_str("# TYPE treato_id_login_failures_by_reason_24h gauge\n");
            for (reason, count) in &login_stats.by_failure_reason {
                output.push_str(&format!(
                    "treato_id_login_failures_by_reason_24h{{reason=\"{}\"}} {}\n",
                    reason, count
                ));
            }
            output.push('\n');
        }

        if !login_stats.by_app_source.is_empty() {
            output.push_str(
                "# HELP treato_id_logins_by_app_24h Logins by app source in last 24 hours\n",
            );
            output.push_str("# TYPE treato_id_logins_by_app_24h gauge\n");
            for (app, count) in &login_stats.by_app_source {
                output.push_str(&format!(
                    "treato_id_logins_by_app_24h{{app=\"{}\"}} {}\n",
                    app, count
                ));
            }
            output.push('\n');
        }
    }

    render_sso_start_capped(&mut output);
    crate::scim::metrics::render(&state, &mut output).await;

    prom_gauge(
        &mut output,
        "treato_id_up",
        "Whether the Treato ID server is up",
        1.0,
    );

    Ok((
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        output,
    ))
}

fn prom_gauge(out: &mut String, name: &str, help: &str, value: f64) {
    out.push_str(&format!("# HELP {} {}\n", name, help));
    out.push_str(&format!("# TYPE {} gauge\n", name));
    out.push_str(&format!("{} {}\n\n", name, value));
}

fn prom_gauge_labeled(out: &mut String, name: &str, help: &str, labels: &[(&str, &str, f64)]) {
    out.push_str(&format!("# HELP {} {}\n", name, help));
    out.push_str(&format!("# TYPE {} gauge\n", name));
    for (key, val, num) in labels {
        out.push_str(&format!("{}{{{}=\"{}\"}} {}\n", name, key, val, num));
    }
    out.push('\n');
}
